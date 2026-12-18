use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::{mpsc, oneshot};
use tonic::Status;

use crate::proto::hcore::{AppControlRequest, AppControlResponse};

pub const APP_CONTROL_TIMEOUT: Duration = Duration::from_secs(120);
const APP_CONTROL_QUEUE: usize = 8;

struct ListenerSlot {
    id: u64,
    tx: mpsc::Sender<AppControlRequest>,
}

#[derive(Default)]
struct AppControlInner {
    listener: Option<ListenerSlot>,
    pending: HashMap<String, oneshot::Sender<AppControlResponse>>,
    next_id: u64,
    next_listener_id: u64,
}

pub struct AppControlRelay {
    inner: Mutex<AppControlInner>,
}

struct PendingGuard<'a> {
    relay: &'a AppControlRelay,
    id: String,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        self.relay.inner.lock().pending.remove(&self.id);
    }
}

impl AppControlRelay {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(AppControlInner::default()),
        })
    }

    pub fn subscribe(&self) -> (u64, mpsc::Receiver<AppControlRequest>) {
        let (tx, rx) = mpsc::channel(APP_CONTROL_QUEUE);
        let mut g = self.inner.lock();
        g.next_listener_id = g.next_listener_id.wrapping_add(1);
        let id = g.next_listener_id;
        // Dropping the previous sender closes the replaced listener stream cleanly.
        g.listener = Some(ListenerSlot { id, tx });
        (id, rx)
    }

    pub fn unsubscribe(&self, listener_id: u64) {
        let mut g = self.inner.lock();
        let matches = g.listener.as_ref().is_some_and(|l| l.id == listener_id);
        if matches {
            g.listener = None;
        }
    }

    pub async fn request(
        &self,
        mut req: AppControlRequest,
        timeout: Duration,
    ) -> Result<AppControlResponse, Status> {
        if req.command.is_empty() {
            return Err(Status::invalid_argument("no command"));
        }

        let (id, answer_rx) = {
            let mut g = self.inner.lock();
            if g.listener.is_none() {
                return Err(Status::unavailable(
                    "the app does not listen: is it running?",
                ));
            }
            g.next_id = g.next_id.wrapping_add(1);
            let id = g.next_id.to_string();
            req.id = id.clone();
            let (answer_tx, answer_rx) = oneshot::channel();
            let send_res = g
                .listener
                .as_ref()
                .expect("checked listener is Some")
                .tx
                .try_send(req);
            match send_res {
                Ok(()) => {
                    g.pending.insert(id.clone(), answer_tx);
                    (id, answer_rx)
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    return Err(Status::resource_exhausted(
                        "the app has too many requests waiting",
                    ));
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    g.listener = None;
                    return Err(Status::unavailable(
                        "the app does not listen: is it running?",
                    ));
                }
            }
        };

        let _guard = PendingGuard { relay: self, id };
        match tokio::time::timeout(timeout, answer_rx).await {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(_)) => Err(Status::unavailable("the app did not answer")),
            Err(_) => Err(Status::deadline_exceeded("the app did not answer")),
        }
    }

    pub fn reply(&self, resp: AppControlResponse) {
        let sender = self.inner.lock().pending.remove(&resp.id);
        if let Some(tx) = sender {
            let _ = tx.send(resp);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tonic::Code;

    #[tokio::test]
    async fn app_control_roundtrip_validation_and_replacement() {
        let relay = AppControlRelay::new();

        let err = relay
            .request(AppControlRequest::default(), Duration::from_secs(1))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);

        let err = relay
            .request(
                AppControlRequest {
                    id: String::new(),
                    command: "status".into(),
                    args: vec![],
                },
                Duration::from_secs(1),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::Unavailable);

        let (lid1, mut rx1) = relay.subscribe();
        let relay_c = Arc::clone(&relay);
        let req_task = tokio::spawn(async move {
            relay_c
                .request(
                    AppControlRequest {
                        id: String::new(),
                        command: "proxy".into(),
                        args: vec!["DE-1".into()],
                    },
                    Duration::from_secs(2),
                )
                .await
        });

        let forwarded = rx1.recv().await.expect("forwarded request");
        assert!(!forwarded.id.is_empty());
        assert_eq!(forwarded.command, "proxy");
        assert_eq!(forwarded.args, vec!["DE-1"]);

        relay.reply(AppControlResponse {
            id: forwarded.id.clone(),
            ok: true,
            message: "selected DE-1".into(),
        });

        let resp = req_task.await.unwrap().unwrap();
        assert!(resp.ok);
        assert_eq!(resp.id, forwarded.id);
        assert_eq!(resp.message, "selected DE-1");

        // Timeout cleans up pending entry.
        let timeout_err = relay
            .request(
                AppControlRequest {
                    id: String::new(),
                    command: "status".into(),
                    args: vec![],
                },
                Duration::from_millis(30),
            )
            .await
            .unwrap_err();
        assert_eq!(timeout_err.code(), Code::DeadlineExceeded);
        assert!(relay.inner.lock().pending.is_empty());

        // Replacing listener closes the earlier stream.
        let (lid2, mut rx2) = relay.subscribe();
        while rx1.recv().await.is_some() {}
        relay.unsubscribe(lid1);
        assert!(relay.inner.lock().listener.as_ref().is_some_and(|l| l.id == lid2));
        relay.unsubscribe(lid2);
        assert!(rx2.recv().await.is_none());
    }
}
