use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::rt::TokioIo;
use parking_lot::Mutex;
use rand::RngCore;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sing::{CancelToken, Socksaddr};
use sing_box_common::adapter::Outbound;
use tokio::sync::{Mutex as AsyncMutex, Semaphore, broadcast};
use tokio_rustls::TlsConnector;

const SPEED_TEST_HOST: &str = "speed.cloudflare.com";
const SPEED_TEST_DEFAULT_BYTES: usize = 1 << 20;
const SPEED_TEST_MAX_BYTES: usize = 50 << 20;
const SPEED_TEST_PARALLEL: usize = 3;
const SPEED_TEST_BASE_TIMEOUT: Duration = Duration::from_secs(30);
const SPEED_TEST_SLOWEST_BPS: u64 = 256 << 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpeedDirection {
    Upload = 0,
    Download = 1,
}

#[derive(Default)]
struct DirectionResults {
    speed: HashMap<String, i64>,
    testing: HashMap<String, bool>,
    cached: HashMap<String, bool>,
}

#[derive(Default, Serialize, Deserialize)]
struct SavedSpeedTests {
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    upload: HashMap<String, i64>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    download: HashMap<String, i64>,
}

struct SpeedStateInner {
    working_dir: Option<PathBuf>,
    loaded: bool,
    results: [DirectionResults; 2],
}

pub struct SpeedTestManager {
    inner: Mutex<SpeedStateInner>,
    slots: Arc<Semaphore>,
    proxy_locks: Mutex<HashMap<String, Arc<AsyncMutex<()>>>>,
    notifier: broadcast::Sender<()>,
}

static UPLOAD_BLOCK: OnceLock<Vec<u8>> = OnceLock::new();

fn random_block() -> &'static [u8] {
    UPLOAD_BLOCK.get_or_init(|| {
        let mut buf = vec![0u8; 64 * 1024];
        rand::thread_rng().fill_bytes(&mut buf);
        buf
    })
}

impl SpeedTestManager {
    pub fn new() -> Arc<Self> {
        let (notifier, _) = broadcast::channel(64);
        Arc::new(Self {
            inner: Mutex::new(SpeedStateInner {
                working_dir: None,
                loaded: false,
                results: [DirectionResults::default(), DirectionResults::default()],
            }),
            slots: Arc::new(Semaphore::new(SPEED_TEST_PARALLEL)),
            proxy_locks: Mutex::new(HashMap::new()),
            notifier,
        })
    }

    pub fn set_working_dir(&self, dir: &Path) {
        let mut g = self.inner.lock();
        if g.working_dir.as_deref() != Some(dir) {
            g.working_dir = Some(dir.to_path_buf());
            g.loaded = false;
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<()> {
        self.notifier.subscribe()
    }

    fn ensure_loaded(g: &mut SpeedStateInner) {
        if g.loaded {
            return;
        }
        let Some(ref wd) = g.working_dir else {
            return;
        };
        g.loaded = true;
        let path = wd.join("data").join("speed_tests.json");
        let Ok(raw) = fs::read(&path) else {
            return;
        };
        let Ok(saved) = serde_json::from_slice::<SavedSpeedTests>(&raw) else {
            return;
        };
        for (tag, spd) in saved.upload {
            let r0 = &mut g.results[0];
            if !r0.speed.contains_key(&tag) {
                r0.speed.insert(tag.clone(), spd);
                r0.cached.insert(tag, true);
            }
        }
        for (tag, spd) in saved.download {
            let r1 = &mut g.results[1];
            if !r1.speed.contains_key(&tag) {
                r1.speed.insert(tag.clone(), spd);
                r1.cached.insert(tag, true);
            }
        }
    }

    fn save_locked(g: &SpeedStateInner) {
        let Some(ref wd) = g.working_dir else {
            return;
        };
        let dir = wd.join("data");
        let _ = fs::create_dir_all(&dir);
        let saved = SavedSpeedTests {
            upload: g.results[0].speed.clone(),
            download: g.results[1].speed.clone(),
        };
        if let Ok(bytes) = serde_json::to_vec(&saved) {
            let _ = fs::write(dir.join("speed_tests.json"), bytes);
        }
    }

    pub fn speed_info(&self, dir: SpeedDirection, tag: &str) -> (i64, bool, bool) {
        let mut g = self.inner.lock();
        Self::ensure_loaded(&mut g);
        let r = &g.results[dir as usize];
        (
            r.speed.get(tag).copied().unwrap_or(0),
            r.testing.get(tag).copied().unwrap_or(false),
            r.cached.get(tag).copied().unwrap_or(false),
        )
    }

    pub fn mark_cached_on_stop(&self) {
        {
            let mut g = self.inner.lock();
            for r in &mut g.results {
                let keys: Vec<String> = r.speed.keys().cloned().collect();
                for k in keys {
                    r.cached.insert(k, true);
                }
                r.testing.clear();
            }
        }
        let _ = self.notifier.send(());
    }

    pub fn clear(&self) {
        {
            let mut g = self.inner.lock();
            g.results = [DirectionResults::default(), DirectionResults::default()];
            g.loaded = true;
            if let Some(ref wd) = g.working_dir {
                let _ = fs::remove_file(wd.join("data").join("speed_tests.json"));
            }
        }
        let _ = self.notifier.send(());
    }

    pub fn spawn_batch(
        self: &Arc<Self>,
        dir: SpeedDirection,
        targets: Vec<(String, Arc<dyn Outbound>)>,
        raw_size: i64,
        cancel: CancelToken,
    ) {
        let size = if raw_size <= 0 {
            SPEED_TEST_DEFAULT_BYTES
        } else {
            (raw_size as usize).min(SPEED_TEST_MAX_BYTES)
        };
        for (tag, outbound) in targets {
            let already_testing = {
                let mut g = self.inner.lock();
                Self::ensure_loaded(&mut g);
                let r = &mut g.results[dir as usize];
                if r.testing.get(&tag).copied().unwrap_or(false) {
                    true
                } else {
                    r.testing.insert(tag.clone(), true);
                    false
                }
            };
            if already_testing {
                continue;
            }
            let _ = self.notifier.send(());

            let mgr = Arc::clone(self);
            let proxy_lock = {
                let mut map = self.proxy_locks.lock();
                Arc::clone(
                    map.entry(tag.clone())
                        .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
                )
            };
            let cancel_tok = cancel.clone();
            tokio::spawn(async move {
                let _proxy_guard = proxy_lock.lock().await;
                let Ok(_slot) = mgr.slots.acquire().await else {
                    return;
                };
                if cancel_tok.is_cancelled() {
                    mgr.drop_testing(dir, &tag);
                    return;
                }
                let extra_secs = (size as u64) / SPEED_TEST_SLOWEST_BPS;
                let timeout = SPEED_TEST_BASE_TIMEOUT + Duration::from_secs(extra_secs);
                let res = tokio::time::timeout(
                    timeout,
                    run_single_speedtest(dir, outbound, size, &cancel_tok),
                )
                .await;

                if cancel_tok.is_cancelled() {
                    mgr.drop_testing(dir, &tag);
                    return;
                }
                let bps = match res {
                    Ok(Ok(speed)) if speed > 0 => speed,
                    _ => -1,
                };
                mgr.finish_test(dir, &tag, bps);
            });
        }
    }

    fn drop_testing(&self, dir: SpeedDirection, tag: &str) {
        {
            let mut g = self.inner.lock();
            g.results[dir as usize].testing.remove(tag);
        }
        let _ = self.notifier.send(());
    }

    fn finish_test(&self, dir: SpeedDirection, tag: &str, speed_bps: i64) {
        {
            let mut g = self.inner.lock();
            let r = &mut g.results[dir as usize];
            r.testing.remove(tag);
            r.cached.remove(tag);
            r.speed.insert(tag.to_string(), speed_bps);
            Self::save_locked(&g);
        }
        let _ = self.notifier.send(());
    }
}

async fn run_single_speedtest(
    dir: SpeedDirection,
    outbound: Arc<dyn Outbound>,
    size: usize,
    cancel: &CancelToken,
) -> Result<i64, String> {
    let dest = Socksaddr::parse(&format!("{SPEED_TEST_HOST}:443"));
    let tcp = outbound
        .dial_stream(cancel, &dest)
        .await
        .map_err(|e| format!("dial: {e}"))?;

    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_root_certificates(roots)
    .with_no_client_auth();

    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let sni = ServerName::try_from(SPEED_TEST_HOST).map_err(|e| e.to_string())?;
    let tls_stream = connector
        .connect(sni, tcp)
        .await
        .map_err(|e| format!("tls: {e}"))?;

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
        .await
        .map_err(|e| format!("http handshake: {e}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    match dir {
        SpeedDirection::Download => {
            let req = Request::builder()
                .method("GET")
                .uri(format!("/__down?bytes={size}"))
                .header("Host", SPEED_TEST_HOST)
                .header("User-Agent", "hiddify-core/5.0")
                .body(Full::new(Bytes::new()))
                .map_err(|e| e.to_string())?;
            let resp = sender
                .send_request(req)
                .await
                .map_err(|e| format!("request: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("HTTP {}", resp.status()));
            }
            let started = Instant::now();
            let mut body = resp.into_body();
            let mut received = 0usize;
            while let Some(frame_res) = body.frame().await {
                let frame = frame_res.map_err(|e| format!("read body: {e}"))?;
                if let Ok(data) = frame.into_data() {
                    received += data.len();
                }
            }
            let elapsed = started.elapsed().as_secs_f64().max(0.001);
            Ok(((received as f64) / elapsed) as i64)
        }
        SpeedDirection::Upload => {
            let block = random_block();
            let mut payload = Vec::with_capacity(size);
            while payload.len() < size {
                let take = (size - payload.len()).min(block.len());
                payload.extend_from_slice(&block[..take]);
            }
            let started = Instant::now();
            let req = Request::builder()
                .method("POST")
                .uri("/__up")
                .header("Host", SPEED_TEST_HOST)
                .header("Content-Length", size.to_string())
                .header("Content-Type", "application/octet-stream")
                .body(Full::new(Bytes::from(payload)))
                .map_err(|e| e.to_string())?;
            let resp = sender
                .send_request(req)
                .await
                .map_err(|e| format!("upload: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("HTTP {}", resp.status()));
            }
            let _ = resp.into_body().collect().await;
            let elapsed = started.elapsed().as_secs_f64().max(0.001);
            Ok(((size as f64) / elapsed) as i64)
        }
    }
}
