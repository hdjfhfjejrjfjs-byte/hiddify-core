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
const SPEED_WARMUP_SHARE: usize = 4;
const SPEED_WARMUP_TIME: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpeedDirection {
    Upload = 0,
    Download = 1,
}

#[derive(Default)]
struct DirectionResults {
    speed: HashMap<String, i64>,
    testing: HashMap<String, bool>,
    queued: HashMap<String, bool>,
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
        let (speed, testing, _queued, cached) = self.speed_info_full(dir, tag);
        (speed, testing, cached)
    }

    pub fn speed_info_full(&self, dir: SpeedDirection, tag: &str) -> (i64, bool, bool, bool) {
        let mut g = self.inner.lock();
        Self::ensure_loaded(&mut g);
        let r = &g.results[dir as usize];
        (
            r.speed.get(tag).copied().unwrap_or(0),
            r.testing.get(tag).copied().unwrap_or(false),
            r.queued.get(tag).copied().unwrap_or(false),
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
                r.queued.clear();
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
            let already_pending = {
                let mut g = self.inner.lock();
                Self::ensure_loaded(&mut g);
                let r = &mut g.results[dir as usize];
                if r.testing.get(&tag).copied().unwrap_or(false)
                    || r.queued.get(&tag).copied().unwrap_or(false)
                {
                    true
                } else {
                    r.queued.insert(tag.clone(), true);
                    false
                }
            };
            if already_pending {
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
                let _slot = tokio::select! {
                    _ = cancel_tok.cancelled() => {
                        mgr.drop_pending(dir, &tag);
                        return;
                    }
                    res = mgr.slots.acquire() => match res {
                        Ok(s) => s,
                        Err(_) => {
                            mgr.drop_pending(dir, &tag);
                            return;
                        }
                    }
                };
                let _proxy_guard = tokio::select! {
                    _ = cancel_tok.cancelled() => {
                        mgr.drop_pending(dir, &tag);
                        return;
                    }
                    guard = proxy_lock.lock() => guard,
                };
                if !mgr.start_testing(dir, &tag, &cancel_tok) {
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
                    mgr.drop_pending(dir, &tag);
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

    fn start_testing(&self, dir: SpeedDirection, tag: &str, cancel: &CancelToken) -> bool {
        let started = {
            let mut g = self.inner.lock();
            let r = &mut g.results[dir as usize];
            if cancel.is_cancelled() {
                r.testing.remove(tag);
                r.queued.remove(tag);
                false
            } else {
                r.queued.remove(tag);
                r.testing.insert(tag.to_string(), true);
                true
            }
        };
        let _ = self.notifier.send(());
        started
    }

    fn drop_pending(&self, dir: SpeedDirection, tag: &str) {
        {
            let mut g = self.inner.lock();
            let r = &mut g.results[dir as usize];
            r.testing.remove(tag);
            r.queued.remove(tag);
        }
        let _ = self.notifier.send(());
    }

    fn finish_test(&self, dir: SpeedDirection, tag: &str, speed_bps: i64) {
        {
            let mut g = self.inner.lock();
            let r = &mut g.results[dir as usize];
            r.testing.remove(tag);
            r.queued.remove(tag);
            r.cached.remove(tag);
            r.speed.insert(tag.to_string(), speed_bps);
            Self::save_locked(&g);
        }
        let _ = self.notifier.send(());
    }
}

struct DownloadRateTracker {
    warmup_bytes: usize,
    first: Instant,
    moved: usize,
    warmed: Option<(Instant, usize)>,
}

impl DownloadRateTracker {
    fn new(expected_size: usize, first: Instant) -> Self {
        Self {
            warmup_bytes: expected_size / SPEED_WARMUP_SHARE,
            first,
            moved: 0,
            warmed: None,
        }
    }

    fn record(&mut self, n: usize, now: Instant) {
        if n == 0 {
            return;
        }
        self.moved = self.moved.saturating_add(n);
        if self.warmed.is_none()
            && (self.moved >= self.warmup_bytes
                || now.saturating_duration_since(self.first) >= SPEED_WARMUP_TIME)
        {
            self.warmed = Some((now, self.moved));
        }
    }

    fn finish(&self, end: Instant) -> Result<i64, String> {
        let mut from = self.first;
        let mut counted = self.moved;
        if let Some((warmed_at, warm_bytes)) = self.warmed {
            if end > warmed_at && self.moved.saturating_sub(warm_bytes) >= self.moved / 2 {
                from = warmed_at;
                counted = self.moved - warm_bytes;
            }
        }
        let elapsed = end.saturating_duration_since(from);
        if elapsed.is_zero() || counted == 0 {
            return Err("no timing".to_string());
        }
        Ok(((counted as f64) / elapsed.as_secs_f64()) as i64)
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
            let mut tracker = DownloadRateTracker::new(size, Instant::now());
            let mut body = resp.into_body();
            while let Some(frame_res) = body.frame().await {
                let frame = frame_res.map_err(|e| format!("read body: {e}"))?;
                if let Ok(data) = frame.into_data() {
                    tracker.record(data.len(), Instant::now());
                }
            }
            tracker.finish(Instant::now())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn download_rate_excludes_slow_start_by_byte_share() {
        let t0 = Instant::now();
        let mut tracker = DownloadRateTracker::new(4_000, t0);
        // First quarter (1000 B) takes 2s (slow start), remaining 3000 B takes 1s.
        tracker.record(1_000, t0 + Duration::from_secs(2));
        tracker.record(3_000, t0 + Duration::from_secs(3));
        let rate = tracker.finish(t0 + Duration::from_secs(3)).unwrap();
        assert_eq!(rate, 3_000);
    }

    #[test]
    fn download_rate_excludes_slow_start_by_time() {
        let t0 = Instant::now();
        let mut tracker = DownloadRateTracker::new(100_000, t0);
        // Only 1000 B (< 25%) arrives at t0 + 1s; remaining 9000 B takes 1s.
        tracker.record(1_000, t0 + Duration::from_secs(1));
        tracker.record(9_000, t0 + Duration::from_secs(2));
        let rate = tracker.finish(t0 + Duration::from_secs(2)).unwrap();
        assert_eq!(rate, 9_000);
    }

    #[test]
    fn download_rate_falls_back_to_full_window_when_body_is_short() {
        let t0 = Instant::now();
        let mut tracker = DownloadRateTracker::new(4_000, t0);
        // Single chunk crosses 25% and completes >50% of moved bytes.
        tracker.record(3_000, t0 + Duration::from_secs(1));
        tracker.record(1_000, t0 + Duration::from_secs(2));
        let rate = tracker.finish(t0 + Duration::from_secs(2)).unwrap();
        assert_eq!(rate, 2_000);

        let empty = DownloadRateTracker::new(4_000, t0);
        assert!(empty.finish(t0 + Duration::from_secs(1)).is_err());
    }

    #[test]
    fn speed_info_full_tracks_queued_and_clears_on_stop() {
        let mgr = SpeedTestManager::new();
        {
            let mut g = mgr.inner.lock();
            g.results[SpeedDirection::Download as usize]
                .queued
                .insert("node-1".into(), true);
        }
        assert_eq!(
            mgr.speed_info_full(SpeedDirection::Download, "node-1"),
            (0, false, true, false)
        );
        let cancel = CancelToken::new();
        assert!(mgr.start_testing(SpeedDirection::Download, "node-1", &cancel));
        assert_eq!(
            mgr.speed_info_full(SpeedDirection::Download, "node-1"),
            (0, true, false, false)
        );
        mgr.finish_test(SpeedDirection::Download, "node-1", 500_000);
        assert_eq!(
            mgr.speed_info_full(SpeedDirection::Download, "node-1"),
            (500_000, false, false, false)
        );
        {
            let mut g = mgr.inner.lock();
            g.results[SpeedDirection::Upload as usize]
                .queued
                .insert("node-2".into(), true);
        }
        mgr.mark_cached_on_stop();
        assert_eq!(
            mgr.speed_info_full(SpeedDirection::Download, "node-1"),
            (500_000, false, false, true)
        );
        assert_eq!(
            mgr.speed_info_full(SpeedDirection::Upload, "node-2"),
            (0, false, false, false)
        );
    }
}
