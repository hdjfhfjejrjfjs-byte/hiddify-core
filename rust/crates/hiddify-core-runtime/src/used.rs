use std::collections::HashMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

const SAVED_USED_MARKS_VERSION: u32 = 2;

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

#[derive(Default, Serialize, Deserialize)]
struct SavedUsedMarks {
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    version: u32,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    last_use: HashMap<String, i64>,
}

#[derive(Default)]
struct UsedMarksInner {
    working_dir: Option<PathBuf>,
    loaded: bool,
    last_use: HashMap<String, i64>,
}

pub struct UsedMarksManager {
    inner: Mutex<UsedMarksInner>,
    notifier: broadcast::Sender<()>,
}

impl UsedMarksManager {
    pub fn new() -> Arc<Self> {
        let (notifier, _) = broadcast::channel(64);
        Arc::new(Self {
            inner: Mutex::new(UsedMarksInner::default()),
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

    fn marks_file(g: &UsedMarksInner) -> Option<PathBuf> {
        g.working_dir
            .as_ref()
            .filter(|wd| !wd.as_os_str().is_empty())
            .map(|wd| wd.join("data").join("used_proxies.json"))
    }

    fn ensure_loaded(g: &mut UsedMarksInner) {
        if g.loaded {
            return;
        }
        let Some(path) = Self::marks_file(g) else {
            return;
        };
        g.loaded = true;
        let Ok(raw) = fs::read(&path) else {
            return;
        };
        let Ok(saved) = serde_json::from_slice::<SavedUsedMarks>(&raw) else {
            return;
        };
        if saved.version != SAVED_USED_MARKS_VERSION {
            return;
        }
        for (key, at) in saved.last_use {
            let entry = g.last_use.entry(key).or_insert(0);
            if at > *entry {
                *entry = at;
            }
        }
    }

    fn save_locked(g: &UsedMarksInner) {
        let Some(path) = Self::marks_file(g) else {
            return;
        };
        let saved = SavedUsedMarks {
            version: SAVED_USED_MARKS_VERSION,
            last_use: g.last_use.clone(),
        };
        let Ok(bytes) = serde_json::to_vec(&saved) else {
            return;
        };
        if let Some(parent) = path.parent() {
            if fs::create_dir_all(parent).is_err() {
                return;
            }
        }
        let tmp = PathBuf::from(format!("{}.tmp", path.display()));
        if fs::write(&tmp, bytes).is_ok() {
            let _ = fs::rename(&tmp, &path);
        }
    }

    pub fn mark_used(&self, key: &str, at_unix_ms: i64) {
        if key.is_empty() {
            return;
        }
        let updated = {
            let mut g = self.inner.lock();
            Self::ensure_loaded(&mut g);
            let cur = g.last_use.get(key).copied().unwrap_or(0);
            if at_unix_ms <= cur {
                false
            } else {
                g.last_use.insert(key.to_string(), at_unix_ms);
                Self::save_locked(&g);
                true
            }
        };
        if updated {
            let _ = self.notifier.send(());
        }
    }

    pub fn mark_used_now(&self, key: &str) {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;
        self.mark_used(key, now_ms);
    }

    pub fn last_use(&self, key: &str) -> i64 {
        let mut g = self.inner.lock();
        Self::ensure_loaded(&mut g);
        g.last_use.get(key).copied().unwrap_or(0)
    }

    pub fn clear(&self) -> Result<(), String> {
        let res = {
            let mut g = self.inner.lock();
            g.last_use.clear();
            g.loaded = true;
            match Self::marks_file(&g) {
                Some(path) => match fs::remove_file(&path) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(e.to_string()),
                },
                None => Ok(()),
            }
        };
        let _ = self.notifier.send(());
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn used_marks_persist_monotonic_and_clear() {
        let dir = std::env::temp_dir().join(format!(
            "hcore_used_marks_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).unwrap();

        let mgr = UsedMarksManager::new();
        mgr.set_working_dir(&dir);
        let mut rx = mgr.subscribe();

        assert_eq!(mgr.last_use("node-a|1.2.3.4"), 0);
        mgr.mark_used("node-a|1.2.3.4", 1_000);
        assert_eq!(mgr.last_use("node-a|1.2.3.4"), 1_000);
        assert!(rx.try_recv().is_ok());

        mgr.mark_used("node-a|1.2.3.4", 500);
        assert_eq!(mgr.last_use("node-a|1.2.3.4"), 1_000);
        assert!(rx.try_recv().is_err());

        mgr.mark_used("node-a|1.2.3.4", 2_500);
        assert_eq!(mgr.last_use("node-a|1.2.3.4"), 2_500);
        assert!(rx.try_recv().is_ok());

        let reloaded = UsedMarksManager::new();
        reloaded.set_working_dir(&dir);
        assert_eq!(reloaded.last_use("node-a|1.2.3.4"), 2_500);

        let marks_path = dir.join("data").join("used_proxies.json");
        assert!(marks_path.exists());

        reloaded.clear().unwrap();
        assert_eq!(reloaded.last_use("node-a|1.2.3.4"), 0);
        assert!(!marks_path.exists());

        let after_clear = UsedMarksManager::new();
        after_clear.set_working_dir(&dir);
        assert_eq!(after_clear.last_use("node-a|1.2.3.4"), 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn used_marks_ignores_old_version() {
        let dir = std::env::temp_dir().join(format!(
            "hcore_used_marks_v1_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let data = dir.join("data");
        fs::create_dir_all(&data).unwrap();
        fs::write(
            data.join("used_proxies.json"),
            br#"{"version":1,"last_use":{"node-a":999}}"#,
        )
        .unwrap();

        let mgr = UsedMarksManager::new();
        mgr.set_working_dir(&dir);
        assert_eq!(mgr.last_use("node-a"), 0);

        let _ = fs::remove_dir_all(&dir);
    }
}
