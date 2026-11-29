//! Atomic per-key JSON file store under `<base_dir>/data/<TableName>.db/<hex(id)>.json`,
//! matching `v2/db/hiddify_db.go`.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

static STORE_LOCK: RwLock<()> = RwLock::new(());
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KvError {
    NotFound(String),
    Store(String),
}

impl KvError {
    /// Formats errors for the JSON FFI envelope (`not_found:` maps to `os.ErrNotExist` / `db.ErrNotFound`).
    pub fn to_wire_string(&self) -> String {
        match self {
            KvError::NotFound(msg) => format!("not_found: {msg}"),
            KvError::Store(msg) => msg.clone(),
        }
    }
}

/// Encodes an item ID into its deterministic filename (`_.json` for empty ID,
/// lowercase hex + `.json` otherwise), matching `v2/db/hiddify_db.go:keyFileName`.
pub fn key_file_name(id: &str) -> String {
    if id.is_empty() {
        return "_.json".to_string();
    }
    let mut out = String::with_capacity(id.len() * 2 + 5);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in id.as_bytes() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out.push_str(".json");
    out
}

fn table_dir(base_dir: &Path, table: &str) -> PathBuf {
    base_dir.join("data").join(format!("{table}.db"))
}

fn ensure_store_dir(dir: &Path, table: &str, create: bool) -> Result<(), KvError> {
    match fs::metadata(dir) {
        Ok(meta) => {
            if !meta.is_dir() {
                return Err(KvError::Store(format!(
                    "failed to open database {table}, error: store path {} is not a directory",
                    dir.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if !create {
                return Err(KvError::NotFound(format!("{table}: missing store dir")));
            }
            fs::create_dir_all(dir)
                .map_err(|err| KvError::Store(format!("failed to open database {table}, error: {err}")))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
            }
            Ok(())
        }
        Err(e) => Err(KvError::Store(format!(
            "failed to open database {table}, error: {e}"
        ))),
    }
}

fn atomic_write_file(dir: &Path, file_name: &str, data: &[u8]) -> Result<(), KvError> {
    let pid = std::process::id();
    let mut tmp_path = None;
    let mut file = None;
    for _ in 0..64 {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = dir.join(format!(".tmp-{pid}-{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(f) => {
                tmp_path = Some(candidate);
                file = Some(f);
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(KvError::Store(e.to_string())),
        }
    }
    let (tmp_path, mut file) = match (tmp_path, file) {
        (Some(p), Some(f)) => (p, f),
        _ => return Err(KvError::Store("failed to allocate temp file".to_string())),
    };

    let write_res = (|| -> io::Result<()> {
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp_path, dir.join(file_name))?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(KvError::Store(e.to_string()));
    }
    Ok(())
}

/// Retrieves the raw JSON bytes for a single key.
pub fn kv_get(base_dir: &Path, table: &str, id: &str) -> Result<Vec<u8>, KvError> {
    let _guard = STORE_LOCK.read().unwrap_or_else(|e| e.into_inner());
    let dir = table_dir(base_dir, table);
    ensure_store_dir(&dir, table, false)?;

    let path = dir.join(key_file_name(id));
    match fs::read(&path) {
        Ok(raw) => Ok(raw),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            Err(KvError::NotFound(format!("{table} {id}")))
        }
        Err(e) => Err(KvError::Store(e.to_string())),
    }
}

/// Retrieves all `(filename, raw_bytes)` entries in deterministic sorted key-file order.
pub fn kv_all(base_dir: &Path, table: &str) -> Result<Vec<(String, Vec<u8>)>, KvError> {
    let _guard = STORE_LOCK.read().unwrap_or_else(|e| e.into_inner());
    let dir = table_dir(base_dir, table);
    match ensure_store_dir(&dir, table, false) {
        Ok(()) => {}
        Err(KvError::NotFound(_)) => return Ok(Vec::new()),
        Err(e) => return Err(e),
    }

    let entries = fs::read_dir(&dir)
        .map_err(|e| KvError::Store(format!("failed to open database {table}, error: {e}")))?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry
            .map_err(|e| KvError::Store(format!("failed to open database {table}, error: {e}")))?;
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".json") && !name.starts_with('.') {
            names.push(name);
        }
    }
    names.sort();

    let mut items = Vec::with_capacity(names.len());
    for name in names {
        match fs::read(dir.join(&name)) {
            Ok(raw) => items.push((name, raw)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(KvError::Store(e.to_string())),
        }
    }
    Ok(items)
}

/// Atomically writes a batch of `(id, raw_json_bytes)` entries under `table`.
pub fn kv_put_batch(base_dir: &Path, table: &str, entries: &[(String, Vec<u8>)]) -> Result<(), KvError> {
    let _guard = STORE_LOCK.write().unwrap_or_else(|e| e.into_inner());
    let dir = table_dir(base_dir, table);
    ensure_store_dir(&dir, table, true)?;

    for (id, raw) in entries {
        atomic_write_file(&dir, &key_file_name(id), raw)?;
    }
    Ok(())
}

/// Deletes entries by their IDs; deleting a missing key or missing table succeeds.
pub fn kv_delete_batch(base_dir: &Path, table: &str, ids: &[String]) -> Result<(), KvError> {
    let _guard = STORE_LOCK.write().unwrap_or_else(|e| e.into_inner());
    let dir = table_dir(base_dir, table);
    match ensure_store_dir(&dir, table, false) {
        Ok(()) => {}
        Err(KvError::NotFound(_)) => return Ok(()),
        Err(e) => return Err(e),
    }

    for id in ids {
        match fs::remove_file(dir.join(key_file_name(id))) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(KvError::Store(e.to_string())),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_file_name_matches_go() {
        assert_eq!(key_file_name(""), "_.json");
        assert_eq!(key_file_name("k"), "6b.json");
        assert_eq!(key_file_name("HiddifySettingsJson"), "4869646469667953657474696e67734a736f6e.json");
    }

    #[test]
    fn test_kv_crud_and_error_contracts() {
        let dir = std::env::temp_dir().join(format!("hiddify-kv-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        assert!(matches!(kv_get(&dir, "AppSettings", "missing"), Err(KvError::NotFound(_))));
        assert!(kv_all(&dir, "AppSettings").unwrap().is_empty());
        kv_delete_batch(&dir, "AppSettings", &["missing".to_string()]).unwrap();

        kv_put_batch(
            &dir,
            "AppSettings",
            &[
                ("b".to_string(), br#"{"id":"b"}"#.to_vec()),
                ("a".to_string(), br#"{"id":"a"}"#.to_vec()),
            ],
        )
        .unwrap();

        assert_eq!(kv_get(&dir, "AppSettings", "a").unwrap(), br#"{"id":"a"}"#);
        let all = kv_all(&dir, "AppSettings").unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].0, key_file_name("a"));
        assert_eq!(all[1].0, key_file_name("b"));

        kv_delete_batch(&dir, "AppSettings", &["a".to_string(), "nope".to_string()]).unwrap();
        assert!(matches!(kv_get(&dir, "AppSettings", "a"), Err(KvError::NotFound(_))));

        // Blocked by regular file must report Store error, not NotFound.
        let tdir = dir.join("data").join("AppSettings.db");
        fs::remove_dir_all(&tdir).unwrap();
        fs::write(&tdir, b"").unwrap();
        assert!(matches!(kv_get(&dir, "AppSettings", "b"), Err(KvError::Store(_))));

        let _ = fs::remove_dir_all(&dir);
    }
}
