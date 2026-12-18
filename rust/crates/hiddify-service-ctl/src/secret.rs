//! `control.secret` & `build.id` management with native Windows Security API DACL and Unix `chown`,
//! matching `v2/hcore/adminbgservice/secret*.go` and `binary_stamp.go`.

use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const MIN_SECRET_LENGTH: usize = 32;
pub const MAX_VPN_RESOURCES_BYTES: usize = 32 * 1024 * 1024;
pub const LINUX_CONTROL_DATA_DIR: &str = "/var/lib/hiddify-admin-bgservice";
const CONTROL_SECRET_FILE: &str = "control.secret";
const BUILD_STAMP_FILE: &str = "build.id";

/// Validates a saved VPN resource filename against `^[A-Za-z0-9][A-Za-z0-9._-]*$`.
pub fn is_valid_resource_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Replaces `directory` with a `0o700` directory and writes validated VPN resources (`0o600`),
/// enforcing the 32 MB total size limit (matching `adminbgservice.writeResources`).
pub fn write_resources(
    directory: &Path,
    resources: &BTreeMap<String, Vec<u8>>,
) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(directory) {
        let remove_res = if meta.is_dir() {
            fs::remove_dir_all(directory)
        } else {
            fs::remove_file(directory)
        };
        if let Err(e) = remove_res {
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(e.to_string());
            }
        }
    }
    fs::create_dir_all(directory).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
    }

    let mut total: usize = 0;
    for (name, bytes) in resources {
        if !is_valid_resource_name(name) {
            return Err("invalid saved VPN resource name".to_string());
        }
        total = total.saturating_add(bytes.len());
        if total > MAX_VPN_RESOURCES_BYTES {
            return Err("saved VPN resources exceed the 32 MB limit".to_string());
        }
        let path = directory.join(name);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&path)
                .map_err(|e| e.to_string())?;
            file.write_all(bytes).map_err(|e| e.to_string())?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .map_err(|e| e.to_string())?;
        }
        #[cfg(not(unix))]
        {
            let mut file = fs::File::create(&path).map_err(|e| e.to_string())?;
            file.write_all(bytes).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

pub fn control_data_dir() -> PathBuf {
    if let Ok(d) = env::var("HIDDIFY_ADMIN_BG_DATA") {
        if !d.is_empty() {
            return PathBuf::from(d);
        }
    }
    if let Ok(d) = env::var("HIDDIFY_TUNNEL_DATA") {
        if !d.is_empty() {
            return PathBuf::from(d);
        }
    }
    if cfg!(target_os = "macos") {
        PathBuf::from("/Library/Application Support/Hiddify/AdminBgService/data")
    } else if cfg!(target_os = "windows") {
        let base = env::var("PROGRAMDATA")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| r"C:\ProgramData".to_string());
        PathBuf::from(base).join("Hiddify").join("AdminBgService")
    } else {
        PathBuf::from(LINUX_CONTROL_DATA_DIR)
    }
}

pub fn legacy_control_data_dir() -> PathBuf {
    if cfg!(target_os = "macos") {
        PathBuf::from("/Library/Application Support/Hiddify/TunnelService/data")
    } else if cfg!(target_os = "windows") {
        let base = env::var("PROGRAMDATA")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| r"C:\ProgramData".to_string());
        PathBuf::from(base).join("Hiddify").join("TunnelService")
    } else {
        PathBuf::from("/var/lib/hiddify-tunnel")
    }
}

pub fn control_secret_path() -> PathBuf {
    control_data_dir().join(CONTROL_SECRET_FILE)
}

pub fn build_stamp_path() -> PathBuf {
    control_data_dir().join(BUILD_STAMP_FILE)
}

pub fn install_owner() -> String {
    for var in ["HIDDIFY_ADMIN_BG_OWNER", "HIDDIFY_TUNNEL_OWNER", "USERNAME", "USER"] {
        if let Ok(val) = env::var(var) {
            if !val.is_empty() {
                return val;
            }
        }
    }
    String::new()
}

pub fn ensure_control_secret(owner: &str) -> Result<String, String> {
    let path = control_secret_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    if let Ok(existing) = fs::read(&path) {
        if existing.len() >= MIN_SECRET_LENGTH {
            restrict_secret_file(&path, owner)?;
            return String::from_utf8(existing).map_err(|e| e.to_string());
        }
    }
    let mut raw = [0u8; 48];
    fill_os_random(&mut raw)?;
    let secret = STANDARD_NO_PAD.encode(raw);
    fs::write(&path, secret.as_bytes()).map_err(|e| e.to_string())?;
    restrict_secret_file(&path, owner)?;
    Ok(secret)
}

pub fn load_control_secret() -> Result<String, String> {
    let primary = control_secret_path();
    let raw = match fs::read(&primary) {
        Ok(b) => b,
        Err(_) => {
            let legacy = legacy_control_data_dir().join(CONTROL_SECRET_FILE);
            fs::read(&legacy).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    format!("not_found: {e}")
                } else {
                    e.to_string()
                }
            })?
        }
    };
    if raw.len() < MIN_SECRET_LENGTH {
        return Err("admin_bgservice control secret is too short".to_string());
    }
    String::from_utf8(raw).map_err(|e| e.to_string())
}

pub fn prepare_service_directory(dir: &Path, action: &str) -> Result<(), String> {
    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    {
        if dir == Path::new(LINUX_CONTROL_DATA_DIR) && matches!(action, "install" | "run" | "") {
            return prepare_control_directory(dir, 0);
        }
    }
    let _ = action;
    fs::create_dir_all(dir).map_err(|e| e.to_string())
}

fn write_build_stamp(path: &Path, data: &[u8]) -> Result<(), String> {
    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    {
        if path.parent() == Some(Path::new(LINUX_CONTROL_DATA_DIR)) {
            return write_public_build_stamp(path, data);
        }
    }
    fs::write(path, data).map_err(|e| e.to_string())
}

#[cfg(all(target_os = "linux", not(target_os = "android")))]
const fn open_dir_nofollow_flags() -> i32 {
    #[cfg(any(
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "m68k",
        target_arch = "powerpc",
        target_arch = "powerpc64",
    ))]
    {
        0x4000 | 0x8000
    }
    #[cfg(not(any(
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "m68k",
        target_arch = "powerpc",
        target_arch = "powerpc64",
    )))]
    {
        0x10000 | 0x20000
    }
}

#[cfg(all(target_vendor = "apple", test))]
const fn open_dir_nofollow_flags() -> i32 {
    0x0010_0000 | 0x0000_0100
}

#[cfg(any(
    all(target_os = "linux", not(target_os = "android")),
    all(target_vendor = "apple", test)
))]
fn prepare_control_directory(dir: &Path, uid: u32) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

    if let Some(parent) = dir.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    match fs::DirBuilder::new().mode(0o711).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.to_string()),
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(open_dir_nofollow_flags())
        .open(dir)
        .map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.file_type().is_dir() {
        return Err(format!(
            "unsafe service directory {}: not a directory",
            dir.display()
        ));
    }
    let mode = meta.permissions().mode();
    if meta.uid() != uid || (mode & 0o022) != 0 {
        return Err(format!(
            "unsafe service directory {}: expected owner UID {} and no group or other write access",
            dir.display(),
            uid
        ));
    }
    if (mode & 0o711) == 0o711 {
        return Ok(());
    }
    file.set_permissions(fs::Permissions::from_mode((mode & 0o7777) | 0o711))
        .map_err(|e| e.to_string())
}

#[cfg(any(
    all(target_os = "linux", not(target_os = "android")),
    all(target_vendor = "apple", test)
))]
fn write_public_build_stamp(path: &Path, data: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    struct TempFileGuard {
        path: Option<PathBuf>,
    }

    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            if let Some(tmp) = self.path.take() {
                let _ = fs::remove_file(tmp);
            }
        }
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut created = None;
    for _ in 0..16 {
        let mut rnd = [0u8; 8];
        fill_os_random(&mut rnd)?;
        let candidate = parent.join(format!(".build.id-{:016x}", u64::from_ne_bytes(rnd)));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&candidate)
        {
            Ok(file) => {
                created = Some((file, candidate));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    let Some((mut file, tmp_path)) = created else {
        return Err("could not allocate temporary build stamp file".to_string());
    };
    let mut guard = TempFileGuard {
        path: Some(tmp_path.clone()),
    };
    file.write_all(data).map_err(|e| e.to_string())?;
    file.set_permissions(fs::Permissions::from_mode(0o644))
        .map_err(|e| e.to_string())?;
    drop(file);
    fs::rename(&tmp_path, path).map_err(|e| e.to_string())?;
    guard.path = None;
    Ok(())
}

pub fn write_running_binary_stamp(build_id: &str) -> Result<(), String> {
    let id = build_id.trim();
    if id.is_empty() || id == "unset" {
        return Err("tunnel service was built without a build id; rebuild hiddify-core so its Makefile embeds one".to_string());
    }
    let stamp = build_stamp_path();
    if let Some(parent) = stamp.parent() {
        prepare_service_directory(parent, "run")?;
    }
    write_build_stamp(&stamp, format!("{id}\n").as_bytes())
}

pub fn read_binary_stamp() -> Result<String, String> {
    let raw = fs::read_to_string(build_stamp_path()).map_err(|e| e.to_string())?;
    let id = raw.trim();
    if id.is_empty() || id == "unset" {
        return Err("invalid tunnel build stamp".to_string());
    }
    Ok(id.to_string())
}

pub fn same_build(expected: &str) -> Result<bool, String> {
    let want = read_binary_stamp()?;
    let exp = expected.trim();
    if exp.is_empty() || exp == "unset" {
        return Err("app build id is unset".to_string());
    }
    Ok(exp == want)
}

#[cfg(unix)]
fn fill_os_random(buf: &mut [u8]) -> Result<(), String> {
    use std::io::Read;
    let mut f = fs::File::open("/dev/urandom").map_err(|e| e.to_string())?;
    f.read_exact(buf).map_err(|e| e.to_string())
}

#[cfg(target_os = "windows")]
fn fill_os_random(buf: &mut [u8]) -> Result<(), String> {
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut core::ffi::c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    let status = unsafe {
        BCryptGenRandom(
            core::ptr::null_mut(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err(format!("BCryptGenRandom failed: 0x{status:08x}"));
    }
    Ok(())
}

#[cfg(unix)]
fn restrict_secret_file(path: &Path, owner: &str) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    if owner.is_empty() {
        return Ok(());
    }
    let uid = lookup_unix_uid(owner)?;
    extern "C" {
        fn chown(path: *const core::ffi::c_char, owner: u32, group: u32) -> i32;
    }
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    let rc = unsafe { chown(c_path.as_ptr(), uid, u32::MAX) };
    if rc != 0 {
        return Err(format!(
            "chown {} to uid {}: {}",
            path.display(),
            uid,
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn lookup_unix_uid(owner: &str) -> Result<u32, String> {
    if let Ok(uid) = owner.parse::<u32>() {
        return Ok(uid);
    }
    if let Ok(out) = std::process::Command::new("id").args(["-u", owner]).output() {
        if out.status.success() {
            if let Ok(uid) = String::from_utf8_lossy(&out.stdout).trim().parse::<u32>() {
                return Ok(uid);
            }
        }
    }
    if let Ok(passwd) = fs::read_to_string("/etc/passwd") {
        for line in passwd.lines() {
            let mut parts = line.split(':');
            if parts.next() == Some(owner) {
                let _ = parts.next();
                if let Some(uid_str) = parts.next() {
                    if let Ok(uid) = uid_str.parse::<u32>() {
                        return Ok(uid);
                    }
                }
            }
        }
    }
    Err(format!("tunnel service owner {owner:?}: user not found"))
}

#[cfg(target_os = "windows")]
fn restrict_secret_file(path: &Path, owner: &str) -> Result<(), String> {
    use core::ffi::c_void;
    use core::ptr;
    use std::os::windows::ffi::OsStrExt;

    const WIN_LOCAL_SYSTEM_SID: u32 = 22;
    const WIN_BUILTIN_ADMINISTRATORS_SID: u32 = 26;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_ALL: u32 = 0x1000_0000;
    const SET_ACCESS: i32 = 2;
    const NO_INHERITANCE: u32 = 0;
    const TRUSTEE_IS_SID: i32 = 0;
    const TRUSTEE_IS_NAME: i32 = 1;
    const TRUSTEE_IS_UNKNOWN: i32 = 0;
    const SE_FILE_OBJECT: i32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

    #[repr(C)]
    struct TrusteeW {
        multiple_trustee: *mut TrusteeW,
        multiple_trustee_operation: i32,
        trustee_form: i32,
        trustee_type: i32,
        ptstr_name: *mut u16,
    }

    #[repr(C)]
    struct ExplicitAccessW {
        grf_access_permissions: u32,
        grf_access_mode: i32,
        grf_inheritance: u32,
        trustee: TrusteeW,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn CreateWellKnownSid(
            well_known_sid_type: u32,
            domain_sid: *mut c_void,
            sid: *mut c_void,
            cb_sid: *mut u32,
        ) -> i32;
        fn SetEntriesInAclW(
            count: u32,
            list: *const ExplicitAccessW,
            old_acl: *mut c_void,
            new_acl: *mut *mut c_void,
        ) -> u32;
        fn SetNamedSecurityInfoW(
            object_name: *mut u16,
            object_type: i32,
            security_info: u32,
            owner: *mut c_void,
            group: *mut c_void,
            dacl: *mut c_void,
            sacl: *mut c_void,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
    }

    if owner.is_empty() {
        return Ok(());
    }

    let mut sys_sid = [0u8; 68];
    let mut sys_len = sys_sid.len() as u32;
    if unsafe { CreateWellKnownSid(WIN_LOCAL_SYSTEM_SID, ptr::null_mut(), sys_sid.as_mut_ptr() as *mut c_void, &mut sys_len) } == 0 {
        return Err("resolve SYSTEM sid failed".to_string());
    }
    let mut adm_sid = [0u8; 68];
    let mut adm_len = adm_sid.len() as u32;
    if unsafe { CreateWellKnownSid(WIN_BUILTIN_ADMINISTRATORS_SID, ptr::null_mut(), adm_sid.as_mut_ptr() as *mut c_void, &mut adm_len) } == 0 {
        return Err("resolve Administrators sid failed".to_string());
    }

    let mut owner_w: Vec<u16> = owner.encode_utf16().chain(core::iter::once(0)).collect();
    let entries = [
        ExplicitAccessW {
            grf_access_permissions: GENERIC_READ,
            grf_access_mode: SET_ACCESS,
            grf_inheritance: NO_INHERITANCE,
            trustee: TrusteeW {
                multiple_trustee: ptr::null_mut(),
                multiple_trustee_operation: 0,
                trustee_form: TRUSTEE_IS_NAME,
                trustee_type: TRUSTEE_IS_UNKNOWN,
                ptstr_name: owner_w.as_mut_ptr(),
            },
        },
        ExplicitAccessW {
            grf_access_permissions: GENERIC_ALL,
            grf_access_mode: SET_ACCESS,
            grf_inheritance: NO_INHERITANCE,
            trustee: TrusteeW {
                multiple_trustee: ptr::null_mut(),
                multiple_trustee_operation: 0,
                trustee_form: TRUSTEE_IS_SID,
                trustee_type: TRUSTEE_IS_UNKNOWN,
                ptstr_name: sys_sid.as_mut_ptr() as *mut u16,
            },
        },
        ExplicitAccessW {
            grf_access_permissions: GENERIC_ALL,
            grf_access_mode: SET_ACCESS,
            grf_inheritance: NO_INHERITANCE,
            trustee: TrusteeW {
                multiple_trustee: ptr::null_mut(),
                multiple_trustee_operation: 0,
                trustee_form: TRUSTEE_IS_SID,
                trustee_type: TRUSTEE_IS_UNKNOWN,
                ptstr_name: adm_sid.as_mut_ptr() as *mut u16,
            },
        },
    ];

    let mut acl: *mut c_void = ptr::null_mut();
    let rc = unsafe { SetEntriesInAclW(entries.len() as u32, entries.as_ptr(), ptr::null_mut(), &mut acl) };
    if rc != 0 {
        return Err(format!("SetEntriesInAclW failed for {owner}: code {rc}"));
    }

    let mut path_w: Vec<u16> = path.as_os_str().encode_wide().chain(core::iter::once(0)).collect();
    let set_rc = unsafe {
        SetNamedSecurityInfoW(
            path_w.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            acl,
            ptr::null_mut(),
        )
    };
    unsafe {
        if !acl.is_null() {
            let _ = LocalFree(acl);
        }
    }
    if set_rc != 0 {
        return Err(format!("SetNamedSecurityInfoW failed for {owner}: code {set_rc}"));
    }
    Ok(())
}

#[cfg(not(any(unix, target_os = "windows")))]
fn restrict_secret_file(_path: &Path, _owner: &str) -> Result<(), String> {
    Ok(())
}

#[cfg(all(
    test,
    any(
        all(target_os = "linux", not(target_os = "android")),
        target_vendor = "apple"
    )
))]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn current_euid() -> u32 {
        extern "C" {
            fn geteuid() -> u32;
        }
        unsafe { geteuid() }
    }

    fn mode_of(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn test_prepare_control_directory_upgrades_0700_and_preserves_children() {
        let base = env::temp_dir().join(format!("hiddify-svc-dir-ok-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("service");
        let child = dir.join("base");
        fs::create_dir_all(&child).unwrap();
        fs::set_permissions(&child, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        let uid = current_euid();
        prepare_control_directory(&dir, uid).unwrap();
        assert_eq!(mode_of(&dir), 0o711);
        prepare_control_directory(&dir, uid).unwrap();
        assert_eq!(mode_of(&dir), 0o711);
        assert_eq!(mode_of(&child), 0o700);

        let fresh = base.join("fresh");
        prepare_control_directory(&fresh, uid).unwrap();
        assert_eq!(mode_of(&fresh), 0o711);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_prepare_control_directory_rejects_unsafe_paths() {
        let base = env::temp_dir().join(format!("hiddify-svc-dir-bad-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("real");
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let uid = current_euid();

        let link = base.join("link");
        symlink(&dir, &link).unwrap();
        assert!(prepare_control_directory(&link, uid).is_err());

        let file = base.join("file");
        fs::write(&file, b"x").unwrap();
        assert!(prepare_control_directory(&file, uid).is_err());

        assert!(prepare_control_directory(&dir, uid.wrapping_add(1)).is_err());
        assert_eq!(mode_of(&dir), 0o700);

        fs::set_permissions(&dir, fs::Permissions::from_mode(0o770)).unwrap();
        assert!(prepare_control_directory(&dir, uid).is_err());
        assert_eq!(mode_of(&dir), 0o770);

        fs::set_permissions(&dir, fs::Permissions::from_mode(0o702)).unwrap();
        assert!(prepare_control_directory(&dir, uid).is_err());
        assert_eq!(mode_of(&dir), 0o702);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_configured_service_directory_keeps_its_mode() {
        let dir = env::temp_dir().join(format!("hiddify-svc-dir-custom-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        prepare_service_directory(&dir, "install").unwrap();
        assert_eq!(mode_of(&dir), 0o700);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_write_public_build_stamp_replaces_symlink_atomically() {
        let base = env::temp_dir().join(format!("hiddify-stamp-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let target = base.join("private");
        fs::write(&target, b"private").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();

        let stamp = base.join("build.id");
        symlink(&target, &stamp).unwrap();
        write_public_build_stamp(&stamp, b"new\n").unwrap();

        assert_eq!(fs::read(&target).unwrap(), b"private");
        assert_eq!(mode_of(&target), 0o600);
        assert_eq!(fs::read(&stamp).unwrap(), b"new\n");
        assert_eq!(mode_of(&stamp), 0o644);
        assert!(!fs::symlink_metadata(&stamp).unwrap().file_type().is_symlink());

        let _ = fs::remove_dir_all(&base);
    }
}
