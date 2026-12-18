//! Host network preparation/restoration for Linux router mode (`router_host_linux.go`),
//! leftover system-proxy restoration on macOS (`system_proxy_restore_darwin.go`), and
//! cross-platform host network interface probing (`GetLANIP`, `hostHasIPv4`, diagnostics).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
#[cfg(all(target_os = "linux", not(target_os = "android")))]
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostLogEntry {
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouterHostPrepareResult {
    pub logs: Vec<HostLogEntry>,
    pub saved: BTreeMap<String, String>,
}

#[cfg(all(target_os = "linux", not(target_os = "android")))]
fn global_router_saved() -> &'static Mutex<BTreeMap<String, String>> {
    static SAVED: OnceLock<Mutex<BTreeMap<String, String>>> = OnceLock::new();
    SAVED.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Prepares a Linux host for router mode: best-effort loads `nfnetlink_queue`/`nft_queue`,
/// enables IPv4 forwarding, upgrades IPv6 `accept_ra` from `1` to `2` while forwarding was off,
/// and enables IPv6 forwarding. No-op on non-Linux or Android targets.
pub fn prepare_router_host() -> RouterHostPrepareResult {
    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    {
        let mut guard = global_router_saved()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let logs = prepare_router_host_at(Path::new("/proc"), true, &mut guard);
        RouterHostPrepareResult {
            logs,
            saved: guard.clone(),
        }
    }
    #[cfg(not(all(target_os = "linux", not(target_os = "android"))))]
    {
        RouterHostPrepareResult::default()
    }
}

/// Restores kernel sysctl settings previously changed by `prepare_router_host`,
/// reverting forwarding before `accept_ra`. Accepts an optional `saved_override` map
/// for out-of-process (`!cgo`) callers that cannot share in-process memory.
pub fn restore_router_host(saved_override: Option<BTreeMap<String, String>>) {
    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    {
        let mut guard = global_router_saved()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(mut external) = saved_override.filter(|m| !m.is_empty()) {
            restore_router_host_at(Path::new("/proc"), &mut external);
            guard.clear();
        } else {
            restore_router_host_at(Path::new("/proc"), &mut guard);
        }
    }
    #[cfg(not(all(target_os = "linux", not(target_os = "android"))))]
    {
        let _ = saved_override;
    }
}

/// Platform-independent implementation of Linux router-host preparation against `proc_root`.
pub fn prepare_router_host_at(
    proc_root: &Path,
    run_modprobe: bool,
    saved: &mut BTreeMap<String, String>,
) -> Vec<HostLogEntry> {
    if run_modprobe {
        for module in ["nfnetlink_queue", "nft_queue"] {
            // Best effort: built in, already loaded, or no modprobe (container).
            let _ = std::process::Command::new("modprobe")
                .args(["-q", module])
                .status();
        }
    }

    let mut logs = Vec::new();
    let ipv4_fwd = proc_root.join("sys/net/ipv4/ip_forward");
    set_sysctl(&ipv4_fwd, "1", saved, &mut logs);

    let ipv6_root = proc_root.join("sys/net/ipv6");
    if !ipv6_root.exists() {
        return logs;
    }

    let ipv6_all_fwd = ipv6_root.join("conf/all/forwarding");
    if read_sysctl(&ipv6_all_fwd) != "1" {
        let conf_dir = ipv6_root.join("conf");
        if let Ok(entries) = fs::read_dir(&conf_dir) {
            let mut accept_ra_paths: Vec<PathBuf> = entries
                .filter_map(|e| e.ok())
                .map(|e| e.path().join("accept_ra"))
                .filter(|p| p.is_file())
                .collect();
            accept_ra_paths.sort();
            for path in accept_ra_paths {
                if read_sysctl(&path) == "1" {
                    set_sysctl(&path, "2", saved, &mut logs);
                }
            }
        }
    }
    set_sysctl(&ipv6_all_fwd, "1", saved, &mut logs);
    logs
}

/// Restores sysctl settings against `proc_root`: forwarding first, then remaining keys.
pub fn restore_router_host_at(proc_root: &Path, saved: &mut BTreeMap<String, String>) {
    let priority_paths = [
        proc_root
            .join("sys/net/ipv6/conf/all/forwarding")
            .to_string_lossy()
            .into_owned(),
        proc_root
            .join("sys/net/ipv4/ip_forward")
            .to_string_lossy()
            .into_owned(),
    ];
    for path in priority_paths {
        if let Some(value) = saved.remove(&path) {
            let _ = write_sysctl(Path::new(&path), &value);
        }
    }
    for (path, value) in saved.iter() {
        let _ = write_sysctl(Path::new(path), value);
    }
    saved.clear();
}

fn set_sysctl(
    path: &Path,
    value: &str,
    saved: &mut BTreeMap<String, String>,
    logs: &mut Vec<HostLogEntry>,
) {
    let old = read_sysctl(path);
    if old.is_empty() || old == value {
        return;
    }
    let path_str = path.to_string_lossy().into_owned();
    if let Err(err) = write_sysctl(path, value) {
        logs.push(HostLogEntry {
            level: "warning".to_string(),
            message: format!("router mode: could not set {path_str} to {value}: {err}"),
        });
        return;
    }
    saved.entry(path_str.clone()).or_insert_with(|| old.clone());
    logs.push(HostLogEntry {
        level: "info".to_string(),
        message: format!("router mode: set {path_str} to {value} (was {old})"),
    });
}

fn read_sysctl(path: &Path) -> String {
    fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn write_sysctl(path: &Path, value: &str) -> std::io::Result<()> {
    fs::write(path, value.as_bytes())
}

// ============================================================================
// macOS leftover system-proxy restoration (`system_proxy_restore_darwin.go`)
// ============================================================================

/// Splits `host:port` matching Go's `net.SplitHostPort` behavior (supports IPv4,
/// bracketed IPv6 `[::1]:port`, and hostnames).
pub fn split_host_port(address: &str) -> Result<(String, String), String> {
    if address.is_empty() {
        return Err("missing port in address".to_string());
    }
    let Some(colon) = address.rfind(':') else {
        return Err(format!("address {address}: missing port in address"));
    };
    let (host, port) = if address.starts_with('[') {
        let Some(end) = address.find(']') else {
            return Err(format!("address {address}: missing ']' in address"));
        };
        if end + 1 != colon {
            if end + 1 == address.len() {
                return Err(format!("address {address}: missing port in address"));
            }
            return Err(format!("address {address}: unexpected bracket in address"));
        }
        let h = &address[1..end];
        let p = &address[colon + 1..];
        if h.contains('[') || h.contains(']') || p.contains('[') || p.contains(']') || p.contains(':') {
            return Err(format!("address {address}: invalid host:port"));
        }
        (h, p)
    } else {
        let h = &address[..colon];
        let p = &address[colon + 1..];
        if h.contains(':') {
            return Err(format!("address {address}: too many colons in address"));
        }
        if h.contains('[') || h.contains(']') || p.contains('[') || p.contains(']') {
            return Err(format!("address {address}: unexpected bracket in address"));
        }
        (h, p)
    };
    Ok((host.to_string(), port.to_string()))
}

/// Parses `networksetup -listallnetworkservices` output, skipping the header line,
/// empty lines, and `*`-prefixed disabled services.
pub fn parse_network_services(output: &str) -> Vec<&str> {
    output
        .trim()
        .split('\n')
        .enumerate()
        .filter_map(|(i, service)| {
            if i == 0 || service.is_empty() || service.starts_with('*') {
                None
            } else {
                Some(service)
            }
        })
        .collect()
}

/// Checks whether `networksetup -get<kind>` output reports an enabled proxy pointing
/// at `(host, port)`.
pub fn proxy_points_at(info: &str, host: &str, port: &str) -> bool {
    let mut enabled = "";
    let mut server = "";
    let mut parsed_port = "";
    for line in info.split('\n') {
        if let Some((key, value)) = line.split_once(':') {
            match key.trim() {
                "Enabled" => enabled = value.trim(),
                "Server" => server = value.trim(),
                "Port" => parsed_port = value.trim(),
                _ => {}
            }
        }
    }
    enabled == "Yes" && server == host && parsed_port == port
}

/// Turns on macOS network service proxies (`webproxy`, `securewebproxy`, and
/// `socksfirewallproxy` when `support_socks` is true) pointing at `address`.
pub fn enable_system_proxy_darwin(address: &str, support_socks: bool) -> Result<(), String> {
    let (host, port) = split_host_port(address)?;
    #[cfg(target_os = "macos")]
    {
        use std::process::Command;

        let list_out = Command::new("networksetup")
            .arg("-listallnetworkservices")
            .output()
            .map_err(|e| format!("networksetup -listallnetworkservices: {e}"))?;
        if !list_out.status.success() {
            return Err(format!(
                "networksetup -listallnetworkservices failed with {}",
                list_out.status
            ));
        }
        let stdout = String::from_utf8_lossy(&list_out.stdout);
        let kinds: &[&str] = if support_socks {
            &["webproxy", "securewebproxy", "socksfirewallproxy"]
        } else {
            &["webproxy", "securewebproxy"]
        };
        for service in parse_network_services(&stdout) {
            for &kind in kinds {
                let set_arg = format!("-set{kind}");
                let status = Command::new("networksetup")
                    .args([set_arg.as_str(), service, &host, &port])
                    .status()
                    .map_err(|e| format!("networksetup {set_arg} {service}: {e}"))?;
                if !status.success() {
                    return Err(format!(
                        "networksetup {set_arg} {service} failed with {status}"
                    ));
                }
                let state_arg = format!("-set{kind}state");
                let status = Command::new("networksetup")
                    .args([state_arg.as_str(), service, "on"])
                    .status()
                    .map_err(|e| format!("networksetup {state_arg} {service} on: {e}"))?;
                if !status.success() {
                    return Err(format!(
                        "networksetup {state_arg} {service} on failed with {status}"
                    ));
                }
            }
            if !support_socks {
                let _ = Command::new("networksetup")
                    .args(["-setsocksfirewallproxystate", service, "off"])
                    .status();
            }
        }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (host, port, support_socks);
        Ok(())
    }
}

/// Turns off every macOS network service proxy (`webproxy`, `securewebproxy`,
/// `socksfirewallproxy`) that still points at `address`. No-op on non-macOS.
pub fn restore_system_proxy_darwin(address: &str) -> Result<(), String> {
    let (host, port) = split_host_port(address)?;
    #[cfg(target_os = "macos")]
    {
        use std::process::Command;

        let list_out = Command::new("networksetup")
            .arg("-listallnetworkservices")
            .output()
            .map_err(|e| format!("networksetup -listallnetworkservices: {e}"))?;
        if !list_out.status.success() {
            return Err(format!(
                "networksetup -listallnetworkservices failed with {}",
                list_out.status
            ));
        }
        let stdout = String::from_utf8_lossy(&list_out.stdout);
        for service in parse_network_services(&stdout) {
            for kind in ["webproxy", "securewebproxy", "socksfirewallproxy"] {
                let get_arg = format!("-get{kind}");
                let Ok(out) = Command::new("networksetup")
                    .args([get_arg.as_str(), service])
                    .output()
                else {
                    continue;
                };
                if !out.status.success() {
                    continue;
                }
                let text = String::from_utf8_lossy(&out.stdout);
                if !proxy_points_at(&text, &host, &port) {
                    continue;
                }
                let set_arg = format!("-set{kind}state");
                let status = Command::new("networksetup")
                    .args([set_arg.as_str(), service, "off"])
                    .status()
                    .map_err(|e| format!("networksetup {set_arg} {service} off: {e}"))?;
                if !status.success() {
                    return Err(format!(
                        "networksetup {set_arg} {service} off failed with {status}"
                    ));
                }
            }
        }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (host, port);
        Ok(())
    }
}

// ============================================================================
// Unified cross-platform leftover system-proxy restoration
// (`system_proxy_restore_darwin.go` + `system_proxy_restore_settings.go`
//  + `system_proxy_restore_other.go`)
// ============================================================================

/// Validates a `host:port` system-proxy address (matching `M.ParseSocksaddr(addr).IsValid()`
/// and `net.SplitHostPort`), returning `(host, port)`.
pub fn validate_proxy_address(address: &str) -> Result<(String, u16), String> {
    let (host, port_str) = split_host_port(address)?;
    if host.is_empty() {
        return Err("invalid address".to_string());
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| "invalid address".to_string())?;
    if port == 0 {
        return Err("invalid address".to_string());
    }
    Ok((host, port))
}

/// Parses `Uid:` (first real UID) and `PPid:` from Linux `/proc/<pid>/status`.
pub fn parse_proc_status_uid_ppid(content: &str) -> (String, u32) {
    let mut uid = String::new();
    let mut ppid = 0u32;
    for line in content.lines() {
        if let Some(val) = line.strip_prefix("Uid:") {
            if let Some(first) = val.split_whitespace().next() {
                uid = first.to_string();
            }
        } else if let Some(val) = line.strip_prefix("PPid:") {
            if let Ok(parsed) = val.trim().parse::<u32>() {
                ppid = parsed;
            }
        }
    }
    (uid, ppid)
}

/// Parses `DBUS_SESSION_BUS_ADDRESS` from NUL-delimited `/proc/<pid>/environ`.
pub fn parse_proc_environ_dbus(content: &[u8]) -> Option<String> {
    for entry in content.split(|&b| b == 0) {
        let Ok(var) = std::str::from_utf8(entry) else {
            continue;
        };
        if let Some(bus) = var.strip_prefix("DBUS_SESSION_BUS_ADDRESS=") {
            if !bus.is_empty() && !bus.contains('\'') && !bus.contains('\n') {
                return Some(bus.to_string());
            }
        }
    }
    None
}

/// Looks up `(username, uid)` from `/etc/passwd` content by username or numeric UID.
pub fn parse_passwd_entry(passwd: &str, by_name: Option<&str>, by_uid: Option<&str>) -> Option<(String, String)> {
    for line in passwd.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(':');
        let Some(name) = fields.next() else { continue };
        let Some(_pw) = fields.next() else { continue };
        let Some(uid) = fields.next() else { continue };
        if let Some(target_name) = by_name {
            if name == target_name {
                return Some((name.to_string(), uid.to_string()));
            }
        }
        if let Some(target_uid) = by_uid {
            if uid == target_uid {
                return Some((name.to_string(), uid.to_string()));
            }
        }
    }
    None
}

/// Builds the ordered command list for enabling GNOME/KDE system proxies on Linux.
pub fn build_linux_proxy_enable_plan(
    host: &str,
    port: u16,
    support_socks: bool,
    has_gsettings: bool,
    kwriteconfig_cmd: Option<&str>,
) -> Result<Vec<(String, Vec<String>)>, String> {
    let mut cmds = Vec::new();
    let port_str = port.to_string();
    let host_port = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    if has_gsettings {
        cmds.push((
            "gsettings".to_string(),
            vec![
                "set".to_string(),
                "org.gnome.system.proxy.http".to_string(),
                "enabled".to_string(),
                "true".to_string(),
            ],
        ));
        let gnome_types: &[&str] = if support_socks {
            &["ftp", "http", "https", "socks"]
        } else {
            &["http", "https"]
        };
        for &ptype in gnome_types {
            cmds.push((
                "gsettings".to_string(),
                vec![
                    "set".to_string(),
                    format!("org.gnome.system.proxy.{ptype}"),
                    "host".to_string(),
                    host.to_string(),
                ],
            ));
            cmds.push((
                "gsettings".to_string(),
                vec![
                    "set".to_string(),
                    format!("org.gnome.system.proxy.{ptype}"),
                    "port".to_string(),
                    port_str.clone(),
                ],
            ));
        }
        cmds.push((
            "gsettings".to_string(),
            vec![
                "set".to_string(),
                "org.gnome.system.proxy".to_string(),
                "use-same-proxy".to_string(),
                if support_socks { "true" } else { "false" }.to_string(),
            ],
        ));
        cmds.push((
            "gsettings".to_string(),
            vec![
                "set".to_string(),
                "org.gnome.system.proxy".to_string(),
                "mode".to_string(),
                "manual".to_string(),
            ],
        ));
    }
    if let Some(kcmd) = kwriteconfig_cmd {
        cmds.push((
            kcmd.to_string(),
            vec![
                "--file".to_string(),
                "kioslaverc".to_string(),
                "--group".to_string(),
                "Proxy Settings".to_string(),
                "--key".to_string(),
                "ProxyType".to_string(),
                "1".to_string(),
            ],
        ));
        let kde_types: &[&str] = if support_socks {
            &["ftp", "http", "https", "socks"]
        } else {
            &["http", "https"]
        };
        for &ptype in kde_types {
            let url = if ptype == "socks" {
                format!("socks://{host_port}")
            } else {
                format!("http://{host_port}")
            };
            cmds.push((
                kcmd.to_string(),
                vec![
                    "--file".to_string(),
                    "kioslaverc".to_string(),
                    "--group".to_string(),
                    "Proxy Settings".to_string(),
                    "--key".to_string(),
                    format!("{ptype}Proxy"),
                    url,
                ],
            ));
        }
        cmds.push((
            kcmd.to_string(),
            vec![
                "--file".to_string(),
                "kioslaverc".to_string(),
                "--group".to_string(),
                "Proxy Settings".to_string(),
                "--key".to_string(),
                "Authmode".to_string(),
                "0".to_string(),
            ],
        ));
        cmds.push((
            "dbus-send".to_string(),
            vec![
                "--type=signal".to_string(),
                "/KIO/Scheduler".to_string(),
                "org.kde.KIO.Scheduler.reparseSlaveConfiguration".to_string(),
                "string:''".to_string(),
            ],
        ));
    }
    if cmds.is_empty() {
        return Err("unsupported desktop environment".to_string());
    }
    Ok(cmds)
}

/// Builds the ordered command list for disabling GNOME/KDE system proxies on Linux,
/// matching `sing-box/common/settings/proxy_linux.go:Disable`.
pub fn build_linux_proxy_disable_plan(
    has_gsettings: bool,
    kwriteconfig_cmd: Option<&str>,
) -> Result<Vec<(String, Vec<String>)>, String> {
    let mut cmds = Vec::new();
    if has_gsettings {
        cmds.push((
            "gsettings".to_string(),
            vec![
                "set".to_string(),
                "org.gnome.system.proxy".to_string(),
                "mode".to_string(),
                "none".to_string(),
            ],
        ));
    }
    if let Some(kcmd) = kwriteconfig_cmd {
        cmds.push((
            kcmd.to_string(),
            vec![
                "--file".to_string(),
                "kioslaverc".to_string(),
                "--group".to_string(),
                "Proxy Settings".to_string(),
                "--key".to_string(),
                "ProxyType".to_string(),
                "0".to_string(),
            ],
        ));
        cmds.push((
            "dbus-send".to_string(),
            vec![
                "--type=signal".to_string(),
                "/KIO/Scheduler".to_string(),
                "org.kde.KIO.Scheduler.reparseSlaveConfiguration".to_string(),
                "string:''".to_string(),
            ],
        ));
    }
    if cmds.is_empty() {
        return Err("unsupported desktop environment".to_string());
    }
    Ok(cmds)
}

#[cfg(target_os = "windows")]
fn restore_system_proxy_windows() -> Result<(), String> {
    use core::ffi::c_void;
    use core::mem::size_of;
    use core::ptr::null_mut;

    type HModule = *mut c_void;
    type FarProc = *mut c_void;
    type Bool = i32;
    type Dword = u32;

    const INTERNET_OPTION_PER_CONNECTION_OPTION: Dword = 75;
    const INTERNET_OPTION_SETTINGS_CHANGED: Dword = 39;
    const INTERNET_OPTION_REFRESH: Dword = 37;
    const INTERNET_OPTION_PROXY_SETTINGS_CHANGED: Dword = 95;
    const INTERNET_PER_CONN_FLAGS: Dword = 1;
    const PROXY_TYPE_DIRECT: u64 = 1;
    const PROXY_TYPE_AUTO_DETECT: u64 = 8;

    #[repr(C)]
    struct InternetPerConnOption {
        dw_option: u32,
        value: u64,
    }

    #[repr(C)]
    struct InternetPerConnOptionList {
        dw_size: u32,
        psz_connection: *mut u16,
        dw_option_count: u32,
        dw_option_error: u32,
        p_options: *mut InternetPerConnOption,
    }

    type InternetSetOptionWFn = unsafe extern "system" fn(
        *mut c_void,
        Dword,
        *mut c_void,
        Dword,
    ) -> Bool;

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryA(name: *const u8) -> HModule;
        fn GetProcAddress(module: HModule, proc_name: *const u8) -> FarProc;
        fn GetLastError() -> Dword;
    }

    unsafe {
        let wininet = LoadLibraryA(b"wininet.dll\0".as_ptr());
        if wininet.is_null() {
            return Err(format!("LoadLibraryA(wininet.dll) failed: {}", GetLastError()));
        }
        let sym = GetProcAddress(wininet, b"InternetSetOptionW\0".as_ptr());
        if sym.is_null() {
            return Err(format!("GetProcAddress(InternetSetOptionW) failed: {}", GetLastError()));
        }
        let set_opt: InternetSetOptionWFn = core::mem::transmute(sym);

        let mut opt = InternetPerConnOption {
            dw_option: INTERNET_PER_CONN_FLAGS,
            value: PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_DETECT,
        };
        let mut list = InternetPerConnOptionList {
            dw_size: size_of::<InternetPerConnOptionList>() as u32,
            psz_connection: null_mut(),
            dw_option_count: 1,
            dw_option_error: 0,
            p_options: &mut opt as *mut InternetPerConnOption,
        };

        if set_opt(
            null_mut(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            &mut list as *mut InternetPerConnOptionList as *mut c_void,
            list.dw_size,
        ) != 1
        {
            return Err(format!("InternetSetOption(PerConnectionOption): {}", GetLastError()));
        }
        if set_opt(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null_mut(), 0) != 1 {
            return Err(format!("InternetSetOption(SettingsChanged): {}", GetLastError()));
        }
        if set_opt(null_mut(), INTERNET_OPTION_PROXY_SETTINGS_CHANGED, null_mut(), 0) != 1 {
            return Err(format!("InternetSetOption(ProxySettingsChanged): {}", GetLastError()));
        }
        if set_opt(null_mut(), INTERNET_OPTION_REFRESH, null_mut(), 0) != 1 {
            return Err(format!("InternetSetOption(Refresh): {}", GetLastError()));
        }
        Ok(())
    }
}

#[cfg(target_os = "windows")]
fn enable_system_proxy_windows(host: &str, port: u16) -> Result<(), String> {
    use core::ffi::c_void;
    use core::mem::size_of;
    use core::ptr::null_mut;

    type HModule = *mut c_void;
    type FarProc = *mut c_void;
    type Bool = i32;
    type Dword = u32;

    const INTERNET_OPTION_PER_CONNECTION_OPTION: Dword = 75;
    const INTERNET_OPTION_SETTINGS_CHANGED: Dword = 39;
    const INTERNET_OPTION_REFRESH: Dword = 37;
    const INTERNET_OPTION_PROXY_SETTINGS_CHANGED: Dword = 95;
    const INTERNET_PER_CONN_FLAGS: Dword = 1;
    const INTERNET_PER_CONN_PROXY_SERVER: Dword = 2;
    const PROXY_TYPE_DIRECT: u32 = 1;
    const PROXY_TYPE_PROXY: u32 = 2;

    #[repr(C)]
    struct InternetPerConnOption {
        dw_option: u32,
        value: u64,
    }

    #[repr(C)]
    struct InternetPerConnOptionList {
        dw_size: u32,
        psz_connection: *mut u16,
        dw_option_count: u32,
        dw_option_error: u32,
        p_options: *mut InternetPerConnOption,
    }

    type InternetSetOptionWFn =
        unsafe extern "system" fn(*mut c_void, Dword, *mut c_void, Dword) -> Bool;

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryA(name: *const u8) -> HModule;
        fn GetProcAddress(module: HModule, proc_name: *const u8) -> FarProc;
        fn GetLastError() -> Dword;
    }

    let host_port = if host.contains(':') && !host.starts_with('[') {
        format!("http://[{host}]:{port}")
    } else {
        format!("http://{host}:{port}")
    };
    let proxy_w: Vec<u16> = host_port.encode_utf16().chain(core::iter::once(0)).collect();

    unsafe {
        let wininet = LoadLibraryA(b"wininet.dll\0".as_ptr());
        if wininet.is_null() {
            return Err(format!("LoadLibraryA(wininet.dll) failed: {}", GetLastError()));
        }
        let sym = GetProcAddress(wininet, b"InternetSetOptionW\0".as_ptr());
        if sym.is_null() {
            return Err(format!(
                "GetProcAddress(InternetSetOptionW) failed: {}",
                GetLastError()
            ));
        }
        let set_opt: InternetSetOptionWFn = core::mem::transmute(sym);

        let mut flags_opt = InternetPerConnOption {
            dw_option: INTERNET_PER_CONN_FLAGS,
            value: 0,
        };
        let mut proxy_opt = InternetPerConnOption {
            dw_option: INTERNET_PER_CONN_PROXY_SERVER,
            value: 0,
        };
        *(&mut flags_opt.value as *mut u64 as *mut u32) = PROXY_TYPE_PROXY | PROXY_TYPE_DIRECT;
        *(&mut proxy_opt.value as *mut u64 as *mut usize) = proxy_w.as_ptr() as usize;

        let mut opts = [flags_opt, proxy_opt];
        let mut list = InternetPerConnOptionList {
            dw_size: size_of::<InternetPerConnOptionList>() as u32,
            psz_connection: null_mut(),
            dw_option_count: opts.len() as u32,
            dw_option_error: 0,
            p_options: opts.as_mut_ptr(),
        };

        if set_opt(
            null_mut(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            &mut list as *mut InternetPerConnOptionList as *mut c_void,
            list.dw_size,
        ) != 1
        {
            return Err(format!(
                "InternetSetOption(PerConnectionOption): {}",
                GetLastError()
            ));
        }
        if set_opt(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null_mut(), 0) != 1 {
            return Err(format!(
                "InternetSetOption(SettingsChanged): {}",
                GetLastError()
            ));
        }
        if set_opt(
            null_mut(),
            INTERNET_OPTION_PROXY_SETTINGS_CHANGED,
            null_mut(),
            0,
        ) != 1
        {
            return Err(format!(
                "InternetSetOption(ProxySettingsChanged): {}",
                GetLastError()
            ));
        }
        if set_opt(null_mut(), INTERNET_OPTION_REFRESH, null_mut(), 0) != 1 {
            return Err(format!("InternetSetOption(Refresh): {}", GetLastError()));
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn run_linux_proxy_plan(plan: Vec<(String, Vec<String>)>) -> Result<(), String> {
    use std::os::unix::net::UnixStream;
    use std::process::Command;

    extern "C" {
        fn getuid() -> u32;
        fn getppid() -> i32;
    }

    fn invoking_user() -> Option<(String, String)> {
        let passwd = fs::read_to_string("/etc/passwd").ok()?;
        if let Ok(name) = std::env::var("SUDO_USER") {
            if !name.is_empty() && name != "root" {
                if let Some(u) = parse_passwd_entry(&passwd, Some(&name), None) {
                    return Some(u);
                }
            }
        }
        if let Ok(uid) = std::env::var("PKEXEC_UID") {
            if !uid.is_empty() && uid != "0" {
                if let Some(u) = parse_passwd_entry(&passwd, None, Some(&uid)) {
                    return Some(u);
                }
            }
        }
        None
    }

    fn user_session_bus(uid_str: &str) -> String {
        let mut pid = unsafe { getppid() };
        for _ in 0..32 {
            if pid <= 1 {
                break;
            }
            let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
                break;
            };
            let (owner, parent) = parse_proc_status_uid_ppid(&status);
            if owner == uid_str {
                if let Ok(env_raw) = fs::read(format!("/proc/{pid}/environ")) {
                    if let Some(bus) = parse_proc_environ_dbus(&env_raw) {
                        return bus;
                    }
                }
            }
            pid = parent as i32;
        }
        if let Ok(entries) = fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(s) = name.to_str() else { continue };
                if !s.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                if let Ok(status) = fs::read_to_string(format!("/proc/{s}/status")) {
                    let (owner, _) = parse_proc_status_uid_ppid(&status);
                    if owner == uid_str {
                        if let Ok(env_raw) = fs::read(format!("/proc/{s}/environ")) {
                            if let Some(bus) = parse_proc_environ_dbus(&env_raw) {
                                return bus;
                            }
                        }
                    }
                }
            }
        }
        let sock_path = format!("/run/user/{uid_str}/bus");
        if UnixStream::connect(&sock_path).is_ok() {
            return format!("unix:path={sock_path}");
        }
        String::new()
    }

    fn shell_quote(arg: &str) -> String {
        if arg.contains(' ') && !arg.starts_with('\'') && !arg.starts_with('"') {
            format!("'{}'", arg.replace('\'', "'\\''"))
        } else {
            arg.to_string()
        }
    }

    let is_root = unsafe { getuid() == 0 };
    let desktop_user = if is_root { invoking_user() } else { None };

    for (cmd, args) in plan {
        let status = if !is_root {
            Command::new(&cmd)
                .args(&args)
                .status()
                .map_err(|e| format!("{cmd}: {e}"))?
        } else if let Some((ref username, ref uid_str)) = desktop_user {
            let quoted_args: Vec<String> = args.iter().map(|a| shell_quote(a)).collect();
            let mut full_cmd = format!("{cmd} {}", quoted_args.join(" "));
            let bus = user_session_bus(uid_str);
            if !bus.is_empty() {
                full_cmd = format!(
                    "env DBUS_SESSION_BUS_ADDRESS='{bus}' XDG_RUNTIME_DIR=/run/user/{uid_str} {full_cmd}"
                );
            }
            Command::new("su")
                .args(["-", username, "-c", &full_cmd])
                .status()
                .map_err(|e| format!("su - {username} -c {cmd}: {e}"))?
        } else {
            return Err("set system proxy: unable to set as root".to_string());
        };
        if !status.success() {
            return Err(format!("{cmd} failed with {status}"));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn look_path_exec(bin: &str) -> bool {
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&paths) {
        let candidate = dir.join(bin);
        if let Ok(meta) = fs::metadata(&candidate) {
            if meta.is_file() {
                use std::os::unix::fs::PermissionsExt;
                if meta.permissions().mode() & 0o111 != 0 {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn enable_system_proxy_linux(host: &str, port: u16, support_socks: bool) -> Result<(), String> {
    let has_gsettings = look_path_exec("gsettings");
    let kwriteconfig_cmd = ["kwriteconfig5", "kwriteconfig6"]
        .into_iter()
        .find(|cmd| look_path_exec(cmd));
    let plan =
        build_linux_proxy_enable_plan(host, port, support_socks, has_gsettings, kwriteconfig_cmd)?;
    run_linux_proxy_plan(plan)
}

#[cfg(target_os = "linux")]
fn restore_system_proxy_linux() -> Result<(), String> {
    let has_gsettings = look_path_exec("gsettings");
    let kwriteconfig_cmd = ["kwriteconfig5", "kwriteconfig6"]
        .into_iter()
        .find(|cmd| look_path_exec(cmd));
    let plan = build_linux_proxy_disable_plan(has_gsettings, kwriteconfig_cmd)?;
    run_linux_proxy_plan(plan)
}

/// Cross-platform system-proxy activation:
/// - macOS: configures `networksetup` (`webproxy`, `securewebproxy`, and `socksfirewallproxy` if `support_socks`)
/// - Windows: configures WinINet per-connection proxy flags and server URL
/// - Linux (desktop): configures GNOME (`gsettings`) and/or KDE (`kwriteconfig5`/`6`) proxies
/// - Mobile/other: returns unsupported error
pub fn enable_system_proxy(address: &str, support_socks: bool) -> Result<(), String> {
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    {
        let (host, port) = validate_proxy_address(address)?;
        #[cfg(target_os = "macos")]
        {
            let _ = (host, port);
            enable_system_proxy_darwin(address, support_socks)
        }
        #[cfg(target_os = "windows")]
        {
            let _ = support_socks;
            enable_system_proxy_windows(&host, port)
        }
        #[cfg(target_os = "linux")]
        {
            enable_system_proxy_linux(&host, port, support_socks)
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = (address, support_socks);
        Err(format!("system proxy not supported on {}", std::env::consts::OS))
    }
}

/// Cross-platform leftover system-proxy restoration:
/// - macOS: disables `networksetup` proxies still pointing at `address`
/// - Windows: clears WinINet per-connection proxy flags
/// - Linux (desktop): disables GNOME (`gsettings`) and/or KDE (`kwriteconfig5`/`6`) proxies
/// - Mobile/other: safe no-op
pub fn restore_system_proxy(address: &str) -> Result<(), String> {
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    {
        let _ = validate_proxy_address(address)?;
        #[cfg(target_os = "macos")]
        {
            restore_system_proxy_darwin(address)
        }
        #[cfg(target_os = "windows")]
        {
            restore_system_proxy_windows()
        }
        #[cfg(target_os = "linux")]
        {
            restore_system_proxy_linux()
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = address;
        Ok(())
    }
}

// ============================================================================
// Cross-platform host network interface probing
// (`v2/hcore/commands.go:GetLANIP`, `v2/config/ipv6_only.go:hostHasIPv4`,
//  and non-sensitive interface summary for `diagnostics_network.go`)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostInterface {
    pub name: String,
    pub is_up: bool,
    pub is_loopback: bool,
    pub is_point_to_point: bool,
    pub ipv4_addrs: Vec<Ipv4Addr>,
    pub ipv6_addrs: Vec<Ipv6Addr>,
}

/// Non-sensitive interface summary (names and address counts only, never raw IPs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostInterfaceSummary {
    pub name: String,
    pub up: bool,
    pub ipv4: usize,
    pub ipv6: usize,
}

fn is_vpn_or_tunnel_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("tun")
        || lower.contains("tap")
        || lower.contains("wintun")
        || lower.contains("utun")
        || lower.contains("vpn")
        || lower.contains("ppp")
}

fn is_rfc1918_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)
}

/// Matches Go's `tunIPv4Network = netip.MustParsePrefix("172.19.0.0/28")`.
fn is_tun_ipv4_network(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 172 && o[1] == 19 && o[2] == 0 && (o[3] & 0xF0) == 0
}

/// Pure selection logic equivalent to `v2/hcore/commands.go:GetLANIP`.
pub fn find_lan_ip_from(ifaces: &[HostInterface]) -> String {
    for iface in ifaces {
        if !iface.is_up || iface.is_loopback || iface.is_point_to_point {
            continue;
        }
        if is_vpn_or_tunnel_name(&iface.name) {
            continue;
        }
        for &ip in &iface.ipv4_addrs {
            if ip.is_loopback() {
                continue;
            }
            if is_rfc1918_ipv4(ip) {
                return ip.to_string();
            }
        }
    }
    "127.0.0.1".to_string()
}

/// Pure check equivalent to `v2/config/ipv6_only.go:hostHasIPv4`.
pub fn host_has_ipv4_from(ifaces: &[HostInterface]) -> bool {
    for iface in ifaces {
        if !iface.is_up || iface.is_loopback {
            continue;
        }
        for &ip in &iface.ipv4_addrs {
            if !ip.is_loopback() && !ip.is_link_local() && !is_tun_ipv4_network(ip) {
                return true;
            }
        }
    }
    false
}

/// Pure summary logic for `network.json` diagnostics (excludes loopback and raw IPs).
pub fn summarize_host_interfaces(ifaces: &[HostInterface]) -> Vec<HostInterfaceSummary> {
    ifaces
        .iter()
        .filter(|i| !i.is_loopback && (i.is_up || !i.ipv4_addrs.is_empty() || !i.ipv6_addrs.is_empty()))
        .map(|i| HostInterfaceSummary {
            name: i.name.clone(),
            up: i.is_up,
            ipv4: i.ipv4_addrs.len(),
            ipv6: i.ipv6_addrs.len(),
        })
        .collect()
}

/// Returns the first physical RFC 1918 LAN IPv4 address, or `"127.0.0.1"` on fallback.
pub fn find_lan_ip() -> Result<String, String> {
    let ifaces = enumerate_host_interfaces()?;
    Ok(find_lan_ip_from(&ifaces))
}

/// Reports whether any up non-loopback interface has a usable IPv4 address outside the TUN range.
/// Falls back to `true` when interface enumeration fails (sandbox / restricted OS), matching Go.
pub fn host_has_ipv4() -> bool {
    match enumerate_host_interfaces() {
        Ok(ifaces) => host_has_ipv4_from(&ifaces),
        Err(_) => true,
    }
}

/// Collects non-sensitive interface summaries (name, up flag, IPv4/IPv6 counts).
pub fn host_interfaces_summary() -> Vec<HostInterfaceSummary> {
    match enumerate_host_interfaces() {
        Ok(ifaces) => summarize_host_interfaces(&ifaces),
        Err(_) => Vec::new(),
    }
}

#[cfg(unix)]
pub fn enumerate_host_interfaces() -> Result<Vec<HostInterface>, String> {
    use core::ffi::{c_char, CStr};
    use core::ptr;

    const IFF_UP: u32 = 0x1;
    const IFF_LOOPBACK: u32 = 0x8;
    const IFF_POINTOPOINT: u32 = 0x10;
    const AF_INET: u16 = 2;
    #[cfg(target_vendor = "apple")]
    const AF_INET6: u16 = 30;
    #[cfg(not(target_vendor = "apple"))]
    const AF_INET6: u16 = 10;

    #[cfg(target_vendor = "apple")]
    #[repr(C)]
    struct SockAddr {
        _sa_len: u8,
        sa_family: u8,
        _sa_data: [u8; 14],
    }

    #[cfg(not(target_vendor = "apple"))]
    #[repr(C)]
    struct SockAddr {
        sa_family: u16,
        _sa_data: [u8; 14],
    }

    #[cfg(target_vendor = "apple")]
    #[repr(C)]
    struct SockAddrIn {
        _sin_len: u8,
        _sin_family: u8,
        _sin_port: u16,
        sin_addr: [u8; 4],
        _sin_zero: [u8; 8],
    }

    #[cfg(not(target_vendor = "apple"))]
    #[repr(C)]
    struct SockAddrIn {
        _sin_family: u16,
        _sin_port: u16,
        sin_addr: [u8; 4],
        _sin_zero: [u8; 8],
    }

    #[cfg(target_vendor = "apple")]
    #[repr(C)]
    struct SockAddrIn6 {
        _sin6_len: u8,
        _sin6_family: u8,
        _sin6_port: u16,
        _sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        _sin6_scope_id: u32,
    }

    #[cfg(not(target_vendor = "apple"))]
    #[repr(C)]
    struct SockAddrIn6 {
        _sin6_family: u16,
        _sin6_port: u16,
        _sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        _sin6_scope_id: u32,
    }

    #[repr(C)]
    struct IfAddrs {
        ifa_next: *mut IfAddrs,
        ifa_name: *const c_char,
        ifa_flags: u32,
        ifa_addr: *const SockAddr,
        _ifa_netmask: *const SockAddr,
    }

    extern "C" {
        fn getifaddrs(ifap: *mut *mut IfAddrs) -> i32;
        fn freeifaddrs(ifa: *mut IfAddrs);
    }

    let mut head: *mut IfAddrs = ptr::null_mut();
    if unsafe { getifaddrs(&mut head) } != 0 {
        return Err(format!("getifaddrs failed: {}", std::io::Error::last_os_error()));
    }

    let mut ifaces: Vec<HostInterface> = Vec::new();
    let mut cur = head;
    while !cur.is_null() {
        let entry = unsafe { &*cur };
        if !entry.ifa_name.is_null() {
            let name = unsafe { CStr::from_ptr(entry.ifa_name) }
                .to_string_lossy()
                .into_owned();
            let flags = entry.ifa_flags;
            let idx = if let Some(pos) = ifaces.iter().position(|i| i.name == name) {
                pos
            } else {
                ifaces.push(HostInterface {
                    name,
                    is_up: (flags & IFF_UP) != 0,
                    is_loopback: (flags & IFF_LOOPBACK) != 0,
                    is_point_to_point: (flags & IFF_POINTOPOINT) != 0,
                    ipv4_addrs: Vec::new(),
                    ipv6_addrs: Vec::new(),
                });
                ifaces.len() - 1
            };
            ifaces[idx].is_up |= (flags & IFF_UP) != 0;
            ifaces[idx].is_loopback |= (flags & IFF_LOOPBACK) != 0;
            ifaces[idx].is_point_to_point |= (flags & IFF_POINTOPOINT) != 0;

            if !entry.ifa_addr.is_null() {
                let sa = unsafe { &*entry.ifa_addr };
                let family = sa.sa_family as u16;
                if family == AF_INET {
                    let sin = unsafe { &*(entry.ifa_addr as *const SockAddrIn) };
                    let ip = Ipv4Addr::from(sin.sin_addr);
                    if !ifaces[idx].ipv4_addrs.contains(&ip) {
                        ifaces[idx].ipv4_addrs.push(ip);
                    }
                } else if family == AF_INET6 {
                    let sin6 = unsafe { &*(entry.ifa_addr as *const SockAddrIn6) };
                    let ip = Ipv6Addr::from(sin6.sin6_addr);
                    if !ifaces[idx].ipv6_addrs.contains(&ip) {
                        ifaces[idx].ipv6_addrs.push(ip);
                    }
                }
            }
        }
        cur = entry.ifa_next;
    }

    unsafe {
        freeifaddrs(head);
    }
    Ok(ifaces)
}

#[cfg(target_os = "windows")]
pub fn enumerate_host_interfaces() -> Result<Vec<HostInterface>, String> {
    use core::ffi::c_void;
    use core::ptr;

    const AF_UNSPEC: u32 = 0;
    const AF_INET: u16 = 2;
    const AF_INET6: u16 = 23;
    const GAA_FLAG_SKIP_ANYCAST: u32 = 0x0002;
    const GAA_FLAG_SKIP_MULTICAST: u32 = 0x0004;
    const GAA_FLAG_SKIP_DNS_SERVER: u32 = 0x0008;
    const ERROR_SUCCESS: u32 = 0;
    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    const IF_TYPE_PPP: u32 = 23;
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    const IF_OPER_STATUS_UP: u32 = 1;

    #[repr(C)]
    struct SockAddrWin {
        sa_family: u16,
        _sa_data: [u8; 14],
    }

    #[repr(C)]
    struct SockAddrInWin {
        _sin_family: u16,
        _sin_port: u16,
        sin_addr: [u8; 4],
        _sin_zero: [u8; 8],
    }

    #[repr(C)]
    struct SockAddrIn6Win {
        _sin6_family: u16,
        _sin6_port: u16,
        _sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        _sin6_scope_id: u32,
    }

    #[repr(C)]
    struct SocketAddress {
        lp_sockaddr: *const SockAddrWin,
        i_sockaddr_length: i32,
    }

    #[repr(C)]
    struct IpAdapterUnicastAddress {
        _length: u32,
        _flags: u32,
        next: *const IpAdapterUnicastAddress,
        address: SocketAddress,
    }

    #[repr(C)]
    struct IpAdapterAddresses {
        _length: u32,
        _if_index: u32,
        next: *const IpAdapterAddresses,
        _adapter_name: *const u8,
        first_unicast_address: *const IpAdapterUnicastAddress,
        _first_anycast_address: *const c_void,
        _first_multicast_address: *const c_void,
        _first_dns_server_address: *const c_void,
        _dns_suffix: *const u16,
        _description: *const u16,
        friendly_name: *const u16,
        _physical_address: [u8; 8],
        _physical_address_length: u32,
        _flags: u32,
        _mtu: u32,
        if_type: u32,
        oper_status: u32,
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetAdaptersAddresses(
            family: u32,
            flags: u32,
            reserved: *mut c_void,
            adapter_addresses: *mut IpAdapterAddresses,
            size_pointer: *mut u32,
        ) -> u32;
    }

    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut buf_len: u32 = 16 * 1024;
    let mut buf: Vec<u8> = vec![0u8; buf_len as usize];
    let mut fetched = false;
    for _ in 0..4 {
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC,
                flags,
                ptr::null_mut(),
                buf.as_mut_ptr() as *mut IpAdapterAddresses,
                &mut buf_len,
            )
        };
        if rc == ERROR_SUCCESS {
            fetched = true;
            break;
        }
        if rc == ERROR_BUFFER_OVERFLOW {
            buf.resize(buf_len as usize, 0);
            continue;
        }
        return Err(format!("GetAdaptersAddresses failed with code {rc}"));
    }
    if !fetched || buf_len == 0 {
        return Err("GetAdaptersAddresses buffer exhausted".to_string());
    }

    let mut ifaces = Vec::new();
    let mut cur = buf.as_ptr() as *const IpAdapterAddresses;
    while !cur.is_null() {
        let adapter = unsafe { &*cur };
        let name = if adapter.friendly_name.is_null() {
            String::new()
        } else {
            let mut len = 0usize;
            while unsafe { *adapter.friendly_name.add(len) } != 0 {
                len += 1;
            }
            let wide = unsafe { core::slice::from_raw_parts(adapter.friendly_name, len) };
            String::from_utf16_lossy(wide)
        };
        let mut ipv4_addrs = Vec::new();
        let mut ipv6_addrs = Vec::new();
        let mut ucur = adapter.first_unicast_address;
        while !ucur.is_null() {
            let ua = unsafe { &*ucur };
            if !ua.address.lp_sockaddr.is_null() && ua.address.i_sockaddr_length >= 16 {
                let sa = unsafe { &*ua.address.lp_sockaddr };
                if sa.sa_family == AF_INET {
                    let sin = unsafe { &*(ua.address.lp_sockaddr as *const SockAddrInWin) };
                    let ip = Ipv4Addr::from(sin.sin_addr);
                    if !ipv4_addrs.contains(&ip) {
                        ipv4_addrs.push(ip);
                    }
                } else if sa.sa_family == AF_INET6 && ua.address.i_sockaddr_length >= 28 {
                    let sin6 = unsafe { &*(ua.address.lp_sockaddr as *const SockAddrIn6Win) };
                    let ip = Ipv6Addr::from(sin6.sin6_addr);
                    if !ipv6_addrs.contains(&ip) {
                        ipv6_addrs.push(ip);
                    }
                }
            }
            ucur = ua.next;
        }
        ifaces.push(HostInterface {
            name,
            is_up: adapter.oper_status == IF_OPER_STATUS_UP,
            is_loopback: adapter.if_type == IF_TYPE_SOFTWARE_LOOPBACK,
            is_point_to_point: adapter.if_type == IF_TYPE_PPP,
            ipv4_addrs,
            ipv6_addrs,
        });
        cur = adapter.next;
    }
    Ok(ifaces)
}

#[cfg(not(any(unix, target_os = "windows")))]
pub fn enumerate_host_interfaces() -> Result<Vec<HostInterface>, String> {
    Err("interface enumeration unsupported on this platform".to_string())
}

/// Routing switches on the egress interface the core binds its outbound dials to
/// (`v2/hcore/diagnostics_network*.go`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressRouting {
    #[serde(rename = "ipv4Forwarding")]
    pub ipv4_forwarding: bool,
    #[serde(rename = "ipv6Forwarding")]
    pub ipv6_forwarding: bool,
    #[serde(rename = "weakHostSend")]
    pub weak_host_send: bool,
}

impl EgressRouting {
    /// Returns true when IPv4 forwarding is enabled on the egress adapter, which causes Windows
    /// to stop honoring `IP_UNICAST_IF` and loop outbound dials back into the TUN default route.
    pub const fn blocks_tunnel(&self) -> bool {
        self.ipv4_forwarding
    }
}

/// Combines per-family `(forwarding_enabled, weak_host_send)` results into `EgressRouting`,
/// returning `None` only when neither family could be queried.
pub fn egress_routing_from_families(
    ipv4: Option<(bool, bool)>,
    ipv6: Option<(bool, bool)>,
) -> Option<EgressRouting> {
    if ipv4.is_none() && ipv6.is_none() {
        return None;
    }
    let (ipv4_forwarding, weak4) = ipv4.unwrap_or((false, false));
    let (ipv6_forwarding, weak6) = ipv6.unwrap_or((false, false));
    Some(EgressRouting {
        ipv4_forwarding,
        ipv6_forwarding,
        weak_host_send: weak4 || weak6,
    })
}

/// Reads the IPv4/IPv6 forwarding and weak-host send switches for the Windows interface `index`,
/// returning `None` on non-Windows platforms or when the query fails.
#[cfg(target_os = "windows")]
pub fn interface_egress_routing(index: u32) -> Option<EgressRouting> {
    const NO_ERROR: u32 = 0;
    const AF_INET: u16 = 2;
    const AF_INET6: u16 = 23;

    #[repr(C)]
    #[allow(dead_code)]
    struct MibIpInterfaceRow {
        family: u16,
        interface_luid: u64,
        interface_index: u32,
        max_reassembly_size: u32,
        interface_identifier: u64,
        min_router_advertisement_interval: u32,
        max_router_advertisement_interval: u32,
        advertising_enabled: u8,
        forwarding_enabled: u8,
        weak_host_send: u8,
        weak_host_receive: u8,
        use_automatic_metric: u8,
        use_neighbor_unreachability_detection: u8,
        managed_address_configuration_supported: u8,
        other_stateful_configuration_supported: u8,
        advertise_default_route: u8,
        router_discovery_behavior: i32,
        dad_transmits: u32,
        base_reachable_time: u32,
        retransmit_time: u32,
        path_mtu_discovery_timeout: u32,
        link_local_address_behavior: i32,
        link_local_address_timeout: u32,
        zone_indices: [u32; 16],
        site_prefix_length: u32,
        metric: u32,
        nl_mtu: u32,
        connected: u8,
        supports_wake_up_patterns: u8,
        supports_neighbor_discovery: u8,
        supports_router_discovery: u8,
        reachable_time: u32,
        transmit_offload: u8,
        receive_offload: u8,
        disable_default_routes: u8,
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn ConvertInterfaceIndexToLuid(interface_index: u32, interface_luid: *mut u64) -> u32;
        fn InitializeIpInterfaceEntry(row: *mut MibIpInterfaceRow);
        fn GetIpInterfaceEntry(row: *mut MibIpInterfaceRow) -> u32;
    }

    if index == 0 {
        return None;
    }
    let mut luid: u64 = 0;
    if unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) } != NO_ERROR {
        return None;
    }
    let query_family = |family: u16| -> Option<(bool, bool)> {
        let mut row = unsafe { core::mem::zeroed::<MibIpInterfaceRow>() };
        unsafe { InitializeIpInterfaceEntry(&mut row) };
        row.interface_luid = luid;
        row.family = family;
        if unsafe { GetIpInterfaceEntry(&mut row) } != NO_ERROR {
            return None;
        }
        Some((row.forwarding_enabled != 0, row.weak_host_send != 0))
    };
    egress_routing_from_families(query_family(AF_INET), query_family(AF_INET6))
}

/// Reads the IPv4/IPv6 forwarding and weak-host send switches for the Windows interface `index`,
/// returning `None` on non-Windows platforms or when the query fails.
#[cfg(not(target_os = "windows"))]
pub fn interface_egress_routing(index: u32) -> Option<EgressRouting> {
    let _ = index;
    None
}

/// Adds `routing` and `routingBlocksTunnel` to a `defaultInterface` diagnostics summary object.
pub fn attach_egress_routing(
    summary: &mut serde_json::Map<String, serde_json::Value>,
    routing: Option<EgressRouting>,
) {
    if let Some(routing) = routing {
        if let Ok(val) = serde_json::to_value(routing) {
            summary.insert("routing".to_string(), val);
            summary.insert(
                "routingBlocksTunnel".to_string(),
                serde_json::Value::Bool(routing.blocks_tunnel()),
            );
        }
    }
}

/// Deduplicating tracker matching `egressRoutingWatch` in `v2/hcore/diagnostics_network.go`.
#[derive(Debug, Default)]
pub struct EgressRoutingWatch {
    last: std::sync::Mutex<Option<(u32, EgressRouting)>>,
}

impl EgressRoutingWatch {
    pub fn new() -> Self {
        Self {
            last: std::sync::Mutex::new(None),
        }
    }

    pub fn record(&self, index: u32, name: &str, routing: EgressRouting) -> Option<HostLogEntry> {
        let mut guard = self.last.lock().unwrap_or_else(|e| e.into_inner());
        let key = (index, routing);
        if *guard == Some(key) {
            return None;
        }
        let first = guard.is_none();
        *guard = Some(key);
        if routing.blocks_tunnel() {
            Some(HostLogEntry {
                level: "warning".to_string(),
                message: format!(
                    "IPv4 forwarding is on for {name}, the interface the core's connections leave by: \
                     Windows then sends them into the VPN's own tunnel and nothing gets through. \
                     Turn forwarding off on it (Set-NetIPInterface -InterfaceAlias \"{name}\" -Forwarding Disabled), \
                     or stop the Routing and Remote Access service"
                ),
            })
        } else if routing.ipv6_forwarding || routing.weak_host_send || !first {
            Some(HostLogEntry {
                level: "info".to_string(),
                message: format!(
                    "egress interface {name}: IPv4 forwarding {}, IPv6 forwarding {}, weak-host send {}",
                    routing.ipv4_forwarding, routing.ipv6_forwarding, routing.weak_host_send
                ),
            })
        } else {
            None
        }
    }

    pub fn check(&self, index: u32, name: &str) -> Option<HostLogEntry> {
        let routing = interface_egress_routing(index)?;
        self.record(index, name, routing)
    }
}

/// Reports whether the first `tun` inbound in a sing-box JSON config enables `auto_route`.
pub fn routes_through_tun_config(config: &serde_json::Value) -> bool {
    let Some(inbounds) = config.get("inbounds").and_then(|v| v.as_array()) else {
        return false;
    };
    for inbound in inbounds {
        if inbound.get("type").and_then(|v| v.as_str()) == Some("tun") {
            return inbound
                .get("auto_route")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
        }
    }
    false
}

/// Parses `route -n get -inet 1.1.1.1` output and returns the interface name when the first
/// `interface:` line names a `utun*` VPN interface, otherwise `""`.
pub fn parse_routed_vpn_interface(route_output: &str) -> String {
    for line in route_output.split('\n') {
        if let Some(rest) = line.trim().strip_prefix("interface:") {
            let name = rest.trim();
            if name.starts_with("utun") {
                return name.to_string();
            }
            return String::new();
        }
    }
    String::new()
}

/// Returns the active macOS `utun*` default route interface for `1.1.1.1`, or `""` on non-macOS
/// platforms or when no `utun` route is active (matching `adminbgservice.routedVPNInterface`).
pub fn routed_vpn_interface() -> String {
    #[cfg(target_os = "macos")]
    {
        let Ok(output) = std::process::Command::new("/sbin/route")
            .args(["-n", "get", "-inet", "1.1.1.1"])
            .output()
        else {
            return String::new();
        };
        if !output.status.success() {
            return String::new();
        }
        parse_routed_vpn_interface(&String::from_utf8_lossy(&output.stdout))
    }
    #[cfg(not(target_os = "macos"))]
    {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_router_host_prepare_and_restore_roundtrip() {
        let base = std::env::temp_dir().join(format!(
            "hiddify-router-host-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let ipv4_fwd = base.join("sys/net/ipv4/ip_forward");
        let ipv6_all = base.join("sys/net/ipv6/conf/all/forwarding");
        let eth0_ra = base.join("sys/net/ipv6/conf/eth0/accept_ra");
        let eth1_ra = base.join("sys/net/ipv6/conf/eth1/accept_ra");

        fs::create_dir_all(ipv4_fwd.parent().unwrap()).unwrap();
        fs::create_dir_all(ipv6_all.parent().unwrap()).unwrap();
        fs::create_dir_all(eth0_ra.parent().unwrap()).unwrap();
        fs::create_dir_all(eth1_ra.parent().unwrap()).unwrap();

        fs::write(&ipv4_fwd, "0\n").unwrap();
        fs::write(&ipv6_all, "0\n").unwrap();
        fs::write(&eth0_ra, "1\n").unwrap();
        fs::write(&eth1_ra, "0\n").unwrap(); // stays 0

        let mut saved = BTreeMap::new();
        let logs = prepare_router_host_at(&base, false, &mut saved);

        assert_eq!(read_sysctl(&ipv4_fwd), "1");
        assert_eq!(read_sysctl(&ipv6_all), "1");
        assert_eq!(read_sysctl(&eth0_ra), "2");
        assert_eq!(read_sysctl(&eth1_ra), "0");
        assert_eq!(saved.len(), 3);
        assert_eq!(logs.len(), 3);
        assert!(logs.iter().all(|l| l.level == "info"));
        assert!(logs[0].message.contains("router mode: set "));
        assert!(logs[0].message.contains("(was 0)"));

        // Second prepare must be a no-op and preserve original saved values.
        let logs2 = prepare_router_host_at(&base, false, &mut saved);
        assert!(logs2.is_empty());
        assert_eq!(saved.len(), 3);

        // Restore must revert every changed sysctl and clear saved state.
        restore_router_host_at(&base, &mut saved);
        assert!(saved.is_empty());
        assert_eq!(read_sysctl(&ipv4_fwd), "0");
        assert_eq!(read_sysctl(&ipv6_all), "0");
        assert_eq!(read_sysctl(&eth0_ra), "1");
        assert_eq!(read_sysctl(&eth1_ra), "0");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_router_host_skips_accept_ra_when_ipv6_forwarding_already_on() {
        let base = std::env::temp_dir().join(format!(
            "hiddify-router-host-v6on-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let ipv4_fwd = base.join("sys/net/ipv4/ip_forward");
        let ipv6_all = base.join("sys/net/ipv6/conf/all/forwarding");
        let eth0_ra = base.join("sys/net/ipv6/conf/eth0/accept_ra");

        fs::create_dir_all(ipv4_fwd.parent().unwrap()).unwrap();
        fs::create_dir_all(ipv6_all.parent().unwrap()).unwrap();
        fs::create_dir_all(eth0_ra.parent().unwrap()).unwrap();

        fs::write(&ipv4_fwd, "1\n").unwrap();
        fs::write(&ipv6_all, "1\n").unwrap();
        fs::write(&eth0_ra, "1\n").unwrap();

        let mut saved = BTreeMap::new();
        let logs = prepare_router_host_at(&base, false, &mut saved);
        assert!(logs.is_empty());
        assert!(saved.is_empty());
        assert_eq!(read_sysctl(&eth0_ra), "1");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_split_host_port_variants() {
        assert_eq!(
            split_host_port("127.0.0.1:2334").unwrap(),
            ("127.0.0.1".to_string(), "2334".to_string())
        );
        assert_eq!(
            split_host_port("[::1]:12334").unwrap(),
            ("::1".to_string(), "12334".to_string())
        );
        assert_eq!(
            split_host_port("localhost:8080").unwrap(),
            ("localhost".to_string(), "8080".to_string())
        );
        assert!(split_host_port("127.0.0.1").is_err());
        assert!(split_host_port("::1:2334").is_err());
        assert!(split_host_port("[::1]").is_err());
    }

    #[test]
    fn test_parse_network_services_and_proxy_points_at() {
        let services = "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Bluetooth PAN\nEthernet\n\n";
        assert_eq!(parse_network_services(services), vec!["Wi-Fi", "Ethernet"]);

        let enabled_match = "Enabled: Yes\nServer: 127.0.0.1\nPort: 12334\nAuthenticated Proxy Enabled: 0\n";
        assert!(proxy_points_at(enabled_match, "127.0.0.1", "12334"));
        assert!(!proxy_points_at(enabled_match, "127.0.0.1", "2334"));

        let disabled = "Enabled: No\nServer: 127.0.0.1\nPort: 12334\n";
        assert!(!proxy_points_at(disabled, "127.0.0.1", "12334"));
    }

    #[test]
    fn test_find_lan_ip_filters_vpn_down_loopback_and_public() {
        let ifaces = vec![
            HostInterface {
                name: "lo0".into(),
                is_up: true,
                is_loopback: true,
                is_point_to_point: false,
                ipv4_addrs: vec![Ipv4Addr::new(127, 0, 0, 1)],
                ipv6_addrs: vec![],
            },
            HostInterface {
                name: "utun3".into(),
                is_up: true,
                is_loopback: false,
                is_point_to_point: false,
                ipv4_addrs: vec![Ipv4Addr::new(10, 0, 0, 2)],
                ipv6_addrs: vec![],
            },
            HostInterface {
                name: "WinTun0".into(),
                is_up: true,
                is_loopback: false,
                is_point_to_point: false,
                ipv4_addrs: vec![Ipv4Addr::new(172, 19, 0, 1)],
                ipv6_addrs: vec![],
            },
            HostInterface {
                name: "eth0".into(),
                is_up: false,
                is_loopback: false,
                is_point_to_point: false,
                ipv4_addrs: vec![Ipv4Addr::new(192, 168, 1, 10)],
                ipv6_addrs: vec![],
            },
            HostInterface {
                name: "wan0".into(),
                is_up: true,
                is_loopback: false,
                is_point_to_point: false,
                ipv4_addrs: vec![Ipv4Addr::new(8, 8, 8, 8)],
                ipv6_addrs: vec![],
            },
            HostInterface {
                name: "en0".into(),
                is_up: true,
                is_loopback: false,
                is_point_to_point: false,
                ipv4_addrs: vec![Ipv4Addr::new(192, 168, 50, 42)],
                ipv6_addrs: vec![Ipv6Addr::LOCALHOST],
            },
        ];
        assert_eq!(find_lan_ip_from(&ifaces), "192.168.50.42");
        assert_eq!(find_lan_ip_from(&ifaces[..5]), "127.0.0.1");
    }

    #[test]
    fn test_host_has_ipv4_excludes_tun_and_link_local() {
        let only_tun_and_ll = vec![
            HostInterface {
                name: "lo0".into(),
                is_up: true,
                is_loopback: true,
                is_point_to_point: false,
                ipv4_addrs: vec![Ipv4Addr::new(127, 0, 0, 1)],
                ipv6_addrs: vec![],
            },
            HostInterface {
                name: "utun0".into(),
                is_up: true,
                is_loopback: false,
                is_point_to_point: true,
                ipv4_addrs: vec![Ipv4Addr::new(172, 19, 0, 1), Ipv4Addr::new(172, 19, 0, 15)],
                ipv6_addrs: vec![],
            },
            HostInterface {
                name: "en0".into(),
                is_up: true,
                is_loopback: false,
                is_point_to_point: false,
                ipv4_addrs: vec![Ipv4Addr::new(169, 254, 10, 1)],
                ipv6_addrs: vec!["2001:db8::1".parse().unwrap()],
            },
        ];
        assert!(!host_has_ipv4_from(&only_tun_and_ll));

        let mut with_usable = only_tun_and_ll;
        with_usable.push(HostInterface {
            name: "en1".into(),
            is_up: true,
            is_loopback: false,
            is_point_to_point: false,
            ipv4_addrs: vec![Ipv4Addr::new(172, 19, 0, 16)], // outside 172.19.0.0/28
            ipv6_addrs: vec![],
        });
        assert!(host_has_ipv4_from(&with_usable));

        let summary = summarize_host_interfaces(&with_usable);
        assert_eq!(summary.len(), 3);
        assert!(summary.iter().all(|s| s.name != "lo0"));
        assert_eq!(summary[1].name, "en0");
        assert_eq!(summary[1].ipv4, 1);
        assert_eq!(summary[1].ipv6, 1);
    }

    #[test]
    fn test_parse_routed_vpn_interface() {
        let utun_out = "\
   route to: 1.1.1.1
destination: default
       mask: default
  interface: utun4
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
";
        assert_eq!(parse_routed_vpn_interface(utun_out), "utun4");

        let en0_out = "\
   route to: 1.1.1.1
  interface: en0
  interface: utun9
";
        assert_eq!(parse_routed_vpn_interface(en0_out), "");
        assert_eq!(parse_routed_vpn_interface("no interface line here"), "");
        let _ = routed_vpn_interface();
    }

    #[test]
    fn test_live_host_interface_probing_smoke() {
        let ifaces = enumerate_host_interfaces().expect("enumerate_host_interfaces");
        assert!(!ifaces.is_empty());
        let lan_ip = find_lan_ip().expect("find_lan_ip");
        assert!(lan_ip.parse::<Ipv4Addr>().is_ok());
        let _ = host_has_ipv4();
        let _ = host_interfaces_summary();
    }

    #[test]
    fn test_validate_proxy_address_and_linux_proxy_helpers() {
        assert_eq!(
            validate_proxy_address("127.0.0.1:12334").unwrap(),
            ("127.0.0.1".to_string(), 12334)
        );
        assert_eq!(
            validate_proxy_address("[::1]:12334").unwrap(),
            ("::1".to_string(), 12334)
        );
        assert!(validate_proxy_address("127.0.0.1").is_err());
        assert!(validate_proxy_address("127.0.0.1:0").is_err());
        assert!(validate_proxy_address(":12334").is_err());
        assert!(validate_proxy_address("::1:12334").is_err());

        let (uid, ppid) = parse_proc_status_uid_ppid("Name:\tbash\nPPid:\t42\nUid:\t1000\t1000\t1000\t1000\n");
        assert_eq!(uid, "1000");
        assert_eq!(ppid, 42);

        let env_bytes = b"HOME=/home/u\0DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus\0PATH=/bin\0";
        assert_eq!(
            parse_proc_environ_dbus(env_bytes).as_deref(),
            Some("unix:path=/run/user/1000/bus")
        );
        assert_eq!(parse_proc_environ_dbus(b"DBUS_SESSION_BUS_ADDRESS=bad'quote\0"), None);

        let passwd = "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n";
        assert_eq!(
            parse_passwd_entry(passwd, Some("alice"), None),
            Some(("alice".to_string(), "1000".to_string()))
        );
        assert_eq!(
            parse_passwd_entry(passwd, None, Some("1000")),
            Some(("alice".to_string(), "1000".to_string()))
        );

        assert!(build_linux_proxy_disable_plan(false, None).is_err());
        let both = build_linux_proxy_disable_plan(true, Some("kwriteconfig6")).unwrap();
        assert_eq!(both.len(), 3);
        assert_eq!(both[0].0, "gsettings");
        assert_eq!(both[1].0, "kwriteconfig6");
        assert_eq!(both[2].0, "dbus-send");
    }

    #[test]
    fn test_egress_routing_json_blocking_and_families() {
        assert_eq!(egress_routing_from_families(None, None), None);
        let v4_only = egress_routing_from_families(Some((true, false)), None).unwrap();
        assert!(v4_only.blocks_tunnel());
        assert!(!v4_only.ipv6_forwarding);
        assert!(!v4_only.weak_host_send);

        let v6_weak =
            egress_routing_from_families(Some((false, false)), Some((true, true))).unwrap();
        assert!(!v6_weak.blocks_tunnel());
        assert!(v6_weak.ipv6_forwarding);
        assert!(v6_weak.weak_host_send);

        let serialized = serde_json::to_value(v6_weak).unwrap();
        assert_eq!(serialized["ipv4Forwarding"], false);
        assert_eq!(serialized["ipv6Forwarding"], true);
        assert_eq!(serialized["weakHostSend"], true);
        assert_eq!(
            serde_json::from_value::<EgressRouting>(serialized).unwrap(),
            v6_weak
        );

        let mut summary = serde_json::Map::new();
        attach_egress_routing(&mut summary, None);
        assert!(summary.is_empty());
        attach_egress_routing(&mut summary, Some(v4_only));
        assert_eq!(summary["routingBlocksTunnel"], true);
        assert_eq!(summary["routing"]["ipv4Forwarding"], true);

        #[cfg(not(target_os = "windows"))]
        assert_eq!(interface_egress_routing(1), None);
        #[cfg(target_os = "windows")]
        assert_eq!(interface_egress_routing(0), None);
    }

    #[test]
    fn test_egress_routing_watch_and_tun_check() {
        let watch = EgressRoutingWatch::new();
        let clean = EgressRouting::default();
        assert_eq!(watch.record(3, "Ethernet", clean), None);
        assert_eq!(watch.record(3, "Ethernet", clean), None);

        let blocking = EgressRouting {
            ipv4_forwarding: true,
            ipv6_forwarding: false,
            weak_host_send: false,
        };
        let warn = watch.record(3, "Ethernet", blocking).unwrap();
        assert_eq!(warn.level, "warning");
        assert!(warn.message.contains("Ethernet"));
        assert!(warn
            .message
            .contains("Set-NetIPInterface -InterfaceAlias \"Ethernet\" -Forwarding Disabled"));
        assert_eq!(watch.record(3, "Ethernet", blocking), None);

        let cleared = watch.record(4, "Wi-Fi", clean).unwrap();
        assert_eq!(cleared.level, "info");
        assert!(cleared.message.contains("Wi-Fi"));
        assert_eq!(watch.record(4, "Wi-Fi", clean), None);

        let v6_watch = EgressRoutingWatch::new();
        let v6_entry = v6_watch
            .record(
                5,
                "Ethernet",
                EgressRouting {
                    ipv4_forwarding: false,
                    ipv6_forwarding: true,
                    weak_host_send: false,
                },
            )
            .unwrap();
        assert_eq!(v6_entry.level, "info");

        assert!(!routes_through_tun_config(&serde_json::json!({})));
        assert!(!routes_through_tun_config(&serde_json::json!({
            "inbounds": [{"type": "mixed"}]
        })));
        assert!(!routes_through_tun_config(&serde_json::json!({
            "inbounds": [{"type": "tun", "auto_route": false}]
        })));
        assert!(!routes_through_tun_config(&serde_json::json!({
            "inbounds": [{"type": "tun"}]
        })));
        assert!(routes_through_tun_config(&serde_json::json!({
            "inbounds": [{"type": "mixed"}, {"type": "tun", "auto_route": true}]
        })));
    }
}
