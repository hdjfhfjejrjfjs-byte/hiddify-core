//! Host network preparation/restoration for Linux router mode (`router_host_linux.go`)
//! and leftover system-proxy restoration on macOS (`system_proxy_restore_darwin.go`).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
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
}
