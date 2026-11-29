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
}
