//! Non-V2Ray proxy protocol parsers -> sing-box outbound JSON.
//!
//! 1:1 equivalent to `shadowsocks.go`, `beepass.go`, `hysteria.go`, `hysteria2.go`,
//! `hysteria2_finalmask.go`, `tuic.go`, `anytls.go`, `snell.go`, `ssh.go`, `naive.go`,
//! `mieru.go`, `socks.go`, `http.go`, `direct.go`, `psiphon.go`, `tor.go`, and `h_edge_search.go`.

use super::common::{
    apply_dialer_options, format_go_duration_ns, get_one_of, get_one_of_default,
    get_reality_options, get_tls_options, is_ip_only, join_host_port, normalize_str, parse_go_url,
    parse_url, split_list, to_bool, to_int, to_u16, warp_duration_ns,
};
use super::finalmask::finalmask_param;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

// ============================================================================
// Shadowsocks (shadowsocks.go)
// ============================================================================

pub fn shadowsocks_singbox(shadowsocks_url: &str) -> Result<Map<String, Value>, String> {
    let u = parse_url(shadowsocks_url, 443)?;
    let (default_method, pass) = if u.password.is_empty() {
        ("none".to_string(), u.username.clone())
    } else {
        (u.username.clone(), u.password.clone())
    };

    let plugin_raw = u.params.get("plugin").map(String::as_str).unwrap_or("");
    let (plugin, plugin_opts_part) = match plugin_raw.split_once(';') {
        Some((p, o)) => (p.to_string(), o.to_string()),
        None => (plugin_raw.to_string(), String::new()),
    };
    let plugin_opts = if plugin_opts_part.is_empty() {
        u.params.get("pluginopts").cloned().unwrap_or_default()
    } else {
        plugin_opts_part
    };

    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("shadowsocks".to_string()));
    out.insert("tag".to_string(), Value::String(u.name.clone()));
    u.apply_server_options(&mut out);
    if !default_method.is_empty() {
        out.insert("method".to_string(), Value::String(default_method));
    }
    if !pass.is_empty() {
        out.insert("password".to_string(), Value::String(pass));
    }
    if !plugin.is_empty() {
        out.insert("plugin".to_string(), Value::String(plugin));
    }
    if !plugin_opts.is_empty() {
        out.insert("plugin_opts".to_string(), Value::String(plugin_opts));
    }
    if to_bool(u.params.get("uot").map(String::as_str).unwrap_or(""), false) {
        out.insert("udp_over_tcp".to_string(), json!({ "enabled": true }));
    }
    Ok(out)
}

// ============================================================================
// BeePass / ssconf:// (beepass.go) — zero-C-dependency pure-Rust rustls HTTPS GET
// ============================================================================

#[cfg(not(target_arch = "wasm32"))]
fn fetch_https_get(host_with_port: &str, path: &str) -> Result<Vec<u8>, String> {
    let (host, port) = if let Some(rest) = host_with_port.strip_prefix('[') {
        if let Some((h, after)) = rest.split_once(']') {
            let p = after
                .strip_prefix(':')
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(443);
            (h.to_string(), p)
        } else {
            (host_with_port.to_string(), 443)
        }
    } else if let Some((h, p_str)) = host_with_port.rsplit_once(':') {
        if let Ok(p) = p_str.parse::<u16>() {
            (h.to_string(), p)
        } else {
            (host_with_port.to_string(), 443)
        }
    } else {
        (host_with_port.to_string(), 443)
    };

    let req_path = if path.is_empty() { "/" } else { path };

    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls_rustcrypto::provider());
    let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls config: {e}"))?
        .with_root_certificates(root_store)
        .with_no_client_auth();

    let server_name = rustls_pki_types::ServerName::try_from(host.clone())
        .map_err(|e| format!("invalid server name {host}: {e}"))?;
    let mut tls_conn = rustls::ClientConnection::new(Arc::new(tls_cfg), server_name)
        .map_err(|e| format!("tls client: {e}"))?;

    let addr = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut tcp = TcpStream::connect(&addr).map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(15)));

    let mut stream = rustls::Stream::new(&mut tls_conn, &mut tcp);
    let request = format!(
        "GET {req_path} HTTP/1.1\r\nHost: {host_with_port}\r\nUser-Agent: Go-http-client/1.1\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("write http request: {e}"))?;
    let _ = stream.flush();

    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "invalid HTTP response".to_string())?;
    let headers = String::from_utf8_lossy(&raw[..header_end]).to_lowercase();
    let body_raw = &raw[header_end + 4..];

    if headers.contains("transfer-encoding: chunked") {
        Ok(decode_chunked_body(body_raw))
    } else {
        Ok(body_raw.to_vec())
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn decode_chunked_body(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = String::from_utf8_lossy(&data[..pos]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        data = &data[pos + 2..];
        if size == 0 || data.len() < size {
            break;
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    out
}

pub fn beepass_singbox(beepass_url: &str) -> Result<Map<String, Value>, String> {
    let parsed = parse_go_url(beepass_url)?;
    let host_port = if parsed.port_str.is_empty() {
        parsed.hostname.clone()
    } else if parsed.hostname.contains(':') {
        format!("[{}]:{}", parsed.hostname, parsed.port_str)
    } else {
        format!("{}:{}", parsed.hostname, parsed.port_str)
    };
    #[cfg(not(target_arch = "wasm32"))]
    let body = fetch_https_get(&host_port, &parsed.path)?;
    #[cfg(target_arch = "wasm32")]
    let body: Vec<u8> = {
        let _ = host_port;
        return Err("ssconf:// remote fetch is not supported on wasm32".to_string());
    };

    let parsed_json: Result<Value, _> = serde_json::from_slice(&body);
    let Ok(Value::Object(obj)) = parsed_json else {
        let body_str = String::from_utf8_lossy(&body);
        return shadowsocks_singbox(body_str.trim());
    };

    let get_str = |k: &str| -> String {
        match obj.get(k) {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => n.to_string(),
            _ => String::new(),
        }
    };
    let mut name = get_str("name");
    if name.is_empty() {
        name = parsed.fragment;
    }
    let server = get_str("server");
    let server_port = to_u16(&get_str("server_port"), 443);
    let method = get_str("method");
    let password = get_str("password");

    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("shadowsocks".to_string()));
    out.insert("tag".to_string(), Value::String(name));
    if !server.is_empty() {
        out.insert("server".to_string(), Value::String(server));
    }
    if server_port != 0 {
        out.insert("server_port".to_string(), json!(server_port));
    }
    if !method.is_empty() {
        out.insert("method".to_string(), Value::String(method));
    }
    if !password.is_empty() {
        out.insert("password".to_string(), Value::String(password));
    }
    Ok(out)
}

// ============================================================================
// Hysteria v1 (hysteria.go)
// ============================================================================

pub fn hysteria_singbox(hysteria_url: &str) -> Result<Map<String, Value>, String> {
    let u = parse_url(hysteria_url, 443)?;
    let sni = get_one_of_default(&u.params, "", &["peer", "sni"]);

    let mut tls = Map::new();
    tls.insert("enabled".to_string(), Value::Bool(true));
    if is_ip_only(&sni) {
        tls.insert("disable_sni".to_string(), Value::Bool(true));
    }
    if !sni.is_empty() {
        tls.insert("server_name".to_string(), Value::String(sni));
    }
    if u.params.get("insecure").map(String::as_str) == Some("1") {
        tls.insert("insecure".to_string(), Value::Bool(true));
    }
    if let Some(alpn) = u.params.get("alpn").filter(|s| !s.is_empty()) {
        let list: Vec<String> = alpn.split(',').map(str::to_string).collect();
        tls.insert("alpn".to_string(), json!(list));
    }

    let mut out = Map::new();
    out.insert("type".to_string(), Value::String(u.scheme.clone()));
    out.insert("tag".to_string(), Value::String(u.name.clone()));
    u.apply_server_options(&mut out);
    if !u.port_ranges.is_empty() {
        out.insert("server_ports".to_string(), json!(u.port_ranges));
    }
    out.insert("tls".to_string(), Value::Object(tls));

    if let Some(auth) = u.params.get("auth").filter(|s| !s.is_empty()) {
        out.insert("auth_str".to_string(), Value::String(auth.clone()));
    }
    if let Some(up_str) = u.params.get("upmbps") {
        if let Ok(up) = up_str.parse::<i64>() {
            if up != 0 {
                out.insert("up_mbps".to_string(), json!(up));
            }
        }
    }
    // Preserve exact Go quirk in hysteria.go:45-58:
    // If downmbps is invalid (strconv.Atoi fails), Go left `err != nil` and returned error at line 56!
    let down_raw = u.params.get("downmbps").map(String::as_str).unwrap_or("");
    let down_mbps = down_raw
        .parse::<i64>()
        .map_err(|e| format!("strconv.Atoi: parsing \"{down_raw}\": {e}"))?;
    if down_mbps != 0 {
        out.insert("down_mbps".to_string(), json!(down_mbps));
    }

    let mut obfs = get_one_of_default(&u.params, "", &["obfsparam", "obfspassword"]);
    if let Some(raw_obfs) = u.params.get("obfs") {
        if obfs.is_empty()
            && !raw_obfs.is_empty()
            && raw_obfs != "xplus"
            && raw_obfs != "none"
            && raw_obfs != "plain"
        {
            obfs = raw_obfs.clone();
        }
    }
    if !obfs.is_empty() {
        out.insert("obfs".to_string(), Value::String(obfs));
    }

    Ok(out)
}

// ============================================================================
// Hysteria2 + finalmask quicParams (hysteria2.go & hysteria2_finalmask.go)
// ============================================================================

fn xray_bandwidth_mbps(raw: Option<&Value>) -> Result<i64, String> {
    let Some(val) = raw else {
        return Ok(0);
    };
    if val.is_null() {
        return Ok(0);
    }
    let s = match val {
        Value::String(st) => st.trim().to_lowercase(),
        Value::Number(n) => n.to_string(),
        other => other.to_string().trim().to_lowercase(),
    };
    if s.is_empty() {
        return Ok(0);
    }
    let idx = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let num: f64 = s[..idx]
        .parse()
        .map_err(|e| format!("invalid bandwidth number: {e}"))?;
    let unit = s[idx..].trim();
    let mul: f64 = match unit {
        "" | "b" | "bps" => 1.0,
        "k" | "kb" | "kbps" => (1u64 << 10) as f64,
        "m" | "mb" | "mbps" => (1u64 << 20) as f64,
        "g" | "gb" | "gbps" => (1u64 << 30) as f64,
        "t" | "tb" | "tbps" => (1u64 << 40) as f64,
        other => return Err(format!("unsupported unit: {other}")),
    };
    let bytes_per_sec = num * mul / 8.0;
    if bytes_per_sec <= 0.0 {
        return Ok(0);
    }
    Ok(1i64.max((bytes_per_sec / 125_000.0).round() as i64))
}

fn apply_hysteria2_finalmask(link: &str, out: &mut Map<String, Value>) -> Result<(), String> {
    let Ok(content) = finalmask_param(link) else {
        return Ok(());
    };
    if content.trim().is_empty() {
        return Ok(());
    }
    let Ok(Value::Object(fm)) = serde_json::from_str::<Value>(&content) else {
        return Ok(());
    };
    if let Some(Value::Array(udp)) = fm.get("udp") {
        for item in udp {
            if let Some(t) = item.get("type").and_then(Value::as_str) {
                if t.eq_ignore_ascii_case("salamander") {
                    out.remove("obfs");
                    break;
                }
            }
        }
    }
    let Some(Value::Object(q)) = fm.get("quicParams") else {
        return Ok(());
    };
    let up = xray_bandwidth_mbps(q.get("brutalUp"))
        .map_err(|e| format!("fm quicParams brutalUp: {e}"))?;
    let down = xray_bandwidth_mbps(q.get("brutalDown"))
        .map_err(|e| format!("fm quicParams brutalDown: {e}"))?;
    let cong = q
        .get("congestion")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_lowercase();
    match cong.as_str() {
        "" | "brutal" | "force-brutal" => {
            if up != 0 {
                out.insert("up_mbps".to_string(), json!(up));
            }
        }
        "bbr" | "reno" => {}
        other => return Err(format!("fm quicParams: unknown congestion {other}")),
    }
    if down != 0 {
        out.insert("down_mbps".to_string(), json!(down));
    }
    if let Some(profile) = q.get("bbrProfile").and_then(Value::as_str) {
        let p = profile.to_lowercase();
        if !p.is_empty() {
            out.insert("bbr_profile".to_string(), Value::String(p));
        }
    }
    if let Some(idle) = q.get("maxIdleTimeout").and_then(Value::as_i64) {
        if idle > 0 {
            out.insert(
                "idle_timeout".to_string(),
                Value::String(format_go_duration_ns(idle * 1_000_000_000)),
            );
        }
    }
    if let Some(ka) = q.get("keepAlivePeriod").and_then(Value::as_i64) {
        if ka > 0 {
            out.insert(
                "keep_alive_period".to_string(),
                Value::String(format_go_duration_ns(ka * 1_000_000_000)),
            );
        }
    }
    if q.get("disablePathMTUDiscovery")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        out.insert("disable_path_mtu_discovery".to_string(), Value::Bool(true));
    }
    if q.get("disableChromeParrot")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        out.insert("disable_chrome_parrot".to_string(), Value::Bool(true));
    }
    Ok(())
}

pub fn hysteria2_singbox(hysteria2_url: &str) -> Result<Map<String, Value>, String> {
    let u = parse_url(hysteria2_url, 443)?;
    let obfs_raw = u
        .params
        .get("obfs")
        .map(|s| s.to_lowercase())
        .unwrap_or_default();
    let obfs = if !obfs_raw.is_empty() && obfs_raw != "none" && obfs_raw != "plain" {
        let mut o = Map::new();
        o.insert("type".to_string(), Value::String(obfs_raw));
        if let Some(pw) = u.params.get("obfspassword").filter(|s| !s.is_empty()) {
            o.insert("password".to_string(), Value::String(pw.clone()));
        }
        Some(Value::Object(o))
    } else {
        None
    };

    let has_ech = u
        .params
        .get("ech")
        .map(|v| v != "0")
        .unwrap_or(false);

    let mut sni = u.params.get("sni").cloned().unwrap_or_default();
    if sni.is_empty() {
        sni = u.params.get("hostname").cloned().unwrap_or_default();
    }
    let mut pass = u.username.clone();
    if !u.password.is_empty() {
        pass.push(':');
        pass.push_str(&u.password);
    }

    let mut tls = Map::new();
    tls.insert("enabled".to_string(), Value::Bool(true));
    if u.params.get("insecure").map(String::as_str) == Some("1") {
        tls.insert("insecure".to_string(), Value::Bool(true));
    }
    if is_ip_only(&sni) {
        tls.insert("disable_sni".to_string(), Value::Bool(true));
    }
    if !sni.is_empty() {
        tls.insert("server_name".to_string(), Value::String(sni));
    }
    if has_ech {
        tls.insert("ech".to_string(), json!({ "enabled": true }));
    }

    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("hysteria2".to_string()));
    out.insert("tag".to_string(), Value::String(u.name.clone()));
    u.apply_server_options(&mut out);
    if !u.port_ranges.is_empty() {
        out.insert("server_ports".to_string(), json!(u.port_ranges));
    }
    if let Some(o) = obfs {
        out.insert("obfs".to_string(), o);
    }
    if !pass.is_empty() {
        out.insert("password".to_string(), Value::String(pass));
    }
    out.insert("tls".to_string(), Value::Object(tls));

    apply_hysteria2_finalmask(hysteria2_url, &mut out)?;
    Ok(out)
}

// ============================================================================
// TUIC (tuic.go)
// ============================================================================

pub fn tuic_singbox(tuic_url: &str) -> Result<Map<String, Value>, String> {
    let u = parse_url(tuic_url, 443)?;
    let has_ech = u.params.get("ech").map(|v| v != "0").unwrap_or(false);
    let sni = u.params.get("sni").cloned().unwrap_or_default();
    let insecure = u.params.get("allowinsecure").map(String::as_str) == Some("1")
        || u.params.get("insecure").map(String::as_str) == Some("1");
    let alpn: Vec<String> = get_one_of_default(&u.params, "h3,spdy/3.1", &["alpn"])
        .split(',')
        .map(str::to_string)
        .collect();

    let mut tls = Map::new();
    tls.insert("enabled".to_string(), Value::Bool(true));
    if sni.is_empty() {
        tls.insert("disable_sni".to_string(), Value::Bool(true));
    } else {
        tls.insert("server_name".to_string(), Value::String(sni));
    }
    if insecure {
        tls.insert("insecure".to_string(), Value::Bool(true));
    }
    tls.insert("alpn".to_string(), json!(alpn));
    if has_ech {
        tls.insert("ech".to_string(), json!({ "enabled": true }));
    }

    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("tuic".to_string()));
    out.insert("tag".to_string(), Value::String(u.name.clone()));
    u.apply_server_options(&mut out);
    if !u.username.is_empty() {
        out.insert("uuid".to_string(), Value::String(u.username));
    }
    if !u.password.is_empty() {
        out.insert("password".to_string(), Value::String(u.password));
    }
    if let Some(cc) = u.params.get("congestioncontrol").filter(|s| !s.is_empty()) {
        out.insert("congestion_control".to_string(), Value::String(cc.clone()));
    }
    if let Some(urm) = u.params.get("udprelaymode").filter(|s| !s.is_empty()) {
        out.insert("udp_relay_mode".to_string(), Value::String(urm.clone()));
    }
    out.insert("heartbeat".to_string(), Value::String("10s".to_string()));
    out.insert("tls".to_string(), Value::Object(tls));
    Ok(out)
}

// ============================================================================
// Juicity (juicity://uuid:password@host:port?...)
// ============================================================================

pub fn juicity_singbox(juicity_url: &str) -> Result<Map<String, Value>, String> {
    let u = parse_url(juicity_url, 443)?;
    let mut sni = get_one_of_default(&u.params, "", &["sni", "peer"]);
    if sni.is_empty() && !is_ip_only(&u.hostname) {
        sni = u.hostname.clone();
    }
    let insecure = to_bool(
        &get_one_of_default(&u.params, "", &["allowinsecure", "allow_insecure", "insecure"]),
        false,
    );
    let pinned = get_one_of_default(
        &u.params,
        "",
        &["pinned_certchain_sha256", "pinnedcertchainsha256"],
    );
    let underlay = to_bool(&get_one_of_default(&u.params, "", &["underlay"]), false);

    let mut tls = Map::new();
    tls.insert("enabled".to_string(), Value::Bool(true));
    if sni.is_empty() {
        tls.insert("disable_sni".to_string(), Value::Bool(true));
    } else {
        tls.insert("server_name".to_string(), Value::String(sni));
    }
    if insecure {
        tls.insert("insecure".to_string(), Value::Bool(true));
    }
    let alpn_raw = get_one_of_default(&u.params, "", &["alpn"]);
    if !alpn_raw.is_empty() {
        let alpn: Vec<String> = alpn_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        if !alpn.is_empty() {
            tls.insert("alpn".to_string(), json!(alpn));
        }
    }

    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("juicity".to_string()));
    out.insert("tag".to_string(), Value::String(u.name.clone()));
    u.apply_server_options(&mut out);
    if !u.username.is_empty() {
        out.insert("uuid".to_string(), Value::String(u.username));
    }
    if !u.password.is_empty() {
        out.insert("password".to_string(), Value::String(u.password));
    }
    let cc = get_one_of_default(
        &u.params,
        "",
        &["congestion_control", "congestioncontrol"],
    );
    if !cc.is_empty() {
        out.insert("congestion_control".to_string(), Value::String(cc));
    }
    if !pinned.is_empty() {
        out.insert(
            "pinned_certchain_sha256".to_string(),
            Value::String(pinned),
        );
    }
    if underlay {
        out.insert("underlay".to_string(), Value::Bool(true));
    }
    out.insert("tls".to_string(), Value::Object(tls));
    Ok(out)
}

// ============================================================================
// ShadowQUIC (h_shadowquic.go) & GooseRelay (gooserelay.go)
// ============================================================================

pub fn shadowquic_singbox(sq_url: &str) -> Result<Map<String, Value>, String> {
    let u = parse_url(sq_url, 443)?;
    if u.username.is_empty() || u.password.is_empty() {
        return Err("shadowquic: missing username or password".to_string());
    }
    let sni = get_one_of_default(&u.params, "", &["sni", "server_name", "peer"]);
    let cc = get_one_of_default(
        &u.params,
        "",
        &["congestion_control", "congestioncontrol", "cc"],
    )
    .to_lowercase();
    let udp_over_stream = if let Some(mode) = get_one_of(&u.params, &["udp_mode", "udpmode"]) {
        !mode.eq_ignore_ascii_case("datagram")
    } else {
        to_bool(
            &get_one_of_default(
                &u.params,
                "1",
                &["udp_over_stream", "udpoverstream", "uos"],
            ),
            true,
        )
    };
    let zero_rtt = get_one_of(&u.params, &["zero_rtt", "zero_rtt_handshake", "zerortt"])
        .is_some_and(|v| v != "0" && !v.eq_ignore_ascii_case("false"));

    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("shadowquic".to_string()));
    out.insert("tag".to_string(), Value::String(u.name.clone()));
    u.apply_server_options(&mut out);
    out.insert("username".to_string(), Value::String(u.username));
    out.insert("password".to_string(), Value::String(u.password));
    if !sni.is_empty() {
        out.insert("server_name".to_string(), Value::String(sni));
    }
    let alpn_raw = get_one_of_default(&u.params, "", &["alpn"]);
    if !alpn_raw.is_empty() {
        let alpn: Vec<String> = alpn_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        if !alpn.is_empty() {
            out.insert("alpn".to_string(), json!(alpn));
        }
    }
    if !cc.is_empty() {
        out.insert("congestion_control".to_string(), Value::String(cc));
    }
    if udp_over_stream {
        out.insert("udp_over_stream".to_string(), Value::Bool(true));
    }
    if zero_rtt {
        out.insert("zero_rtt_handshake".to_string(), Value::Bool(true));
    }
    Ok(out)
}

fn goose_relay_script_ids(value: &str) -> Vec<String> {
    let mut ids = split_list(value);
    for id in &mut ids {
        if let Some((_, after)) = id.split_once("/macros/s/") {
            let extracted = after.split('/').next().unwrap_or(after);
            *id = extracted.to_string();
        }
    }
    ids
}

pub fn gooserelay_singbox(link: &str) -> Result<Map<String, Value>, String> {
    let u = parse_url(link, 443)?;
    let parsed = parse_go_url(link)?;
    let mut tunnel_key = get_one_of_default(&u.params, "", &["key", "tunnel_key"]);
    if tunnel_key.is_empty() && !parsed.username.is_empty() {
        tunnel_key = parsed.username;
    }
    let tunnel_key = tunnel_key.trim().to_string();
    let mut google_host = get_one_of_default(&u.params, "", &["google_host"]);
    if google_host.is_empty() && !u.hostname.is_empty() {
        google_host = join_host_port(&u.hostname, &u.port.to_string());
    }
    let script_keys = goose_relay_script_ids(&get_one_of_default(
        &u.params,
        "",
        &["script", "scripts", "script_keys", "script_key"],
    ));
    let sni = split_list(&get_one_of_default(&u.params, "", &["sni"]));

    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("gooserelay".to_string()));
    out.insert("tag".to_string(), Value::String(u.name));
    if !script_keys.is_empty() {
        out.insert("script_keys".to_string(), json!(script_keys));
    }
    if !tunnel_key.is_empty() {
        out.insert("tunnel_key".to_string(), Value::String(tunnel_key));
    }
    if !google_host.is_empty() {
        out.insert("google_host".to_string(), Value::String(google_host));
    }
    if !sni.is_empty() {
        out.insert("sni".to_string(), json!(sni));
    }
    Ok(out)
}

// ============================================================================
// AnyTLS (anytls.go)
// ============================================================================

pub fn anytls_singbox(anytls_url: &str) -> Result<Map<String, Value>, String> {
    let u = parse_url(anytls_url, 443)?;
    let mut password = u.username.clone();
    if !u.password.is_empty() {
        password.push(':');
        password.push_str(&u.password);
    }
    let mut sni = get_one_of_default(&u.params, "", &["sni", "peer"]);
    if sni.is_empty() && !is_ip_only(&u.hostname) {
        sni = u.hostname.clone();
    }
    let insecure = to_bool(u.params.get("insecure").map(String::as_str).unwrap_or(""), false)
        || to_bool(
            u.params
                .get("allowinsecure")
                .map(String::as_str)
                .unwrap_or(""),
            false,
        );

    let mut tls = Map::new();
    tls.insert("enabled".to_string(), Value::Bool(true));
    if !sni.is_empty() {
        tls.insert("server_name".to_string(), Value::String(sni));
    }
    if insecure {
        tls.insert("insecure".to_string(), Value::Bool(true));
    }
    if let Some(fp) = u.params.get("fp").filter(|s| !s.is_empty()) {
        tls.insert(
            "utls".to_string(),
            json!({ "enabled": true, "fingerprint": fp }),
        );
    }

    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("anytls".to_string()));
    out.insert("tag".to_string(), Value::String(u.name.clone()));
    apply_dialer_options(&u.params, &mut out);
    // the anytls outbound refuses tcp_fast_open
    out.remove("tcp_fast_open");
    u.apply_server_options(&mut out);
    out.insert("tls".to_string(), Value::Object(tls));
    if !password.is_empty() {
        out.insert("password".to_string(), Value::String(password));
    }
    Ok(out)
}

// ============================================================================
// Snell (snell.go)
// ============================================================================

pub fn snell_singbox(snell_url: &str) -> Result<Map<String, Value>, String> {
    let u = parse_url(snell_url, 443)?;
    let mut psk = u.params.get("psk").cloned().unwrap_or_default();
    let mut user_key = get_one_of_default(&u.params, "", &["userkey"]);
    if psk.is_empty() {
        psk = u.username.clone();
    } else if user_key.is_empty() && !u.username.is_empty() {
        user_key = u.username.clone();
    }
    let mut version = to_int(&get_one_of_default(&u.params, "4", &["version"]));
    if version == 5 {
        version = 4;
    }

    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("snell".to_string()));
    out.insert("tag".to_string(), Value::String(u.name.clone()));
    out.insert("version".to_string(), json!(version));
    apply_dialer_options(&u.params, &mut out);
    u.apply_server_options(&mut out);
    out.insert("psk".to_string(), Value::String(psk));
    if !user_key.is_empty() {
        out.insert("userkey".to_string(), Value::String(user_key));
    }
    if to_bool(u.params.get("reuse").map(String::as_str).unwrap_or(""), false) {
        out.insert("reuse".to_string(), Value::Bool(true));
    }
    match version {
        4 => {
            let obfs_mode = get_one_of_default(&u.params, "", &["obfs", "obfsmode"]);
            let obfs_host = get_one_of_default(&u.params, "", &["obfshost"]);
            if !obfs_mode.is_empty() {
                out.insert("obfs_mode".to_string(), Value::String(obfs_mode));
            }
            if !obfs_host.is_empty() {
                out.insert("obfs_host".to_string(), Value::String(obfs_host));
            }
        }
        6 => {
            if let Some(mode) = u.params.get("mode").filter(|s| !s.is_empty()) {
                out.insert("mode".to_string(), Value::String(mode.clone()));
            }
        }
        _ => {}
    }
    Ok(out)
}

// ============================================================================
// SSH (ssh.go)
// ============================================================================

pub fn ssh_singbox(ssh_url: &str) -> Result<Map<String, Value>, String> {
    let u = parse_url(ssh_url, 22)?;
    const PREFIX: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
    const SUFFIX: &str = "-----END OPENSSH PRIVATE KEY-----";

    let pk_raw = u.params.get("pk").map(String::as_str).unwrap_or("");
    let mut privkeys: Vec<String> = if pk_raw.is_empty() {
        Vec::new()
    } else {
        pk_raw.split(',').map(str::to_string).collect()
    };
    for key in &mut privkeys {
        if key.contains("-----BEGIN ") && !key.contains(PREFIX) {
            *key = format!("{}\n", key.trim());
            continue;
        }
        let body = key.replace(PREFIX, "").replace(SUFFIX, "");
        let body = body.trim();
        *key = format!("{PREFIX}\n{body}\n{SUFFIX}\n");
    }

    let hk_raw = u.params.get("hk").map(String::as_str).unwrap_or("");
    let hostkeys: Vec<String> = hk_raw.split(',').map(str::to_string).collect();

    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("ssh".to_string()));
    out.insert("tag".to_string(), Value::String(u.name.clone()));
    u.apply_server_options(&mut out);
    if !u.username.is_empty() {
        out.insert("user".to_string(), Value::String(u.username));
    }
    if !u.password.is_empty() {
        out.insert("password".to_string(), Value::String(u.password));
    }
    if !privkeys.is_empty() {
        out.insert("private_key".to_string(), json!(privkeys));
    }
    // Preserve exact Go behavior: strings.Split("", ",") produces []string{""} which is non-empty!
    if !(hostkeys.len() == 1 && hostkeys[0].is_empty()) {
        out.insert("host_key".to_string(), json!(hostkeys));
    } else {
        out.insert("host_key".to_string(), json!([""]));
    }
    out.insert("udp_over_tcp".to_string(), json!({ "enabled": true }));
    Ok(out)
}

// ============================================================================
// Naive (naive.go)
// ============================================================================

fn get_http_headers(header: &str) -> Map<String, Value> {
    let mut res: Map<String, Value> = Map::new();
    for raw in header.split(',') {
        let Some((k, v)) = raw.split_once(':') else {
            continue;
        };
        let entry = res
            .entry(k.to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Value::Array(arr) = entry {
            arr.push(Value::String(v.to_string()));
        }
    }
    res
}

pub fn naive_singbox(naive_url: &str) -> Result<Map<String, Value>, String> {
    let mut u = parse_url(naive_url, 443)?;
    if u.params.get("security").map(String::as_str).unwrap_or("").is_empty() {
        u.params.insert("security".to_string(), "tls".to_string());
    }
    let mut tls = get_tls_options(&u.params);
    if let Some(ref mut tls_map) = tls {
        if u.params.get("security").map(String::as_str) == Some("reality") {
            tls_map.insert("reality".to_string(), get_reality_options(&u.params));
        }
    }
    let uot_val = get_one_of_default(&u.params, "", &["uot"]);
    let uot_enabled = uot_val != "false" && uot_val != "0";

    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("naive".to_string()));
    out.insert("tag".to_string(), Value::String(u.name.clone()));
    apply_dialer_options(&u.params, &mut out);
    u.apply_server_options(&mut out);
    if !u.username.is_empty() {
        out.insert("username".to_string(), Value::String(u.username));
    }
    if !u.password.is_empty() {
        out.insert("password".to_string(), Value::String(u.password));
    }
    let ic = to_int(&get_one_of_default(&u.params, "0", &["insecure_concurrency"]));
    if ic != 0 {
        out.insert("insecure_concurrency".to_string(), json!(ic));
    }
    let extra_headers = get_http_headers(&get_one_of_default(&u.params, "", &["extraheaders", "header"]));
    if !extra_headers.is_empty() {
        out.insert("extra_headers".to_string(), Value::Object(extra_headers));
    }
    if u.scheme == "naive+quic" || !get_one_of_default(&u.params, "", &["quic"]).is_empty() {
        out.insert("quic".to_string(), Value::Bool(true));
    }
    let qcc = get_one_of_default(&u.params, "", &["quic_congestion_control"]);
    if !qcc.is_empty() {
        out.insert("quic_congestion_control".to_string(), Value::String(qcc));
    }
    if let Some(tls_map) = tls {
        out.insert("tls".to_string(), Value::Object(tls_map));
    }
    out.insert("udp_over_tcp".to_string(), json!({ "enabled": uot_enabled }));
    Ok(out)
}

// ============================================================================
// Mieru (mieru.go)
// ============================================================================

pub fn mieru_singbox(uri: &str) -> Result<Map<String, Value>, String> {
    let u = parse_url(uri, 0)?;
    let protocols: Vec<String> = get_one_of_default(&u.params, "", &["protocol"])
        .split(',')
        .map(str::to_string)
        .collect();
    let mut ports: Vec<String> = get_one_of_default(&u.params, "", &["port"])
        .split(',')
        .map(str::to_string)
        .collect();
    if protocols.len() == ports.len() + 1 {
        ports.insert(0, u.port.to_string());
    }
    if protocols.len() != ports.len() {
        return Err("the number of protocols must be the same as the number of ports".to_string());
    }
    let mut bindings = Vec::with_capacity(protocols.len());
    for i in 0..protocols.len() {
        let mut b = Map::new();
        if !protocols[i].is_empty() {
            b.insert("protocol".to_string(), Value::String(protocols[i].clone()));
        }
        if ports[i].contains('-') {
            b.insert("portRange".to_string(), Value::String(ports[i].clone()));
        } else {
            let p = to_u16(&ports[i], 0);
            if p != 0 {
                b.insert("port".to_string(), json!(p));
            }
        }
        bindings.push(Value::Object(b));
    }

    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("mieru".to_string()));
    out.insert("tag".to_string(), Value::String(u.name.clone()));
    apply_dialer_options(&u.params, &mut out);
    if !u.hostname.is_empty() {
        out.insert("server".to_string(), Value::String(u.hostname));
    }
    if !u.username.is_empty() {
        out.insert("username".to_string(), Value::String(u.username));
    }
    if !u.password.is_empty() {
        out.insert("password".to_string(), Value::String(u.password));
    }
    out.insert("portBindings".to_string(), Value::Array(bindings));
    let mux = get_one_of_default(&u.params, "", &["multiplexing"]);
    if !mux.is_empty() {
        out.insert("multiplexing".to_string(), Value::String(mux));
    }
    let hm = get_one_of_default(&u.params, "", &["handshakemode"]);
    if !hm.is_empty() {
        out.insert("handshake_mode".to_string(), Value::String(hm));
    }
    Ok(out)
}

// ============================================================================
// SOCKS, HTTP, HTTPS, Direct, Psiphon, Tor
// ============================================================================

pub fn socks_singbox(url: &str) -> Result<Map<String, Value>, String> {
    let u = parse_url(url, 0)?;
    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("socks".to_string()));
    out.insert("tag".to_string(), Value::String(u.name.clone()));
    u.apply_server_options(&mut out);
    if !u.username.is_empty() {
        out.insert("username".to_string(), Value::String(u.username));
    }
    if !u.password.is_empty() {
        out.insert("password".to_string(), Value::String(u.password));
    }
    if let Some(ver) = get_one_of(&u.params, &["v", "ver", "version"]) {
        if !ver.is_empty() {
            out.insert("version".to_string(), Value::String(ver.to_string()));
        }
    }
    Ok(out)
}

pub fn http_singbox(url: &str) -> Result<Map<String, Value>, String> {
    let u = parse_url(url, 0)?;
    if u.port == 0 {
        return Err(format!("not an HTTP proxy, it has no port: {url}"));
    }
    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("http".to_string()));
    out.insert("tag".to_string(), Value::String(u.name.clone()));
    u.apply_server_options(&mut out);
    if !u.username.is_empty() {
        out.insert("username".to_string(), Value::String(u.username));
    }
    if !u.password.is_empty() {
        out.insert("password".to_string(), Value::String(u.password));
    }
    if get_one_of(&u.params, &["tls", "sni", "insecure"]).is_some() {
        let mut tls = Map::new();
        tls.insert("enabled".to_string(), Value::Bool(true));
        if let Some(sni) = get_one_of(&u.params, &["sni"]) {
            if !sni.is_empty() {
                tls.insert("server_name".to_string(), Value::String(sni.to_string()));
            }
        }
        if let Some(insecure) = get_one_of(&u.params, &["insecure"]) {
            if insecure != "0" {
                tls.insert("insecure".to_string(), Value::Bool(true));
            }
        }
        out.insert("tls".to_string(), Value::Object(tls));
    }
    if let Some(path) = get_one_of(&u.params, &["path"]) {
        if !path.is_empty() {
            out.insert("path".to_string(), Value::String(path.to_string()));
        }
    }
    Ok(out)
}

pub fn https_singbox(url: &str) -> Result<Map<String, Value>, String> {
    let u = parse_url(url, 0)?;
    if u.port == 0 {
        return Err(format!("not an HTTP proxy, it has no port: {url}"));
    }
    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("http".to_string()));
    out.insert("tag".to_string(), Value::String(u.name.clone()));
    u.apply_server_options(&mut out);
    if !u.username.is_empty() {
        out.insert("username".to_string(), Value::String(u.username));
    }
    if !u.password.is_empty() {
        out.insert("password".to_string(), Value::String(u.password));
    }
    let mut tls = Map::new();
    tls.insert("enabled".to_string(), Value::Bool(true));
    if let Some(sni) = get_one_of(&u.params, &["sni"]) {
        if !sni.is_empty() {
            tls.insert("server_name".to_string(), Value::String(sni.to_string()));
        }
    }
    if let Some(insecure) = get_one_of(&u.params, &["insecure"]) {
        if insecure != "0" {
            tls.insert("insecure".to_string(), Value::Bool(true));
        }
    }
    out.insert("tls".to_string(), Value::Object(tls));
    if let Some(path) = get_one_of(&u.params, &["path"]) {
        if !path.is_empty() {
            out.insert("path".to_string(), Value::String(path.to_string()));
        }
    }
    Ok(out)
}

pub fn direct_singbox(url: &str) -> Result<Map<String, Value>, String> {
    let u = parse_url(url, 0)?;
    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("direct".to_string()));
    out.insert("tag".to_string(), Value::String(u.name.clone()));
    apply_dialer_options(&u.params, &mut out);
    Ok(out)
}

// ============================================================================
// Edge Search & Psiphon & Tor (h_edge_search.go, psiphon.go, tor.go)
// ============================================================================

pub fn apply_edge_search_options(params: &HashMap<String, String>, target: &mut Map<String, Value>) {
    let timeout = get_one_of_default(params, "", &["search_timeout"]);
    let search_timeout_ns = match timeout.to_lowercase().as_str() {
        "deep" | "unlimited" | "none" | "inf" | "infinite" => -1i64,
        _ => warp_duration_ns(&timeout),
    };
    if search_timeout_ns != 0 {
        target.insert(
            "search_timeout".to_string(),
            Value::String(format_go_duration_ns(search_timeout_ns)),
        );
    }
    let dc = to_int(&get_one_of_default(params, "", &["deep_concurrency"]));
    if dc != 0 {
        target.insert("deep_concurrency".to_string(), json!(dc));
    }
    let b4 = to_int(&get_one_of_default(
        params,
        "",
        &["block_bits_ipv4", "block_bits_v4"],
    ));
    if b4 != 0 {
        target.insert("block_bits_ipv4".to_string(), json!(b4));
    }
    let b6 = to_int(&get_one_of_default(
        params,
        "",
        &["block_bits_ipv6", "block_bits_v6"],
    ));
    if b6 != 0 {
        target.insert("block_bits_ipv6".to_string(), json!(b6));
    }
}

fn psiphon_scanner(params: &HashMap<String, String>) -> Option<Value> {
    const KEYS: &[&str] = &[
        "scanner",
        "scan",
        "scan_sets",
        "scan_cidrs",
        "scan_sni",
        "scan_candidates",
        "scan_count",
        "scan_concurrency",
        "scan_timeout",
        "max_rtt",
        "search_timeout",
        "deep_concurrency",
        "block_bits_ipv4",
        "block_bits_v4",
        "block_bits_ipv6",
        "block_bits_v6",
    ];
    let set = KEYS.iter().any(|k| params.contains_key(&normalize_str(k)));
    if !set {
        return None;
    }
    let mut scanner = Map::new();
    let val = get_one_of_default(params, "", &["scanner", "scan"]);
    if !val.is_empty() {
        scanner.insert("enabled".to_string(), Value::Bool(to_bool(&val, true)));
    }
    let sets = split_list(&get_one_of_default(params, "", &["scan_sets"]));
    if !sets.is_empty() {
        scanner.insert("sets".to_string(), json!(sets));
    }
    let snis = split_list(&get_one_of_default(params, "", &["scan_sni"]));
    if !snis.is_empty() {
        scanner.insert("server_names".to_string(), json!(snis));
    }
    let candidates = to_int(&get_one_of_default(params, "", &["scan_candidates"]));
    if candidates != 0 {
        scanner.insert("candidates".to_string(), json!(candidates));
    }
    let count = to_int(&get_one_of_default(params, "", &["scan_count"]));
    if count != 0 {
        scanner.insert("count".to_string(), json!(count));
    }
    let conc = to_int(&get_one_of_default(params, "", &["scan_concurrency"]));
    if conc != 0 {
        scanner.insert("concurrency".to_string(), json!(conc));
    }
    let timeout_ns = warp_duration_ns(&get_one_of_default(params, "", &["scan_timeout"]));
    if timeout_ns != 0 {
        scanner.insert(
            "timeout".to_string(),
            Value::String(format_go_duration_ns(timeout_ns)),
        );
    }
    let rtt_ns = warp_duration_ns(&get_one_of_default(params, "", &["max_rtt", "scan_max_rtt"]));
    if rtt_ns != 0 {
        scanner.insert(
            "max_rtt".to_string(),
            Value::String(format_go_duration_ns(rtt_ns)),
        );
    }
    let cidrs = split_list(&get_one_of_default(params, "", &["scan_cidrs"]));
    if !cidrs.is_empty() {
        let valid: Vec<String> = cidrs
            .into_iter()
            .filter(|c| is_valid_cidr(c))
            .collect();
        if !valid.is_empty() {
            scanner.insert("cidrs".to_string(), json!(valid));
        }
    }
    apply_edge_search_options(params, &mut scanner);
    Some(Value::Object(scanner))
}

pub fn is_valid_cidr(s: &str) -> bool {
    let Some((ip_str, bits_str)) = s.split_once('/') else {
        return false;
    };
    let Ok(ip) = ip_str.parse::<std::net::IpAddr>() else {
        return false;
    };
    let Ok(bits) = bits_str.parse::<u8>() else {
        return false;
    };
    match ip {
        std::net::IpAddr::V4(_) => bits <= 32,
        std::net::IpAddr::V6(_) => bits <= 128,
    }
}

pub fn psiphon_singbox(url: &str) -> Result<Map<String, Value>, String> {
    let u = parse_url(url, 0)?;
    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("psiphon".to_string()));
    out.insert("tag".to_string(), Value::String(u.name.clone()));
    let region = get_one_of_default(&u.params, "", &["region", "egress_region"]);
    if !region.is_empty() {
        out.insert("egress_region".to_string(), Value::String(region));
    }
    let rurl = get_one_of_default(&u.params, "", &["remote_server_list_url"]);
    if !rurl.is_empty() {
        out.insert("remote_server_list_url".to_string(), Value::String(rurl));
    }
    let rfn = get_one_of_default(&u.params, "", &["remote_server_list_download_filename"]);
    if !rfn.is_empty() {
        out.insert(
            "remote_server_list_download_filename".to_string(),
            Value::String(rfn),
        );
    }
    let rpk = get_one_of_default(
        &u.params,
        "",
        &["remote_server_list_signature_public_key"],
    );
    if !rpk.is_empty() {
        out.insert(
            "remote_server_list_signature_public_key".to_string(),
            Value::String(rpk),
        );
    }
    if let Some(scanner) = psiphon_scanner(&u.params) {
        out.insert("scanner".to_string(), scanner);
    }
    Ok(out)
}

pub fn tor_singbox(url: &str) -> Result<Map<String, Value>, String> {
    let u = parse_url(url, 0)?;
    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("tor".to_string()));
    out.insert("tag".to_string(), Value::String(u.name));
    Ok(out)
}

#[cfg(test)]
mod juicity_tests {
    use super::juicity_singbox;

    #[test]
    fn test_juicity_link_parsing() {
        let link = "juicity://11111111-2222-3333-4444-555555555555:secret@example.com:8443?congestion_control=bbr&sni=cdn.example.com&allow_insecure=1&pinned_certchain_sha256=abc123&underlay=1#JP-Juicity";
        let out = juicity_singbox(link).expect("parse juicity");
        assert_eq!(out.get("type").and_then(|v| v.as_str()), Some("juicity"));
        assert_eq!(out.get("tag").and_then(|v| v.as_str()), Some("JP-Juicity"));
        assert_eq!(out.get("server").and_then(|v| v.as_str()), Some("example.com"));
        assert_eq!(out.get("server_port").and_then(|v| v.as_u64()), Some(8443));
        assert_eq!(
            out.get("uuid").and_then(|v| v.as_str()),
            Some("11111111-2222-3333-4444-555555555555")
        );
        assert_eq!(out.get("password").and_then(|v| v.as_str()), Some("secret"));
        assert_eq!(
            out.get("congestion_control").and_then(|v| v.as_str()),
            Some("bbr")
        );
        assert_eq!(
            out.get("pinned_certchain_sha256").and_then(|v| v.as_str()),
            Some("abc123")
        );
        assert_eq!(out.get("underlay").and_then(|v| v.as_bool()), Some(true));
        let tls = out.get("tls").and_then(|v| v.as_object()).expect("tls");
        assert_eq!(tls.get("enabled").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(
            tls.get("server_name").and_then(|v| v.as_str()),
            Some("cdn.example.com")
        );
        assert_eq!(tls.get("insecure").and_then(|v| v.as_bool()), Some(true));
    }
}
