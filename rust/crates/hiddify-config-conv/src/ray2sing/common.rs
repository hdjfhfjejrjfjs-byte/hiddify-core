//! Shared URL parsing, Base64 decoding, splitting, TLS/Transport/Dialer/Mux/XHTTP/XDrive
//! builders for `ray2sing` — 1:1 equivalent to Go `ray2sing/common.go`, `url_schema.go`,
//! `hb64.go`, `spliter.go`, `xhttp_extra.go`, and `xdrive.go`.

use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE as B64_URL};
use base64::Engine;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::OnceLock;

pub const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/127.0.0.0 Safari/537.36";

const KNOWN_CIPHER_SUITES: &[&str] = &[
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
];

// ============================================================================
// Base64 helpers (hb64.go)
// ============================================================================

pub fn decode_base64_fault_tolerant(raw: &str) -> Result<String, String> {
    let mut s = raw.trim().to_string();
    let rem = s.len() % 4;
    if rem != 0 {
        for _ in 0..(4 - rem) {
            s.push('=');
        }
    }
    if let Ok(bytes) = B64_STD.decode(&s) {
        return Ok(String::from_utf8_lossy(&bytes).into_owned());
    }
    match B64_URL.decode(&s) {
        Ok(bytes) => Ok(String::from_utf8_lossy(&bytes).into_owned()),
        Err(e) => Err(e.to_string()),
    }
}

pub fn decode_base64_if_needed(b64: &str) -> (String, bool) {
    match decode_base64_fault_tolerant(b64) {
        Ok(decoded) => (decoded, true),
        Err(_) => (b64.to_string(), false),
    }
}

// ============================================================================
// Go-compatible percent-encoding / URL / Query parsing (url_schema.go)
// ============================================================================

pub fn percent_decode(s: &str, plus_as_space: bool) -> Result<String, String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(format!("invalid URL escape at index {i}"));
                }
                let hi = (bytes[i + 1] as char)
                    .to_digit(16)
                    .ok_or_else(|| "invalid hex in URL escape".to_string())?;
                let lo = (bytes[i + 2] as char)
                    .to_digit(16)
                    .ok_or_else(|| "invalid hex in URL escape".to_string())?;
                out.push(((hi << 4) | lo) as u8);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

pub fn percent_decode_lossy(s: &str, plus_as_space: bool) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' && plus_as_space {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
            out.push(b'%');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn query_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            _ => {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "%{b:02X}");
            }
        }
    }
    out
}

pub fn path_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'~'
            | b'$'
            | b'&'
            | b'+'
            | b':'
            | b'='
            | b'@' => out.push(b as char),
            _ => {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "%{b:02X}");
            }
        }
    }
    out
}

pub fn parse_query_pairs(raw_query: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if raw_query.is_empty() {
        return out;
    }
    for part in raw_query.split('&') {
        if part.is_empty() {
            continue;
        }
        let (k, v) = match part.split_once('=') {
            Some((k, v)) => (k, v),
            None => (part, ""),
        };
        let Ok(dk) = percent_decode(k, true) else {
            continue;
        };
        let Ok(dv) = percent_decode(v, true) else {
            continue;
        };
        out.push((dk, dv));
    }
    out
}

pub fn encode_query_sorted(params: &BTreeMap<String, String>) -> String {
    let mut parts = Vec::with_capacity(params.len());
    for (k, v) in params {
        parts.push(format!(
            "{}={}",
            query_encode_component(k),
            query_encode_component(v)
        ));
    }
    parts.join("&")
}

#[derive(Debug, Clone)]
pub struct ParsedGoUrl {
    pub scheme: String,
    pub username: String,
    pub password: String,
    pub has_password: bool,
    pub hostname: String,
    pub port_str: String,
    pub path: String,
    pub raw_query: String,
    pub fragment: String,
}

pub fn parse_go_url(raw: &str) -> Result<ParsedGoUrl, String> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        // Go net/url rejects ASCII control characters except we check where they appear
        // Actually Go rejects any CTL in URLs!
        return Err("invalid control character in URL".to_string());
    }
    let (before_frag, raw_frag) = match raw.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (raw, None),
    };
    let fragment = match raw_frag {
        Some(f) => percent_decode(f, false)?,
        None => String::new(),
    };
    let (before_query, raw_query) = match before_frag.split_once('?') {
        Some((a, b)) => (a, b.to_string()),
        None => (before_frag, String::new()),
    };

    let (scheme, rest) = match before_query.split_once("://") {
        Some((s, r)) => (s.to_lowercase(), r),
        None => {
            return Ok(ParsedGoUrl {
                scheme: String::new(),
                username: String::new(),
                password: String::new(),
                has_password: false,
                hostname: String::new(),
                port_str: String::new(),
                path: percent_decode_lossy(before_query, false),
                raw_query,
                fragment,
            });
        }
    };

    let (authority, path_raw) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };

    let (userinfo, hostport) = match authority.rfind('@') {
        Some(idx) => (Some(&authority[..idx]), &authority[idx + 1..]),
        None => (None, authority),
    };

    let (username, password, has_password) = match userinfo {
        Some(ui) => match ui.split_once(':') {
            Some((u, p)) => (
                percent_decode(u, false)?,
                percent_decode(p, false)?,
                true,
            ),
            None => (percent_decode(ui, false)?, String::new(), false),
        },
        None => (String::new(), String::new(), false),
    };

    let (hostname, port_str) = split_url_host_port(hostport)?;
    let path = percent_decode(path_raw, false)?;

    Ok(ParsedGoUrl {
        scheme,
        username,
        password,
        has_password,
        hostname,
        port_str,
        path,
        raw_query,
        fragment,
    })
}

fn split_url_host_port(hostport: &str) -> Result<(String, String), String> {
    if hostport.is_empty() {
        return Ok((String::new(), String::new()));
    }
    if hostport.starts_with('[') {
        let Some(end) = hostport.find(']') else {
            return Err("missing ']' in host".to_string());
        };
        let host = hostport[1..end].to_string();
        let after = &hostport[end + 1..];
        if after.is_empty() {
            return Ok((host, String::new()));
        }
        if let Some(port) = after.strip_prefix(':') {
            if !port.is_empty() && !port.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("invalid port \":{port}\" after host"));
            }
            return Ok((host, port.to_string()));
        }
        return Err("invalid characters after ']' in host".to_string());
    }
    if let Some(colon) = hostport.rfind(':') {
        let port = &hostport[colon + 1..];
        if !port.is_empty() && !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid port \":{port}\" after host"));
        }
        let host = percent_decode(&hostport[..colon], false)?;
        return Ok((host, port.to_string()));
    }
    Ok((percent_decode(hostport, false)?, String::new()))
}

#[derive(Debug, Clone)]
pub struct UrlSchema {
    pub scheme: String,
    pub username: String,
    pub password: String,
    pub hostname: String,
    pub port: u16,
    pub name: String,
    pub params: HashMap<String, String>,
    pub port_ranges: Vec<String>,
}

impl UrlSchema {
    pub fn apply_server_options(&self, obj: &mut Map<String, Value>) {
        if !self.hostname.is_empty() {
            obj.insert("server".to_string(), Value::String(self.hostname.clone()));
        }
        if self.port != 0 {
            obj.insert("server_port".to_string(), json!(self.port));
        }
    }
}

pub fn normalize_str(ss: &str) -> String {
    ss.trim()
        .to_lowercase()
        .replace('_', "")
        .replace('-', "")
}

pub fn unescape_html_ampersand(link: &str) -> String {
    if !link.contains("://") {
        return link.to_string();
    }
    link.replace("&amp;", "&")
}

fn port_list_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9]+([-,][0-9]+)*$").unwrap())
}

fn base64_char_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9+/=]+$").unwrap())
}

fn valid_char_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9+/=_)(: !~@#$%^&*-]+$").unwrap())
}

pub fn is_base64_chars_only(s: &str) -> bool {
    base64_char_regex().is_match(s)
}

pub fn is_valid_char(s: &str) -> bool {
    valid_char_regex().is_match(s)
}

pub fn extract_port_ranges(input_url: &str) -> (String, Vec<String>) {
    let Some(scheme_end) = input_url.find("://") else {
        return (input_url.to_string(), Vec::new());
    };
    let auth_start = scheme_end + 3;
    let auth_end = match input_url[auth_start..].find(['/', '?', '#']) {
        Some(i) => auth_start + i,
        None => input_url.len(),
    };
    let authority = &input_url[auth_start..auth_end];
    let host_start = authority.rfind('@').map(|i| i + 1).unwrap_or(0);
    let Some(colon) = authority.rfind(':') else {
        return (input_url.to_string(), Vec::new());
    };
    if colon < host_start || authority[colon..].contains(']') {
        return (input_url.to_string(), Vec::new());
    }
    let port_spec = &authority[colon + 1..];
    if (!port_spec.contains(',') && !port_spec.contains('-'))
        || !port_list_regex().is_match(port_spec)
    {
        return (input_url.to_string(), Vec::new());
    }
    let mut ranges = Vec::new();
    for part in port_spec.split(',') {
        match part.split_once('-') {
            Some((a, b)) => ranges.push(format!("{a}:{b}")),
            None => ranges.push(format!("{part}:{part}")),
        }
    }
    let first_part = port_spec.split(',').next().unwrap_or(port_spec);
    let first_port = first_part.split('-').next().unwrap_or(first_part);
    let rewritten = format!(
        "{}{}{}{}",
        &input_url[..auth_start],
        &authority[..colon + 1],
        first_port,
        &input_url[auth_end..]
    );
    (rewritten, ranges)
}

pub fn parse_url(input_url: &str, default_port: u16) -> Result<UrlSchema, String> {
    let (rewritten, port_ranges) = extract_port_ranges(input_url);
    let parsed = parse_go_url(&rewritten)?;
    let port = to_u16(&parsed.port_str, default_port);

    let mut name = parsed.fragment;
    if let Some(i) = name.find(['\r', '\n']) {
        name.truncate(i);
    }

    let mut username = parsed.username;
    let mut password = parsed.password;

    if is_base64_chars_only(&username) {
        let (user_info, ok) = decode_base64_if_needed(&username);
        if ok && is_valid_char(&user_info) {
            if let Some((u, p)) = user_info.split_once(':') {
                username = u.to_string();
                password = p.to_string();
            }
        }
    }

    let mut grouped: HashMap<String, Vec<String>> = HashMap::new();
    for (k, v) in parse_query_pairs(&parsed.raw_query) {
        grouped.entry(normalize_str(&k)).or_default().push(v);
    }
    let mut params = HashMap::with_capacity(grouped.len());
    for (k, vals) in grouped {
        params.insert(k, vals.join(","));
    }

    Ok(UrlSchema {
        scheme: parsed.scheme,
        username,
        password,
        hostname: parsed.hostname,
        port,
        name,
        params,
        port_ranges,
    })
}

// ============================================================================
// Primitive conversion & lookup helpers (common.go)
// ============================================================================

pub fn to_int(s: &str) -> i64 {
    s.parse::<i64>().unwrap_or(0)
}

pub fn to_int_opt(s: &str) -> Option<i64> {
    s.parse::<i64>().ok()
}

pub fn to_f64_opt(s: &str) -> Option<f64> {
    s.parse::<f64>().ok()
}

pub fn to_u16(s: &str, default_port: u16) -> u16 {
    match s.parse::<i64>() {
        Ok(v) if (0..=65535).contains(&v) => v as u16,
        _ => default_port,
    }
}

pub fn to_i16(s: &str, default_port: i16) -> i16 {
    match s.parse::<i64>() {
        Ok(v) if (-65536..=65535).contains(&v) => v as i16,
        _ => default_port,
    }
}

pub fn to_bool(s: &str, def: bool) -> bool {
    match s.to_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => true,
        "false" | "0" | "no" | "off" => false,
        _ => def,
    }
}

pub fn to_bool_opt(s: &str) -> Option<bool> {
    match s.trim().to_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

pub fn is_ip_only(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok()
}

pub fn get_one_of<'a>(dic: &'a HashMap<String, String>, headers: &[&str]) -> Option<&'a str> {
    for h in headers {
        if let Some(v) = dic.get(&normalize_str(h)) {
            return Some(v.as_str());
        }
    }
    None
}

pub fn get_one_of_default(dic: &HashMap<String, String>, default_val: &str, headers: &[&str]) -> String {
    get_one_of(dic, headers)
        .map(str::to_string)
        .unwrap_or_else(|| default_val.to_string())
}

pub fn split_host_port(s: &str) -> Option<(String, String)> {
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = after.strip_prefix(':')?;
        return Some((host.to_string(), port.to_string()));
    }
    let colon = s.rfind(':')?;
    if s[..colon].contains(':') {
        return None;
    }
    Some((s[..colon].to_string(), s[colon + 1..].to_string()))
}

pub fn join_host_port(host: &str, port: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Parses a Go-style duration string (e.g. "15s", "1m30s", "500ms", "-1ns") into nanoseconds.
pub fn parse_go_duration_ns(s: &str) -> Result<i64, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty duration".to_string());
    }
    if s == "0" {
        return Ok(0);
    }
    let (neg, mut rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };
    if rest == "0" {
        return Ok(0);
    }
    let mut total: f64 = 0.0;
    let mut any = false;
    while !rest.is_empty() {
        let num_end = rest
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .ok_or_else(|| format!("missing unit in duration {s}"))?;
        if num_end == 0 {
            return Err(format!("invalid duration {s}"));
        }
        let val: f64 = rest[..num_end]
            .parse()
            .map_err(|_| format!("invalid number in duration {s}"))?;
        rest = &rest[num_end..];
        let unit_end = rest
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(rest.len());
        let unit = &rest[..unit_end];
        rest = &rest[unit_end..];
        let mul: f64 = match unit {
            "ns" => 1.0,
            "us" | "µs" | "μs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" => 1_000_000_000.0,
            "m" => 60.0 * 1_000_000_000.0,
            "h" => 3600.0 * 1_000_000_000.0,
            _ => return Err(format!("unknown unit {unit} in duration {s}")),
        };
        total += val * mul;
        any = true;
    }
    if !any {
        return Err(format!("invalid duration {s}"));
    }
    let ns = total.round() as i64;
    Ok(if neg { -ns } else { ns })
}

/// Formats nanoseconds identically to Go's `time.Duration.String()` (which `badoption.Duration` marshals as).
pub fn format_go_duration_ns(ns: i64) -> String {
    if ns == 0 {
        return "0s".to_string();
    }
    let neg = ns < 0;
    let u = ns.unsigned_abs();
    let prefix = if neg { "-" } else { "" };

    if u < 1_000_000_000 {
        // Sub-second: ns, µs, or ms
        let (unit, scale) = if u < 1_000 {
            ("ns", 1u64)
        } else if u < 1_000_000 {
            ("µs", 1_000u64)
        } else {
            ("ms", 1_000_000u64)
        };
        let whole = u / scale;
        let frac = u % scale;
        if frac == 0 {
            return format!("{prefix}{whole}{unit}");
        }
        let width = if scale == 1_000 { 3 } else { 6 };
        let frac_str = format!("{frac:0width$}");
        let trimmed = frac_str.trim_end_matches('0');
        return format!("{prefix}{whole}.{trimmed}{unit}");
    }

    let hours = u / 3_600_000_000_000;
    let rem_h = u % 3_600_000_000_000;
    let mins = rem_h / 60_000_000_000;
    let rem_m = rem_h % 60_000_000_000;
    let secs = rem_m / 1_000_000_000;
    let rem_s = rem_m % 1_000_000_000;

    let mut out = String::from(prefix);
    if hours > 0 {
        out.push_str(&format!("{hours}h{mins}m"));
    } else if mins > 0 {
        out.push_str(&format!("{mins}m"));
    }
    if rem_s == 0 {
        out.push_str(&format!("{secs}s"));
    } else {
        let frac_str = format!("{rem_s:09}");
        let trimmed = frac_str.trim_end_matches('0');
        out.push_str(&format!("{secs}.{trimmed}s"));
    }
    out
}

pub fn warp_duration_ns(value: &str) -> i64 {
    if value.is_empty() {
        return 0;
    }
    if let Ok(seconds) = value.parse::<f64>() {
        return (seconds * 1_000_000_000.0) as i64;
    }
    parse_go_duration_ns(value).unwrap_or(0)
}

pub fn duration_or_seconds_ns(value: &str) -> i64 {
    let value = value.trim();
    if value.is_empty() {
        return 0;
    }
    if let Ok(d) = parse_go_duration_ns(value) {
        return d;
    }
    if let Ok(seconds) = value.parse::<f64>() {
        if seconds > 0.0 {
            return (seconds * 1_000_000_000.0) as i64;
        }
    }
    0
}

pub fn to_duration_opt_ns(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(d) = parse_go_duration_ns(s) {
        return Some(d);
    }
    let seconds = to_int(s);
    if seconds <= 0 {
        return None;
    }
    Some(seconds * 1_000_000_000)
}

pub fn split_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

// ============================================================================
// Multi-config splitter (spliter.go)
// ============================================================================

const KNOWN_PREFIXES: &[&str] = &[
    "naive+https://",
    "slipnet-enc://",
    "naive+quic://",
    "wireguard://",
    "hysteria2://",
    "masterdns://",
    "[Interface]",
    "hysteria://",
    "slipnet://",
    "psiphon://",
    "strojan://",
    "xtrojan://",
    "xdirect://",
    "ssconf://",
    "direct://",
    "phttps://",
    "svmess://",
    "svless://",
    "xvmess://",
    "xvless://",
    "mierus://",
    "anytls://",
    "juicity://",
    "gooserelay://",
    "shadowquic://",
    "masque://",
    "aether://",
    "trojan://",
    "vmess://",
    "vless://",
    "socks://",
    "phttp://",
    "https://",
    "naive://",
    "snell://",
    "mieru://",
    "dnstt://",
    "http://",
    "tuic://",
    "soar://",
    "dnst://",
    "warp://",
    "ovpn://",
    "hy2://",
    "ssh://",
    "tor://",
    "awg://",
    "ss://",
    "sq://",
    "wg://",
];

fn split_pattern() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let mut prefixes: Vec<String> = KNOWN_PREFIXES.iter().map(|p| regex::escape(p)).collect();
        prefixes.sort_by(|a, b| b.len().cmp(&a.len()));
        let pattern = format!(
            r"(?m)^(?:{}|[a-zA-Z][a-zA-Z0-9+.-]*://)",
            prefixes.join("|")
        );
        Regex::new(&pattern).unwrap()
    })
}

fn separator_pattern() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?m)^[ \t]*#?[ \t]*={3,}[ \t]*\r?$").unwrap())
}

fn box_separator_pattern() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[─━]{3,}").unwrap())
}

fn conf_name_pattern() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?m)^[ \t]*#[ \t]*Name[ \t]*=[ \t]*(.*?)[ \t]*\r?\n[ \t]*\[Interface\]")
            .unwrap()
    })
}

fn remove_comment_lines(text: &str) -> String {
    text.split('\n')
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.starts_with('#') && !trimmed.starts_with("//")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn split_segment_by_prefix(text: &str) -> Vec<String> {
    let starts: Vec<usize> = split_pattern().find_iter(text).map(|m| m.start()).collect();
    if starts.is_empty() {
        return vec![text.to_string()];
    }
    let mut result = Vec::with_capacity(starts.len());
    for i in 0..starts.len() {
        let start = starts[i];
        let end = if i + 1 < starts.len() {
            starts[i + 1]
        } else {
            text.len()
        };
        result.push(text[start..end].to_string());
    }
    result
}

fn split_by_prefix(text: &str) -> Vec<String> {
    let mut result = Vec::new();
    for segment in separator_pattern().split(text) {
        let cleaned = remove_comment_lines(segment);
        result.extend(split_segment_by_prefix(&cleaned));
    }
    result
}

pub fn expand_decoded_config(configs: &str) -> Vec<String> {
    let step1 = box_separator_pattern().replace_all(configs, "\n");
    let step2 = conf_name_pattern().replace_all(&step1, "[Interface]\nName = $1");

    let mut configs2 = Vec::new();
    for line in step2.split('\n') {
        if separator_pattern().is_match(line) {
            configs2.push(line.to_string());
            continue;
        }
        let decoded = decode_base64_fault_tolerant(line).unwrap_or_else(|_| line.to_string());
        for sub in decoded.replace('\r', "\n").split('\n') {
            configs2.push(sub.to_string());
        }
    }

    let joined = configs2.join("\n");
    let mut res = Vec::new();
    for c in split_by_prefix(&joined) {
        let tc = c.trim();
        if tc.is_empty() || tc.starts_with('#') || tc.starts_with('/') {
            continue;
        }
        res.push(tc.to_string());
    }
    res
}

// ============================================================================
// TLS, Reality, ECH, Fragment, Mux, Dialer, Transport (common.go)
// ============================================================================

pub fn is_reality(decoded: &HashMap<String, String>) -> bool {
    decoded.get("security").map(String::as_str) == Some("reality")
        || decoded.get("tls").map(String::as_str) == Some("reality")
}

pub fn get_reality_key_share(decoded: &HashMap<String, String>) -> String {
    let mut ks = get_one_of_default(decoded, "", &["keyshare"]);
    if ks.is_empty() {
        let a = decoded.get("key_share").map(String::as_str).unwrap_or("");
        let b = decoded.get("keyShare").map(String::as_str).unwrap_or("");
        ks = format!("{a}{b}");
    }
    ks.to_lowercase()
}

pub fn get_reality_options(decoded: &HashMap<String, String>) -> Value {
    let mut m = Map::new();
    m.insert("enabled".to_string(), Value::Bool(true));
    if let Some(pbk) = decoded.get("pbk").filter(|s| !s.is_empty()) {
        m.insert("public_key".to_string(), Value::String(pbk.clone()));
    }
    if let Some(sid) = decoded.get("sid").filter(|s| !s.is_empty()) {
        m.insert("short_id".to_string(), Value::String(sid.clone()));
    }
    let ks = get_reality_key_share(decoded);
    if !ks.is_empty() {
        m.insert("key_share".to_string(), Value::String(ks));
    }
    Value::Object(m)
}

pub fn get_tls_server_name(decoded: &HashMap<String, String>) -> String {
    if let Some(sni) = decoded.get("sni").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        return sni.to_string();
    }
    if let Some(host_raw) = decoded.get("host") {
        let first = host_raw.split(',').next().unwrap_or("").trim();
        if !first.is_empty() {
            if let Some((h, _)) = split_host_port(first) {
                return h;
            }
            return first.to_string();
        }
    }
    decoded.get("add").cloned().unwrap_or_default()
}

pub fn parse_cipher_suites(value: &str) -> Vec<String> {
    let mut suites = Vec::new();
    for name in value.split([':', ',']) {
        let name = name.trim();
        if KNOWN_CIPHER_SUITES.contains(&name) {
            suites.push(name.to_string());
        }
    }
    suites
}

/// Parses Xray's `pinnedPeerCertSha256` into base64 strings matching Go's `badoption.Listable[[]byte]`.
pub fn parse_pinned_cert_sha256_b64(pins: &str) -> Vec<String> {
    let mut out = Vec::new();
    for pin in pins.split(',') {
        let cleaned: String = pin.trim().replace(':', "");
        if cleaned.len() == 64 {
            if let Some(bytes) = decode_hex(&cleaned) {
                if bytes.len() == 32 {
                    out.push(B64_STD.encode(bytes));
                }
            }
        }
    }
    out
}

pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

pub fn get_ech_options(value: &str) -> Value {
    let mut opts = Map::new();
    opts.insert("enabled".to_string(), Value::Bool(true));
    let value = value.trim();
    if let Some(scheme) = value.find("://") {
        if let Some(plus) = value[..scheme].rfind(['+', ' ']) {
            let qsn = value[..plus].trim();
            if !qsn.is_empty() {
                opts.insert(
                    "query_server_name".to_string(),
                    Value::String(qsn.to_string()),
                );
            }
        }
        return Value::Object(opts);
    }
    if value.len() > 5 {
        let cfg = if value.contains("-----BEGIN ECH CONFIGS-----") {
            value.to_string()
        } else {
            format!(
                "-----BEGIN ECH CONFIGS-----\n{}\n-----END ECH CONFIGS-----",
                value.replace(' ', "+")
            )
        };
        opts.insert("config".to_string(), json!([cfg]));
    }
    Value::Object(opts)
}

pub fn get_alpn_version(alpn: &[String]) -> i32 {
    match alpn.first().map(String::as_str) {
        Some("h3") => 3,
        Some("h2") => 2,
        _ => 1,
    }
}

pub fn get_tls_options(decoded: &HashMap<String, String>) -> Option<Map<String, Value>> {
    let tls_val = decoded.get("tls").map(String::as_str).unwrap_or("");
    let sec_val = decoded.get("security").map(String::as_str).unwrap_or("");
    if !(tls_val == "tls" || sec_val == "tls" || is_reality(decoded)) {
        return None;
    }

    let server_name = get_tls_server_name(decoded);
    let mut fp = decoded.get("fp").cloned().unwrap_or_default();
    if fp.is_empty() && is_reality(decoded) {
        fp = "chrome".to_string();
    }
    let insecure_str = get_one_of_default(decoded, "false", &["insecure", "allowinsecure"]);
    let insecure = insecure_str == "true" || insecure_str == "1";
    let disable_sni = !get_one_of_default(decoded, "", &["nosni"]).is_empty();

    let mut tls = Map::new();
    tls.insert("enabled".to_string(), Value::Bool(true));
    if !server_name.is_empty() {
        tls.insert("server_name".to_string(), Value::String(server_name));
    }
    if insecure {
        tls.insert("insecure".to_string(), Value::Bool(true));
    }
    if disable_sni {
        tls.insert("disable_sni".to_string(), Value::Bool(true));
    }
    if let Some(ech) = decoded.get("ech") {
        tls.insert("ech".to_string(), get_ech_options(ech));
    }
    if let Some(pcs) = decoded.get("pcs") {
        let hashes = parse_pinned_cert_sha256_b64(pcs);
        if !hashes.is_empty() {
            tls.insert("certificate_sha256".to_string(), json!(hashes));
        }
    }
    let cs_val = get_one_of_default(decoded, "", &["cipherSuites", "cipher_suites", "cs"]);
    let suites = parse_cipher_suites(&cs_val);
    if !suites.is_empty() {
        tls.insert("cipher_suites".to_string(), json!(suites));
    }

    let mut alpn_vec: Vec<String> = Vec::new();
    if let Some(alpn) = decoded.get("alpn").filter(|s| !s.is_empty()) {
        // Matches Go common.go:106-114 where `getOneOfN(decoded, "net")` had no header keys
        // and always returned "net", so ALPN always split the `alpn` value by comma.
        alpn_vec = alpn.split(',').map(str::to_string).collect();
        tls.insert("alpn".to_string(), json!(alpn_vec));
    }

    let use_utls = !fp.is_empty() && !disable_sni && get_alpn_version(&alpn_vec) != 3;
    if use_utls {
        tls.insert(
            "utls".to_string(),
            json!({
                "enabled": true,
                "fingerprint": fp,
            }),
        );
    }

    Some(tls)
}

pub fn get_fragment_options(decoded: &HashMap<String, String>) -> Option<Map<String, Value>> {
    let mut size = String::new();
    let mut sleep = String::new();
    let fragment = decoded.get("fragment").map(String::as_str).unwrap_or("");
    if !fragment.is_empty() {
        let splt: Vec<&str> = fragment.split(',').collect();
        if splt.len() > 2 {
            if splt[0] == "tlshello" {
                size = splt[1].to_string();
                sleep = splt[2].to_string();
            } else {
                size = splt[0].to_string();
                sleep = splt[1].to_string();
            }
        }
    } else {
        size = decoded.get("fgsize").cloned().unwrap_or_default();
        sleep = decoded.get("fgsleep").cloned().unwrap_or_default();
    }
    if size.is_empty() && sleep.is_empty() {
        return None;
    }
    let mut m = Map::new();
    if !size.is_empty() {
        m.insert("enabled".to_string(), Value::Bool(true));
        m.insert("size".to_string(), Value::String(size));
    }
    if !sleep.is_empty() {
        m.insert("sleep".to_string(), Value::String(sleep));
    }
    Some(m)
}

pub fn apply_dialer_options(decoded: &HashMap<String, String>, obj: &mut Map<String, Value>) {
    let frag = get_fragment_options(decoded);
    let frag_enabled = frag
        .as_ref()
        .and_then(|f| f.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if let Some(f) = frag {
        obj.insert("tls_fragment".to_string(), Value::Object(f));
    }
    let tfo = !frag_enabled && to_bool(&get_one_of_default(decoded, "", &["tfo", "tcp_fast_open"]), false);
    if tfo {
        obj.insert("tcp_fast_open".to_string(), Value::Bool(true));
    }
}

pub fn get_mux_options(decoded: &HashMap<String, String>) -> Option<Value> {
    let protocol = decoded.get("muxtype").map(String::as_str).unwrap_or("");
    if protocol.is_empty() {
        return None;
    }
    let mut m = Map::new();
    m.insert("enabled".to_string(), Value::Bool(true));
    m.insert("protocol".to_string(), Value::String(protocol.to_string()));
    let max_c = to_int(decoded.get("muxmaxc").map(String::as_str).unwrap_or(""));
    if max_c != 0 {
        m.insert("max_connections".to_string(), json!(max_c));
    }
    let max_s = to_int(decoded.get("muxsmax").map(String::as_str).unwrap_or(""));
    if max_s != 0 {
        m.insert("max_streams".to_string(), json!(max_s));
    }
    let min_s = to_int(decoded.get("mux").map(String::as_str).unwrap_or(""));
    if min_s != 0 {
        m.insert("min_streams".to_string(), json!(min_s));
    }
    if decoded.get("muxpad").map(String::as_str) == Some("true") {
        m.insert("padding".to_string(), Value::Bool(true));
    }
    let muxup = decoded.get("muxup").map(String::as_str).unwrap_or("");
    let muxdown = decoded.get("muxdown").map(String::as_str).unwrap_or("");
    if !muxup.is_empty() && !muxdown.is_empty() {
        let mut brutal = Map::new();
        brutal.insert("enabled".to_string(), Value::Bool(true));
        let up = to_int(muxup);
        let down = to_int(muxdown);
        if up != 0 {
            brutal.insert("up_mbps".to_string(), json!(up));
        }
        if down != 0 {
            brutal.insert("down_mbps".to_string(), json!(down));
        }
        m.insert("brutal".to_string(), Value::Object(brutal));
    }
    Some(Value::Object(m))
}

// ============================================================================
// XHTTP extra snake_case conversion (xhttp_extra.go)
// ============================================================================

pub fn camel_to_snake(key: &str) -> String {
    let chars: Vec<char> = key.chars().collect();
    let mut out = String::with_capacity(key.len() + 4);
    for (i, &r) in chars.iter().enumerate() {
        if r.is_uppercase() {
            let prev_lower = i > 0 && (chars[i - 1].is_lowercase() || chars[i - 1].is_ascii_digit());
            let acronym_end = i > 0
                && chars[i - 1].is_uppercase()
                && i + 1 < chars.len()
                && chars[i + 1].is_lowercase();
            if (prev_lower || acronym_end) && chars[i - 1] != '_' {
                out.push('_');
            }
            for lc in r.to_lowercase() {
                out.push(lc);
            }
        } else {
            out.push(r);
        }
    }
    out
}

fn snake_keys(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                let sk = camel_to_snake(&k);
                if sk == "headers" {
                    out.insert(sk, v);
                } else {
                    out.insert(sk, snake_keys(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.into_iter().map(snake_keys).collect()),
        other => other,
    }
}

pub fn xray_extra_to_snake(extra: &str) -> Result<Value, String> {
    let parsed: Value = serde_json::from_str(extra).map_err(|e| e.to_string())?;
    Ok(snake_keys(parsed))
}

const XHTTP_BASE_KEYS: &[&str] = &[
    "host",
    "path",
    "headers",
    "domain_strategy",
    "x_padding_bytes",
    "no_grpc_header",
    "no_sse_header",
    "sc_max_each_post_bytes",
    "sc_min_posts_interval_ms",
    "sc_max_buffered_posts",
    "sc_stream_up_server_secs",
    "xmux",
    "x_padding_obfs_mode",
    "x_padding_key",
    "x_padding_header",
    "x_padding_placement",
    "x_padding_method",
    "uplink_http_method",
    "session_placement",
    "session_key",
    "seq_placement",
    "seq_key",
    "uplink_data_placement",
    "uplink_data_key",
    "uplink_chunk_size",
];

fn copy_xhttp_base(src: &Map<String, Value>, dst: &mut Map<String, Value>) {
    for &k in XHTTP_BASE_KEYS {
        if let Some(v) = src.get(k) {
            if !v.is_null() {
                dst.insert(k.to_string(), v.clone());
            }
        }
    }
}

fn value_as_string_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect(),
        Some(Value::String(s)) if !s.is_empty() => vec![s.clone()],
        _ => Vec::new(),
    }
}

// ============================================================================
// XDrive transport (xdrive.go)
// ============================================================================

fn get_xdrive_transport(decoded: &HashMap<String, String>) -> Result<Value, String> {
    let content = decoded.get("xdrive").map(String::as_str).unwrap_or("");
    if content.is_empty() {
        return Err("xdrive: missing the xdrive parameter".to_string());
    }
    let parsed: Value = serde_json::from_str(content)
        .map_err(|e| format!("xdrive: parse the xdrive parameter: {e}"))?;
    let Some(src) = parsed.as_object() else {
        return Err("xdrive: parse the xdrive parameter: expected object".to_string());
    };

    // Case-insensitive lookup helper matching Go's encoding/json struct unmarshaling
    fn find_ci<'a>(obj: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
        obj.get(name)
            .or_else(|| obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v))
    }

    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("xdrive".to_string()));

    let str_fields = [
        ("service", "service"),
        ("remoteFolder", "remote_folder"),
        ("address", "fronting_address"),
    ];
    for (from, to) in str_fields {
        if let Some(s) = find_ci(src, from).and_then(Value::as_str) {
            if !s.is_empty() {
                out.insert(to.to_string(), Value::String(s.to_string()));
            }
        }
    }
    if let Some(secrets) = find_ci(src, "secrets") {
        if let Some(arr) = secrets.as_array() {
            if !arr.is_empty() {
                out.insert("secrets".to_string(), Value::Array(arr.clone()));
            }
        }
    }
    let num_fields = [
        ("segmentBytes", "segment_bytes"),
        ("flushIntervalMs", "flush_interval_ms"),
        ("pollIntervalMs", "poll_interval_ms"),
        ("maxPollIntervalMs", "max_poll_interval_ms"),
        ("sessionTtlSeconds", "session_ttl_seconds"),
        ("concurrency", "concurrency"),
        ("eagerWindowMs", "eager_window_ms"),
        ("holeTimeoutMs", "hole_timeout_ms"),
        ("port", "fronting_port"),
    ];
    for (from, to) in num_fields {
        if let Some(v) = find_ci(src, from) {
            if let Some(n) = v.as_u64() {
                if n != 0 {
                    out.insert(to.to_string(), json!(n));
                }
            }
        }
    }
    if let Some(tmpl) = find_ci(src, "template") {
        if !tmpl.is_null() {
            out.insert("template".to_string(), tmpl.clone());
        }
    }
    if let Some(s3) = find_ci(src, "s3").and_then(Value::as_object) {
        let mut s3_out = Map::new();
        for (from, to) in [
            ("endpoint", "endpoint"),
            ("region", "region"),
            ("bucket", "bucket"),
        ] {
            if let Some(s) = find_ci(s3, from).and_then(Value::as_str) {
                if !s.is_empty() {
                    s3_out.insert(to.to_string(), Value::String(s.to_string()));
                }
            }
        }
        if let Some(ps) = find_ci(s3, "pathStyle").and_then(Value::as_bool) {
            s3_out.insert("path_style".to_string(), Value::Bool(ps));
        }
        out.insert("s3".to_string(), Value::Object(s3_out));
    }
    if let Some(xmux) = find_ci(src, "xmux").and_then(Value::as_object) {
        let mut xm_out = Map::new();
        for (from, to) in [
            ("maxConcurrency", "max_concurrency"),
            ("maxConnections", "max_connections"),
            ("cMaxReuseTimes", "c_max_reuse_times"),
            ("hMaxRequestTimes", "h_max_request_times"),
            ("hMaxReusableSecs", "h_max_reusable_secs"),
            ("hKeepAlivePeriod", "h_keep_alive_period"),
        ] {
            if let Some(v) = find_ci(xmux, from) {
                if !v.is_null() {
                    xm_out.insert(to.to_string(), v.clone());
                }
            }
        }
        out.insert("xmux".to_string(), Value::Object(xm_out));
    }

    Ok(Value::Object(out))
}

// ============================================================================
// V2Ray transport options (common.go:getTransportOptions)
// ============================================================================

pub fn get_transport_options(decoded: &mut HashMap<String, String>) -> Result<Option<Value>, String> {
    let host = decoded.get("host").cloned().unwrap_or_default();
    let mut net = decoded.get("net").cloned().unwrap_or_default();
    let mut path = decoded.get("path").cloned().unwrap_or_default();

    if net.is_empty() {
        net = decoded.get("type").cloned().unwrap_or_default();
    }
    if path.is_empty() {
        path = decoded.get("servicename").cloned().unwrap_or_default();
    }
    if net == "raw" || net.is_empty() {
        net = "tcp".to_string();
    }

    let mut raw_http = false;
    if (decoded.get("type").map(String::as_str) == Some("http")
        || decoded.get("headertype").map(String::as_str) == Some("http"))
        && net == "tcp"
    {
        net = "http".to_string();
        raw_http = true;
    }

    match net.as_str() {
        "tcp" => Ok(None),
        "http" => {
            let mut m = Map::new();
            m.insert("type".to_string(), Value::String("http".to_string()));
            if decoded.get("security").map(String::as_str) != Some("tls") || raw_http {
                m.insert("method".to_string(), Value::String("GET".to_string()));
            }
            if raw_http {
                m.insert("version".to_string(), json!(1));
                m.insert(
                    "headers".to_string(),
                    json!({
                        "Sec-CH-UA": [r#""Chromium";v="144", "Not:A-Brand";v="24", "Google Chrome";v="144""#],
                        "Sec-CH-UA-Mobile": ["?0"],
                        "Sec-CH-UA-Platform": [r#""Windows""#],
                        "Sec-Fetch-Mode": ["no-cors"],
                        "Sec-Fetch-Dest": ["empty"],
                        "Sec-Fetch-Site": ["none"],
                        "Sec-Fetch-User": ["?1"],
                        "Accept-Encoding": ["gzip, deflate"],
                        "Connection": ["keep-alive"],
                        "Pragma": ["no-cache"],
                    }),
                );
            }
            if !host.is_empty() {
                m.insert("host".to_string(), json!([host]));
            }
            let http_path = if path.is_empty() { "/".to_string() } else { path };
            m.insert("path".to_string(), Value::String(http_path));
            Ok(Some(Value::Object(m)))
        }
        "httpupgrade" => {
            decoded.insert("alpn".to_string(), "http/1.1".to_string());
            let mut m = Map::new();
            m.insert("type".to_string(), Value::String("httpupgrade".to_string()));
            if !host.is_empty() {
                m.insert("host".to_string(), Value::String(host));
            }
            if !path.is_empty() {
                if !path.starts_with('/') {
                    path.insert(0, '/');
                }
                let parsed = parse_go_url(&path)?;
                let final_path = if parsed.raw_query.is_empty() {
                    parsed.path
                } else {
                    format!("{}?{}", parsed.path, parsed.raw_query)
                };
                m.insert("path".to_string(), Value::String(final_path));
            }
            Ok(Some(Value::Object(m)))
        }
        "ws" => {
            decoded.insert("alpn".to_string(), "http/1.1".to_string());
            let mut m = Map::new();
            m.insert("type".to_string(), Value::String("ws".to_string()));
            if !host.is_empty() {
                m.insert("headers".to_string(), json!({ "Host": [host] }));
            }
            if !path.is_empty() {
                if !path.starts_with('/') {
                    path.insert(0, '/');
                }
                let parsed = parse_go_url(&path)?;
                m.insert(
                    "early_data_header_name".to_string(),
                    Value::String("Sec-WebSocket-Protocol".to_string()),
                );
                let mut pairs = parse_query_pairs(&parsed.raw_query);
                let mut max_early_data: u32 = 0;
                let mut ed_removed = false;
                if let Some((_, val)) = pairs.iter().find(|(k, _)| k == "ed") {
                    if let Ok(ed) = val.parse::<u32>() {
                        max_early_data = ed;
                        ed_removed = true;
                    }
                }
                if ed_removed {
                    pairs.retain(|(k, _)| k != "ed");
                }
                if max_early_data > 0 {
                    m.insert("max_early_data".to_string(), json!(max_early_data));
                }
                let final_path = if ed_removed {
                    let mut sorted: BTreeMap<String, Vec<String>> = BTreeMap::new();
                    for (k, v) in pairs {
                        sorted.entry(k).or_default().push(v);
                    }
                    let mut qparts = Vec::new();
                    for (k, vals) in sorted {
                        for v in vals {
                            qparts.push(format!(
                                "{}={}",
                                query_encode_component(&k),
                                query_encode_component(&v)
                            ));
                        }
                    }
                    if qparts.is_empty() {
                        parsed.path
                    } else {
                        format!("{}?{}", parsed.path, qparts.join("&"))
                    }
                } else if parsed.raw_query.is_empty() {
                    parsed.path
                } else {
                    format!("{}?{}", parsed.path, parsed.raw_query)
                };
                m.insert("path".to_string(), Value::String(final_path));
            }
            Ok(Some(Value::Object(m)))
        }
        "grpc" => {
            decoded.insert("alpn".to_string(), "h2".to_string());
            let mut m = Map::new();
            m.insert("type".to_string(), Value::String("grpc".to_string()));
            if !path.is_empty() {
                m.insert("service_name".to_string(), Value::String(path));
            }
            m.insert("idle_timeout".to_string(), Value::String("15s".to_string()));
            m.insert("ping_timeout".to_string(), Value::String("15s".to_string()));
            Ok(Some(Value::Object(m)))
        }
        "quic" => {
            decoded.insert("alpn".to_string(), "h3".to_string());
            Ok(Some(json!({ "type": "quic" })))
        }
        "xdrive" => Ok(Some(get_xdrive_transport(decoded)?)),
        "xhttp" => {
            let mut m = Map::new();
            m.insert("type".to_string(), Value::String("xhttp".to_string()));
            let mode = get_one_of_default(decoded, "auto", &["mode"]);
            m.insert("mode".to_string(), Value::String(mode));
            if !host.is_empty() {
                m.insert("host".to_string(), Value::String(host.clone()));
            }
            if !path.is_empty() {
                m.insert("path".to_string(), Value::String(path.clone()));
            }

            if let Some(extra) = decoded.get("extra").cloned() {
                let snake = xray_extra_to_snake(&extra)?;
                let Some(extra_obj) = snake.as_object() else {
                    return Err("xhttp extra must be a JSON object".to_string());
                };
                // Replace base options with extra's base options, keeping fallback host/path
                for &k in XHTTP_BASE_KEYS {
                    m.remove(k);
                }
                copy_xhttp_base(extra_obj, &mut m);
                if m.get("host").and_then(Value::as_str).unwrap_or("").is_empty() && !host.is_empty() {
                    m.insert("host".to_string(), Value::String(host.clone()));
                }
                if m.get("path").and_then(Value::as_str).unwrap_or("").is_empty() && !path.is_empty() {
                    m.insert("path".to_string(), Value::String(path.clone()));
                }

                if let Some(dl_obj) = extra_obj.get("download_settings").and_then(Value::as_object) {
                    let mut dl_out = Map::new();
                    copy_xhttp_base(dl_obj, &mut dl_out);
                    if let Some(xs) = dl_obj.get("xhttp_settings").and_then(Value::as_object) {
                        if let Some(p) = xs.get("path").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                            dl_out.insert("path".to_string(), Value::String(p.to_string()));
                        }
                        if let Some(h) = xs.get("host").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                            dl_out.insert("host".to_string(), Value::String(h.to_string()));
                        }
                        if let Some(hdrs) = xs.get("headers").and_then(Value::as_object) {
                            if !hdrs.is_empty() {
                                dl_out.insert("headers".to_string(), Value::Object(hdrs.clone()));
                            }
                        }
                    }
                    if let Some(addr) = dl_obj.get("address").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                        dl_out.insert("server".to_string(), Value::String(addr.to_string()));
                    }
                    if let Some(port) = dl_obj.get("port").and_then(Value::as_u64).filter(|&p| p > 0) {
                        dl_out.insert("server_port".to_string(), json!(port as u16));
                    }
                    if dl_out.get("path").and_then(Value::as_str).unwrap_or("").is_empty() && !path.is_empty() {
                        dl_out.insert("path".to_string(), Value::String(path.clone()));
                    }

                    let sec = dl_obj.get("security").and_then(Value::as_str).unwrap_or("");
                    if sec == "tls" {
                        if let Some(ts) = dl_obj.get("tls_settings").and_then(Value::as_object) {
                            let mut tls_out = Map::new();
                            tls_out.insert("enabled".to_string(), Value::Bool(true));
                            let alpn = value_as_string_list(ts.get("alpn"));
                            if !alpn.is_empty() {
                                tls_out.insert("alpn".to_string(), json!(alpn));
                            }
                            if ts.get("allow_insecure").and_then(Value::as_bool).unwrap_or(false) {
                                tls_out.insert("insecure".to_string(), Value::Bool(true));
                            }
                            if let Some(sni) = ts.get("server_name").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                                tls_out.insert("server_name".to_string(), Value::String(sni.to_string()));
                            }
                            if let Some(pcs) = ts.get("pinned_peer_cert_sha256").and_then(Value::as_str) {
                                let hashes = parse_pinned_cert_sha256_b64(pcs);
                                if !hashes.is_empty() {
                                    tls_out.insert("certificate_sha256".to_string(), json!(hashes));
                                }
                            }
                            if let Some(fp) = ts.get("fingerprint").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                                if get_alpn_version(&alpn) != 3 {
                                    tls_out.insert(
                                        "utls".to_string(),
                                        json!({ "enabled": true, "fingerprint": fp }),
                                    );
                                }
                            }
                            dl_out.insert("tls".to_string(), Value::Object(tls_out));
                        }
                    }
                    if sec == "reality" {
                        if let Some(rs) = dl_obj.get("reality_settings").and_then(Value::as_object) {
                            let mut tls_out = Map::new();
                            tls_out.insert("enabled".to_string(), Value::Bool(true));
                            let mut rl_out = Map::new();
                            rl_out.insert("enabled".to_string(), Value::Bool(true));
                            if let Some(pbk) = rs.get("public_key").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                                rl_out.insert("public_key".to_string(), Value::String(pbk.to_string()));
                            }
                            if let Some(sid) = rs.get("short_id").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                                rl_out.insert("short_id".to_string(), Value::String(sid.to_string()));
                            }
                            let ks = rs
                                .get("key_share")
                                .and_then(Value::as_str)
                                .map(str::to_lowercase)
                                .filter(|s| !s.is_empty())
                                .unwrap_or_else(|| get_reality_key_share(decoded));
                            if !ks.is_empty() {
                                rl_out.insert("key_share".to_string(), Value::String(ks));
                            }
                            tls_out.insert("reality".to_string(), Value::Object(rl_out));
                            if let Some(sni) = rs.get("server_name").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                                tls_out.insert("server_name".to_string(), Value::String(sni.to_string()));
                            }
                            if let Some(fp) = rs.get("fingerprint").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                                tls_out.insert(
                                    "utls".to_string(),
                                    json!({ "enabled": true, "fingerprint": fp }),
                                );
                            }
                            dl_out.insert("tls".to_string(), Value::Object(tls_out));
                        }
                    }
                    m.insert("download".to_string(), Value::Object(dl_out));
                }
            }
            Ok(Some(Value::Object(m)))
        }
        other => Err(format!("unknown transport type: {other}")),
    }
}
