//! Bidirectional Xray JSON <-> Share Links converter matching `v2/config/xray_json.go`,
//! `cmd/cmd_config_parse.go`, and `github.com/xtls/libxray/share`.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use url::Url;

const XRAY_SHARE_PROTOCOLS: &[&str] = &[
    "vless",
    "vmess",
    "trojan",
    "shadowsocks",
    "socks",
    "hysteria",
];

const XRAY_SERVERLESS_PROTOCOLS: &[&str] = &[
    "freedom",
    "direct",
    "blackhole",
    "block",
    "dns",
    "loopback",
];

fn is_generic_xray_tag(tag: &str) -> bool {
    if tag == "proxy" {
        return true;
    }
    match tag.strip_prefix("proxy-") {
        Some(rest) => !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()),
        None => false,
    }
}

const SHARE_SCHEMES: &[&str] = &[
    "vless://",
    "vmess://",
    "socks://",
    "ss://",
    "trojan://",
    "hysteria2://",
    "hy2://",
];

/// Converts decoded Xray JSON (single config object or subscription array of configs) into share links.
/// Returns `(links_newline_joined, is_xray_and_non_empty)`.
pub fn xray_json_value_to_share_links(parsed: &Value) -> (String, bool) {
    let configs: Vec<&Map<String, Value>> = match parsed {
        Value::Object(map) => vec![map],
        Value::Array(arr) => {
            let mut list = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(obj) = item.as_object() else {
                    return (String::new(), false);
                };
                list.push(obj);
            }
            list
        }
        _ => return (String::new(), false),
    };

    struct Candidate {
        link: String,
        title: String,
        generic: bool,
    }
    let mut candidates: Vec<Candidate> = Vec::new();
    let mut named: HashSet<String> = HashSet::new();
    let mut is_xray = false;

    for config in configs {
        let Some(outbounds) = config.get("outbounds").and_then(|v| v.as_array()) else {
            continue;
        };
        let mut proxies: Vec<&Map<String, Value>> = Vec::new();
        for item in outbounds {
            let Some(outbound) = item.as_object() else {
                continue;
            };
            let protocol = outbound
                .get("protocol")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if protocol.is_empty()
                || outbound
                    .get("type")
                    .map(|v| !v.is_null())
                    .unwrap_or(false)
            {
                continue;
            }
            is_xray = true;
            if XRAY_SHARE_PROTOCOLS.contains(&protocol) {
                proxies.push(outbound);
            }
        }
        if proxies.is_empty() {
            let link = xray_serverless_link(config);
            if !link.is_empty() {
                let title = val_str(config, "remarks").trim().to_string();
                if !title.is_empty() {
                    let conn = link.split_once('#').map_or(link.as_str(), |(c, _)| c);
                    named.insert(conn.to_string());
                }
                candidates.push(Candidate {
                    link,
                    title,
                    generic: false,
                });
            }
        }
        let single_named = proxies.len() == 1 && !xray_aggregate_config(config);
        for outbound in proxies {
            let link = xray_outbound_share_link(outbound);
            if link.is_empty() {
                continue;
            }
            let tag = val_str(outbound, "tag");
            let generic = is_generic_xray_tag(tag);
            let title = if single_named {
                val_str(config, "remarks").trim().to_string()
            } else {
                String::new()
            };
            if !title.is_empty() {
                let conn = link.split_once('#').map_or(link.as_str(), |(c, _)| c);
                named.insert(conn.to_string());
            }
            candidates.push(Candidate {
                link,
                title,
                generic,
            });
        }
    }

    let mut links = Vec::new();
    let mut seen = HashSet::new();
    for item in candidates {
        let connection = item
            .link
            .split_once('#')
            .map_or(item.link.as_str(), |(c, _)| c);
        if item.title.is_empty() && item.generic && named.contains(connection) {
            continue;
        }
        let mut link = if !item.title.is_empty() {
            format!("{connection}#{}", encode_fragment_go(&item.title))
        } else {
            item.link
        };
        if link.starts_with("vmess://") {
            link = vmess_uri_to_v2rayn(&link);
        }
        if !link.is_empty() && seen.insert(link.clone()) {
            links.push(link);
        }
    }

    let ok = is_xray && !links.is_empty();
    (links.join("\n"), ok)
}

fn xray_serverless_link(config: &Map<String, Value>) -> String {
    let mut direct: HashMap<&str, &Map<String, Value>> = HashMap::new();
    let mut first: Option<&Map<String, Value>> = None;
    let Some(outbounds) = config.get("outbounds").and_then(Value::as_array) else {
        return String::new();
    };
    for (i, item) in outbounds.iter().enumerate() {
        let Some(outbound) = item.as_object() else {
            return String::new();
        };
        let protocol = val_str(outbound, "protocol");
        if !XRAY_SERVERLESS_PROTOCOLS.contains(&protocol) {
            return String::new();
        }
        if protocol != "freedom" && protocol != "direct" {
            continue;
        }
        if i == 0 {
            first = Some(outbound);
        }
        let tag = val_str(outbound, "tag");
        if !tag.is_empty() {
            direct.insert(tag, outbound);
        }
    }
    let mut tcp_outbound = first;
    if let Some(tag) = xray_routed_tag(config, "tcp", "tls", &direct) {
        tcp_outbound = direct.get(tag).copied();
    }
    if let Some(ob) = tcp_outbound {
        tcp_outbound = Some(xray_follow_fallback(&direct, ob));
    }
    let mut udp_outbound = tcp_outbound;
    if let Some(tag) = xray_routed_tag(config, "udp", "quic", &direct) {
        if let Some(&ob) = direct.get(tag) {
            udp_outbound = Some(xray_follow_fallback(&direct, ob));
        }
    }
    let mut final_mask = Map::new();
    if let Some(masks) = tcp_outbound
        .and_then(xray_finalmask)
        .and_then(|fm| fm.get("tcp"))
        .filter(|v| !v.is_null())
    {
        final_mask.insert("tcp".to_string(), masks.clone());
    }
    if let Some(masks) = udp_outbound
        .and_then(xray_finalmask)
        .and_then(|fm| fm.get("udp"))
        .filter(|v| !v.is_null())
    {
        final_mask.insert("udp".to_string(), masks.clone());
    }
    let mut link = "direct://".to_string();
    if !final_mask.is_empty() {
        let Ok(content) = serde_json::to_string(&Value::Object(final_mask)) else {
            return String::new();
        };
        link = with_query(&link, "fm", &content);
    }
    if let Some(ob) = tcp_outbound {
        link = with_dial_mode(&link, ob);
    }
    if link == "direct://" {
        return String::new();
    }
    if let Some(name) = tcp_outbound
        .map(|ob| val_str(ob, "tag"))
        .filter(|s| !s.is_empty())
    {
        link.push('#');
        link.push_str(&encode_fragment_go(name));
    }
    link
}

fn xray_routed_tag<'a>(
    config: &'a Map<String, Value>,
    network: &str,
    protocol: &str,
    direct: &HashMap<&str, &'a Map<String, Value>>,
) -> Option<&'a str> {
    let rules = config
        .get("routing")
        .and_then(Value::as_object)
        .and_then(|r| r.get("rules"))
        .and_then(Value::as_array)?;
    for item in rules {
        let Some(rule) = item.as_object() else {
            continue;
        };
        let tag = val_str(rule, "outboundTag");
        if !direct.contains_key(tag) {
            continue;
        }
        let specific = [
            "domain",
            "domains",
            "inboundTag",
            "source",
            "sourceIP",
            "sourcePort",
            "localIP",
            "localPort",
            "user",
            "attrs",
            "process",
            "vlessRoute",
        ]
        .iter()
        .any(|key| rule.get(*key).is_some_and(|v| !v.is_null()));
        if specific {
            continue;
        }
        if let Some(value) = rule.get("network") {
            if !xray_any_or_has(&xray_strings(value), network) {
                continue;
            }
        }
        if let Some(value) = rule.get("protocol") {
            if !xray_list_has(&xray_strings(value), protocol) {
                continue;
            }
        }
        if let Some(value) = rule.get("ip") {
            let ips = xray_strings(value);
            if !xray_list_has(&ips, "0.0.0.0/0") && !xray_list_has(&ips, "::/0") {
                continue;
            }
        }
        if let Some(value) = rule.get("port") {
            if !xray_ports_include(value, 443) {
                continue;
            }
        }
        return Some(tag);
    }
    None
}

fn xray_follow_fallback<'a>(
    direct: &HashMap<&str, &'a Map<String, Value>>,
    mut outbound: &'a Map<String, Value>,
) -> &'a Map<String, Value> {
    let mut seen: HashSet<&str> = HashSet::new();
    seen.insert(val_str(outbound, "tag"));
    loop {
        let next = outbound
            .get("streamSettings")
            .and_then(Value::as_object)
            .and_then(|s| s.get("sockopt"))
            .and_then(Value::as_object)
            .and_then(|so| so.get("fallback"))
            .and_then(Value::as_object)
            .and_then(|fb| fb.get("noResponseFallbackDialerProxy"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if next.is_empty() || seen.contains(next) {
            return outbound;
        }
        let Some(&target) = direct.get(next) else {
            return outbound;
        };
        seen.insert(next);
        outbound = target;
    }
}

fn xray_finalmask(outbound: &Map<String, Value>) -> Option<&Map<String, Value>> {
    outbound
        .get("streamSettings")
        .and_then(Value::as_object)
        .and_then(|s| s.get("finalmask"))
        .and_then(Value::as_object)
}

fn xray_strings(value: &Value) -> Vec<&str> {
    match value {
        Value::String(s) => s.split(',').collect(),
        Value::Array(arr) => arr.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

fn xray_any_or_has(list: &[&str], want: &str) -> bool {
    if list.iter().any(|item| !item.trim().is_empty()) {
        xray_list_has(list, want)
    } else {
        true
    }
}

fn xray_list_has(list: &[&str], want: &str) -> bool {
    list.iter()
        .any(|item| item.trim().eq_ignore_ascii_case(want))
}

fn xray_ports_include(value: &Value, port: i32) -> bool {
    if let Value::Number(n) = value {
        return n.as_f64().is_some_and(|f| (f as i64) == port as i64);
    }
    let Some(text) = value.as_str() else {
        return false;
    };
    for part in text.split(',') {
        let trimmed = part.trim();
        let (low, high) = match trimmed.split_once('-') {
            Some((l, h)) => (l.trim(), Some(h.trim())),
            None => (trimmed, None),
        };
        let Ok(from) = low.parse::<i32>() else {
            continue;
        };
        let to = match high {
            Some(h) => match h.parse::<i32>() {
                Ok(v) => v,
                Err(_) => continue,
            },
            None => from,
        };
        if from <= port && port <= to {
            return true;
        }
    }
    false
}

fn xray_aggregate_config(config: &Map<String, Value>) -> bool {
    if config.get("observatory").is_some_and(|v| !v.is_null())
        || config.get("burstObservatory").is_some_and(|v| !v.is_null())
    {
        return true;
    }
    config
        .get("routing")
        .and_then(Value::as_object)
        .and_then(|r| r.get("balancers"))
        .and_then(Value::as_array)
        .is_some_and(|b| !b.is_empty())
}

pub fn xray_json_to_share_links(raw_json: &str) -> (String, bool) {
    let Ok(val) = serde_json::from_str::<Value>(raw_json) else {
        return (String::new(), false);
    };
    xray_json_value_to_share_links(&val)
}

fn xray_outbound_share_link(outbound: &Map<String, Value>) -> String {
    let mut flattened = outbound.clone();
    if let Some(settings) = outbound.get("settings").and_then(|v| v.as_object()) {
        flattened.insert("settings".to_string(), Value::Object(flatten_xray_settings(settings)));
    }
    let mut xdrive: Option<Map<String, Value>> = None;
    if let Some(stream) = outbound.get("streamSettings").and_then(|v| v.as_object()) {
        let normalized = normalize_xray_stream(stream);
        let (clean_stream, xd) = split_xdrive(normalized);
        flattened.insert("streamSettings".to_string(), Value::Object(clean_stream));
        xdrive = xd;
    }

    let Some(base_link) = generate_single_share_link(&flattened) else {
        return String::new();
    };
    with_xdrive(
        &with_dial_mode(&with_cipher_suites(base_link.trim(), outbound), outbound),
        xdrive.as_ref(),
    )
}

fn flatten_xray_settings(settings: &Map<String, Value>) -> Map<String, Value> {
    let mut flat = settings.clone();
    for key in ["vnext", "servers"] {
        let Some(list) = settings.get(key).and_then(|v| v.as_array()) else {
            continue;
        };
        if list.is_empty() {
            continue;
        }
        flat.remove(key);
        if let Some(server) = list[0].as_object() {
            for (field, value) in server {
                if field != "users" {
                    flat.insert(field.clone(), value.clone());
                }
            }
            if let Some(users) = server.get("users").and_then(|v| v.as_array()) {
                if let Some(user) = users.first().and_then(|v| v.as_object()) {
                    for (field, value) in user {
                        if field == "user" || field == "pass" {
                            continue;
                        }
                        flat.insert(field.clone(), value.clone());
                    }
                    if let Some(name) = user.get("user") {
                        flat.insert("user".to_string(), name.clone());
                        if let Some(pass) = user.get("pass") {
                            flat.insert("pass".to_string(), pass.clone());
                        } else {
                            flat.insert("pass".to_string(), Value::Null);
                        }
                    }
                }
            }
        }
    }
    flat
}

fn normalize_xray_stream(stream: &Map<String, Value>) -> Map<String, Value> {
    let mut copied = stream.clone();
    let net_str = stream.get("network").and_then(|v| v.as_str()).unwrap_or("");
    if net_str.is_empty() || net_str == "tcp" {
        if let Some(raw) = stream.get("tcpSettings") {
            if stream.get("rawSettings").map(|v| v.is_null()).unwrap_or(true) {
                copied.insert("network".to_string(), Value::String("raw".to_string()));
                copied.insert("rawSettings".to_string(), raw.clone());
                copied.remove("tcpSettings");
            }
        }
    }
    if let Some(reality) = stream.get("realitySettings").and_then(|v| v.as_object()) {
        let no_pw = reality.get("password").map(|v| v.is_null()).unwrap_or(true);
        if no_pw {
            if let Some(pbk) = reality.get("publicKey").filter(|v| !v.is_null()) {
                let mut fixed = reality.clone();
                fixed.insert("password".to_string(), pbk.clone());
                copied.insert("realitySettings".to_string(), Value::Object(fixed));
            }
        }
    }
    for key in ["wsSettings", "httpupgradeSettings", "xhttpSettings", "splithttpSettings"] {
        let Some(transport) = stream.get(key).and_then(|v| v.as_object()) else {
            continue;
        };
        if transport.get("host").map(|v| !v.is_null()).unwrap_or(false) {
            continue;
        }
        if let Some(headers) = transport.get("headers").and_then(|v| v.as_object()) {
            for (name, val) in headers {
                if name.eq_ignore_ascii_case("host") {
                    if let Some(host) = val.as_str() {
                        let mut fixed = transport.clone();
                        fixed.insert("host".to_string(), Value::String(host.to_string()));
                        copied.insert(key.to_string(), Value::Object(fixed));
                    }
                }
            }
        }
    }
    copied
}

fn split_xdrive(mut stream: Map<String, Value>) -> (Map<String, Value>, Option<Map<String, Value>>) {
    let is_xdrive = stream
        .get("network")
        .and_then(|v| v.as_str())
        .map(|s| s.eq_ignore_ascii_case("xdrive"))
        .unwrap_or(false);
    if !is_xdrive {
        return (stream, None);
    }
    let mut settings = Map::new();
    if let Some(xd) = stream.get("xdriveSettings").and_then(|v| v.as_object()) {
        for (k, v) in xd {
            settings.insert(k.clone(), v.clone());
        }
    }
    for key in ["address", "port"] {
        if let Some(v) = stream.get(key) {
            settings.insert(key.to_string(), v.clone());
        }
    }
    stream.insert("network".to_string(), Value::String("raw".to_string()));
    for key in ["xdriveSettings", "address", "port"] {
        stream.remove(key);
    }
    (stream, Some(settings))
}

fn query_escape_go(s: &str) -> String {
    // Matches Go url.QueryEscape (encodes space as '+')
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn query_escape_percent20(s: &str) -> String {
    query_escape_go(s).replace('+', "%20")
}

fn encode_query_pairs_go(pairs: &[(String, String)], space_as_plus: bool) -> String {
    let mut sorted = pairs.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    sorted
        .into_iter()
        .map(|(k, v)| {
            if space_as_plus {
                format!("{}={}", query_escape_go(&k), query_escape_go(&v))
            } else {
                format!("{}={}", query_escape_percent20(&k), query_escape_percent20(&v))
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn parse_raw_query(raw: &str) -> Vec<(String, String)> {
    if raw.is_empty() {
        return Vec::new();
    }
    url::form_urlencoded::parse(raw.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn with_query(link: &str, key: &str, value: &str) -> String {
    if link.is_empty() || value.is_empty() {
        return link.to_string();
    }
    let (base, frag) = match link.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (link, None),
    };
    let sep = if base.contains('?') { "&" } else { "?" };
    let mut out = format!("{base}{sep}{key}={}", query_escape_go(value));
    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }
    out
}

fn with_cipher_suites(link: &str, outbound: &Map<String, Value>) -> String {
    let suites = outbound
        .get("streamSettings")
        .and_then(|v| v.as_object())
        .and_then(|s| s.get("tlsSettings"))
        .and_then(|v| v.as_object())
        .and_then(|t| t.get("cipherSuites"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    with_query(link, "cipherSuites", suites)
}

fn with_dial_mode(link: &str, outbound: &Map<String, Value>) -> String {
    let mode = outbound
        .get("streamSettings")
        .and_then(|v| v.as_object())
        .and_then(|s| s.get("sockopt"))
        .and_then(|v| v.as_object())
        .and_then(|so| so.get("dialMode"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    with_query(link, "dialMode", mode)
}

fn with_xdrive(link: &str, settings: Option<&Map<String, Value>>) -> String {
    let Some(settings) = settings else {
        return link.to_string();
    };
    if !link.starts_with("vless://") {
        return link.to_string();
    }
    let Ok(mut u) = Url::parse(link) else {
        return String::new();
    };
    let Ok(content) = serde_json::to_string(settings) else {
        return String::new();
    };
    let mut pairs = parse_raw_query(u.query().unwrap_or(""));
    pairs.retain(|(k, _)| k != "type" && k != "headerType" && k != "xdrive");
    pairs.push(("type".to_string(), "xdrive".to_string()));
    pairs.push(("xdrive".to_string(), content));
    let encoded = encode_query_pairs_go(&pairs, true);
    u.set_query(if encoded.is_empty() { None } else { Some(&encoded) });
    u.to_string()
}

fn vmess_uri_to_v2rayn(link: &str) -> String {
    let Ok(u) = Url::parse(link) else {
        return String::new();
    };
    let host = u.host_str().unwrap_or("");
    // Strip IPv6 brackets just like Go u.Hostname()
    let hostname = host.trim_start_matches('[').trim_end_matches(']');
    let port = u.port().map(|p| p.to_string()).unwrap_or_default();
    let user = percent_decode(u.username());
    let frag = percent_decode(u.fragment().unwrap_or(""));

    let mut fields: Map<String, Value> = Map::new();
    fields.insert("v".to_string(), Value::String("2".to_string()));
    fields.insert("add".to_string(), Value::String(hostname.to_string()));
    fields.insert("port".to_string(), Value::String(port));
    fields.insert("id".to_string(), Value::String(user));
    fields.insert("aid".to_string(), Value::String("0".to_string()));
    fields.insert("ps".to_string(), Value::String(frag));

    for (k, v) in u.query_pairs() {
        let lk = k.to_lowercase();
        if !fields.contains_key(&lk) || lk == "type" || lk == "v" || lk == "add" || lk == "port" || lk == "id" || lk == "aid" || lk == "ps" {
            fields.insert(lk, Value::String(v.into_owned()));
        }
    }

    let get_s = |m: &Map<String, Value>, k: &str| -> String {
        m.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string()
    };
    let net_val = get_s(&fields, "type");
    let header_type = get_s(&fields, "headertype");
    let tls_val = get_s(&fields, "security");
    let scy_val = get_s(&fields, "encryption");

    fields.insert("net".to_string(), Value::String(net_val.clone()));
    fields.insert("type".to_string(), Value::String(header_type));
    fields.insert("tls".to_string(), Value::String(tls_val));
    fields.insert("scy".to_string(), Value::String(scy_val));
    if net_val == "grpc" && get_s(&fields, "path").is_empty() {
        let sn = get_s(&fields, "servicename");
        fields.insert("path".to_string(), Value::String(sn));
    }
    for k in ["headertype", "security", "encryption"] {
        fields.remove(k);
    }

    // Sort keys alphabetically like Go `json.Marshal(map[string]string)`
    let mut sorted = Map::new();
    let mut keys: Vec<String> = fields.keys().cloned().collect();
    keys.sort();
    for k in keys {
        if let Some(v) = fields.remove(&k) {
            sorted.insert(k, v);
        }
    }
    let Ok(raw) = serde_json::to_vec(&Value::Object(sorted)) else {
        return String::new();
    };
    format!("vmess://{}", STANDARD.encode(raw))
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn encode_fragment_go(frag: &str) -> String {
    let mut out = String::new();
    for &b in frag.as_bytes() {
        match b {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'.'
            | b'_'
            | b'~'
            | b'!'
            | b'$'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b'*'
            | b'+'
            | b','
            | b';'
            | b'='
            | b':'
            | b'@'
            | b'/'
            | b'?' => out.push(b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn encode_userinfo_user_go(user: &str) -> String {
    let mut out = String::new();
    for &b in user.as_bytes() {
        match b {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'.'
            | b'_'
            | b'~'
            | b'!'
            | b'$'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b'*'
            | b'+'
            | b','
            | b';'
            | b'=' => out.push(b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn format_host_port(addr: &str, port: &str) -> String {
    let trimmed = addr.trim_start_matches('[').trim_end_matches(']');
    if trimmed.contains(':') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

fn val_u16(v: Option<&Value>) -> Option<u16> {
    match v? {
        Value::Number(n) => n.as_u64().and_then(|x| u16::try_from(x).ok()),
        Value::String(s) => s.parse::<u16>().ok(),
        _ => None,
    }
}

fn val_str<'a>(m: &'a Map<String, Value>, k: &str) -> &'a str {
    m.get(k).and_then(|v| v.as_str()).unwrap_or("")
}

fn outbound_name(outbound: &Map<String, Value>) -> String {
    let tag = val_str(outbound, "tag");
    if !tag.is_empty() {
        return tag.to_string();
    }
    val_str(outbound, "protocol").to_string()
}

fn is_ss_2022(cipher: &str) -> bool {
    matches!(
        cipher.to_ascii_lowercase().as_str(),
        "2022-blake3-aes-128-gcm" | "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305"
    )
}

fn canonical_share_network(net: &str) -> Option<&'static str> {
    match net.to_ascii_lowercase().as_str() {
        "" | "raw" | "tcp" => Some("raw"),
        "kcp" | "mkcp" => Some("kcp"),
        "ws" | "websocket" => Some("ws"),
        "grpc" => Some("grpc"),
        "httpupgrade" => Some("httpupgrade"),
        "xhttp" | "splithttp" => Some("xhttp"),
        "hysteria" => Some("hysteria"),
        _ => None,
    }
}

fn generate_single_share_link(outbound: &Map<String, Value>) -> Option<String> {
    let protocol = val_str(outbound, "protocol");
    let settings = outbound.get("settings")?.as_object()?;
    let frag = outbound_name(outbound);

    if protocol == "hysteria" {
        return generate_hysteria2_share_link(outbound, settings, &frag);
    }

    let address = val_str(settings, "address");
    let port = val_u16(settings.get("port"))?;
    if address.is_empty() || port == 0 {
        return None;
    }
    let host_port = format_host_port(address, &port.to_string());
    let mut query_pairs: Vec<(String, String)> = Vec::new();

    let (scheme, authority) = match protocol {
        "shadowsocks" => {
            let cipher = if !val_str(settings, "method").is_empty() {
                val_str(settings, "method")
            } else {
                val_str(settings, "cipher")
            };
            let password = val_str(settings, "password");
            if cipher.is_empty() {
                return None;
            }
            if is_ss_2022(cipher) {
                let ui = format!(
                    "{}:{}",
                    query_escape_percent20(cipher),
                    query_escape_percent20(password)
                );
                ("ss", format!("{ui}@{host_port}"))
            } else {
                let encoded = STANDARD.encode(format!("{cipher}:{password}").as_bytes());
                ("ss", format!("{}@{host_port}", encode_userinfo_user_go(&encoded)))
            }
        }
        "vmess" => {
            let id = val_str(settings, "id");
            if id.is_empty() {
                return None;
            }
            let sec = val_str(settings, "security");
            if !sec.is_empty() {
                query_pairs.push(("encryption".to_string(), sec.to_string()));
            }
            ("vmess", format!("{}@{host_port}", encode_userinfo_user_go(id)))
        }
        "vless" => {
            let id = val_str(settings, "id");
            if id.is_empty() {
                return None;
            }
            let flow = val_str(settings, "flow");
            if !flow.is_empty() {
                query_pairs.push(("flow".to_string(), flow.to_string()));
            }
            let enc = val_str(settings, "encryption");
            if !enc.is_empty() {
                query_pairs.push(("encryption".to_string(), enc.to_string()));
            }
            ("vless", format!("{}@{host_port}", encode_userinfo_user_go(id)))
        }
        "socks" => {
            let user = val_str(settings, "user");
            let pass = val_str(settings, "pass");
            let encoded = STANDARD.encode(format!("{user}:{pass}").as_bytes());
            ("socks", format!("{}@{host_port}", encode_userinfo_user_go(&encoded)))
        }
        "trojan" => {
            let password = val_str(settings, "password");
            ("trojan", format!("{}@{host_port}", encode_userinfo_user_go(password)))
        }
        _ => return None,
    };

    if let Some(stream) = outbound.get("streamSettings").and_then(|v| v.as_object()) {
        append_stream_query(stream, &mut query_pairs);
    }

    let query = encode_query_pairs_go(&query_pairs, false);
    let mut url_str = format!("{scheme}://{authority}");
    if !query.is_empty() {
        url_str.push('?');
        url_str.push_str(&query);
    }
    if !frag.is_empty() {
        url_str.push('#');
        url_str.push_str(&encode_fragment_go(&frag));
    }
    Some(url_str)
}

fn generate_hysteria2_share_link(
    outbound: &Map<String, Value>,
    settings: &Map<String, Value>,
    frag: &str,
) -> Option<String> {
    let version = settings.get("version").and_then(|v| v.as_i64()).unwrap_or(0);
    let address = val_str(settings, "address");
    let port = val_u16(settings.get("port")).unwrap_or(0);
    let stream = outbound.get("streamSettings")?.as_object()?;
    let security = val_str(stream, "security");
    let hy_settings = stream.get("hysteriaSettings")?.as_object()?;
    let hy_ver = hy_settings.get("version").and_then(|v| v.as_i64()).unwrap_or(0);
    let mut net_name = val_str(stream, "network");
    if !val_str(stream, "method").is_empty() {
        net_name = val_str(stream, "method");
    }
    if version != 2 || address.is_empty() || port == 0 || security != "tls" || hy_ver != 2 || net_name != "hysteria" {
        return None;
    }

    let mut port_spec = port.to_string();
    let mut query_pairs: Vec<(String, String)> = Vec::new();
    append_stream_query(stream, &mut query_pairs);
    query_pairs.retain(|(k, _)| k != "type" && k != "security" && k != "fm");

    if let Some(mask) = stream.get("finalmask").and_then(|v| v.as_object()) {
        if mask.get("tcp").and_then(|v| v.as_array()).map(|a| !a.is_empty()).unwrap_or(false) {
            return None;
        }
        if let Some(udp) = mask.get("udp").and_then(|v| v.as_array()) {
            for (idx, item) in udp.iter().enumerate() {
                let entry = item.as_object()?;
                let mtype = val_str(entry, "type");
                let mset = entry.get("settings")?.as_object()?;
                match mtype {
                    "salamander" => {
                        let pw = val_str(mset, "password");
                        if idx != 0 || pw.len() < 4 {
                            return None;
                        }
                        query_pairs.push(("obfs".to_string(), "salamander".to_string()));
                        query_pairs.push(("obfs-password".to_string(), pw.to_string()));
                    }
                    "udphop" => {
                        if idx + 1 != udp.len() || val_str(mset, "mode") != "intervalLocal,intervalRemote" {
                            return None;
                        }
                        if let Some(rp) = mset.get("remotePorts").and_then(|v| v.as_str()) {
                            port_spec = rp.to_string();
                        }
                        if let Some(iv) = mset.get("interval") {
                            let iv_num = iv
                                .as_i64()
                                .or_else(|| iv.get("from").and_then(|f| f.as_i64()))
                                .unwrap_or(30);
                            if iv_num < 5 {
                                return None;
                            }
                            if iv_num != 30 {
                                query_pairs.push(("hop-interval".to_string(), iv_num.to_string()));
                            }
                        }
                    }
                    _ => return None,
                }
            }
        }
    }

    let auth = val_str(hy_settings, "auth");
    let host_port = format_host_port(address, &port_spec);
    let authority = format!("{}@{host_port}", encode_userinfo_user_go(auth));
    let query = encode_query_pairs_go(&query_pairs, false);
    let mut url_str = format!("hysteria2://{authority}");
    if !query.is_empty() {
        url_str.push('?');
        url_str.push_str(&query);
    }
    if !frag.is_empty() {
        url_str.push('#');
        url_str.push_str(&encode_fragment_go(frag));
    }
    Some(url_str)
}

fn append_stream_query(stream: &Map<String, Value>, pairs: &mut Vec<(String, String)>) {
    let mut net_raw = val_str(stream, "network");
    if !val_str(stream, "method").is_empty() {
        net_raw = val_str(stream, "method");
    }
    let network = canonical_share_network(net_raw).unwrap_or(if net_raw.is_empty() { "raw" } else { net_raw });
    let share_net = if network == "raw" { "tcp" } else { network };
    pairs.push(("type".to_string(), share_net.to_string()));

    let sec = val_str(stream, "security");
    let security = if sec.is_empty() { "none" } else { sec };
    pairs.push(("security".to_string(), security.to_string()));

    match network {
        "raw" => {
            let raw_settings = stream
                .get("rawSettings")
                .or_else(|| stream.get("tcpSettings"))
                .and_then(|v| v.as_object());
            if let Some(rs) = raw_settings {
                if let Some(hdr) = rs.get("header").and_then(|v| v.as_object()) {
                    let htype = val_str(hdr, "type");
                    if !htype.is_empty() {
                        pairs.push(("headerType".to_string(), htype.to_string()));
                        if let Some(req) = hdr.get("request").and_then(|v| v.as_object()) {
                            if let Some(paths) = req.get("path").and_then(|v| v.as_array()) {
                                let p: Vec<&str> = paths.iter().filter_map(|x| x.as_str()).collect();
                                if !p.is_empty() {
                                    pairs.push(("path".to_string(), p.join(",")));
                                }
                            } else if let Some(ps) = req.get("path").and_then(|v| v.as_str()) {
                                if !ps.is_empty() {
                                    pairs.push(("path".to_string(), ps.to_string()));
                                }
                            }
                            if let Some(headers) = req.get("headers").and_then(|v| v.as_object()) {
                                if let Some(hosts) = headers.get("Host").and_then(|v| v.as_array()) {
                                    let h: Vec<&str> = hosts.iter().filter_map(|x| x.as_str()).collect();
                                    if !h.is_empty() {
                                        pairs.push(("host".to_string(), h.join(",")));
                                    }
                                } else if let Some(hs) = headers.get("Host").and_then(|v| v.as_str()) {
                                    if !hs.is_empty() {
                                        pairs.push(("host".to_string(), hs.to_string()));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        "kcp" => {
            if let Some(kcp) = stream.get("kcpSettings").and_then(|v| v.as_object()) {
                if let Some(mtu) = kcp.get("mtu").and_then(|v| v.as_u64()) {
                    pairs.push(("mtu".to_string(), mtu.to_string()));
                }
                if let Some(tti) = kcp.get("tti").and_then(|v| v.as_u64()) {
                    pairs.push(("tti".to_string(), tti.to_string()));
                }
            }
        }
        "ws" => {
            if let Some(ws) = stream.get("wsSettings").and_then(|v| v.as_object()) {
                let path = val_str(ws, "path");
                if !path.is_empty() {
                    pairs.push(("path".to_string(), path.to_string()));
                }
                let host = val_str(ws, "host");
                if !host.is_empty() {
                    pairs.push(("host".to_string(), host.to_string()));
                }
            }
        }
        "grpc" => {
            if let Some(grpc) = stream.get("grpcSettings").and_then(|v| v.as_object()) {
                let multi = grpc.get("multiMode").and_then(|v| v.as_bool()).unwrap_or(false);
                pairs.push(("mode".to_string(), if multi { "multi" } else { "gun" }.to_string()));
                let sn = val_str(grpc, "serviceName");
                if !sn.is_empty() {
                    pairs.push(("serviceName".to_string(), sn.to_string()));
                }
                let auth = val_str(grpc, "authority");
                if !auth.is_empty() {
                    pairs.push(("authority".to_string(), auth.to_string()));
                }
            }
        }
        "httpupgrade" => {
            if let Some(hu) = stream.get("httpupgradeSettings").and_then(|v| v.as_object()) {
                let host = val_str(hu, "host");
                if !host.is_empty() {
                    pairs.push(("host".to_string(), host.to_string()));
                }
                let path = val_str(hu, "path");
                if !path.is_empty() {
                    pairs.push(("path".to_string(), path.to_string()));
                }
            }
        }
        "xhttp" => {
            let xh = stream
                .get("xhttpSettings")
                .or_else(|| stream.get("splithttpSettings"))
                .and_then(|v| v.as_object());
            if let Some(xh) = xh {
                let host = val_str(xh, "host");
                if !host.is_empty() {
                    pairs.push(("host".to_string(), host.to_string()));
                }
                let path = val_str(xh, "path");
                if !path.is_empty() {
                    pairs.push(("path".to_string(), path.to_string()));
                }
                let mode = val_str(xh, "mode");
                if !mode.is_empty() {
                    pairs.push(("mode".to_string(), mode.to_string()));
                }
                if let Some(extra) = xh.get("extra").filter(|v| !v.is_null()) {
                    if let Ok(s) = serde_json::to_string(extra) {
                        pairs.push(("extra".to_string(), s));
                    }
                }
            }
        }
        _ => {}
    }

    match security {
        "tls" => {
            if let Some(tls) = stream.get("tlsSettings").and_then(|v| v.as_object()) {
                for (json_k, q_k) in [
                    ("fingerprint", "fp"),
                    ("serverName", "sni"),
                ] {
                    let v = val_str(tls, json_k);
                    if !v.is_empty() {
                        pairs.push((q_k.to_string(), v.to_string()));
                    }
                }
                if let Some(alpn) = tls.get("alpn").and_then(|v| v.as_array()) {
                    let list: Vec<&str> = alpn.iter().filter_map(|x| x.as_str()).collect();
                    if !list.is_empty() {
                        pairs.push(("alpn".to_string(), list.join(",")));
                    }
                } else if let Some(alpn_s) = tls.get("alpn").and_then(|v| v.as_str()) {
                    if !alpn_s.is_empty() {
                        pairs.push(("alpn".to_string(), alpn_s.to_string()));
                    }
                }
                for (json_k, q_k) in [
                    ("echConfigList", "ech"),
                    ("pinnedPeerCertSha256", "pcs"),
                    ("verifyPeerCertByName", "vcn"),
                ] {
                    let v = val_str(tls, json_k);
                    if !v.is_empty() {
                        pairs.push((q_k.to_string(), v.to_string()));
                    }
                }
            }
        }
        "reality" => {
            if let Some(rl) = stream.get("realitySettings").and_then(|v| v.as_object()) {
                let fp = val_str(rl, "fingerprint");
                if !fp.is_empty() {
                    pairs.push(("fp".to_string(), fp.to_string()));
                }
                let sni = val_str(rl, "serverName");
                if !sni.is_empty() {
                    pairs.push(("sni".to_string(), sni.to_string()));
                }
                let mut pbk = val_str(rl, "password");
                if pbk.is_empty() {
                    pbk = val_str(rl, "publicKey");
                }
                if !pbk.is_empty() {
                    pairs.push(("pbk".to_string(), pbk.to_string()));
                }
                for (json_k, q_k) in [
                    ("shortId", "sid"),
                    ("mldsa65Verify", "pqv"),
                    ("spiderX", "spx"),
                ] {
                    let v = val_str(rl, json_k);
                    if !v.is_empty() {
                        pairs.push((q_k.to_string(), v.to_string()));
                    }
                }
            }
        }
        _ => {}
    }

    if let Some(fm) = stream.get("finalmask").filter(|v| !v.is_null()) {
        if let Ok(s) = serde_json::to_string(fm) {
            pairs.push(("fm".to_string(), s));
        }
    }
}

// ============================================================================
// Share Links -> Xray JSON (`cmd/cmd_config_parse.go` --xray)
// ============================================================================

/// Converts plain or Base64 share links (or Xray JSON) into formatted Xray JSON (`{"outbounds": [...]}`),
/// reproducing `parseToXray` / `convertShareLinksToXray` in `cmd/cmd_config_parse.go`.
pub fn share_links_to_xray_json(input: &str) -> Result<String, String> {
    let mut text = input.replace("\r\n", "\n");
    if !text.contains("://") {
        if let Ok(decoded) = STANDARD.decode(text.trim()) {
            if let Ok(s) = String::from_utf8(decoded) {
                text = s.replace("\r\n", "\n");
            }
        }
    }

    let outbounds = if !text.contains("://") {
        convert_candidates_to_xray_outbounds(&text)?
    } else {
        let mut collected = Vec::new();
        let mut last_err = String::from("no valid outbound found");
        for raw_line in text.lines() {
            let line = raw_line.trim().replace("&amp;", "&");
            if line.is_empty() {
                continue;
            }
            let (line_no_extra, mut extra) = split_xhttp_extra(&line);
            let (clean_line, reality, vmess_extra) = split_vmess(&line_no_extra);
            if !vmess_extra.is_empty() {
                extra = vmess_extra;
            }
            match convert_candidates_to_xray_outbounds(&clean_line) {
                Ok(mut obs) => {
                    for ob in &mut obs {
                        if let Some(stream) = ob
                            .as_object_mut()
                            .and_then(|o| o.get_mut("streamSettings"))
                            .and_then(|s| s.as_object_mut())
                        {
                            if !extra.is_empty() {
                                if let Some(xh) = stream
                                    .get_mut("xhttpSettings")
                                    .and_then(|v| v.as_object_mut())
                                {
                                    if let Ok(extra_val) = serde_json::from_str::<Value>(&extra) {
                                        xh.insert("extra".to_string(), extra_val);
                                    }
                                }
                            }
                            if let Some(ref rl) = reality {
                                stream.insert("security".to_string(), Value::String("reality".to_string()));
                                stream.remove("tlsSettings");
                                stream.insert("realitySettings".to_string(), rl.clone());
                            }
                        }
                    }
                    collected.extend(obs);
                }
                Err(e) => {
                    last_err = e;
                }
            }
        }
        if collected.is_empty() {
            return Err(last_err);
        }
        collected
    };

    let raw_doc = json!({ "outbounds": outbounds });
    let mut cleaned = omit_empty_json(raw_doc).unwrap_or_else(|| json!({}));
    fix_xray_send_through(&mut cleaned);
    let mut pretty = serde_json::to_string_pretty(&cleaned).map_err(|e| e.to_string())?;
    pretty.push('\n');
    Ok(pretty)
}

fn decode_base64_text(text: &str) -> Result<String, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("empty base64".to_string());
    }
    for engine in [&STANDARD, &URL_SAFE, &STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(trimmed) {
            if let Ok(s) = String::from_utf8(bytes) {
                return Ok(s);
            }
        }
    }
    let mut normalized = trimmed.replace('-', "+").replace('_', "/");
    let pad = normalized.len() % 4;
    if pad != 0 {
        normalized.push_str(&"=".repeat(4 - pad));
    }
    let bytes = STANDARD.decode(normalized).map_err(|e| e.to_string())?;
    String::from_utf8(bytes).map_err(|e| e.to_string())
}

fn convert_candidates_to_xray_outbounds(links: &str) -> Result<Vec<Value>, String> {
    parse_candidates_inner(links, true)
}

fn parse_candidates_inner(links: &str, allow_base64: bool) -> Result<Vec<Value>, String> {
    let text = links.replace("\r\n", "\n");
    let trimmed = text.trim();
    if trimmed.starts_with('{') {
        let doc: Value = serde_json::from_str(trimmed).map_err(|_| "invalid share JSON outbounds".to_string())?;
        let arr = doc
            .get("outbounds")
            .and_then(|v| v.as_array())
            .ok_or_else(|| "invalid share JSON outbounds".to_string())?;
        let mut valid = Vec::new();
        for item in arr {
            if let Some(obj) = item.as_object() {
                if !val_str(obj, "protocol").is_empty() {
                    valid.push(item.clone());
                }
            }
        }
        if valid.is_empty() {
            return Err("no valid outbound found".to_string());
        }
        return Ok(valid);
    }

    let has_scheme = trimmed.lines().any(|raw| {
        let l = raw.trim();
        SHARE_SCHEMES.iter().any(|p| l.starts_with(p))
    });
    if has_scheme {
        let mut valid = Vec::new();
        for raw in trimmed.lines() {
            let line = raw.trim();
            let Some((scheme, _)) = line.split_once("://") else {
                continue;
            };
            if scheme.contains([' ', '\t', '#']) {
                continue;
            }
            if let Ok(ob) = parse_outbound_share_link(line) {
                valid.push(ob);
            }
        }
        if valid.is_empty() {
            return Err("no valid outbound found".to_string());
        }
        return Ok(valid);
    }

    if allow_base64 {
        if let Ok(decoded) = decode_base64_text(trimmed) {
            return parse_candidates_inner(&decoded, false);
        }
    }
    Err("unsupported share format".to_string())
}

fn split_xhttp_extra(link: &str) -> (String, String) {
    let Ok(mut u) = Url::parse(link) else {
        return (link.to_string(), String::new());
    };
    let Some(raw_q) = u.query() else {
        return (link.to_string(), String::new());
    };
    let mut pairs = parse_raw_query(raw_q);
    let Some(pos) = pairs.iter().position(|(k, _)| k == "extra") else {
        return (link.to_string(), String::new());
    };
    let extra = pairs[pos].1.clone();
    pairs.retain(|(k, _)| k != "extra");
    let encoded = encode_query_pairs_go(&pairs, true);
    u.set_query(if encoded.is_empty() { None } else { Some(&encoded) });
    (u.to_string(), extra)
}

fn split_vmess(link: &str) -> (String, Option<Value>, String) {
    let Some(body) = link.strip_prefix("vmess://") else {
        return (link.to_string(), None, String::new());
    };
    let decoded = STANDARD
        .decode(body)
        .or_else(|_| STANDARD_NO_PAD.decode(body))
        .or_else(|_| URL_SAFE.decode(body))
        .or_else(|_| URL_SAFE_NO_PAD.decode(body));
    let Ok(raw) = decoded else {
        return (link.to_string(), None, String::new());
    };
    let Ok(Value::Object(mut fields)) = serde_json::from_slice::<Value>(&raw) else {
        return (link.to_string(), None, String::new());
    };
    let text_f = |m: &Map<String, Value>, k: &str| -> String {
        m.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string()
    };
    let extra = text_f(&fields, "extra");
    let is_reality = text_f(&fields, "tls") == "reality";
    if !is_reality && extra.is_empty() {
        return (link.to_string(), None, String::new());
    }
    let mut reality = None;
    if is_reality {
        let mut fp = text_f(&fields, "fp");
        if fp.is_empty() {
            fp = "chrome".to_string();
        }
        let pbk = text_f(&fields, "pbk");
        reality = Some(json!({
            "serverName": text_f(&fields, "sni"),
            "fingerprint": fp,
            "publicKey": pbk,
            "password": pbk,
            "shortId": text_f(&fields, "sid"),
            "spiderX": text_f(&fields, "spx"),
        }));
        fields.insert("tls".to_string(), Value::String(String::new()));
    }
    fields.remove("extra");
    let Ok(new_raw) = serde_json::to_vec(&Value::Object(fields)) else {
        return (link.to_string(), None, String::new());
    };
    (format!("vmess://{}", STANDARD.encode(new_raw)), reality, extra)
}

fn is_valid_uuid(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn is_valid_reality_pbk(pbk: &str) -> bool {
    if pbk.is_empty() {
        return false;
    }
    decode_base64_bytes(pbk).map(|b| b.len() == 32).unwrap_or(false)
}

fn decode_base64_bytes(text: &str) -> Option<Vec<u8>> {
    let t = text.trim();
    for eng in [&STANDARD, &URL_SAFE, &STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
        if let Ok(b) = eng.decode(t) {
            return Some(b);
        }
    }
    None
}

fn parse_outbound_share_link(text: &str) -> Result<Value, String> {
    if text.starts_with("hysteria2://") || text.starts_with("hy2://") {
        return parse_hysteria2_link(text);
    }
    if let Some(body) = text.strip_prefix("vmess://") {
        if !body.contains('@') {
            return parse_vmess_v2rayn_json(body);
        }
    }
    let u = Url::parse(text).map_err(|e| e.to_string())?;
    let host = u
        .host_str()
        .ok_or_else(|| "missing host".to_string())?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if host.is_empty() {
        return Err("empty host".to_string());
    }
    let port = u.port().ok_or_else(|| "missing port".to_string())?;
    if port == 0 {
        return Err("invalid port".to_string());
    }
    let tag = percent_decode(u.fragment().unwrap_or(""));
    let query_map = query_first_map(u.query().unwrap_or(""));

    let mut settings = Map::new();
    settings.insert("address".to_string(), Value::String(host.clone()));
    settings.insert("port".to_string(), json!(port));

    let protocol = match u.scheme() {
        "ss" => {
            let (cipher, password) = parse_ss_userinfo(&u)?;
            settings.insert("method".to_string(), Value::String(cipher));
            settings.insert("password".to_string(), Value::String(password));
            "shadowsocks"
        }
        "vmess" => {
            let id = percent_decode(u.username());
            if !is_valid_uuid(&id) {
                return Err("invalid vmess uuid".to_string());
            }
            settings.insert("id".to_string(), Value::String(id));
            if let Some(enc) = query_map.get("encryption").filter(|s| !s.is_empty()) {
                settings.insert("security".to_string(), Value::String(enc.clone()));
            }
            "vmess"
        }
        "vless" => {
            let id = percent_decode(u.username());
            if !is_valid_uuid(&id) {
                return Err("invalid vless uuid".to_string());
            }
            settings.insert("id".to_string(), Value::String(id));
            if let Some(flow) = query_map.get("flow").filter(|s| !s.is_empty()) {
                settings.insert("flow".to_string(), Value::String(flow.clone()));
            }
            let enc = query_map
                .get("encryption")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| "none".to_string());
            settings.insert("encryption".to_string(), Value::String(enc));
            "vless"
        }
        "socks" => {
            if !u.username().is_empty() {
                let raw_ui = match u.password() {
                    Some(pw) => format!("{}:{}", u.username(), pw),
                    None => u.username().to_string(),
                };
                let decoded = decode_base64_text(&raw_ui)?;
                let (usr, pw) = decoded
                    .split_once(':')
                    .ok_or_else(|| "invalid socks userinfo".to_string())?;
                if !usr.is_empty() {
                    settings.insert("user".to_string(), Value::String(usr.to_string()));
                }
                if !pw.is_empty() {
                    settings.insert("pass".to_string(), Value::String(pw.to_string()));
                }
            }
            "socks"
        }
        "trojan" => {
            let pw = percent_decode(u.username());
            if pw.is_empty() {
                return Err("empty trojan password".to_string());
            }
            settings.insert("password".to_string(), Value::String(pw));
            "trojan"
        }
        _ => return Err(format!("unsupported scheme {}", u.scheme())),
    };

    let mut ob = Map::new();
    ob.insert("protocol".to_string(), Value::String(protocol.to_string()));
    if !tag.is_empty() {
        ob.insert("tag".to_string(), Value::String(tag));
    }
    ob.insert("settings".to_string(), Value::Object(settings));

    if u.query().map(|q| !q.is_empty()).unwrap_or(false) {
        let stream = build_projected_stream(u.scheme(), &host, &query_map)?;
        if !stream.is_empty() {
            ob.insert("streamSettings".to_string(), Value::Object(stream));
        }
    } else if u.scheme() == "trojan" {
        ob.insert(
            "streamSettings".to_string(),
            json!({ "network": "raw", "security": "tls" }),
        );
    }

    Ok(Value::Object(ob))
}

fn parse_vmess_v2rayn_json(body: &str) -> Result<Value, String> {
    let raw = decode_base64_bytes(body).ok_or_else(|| "invalid vmess base64".to_string())?;
    let obj: Map<String, Value> = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    let get_s = |k: &str| -> String {
        match obj.get(k) {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => n.to_string(),
            _ => String::new(),
        }
    };
    let host = get_s("add");
    let port: u16 = get_s("port").parse().map_err(|_| "invalid vmess port".to_string())?;
    let id = get_s("id");
    if host.is_empty() || port == 0 || !is_valid_uuid(&id) {
        return Err("invalid vmess fields".to_string());
    }
    let mut q = std::collections::HashMap::new();
    let net = get_s("net");
    if !net.is_empty() {
        q.insert("type".to_string(), net.clone());
    }
    let htype = get_s("type");
    if !htype.is_empty() && htype != "none" {
        q.insert("headerType".to_string(), htype);
    }
    for (src, dst) in [
        ("host", "host"),
        ("path", "path"),
        ("tls", "security"),
        ("sni", "sni"),
        ("alpn", "alpn"),
        ("fp", "fp"),
    ] {
        let v = get_s(src);
        if !v.is_empty() {
            q.insert(dst.to_string(), v);
        }
    }
    if net == "grpc" && !q.contains_key("serviceName") {
        if let Some(p) = q.get("path").cloned() {
            q.insert("serviceName".to_string(), p);
        }
    }
    let mut settings = Map::new();
    settings.insert("address".to_string(), Value::String(host.clone()));
    settings.insert("port".to_string(), json!(port));
    settings.insert("id".to_string(), Value::String(id));
    let scy = get_s("scy");
    if !scy.is_empty() {
        settings.insert("security".to_string(), Value::String(scy));
    }

    let mut ob = Map::new();
    ob.insert("protocol".to_string(), Value::String("vmess".to_string()));
    let ps = get_s("ps");
    if !ps.is_empty() {
        ob.insert("tag".to_string(), Value::String(ps));
    }
    ob.insert("settings".to_string(), Value::Object(settings));
    let stream = build_projected_stream("vmess", &host, &q)?;
    if !stream.is_empty() {
        ob.insert("streamSettings".to_string(), Value::Object(stream));
    }
    Ok(Value::Object(ob))
}

fn parse_ss_userinfo(u: &Url) -> Result<(String, String), String> {
    if let Some(pw) = u.password() {
        let cipher = percent_decode(u.username());
        if cipher.is_empty() {
            return Err("missing shadowsocks cipher".to_string());
        }
        return Ok((cipher, percent_decode(pw)));
    }
    let user = u.username();
    if user.is_empty() {
        return Err("missing shadowsocks user info".to_string());
    }
    let decoded = decode_base64_text(&percent_decode(user))?;
    let (cipher, pw) = decoded
        .split_once(':')
        .ok_or_else(|| "unsupported shadowsocks user info".to_string())?;
    if cipher.is_empty() {
        return Err("missing shadowsocks cipher".to_string());
    }
    Ok((cipher.to_string(), pw.to_string()))
}

fn query_first_map(raw: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for (k, v) in parse_raw_query(raw) {
        map.entry(k).or_insert(v);
    }
    map
}

fn build_projected_stream(
    scheme: &str,
    hostname: &str,
    q: &std::collections::HashMap<String, String>,
) -> Result<Map<String, Value>, String> {
    let net_in = q.get("type").map(|s| s.as_str()).unwrap_or("raw");
    let net_canon = match net_in.to_ascii_lowercase().as_str() {
        "" | "raw" | "tcp" => "raw",
        "kcp" | "mkcp" => "kcp",
        "ws" | "websocket" => "ws",
        "grpc" | "gun" => "grpc",
        "httpupgrade" => "httpupgrade",
        "xhttp" | "splithttp" => "xhttp",
        "hysteria" => "hysteria",
        _ => return Err(format!("unsupported network {net_in}")),
    };

    let mut sec = q
        .get("security")
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "none".to_string());
    if matches!(scheme, "trojan" | "hysteria2" | "hy2") && sec == "none" {
        sec = "tls".to_string();
    }
    if !matches!(sec.as_str(), "none" | "tls" | "reality") {
        return Err(format!("unsupported security {sec}"));
    }

    let mut stream = Map::new();
    stream.insert("network".to_string(), Value::String(net_canon.to_string()));
    stream.insert("security".to_string(), Value::String(sec.clone()));

    let host_q = q.get("host").cloned().unwrap_or_default();
    let path_q = q.get("path").cloned().unwrap_or_default();

    match net_canon {
        "raw" => {
            if q.get("headerType").map(|s| s.eq_ignore_ascii_case("http")).unwrap_or(false) {
                let mut req = Map::new();
                if !path_q.is_empty() {
                    let parts: Vec<Value> = path_q.split(',').map(|s| Value::String(s.to_string())).collect();
                    req.insert("path".to_string(), Value::Array(parts));
                }
                if !host_q.is_empty() {
                    let hosts: Vec<Value> = host_q.split(',').map(|s| Value::String(s.to_string())).collect();
                    req.insert("headers".to_string(), json!({ "Host": hosts }));
                }
                let mut hdr = Map::new();
                hdr.insert("type".to_string(), Value::String("http".to_string()));
                if !req.is_empty() {
                    hdr.insert("request".to_string(), Value::Object(req));
                }
                stream.insert("rawSettings".to_string(), json!({ "header": hdr }));
            }
        }
        "kcp" => {
            let mut kcp = Map::new();
            if let Some(mtu) = q.get("mtu").filter(|s| !s.is_empty()) {
                let v: u32 = mtu.parse().map_err(|_| "invalid kcp mtu".to_string())?;
                if v > 0 {
                    kcp.insert("mtu".to_string(), json!(v));
                }
            }
            if let Some(tti) = q.get("tti").filter(|s| !s.is_empty()) {
                let v: u32 = tti.parse().map_err(|_| "invalid kcp tti".to_string())?;
                if v > 0 {
                    kcp.insert("tti".to_string(), json!(v));
                }
            }
            if !kcp.is_empty() {
                stream.insert("kcpSettings".to_string(), Value::Object(kcp));
            }
        }
        "ws" => {
            let mut ws = Map::new();
            if !host_q.is_empty() {
                ws.insert("host".to_string(), Value::String(host_q.clone()));
            }
            if !path_q.is_empty() {
                ws.insert("path".to_string(), Value::String(path_q));
            }
            if !ws.is_empty() {
                stream.insert("wsSettings".to_string(), Value::Object(ws));
            }
        }
        "grpc" => {
            let mode = q.get("mode").map(|s| s.as_str()).unwrap_or("");
            if !mode.is_empty() && mode != "gun" && mode != "multi" {
                return Err(format!("unsupported gRPC mode {mode}"));
            }
            let mut grpc = Map::new();
            if let Some(auth) = q.get("authority").filter(|s| !s.is_empty()) {
                grpc.insert("authority".to_string(), Value::String(auth.clone()));
            }
            if let Some(sn) = q.get("serviceName").filter(|s| !s.is_empty()) {
                grpc.insert("serviceName".to_string(), Value::String(sn.clone()));
            }
            if mode == "multi" {
                grpc.insert("multiMode".to_string(), Value::Bool(true));
            }
            if !grpc.is_empty() {
                stream.insert("grpcSettings".to_string(), Value::Object(grpc));
            }
        }
        "httpupgrade" => {
            let mut hu = Map::new();
            if !host_q.is_empty() {
                hu.insert("host".to_string(), Value::String(host_q.clone()));
            }
            if !path_q.is_empty() {
                hu.insert("path".to_string(), Value::String(path_q));
            }
            if !hu.is_empty() {
                stream.insert("httpupgradeSettings".to_string(), Value::Object(hu));
            }
        }
        "xhttp" => {
            let mut xh = Map::new();
            if !host_q.is_empty() {
                xh.insert("host".to_string(), Value::String(host_q.clone()));
            }
            if !path_q.is_empty() {
                xh.insert("path".to_string(), Value::String(path_q));
            }
            if let Some(mode) = q.get("mode").filter(|s| !s.is_empty()) {
                xh.insert("mode".to_string(), Value::String(mode.clone()));
            }
            if let Some(extra) = q.get("extra").filter(|s| !s.is_empty()) {
                let extra_val: Value = serde_json::from_str(extra).map_err(|e| e.to_string())?;
                xh.insert("extra".to_string(), extra_val);
            }
            stream.insert("xhttpSettings".to_string(), Value::Object(xh));
        }
        _ => {}
    }

    let mut sni = q.get("sni").cloned().unwrap_or_default();
    if sni.is_empty() && matches!(scheme, "vmess" | "vless") {
        sni = hostname.to_string();
    }
    if net_canon == "ws" && sni.is_empty() && !host_q.is_empty() {
        sni = host_q;
    }

    match sec.as_str() {
        "tls" => {
            let mut tls = Map::new();
            if !sni.is_empty() {
                tls.insert("serverName".to_string(), Value::String(sni));
            }
            if let Some(alpn) = q.get("alpn").filter(|s| !s.is_empty()) {
                let arr: Vec<Value> = alpn.split(',').map(|s| Value::String(s.to_string())).collect();
                tls.insert("alpn".to_string(), Value::Array(arr));
            }
            for (qk, jk) in [
                ("fp", "fingerprint"),
                ("ech", "echConfigList"),
                ("pcs", "pinnedPeerCertSha256"),
                ("vcn", "verifyPeerCertByName"),
            ] {
                if let Some(v) = q.get(qk).filter(|s| !s.is_empty()) {
                    tls.insert(jk.to_string(), Value::String(v.clone()));
                }
            }
            if !tls.is_empty() {
                stream.insert("tlsSettings".to_string(), Value::Object(tls));
            }
        }
        "reality" => {
            let pbk = q.get("pbk").cloned().unwrap_or_default();
            if !is_valid_reality_pbk(&pbk) {
                return Err("invalid reality pbk".to_string());
            }
            let fp = q.get("fp").cloned().unwrap_or_default();
            if fp.is_empty() {
                return Err("missing reality fingerprint".to_string());
            }
            let mut rl = Map::new();
            if !sni.is_empty() {
                rl.insert("serverName".to_string(), Value::String(sni));
            }
            rl.insert("fingerprint".to_string(), Value::String(fp));
            rl.insert("password".to_string(), Value::String(pbk.clone()));
            rl.insert("publicKey".to_string(), Value::String(pbk));
            for (qk, jk) in [("sid", "shortId"), ("pqv", "mldsa65Verify"), ("spx", "spiderX")] {
                if let Some(v) = q.get(qk).filter(|s| !s.is_empty()) {
                    rl.insert(jk.to_string(), Value::String(v.clone()));
                }
            }
            stream.insert("realitySettings".to_string(), Value::Object(rl));
        }
        _ => {}
    }

    if let Some(fm_str) = q.get("fm").filter(|s| !s.is_empty()) {
        let fm_val: Value = serde_json::from_str(fm_str).map_err(|e| e.to_string())?;
        stream.insert("finalmask".to_string(), fm_val);
    }

    Ok(stream)
}

fn parse_hy2_ports(text: &str) -> Result<Vec<(u16, u16)>, String> {
    let mut ranges = Vec::new();
    for item in text.split(',') {
        let (f, t) = match item.split_once('-') {
            Some((a, b)) => (a, b),
            None => (item, item),
        };
        let left: u16 = f.parse().map_err(|_| "invalid hy2 port".to_string())?;
        let right: u16 = t.parse().map_err(|_| "invalid hy2 port".to_string())?;
        if left == 0 || left > right {
            return Err("invalid hy2 port range".to_string());
        }
        ranges.push((left, right));
    }
    if ranges.is_empty() {
        return Err("empty hy2 ports".to_string());
    }
    Ok(ranges)
}

fn parse_hysteria2_link(text: &str) -> Result<Value, String> {
    let (scheme, rest) = text.split_once("://").ok_or("invalid hy2")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, suffix) = (&rest[..end], &rest[end..]);
    let (user_prefix, host_port) = match authority.rfind('@') {
        Some(at) => (&authority[..=at], &authority[at + 1..]),
        None => ("", authority),
    };
    let (host_part, mut port_text) = if host_port.starts_with('[') {
        let close = host_port.find(']').ok_or("unclosed ipv6")?;
        let h = &host_port[..=close];
        let _: IpAddr = h[1..h.len() - 1].parse().map_err(|_| "invalid ipv6")?;
        let tail = &host_port[close + 1..];
        let pt = if tail.is_empty() {
            "443"
        } else {
            tail.strip_prefix(':').ok_or("invalid hy2 port")?
        };
        (h, pt)
    } else if let Some((h, p)) = host_port.split_once(':') {
        (h, p)
    } else {
        (host_port, "443")
    };

    let mut ports = parse_hy2_ports(port_text)?;
    let normalized = format!("{scheme}://{user_prefix}{host_part}:{}{suffix}", ports[0].0);
    let u = Url::parse(&normalized).map_err(|_| "invalid hy2 url")?;
    let hostname = u
        .host_str()
        .ok_or("missing host")?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if hostname.is_empty() || (!u.path().is_empty() && u.path() != "/") {
        return Err("invalid hy2 url".to_string());
    }

    let raw_pairs = parse_raw_query(u.query().unwrap_or(""));
    let mut seen_keys = HashSet::new();
    let mut q = std::collections::HashMap::new();
    for (k, v) in raw_pairs {
        if !seen_keys.insert(k.clone()) {
            return Err("duplicate query parameter".to_string());
        }
        q.insert(k, v);
    }

    for key in ["insecure", "allowInsecure"] {
        if let Some(v) = q.get(key) {
            if v != "0" && !v.eq_ignore_ascii_case("false") {
                return Err("insecure hy2 unsupported".to_string());
            }
        }
    }
    if q.get("pinSHA256").map(|s| !s.is_empty()).unwrap_or(false) {
        return Err("pinSHA256 unsupported".to_string());
    }
    if let Some(sec) = q.get("security").filter(|s| !s.is_empty()) {
        if sec != "tls" {
            return Err("invalid hy2 security".to_string());
        }
    }

    for key in ["ports", "mport"] {
        if let Some(pv) = q.get(key) {
            if ports.len() != 1 || ports[0].0 != ports[0].1 || (key == "mport" && q.contains_key("ports")) {
                return Err("conflicting hy2 ports".to_string());
            }
            port_text = pv;
            ports = parse_hy2_ports(port_text)?;
        }
    }

    let mut auth = percent_decode(u.username());
    if let Some(pw) = u.password() {
        auth.push(':');
        auth.push_str(&percent_decode(pw));
    }

    let mut stream = build_projected_stream("hysteria2", &hostname, &q)?;
    stream.insert("network".to_string(), Value::String("hysteria".to_string()));
    let mut hy_set = Map::new();
    hy_set.insert("version".to_string(), json!(2));
    if !auth.is_empty() {
        hy_set.insert("auth".to_string(), Value::String(auth));
    }
    stream.insert("hysteriaSettings".to_string(), Value::Object(hy_set));

    let mut udp_masks = Vec::new();
    if let Some(obfs) = q.get("obfs").filter(|s| !s.is_empty() && *s != "none") {
        let pw = q.get("obfs-password").cloned().unwrap_or_default();
        if obfs != "salamander" || pw.len() < 4 {
            return Err("invalid hy2 obfs".to_string());
        }
        udp_masks.push(json!({
            "type": "salamander",
            "settings": { "password": pw }
        }));
    } else if q.get("obfs-password").map(|s| !s.is_empty()).unwrap_or(false) {
        return Err("unexpected obfs-password".to_string());
    }

    if ports.len() > 1 || ports[0].0 != ports[0].1 {
        let interval: i32 = match q.get("hop-interval") {
            Some(iv) => {
                let parsed: i32 = iv.parse().map_err(|_| "invalid hop-interval")?;
                if parsed < 5 {
                    return Err("hop-interval < 5".to_string());
                }
                parsed
            }
            None => 30,
        };
        let port_str = ports
            .iter()
            .map(|(a, b)| if a == b { a.to_string() } else { format!("{a}-{b}") })
            .collect::<Vec<_>>()
            .join(",");
        udp_masks.push(json!({
            "type": "udphop",
            "settings": {
                "mode": "intervalLocal,intervalRemote",
                "remotePorts": port_str,
                "interval": interval
            }
        }));
    } else if q.contains_key("hop-interval") {
        return Err("hop-interval without multiport".to_string());
    }

    let mut fm = Map::new();
    if !udp_masks.is_empty() {
        fm.insert("udp".to_string(), Value::Array(udp_masks));
    }
    let up = q.get("up").cloned().unwrap_or_default();
    let down = q.get("down").cloned().unwrap_or_default();
    if !up.is_empty() || !down.is_empty() {
        fm.insert(
            "quicParams".to_string(),
            json!({
                "congestion": "brutal",
                "brutalUp": up,
                "brutalDown": down,
            }),
        );
    }
    if !fm.is_empty() {
        stream.insert("finalmask".to_string(), Value::Object(fm));
    }

    let tag = percent_decode(u.fragment().unwrap_or(""));
    let mut ob = Map::new();
    ob.insert("protocol".to_string(), Value::String("hysteria".to_string()));
    if !tag.is_empty() {
        ob.insert("tag".to_string(), Value::String(tag));
    }
    ob.insert(
        "settings".to_string(),
        json!({
            "version": 2,
            "address": hostname,
            "port": ports[0].0,
        }),
    );
    ob.insert("streamSettings".to_string(), Value::Object(stream));
    Ok(Value::Object(ob))
}

pub fn omit_empty_json(val: Value) -> Option<Value> {
    match val {
        Value::Null => None,
        Value::String(s) => {
            if s.is_empty() {
                None
            } else {
                Some(Value::String(s))
            }
        }
        Value::Bool(b) => {
            if !b {
                None
            } else {
                Some(Value::Bool(true))
            }
        }
        Value::Number(n) => {
            if n.as_f64().map(|f| f == 0.0).unwrap_or(false) {
                None
            } else {
                Some(Value::Number(n))
            }
        }
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                if let Some(cleaned) = omit_empty_json(item) {
                    let is_empty_container = match &cleaned {
                        Value::Object(m) => m.is_empty(),
                        Value::Array(a) => a.is_empty(),
                        _ => false,
                    };
                    if !is_empty_container {
                        out.push(cleaned);
                    }
                }
            }
            if out.is_empty() {
                None
            } else {
                Some(Value::Array(out))
            }
        }
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                if let Some(cleaned) = omit_empty_json(v) {
                    let is_empty_container = match &cleaned {
                        Value::Object(m) => m.is_empty(),
                        Value::Array(a) => a.is_empty(),
                        _ => false,
                    };
                    if !is_empty_container {
                        out.insert(k, cleaned);
                    }
                }
            }
            if out.is_empty() {
                None
            } else {
                Some(Value::Object(out))
            }
        }
    }
}

pub fn fix_xray_send_through(root: &mut Value) {
    let Some(outbounds) = root
        .as_object_mut()
        .and_then(|o| o.get_mut("outbounds"))
        .and_then(|v| v.as_array_mut())
    else {
        return;
    };
    for item in outbounds {
        let Some(ob) = item.as_object_mut() else {
            continue;
        };
        let send_through = ob
            .get("sendThrough")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let tag = ob.get("tag").and_then(|v| v.as_str()).unwrap_or("");
        if tag.is_empty() && !send_through.is_empty() {
            ob.insert("tag".to_string(), Value::String(send_through));
        }
        ob.remove("sendThrough");
    }
}
