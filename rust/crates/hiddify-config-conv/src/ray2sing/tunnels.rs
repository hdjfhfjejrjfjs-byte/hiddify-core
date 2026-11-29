//! Censorship-resistant DNS tunnels, MASQUE (including Cloudflare WARP detection), and Aether.
//!
//! 1:1 equivalent to `dnstt.go`, `masterdns.go`, `soar.go`, `slipnet.go`, `dnst.go`,
//! `masque.go`, `h_masque_warp.go`, `aether.go`, and `cloudflare.IsWARPHost`.

use super::common::{
    apply_dialer_options, decode_base64_fault_tolerant, decode_hex, duration_or_seconds_ns,
    encode_query_sorted, format_go_duration_ns, get_one_of_default, is_base64_chars_only,
    join_host_port, normalize_str, parse_go_url, parse_query_pairs, parse_url, path_escape,
    percent_decode_lossy, query_encode_component, split_host_port, split_list, to_bool,
    to_bool_opt, to_duration_opt_ns, to_f64_opt, to_int, to_int_opt, warp_duration_ns,
};
use base64::engine::general_purpose::{
    STANDARD as B64_STD, STANDARD_NO_PAD as B64_RAW_STD, URL_SAFE as B64_URL,
    URL_SAFE_NO_PAD as B64_RAW_URL,
};
use base64::Engine;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const DEFAULT_MASTERDNS_RESOLVERS: &[&str] = &[
    "8.8.8.8",
    "8.8.4.4",
    "1.1.1.1",
    "1.0.0.1",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
];

const AETHER_MASQUE_SNI: &str = "www.cloudflare.com";

// ============================================================================
// Cloudflare WARP host/CIDR detection (common/cloudflare/h_warp_detect.go)
// ============================================================================

fn ipv4_in_cidr(ip: Ipv4Addr, net: [u8; 4], prefix_len: u8) -> bool {
    let mask = if prefix_len == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix_len)
    };
    (u32::from(ip) & mask) == (u32::from(Ipv4Addr::from(net)) & mask)
}

fn ipv6_in_cidr(ip: Ipv6Addr, net: [u16; 8], prefix_len: u8) -> bool {
    let mask = if prefix_len == 0 {
        0u128
    } else {
        !0u128 << (128 - prefix_len)
    };
    (u128::from(ip) & mask) == (u128::from(Ipv6Addr::from(net)) & mask)
}

pub fn is_warp_ip(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            ipv4_in_cidr(v4, [162, 159, 192, 0], 21)
                || ipv4_in_cidr(v4, [188, 114, 96, 0], 20)
                || ipv4_in_cidr(v4, [8, 6, 112, 0], 24)
                || ipv4_in_cidr(v4, [8, 34, 70, 0], 24)
                || ipv4_in_cidr(v4, [8, 34, 146, 0], 24)
                || ipv4_in_cidr(v4, [8, 35, 211, 0], 24)
                || ipv4_in_cidr(v4, [8, 39, 125, 0], 24)
                || ipv4_in_cidr(v4, [8, 39, 204, 0], 24)
                || ipv4_in_cidr(v4, [8, 39, 214, 0], 24)
                || ipv4_in_cidr(v4, [8, 47, 69, 0], 24)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_warp_ip(IpAddr::V4(v4));
            }
            ipv6_in_cidr(v6, [0x2606, 0x4700, 0x100, 0, 0, 0, 0, 0], 48)
                || ipv6_in_cidr(v6, [0x2606, 0x4700, 0x00d0, 0, 0, 0, 0, 0], 48)
                || ipv6_in_cidr(v6, [0x2606, 0x4700, 0x102, 0, 0, 0, 0, 0], 48)
                || ipv6_in_cidr(v6, [0x2606, 0x4700, 0x103, 0, 0, 0, 0, 0], 48)
                || ipv6_in_cidr(v6, [0x2606, 0x4700, 0x104, 0, 0, 0, 0, 0], 48)
        }
    }
}

pub fn is_warp_host(host: &str) -> bool {
    let host = host.trim();
    if let Ok(sa) = host.parse::<SocketAddr>() {
        return is_warp_ip(sa.ip());
    }
    let stripped = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = stripped.parse::<IpAddr>() {
        return is_warp_ip(ip);
    }
    let name = match stripped.split_once(':') {
        Some((n, _)) => n,
        None => stripped,
    };
    let lower = name.to_lowercase();
    let lower = lower.trim_end_matches('.');
    lower == "cloudflareclient.com" || lower.ends_with(".cloudflareclient.com")
}

// ============================================================================
// SmartPool & Discovery shared helpers (dnstt.go & soar.go)
// ============================================================================

fn discovery_option(params: &HashMap<String, String>) -> Option<Map<String, Value>> {
    let country = get_one_of_default(params, "", &["country", "cc"]).to_lowercase();
    let sample_ranges = to_int(&get_one_of_default(params, "", &["sample_ranges"]));
    let want = to_int(&get_one_of_default(params, "", &["discovery_want"]));
    let concurrency = to_int(&get_one_of_default(params, "", &["discovery_concurrency"]));
    let pace = duration_or_seconds_ns(&get_one_of_default(params, "", &["discovery_pace"]));
    let mut m = Map::new();
    if !country.is_empty() {
        m.insert("country".to_string(), Value::String(country));
    }
    if sample_ranges != 0 {
        m.insert("sample_ranges".to_string(), json!(sample_ranges));
    }
    if want != 0 {
        m.insert("want".to_string(), json!(want));
    }
    if concurrency != 0 {
        m.insert("concurrency".to_string(), json!(concurrency));
    }
    if pace != 0 {
        m.insert("pace".to_string(), Value::String(format_go_duration_ns(pace)));
    }
    if m.is_empty() {
        None
    } else {
        Some(m)
    }
}

fn with_discovery(
    pool: Option<Map<String, Value>>,
    params: &HashMap<String, String>,
    default_enabled: bool,
) -> Option<Map<String, Value>> {
    let Some(disc) = discovery_option(params) else {
        return pool;
    };
    let mut p = pool.unwrap_or_else(|| {
        let mut m = Map::new();
        if default_enabled {
            m.insert("enabled".to_string(), Value::Bool(true));
        }
        m
    });
    p.insert("discovery".to_string(), Value::Object(disc));
    Some(p)
}

fn smart_pool_option(value: &str) -> Option<Map<String, Value>> {
    let v = value.trim();
    if v.is_empty() {
        return None;
    }
    match v.to_lowercase().as_str() {
        "0" | "false" | "no" | "off" => None,
        "1" | "true" | "yes" | "on" => {
            let mut m = Map::new();
            m.insert("enabled".to_string(), Value::Bool(true));
            Some(m)
        }
        _ => {
            let mut m = Map::new();
            m.insert("enabled".to_string(), Value::Bool(true));
            m.insert("load_balance".to_string(), Value::String(v.to_string()));
            Some(m)
        }
    }
}

fn soar_smart_pool_option(value: &str) -> Option<Map<String, Value>> {
    let v = value.trim();
    if v.is_empty() {
        return None;
    }
    if let Some(enabled) = to_bool_opt(v) {
        let mut m = Map::new();
        if enabled {
            m.insert("enabled".to_string(), Value::Bool(true));
        }
        return Some(m);
    }
    let mut m = Map::new();
    m.insert("enabled".to_string(), Value::Bool(true));
    m.insert("load_balance".to_string(), Value::String(v.to_string()));
    Some(m)
}

fn split_masterdns_list(value: &str) -> Vec<String> {
    value
        .split(|c: char| matches!(c, ',' | ';' | '\n' | '\r' | ' ' | '\t'))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn json_value_string(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if f.fract() == 0.0 && f.abs() < (i64::MAX as f64) {
                    (f as i64).to_string()
                } else {
                    f.to_string()
                }
            } else {
                n.to_string()
            }
        }
        Value::Array(arr) => arr
            .iter()
            .map(json_value_string)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(","),
        other => other.to_string(),
    }
}

// ============================================================================
// DNSTT (dnstt.go)
// ============================================================================

pub fn dnstt_singbox(url: &str) -> Result<Map<String, Value>, String> {
    let u = parse_url(url, 443)?;
    let decoded = &u.params;

    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("dnstt".to_string()));
    out.insert("tag".to_string(), Value::String(format!("{}§hide§", u.name)));
    apply_dialer_options(decoded, &mut out);

    let pubkey = get_one_of_default(decoded, "", &["pubkey", "publickey", "serverpublickey"]);
    if !pubkey.is_empty() {
        out.insert("pubkey".to_string(), Value::String(pubkey));
    }
    let domain = get_one_of_default(decoded, "", &["domain", "serveraddress", "address"]);
    if !domain.is_empty() {
        out.insert("domain".to_string(), Value::String(domain));
    }
    let resolvers: Vec<String> = get_one_of_default(decoded, "", &["resolver"])
        .split(',')
        .map(str::to_string)
        .collect();
    out.insert("resolvers".to_string(), json!(resolvers));

    for (param_key, json_key) in [
        ("pretest-domain", "pretest-domain"),
        ("pretest-record-type", "pretest-record-type"),
        ("record-type", "record-type"),
        ("utls", "utls"),
    ] {
        let v = get_one_of_default(decoded, "", &[param_key]);
        if !v.is_empty() {
            out.insert(json_key.to_string(), Value::String(v));
        }
    }

    let clientid_size = to_int_opt(&get_one_of_default(decoded, "", &["clientid-size"]));
    let record_type = get_one_of_default(decoded, "", &["record-type"]);
    let compat_raw = get_one_of_default(decoded, "", &["dnstt-compat"]);
    let mut dnstt_compat = to_bool(&get_one_of_default(decoded, "false", &["dnstt-compat"]), false);
    if clientid_size.is_none() && record_type.is_empty() && compat_raw.is_empty() {
        dnstt_compat = true;
    }
    if dnstt_compat {
        out.insert("dnstt-compat".to_string(), Value::Bool(true));
    }
    if let Some(v) = clientid_size {
        out.insert("clientid-size".to_string(), json!(v));
    }
    if let Some(v) = to_int_opt(&get_one_of_default(decoded, "", &["max-qname-len"])) {
        out.insert("max-qname-len".to_string(), json!(v));
    }
    if let Some(v) = to_int_opt(&get_one_of_default(decoded, "", &["max-num-labels"])) {
        out.insert("max-num-labels".to_string(), json!(v));
    }
    if let Some(v) = to_f64_opt(&get_one_of_default(decoded, "", &["rps"])) {
        out.insert("rps".to_string(), json!(v));
    }
    if to_bool(&get_one_of_default(decoded, "false", &["single-resolver"]), false) {
        out.insert("single-resolver".to_string(), Value::Bool(true));
    }
    if let Some(v) = to_int_opt(&get_one_of_default(decoded, "0", &["mtu"])) {
        out.insert("mtu".to_string(), json!(v));
    }
    if let Some(v) = to_int_opt(&get_one_of_default(decoded, "", &["max-streams"])) {
        out.insert("max-streams".to_string(), json!(v));
    }
    if let Some(ns) = to_duration_opt_ns(&get_one_of_default(decoded, "", &["idle-timeout"])) {
        out.insert("idle-timeout".to_string(), Value::String(format_go_duration_ns(ns)));
    }
    if let Some(ns) = to_duration_opt_ns(&get_one_of_default(decoded, "", &["keepalive"])) {
        out.insert("keepalive".to_string(), Value::String(format_go_duration_ns(ns)));
    }
    if to_bool(&get_one_of_default(decoded, "false", &["udp-accept-errors"]), false) {
        out.insert("udp-accept-errors".to_string(), Value::Bool(true));
    }
    if to_bool(&get_one_of_default(decoded, "true", &["udp-shared-socket"]), true) {
        out.insert("udp-shared-socket".to_string(), Value::Bool(true));
    }
    if let Some(v) = to_int_opt(&get_one_of_default(decoded, "", &["udp-workers"])) {
        out.insert("udp-workers".to_string(), json!(v));
    }
    let sp = with_discovery(
        smart_pool_option(&get_one_of_default(decoded, "", &["smart-pool", "smart_pool"])),
        decoded,
        false,
    );
    if let Some(sp_map) = sp {
        out.insert("smart_pool".to_string(), Value::Object(sp_map));
    }
    Ok(out)
}

// ============================================================================
// WhiteDNS profile helper (soar.go)
// ============================================================================

fn white_dns_profile_link(link: &str, scheme: &str) -> Option<(HashMap<String, String>, String)> {
    if !link.to_lowercase().starts_with(scheme) {
        return None;
    }
    let mut body = &link[scheme.len()..];
    let mut name = String::new();
    if let Some((b, frag)) = body.split_once('#') {
        name = percent_decode_lossy(frag, false);
        body = b;
    }
    if let Some((b, _)) = body.split_once('?') {
        body = b;
    }
    let body = body.trim();
    if body.is_empty() || body.contains(['@', '.', ':']) {
        return None;
    }
    let decoded = decode_base64_fault_tolerant(body).ok()?;
    let root: Value = serde_json::from_str(&decoded).ok()?;
    if root.get("schema").and_then(Value::as_str) != Some("whitedns.profile") {
        return None;
    }
    let profile = root.get("profile")?;
    let server = profile.get("server");

    let mut params = HashMap::new();
    let domain = server
        .and_then(|s| s.get("domain"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .trim_end_matches('.')
        .to_string();
    params.insert("domain".to_string(), domain);

    if let Some(pk) = server
        .and_then(|s| s.get("public_key"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        params.insert("publickey".to_string(), pk.to_string());
    }
    if let Some(ek) = server
        .and_then(|s| s.get("encryption_key"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        params.insert("key".to_string(), ek.to_string());
    }
    if let Some(em) = server.and_then(|s| s.get("encryption_method")).and_then(Value::as_i64) {
        params.insert("encryption".to_string(), em.to_string());
    }
    if let Some(res_arr) = profile.get("resolvers").and_then(Value::as_array) {
        let res_strs: Vec<String> = res_arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        if !res_strs.is_empty() {
            params.insert("resolvers".to_string(), res_strs.join(","));
        }
    }
    if scheme == "soar://" {
        white_dns_soar_settings(&mut params, profile.get("soarSettings").and_then(Value::as_object));
    }
    if name.is_empty() {
        name = profile
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
    }
    Some((params, name))
}

fn white_dns_soar_settings(params: &mut HashMap<String, String>, settings: Option<&Map<String, Value>>) {
    let get_str = |key: &str| -> Option<String> {
        let raw = settings?.get(key)?;
        Some(match raw {
            Value::String(s) => s.clone(),
            other => other.to_string().trim_matches('"').to_string(),
        })
    };

    let (discovery, country) = match settings {
        None => ("true".to_string(), "ir".to_string()),
        Some(_) => (
            get_str("discovery").unwrap_or_default(),
            get_str("country").unwrap_or_default(),
        ),
    };
    params.insert("discovery".to_string(), discovery.clone());
    if !to_bool(&discovery, false) && params.get("resolvers").map(String::as_str).unwrap_or("").is_empty() {
        params.insert("resolvers".to_string(), "1.1.1.1".to_string());
    }
    let cc = country.trim().to_lowercase();
    if cc.len() == 2 {
        params.insert("country".to_string(), cc);
    }

    for (param, key) in [
        ("tcp", "transport"),
        ("discoverywant", "discoveryWant"),
        ("discoveryconcurrency", "discoveryConcurrency"),
        ("safeqname", "safeQName"),
        ("maxqname", "maxQName"),
        ("maxanswer", "maxAnswer"),
        ("maxinflight", "maxInflight"),
        ("maxpathwindow", "maxPathWindow"),
        ("maxstreams", "maxStreams"),
    ] {
        if let Some(v) = get_str(key).filter(|s| !s.is_empty()) {
            params.insert(param.to_string(), v);
        }
    }
    for (param, key, mult_ns) in [
        ("discoverypace", "discoveryPaceMs", 1_000_000i64),
        ("hold", "holdMs", 1_000_000i64),
        ("sessionidle", "sessionIdleSeconds", 1_000_000_000i64),
        ("connecttimeout", "dialTimeoutSeconds", 1_000_000_000i64),
    ] {
        if let Some(v) = get_str(key).filter(|s| !s.is_empty()) {
            if let Ok(n) = v.parse::<i64>() {
                params.insert(param.to_string(), format_go_duration_ns(n * mult_ns));
            }
        }
    }
    for (param, key) in [
        ("streamwindow", "streamWindowKiB"),
        ("sendbuffer", "sendBufferKiB"),
    ] {
        if let Some(v) = get_str(key).filter(|s| !s.is_empty()) {
            if let Ok(n) = v.parse::<i64>() {
                params.insert(param.to_string(), (n * 1024).to_string());
            }
        }
    }
}

// ============================================================================
// MasterDNS (masterdns.go)
// ============================================================================

fn masterdns_json_link(link: &str) -> Option<(HashMap<String, String>, String)> {
    let mut body = link.strip_prefix("masterdns://").unwrap_or(link);
    let mut name = String::new();
    if let Some((b, frag)) = body.split_once('#') {
        name = frag.to_string();
        body = b;
    }
    let body = body.trim();
    if body.is_empty()
        || (body.contains(['?', '@', ':', '/', '.'])
            && !body.ends_with('=')
            && !is_base64_chars_only(body.trim_end_matches('=')))
    {
        return None;
    }
    let decoded = decode_base64_fault_tolerant(body).ok()?;
    let decoded = decoded.trim();
    if !decoded.starts_with('{') {
        return None;
    }
    let Value::Object(doc) = serde_json::from_str::<Value>(decoded).ok()? else {
        return None;
    };
    let mut params = HashMap::with_capacity(doc.len());
    for (k, v) in doc {
        params.insert(normalize_str(&k), json_value_string(&v));
    }
    if name.is_empty() {
        name = get_one_of_default(&params, "", &["name", "tag", "remarks"]);
    } else {
        name = percent_decode_lossy(&name, false);
    }
    Some((params, name))
}

fn masterdns_compression_name(value: &str) -> String {
    match value.trim() {
        "0" => "off".to_string(),
        "1" => "zstd".to_string(),
        "2" => "lz4".to_string(),
        "3" => "zlib".to_string(),
        other => other.to_string(),
    }
}

fn masterdns_smart_pool(value: &str, resolvers: &[String]) -> Option<Map<String, Value>> {
    if value.trim().is_empty() {
        for r in resolvers {
            if r.contains('/') && !r.contains("://") {
                return None;
            }
        }
        let mut m = Map::new();
        m.insert("enabled".to_string(), Value::Bool(true));
        return Some(m);
    }
    if let Some(sp) = soar_smart_pool_option(value) {
        if sp.get("enabled").and_then(Value::as_bool).unwrap_or(false) {
            return Some(sp);
        }
    }
    None
}

fn masterdns_outbound(params: &HashMap<String, String>, name_in: &str) -> Result<Map<String, Value>, String> {
    let domains = split_masterdns_list(&get_one_of_default(params, "", &["domains", "domain"]));
    if domains.is_empty() {
        return Err("masterdns link: the tunnel domain is missing".to_string());
    }
    let mut resolvers =
        split_masterdns_list(&get_one_of_default(params, "", &["resolvers", "resolver", "dns"]));
    let smart_pool = masterdns_smart_pool(
        &get_one_of_default(params, "", &["smart_pool", "smart-pool"]),
        &resolvers,
    );
    let sp_enabled = smart_pool
        .as_ref()
        .and_then(|m| m.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if resolvers.is_empty() {
        if sp_enabled {
            resolvers = vec!["auto".to_string()];
        } else {
            resolvers = DEFAULT_MASTERDNS_RESOLVERS
                .iter()
                .map(|s| (*s).to_string())
                .collect();
        }
    }

    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("masterdns".to_string()));
    let tag = if name_in.is_empty() {
        "masterdns".to_string()
    } else {
        name_in.to_string()
    };
    out.insert("tag".to_string(), Value::String(tag));
    apply_dialer_options(params, &mut out);
    out.insert("domains".to_string(), json!(domains));
    out.insert("resolvers".to_string(), json!(resolvers));

    let mut set_str = |k: &str, v: String| {
        if !v.is_empty() {
            out.insert(k.to_string(), Value::String(v));
        }
    };
    set_str(
        "encryption",
        get_one_of_default(params, "", &["encryption", "enc", "method", "data_encryption_method"]),
    );
    set_str(
        "key",
        get_one_of_default(params, "", &["key", "encryption_key", "password"]),
    );
    set_str(
        "mode",
        get_one_of_default(params, "", &["mode", "protocol_type"]).to_lowercase(),
    );
    set_str(
        "balancing",
        get_one_of_default(
            params,
            "",
            &["balancing", "balance", "strategy", "resolver_balancing_strategy"],
        ),
    );
    set_str(
        "upload_compression",
        masterdns_compression_name(&get_one_of_default(
            params,
            "",
            &["upload_compression", "ucomp", "upload_compression_type"],
        )),
    );
    set_str(
        "download_compression",
        masterdns_compression_name(&get_one_of_default(
            params,
            "",
            &["download_compression", "dcomp", "download_compression_type"],
        )),
    );
    set_str(
        "log_level",
        get_one_of_default(params, "", &["log_level"]).to_lowercase(),
    );
    set_str(
        "pretest_domain",
        get_one_of_default(params, "", &["pretest_domain"]),
    );
    set_str(
        "pretest_record_type",
        get_one_of_default(params, "", &["pretest_record_type"]),
    );

    if to_bool(&get_one_of_default(params, "", &["base_encode", "base_encode_data"]), false) {
        out.insert("base_encode".to_string(), Value::Bool(true));
    }

    for (json_key, keys) in [
        ("packet_duplication", &["packet_duplication", "dup", "duplication", "packet_duplication_count"][..]),
        ("setup_packet_duplication", &["setup_packet_duplication", "setup_dup", "setup_packet_duplication_count"][..]),
        ("min_upload_mtu", &["min_upload_mtu"][..]),
        ("max_upload_mtu", &["max_upload_mtu"][..]),
        ("min_download_mtu", &["min_download_mtu"][..]),
        ("max_download_mtu", &["max_download_mtu"][..]),
        ("mtu_test_retries", &["mtu_test_retries"][..]),
        ("mtu_test_parallelism", &["mtu_test_parallelism"][..]),
        ("workers", &["workers", "rx_tx_workers"][..]),
        ("process_workers", &["process_workers", "tunnel_process_workers"][..]),
        ("arq_window", &["arq_window", "arq_window_size"][..]),
    ] {
        let v = to_int(&get_one_of_default(params, "", keys));
        if v != 0 {
            out.insert(json_key.to_string(), json!(v));
        }
    }

    for (json_key, keys) in [
        ("mtu_test_timeout", &["mtu_test_timeout"][..]),
        ("ready_timeout", &["ready_timeout"][..]),
        ("connect_timeout", &["connect_timeout"][..]),
    ] {
        let ns = duration_or_seconds_ns(&get_one_of_default(params, "", keys));
        if ns != 0 {
            out.insert(json_key.to_string(), Value::String(format_go_duration_ns(ns)));
        }
    }

    for (json_key, keys) in [
        (
            "auto_remove_low_mtu_resolvers",
            &["auto_remove_low_mtu_resolvers", "auto_remove_low_mtu_servers"][..],
        ),
        (
            "recheck_inactive_resolvers",
            &["recheck_inactive_resolvers", "recheck_inactive_servers_enabled"][..],
        ),
        (
            "auto_disable_timeout_resolvers",
            &["auto_disable_timeout_resolvers", "auto_disable_timeout_servers"][..],
        ),
    ] {
        if let Some(b) = to_bool_opt(&get_one_of_default(params, "", keys)) {
            out.insert(json_key.to_string(), Value::Bool(b));
        }
    }

    if let Some(sp) = with_discovery(smart_pool, params, false) {
        out.insert("smart_pool".to_string(), Value::Object(sp));
    }
    if to_bool(&get_one_of_default(params, "", &["uot", "udp_over_tcp"]), false) {
        out.insert("udp_over_tcp".to_string(), json!({ "enabled": true }));
    }
    Ok(out)
}

pub fn masterdns_singbox(link: &str) -> Result<Map<String, Value>, String> {
    if let Some((params, name)) = white_dns_profile_link(link, "masterdns://") {
        return masterdns_outbound(&params, &name);
    }
    if let Some((params, name)) = masterdns_json_link(link) {
        return masterdns_outbound(&params, &name);
    }
    let mut u = parse_url(link, 53)?;
    if !u.hostname.is_empty()
        && !u.params.contains_key("domains")
        && !u.params.contains_key("domain")
    {
        u.params.insert("domains".to_string(), u.hostname.clone());
    }
    if !u.username.is_empty()
        && get_one_of_default(&u.params, "", &["key", "encryption_key", "password"]).is_empty()
    {
        let mut key = u.username.clone();
        if !u.password.is_empty() {
            key.push(':');
            key.push_str(&u.password);
        }
        u.params.insert("key".to_string(), key);
    }
    masterdns_outbound(&u.params, &u.name)
}

// ============================================================================
// Soar (soar.go)
// ============================================================================

fn validate_soar_public_key(value: &str) -> Result<(), String> {
    let value = value.trim();
    if value.is_empty() {
        return Err("public_key is required: the server's key, from soar-server pubkey".to_string());
    }
    for decoded in [
        B64_STD.decode(value).ok(),
        B64_RAW_STD.decode(value).ok(),
        B64_URL.decode(value).ok(),
        B64_RAW_URL.decode(value).ok(),
        decode_hex(value),
    ] {
        if let Some(bytes) = decoded {
            if bytes.len() == 32 {
                return Ok(());
            }
        }
    }
    Err("public_key: not a 32-byte Ed25519 key in base64 or hex".to_string())
}

fn soar_key_param(params: &HashMap<String, String>) -> String {
    get_one_of_default(
        params,
        "",
        &["public_key", "pk", "pubkey", "publickey", "server_key", "key"],
    )
}

fn soar_outbound(params: &HashMap<String, String>, name_in: &str) -> Result<Map<String, Value>, String> {
    let domain = get_one_of_default(params, "", &["domain", "zone"])
        .trim_end_matches('.')
        .to_string();
    if domain.is_empty() {
        return Err("soar link: the tunnel domain is missing".to_string());
    }
    let key = soar_key_param(params).trim().replace(' ', "+");
    validate_soar_public_key(&key).map_err(|e| format!("soar link: {e}"))?;

    let mut resolvers =
        split_masterdns_list(&get_one_of_default(params, "", &["resolvers", "resolver", "dns"]));
    if to_bool(&get_one_of_default(params, "", &["discovery"]), false) && !resolvers.is_empty() {
        resolvers.push("auto".to_string());
    }
    let sp = with_discovery(
        soar_smart_pool_option(&get_one_of_default(params, "", &["smart_pool", "smart-pool"])),
        params,
        true,
    );

    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("soar".to_string()));
    let tag = if name_in.is_empty() {
        "soar".to_string()
    } else {
        name_in.to_string()
    };
    out.insert("tag".to_string(), Value::String(tag));
    apply_dialer_options(params, &mut out);
    out.insert("domain".to_string(), Value::String(domain));
    out.insert("public_key".to_string(), Value::String(key));
    if !resolvers.is_empty() {
        out.insert("resolvers".to_string(), json!(resolvers));
    }
    if let Some(sp_map) = sp {
        out.insert("smart_pool".to_string(), Value::Object(sp_map));
    }
    for (jk, keys) in [
        ("pretest_domain", &["pretest_domain"][..]),
        ("pretest_record_type", &["pretest_record_type"][..]),
    ] {
        let v = get_one_of_default(params, "", keys);
        if !v.is_empty() {
            out.insert(jk.to_string(), Value::String(v));
        }
    }
    let tcp = get_one_of_default(params, "", &["tcp", "transport"]).to_lowercase();
    if !tcp.is_empty() {
        out.insert("tcp".to_string(), Value::String(tcp));
    }
    for (jk, key) in [
        ("safe_qname", "safe_qname"),
        ("max_qname", "max_qname"),
        ("max_answer", "max_answer"),
        ("max_inflight", "max_inflight"),
        ("max_path_window", "max_path_window"),
        ("max_streams", "max_streams"),
        ("stream_window", "stream_window"),
        ("send_buffer", "send_buffer"),
    ] {
        let v = to_int(&get_one_of_default(params, "", &[key]));
        if v != 0 {
            out.insert(jk.to_string(), json!(v));
        }
    }
    for (jk, key) in [
        ("hold", "hold"),
        ("session_idle", "session_idle"),
        ("connect_timeout", "connect_timeout"),
    ] {
        let ns = duration_or_seconds_ns(&get_one_of_default(params, "", &[key]));
        if ns != 0 {
            out.insert(jk.to_string(), Value::String(format_go_duration_ns(ns)));
        }
    }
    Ok(out)
}

pub fn soar_singbox(link: &str) -> Result<Map<String, Value>, String> {
    if let Some((params, name)) = white_dns_profile_link(link, "soar://") {
        return soar_outbound(&params, &name);
    }
    let mut u = parse_url(link, 53)?;
    if !u.hostname.is_empty() && get_one_of_default(&u.params, "", &["domain", "zone"]).is_empty() {
        u.params.insert("domain".to_string(), u.hostname.clone());
    }
    if !u.username.is_empty() && soar_key_param(&u.params).is_empty() {
        u.params.insert("publickey".to_string(), u.username.clone());
    }
    soar_outbound(&u.params, &u.name)
}

// ============================================================================
// SlipNet (slipnet.go)
// ============================================================================

struct SlipnetProfile {
    tunnel_type: String,
    name: String,
    domain: String,
    resolvers: String,
    public_key: String,
    socks_user: String,
    socks_pass: String,
    ssh_user: String,
    ssh_pass: String,
    ssh_port: i64,
    ssh_host: String,
    dns_transport: String,
    doh_url: String,
    payload_size: i64,
    vaydns_dnstt_compat: bool,
    vaydns_record_type: String,
    vaydns_max_qname_len: i64,
    vaydns_rps: f64,
    vaydns_max_num_labels: i64,
    vaydns_client_id_size: i64,
    ssh_tls: bool,
    ssh_ws: bool,
    ssh_http_proxy: String,
}

fn parse_slipnet_profile(link: &str) -> Result<SlipnetProfile, String> {
    let lower = link.to_lowercase();
    if lower.starts_with("slipnet-enc://") {
        return Err("slipnet-enc:// locked profiles are not supported, export the profile as a plain slipnet:// link".to_string());
    }
    if !lower.starts_with("slipnet://") {
        return Err("not a slipnet:// link".to_string());
    }
    let mut body: String = link["slipnet://".len()..]
        .split_whitespace()
        .collect();
    if let Some((b, _)) = body.split_once('#') {
        body = b.to_string();
    }
    let decoded = decode_base64_fault_tolerant(&body).map_err(|e| format!("slipnet link: {e}"))?;
    let fields: Vec<&str> = decoded.split('|').collect();
    if fields.len() < 12 {
        return Err(format!(
            "slipnet link: {} fields, at least 12 needed",
            fields.len()
        ));
    }
    let field = |i: usize| fields.get(i).copied().unwrap_or("");
    let int_field = |i: usize| field(i).parse::<i64>().unwrap_or(0);

    let mut p = SlipnetProfile {
        tunnel_type: field(1).to_lowercase(),
        name: field(2).to_string(),
        domain: field(3).to_string(),
        resolvers: field(4).to_string(),
        public_key: field(11).to_string(),
        socks_user: field(12).to_string(),
        socks_pass: field(13).to_string(),
        ssh_user: String::new(),
        ssh_pass: String::new(),
        ssh_port: 0,
        ssh_host: String::new(),
        dns_transport: field(22).to_lowercase(),
        doh_url: field(21).to_string(),
        payload_size: int_field(39),
        vaydns_dnstt_compat: false,
        vaydns_record_type: String::new(),
        vaydns_max_qname_len: 0,
        vaydns_rps: 0.0,
        vaydns_max_num_labels: 0,
        vaydns_client_id_size: 0,
        ssh_tls: false,
        ssh_ws: false,
        ssh_http_proxy: String::new(),
    };
    if fields.len() > 19 {
        p.ssh_user = field(15).to_string();
        p.ssh_pass = field(16).to_string();
        p.ssh_port = int_field(17);
        if p.ssh_port <= 0 {
            p.ssh_port = 22;
        }
        p.ssh_host = field(19).to_string();
    }
    if fields.len() > 49 {
        p.vaydns_dnstt_compat = field(41) == "1";
        p.vaydns_record_type = field(42).to_string();
        p.vaydns_max_qname_len = int_field(43);
        p.vaydns_rps = field(44).parse::<f64>().unwrap_or(0.0);
        p.vaydns_max_num_labels = int_field(48);
        p.vaydns_client_id_size = int_field(49);
    }
    if fields.len() > 59 {
        p.ssh_tls = field(50) == "1";
        p.ssh_http_proxy = field(52).to_string();
        p.ssh_ws = field(55) == "1";
    }
    Ok(p)
}

fn format_user_url(scheme: &str, user: &str, pass: Option<&str>, host: &str, query: &str, frag: &str) -> String {
    let mut s = format!("{scheme}://");
    if !user.is_empty() {
        s.push_str(&path_escape(user));
        if let Some(p) = pass {
            s.push(':');
            s.push_str(&path_escape(p));
        }
        s.push('@');
    }
    s.push_str(host);
    if !query.is_empty() {
        s.push('?');
        s.push_str(query);
    }
    if !frag.is_empty() {
        s.push('#');
        s.push_str(&path_escape(frag));
    }
    s
}

impl SlipnetProfile {
    fn dnstt_resolvers(&self) -> Vec<String> {
        let mut resolvers = Vec::new();
        for entry in self.resolvers.split(',') {
            let parts: Vec<&str> = entry.trim().split(':').collect();
            let host = parts.first().copied().unwrap_or("");
            if host.is_empty() {
                continue;
            }
            let mut port = parts
                .get(1)
                .copied()
                .filter(|s| !s.is_empty())
                .unwrap_or("53");
            match self.dns_transport.as_str() {
                "https" | "doh" => {
                    if !self.doh_url.is_empty() {
                        return vec![self.doh_url.clone()];
                    }
                    resolvers.push(format!("https://{host}/dns-query"));
                }
                "tls" | "dot" => {
                    if port == "53" {
                        port = "853";
                    }
                    resolvers.push(format!("dot://{}", join_host_port(host, port)));
                }
                _ => {
                    resolvers.push(join_host_port(host, port));
                }
            }
        }
        if resolvers.is_empty() {
            resolvers.push("auto".to_string());
        }
        resolvers
    }

    fn ssh_link_with(&self, user: &str, pass: &str, host: &str, port: i64) -> String {
        let hp = join_host_port(host, &port.to_string());
        let pass_opt = if !user.is_empty() { Some(pass) } else { None };
        format_user_url("ssh", user, pass_opt, &hp, "", &self.name)
    }

    fn chain(&self) -> Result<String, String> {
        let ssh_mode = self.tunnel_type.ends_with("_ssh");
        let base = self.tunnel_type.strip_suffix("_ssh").unwrap_or(&self.tunnel_type);
        match base {
            "dnstt" | "sayedns" | "vaydns" | "" => {}
            "ssh" | "direct" => {
                if self.ssh_tls || self.ssh_ws || !self.ssh_http_proxy.is_empty() {
                    return Err(format!(
                        "slipnet profile {:?}: SSH over TLS, WebSocket or an HTTP proxy is not supported",
                        self.name
                    ));
                }
                if self.ssh_host.is_empty() {
                    return Err(format!(
                        "slipnet profile {:?}: the SSH server address is missing",
                        self.name
                    ));
                }
                let (u, pw) = if !self.ssh_user.is_empty() {
                    (&self.ssh_user, &self.ssh_pass)
                } else {
                    (&self.socks_user, &self.socks_pass)
                };
                return Ok(self.ssh_link_with(u, pw, &self.ssh_host, self.ssh_port));
            }
            _ => {
                return Err(format!(
                    "slipnet profile {:?}: tunnel type {:?} is not supported (DNSTT, NoizDNS, VayDNS and SSH are)",
                    self.name, self.tunnel_type
                ));
            }
        }
        if self.public_key.is_empty() {
            return Err(format!(
                "slipnet profile {:?}: the server's public key is missing",
                self.name
            ));
        }
        if self.domain.is_empty() {
            return Err(format!(
                "slipnet profile {:?}: the tunnel domain is missing",
                self.name
            ));
        }
        let mut query = BTreeMap::new();
        query.insert("domain".to_string(), self.domain.clone());
        query.insert("pubkey".to_string(), self.public_key.clone());
        query.insert("resolver".to_string(), self.dnstt_resolvers().join(","));
        match base {
            "vaydns" => {
                query.insert(
                    "dnstt-compat".to_string(),
                    if self.vaydns_dnstt_compat { "1" } else { "0" }.to_string(),
                );
                if !self.vaydns_record_type.is_empty() {
                    query.insert("record-type".to_string(), self.vaydns_record_type.clone());
                }
                if self.vaydns_max_qname_len > 0 {
                    query.insert(
                        "max-qname-len".to_string(),
                        self.vaydns_max_qname_len.to_string(),
                    );
                }
                if self.vaydns_rps > 0.0 {
                    query.insert("rps".to_string(), self.vaydns_rps.to_string());
                }
                if self.vaydns_max_num_labels > 0 {
                    query.insert(
                        "max-num-labels".to_string(),
                        self.vaydns_max_num_labels.to_string(),
                    );
                }
                if self.vaydns_client_id_size > 0 {
                    query.insert(
                        "clientid-size".to_string(),
                        self.vaydns_client_id_size.to_string(),
                    );
                }
            }
            "sayedns" => {
                query.insert("dnstt-compat".to_string(), "1".to_string());
                query.insert("max-qname-len".to_string(), "150".to_string());
            }
            _ => {
                query.insert("dnstt-compat".to_string(), "1".to_string());
            }
        }
        if self.payload_size > 0 {
            query.insert("mtu".to_string(), self.payload_size.to_string());
        }
        let tunnel = format_user_url(
            "dnstt",
            "",
            None,
            &self.domain,
            &encode_query_sorted(&query),
            &self.name,
        );

        let front = if ssh_mode {
            let (u, pw) = if !self.ssh_user.is_empty() {
                (&self.ssh_user, &self.ssh_pass)
            } else {
                (&self.socks_user, &self.socks_pass)
            };
            if u.is_empty() {
                return Err(format!(
                    "slipnet profile {:?}: the SSH user is missing",
                    self.name
                ));
            }
            self.ssh_link_with(u, pw, "127.0.0.1", self.ssh_port)
        } else {
            let pass_opt = if !self.socks_user.is_empty() {
                Some(self.socks_pass.as_str())
            } else {
                None
            };
            format_user_url("socks", &self.socks_user, pass_opt, "127.0.0.1:1080", "", &self.name)
        };
        Ok(format!("{front} -> {tunnel}"))
    }
}

pub fn expand_slipnet_link(config: &str) -> String {
    if !config.to_lowercase().starts_with("slipnet://") {
        return config.to_string();
    }
    let Ok(p) = parse_slipnet_profile(config) else {
        return config.to_string();
    };
    p.chain().unwrap_or_else(|_| config.to_string())
}

pub fn slipnet_singbox(link: &str) -> Result<Map<String, Value>, String> {
    let p = parse_slipnet_profile(link)?;
    p.chain()?;
    Err(format!(
        "slipnet profile {:?} stands for several outbounds and is read as a chain",
        p.name
    ))
}

// ============================================================================
// DNST URL spec (dnst.go)
// ============================================================================

const DNST_BACKEND_PARAMS: &[&str] = &["user", "password", "pk", "method"];

struct DnstLink {
    transport: String,
    backend: String,
    domain: String,
    tag: String,
    params: HashMap<String, String>,
}

/// Minimal ASN.1 DER TLV parser to distinguish PKCS#8, PKCS#1 RSA, and SEC1 EC private keys.
fn read_der_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if data.len() < 2 {
        return None;
    }
    let tag = data[0];
    let len_byte = data[1];
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let num_bytes = (len_byte & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 || data.len() < 2 + num_bytes {
            return None;
        }
        let mut l = 0usize;
        for &b in &data[2..2 + num_bytes] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + num_bytes)
    };
    if data.len() < header_len + len {
        return None;
    }
    Some((tag, &data[header_len..header_len + len], &data[header_len + len..]))
}

fn detect_der_key_kind(der: &[u8]) -> Option<&'static str> {
    if der.starts_with(b"openssh-key-v1\0") {
        return Some("OPENSSH PRIVATE KEY");
    }
    let (seq_tag, seq_body, trailing) = read_der_tlv(der)?;
    if seq_tag != 0x30 || !trailing.is_empty() {
        return None;
    }
    let (v_tag, v_val, rest1) = read_der_tlv(seq_body)?;
    if v_tag != 0x02 || v_val.len() != 1 {
        return None;
    }
    let version = v_val[0];
    let (second_tag, second_body, rest2) = read_der_tlv(rest1)?;
    // PKCS#8: SEQUENCE { INTEGER(0), SEQUENCE { OID, ... }, OCTET STRING }
    if version == 0 && second_tag == 0x30 {
        if let Some((oid_tag, _, _)) = read_der_tlv(second_body) {
            if oid_tag == 0x06 {
                if let Some((oct_tag, _, _)) = read_der_tlv(rest2) {
                    if oct_tag == 0x04 {
                        return Some("PRIVATE KEY");
                    }
                }
            }
        }
    }
    // SEC1 ECPrivateKey: SEQUENCE { INTEGER(1), OCTET STRING, ... }
    if version == 1 && second_tag == 0x04 {
        return Some("EC PRIVATE KEY");
    }
    // PKCS#1 RSAPrivateKey: SEQUENCE { INTEGER(0|1), INTEGER(n), INTEGER(e), INTEGER(d), ... }
    if (version == 0 || version == 1) && second_tag == 0x02 {
        let mut rem = rest2;
        let mut int_count = 2;
        while let Some((t, _, next)) = read_der_tlv(rem) {
            if t != 0x02 {
                break;
            }
            int_count += 1;
            rem = next;
        }
        if int_count >= 9 {
            return Some("RSA PRIVATE KEY");
        }
    }
    None
}

fn dnst_key_body_to_pem(body: &str) -> Result<String, String> {
    let trimmed = body.trim().trim_end_matches('=');
    let der = B64_RAW_URL
        .decode(trimmed)
        .or_else(|_| B64_RAW_STD.decode(trimmed))
        .map_err(|_| "not base64url".to_string())?;
    let kind = detect_der_key_kind(&der)
        .ok_or_else(|| "not an OpenSSH, PKCS#8, PKCS#1 or EC private key".to_string())?;
    let std = B64_STD.encode(&der);
    let mut lines = Vec::new();
    let mut rest = std.as_str();
    while rest.len() > 64 {
        lines.push(&rest[..64]);
        rest = &rest[64..];
    }
    lines.push(rest);
    Ok(format!(
        "-----BEGIN {kind}-----\n{}\n-----END {kind}-----\n",
        lines.join("\n")
    ))
}

fn parse_dnst_json(body_in: &str) -> Result<DnstLink, String> {
    let body = match body_in.split_once('#') {
        Some((b, _)) => b,
        None => body_in,
    };
    let raw = match B64_RAW_URL.decode(body.trim_end_matches('=')) {
        Ok(b) => b,
        Err(e) => decode_base64_fault_tolerant(body)
            .map(|s| s.into_bytes())
            .map_err(|_| format!("dnst link: not base64url JSON: {e}"))?,
    };
    let doc: Value = serde_json::from_slice(&raw)
        .map_err(|e| format!("dnst link: invalid JSON: {e}"))?;
    let Some(root) = doc.as_object() else {
        return Err("dnst link: invalid JSON".to_string());
    };
    let Some(Value::Object(transport_map)) = root.get("transport") else {
        return Err("dnst link: the JSON needs \"transport\" and \"backend\" objects".to_string());
    };
    let Some(Value::Object(backend_map)) = root.get("backend") else {
        return Err("dnst link: the JSON needs \"transport\" and \"backend\" objects".to_string());
    };
    let mut d = DnstLink {
        transport: String::new(),
        backend: String::new(),
        domain: String::new(),
        tag: root
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        params: HashMap::new(),
    };
    for (k, v) in transport_map {
        let s = json_value_string(v);
        let nk = normalize_str(k);
        match nk.as_str() {
            "type" => d.transport = s.to_lowercase(),
            "domain" => d.domain = s,
            _ => {
                d.params.insert(nk, s);
            }
        }
    }
    for (k, v) in backend_map {
        let s = json_value_string(v);
        let nk = normalize_str(k);
        if nk == "type" {
            d.backend = s.to_lowercase();
            continue;
        }
        d.params.insert(nk, s);
    }
    Ok(d)
}

fn parse_dnst_link(link: &str) -> Result<DnstLink, String> {
    if !link.to_lowercase().starts_with("dnst://") {
        return Err("not a dnst:// link".to_string());
    }
    let body = link["dnst://".len()..].trim();
    if !body.contains('/') {
        return parse_dnst_json(body);
    }
    let u = parse_go_url(link).map_err(|e| format!("dnst link: {e}"))?;
    let trimmed_path = u.path.trim_matches('/');
    let parts: Vec<&str> = trimmed_path.split('/').collect();
    if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
        return Err(format!(
            "dnst link: the path must be /<transport>/<backend>, got {:?}",
            u.path
        ));
    }
    let mut grouped: HashMap<String, Vec<String>> = HashMap::new();
    for (k, v) in parse_query_pairs(&u.raw_query) {
        grouped.entry(normalize_str(&k)).or_default().push(v);
    }
    let mut params = HashMap::with_capacity(grouped.len());
    for (k, vals) in grouped {
        params.insert(k, vals.join(","));
    }
    if let Some(pk) = params.get("pk").cloned() {
        if !pk.is_empty() && !pk.contains("-----BEGIN") {
            let pem = dnst_key_body_to_pem(&pk).map_err(|e| format!("dnst link: pk: {e}"))?;
            params.insert("pk".to_string(), pem);
        }
    }
    Ok(DnstLink {
        transport: parts[0].to_lowercase(),
        backend: parts[1].to_lowercase(),
        domain: u.hostname,
        tag: u.fragment,
        params,
    })
}

impl DnstLink {
    fn dnstt_link(&self) -> String {
        let mut query = BTreeMap::new();
        for (k, v) in &self.params {
            if DNST_BACKEND_PARAMS.contains(&k.as_str()) || k == "type" || k == "domain" {
                continue;
            }
            query.insert(k.clone(), v.clone());
        }
        query.insert("domain".to_string(), self.domain.clone());
        if !self.params.contains_key("dnsttcompat") {
            query.insert(
                "dnstt-compat".to_string(),
                if self.transport == "dnstt" { "1" } else { "0" }.to_string(),
            );
        }
        if !self.params.contains_key("resolver") {
            if let Some(r) = self.params.get("resolvers") {
                query.remove("resolvers");
                query.insert("resolver".to_string(), r.clone());
            } else {
                query.insert("resolver".to_string(), "auto".to_string());
            }
        }
        format_user_url(
            "dnstt",
            "",
            None,
            &self.domain,
            &encode_query_sorted(&query),
            &self.tag,
        )
    }

    fn masterdns_link(&self) -> Result<String, String> {
        let key = get_one_of_default(&self.params, "", &["mkey", "key"]);
        let enc = self.params.get("encryption").map(String::as_str).unwrap_or("");
        if key.is_empty() && enc != "0" && !enc.eq_ignore_ascii_case("none") {
            return Err(format!(
                "dnst link {:?}: mkey (the MasterDnsVPN encryption key) is missing",
                self.tag
            ));
        }
        let mut query = BTreeMap::new();
        for (k, v) in &self.params {
            if DNST_BACKEND_PARAMS.contains(&k.as_str())
                || k == "type"
                || k == "domain"
                || k == "mkey"
                || k == "key"
            {
                continue;
            }
            query.insert(k.clone(), v.clone());
        }
        if !key.is_empty() {
            query.insert("key".to_string(), key);
        }
        if self.backend != "socks" {
            query.insert("mode".to_string(), "tcp".to_string());
        }
        Ok(format_user_url(
            "masterdns",
            "",
            None,
            &self.domain,
            &encode_query_sorted(&query),
            &self.tag,
        ))
    }

    fn chain(&self) -> Result<String, String> {
        if self.domain.is_empty() {
            return Err("dnst link: the tunnel domain is missing".to_string());
        }
        let tunnel = match self.transport.as_str() {
            "dnstt" | "vaydns" => self.dnstt_link(),
            "masterdns" => self.masterdns_link()?,
            "slipstream" => {
                return Err(format!(
                    "dnst link {:?}: the slipstream transport is not supported",
                    self.tag
                ));
            }
            "" => return Err("dnst link: the transport is missing".to_string()),
            other => {
                return Err(format!(
                    "dnst link {:?}: unknown transport {:?} (dnstt, vaydns and masterdns are supported)",
                    self.tag, other
                ));
            }
        };

        let user = self.params.get("user").map(String::as_str).unwrap_or("");
        let password = self.params.get("password").map(String::as_str).unwrap_or("");
        let front = match self.backend.as_str() {
            "socks" => {
                if self.transport == "masterdns" {
                    return Ok(tunnel);
                }
                let pass_opt = if !user.is_empty() { Some(password) } else { None };
                format_user_url("socks", user, pass_opt, "127.0.0.1:1080", "", &self.tag)
            }
            "ssh" => {
                if user.is_empty() {
                    return Err(format!("dnst link {:?}: the SSH user is missing", self.tag));
                }
                let pass_opt = if !password.is_empty() {
                    Some(password)
                } else {
                    None
                };
                let mut q = String::new();
                if let Some(pk) = self.params.get("pk").filter(|s| !s.is_empty()) {
                    q = format!("pk={}", query_encode_component(pk));
                }
                format_user_url("ssh", user, pass_opt, "127.0.0.1:22", &q, &self.tag)
            }
            "shadowsocks" => {
                let method = self.params.get("method").map(String::as_str).unwrap_or("");
                if method.is_empty() || password.is_empty() {
                    return Err(format!(
                        "dnst link {:?}: the Shadowsocks method and password are required",
                        self.tag
                    ));
                }
                format_user_url("ss", method, Some(password), "127.0.0.1:8388", "", &self.tag)
            }
            "custom" => return Ok(tunnel),
            "" => return Err("dnst link: the backend is missing".to_string()),
            other => {
                return Err(format!(
                    "dnst link {:?}: unknown backend {:?} (socks, ssh, shadowsocks and custom are supported)",
                    self.tag, other
                ));
            }
        };
        Ok(format!("{front} -> {tunnel}"))
    }
}

pub fn expand_dnst_link(config: &str) -> String {
    if !config.to_lowercase().starts_with("dnst://") {
        return config.to_string();
    }
    let Ok(d) = parse_dnst_link(config) else {
        return config.to_string();
    };
    d.chain().unwrap_or_else(|_| config.to_string())
}

pub fn dnst_singbox(link: &str) -> Result<Map<String, Value>, String> {
    let d = parse_dnst_link(link)?;
    d.chain()?;
    Err(format!("dnst link {:?} is read as a chain of links", d.tag))
}

// ============================================================================
// MASQUE + WARP MASQUE conversion (masque.go & h_masque_warp.go)
// ============================================================================

fn split_masque_key_link(link: &str) -> Option<(String, String)> {
    const SCHEME: &str = "masque://";
    let rest_all = link.strip_prefix(SCHEME)?;
    let (base, frag) = match rest_all.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (rest_all, None),
    };
    let (body, raw_query) = match base.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (base, None),
    };
    let at = body.rfind('@')?;
    if at == 0 {
        return None;
    }
    if let Some(q) = raw_query {
        let pairs = parse_query_pairs(q);
        if pairs
            .iter()
            .any(|(k, v)| (k == "key" || k == "private_key") && !v.is_empty())
        {
            return None;
        }
    }
    let key = percent_decode_lossy(&body[..at], false).trim().to_string();
    let mut rebuilt = format!("{SCHEME}{}", &body[at + 1..]);
    if let Some(q) = raw_query {
        rebuilt.push('?');
        rebuilt.push_str(q);
    }
    if let Some(f) = frag {
        rebuilt.push('#');
        rebuilt.push_str(f);
    }
    Some((key, rebuilt))
}

fn is_masque_address(host: &str) -> bool {
    let trimmed = host.trim_start_matches('[').trim_end_matches(']');
    if trimmed.parse::<IpAddr>().is_ok() {
        return true;
    }
    host.contains('.')
}

fn is_ipv6_endpoint(ep: &str) -> bool {
    if ep.starts_with('[') {
        return true;
    }
    matches!(ep.parse::<IpAddr>(), Ok(IpAddr::V6(_)))
}

struct MasqueParsed {
    tag: String,
    device_id: String,
    private_key: String,
    endpoint_public_key: String,
    ipv4: String,
    ipv6: String,
    endpoint_v4: String,
    endpoint_v6: String,
    endpoint_h2_v4: String,
    endpoint_h2_v6: String,
    license: String,
    tls_map: Map<String, Value>,
    use_ipv6: bool,
    udp_timeout_ns: i64,
    udp_keepalive_ns: i64,
    udp_initial_packet_size: u16,
    mtu: u32,
    unique_identifier: String,
    reconnect_delay_ns: i64,
    vhttp: String,
    server_name: String,
    scanner_map: Map<String, Value>,
    scanner_enabled: bool,
}

fn parse_masque(link: &str) -> Result<MasqueParsed, String> {
    let (key_opt, url_str) = match split_masque_key_link(link) {
        Some((k, rest)) => (Some(k), rest),
        None => (None, link.to_string()),
    };
    let is_key_link = key_opt.is_some();
    let mut u = parse_url(&url_str, 443)?;
    let param = |keys: &[&str]| get_one_of_default(&u.params, "", keys);

    let host_is_endpoint = !is_key_link
        && u.username.is_empty()
        && param(&["endpoint", "endpoint6"]).is_empty()
        && is_masque_address(&u.hostname);
    let id = if !u.username.is_empty() {
        u.username.clone()
    } else if !is_key_link && !host_is_endpoint {
        u.hostname.clone()
    } else {
        String::new()
    };

    let mut private_key = param(&["key", "private_key"]);
    let endpoint_public_key = param(&["peer", "endpoint_public_key", "public_key"]);
    let mut ipv4 = param(&["addr", "ipv4"]);
    let mut ipv6 = param(&["addr6", "ipv6_addr"]);
    let mut endpoint_h2_v4 = param(&["cfdef", "endpoint_h2"]);
    let mut endpoint_h2_v6 = String::new();
    let license = param(&["license"]);
    let mut endpoint_v4 = String::new();
    let mut endpoint_v6 = String::new();

    for ep in [param(&["endpoint"]), param(&["endpoint6"])] {
        if ep.is_empty() {
            continue;
        }
        if is_ipv6_endpoint(&ep) {
            endpoint_v6 = ep;
        } else {
            endpoint_v4 = ep;
        }
    }
    if !endpoint_h2_v4.is_empty() && is_ipv6_endpoint(&endpoint_h2_v4) {
        endpoint_h2_v6 = std::mem::take(&mut endpoint_h2_v4);
    }

    let mut insecure = to_bool(&param(&["insecure", "masque_insecure"]), false);
    if is_key_link || host_is_endpoint {
        if let Some(k) = key_opt {
            private_key = k;
        }
        let ep = join_host_port(&u.hostname, &u.port.to_string());
        if is_ipv6_endpoint(&u.hostname) {
            endpoint_v6 = ep;
        } else {
            endpoint_v4 = ep;
        }
        for addr_raw in split_list(&param(&["address", "ip"])) {
            let ip_part = addr_raw.split('/').next().unwrap_or(&addr_raw).trim();
            if let Ok(ip) = ip_part.parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(_) if ipv4.is_empty() => ipv4 = ip.to_string(),
                    IpAddr::V6(_) if ipv6.is_empty() => ipv6 = ip.to_string(),
                    _ => {}
                }
            }
        }
        if ipv4.is_empty() && ipv6.is_empty() {
            ipv4 = "172.16.0.2".to_string();
        }
        if is_key_link {
            insecure = to_bool(&param(&["insecure", "allow_insecure"]), true);
        }
        u.name = u.name.replace('+', " ");
    }

    let mut tls_map = Map::new();
    if insecure {
        tls_map.insert("insecure".to_string(), Value::Bool(true));
    }
    let cs = split_list(&param(&["cipher_suites"]));
    if !cs.is_empty() {
        tls_map.insert("cipher_suites".to_string(), json!(cs));
    }
    let curves = split_list(&param(&["curve_preferences"]));
    if !curves.is_empty() {
        tls_map.insert("curve_preferences".to_string(), json!(curves));
    }
    let mut fragment = !param(&["split"]).is_empty() || to_bool(&param(&["fragment"]), false);
    if !param(&["packets"]).is_empty() {
        fragment = true;
    }
    if fragment {
        tls_map.insert("fragment".to_string(), Value::Bool(true));
    }
    let ffd = warp_duration_ns(&param(&["fragment_fallback_delay"]));
    if ffd != 0 {
        tls_map.insert(
            "fragment_fallback_delay".to_string(),
            Value::String(format_go_duration_ns(ffd)),
        );
    }
    if to_bool(&param(&["record_fragment"]), false) {
        tls_map.insert("record_fragment".to_string(), Value::Bool(true));
    }
    if to_bool(&param(&["kernel_tx"]), false) {
        tls_map.insert("kernel_tx".to_string(), Value::Bool(true));
    }
    if to_bool(&param(&["kernel_rx"]), false) {
        tls_map.insert("kernel_rx".to_string(), Value::Bool(true));
    }
    let pins = split_list(&param(&[
        "pin",
        "pinned_peer_public_key_sha256",
        "certificate_public_key_sha256",
    ]));
    if !pins.is_empty() {
        tls_map.insert("certificate_public_key_sha256".to_string(), json!(pins));
    }
    let ech = param(&["ech", "ech_config_list"]).replace(' ', "+");
    if !ech.is_empty() {
        tls_map.insert(
            "ech".to_string(),
            json!({ "enabled": true, "config": [ech] }),
        );
    }

    let mut vhttp = param(&["vhttp", "transport"]).to_lowercase();
    if vhttp.is_empty() && to_bool(&param(&["h2"]), false) {
        vhttp = "h2".to_string();
    }
    if !matches!(vhttp.as_str(), "h2" | "h3" | "auto") {
        vhttp.clear();
    }

    let scanner_enabled = to_bool(&param(&["scanner", "scan"]), true);
    let mut scanner_map = Map::new();
    if scanner_enabled {
        scanner_map.insert("enabled".to_string(), Value::Bool(true));
    }
    let sc_count = to_int(&param(&["scan_count"]));
    if sc_count != 0 {
        scanner_map.insert("count".to_string(), json!(sc_count));
    }
    let sc_conc = to_int(&param(&["scan_concurrency"]));
    if sc_conc != 0 {
        scanner_map.insert("concurrency".to_string(), json!(sc_conc));
    }
    let max_rtt = warp_duration_ns(&param(&["max_rtt", "scan_max_rtt"]));
    if max_rtt != 0 {
        scanner_map.insert(
            "max_rtt".to_string(),
            Value::String(format_go_duration_ns(max_rtt)),
        );
    }
    let scan_to = warp_duration_ns(&param(&["scan_timeout"]));
    if scan_to != 0 {
        scanner_map.insert(
            "timeout".to_string(),
            Value::String(format_go_duration_ns(scan_to)),
        );
    }

    let tag = if u.name.is_empty() {
        "MASQUE".to_string()
    } else {
        u.name
    };

    Ok(MasqueParsed {
        tag,
        device_id: id.clone(),
        private_key,
        endpoint_public_key,
        ipv4,
        ipv6,
        endpoint_v4,
        endpoint_v6,
        endpoint_h2_v4,
        endpoint_h2_v6,
        license,
        tls_map,
        use_ipv6: to_bool(&param(&["ipv6", "use_ipv6", "masque_ipv6"]), false),
        udp_timeout_ns: warp_duration_ns(&param(&["udp_timeout"])),
        udp_keepalive_ns: warp_duration_ns(&param(&[
            "udp_keepalive_period",
            "keepalive",
            "keep_alive_period",
        ])),
        udp_initial_packet_size: to_int(&param(&["udp_initial_packet_size"])) as u16,
        mtu: to_int(&param(&["mtu"])) as u32,
        unique_identifier: id,
        reconnect_delay_ns: warp_duration_ns(&param(&["reconnect_delay"])),
        vhttp,
        server_name: param(&["sni", "masque_sni", "server_name"]),
        scanner_map,
        scanner_enabled,
    })
}

impl MasqueParsed {
    fn device_json(&self) -> Map<String, Value> {
        let mut d = Map::new();
        d.insert("private_key".to_string(), Value::String(self.private_key.clone()));
        for (k, v) in [
            ("endpoint_public_key", &self.endpoint_public_key),
            ("ipv4", &self.ipv4),
            ("ipv6", &self.ipv6),
            ("endpoint_v4", &self.endpoint_v4),
            ("endpoint_v6", &self.endpoint_v6),
            ("endpoint_h2_v4", &self.endpoint_h2_v4),
            ("endpoint_h2_v6", &self.endpoint_h2_v6),
            ("id", &self.device_id),
            ("license", &self.license),
        ] {
            if !v.is_empty() {
                d.insert(k.to_string(), Value::String(v.clone()));
            }
        }
        d
    }

    fn is_warp_masque(&self) -> bool {
        let sn = self.server_name.trim().to_lowercase();
        if sn.is_empty() || is_warp_host(&sn) {
            return true;
        }
        for ep in [
            &self.endpoint_v4,
            &self.endpoint_v6,
            &self.endpoint_h2_v4,
            &self.endpoint_h2_v6,
        ] {
            if !ep.is_empty() && is_warp_host(ep) {
                return true;
            }
        }
        false
    }

    fn warp_identifier(&self) -> String {
        if !self.unique_identifier.is_empty() {
            return self.unique_identifier.clone();
        }
        if !self.device_id.is_empty() {
            return self.device_id.clone();
        }
        let seed = if !self.private_key.is_empty() {
            self.private_key.clone()
        } else {
            format!(
                "{}|{}|{}|{}|{}",
                self.endpoint_v4,
                self.endpoint_v6,
                self.endpoint_h2_v4,
                self.endpoint_h2_v6,
                self.server_name
            )
        };
        let sum = Sha256::digest(seed.as_bytes());
        let mut h = String::from("masque-");
        for b in &sum[..6] {
            use std::fmt::Write as _;
            let _ = write!(&mut h, "{b:02x}");
        }
        h
    }

    fn link_endpoint(&self) -> (String, u16) {
        for ep in [
            &self.endpoint_v4,
            &self.endpoint_v6,
            &self.endpoint_h2_v4,
            &self.endpoint_h2_v6,
        ] {
            if ep.is_empty() {
                continue;
            }
            let Some((host, port_str)) = split_host_port(ep) else {
                return (ep.trim_start_matches('[').trim_end_matches(']').to_string(), 443);
            };
            let val = port_str.parse::<i64>().unwrap_or(0);
            let port = if val <= 0 || val > 65535 { 443 } else { val as u16 };
            return (host, port);
        }
        (String::new(), 0)
    }

    fn to_warp_endpoint(&self) -> Map<String, Value> {
        let mut masque = Map::new();
        masque.insert("enabled".to_string(), Value::Bool(true));
        if !self.tls_map.is_empty() {
            masque.insert("tls".to_string(), Value::Object(self.tls_map.clone()));
        }
        if self.use_ipv6 {
            masque.insert("use_ipv6".to_string(), Value::Bool(true));
        }
        if self.udp_keepalive_ns != 0 {
            masque.insert(
                "udp_keepalive_period".to_string(),
                Value::String(format_go_duration_ns(self.udp_keepalive_ns)),
            );
        }
        if self.udp_initial_packet_size != 0 {
            masque.insert(
                "udp_initial_packet_size".to_string(),
                json!(self.udp_initial_packet_size),
            );
        }
        if self.reconnect_delay_ns != 0 {
            masque.insert(
                "reconnect_delay".to_string(),
                Value::String(format_go_duration_ns(self.reconnect_delay_ns)),
            );
        }
        if !self.vhttp.is_empty() {
            masque.insert("vhttp".to_string(), Value::String(self.vhttp.clone()));
        }
        if !self.server_name.is_empty() {
            masque.insert("server_name".to_string(), Value::String(self.server_name.clone()));
        }
        if !self.private_key.is_empty() {
            masque.insert("device".to_string(), Value::Object(self.device_json()));
        }

        let mut out = Map::new();
        out.insert("type".to_string(), Value::String("warp".to_string()));
        out.insert("tag".to_string(), Value::String(self.tag.clone()));
        if self.private_key.is_empty() && !self.scanner_enabled {
            let (srv, port) = self.link_endpoint();
            if !srv.is_empty() {
                out.insert("server".to_string(), Value::String(srv));
            }
            if port != 0 {
                out.insert("server_port".to_string(), json!(port));
            }
        }
        let uid = self.warp_identifier();
        if !uid.is_empty() {
            out.insert("unique_identifier".to_string(), Value::String(uid));
        }
        out.insert("mode".to_string(), Value::String("masque".to_string()));
        let mtu = if self.mtu == 0 { 1280 } else { self.mtu };
        out.insert("mtu".to_string(), json!(mtu));
        if self.udp_timeout_ns != 0 {
            out.insert(
                "udp_timeout".to_string(),
                Value::String(format_go_duration_ns(self.udp_timeout_ns)),
            );
        }
        out.insert("scanner".to_string(), Value::Object(self.scanner_map.clone()));
        out.insert("masque".to_string(), Value::Object(masque));
        if !self.license.is_empty() {
            out.insert("profile".to_string(), json!({ "license": self.license }));
        }
        out
    }

    fn to_masque_outbound(&self) -> Map<String, Value> {
        let mut out = Map::new();
        out.insert("type".to_string(), Value::String("masque".to_string()));
        out.insert("tag".to_string(), Value::String(self.tag.clone()));
        out.insert("device".to_string(), Value::Object(self.device_json()));
        if !self.tls_map.is_empty() {
            out.insert("tls".to_string(), Value::Object(self.tls_map.clone()));
        }
        if self.use_ipv6 {
            out.insert("use_ipv6".to_string(), Value::Bool(true));
        }
        if self.udp_timeout_ns != 0 {
            out.insert(
                "udp_timeout".to_string(),
                Value::String(format_go_duration_ns(self.udp_timeout_ns)),
            );
        }
        if self.udp_keepalive_ns != 0 {
            out.insert(
                "udp_keepalive_period".to_string(),
                Value::String(format_go_duration_ns(self.udp_keepalive_ns)),
            );
        }
        if self.udp_initial_packet_size != 0 {
            out.insert(
                "udp_initial_packet_size".to_string(),
                json!(self.udp_initial_packet_size),
            );
        }
        if self.mtu != 0 {
            out.insert("mtu".to_string(), json!(self.mtu));
        }
        if !self.unique_identifier.is_empty() {
            out.insert(
                "unique_identifier".to_string(),
                Value::String(self.unique_identifier.clone()),
            );
        }
        if self.reconnect_delay_ns != 0 {
            out.insert(
                "reconnect_delay".to_string(),
                Value::String(format_go_duration_ns(self.reconnect_delay_ns)),
            );
        }
        if !self.vhttp.is_empty() {
            out.insert("vhttp".to_string(), Value::String(self.vhttp.clone()));
        }
        if !self.server_name.is_empty() {
            out.insert("server_name".to_string(), Value::String(self.server_name.clone()));
        }
        out.insert("scanner".to_string(), Value::Object(self.scanner_map.clone()));
        out
    }
}

pub enum MasqueResult {
    Outbound(Map<String, Value>),
    Endpoint(Map<String, Value>),
}

pub fn masque_link_singbox(link: &str) -> Result<MasqueResult, String> {
    let parsed = parse_masque(link)?;
    if parsed.is_warp_masque() {
        return Ok(MasqueResult::Endpoint(parsed.to_warp_endpoint()));
    }
    if parsed.private_key.is_empty() {
        return Err("masque link to a server that is not WARP has no device key".to_string());
    }
    Ok(MasqueResult::Outbound(parsed.to_masque_outbound()))
}

pub fn expand_inner_links(config: &str) -> String {
    if !config.starts_with("masque://") || config.contains(" -> ") {
        return config.to_string();
    }
    let Ok(u) = parse_go_url(config) else {
        return config.to_string();
    };
    let pairs = parse_query_pairs(&u.raw_query);
    let Some((_, inner)) = pairs.iter().find(|(k, _)| k == "inner" && !v_empty_helper(k)) else {
        return config.to_string();
    };
    if inner.is_empty() {
        return config.to_string();
    }
    let mut sorted: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, v) in &pairs {
        if k != "inner" {
            sorted.entry(k.clone()).or_default().push(v.clone());
        }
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
    let host_part = if u.port_str.is_empty() {
        u.hostname.clone()
    } else {
        join_host_port(&u.hostname, &u.port_str)
    };
    let pass_opt = if u.has_password {
        Some(u.password.as_str())
    } else {
        None
    };
    let outer = format_user_url(
        &u.scheme,
        &u.username,
        pass_opt,
        &format!("{}{}", host_part, u.path),
        &qparts.join("&"),
        &u.fragment,
    );
    format!("{} -> {outer}", expand_inner_links(inner))
}

fn v_empty_helper(_k: &str) -> bool {
    false
}

// ============================================================================
// Aether (aether.go)
// ============================================================================

struct AetherHop {
    role: &'static str,
    masque: bool,
    endpoint: String,
    scan: bool,
}

fn aether_carrier_mode(value: &str) -> &'static str {
    match value.to_lowercase().as_str() {
        "chain" => "chain",
        "reverse" => "reverse",
        "only" => "only",
        _ => "",
    }
}

fn aether_endpoint(value: &str) -> String {
    let Some((host, port_str)) = split_host_port(value.trim()) else {
        return String::new();
    };
    if host.is_empty() {
        return String::new();
    }
    let Ok(num) = port_str.parse::<i64>() else {
        return String::new();
    };
    if num <= 0 || num > 65535 {
        return String::new();
    }
    join_host_port(&host, &port_str)
}

fn aether_same_host(outer: &str, inner: &str) -> bool {
    if outer.is_empty() || inner.is_empty() {
        return false;
    }
    let oh = split_host_port(outer).map(|(h, _)| h).unwrap_or_default();
    let ih = split_host_port(inner).map(|(h, _)| h).unwrap_or_default();
    oh == ih
}

fn aether_identity(link: &str) -> String {
    let base = match link.split_once('#') {
        Some((b, _)) => b,
        None => link,
    };
    let sum = Sha256::digest(base.trim().as_bytes());
    let mut out = String::from("aether-");
    for b in &sum[..6] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn aether_scan_params(query: &mut BTreeMap<String, String>, mode: &str, ipv6: bool, masque: bool) {
    match mode {
        "turbo" => {
            query.insert("scan_count".to_string(), "16".to_string());
        }
        "thorough" => {
            query.insert("scan_count".to_string(), "256".to_string());
        }
        "ironclad" => {
            query.insert("max_rtt".to_string(), "2s".to_string());
        }
        _ => {}
    }
    if ipv6 {
        if masque {
            query.insert("scan_cidrs".to_string(), "2606:4700:103::/64".to_string());
        } else {
            query.insert(
                "scan_cidrs".to_string(),
                "2606:4700:d0::/64,2606:4700:d1::/64".to_string(),
            );
        }
    }
}

fn aether_chain(link: &str) -> Result<String, String> {
    let u = parse_url(link, 0)?;
    let param = |k: &str| -> String {
        u.params
            .get(&normalize_str(k))
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };
    let name = if u.name.is_empty() {
        "Aether".to_string()
    } else {
        u.name.clone()
    };
    let mut protocol = param("protocol").to_lowercase();
    if protocol.is_empty() {
        protocol = "wg".to_string();
    }
    let psiphon_raw = param("psiphon");
    let tor_raw = param("tor");
    let psiphon = aether_carrier_mode(&psiphon_raw);
    let tor = aether_carrier_mode(&tor_raw);
    if (psiphon.is_empty() && !psiphon_raw.is_empty()) || (tor.is_empty() && !tor_raw.is_empty()) {
        return Err(format!("aether link {name:?}: unknown psiphon or tor mode"));
    }
    if !psiphon.is_empty()
        && !tor.is_empty()
        && !((psiphon == "chain" && tor == "reverse") || (psiphon == "reverse" && tor == "chain"))
    {
        return Err(format!(
            "aether link {name:?}: psiphon and tor go together only one inside the tunnel and the other around it"
        ));
    }

    let mut inside = Vec::new();
    let mut around = Vec::new();
    let mut only = Vec::new();

    if !psiphon.is_empty() {
        let mut q = BTreeMap::new();
        let region = param("region").to_uppercase();
        if !region.is_empty() {
            q.insert("region".to_string(), region);
        }
        let plink = format!(
            "psiphon://?{}#{}",
            encode_query_sorted(&q),
            path_escape(&name)
        );
        match psiphon {
            "chain" => inside.push(plink),
            "reverse" => around.push(plink),
            _ => only.push(plink),
        }
    }
    if !tor.is_empty() {
        let tlink = format!("tor://#{}", path_escape(&name));
        match tor {
            "chain" => inside.push(tlink),
            "reverse" => around.push(tlink),
            _ => only.push(tlink),
        }
    }
    if !only.is_empty() {
        if only.len() > 1 || !inside.is_empty() || !around.is_empty() {
            return Err(format!(
                "aether link {name:?}: psiphon or tor alone goes with nothing else"
            ));
        }
        return Ok(only[0].clone());
    }

    let endpoint = if !u.hostname.is_empty() && u.port != 0 {
        join_host_port(&u.hostname, &u.port.to_string())
    } else {
        String::new()
    };
    let outer = aether_endpoint(&param("outer"));
    let mut inner = aether_endpoint(&param("inner"));
    let hops: Vec<AetherHop> = match protocol.as_str() {
        "wg" | "wireguard" | "warp" => vec![AetherHop {
            role: "wg",
            masque: false,
            endpoint,
            scan: true,
        }],
        "masque" => vec![AetherHop {
            role: "masque",
            masque: true,
            endpoint,
            scan: true,
        }],
        "gool" | "gool-classic" | "wiw" | "warp-in-warp" => {
            if aether_same_host(&outer, &inner) {
                inner.clear();
            }
            vec![
                AetherHop {
                    role: "inner-wg",
                    masque: false,
                    endpoint: inner,
                    scan: false,
                },
                AetherHop {
                    role: "wg",
                    masque: false,
                    endpoint: outer,
                    scan: true,
                },
            ]
        }
        "wg-over-masque" => vec![
            AetherHop {
                role: "inner-wg",
                masque: false,
                endpoint: inner,
                scan: false,
            },
            AetherHop {
                role: "masque",
                masque: true,
                endpoint: outer,
                scan: true,
            },
        ],
        "mim" | "masque-in-masque" => {
            if aether_same_host(&outer, &inner) {
                inner.clear();
            }
            vec![
                AetherHop {
                    role: "inner-masque",
                    masque: true,
                    endpoint: inner,
                    scan: false,
                },
                AetherHop {
                    role: "masque",
                    masque: true,
                    endpoint: outer,
                    scan: true,
                },
            ]
        }
        other => return Err(format!("aether link {name:?}: unknown protocol {other:?}")),
    };

    let mut transport = param("transport").to_lowercase();
    if transport != "h2" {
        transport = "h3".to_string();
    }
    if !around.is_empty() {
        if !hops.last().is_some_and(|h| h.masque) {
            return Err(format!(
                "aether link {name:?}: WARP through psiphon or tor needs a MASQUE protocol"
            ));
        }
        transport = "h2".to_string();
    }

    let ip_param = param("ip").to_lowercase();
    let ipv6 = ip_param == "v6" || ip_param == "6";
    let mut sni = param("sni");
    if sni.is_empty() {
        sni = AETHER_MASQUE_SNI.to_string();
    }
    let no_noise = param("noize").to_lowercase() == "off";
    let identity = aether_identity(link);

    let mut links = inside;
    for hop in hops {
        let mut query = BTreeMap::new();
        if hop.masque {
            query.insert("mode".to_string(), "masque".to_string());
            query.insert("vhttp".to_string(), transport.clone());
            query.insert("masque_sni".to_string(), sni.clone());
            if ipv6 {
                query.insert("masque_ipv6".to_string(), "1".to_string());
            }
            if param("fragment") == "1" {
                query.insert("fragment".to_string(), "1".to_string());
            }
        } else {
            query.insert("mode".to_string(), "wg".to_string());
            if no_noise {
                query.insert("search_noise".to_string(), "0".to_string());
            }
        }
        if hop.scan && hop.endpoint.is_empty() {
            aether_scan_params(&mut query, &param("scan").to_lowercase(), ipv6, hop.masque);
        }
        let server = if hop.endpoint.is_empty() {
            "auto"
        } else {
            &hop.endpoint
        };
        let user = format!("{identity}-{}", hop.role);
        let warp = format_user_url("warp", &user, None, server, &encode_query_sorted(&query), &name);
        links.push(warp);
    }
    links.extend(around);
    Ok(links.join(" -> "))
}

pub fn expand_aether_link(config: &str) -> String {
    if !config.to_lowercase().starts_with("aether://") {
        return config.to_string();
    }
    aether_chain(config).unwrap_or_else(|_| config.to_string())
}

pub fn aether_singbox(link: &str) -> Result<Map<String, Value>, String> {
    aether_chain(link)?;
    Err("aether link stands for several outbounds and is read as a chain".to_string())
}
