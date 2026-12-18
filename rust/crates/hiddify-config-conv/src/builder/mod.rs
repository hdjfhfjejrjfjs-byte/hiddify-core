//! Top-level sing-box configuration builder pipeline (JSON -> JSON).
//!
//! Mirrors `v2/config/builder.go`, orchestrating `options`, `inbounds`, `outbounds`,
//! `chain`, `dns`, `route`, and `keep_top`.

pub mod chain;
pub mod chain_profile;
pub mod dns;
pub mod inbounds;
pub mod keep_top;
pub mod options;
pub mod outbounds;
pub mod route;
pub mod tailnet;
pub mod tls_spoof;
pub mod tun_options;

use base64::engine::general_purpose::URL_SAFE;
use base64::Engine;
use options::{
    for_ipv6_only_host, for_router_mode, format_go_duration_ms, format_go_duration_secs,
    insert_bool_true, insert_str_nonempty, ipv6_for_clients, BuildContext, HiddifyOptions,
};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::net::ToSocketAddrs;
use std::sync::{mpsc, Mutex, OnceLock};
use std::thread;
use std::time::Duration;
use url::Url;

#[derive(Debug)]
pub struct BuildResult {
    pub config_json: String,
    pub warnings: Vec<String>,
}

static DEFAULT_CLASH_API_SECRET: OnceLock<String> = OnceLock::new();
static BLOCKED_IP_CACHE: OnceLock<Mutex<HashMap<String, Vec<String>>>> = OnceLock::new();

pub fn default_clash_api_secret() -> String {
    DEFAULT_CLASH_API_SECRET
        .get_or_init(|| generate_random_string(16))
        .clone()
}

fn generate_random_string(length: usize) -> String {
    let bytes_needed = (length * 6 + 7) / 8;
    let mut buf = vec![0u8; bytes_needed];
    if getrandom::getrandom(&mut buf).is_err() {
        return "hiddify".to_string();
    }
    let encoded = URL_SAFE.encode(&buf);
    encoded.chars().take(length).collect()
}

fn is_blocked_ip(ip: &str) -> bool {
    ip.starts_with("10.") || ip.starts_with("2001:4188:2:600:10")
}

fn lookup_ips_with_timeout(domain: &str) -> Vec<String> {
    let domain_owned = domain.to_string();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut res = Vec::new();
        if let Ok(addrs) = (domain_owned.as_str(), 80u16).to_socket_addrs() {
            for sa in addrs {
                let ip_str = sa.ip().to_string();
                if !is_blocked_ip(&ip_str) {
                    res.push(ip_str);
                }
            }
        }
        let _ = tx.send(res);
    });
    let res = rx.recv_timeout(Duration::from_millis(500)).unwrap_or_default();
    let cache = BLOCKED_IP_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if res.is_empty() {
        if let Some(prev) = guard.get(domain) {
            return prev.clone();
        }
    }
    guard.insert(domain.to_string(), res.clone());
    res
}

fn is_blocked_domain(domain: &str, skip_dns: bool) -> bool {
    // Matches Go's `strings.HasPrefix("full:", domain)` (note arg order kept for exact parity)
    if "full:".starts_with(domain) {
        return false;
    }
    if domain.contains("instagram")
        || domain.contains("facebook")
        || domain.contains("telegram")
        || domain.contains("t.me")
    {
        return true;
    }
    if skip_dns {
        return false;
    }
    lookup_ips_with_timeout(domain).is_empty()
}

fn is_blocked_connection_test_url(u: &str, skip_dns: bool) -> bool {
    let Ok(parsed) = Url::parse(u) else {
        return false;
    };
    let host = match parsed.host_str() {
        Some(h) => match parsed.port() {
            Some(p) => format!("{h}:{p}"),
            None => h.to_string(),
        },
        None => String::new(),
    };
    is_blocked_domain(&host, skip_dns)
}

fn set_experimental(
    out: &mut Map<String, Value>,
    hopt: &mut HiddifyOptions,
    ctx: &BuildContext,
) {
    if hopt.connection_test_urls.is_empty() {
        if is_blocked_connection_test_url(&hopt.connection_test_url, ctx.skip_dns_block_check) {
            hopt.connection_test_urls = vec![hopt.connection_test_url.clone()];
        } else {
            hopt.connection_test_urls = vec![
                hopt.connection_test_url.clone(),
                "http://captive.apple.com/generate_204".to_string(),
                "https://cp.cloudflare.com".to_string(),
                "https://google.com/generate_204".to_string(),
            ];
        }
    }
    if hopt.enable_clash_api {
        let secret = if !hopt.clash_api_secret.is_empty() {
            hopt.clash_api_secret.clone()
        } else if let Some(s) = ctx.clash_api_secret.as_ref().filter(|s| !s.is_empty()) {
            s.clone()
        } else {
            default_clash_api_secret()
        };
        hopt.clash_api_secret = secret.clone();

        let mut cache_file = Map::new();
        cache_file.insert("enabled".to_string(), Value::Bool(true));
        cache_file.insert("path".to_string(), Value::String("data/clash.db".to_string()));
        insert_bool_true(&mut cache_file, "store_fakeip", hopt.enable_fake_dns);
        insert_bool_true(&mut cache_file, "store_dns", hopt.persist_dns_cache);

        let mut monitoring = Map::new();
        let eff_interval = if hopt.default_proxy == options::DEFAULT_PROXY_GAMING
            && (hopt.url_test_interval == 0 || hopt.url_test_interval == 600)
        {
            60
        } else {
            hopt.url_test_interval
        };
        if eff_interval != 0 {
            monitoring.insert(
                "interval".to_string(),
                Value::String(format_go_duration_secs(eff_interval)),
            );
        }
        if options::measures_jitter(&hopt.default_proxy) {
            monitoring.insert("measure_jitter".to_string(), Value::Bool(true));
        }
        if let Some(tc) = options::transfer_check_value(&hopt.transfer_check) {
            monitoring.insert("transfer_check".to_string(), tc);
        }
        monitoring.insert("urls".to_string(), json!(hopt.connection_test_urls));
        insert_str_nonempty(&mut monitoring, "ipinfo_url", &hopt.ipinfo_url);
        monitoring.insert(
            "debounce_window".to_string(),
            Value::String(format_go_duration_ms(500)),
        );
        if hopt.url_test_interval != 0 {
            monitoring.insert(
                "idle_timeout".to_string(),
                Value::String(format_go_duration_secs(hopt.url_test_interval * 3)),
            );
        }
        monitoring.insert(
            "failure_check".to_string(),
            json!({
                "failures": 5,
                "window": "30s",
                "min_interval": "30s"
            }),
        );
        insert_bool_true(
            &mut monitoring,
            "verify_ipv6",
            ipv6_for_clients(hopt.ipv6_mode),
        );

        let mut clash_api = Map::new();
        clash_api.insert(
            "external_controller".to_string(),
            Value::String(format!("127.0.0.1:{}", hopt.clash_api_port)),
        );
        insert_str_nonempty(&mut clash_api, "secret", &secret);

        let mut exp = Map::new();
        exp.insert("cache_file".to_string(), Value::Object(cache_file));
        exp.insert("clash_api".to_string(), Value::Object(clash_api));
        exp.insert("monitoring".to_string(), Value::Object(monitoring));
        exp.insert("unified_delay".to_string(), json!({ "enabled": true }));
        out.insert("experimental".to_string(), Value::Object(exp));
    }
    set_procs(out);
}

fn set_procs(out: &mut Map<String, Value>) {
    if !out.get("experimental").is_some_and(Value::is_object) {
        out.insert("experimental".to_string(), Value::Object(Map::new()));
    }
    let exp = out.get_mut("experimental").unwrap().as_object_mut().unwrap();
    if !exp.get("debug").is_some_and(Value::is_object) {
        exp.insert("debug".to_string(), Value::Object(Map::new()));
    }
    let dbg = exp.get_mut("debug").unwrap().as_object_mut().unwrap();
    if !dbg.contains_key("procs") {
        dbg.insert("procs".to_string(), json!({ "enabled": true }));
    }
}

fn declare_ipv6_from_input(out: &mut Map<String, Value>, input: &Value) {
    let Some(declared) = input
        .get("experimental")
        .and_then(|e| e.get("monitoring"))
        .and_then(|m| m.get("ipv6_declared"))
        .and_then(Value::as_object)
    else {
        return;
    };
    if declared.is_empty() {
        return;
    }
    if let Some(mon) = out
        .get_mut("experimental")
        .and_then(Value::as_object_mut)
        .and_then(|e| e.get_mut("monitoring"))
        .and_then(Value::as_object_mut)
    {
        mon.insert("ipv6_declared".to_string(), Value::Object(declared.clone()));
    }
}

fn set_log(out: &mut Map<String, Value>, opt: &HiddifyOptions) {
    let mut log = Map::new();
    insert_str_nonempty(&mut log, "level", &opt.log_level);
    insert_str_nonempty(&mut log, "output", &opt.log_file);
    out.insert("log".to_string(), Value::Object(log));
}

fn set_certificate(out: &mut Map<String, Value>, opt: &HiddifyOptions) {
    let store = opt.certificate_store.trim().to_ascii_lowercase();
    if matches!(store.as_str(), "mozilla" | "chrome" | "none") {
        out.insert("certificate".to_string(), json!({ "store": store }));
    }
}

/// Builds the full sing-box configuration JSON from a parsed sing-box JSON profile,
/// `HiddifyOptions`, and `BuildContext`. Mirrors `config.BuildConfig` in `v2/config/builder.go`.
pub fn build_config(
    input_json: &[u8],
    hopt: &HiddifyOptions,
    ctx: &BuildContext,
) -> Result<BuildResult, String> {
    let ipv6_only = !ctx.host_has_ipv4;
    let mut warnings = Vec::new();
    let (hopt_v6, warn) = for_ipv6_only_host(hopt, ipv6_only);
    if let Some(w) = warn {
        warnings.push(w);
    }
    let mut adapted = for_router_mode(&hopt_v6, ctx)?;

    let mut input: Value = serde_json::from_slice(input_json)
        .map_err(|e| format!("parse input sing-box JSON: {e}"))?;
    adapted = tailnet::for_tailnet(&adapted, &input);

    if !adapted.keep_tags.is_empty() {
        let chosen = keep_top::chosen_proxies(&input, &adapted.keep_tags);
        if !chosen.is_empty() {
            keep_top::keep_only_proxies(&mut input, &chosen);
        }
    }
    let lazy_candidates = keep_top::lazy_proxy_tags(&input);

    let mut out = Map::new();
    let mut inbounds_vec: Vec<Value> = if adapted.enable_full_config {
        input
            .get("inbounds")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    set_experimental(&mut out, &mut adapted, ctx);
    declare_ipv6_from_input(&mut out, &input);
    set_log(&mut out, &adapted);
    set_certificate(&mut out, &adapted);

    let inbound_warnings = inbounds::try_append_inbounds(&mut inbounds_vec, &adapted, ctx)?;
    warnings.extend(inbound_warnings);

    let static_ips: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let (mut outbounds_vec, endpoints_vec, main_detour, ob_warnings) =
        outbounds::build_outbounds_with_warnings(&input, &adapted, ctx)?;
    warnings.extend(ob_warnings);

    let tailnet = tailnet::tailnet_tag(&endpoints_vec).map(str::to_string);
    let mut dns_val =
        dns::build_dns_with_tailnet(&adapted, ctx, &static_ips, &main_detour, tailnet.as_deref())?;
    let route_val = route::build_routing_and_dns_rules_full(
        &adapted,
        ctx,
        &main_detour,
        &mut dns_val,
        &mut outbounds_vec,
        &endpoints_vec,
        &inbounds_vec,
        tailnet.as_deref(),
    )?;
    if !inbounds_vec.is_empty() {
        out.insert("inbounds".to_string(), Value::Array(inbounds_vec));
    }
    out.insert("outbounds".to_string(), Value::Array(outbounds_vec));
    if !endpoints_vec.is_empty() {
        out.insert("endpoints".to_string(), Value::Array(endpoints_vec));
    }
    if ipv6_only {
        dns::use_ipv6_resolvers(&mut dns_val);
    }

    // Order top-level keys cleanly like Go's `option.Options`
    let mut ordered = Map::new();
    if let Some(v) = out.remove("log") {
        ordered.insert("log".to_string(), v);
    }
    ordered.insert("dns".to_string(), dns_val);
    if let Some(v) = out.remove("inbounds") {
        ordered.insert("inbounds".to_string(), v);
    }
    if let Some(v) = out.remove("outbounds") {
        ordered.insert("outbounds".to_string(), v);
    }
    if let Some(v) = out.remove("endpoints") {
        ordered.insert("endpoints".to_string(), v);
    }
    ordered.insert("route".to_string(), route_val);
    if let Some(v) = out.remove("experimental") {
        ordered.insert("experimental".to_string(), v);
    }
    if let Some(v) = out.remove("certificate") {
        ordered.insert("certificate".to_string(), v);
    }

    let mut root = Value::Object(ordered);
    keep_top::apply_keep_top(&mut root, &adapted, &lazy_candidates);

    let config_json = serde_json::to_string(&root)
        .map_err(|e| format!("serialize built sing-box JSON: {e}"))?;
    Ok(BuildResult {
        config_json,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builder::options::{BuildContext, HiddifyOptions};

    #[test]
    fn build_config_wires_keep_tags_and_keep_top_end_to_end() {
        let input = serde_json::json!({
            "outbounds": [
                { "type": "vless", "tag": "DE-1 🇩🇪", "server": "1.1.1.1", "server_port": 443, "uuid": "00000000-0000-0000-0000-000000000001" },
                { "type": "vless", "tag": "DE-2 🇩🇪", "server": "1.1.1.2", "server_port": 443, "uuid": "00000000-0000-0000-0000-000000000002" },
                { "type": "trojan", "tag": "US-1 🇺🇸", "server": "1.1.1.3", "server_port": 443, "password": "pw" },
                { "type": "direct", "tag": "direct" }
            ]
        });
        let input_bytes = serde_json::to_vec(&input).unwrap();

        let ctx = BuildContext {
            host_has_ipv4: true,
            ..BuildContext::default()
        };
        let base_opt = || HiddifyOptions {
            remote_dns_address: "https://1.1.1.1/dns-query".to_string(),
            direct_dns_address: "1.1.1.1".to_string(),
            enable_clash_api: true,
            ..HiddifyOptions::default()
        };

        let mut opt_tags = base_opt();
        opt_tags.keep_tags = vec!["DE-1 🇩🇪".to_string(), "US-1 🇺🇸".to_string()];
        let res_tags = build_config(&input_bytes, &opt_tags, &ctx).unwrap();
        let built_tags: Value = serde_json::from_str(&res_tags.config_json).unwrap();
        let ob_tags: Vec<&str> = built_tags["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.get("tag").and_then(Value::as_str))
            .collect();
        assert!(ob_tags.contains(&"DE-1 🇩🇪"));
        assert!(ob_tags.contains(&"US-1 🇺🇸"));
        assert!(!ob_tags.contains(&"DE-2 🇩🇪"));

        let mut opt_top = base_opt();
        opt_top.keep_top = 1;
        opt_top.keep_top_countries = vec!["de".to_string()];
        opt_top.keep_top_pinned = vec!["DE-1 🇩🇪".to_string()];
        let res_top = build_config(&input_bytes, &opt_top, &ctx).unwrap();
        let built_top: Value = serde_json::from_str(&res_top.config_json).unwrap();
        let kt = &built_top["experimental"]["monitoring"]["keep_top"];
        assert_eq!(kt["count"].as_i64(), Some(1));
        assert_eq!(kt["countries"], serde_json::json!(["DE"]));
        assert_eq!(kt["pinned"], serde_json::json!(["DE-1 🇩🇪"]));

        let de1 = built_top["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v.get("tag").and_then(Value::as_str) == Some("DE-1 🇩🇪"))
            .unwrap();
        assert_eq!(de1["lazy"].as_bool(), Some(true));
    }
}
