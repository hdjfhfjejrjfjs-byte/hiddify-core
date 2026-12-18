//! Keep-top lazy proxy selection, chosen-proxy pruning, and detour closure traversal.
//!
//! Mirrors `v2/config/keep_top.go`.

use crate::builder::chain::{is_chain_extra_security_tag, is_chain_unblocker_tag};
use crate::builder::options::{
    format_go_duration_secs, insert_bool_true, insert_i64_nonzero, is_predefined_outbound_tag,
    HiddifyOptions, KEEP_TOP_ANSWERING,
};
use crate::builder::outbounds::is_dns_outbound;
use crate::builder::route::{is_rule_group_tag, RULE_GROUP_KEEP_TOP_DEFAULT};
use serde_json::{json, Map, Value};
use std::collections::HashSet;

const LAZY_OUTBOUND_TYPES: &[&str] = &[
    "vless",
    "vmess",
    "trojan",
    "shadowsocks",
    "socks",
    "http",
    "hysteria",
    "hysteria2",
    "tuic",
    "juicity",
    "shadowquic",
    "anytls",
    "shadowtls",
    "ssh",
    "naive",
    "mieru",
    "snell",
    "trusttunnel",
    "sudoku",
];

const LAZY_ENDPOINT_TYPES: &[&str] = &[
    "wireguard",
    "awg",
    "openvpn-client",
    "openvpn_client",
    "openconnect",
    "sstp-client",
    "masque-client",
    "masque_client",
    "warp",
];

pub fn is_chain_hop(tag: &str) -> bool {
    is_chain_extra_security_tag(tag) || is_chain_unblocker_tag(tag)
}

pub fn is_user_proxy(tag: &str, typ: &str) -> bool {
    if is_predefined_outbound_tag(tag) || matches!(tag, "direct" | "bypass" | "block") {
        return false;
    }
    if tag.contains("§hide§") {
        return false;
    }
    !matches!(
        typ,
        "block" | "selector" | "urltest" | "custom" | "dns"
    )
}

fn can_be_lazy_endpoint(obj: &Map<String, Value>) -> bool {
    let typ = obj.get("type").and_then(Value::as_str).unwrap_or("");
    if !LAZY_ENDPOINT_TYPES.contains(&typ) {
        return false;
    }
    if matches!(typ, "wireguard" | "awg" | "warp") {
        let listen_port = obj.get("listen_port").and_then(Value::as_u64).unwrap_or(0);
        return listen_port == 0;
    }
    true
}

/// Mirrors `UserProxyTags` in `v2/config/keep_top.go`.
pub fn user_proxy_tags(input: &Value) -> Vec<String> {
    let mut tags = Vec::new();
    if let Some(obs) = input.get("outbounds").and_then(Value::as_array) {
        for ob in obs {
            if let Some(obj) = ob.as_object() {
                let tag = obj.get("tag").and_then(Value::as_str).unwrap_or("");
                let typ = obj.get("type").and_then(Value::as_str).unwrap_or("");
                if is_user_proxy(tag, typ) && !is_dns_outbound(obj) {
                    tags.push(tag.to_string());
                }
            }
        }
    }
    if let Some(eps) = input.get("endpoints").and_then(Value::as_array) {
        for ep in eps {
            if let Some(obj) = ep.as_object() {
                let tag = obj.get("tag").and_then(Value::as_str).unwrap_or("");
                let typ = obj.get("type").and_then(Value::as_str).unwrap_or("");
                if is_user_proxy(tag, typ) {
                    tags.push(tag.to_string());
                }
            }
        }
    }
    tags
}

/// Mirrors `LazyProxyTags` in `v2/config/keep_top.go`.
pub fn lazy_proxy_tags(input: &Value) -> Vec<String> {
    let mut tags = Vec::new();
    if let Some(obs) = input.get("outbounds").and_then(Value::as_array) {
        for ob in obs {
            if let Some(obj) = ob.as_object() {
                let tag = obj.get("tag").and_then(Value::as_str).unwrap_or("");
                let typ = obj.get("type").and_then(Value::as_str).unwrap_or("");
                if is_user_proxy(tag, typ)
                    && !is_dns_outbound(obj)
                    && LAZY_OUTBOUND_TYPES.contains(&typ)
                    && !is_chain_hop(tag)
                {
                    tags.push(tag.to_string());
                }
            }
        }
    }
    if let Some(eps) = input.get("endpoints").and_then(Value::as_array) {
        for ep in eps {
            if let Some(obj) = ep.as_object() {
                let tag = obj.get("tag").and_then(Value::as_str).unwrap_or("");
                let typ = obj.get("type").and_then(Value::as_str).unwrap_or("");
                if is_user_proxy(tag, typ) && can_be_lazy_endpoint(obj) && !is_chain_hop(tag) {
                    tags.push(tag.to_string());
                }
            }
        }
    }
    tags
}

/// Mirrors `ChosenProxies` in `v2/config/keep_top.go`.
pub fn chosen_proxies(input: &Value, chosen: &[String]) -> Vec<String> {
    let chosen_set: HashSet<&str> = chosen.iter().map(String::as_str).collect();
    user_proxy_tags(input)
        .into_iter()
        .filter(|tag| chosen_set.contains(tag.as_str()))
        .collect()
}

fn collect_detours(val: &Value, needed: &mut HashSet<String>) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                if k == "detour" {
                    if let Some(tag) = v.as_str() {
                        if !tag.is_empty() {
                            needed.insert(tag.to_string());
                        }
                    }
                }
                collect_detours(v, needed);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_detours(item, needed);
            }
        }
        _ => {}
    }
}

/// Mirrors `KeepOnlyProxies` in `v2/config/keep_top.go`.
pub fn keep_only_proxies(input: &mut Value, keep: &[String]) -> usize {
    let mut needed: HashSet<String> = keep.iter().cloned().collect();
    let mut looked: HashSet<String> = HashSet::new();

    loop {
        let mut grew = false;
        for key in ["outbounds", "endpoints"] {
            if let Some(items) = input.get(key).and_then(Value::as_array) {
                for item in items {
                    let tag = item.get("tag").and_then(Value::as_str).unwrap_or("");
                    if needed.contains(tag) && !looked.contains(tag) {
                        looked.insert(tag.to_string());
                        grew = true;
                        collect_detours(item, &mut needed);
                    }
                }
            }
        }
        if !grew {
            break;
        }
    }

    let mut dropped = 0usize;
    if let Some(obs) = input.get_mut("outbounds").and_then(Value::as_array_mut) {
        obs.retain(|ob| {
            let Some(obj) = ob.as_object() else {
                return true;
            };
            let tag = obj.get("tag").and_then(Value::as_str).unwrap_or("");
            let typ = obj.get("type").and_then(Value::as_str).unwrap_or("");
            if is_user_proxy(tag, typ) && !is_dns_outbound(obj) && !needed.contains(tag) {
                dropped += 1;
                return false;
            }
            true
        });
    }
    if let Some(eps) = input.get_mut("endpoints").and_then(Value::as_array_mut) {
        eps.retain(|ep| {
            let Some(obj) = ep.as_object() else {
                return true;
            };
            let tag = obj.get("tag").and_then(Value::as_str).unwrap_or("");
            let typ = obj.get("type").and_then(Value::as_str).unwrap_or("");
            if is_user_proxy(tag, typ) && !needed.contains(tag) {
                dropped += 1;
                return false;
            }
            true
        });
    }
    dropped
}

/// Mirrors `ApplyKeepTop` in `v2/config/keep_top.go`.
pub fn apply_keep_top(
    options: &mut Value,
    hopt: &HiddifyOptions,
    candidates: &[String],
) -> usize {
    let has_monitoring = options
        .get("experimental")
        .and_then(|e| e.get("monitoring"))
        .is_some_and(Value::is_object);
    if !has_monitoring {
        return 0;
    }

    let count = hopt.keep_top;
    let answering = count == KEEP_TOP_ANSWERING;
    let mut countries: Vec<String> = Vec::new();
    for raw in &hopt.keep_top_countries {
        let code = raw.trim().to_ascii_uppercase();
        if code.len() == 2 && !countries.contains(&code) {
            countries.push(code);
        }
    }
    countries.sort();

    // Filter profile proxies by chosen protocols/transports (`v2/config/keep_top.go` `d6ab0ae3` parity).
    // If no proxy matches, keep all so the filter never leaves the profile empty.
    if !hopt.keep_top_protocols.is_empty() || !hopt.keep_top_transports.is_empty() {
        let protos: HashSet<String> = hopt
            .keep_top_protocols
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let transports: HashSet<String> = hopt
            .keep_top_transports
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let wanted_set: HashSet<&str> = candidates.iter().map(String::as_str).collect();
        let mut matched: HashSet<String> = HashSet::new();
        if let Some(obs) = options.get("outbounds").and_then(Value::as_array) {
            for ob in obs {
                let Some(obj) = ob.as_object() else { continue };
                let tag = obj.get("tag").and_then(Value::as_str).unwrap_or("");
                if !wanted_set.contains(tag) || is_chain_hop(tag) {
                    continue;
                }
                let typ = obj
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let trans = obj
                    .get("transport")
                    .and_then(|t| t.get("type"))
                    .and_then(Value::as_str)
                    .unwrap_or("tcp")
                    .to_ascii_lowercase();
                let proto_ok = protos.is_empty() || protos.contains(&typ);
                let trans_ok = transports.is_empty() || transports.contains(&trans);
                if proto_ok && trans_ok {
                    matched.insert(tag.to_string());
                }
            }
        }
        if !matched.is_empty() && matched.len() < wanted_set.len() {
            let keep_vec: Vec<String> = matched.into_iter().collect();
            let _ = keep_only_proxies(options, &keep_vec);
        }
    }

    if count <= 0 && !answering && countries.is_empty() {
        return 0;
    }

    let wanted: HashSet<&str> = candidates.iter().map(String::as_str).collect();
    let mut ob_indices = Vec::new();
    if let Some(obs) = options.get("outbounds").and_then(Value::as_array) {
        for (i, ob) in obs.iter().enumerate() {
            if let Some(obj) = ob.as_object() {
                let tag = obj.get("tag").and_then(Value::as_str).unwrap_or("");
                let typ = obj.get("type").and_then(Value::as_str).unwrap_or("");
                if wanted.contains(tag) && LAZY_OUTBOUND_TYPES.contains(&typ) && !is_chain_hop(tag)
                {
                    ob_indices.push(i);
                }
            }
        }
    }
    let mut ep_indices = Vec::new();
    if let Some(eps) = options.get("endpoints").and_then(Value::as_array) {
        for (i, ep) in eps.iter().enumerate() {
            if let Some(obj) = ep.as_object() {
                let tag = obj.get("tag").and_then(Value::as_str).unwrap_or("");
                if wanted.contains(tag) && can_be_lazy_endpoint(obj) && !is_chain_hop(tag) {
                    ep_indices.push(i);
                }
            }
        }
    }

    let total_managed = ob_indices.len() + ep_indices.len();
    if total_managed == 0 {
        return 0;
    }
    if count > 0 && countries.is_empty() && total_managed <= count as usize {
        return 0;
    }

    if let Some(obs) = options.get_mut("outbounds").and_then(Value::as_array_mut) {
        for idx in ob_indices {
            if let Some(obj) = obs[idx].as_object_mut() {
                obj.insert("lazy".to_string(), Value::Bool(true));
            }
        }
    }
    if let Some(eps) = options.get_mut("endpoints").and_then(Value::as_array_mut) {
        for idx in ep_indices {
            if let Some(obj) = eps[idx].as_object_mut() {
                obj.insert("lazy".to_string(), Value::Bool(true));
            }
        }
    }

    let mut kt = Map::new();
    insert_i64_nonzero(&mut kt, "count", count.max(0) as i64);
    insert_bool_true(&mut kt, "answering", answering);
    if !countries.is_empty() {
        kt.insert("countries".to_string(), json!(countries));
    }
    insert_i64_nonzero(&mut kt, "batch", hopt.keep_top_batch as i64);
    insert_bool_true(&mut kt, "quick", hopt.keep_top_quick);
    insert_bool_true(&mut kt, "first_found", hopt.keep_top_first_found);
    insert_i64_nonzero(
        &mut kt,
        "first_found_count",
        keep_top_first_found_count(count) as i64,
    );
    if !hopt.keep_top_pinned.is_empty() {
        kt.insert("pinned".to_string(), json!(hopt.keep_top_pinned));
    }
    let groups = rule_keep_top_groups(options, count);
    if !groups.is_empty() {
        kt.insert("groups".to_string(), Value::Array(groups));
    }
    kt.insert(
        "refresh".to_string(),
        Value::String(format_go_duration_secs(3600)),
    );

    if let Some(mon) = options
        .get_mut("experimental")
        .and_then(Value::as_object_mut)
        .and_then(|e| e.get_mut("monitoring"))
        .and_then(Value::as_object_mut)
    {
        mon.insert("keep_top".to_string(), Value::Object(kt));
    }

    total_managed
}

/// Mirrors `keepTopFirstFoundCount` in `v2/config/keep_top.go`.
pub fn keep_top_first_found_count(count: i32) -> i32 {
    if count <= 0 {
        return 0;
    }
    (2 * count).max(20_i32.min(4 * count))
}

fn rule_keep_top_groups(options: &Value, count: i32) -> Vec<Value> {
    let group_count = if count <= 0 {
        RULE_GROUP_KEEP_TOP_DEFAULT
    } else {
        count
    };
    let mut groups = Vec::new();
    if let Some(obs) = options.get("outbounds").and_then(Value::as_array) {
        for ob in obs {
            let Some(obj) = ob.as_object() else {
                continue;
            };
            let typ = obj.get("type").and_then(Value::as_str).unwrap_or("");
            let tag = obj.get("tag").and_then(Value::as_str).unwrap_or("");
            if typ != "selector" || !is_rule_group_tag(tag) {
                continue;
            }
            let members: Vec<String> = obj
                .get("outbounds")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .filter(|t| !is_rule_group_tag(t))
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let mut g = Map::new();
            if !members.is_empty() {
                g.insert("outbounds".to_string(), json!(members));
            }
            insert_i64_nonzero(&mut g, "count", group_count as i64);
            groups.push(Value::Object(g));
        }
    }

    let mut lazy: HashSet<String> = HashSet::new();
    for key in ["outbounds", "endpoints"] {
        if let Some(items) = options.get(key).and_then(Value::as_array) {
            for item in items {
                if item.get("lazy").and_then(Value::as_bool) == Some(true) {
                    if let Some(tag) = item.get("tag").and_then(Value::as_str) {
                        if !tag.is_empty() {
                            lazy.insert(tag.to_string());
                        }
                    }
                }
            }
        }
    }
    for tag in rule_proxy_targets(options) {
        if lazy.remove(&tag) {
            groups.push(json!({
                "outbounds": [tag],
                "count": 1
            }));
        }
    }
    groups
}

fn rule_proxy_targets(options: &Value) -> Vec<String> {
    let Some(rules) = options
        .get("route")
        .and_then(|r| r.get("rules"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    let mut tags = Vec::new();
    for rule in rules {
        let Some(obj) = rule.as_object() else {
            continue;
        };
        let is_default = obj
            .get("type")
            .and_then(Value::as_str)
            .map_or(true, |t| t.is_empty() || t == "default");
        if !is_default || obj.get("action").and_then(Value::as_str) != Some("route") {
            continue;
        }
        if let Some(tag) = obj.get("outbound").and_then(Value::as_str) {
            if !tag.is_empty() && !tags.iter().any(|t| t == tag) {
                tags.push(tag.to_string());
            }
        }
    }
    tags
}
