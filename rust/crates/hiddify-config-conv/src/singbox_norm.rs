//! Sing-box JSON config normalization, legacy WireGuard migration, and duplicate tag numbering.
//!
//! 1:1 equivalent to `v2/config/parser.go:parseSingboxContent`, `numberSingboxDuplicates`,
//! and `ray2sing/ray2sing/legacy_wireguard.go`.

use crate::clash::move_amnezia_wireguard_fields;
use crate::duplicates::number_duplicates;
use serde_json::{Map, Value};

const LEGACY_WIREGUARD_FIELDS: &[&str] = &[
    "type",
    "tag",
    "server",
    "server_port",
    "local_address",
    "private_key",
    "peer_public_key",
    "pre_shared_key",
    "reserved",
    "peers",
    "system_interface",
    "interface_name",
    "gso",
    "mtu",
    "workers",
    "network",
];

fn is_legacy_wireguard_outbound(outbound: &Map<String, Value>) -> bool {
    if outbound.get("type").and_then(Value::as_str) != Some("wireguard") {
        return false;
    }
    outbound.contains_key("local_address") || outbound.contains_key("peer_public_key")
}

/// Converts a legacy WireGuard outbound into a WireGuard endpoint.
pub fn legacy_wireguard_outbound_to_endpoint(
    outbound: &Map<String, Value>,
) -> Option<Map<String, Value>> {
    if !is_legacy_wireguard_outbound(outbound) {
        return None;
    }
    let mut endpoint = Map::new();
    endpoint.insert("type".to_string(), Value::String("wireguard".to_string()));
    for (k, v) in outbound {
        if !LEGACY_WIREGUARD_FIELDS.contains(&k.as_str()) {
            endpoint.insert(k.clone(), v.clone());
        }
    }
    let copy_field = |ep: &mut Map<String, Value>, from: &str, to: &str| {
        if let Some(v) = outbound.get(from) {
            ep.insert(to.to_string(), v.clone());
        }
    };
    copy_field(&mut endpoint, "tag", "tag");
    copy_field(&mut endpoint, "private_key", "private_key");
    copy_field(&mut endpoint, "mtu", "mtu");
    copy_field(&mut endpoint, "workers", "workers");
    copy_field(&mut endpoint, "system_interface", "system");
    copy_field(&mut endpoint, "interface_name", "name");

    match outbound.get("local_address") {
        Some(Value::String(s)) => {
            endpoint.insert("address".to_string(), Value::Array(vec![Value::String(s.clone())]));
        }
        Some(Value::Array(arr)) => {
            endpoint.insert("address".to_string(), Value::Array(arr.clone()));
        }
        _ => {}
    }

    let all_ips = Value::Array(vec![
        Value::String("0.0.0.0/0".to_string()),
        Value::String("::/0".to_string()),
    ]);

    let convert_peer = |from: &Map<String, Value>, pub_key_field: &str| -> Value {
        let mut converted = Map::new();
        let mut set = |key: &str, val: Option<&Value>| {
            if let Some(v) = val {
                if !v.is_null() {
                    converted.insert(key.to_string(), v.clone());
                }
            }
        };
        set("address", from.get("server"));
        set("port", from.get("server_port"));
        set("public_key", from.get(pub_key_field));
        set("pre_shared_key", from.get("pre_shared_key"));
        set("reserved", from.get("reserved"));
        if let Some(allowed) = from.get("allowed_ips") {
            converted.insert("allowed_ips".to_string(), allowed.clone());
        } else {
            converted.insert("allowed_ips".to_string(), all_ips.clone());
        }
        Value::Object(converted)
    };

    let mut peers = Vec::new();
    if let Some(Value::Array(legacy_peers)) = outbound.get("peers") {
        if !legacy_peers.is_empty() {
            for item in legacy_peers {
                if let Value::Object(lp) = item {
                    peers.push(convert_peer(lp, "public_key"));
                }
            }
        } else {
            peers.push(convert_peer(outbound, "peer_public_key"));
        }
    } else {
        peers.push(convert_peer(outbound, "peer_public_key"));
    }
    endpoint.insert("peers".to_string(), Value::Array(peers));
    Some(endpoint)
}

/// Moves legacy WireGuard outbounds into endpoints (converted).
pub fn move_legacy_wireguard_outbounds(
    outbounds: Vec<Value>,
    mut endpoints: Vec<Value>,
) -> (Vec<Value>, Vec<Value>) {
    let mut kept = Vec::with_capacity(outbounds.len());
    for item in outbounds {
        if let Value::Object(ref obj) = item {
            if let Some(ep) = legacy_wireguard_outbound_to_endpoint(obj) {
                endpoints.push(Value::Object(ep));
                continue;
            }
        }
        kept.push(item);
    }
    (kept, endpoints)
}

/// Numbers repeated tags across endpoints and outbounds (in that exact order, matching Go)
/// and updates `detour` and group `outbounds` references accordingly.
pub fn number_singbox_duplicates(endpoints: &mut [Value], outbounds: &mut [Value]) {
    let mut names = Vec::new();
    for item in endpoints.iter().chain(outbounds.iter()) {
        if let Value::Object(obj) = item {
            let tag = obj.get("tag").and_then(Value::as_str).unwrap_or("");
            names.push(tag.to_string());
        }
    }
    let (renamed, duplicates) = number_duplicates(&names);
    if !duplicates.has() {
        return;
    }

    let mut idx = 0usize;
    for item in endpoints.iter_mut().chain(outbounds.iter_mut()) {
        let Value::Object(obj) = item else {
            continue;
        };
        if !names[idx].is_empty() {
            obj.insert("tag".to_string(), Value::String(renamed[idx].clone()));
        }
        if let Some(detour) = obj.get("detour").and_then(Value::as_str).map(str::to_string) {
            obj.insert(
                "detour".to_string(),
                Value::String(duplicates.detour(idx, &detour)),
            );
        }
        if let Some(Value::Array(list)) = obj.get_mut("outbounds") {
            let members: Vec<String> = list
                .iter()
                .map(|m| m.as_str().unwrap_or("").to_string())
                .collect();
            let updated = duplicates.members(idx, &members);
            for (slot, member) in list.iter_mut().zip(updated) {
                *slot = Value::String(member);
            }
        }
        idx += 1;
    }
}

/// Normalizes a decoded sing-box JSON value (a full config, a single outbound, or an array of outbounds):
/// - wraps single outbound or array
/// - strips non-outbound/endpoint sections unless `full_config` is true
/// - migrates legacy WireGuard outbounds and AmneziaWG endpoint fields
/// - numbers duplicate tags across endpoints and outbounds
pub fn normalize_singbox_config(structured: Value, full_config: bool) -> Result<String, String> {
    let mut json_obj = Map::new();
    match structured {
        Value::Object(tmp) => {
            let has_outbounds = tmp.get("outbounds").is_some_and(|v| !v.is_null());
            let has_endpoints = tmp.get("endpoints").is_some_and(|v| !v.is_null());
            if !has_outbounds && !has_endpoints {
                json_obj.insert(
                    "outbounds".to_string(),
                    Value::Array(vec![Value::Object(tmp)]),
                );
            } else if full_config {
                json_obj = tmp;
            } else {
                if let Some(enc) = tmp.get("_hiddify_enc_header") {
                    if !enc.is_null() {
                        json_obj.insert("_hiddify_enc_header".to_string(), enc.clone());
                    }
                }
                if let Some(ob) = tmp.get("outbounds") {
                    if !ob.is_null() {
                        json_obj.insert("outbounds".to_string(), ob.clone());
                    }
                }
                if let Some(ep) = tmp.get("endpoints") {
                    if !ep.is_null() {
                        json_obj.insert("endpoints".to_string(), ep.clone());
                    }
                }
            }
        }
        Value::Array(arr) => {
            if arr.is_empty() {
                return Err("[SingboxParser] no outbounds found".to_string());
            }
            let mut outbounds = Vec::with_capacity(arr.len());
            for (i, item) in arr.into_iter().enumerate() {
                if !item.is_object() {
                    return Err(format!(
                        "[SingboxParser] outbound at index {i} is not a json object, expected a json object"
                    ));
                }
                outbounds.push(item);
            }
            json_obj.insert("outbounds".to_string(), Value::Array(outbounds));
        }
        _ => {
            return Err(
                "[SingboxParser] incorrect json format: expected a json object or an array of outbound objects"
                    .to_string(),
            );
        }
    }

    let outbounds = match json_obj.remove("outbounds") {
        Some(Value::Array(a)) => Some(a),
        Some(other) => {
            json_obj.insert("outbounds".to_string(), other);
            None
        }
        None => None,
    };
    let endpoints = match json_obj.remove("endpoints") {
        Some(Value::Array(a)) => Some(a),
        Some(other) => {
            json_obj.insert("endpoints".to_string(), other);
            None
        }
        None => None,
    };

    let had_outbounds = outbounds.is_some();
    let had_endpoints = endpoints.is_some();
    let (mut obs, mut eps) = move_legacy_wireguard_outbounds(
        outbounds.unwrap_or_default(),
        endpoints.unwrap_or_default(),
    );
    if !eps.is_empty() {
        move_amnezia_wireguard_fields(&mut eps);
        number_singbox_duplicates(&mut eps, &mut obs);
        json_obj.insert("outbounds".to_string(), Value::Array(obs));
        json_obj.insert("endpoints".to_string(), Value::Array(eps));
    } else {
        number_singbox_duplicates(&mut eps, &mut obs);
        if had_outbounds {
            json_obj.insert("outbounds".to_string(), Value::Array(obs));
        }
        if had_endpoints {
            json_obj.insert("endpoints".to_string(), Value::Array(eps));
        }
    }

    serde_json::to_string_pretty(&Value::Object(json_obj))
        .map_err(|e| format!("[SingboxParser] {e}"))
}
