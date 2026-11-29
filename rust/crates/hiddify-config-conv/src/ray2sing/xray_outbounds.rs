//! Xray-engine outbound parsers (`xvless://`, `xvmess://`, `xtrojan://`, `xdirect://`).
//!
//! 1:1 equivalent to `ray2sing/ray2sing/xray_base.go`, `xray_common.go`,
//! `xrayvless.go`, `xrayvmess.go`, `xraytrojan.go`, and `xraydirect.go`.

use super::common::{get_one_of, get_tls_server_name, is_reality, parse_url, to_i16, to_int};
use super::v2ray::decode_vmess;
use serde_json::{json, Map, Value};
use std::collections::HashMap;

fn make_xray_options(detour: Map<String, Value>) -> Map<String, Value> {
    let tag = detour
        .get("tag")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("xray".to_string()));
    out.insert("tag".to_string(), Value::String(tag));
    out.insert("udp_over_tcp".to_string(), json!({ "enabled": false }));
    out.insert("xconfig".to_string(), Value::Object(detour));
    out
}

fn get_tls_options_xray(decoded: &HashMap<String, String>) -> Option<Value> {
    if decoded.get("tls").map(String::as_str) != Some("tls")
        && decoded.get("security").map(String::as_str) != Some("tls")
    {
        return None;
    }
    let server_name = get_tls_server_name(decoded);
    let alpn: Vec<String> = match decoded.get("alpn").filter(|s| !s.is_empty()) {
        Some(a) => a.split(',').map(str::to_string).collect(),
        None => vec!["h2".to_string(), "http/1.1".to_string()],
    };
    let fp = decoded.get("fp").cloned().unwrap_or_default();
    let allow_insecure = get_one_of(decoded, &["insecure", "allowinsecure"])
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);
    Some(json!({
        "serverName": server_name,
        "rejectUnknownSni": false,
        "allowInsecure": allow_insecure,
        "alpn": alpn,
        "fingerprint": fp,
    }))
}

fn get_reality_options_xray(decoded: &HashMap<String, String>) -> Option<Value> {
    if !is_reality(decoded) {
        return None;
    }
    Some(json!({
        "serverName": get_tls_server_name(decoded),
        "fingerprint": decoded.get("fp").cloned().unwrap_or_default(),
        "shortId": decoded.get("sid").cloned().unwrap_or_default(),
        "spiderX": decoded.get("spx").cloned().unwrap_or_default(),
        "publicKey": decoded.get("pbk").cloned().unwrap_or_default(),
    }))
}

fn get_mux_options_xray(decoded: &HashMap<String, String>) -> Option<Value> {
    let mux = decoded.get("mux").map(String::as_str).unwrap_or("");
    if mux.is_empty() {
        return None;
    }
    Some(json!({
        "enabled": true,
        "concurrency": to_int(mux),
    }))
}

fn get_splithttp(decoded: &HashMap<String, String>) -> Value {
    let path = match decoded.get("path").map(String::as_str) {
        Some(p) if !p.is_empty() => p.to_string(),
        _ => "/".to_string(),
    };
    let mut res = Map::new();
    res.insert("path".to_string(), Value::String(path));
    res.insert(
        "host".to_string(),
        Value::String(decoded.get("host").cloned().unwrap_or_default()),
    );
    if let Some(mode) = decoded.get("mode").filter(|s| !s.is_empty()) {
        res.insert("mode".to_string(), Value::String(mode.clone()));
    }
    if let Some(extra) = decoded.get("extra") {
        match serde_json::from_str::<Value>(extra) {
            Ok(v) if v.is_object() => {
                res.insert("extra".to_string(), v);
            }
            _ => return Value::Object(Map::new()),
        }
    }
    Value::Object(res)
}

fn get_path_host(decoded: &HashMap<String, String>) -> Value {
    let path = match decoded.get("path").map(String::as_str) {
        Some(p) if !p.is_empty() => p.to_string(),
        _ => "/".to_string(),
    };
    json!({
        "path": path,
        "host": decoded.get("host").cloned().unwrap_or_default(),
    })
}

fn get_h2(decoded: &HashMap<String, String>) -> Value {
    let path = match decoded.get("path").map(String::as_str) {
        Some(p) if !p.is_empty() => p.to_string(),
        _ => "/".to_string(),
    };
    let host_list: Vec<String> = decoded
        .get("host")
        .map(String::as_str)
        .unwrap_or("")
        .split(',')
        .map(str::to_string)
        .collect();
    json!({
        "path": path,
        "host": host_list,
    })
}

fn get_quic(decoded: &HashMap<String, String>) -> Value {
    json!({
        "security": decoded.get("quicSecurity").cloned().unwrap_or_default(),
        "key": decoded.get("key").cloned().unwrap_or_default(),
        "header": {
            "type": decoded.get("headertype").cloned().unwrap_or_default(),
        },
    })
}

fn get_grpc(decoded: &HashMap<String, String>) -> Value {
    json!({
        "authority": decoded.get("authority").cloned().unwrap_or_default(),
        "serviceName": decoded.get("servicename").cloned().unwrap_or_default(),
        "mode": decoded.get("mode").cloned().unwrap_or_default(),
    })
}

fn get_stream_settings_xray(decoded: &mut HashMap<String, String>) -> Result<Value, String> {
    let mut net = decoded.get("net").cloned().unwrap_or_default();
    if net.is_empty() {
        net = decoded.get("type").cloned().unwrap_or_default();
    }
    if net == "splithttp" {
        net = "xhttp".to_string();
    }
    if net == "tcp" {
        net = "raw".to_string();
    }
    let mut res = Map::new();
    res.insert("network".to_string(), Value::String(net.clone()));
    match net.as_str() {
        "raw" => {
            res.insert("rawSettings".to_string(), json!({}));
            decoded.insert("alpn".to_string(), "http/1.1".to_string());
        }
        "httpupgrade" => {
            res.insert("httpupgradeSettings".to_string(), get_path_host(decoded));
            decoded.insert("alpn".to_string(), "http/1.1".to_string());
        }
        "ws" => {
            res.insert("wsSettings".to_string(), get_path_host(decoded));
            decoded.insert("alpn".to_string(), "http/1.1".to_string());
        }
        "grpc" => {
            res.insert("grpcSettings".to_string(), get_grpc(decoded));
            decoded.insert("alpn".to_string(), "h2".to_string());
        }
        "quic" => {
            res.insert("quicSettings".to_string(), get_quic(decoded));
            decoded.insert("alpn".to_string(), "h3".to_string());
        }
        "xhttp" => {
            res.insert("xhttpSettings".to_string(), get_splithttp(decoded));
            if !decoded.contains_key("alpn") {
                decoded.insert("alpn".to_string(), "h2".to_string());
            }
        }
        "h2" => {
            res.insert("h2Settings".to_string(), get_h2(decoded));
            decoded.insert("alpn".to_string(), "h2".to_string());
        }
        other => return Err(format!("unknown transport type: {other}")),
    }
    if let Some(tls) = get_tls_options_xray(decoded) {
        res.insert("security".to_string(), Value::String("tls".to_string()));
        res.insert("tlsSettings".to_string(), tls);
    }
    if let Some(reality) = get_reality_options_xray(decoded) {
        res.insert("security".to_string(), Value::String("reality".to_string()));
        res.insert("realitySettings".to_string(), reality);
    }
    Ok(Value::Object(res))
}

pub fn vless_xray(vless_url: &str) -> Result<Map<String, Value>, String> {
    let mut u = parse_url(vless_url, 443)?;
    let stream_settings = get_stream_settings_xray(&mut u.params)?;
    let mut user = Map::new();
    user.insert("id".to_string(), Value::String(u.username));
    user.insert("encryption".to_string(), Value::String("none".to_string()));
    if let Some(flow) = u.params.get("flow").filter(|s| !s.is_empty()) {
        user.insert("flow".to_string(), Value::String(flow.clone()));
    }
    let mut res = Map::new();
    res.insert("protocol".to_string(), Value::String("vless".to_string()));
    res.insert(
        "settings".to_string(),
        json!({
            "vnext": [{
                "address": u.hostname,
                "port": u.port,
                "users": [Value::Object(user)],
            }]
        }),
    );
    res.insert("tag".to_string(), Value::String(u.name));
    res.insert("streamSettings".to_string(), stream_settings);
    if let Some(mux) = get_mux_options_xray(&u.params) {
        res.insert("mux".to_string(), mux);
    }
    Ok(make_xray_options(res))
}

pub fn vmess_xray(vmess_url: &str) -> Result<Map<String, Value>, String> {
    let mut decoded = decode_vmess(vmess_url)?;
    let port = to_i16(
        decoded.get("port").map(String::as_str).unwrap_or(""),
        443,
    );
    let stream_settings = get_stream_settings_xray(&mut decoded)?;
    let security = match decoded.get("scy").map(String::as_str) {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => "auto".to_string(),
    };
    let mut res = Map::new();
    res.insert("protocol".to_string(), Value::String("vmess".to_string()));
    res.insert(
        "settings".to_string(),
        json!({
            "vnext": [{
                "address": decoded.get("add").cloned().unwrap_or_default(),
                "port": port,
                "users": [{
                    "id": decoded.get("id").cloned().unwrap_or_default(),
                    "security": security,
                }],
            }]
        }),
    );
    res.insert(
        "tag".to_string(),
        Value::String(decoded.get("ps").cloned().unwrap_or_default()),
    );
    res.insert("streamSettings".to_string(), stream_settings);
    if let Some(mux) = get_mux_options_xray(&decoded) {
        res.insert("mux".to_string(), mux);
    }
    Ok(make_xray_options(res))
}

pub fn trojan_xray(trojan_url: &str) -> Result<Map<String, Value>, String> {
    let mut u = parse_url(trojan_url, 443)?;
    let stream_settings = get_stream_settings_xray(&mut u.params)?;
    let mut res = Map::new();
    res.insert("protocol".to_string(), Value::String("trojan".to_string()));
    res.insert(
        "settings".to_string(),
        json!({
            "servers": [{
                "address": u.hostname,
                "port": u.port,
                "password": u.username,
            }]
        }),
    );
    res.insert("tag".to_string(), Value::String(u.name));
    res.insert("streamSettings".to_string(), stream_settings);
    if let Some(mux) = get_mux_options_xray(&u.params) {
        res.insert("mux".to_string(), mux);
    }
    Ok(make_xray_options(res))
}

pub fn direct_xray(direct_url: &str) -> Result<Map<String, Value>, String> {
    let u = parse_url(direct_url, 443)?;
    // Note: preserves exact Go behavior in xraydirect.go (line 22: `if err != nil && frag != ""`)
    let res = json!({
        "protocol": "freedom",
        "domainStrategy": "AsIs",
        "settings": {
            "fragment": {},
        },
        "streamSettings": {
            "sockopt": {
                "tcpNoDelay": true,
                "tcpKeepAliveIdle": 100,
            },
        },
        "tag": u.name,
    });
    Ok(make_xray_options(res.as_object().cloned().unwrap_or_default()))
}
