//! VLESS, VMess, and Trojan share link parsers -> sing-box outbound JSON.
//!
//! 1:1 equivalent to `ray2sing/ray2sing/vless.go`, `vmess.go`, and `trojan.go`.

use super::common::{
    apply_dialer_options, decode_base64_fault_tolerant, get_mux_options, get_reality_options,
    get_tls_options, get_transport_options, is_reality, parse_url, to_int, to_u16,
};
use serde_json::{json, Map, Value};
use std::collections::HashMap;

pub fn decode_vmess(vmess_config: &str) -> Result<HashMap<String, String>, String> {
    if vmess_config.len() < 8 {
        return Err("vmess link too short".to_string());
    }
    let vmess_data = &vmess_config[8..];
    let decoded_data = decode_base64_fault_tolerant(vmess_data)?;
    let parsed: Value = serde_json::from_str(&decoded_data).map_err(|e| e.to_string())?;
    let Some(obj) = parsed.as_object() else {
        return Err("vmess payload is not a JSON object".to_string());
    };
    let mut out = HashMap::with_capacity(obj.len());
    for (k, v) in obj {
        match v {
            Value::Null => continue,
            Value::String(s) => {
                out.insert(k.clone(), s.clone());
            }
            Value::Number(n) => {
                if let Some(f) = n.as_f64() {
                    out.insert(k.clone(), (f as i64).to_string());
                } else {
                    out.insert(k.clone(), n.to_string());
                }
            }
            Value::Bool(b) => {
                out.insert(k.clone(), b.to_string());
            }
            other => {
                out.insert(k.clone(), other.to_string());
            }
        }
    }
    Ok(out)
}

pub fn vless_singbox(vless_url: &str) -> Result<Map<String, Value>, String> {
    let mut u = parse_url(vless_url, 443)?;
    let transport = get_transport_options(&mut u.params)?;
    let mut tls = get_tls_options(&u.params);
    if let Some(ref mut tls_map) = tls {
        if is_reality(&u.params) {
            tls_map.insert("reality".to_string(), get_reality_options(&u.params));
        }
    }

    let mut encryption = u.params.get("encryption").cloned().unwrap_or_default();
    if encryption == "none" {
        encryption.clear();
    }
    let packet_encoding = match u.params.get("packetencoding").map(String::as_str) {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => "xudp".to_string(),
    };

    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("vless".to_string()));
    out.insert("tag".to_string(), Value::String(u.name.clone()));
    apply_dialer_options(&u.params, &mut out);
    u.apply_server_options(&mut out);
    if !u.username.is_empty() {
        out.insert("uuid".to_string(), Value::String(u.username));
    }
    out.insert(
        "packet_encoding".to_string(),
        Value::String(packet_encoding),
    );
    if let Some(flow) = u.params.get("flow").filter(|s| !s.is_empty()) {
        out.insert("flow".to_string(), Value::String(flow.clone()));
    }
    if !encryption.is_empty() {
        out.insert("encryption".to_string(), Value::String(encryption));
    }
    if let Some(tls_map) = tls {
        out.insert("tls".to_string(), Value::Object(tls_map));
    }
    if let Some(tr) = transport {
        out.insert("transport".to_string(), tr);
    }
    if let Some(mux) = get_mux_options(&u.params) {
        out.insert("multiplex".to_string(), mux);
    }
    Ok(out)
}

pub fn vmess_singbox(vmess_url: &str) -> Result<Map<String, Value>, String> {
    let mut decoded = decode_vmess(vmess_url)?;
    let port = to_u16(
        decoded.get("port").map(String::as_str).unwrap_or(""),
        443,
    );
    let transport = get_transport_options(&mut decoded)?;
    let security = match decoded.get("scy").map(String::as_str) {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => "auto".to_string(),
    };
    let packet_encoding = match decoded.get("packetEncoding").map(String::as_str) {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => "xudp".to_string(),
    };
    let mut tls = get_tls_options(&decoded);
    if let Some(ref mut tls_map) = tls {
        if is_reality(&decoded) {
            tls_map.insert("reality".to_string(), get_reality_options(&decoded));
        }
    }

    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("vmess".to_string()));
    out.insert(
        "tag".to_string(),
        Value::String(decoded.get("ps").cloned().unwrap_or_default()),
    );
    apply_dialer_options(&decoded, &mut out);
    if let Some(add) = decoded.get("add").filter(|s| !s.is_empty()) {
        out.insert("server".to_string(), Value::String(add.clone()));
    }
    if port != 0 {
        out.insert("server_port".to_string(), json!(port));
    }
    if let Some(id) = decoded.get("id").filter(|s| !s.is_empty()) {
        out.insert("uuid".to_string(), Value::String(id.clone()));
    }
    out.insert("security".to_string(), Value::String(security));
    let aid = to_int(decoded.get("aid").map(String::as_str).unwrap_or(""));
    if aid != 0 {
        out.insert("alter_id".to_string(), json!(aid));
    }
    out.insert("authenticated_length".to_string(), Value::Bool(true));
    out.insert(
        "packet_encoding".to_string(),
        Value::String(packet_encoding),
    );
    if let Some(tls_map) = tls {
        out.insert("tls".to_string(), Value::Object(tls_map));
    }
    if let Some(tr) = transport {
        out.insert("transport".to_string(), tr);
    }
    if let Some(mux) = get_mux_options(&decoded) {
        out.insert("multiplex".to_string(), mux);
    }
    Ok(out)
}

pub fn trojan_singbox(trojan_url: &str) -> Result<Map<String, Value>, String> {
    let mut u = parse_url(trojan_url, 443)?;
    // trojan is TLS unless the link says otherwise, as in Xray and v2rayN
    if !u.params.contains_key("security")
        && u.params.get("tls").map(String::as_str).unwrap_or("").is_empty()
    {
        u.params.insert("security".to_string(), "tls".to_string());
    }
    let transport = get_transport_options(&mut u.params)?;
    let mut tls = get_tls_options(&u.params);
    if let Some(ref mut tls_map) = tls {
        if is_reality(&u.params) {
            tls_map.insert("reality".to_string(), get_reality_options(&u.params));
        }
    }

    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("trojan".to_string()));
    out.insert("tag".to_string(), Value::String(u.name.clone()));
    apply_dialer_options(&u.params, &mut out);
    u.apply_server_options(&mut out);
    if !u.username.is_empty() {
        out.insert("password".to_string(), Value::String(u.username));
    }
    if let Some(tls_map) = tls {
        out.insert("tls".to_string(), Value::Object(tls_map));
    }
    if let Some(tr) = transport {
        out.insert("transport".to_string(), tr);
    }
    if let Some(mux) = get_mux_options(&u.params) {
        out.insert("multiplex".to_string(), mux);
    }
    Ok(out)
}
