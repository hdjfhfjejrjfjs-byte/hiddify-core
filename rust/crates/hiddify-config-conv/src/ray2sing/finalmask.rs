//! Xray-style `fm=` finalmask and `dialMode=oob.*` parsing & validation.
//!
//! 1:1 equivalent to `ray2sing/ray2sing/finalmask.go` and `hiddify-sing-box/hiddify/finalmask.Build`.

use super::common::{decode_base64_fault_tolerant, percent_decode};
use regex::Regex;
use serde_json::{json, Map, Value};
use std::sync::OnceLock;

fn finalmask_query_pattern() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[?&]fm=([^&#]*)").unwrap())
}

fn dial_mode_query_pattern() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[?&]dialMode=([^&#]*)").unwrap())
}

pub fn finalmask_param(config: &str) -> Result<String, String> {
    if let Some(caps) = finalmask_query_pattern().captures(config) {
        return percent_decode(&caps[1], true);
    }
    let Some((scheme, rest)) = config.split_once("://") else {
        return Ok(String::new());
    };
    if scheme != "vmess" && scheme != "svmess" {
        return Ok(String::new());
    }
    let Ok(decoded) = decode_base64_fault_tolerant(rest) else {
        return Ok(String::new());
    };
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&decoded) else {
        return Ok(String::new());
    };
    match map.get("fm") {
        Some(Value::String(s)) => Ok(s.clone()),
        Some(v @ Value::Object(_)) => Ok(v.to_string()),
        _ => Ok(String::new()),
    }
}

fn parse_range_pair(v: &Value) -> Result<(i64, i64), String> {
    match v {
        Value::Number(n) => {
            let x = n.as_i64().ok_or_else(|| "invalid integer range".to_string())?;
            Ok((x, x))
        }
        Value::String(s) => {
            let s = s.trim();
            if s.is_empty() {
                return Ok((0, 0));
            }
            if let Some((a, b)) = s.split_once('-') {
                let fa = a.trim().parse::<i64>().map_err(|_| format!("invalid range {s}"))?;
                let fb = b.trim().parse::<i64>().map_err(|_| format!("invalid range {s}"))?;
                if fa > fb {
                    return Err(format!("invalid range {s}"));
                }
                Ok((fa, fb))
            } else {
                let x = s.parse::<i64>().map_err(|_| format!("invalid range {s}"))?;
                Ok((x, x))
            }
        }
        Value::Object(obj) => {
            let fa = obj.get("from").and_then(Value::as_i64).unwrap_or(0);
            let fb = obj.get("to").and_then(Value::as_i64).unwrap_or(0);
            if fa > fb {
                return Err("invalid range object".to_string());
            }
            Ok((fa, fb))
        }
        _ => Err("invalid range value".to_string()),
    }
}

fn validate_tcp_mask(mask_type: &str, settings: &Map<String, Value>) -> Result<(), String> {
    match mask_type {
        "fragment" => {
            if let Some(p) = settings.get("packets").and_then(Value::as_str) {
                let pl = p.trim().to_lowercase();
                if !pl.is_empty() && pl != "tlshello" {
                    let (from, to) = parse_range_pair(&Value::String(pl))?;
                    if from <= 0 || to < from {
                        return Err("fragment packets range must be >= 1".to_string());
                    }
                }
            }
            // length / lengths validation: must have at least one positive min length
            let mut has_length = false;
            if let Some(len) = settings.get("length") {
                if !len.is_null() {
                    let (from, to) = parse_range_pair(len)?;
                    if from <= 0 || to < from {
                        return Err("fragment length must be >= 1".to_string());
                    }
                    has_length = true;
                }
            }
            if let Some(lens) = settings.get("lengths") {
                match lens {
                    Value::Array(arr) if !arr.is_empty() => {
                        for item in arr {
                            let (from, to) = parse_range_pair(item)?;
                            if from <= 0 || to < from {
                                return Err("fragment lengths must be >= 1".to_string());
                            }
                        }
                        has_length = true;
                    }
                    Value::String(s) if !s.trim().is_empty() => {
                        let (from, to) = parse_range_pair(&Value::String(s.clone()))?;
                        if from <= 0 || to < from {
                            return Err("fragment lengths must be >= 1".to_string());
                        }
                        has_length = true;
                    }
                    Value::Null => {}
                    _ => return Err("invalid fragment lengths".to_string()),
                }
            }
            if !has_length {
                return Err("fragment length is required and must be >= 1".to_string());
            }
            if let Some(delay) = settings.get("delay") {
                if !delay.is_null() {
                    parse_range_pair(delay)?;
                }
            }
            if let Some(delays) = settings.get("delays") {
                match delays {
                    Value::Array(arr) => {
                        for item in arr {
                            parse_range_pair(item)?;
                        }
                    }
                    Value::String(s) if !s.trim().is_empty() => {
                        parse_range_pair(&Value::String(s.clone()))?;
                    }
                    Value::Null => {}
                    _ => return Err("invalid fragment delays".to_string()),
                }
            }
            Ok(())
        }
        "mirage" => {
            if let Some(layout) = settings.get("layout").and_then(Value::as_str) {
                let l = layout.trim().to_lowercase();
                if !l.is_empty() && l != "separate" && l != "single" {
                    return Err(format!("mirage: invalid layout {layout}"));
                }
            }
            Ok(())
        }
        "oob" => {
            if let Some(Value::Array(bytes)) = settings.get("bytes") {
                for b in bytes {
                    let n = b.as_i64().ok_or_else(|| "oob byte must be integer".to_string())?;
                    if !(0..=255).contains(&n) {
                        return Err(format!("oob byte out of range: {n}"));
                    }
                }
            }
            Ok(())
        }
        "header-custom" | "merge" | "sudoku" | "xmc" => Ok(()),
        other => Err(format!("unknown mask type: {other}")),
    }
}

fn validate_udp_mask(mask_type: &str, settings: &Map<String, Value>) -> Result<(), String> {
    match mask_type {
        "xdns" => {
            let has_resolvers = settings
                .get("resolvers")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty());
            let has_domains = settings
                .get("domains")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty());
            let has_domain = settings
                .get("domain")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty());
            if !has_resolvers && !has_domains && !has_domain {
                return Err("xdns: missing resolvers or domains".to_string());
            }
            Ok(())
        }
        "header-custom" | "mkcp-legacy" | "noise" | "salamander" | "sudoku" | "xicmp"
        | "realm" | "udphop" => Ok(()),
        other => Err(format!("unknown mask type: {other}")),
    }
}

fn validate_finalmask(fm: &Map<String, Value>) -> Result<(), String> {
    let validate_list = |key: &str, is_tcp: bool| -> Result<(), String> {
        let Some(val) = fm.get(key) else {
            return Ok(());
        };
        if val.is_null() {
            return Ok(());
        }
        let Some(list) = val.as_array() else {
            return Err(format!("finalmask.{key} must be an array"));
        };
        for (i, item) in list.iter().enumerate() {
            let Some(obj) = item.as_object() else {
                return Err(format!("finalmask.{key}[{i}] must be an object"));
            };
            let typ = obj
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_lowercase();
            let settings_map = match obj.get("settings") {
                None | Some(Value::Null) => Map::new(),
                Some(Value::Object(m)) => m.clone(),
                Some(_) => {
                    return Err(format!("finalmask.{key}[{i}] {typ}: parse settings"));
                }
            };
            let res = if is_tcp {
                validate_tcp_mask(&typ, &settings_map)
            } else {
                validate_udp_mask(&typ, &settings_map)
            };
            if let Err(e) = res {
                return Err(format!("finalmask.{key}[{i}] {typ}: {e}"));
            }
        }
        Ok(())
    };
    validate_list("tcp", true)?;
    validate_list("udp", false)?;
    Ok(())
}

pub fn parse_finalmask(config: &str) -> Result<Option<Map<String, Value>>, String> {
    let content = finalmask_param(config).map_err(|e| format!("decode fm: {e}"))?;
    if content.trim().is_empty() {
        return Ok(None);
    }
    let parsed: Value = serde_json::from_str(&content).map_err(|e| format!("parse fm: {e}"))?;
    let Value::Object(mut obj) = parsed else {
        return Err("parse fm: expected JSON object".to_string());
    };
    // Keep only FinalMaskOptions fields: tcp, udp, quicParams
    obj.retain(|k, _| matches!(k.as_str(), "tcp" | "udp" | "quicParams"));
    validate_finalmask(&obj).map_err(|e| format!("fm: {e}"))?;
    let tcp_empty = obj
        .get("tcp")
        .and_then(Value::as_array)
        .map(|a| a.is_empty())
        .unwrap_or(true);
    let udp_empty = obj
        .get("udp")
        .and_then(Value::as_array)
        .map(|a| a.is_empty())
        .unwrap_or(true);
    if tcp_empty && udp_empty {
        return Ok(None);
    }
    Ok(Some(obj))
}

pub fn dial_mode_mask(config: &str) -> Result<Option<Value>, String> {
    let Some(caps) = dial_mode_query_pattern().captures(config) else {
        return Ok(None);
    };
    let mode = percent_decode(&caps[1], true)
        .map_err(|e| format!("dialMode: {e}"))?
        .trim()
        .to_lowercase();
    if mode.is_empty() {
        return Ok(None);
    }
    let Some(list) = mode.strip_prefix("oob.") else {
        return Err(format!("dialMode: unsupported mode {mode}"));
    };
    let mut oob_bytes = Vec::new();
    for part in list.split(',') {
        let n = part
            .trim()
            .parse::<i64>()
            .map_err(|_| format!("dialMode: invalid byte {part} in {mode}"))?;
        if !(0..=255).contains(&n) {
            return Err(format!("dialMode: invalid byte {part} in {mode}"));
        }
        oob_bytes.push(n);
    }
    Ok(Some(json!({
        "type": "oob",
        "settings": { "bytes": oob_bytes },
    })))
}

pub fn apply_finalmask(config: &str, item: &mut Map<String, Value>) -> Result<(), String> {
    let mut fm = parse_finalmask(config)?;
    let dm = dial_mode_mask(config)?;
    if let Some(dm_item) = dm {
        let fm_map = fm.get_or_insert_with(Map::new);
        let tcp_entry = fm_map
            .entry("tcp".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Value::Array(arr) = tcp_entry {
            arr.push(dm_item);
        }
    }
    if let Some(fm_map) = fm {
        item.insert("finalmask".to_string(), Value::Object(fm_map));
    }
    Ok(())
}
