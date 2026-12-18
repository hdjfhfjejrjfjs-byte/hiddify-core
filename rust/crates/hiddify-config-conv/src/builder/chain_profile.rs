//! Secondary subscription profile used as an Extra Security or Unblocker chain hop.
//!
//! Mirrors `v2/config/chain_profile.go`. Note: encrypted (`confenc`) profile decryption lives in
//! `hiddify-core-runtime`; callers should pass decrypted JSON in `ChainProfileOptions::content`
//! when using an encrypted hop profile.

use crate::builder::chain::{chain_hop_tag, supports_dialer_options};
use crate::builder::options::{
    is_predefined_outbound_tag, ChainProfileOptions, HiddifyOptions, BALANCER_TOLERANCE,
    BALANCER_TOLERANCE_RATIO, CHAIN_MODE_LOWEST, CHAIN_MODE_PROFILE, CHAIN_STATUS_EXTRA_SECURITY,
    CHAIN_STATUS_UNBLOCKER,
};
use crate::builder::outbounds::{is_dns_outbound, patch_outbound, patch_warp_endpoint};
use crate::builder::tailnet::is_proxy_endpoint;
use crate::parse_profile::strip_json_comments;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::path::Path;

pub fn chain_profile_config_path(p: &ChainProfileOptions) -> Result<String, String> {
    if !p.path.is_empty() {
        return Ok(p.path.clone());
    }
    let id = p.id.as_deref().unwrap_or("");
    if id.is_empty() {
        return Err("profile mode needs a profile".to_string());
    }
    if id == "." || id == ".." || id.contains('/') || id.contains('\\') {
        return Err("invalid profile id".to_string());
    }
    Ok(Path::new("configs")
        .join(format!("{id}.json"))
        .to_string_lossy()
        .into_owned())
}

pub fn chain_profile_hop_options(opt: &HiddifyOptions) -> Option<&ChainProfileOptions> {
    if opt.chain_status == CHAIN_STATUS_EXTRA_SECURITY
        && opt.extra_security.mode == CHAIN_MODE_PROFILE
    {
        return Some(&opt.extra_security.profile);
    }
    if opt.chain_status == CHAIN_STATUS_UNBLOCKER && opt.unblocker.mode == CHAIN_MODE_PROFILE {
        return Some(&opt.unblocker.profile);
    }
    None
}

/// Reads the raw bytes of the active profile hop (`content` wins over `path` / `configs/<id>.json`).
/// Returns `Ok(None)` when `opt` does not configure a profile chain hop.
pub fn read_chain_profile_raw(p: &ChainProfileOptions) -> Result<Vec<u8>, String> {
    if !p.content.is_empty() {
        return Ok(p.content.as_bytes().to_vec());
    }
    let path = chain_profile_config_path(p)?;
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::fs::read(&path).map_err(|e| format!("open {path}: {e}"))
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = path;
        Err("reading chain profile file is not supported on wasm32".to_string())
    }
}

fn rename_hop_tag(prefix: &str, old: &str) -> String {
    let cleaned = old.replace("§hide§", "");
    let mut name = format!("{prefix}{}", cleaned.trim());
    if old.contains("§hide§") {
        name.push_str(" §hide§");
    }
    name
}

fn keep_outbound(obj: &Map<String, Value>) -> bool {
    let tag = obj.get("tag").and_then(Value::as_str).unwrap_or("");
    if is_predefined_outbound_tag(tag) || is_dns_outbound(obj) {
        return false;
    }
    let typ = obj.get("type").and_then(Value::as_str).unwrap_or("");
    !matches!(
        typ,
        "block" | "selector" | "urltest" | "custom" | "direct" | "balancer" | "psiphon"
    )
}

fn keep_endpoint(obj: &Map<String, Value>) -> bool {
    let tag = obj.get("tag").and_then(Value::as_str).unwrap_or("");
    !is_predefined_outbound_tag(tag) && is_proxy_endpoint(obj)
}

fn chain_profile_detour(
    obj: &mut Map<String, Value>,
    detour: &str,
    renames: &HashMap<String, String>,
) {
    let typ = obj.get("type").and_then(Value::as_str).unwrap_or("");
    if !supports_dialer_options(typ) {
        return;
    }
    let cur = obj.get("detour").and_then(Value::as_str).unwrap_or("");
    if !cur.is_empty() {
        if let Some(renamed) = renames.get(cur) {
            obj.insert("detour".to_string(), Value::String(renamed.clone()));
            return;
        }
    }
    if detour.is_empty() {
        obj.remove("detour");
    } else {
        obj.insert("detour".to_string(), Value::String(detour.to_string()));
    }
}

pub fn chain_profile_hop(
    opt: &HiddifyOptions,
    profile: &ChainProfileOptions,
    tag: &str,
    detour: &str,
    outbounds: &mut Vec<Value>,
    endpoints: &mut Vec<Value>,
) -> Result<(), String> {
    let raw = read_chain_profile_raw(profile).map_err(|e| format!("{}: {e}", opt.chain_status))?;
    let stripped = strip_json_comments(&raw);
    let input: Value = serde_json::from_slice(&stripped)
        .map_err(|e| format!("{}: reading the hop's profile: {e}", opt.chain_status))?;

    let prefix = format!("{} · ", tag.strip_suffix(" §hide§").unwrap_or(tag));
    let mut renames: HashMap<String, String> = HashMap::new();

    if let Some(in_obs) = input.get("outbounds").and_then(Value::as_array) {
        for item in in_obs {
            if let Some(obj) = item.as_object() {
                if keep_outbound(obj) {
                    let old = obj
                        .get("tag")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    renames.insert(old.clone(), rename_hop_tag(&prefix, &old));
                }
            }
        }
    }
    if let Some(in_eps) = input.get("endpoints").and_then(Value::as_array) {
        for item in in_eps {
            if let Some(obj) = item.as_object() {
                if keep_endpoint(obj) {
                    let old = obj
                        .get("tag")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    renames.insert(old.clone(), rename_hop_tag(&prefix, &old));
                }
            }
        }
    }

    let mut members: Vec<String> = Vec::new();
    if let Some(in_obs) = input.get("outbounds").and_then(Value::as_array) {
        for item in in_obs {
            let Some(raw_obj) = item.as_object() else {
                continue;
            };
            if !keep_outbound(raw_obj) {
                continue;
            }
            let old = raw_obj
                .get("tag")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let mut out = item.clone();
            patch_outbound(&mut out, opt);
            let new_tag = renames
                .get(&old)
                .cloned()
                .unwrap_or_else(|| rename_hop_tag(&prefix, &old));
            if let Some(obj) = out.as_object_mut() {
                chain_profile_detour(obj, detour, &renames);
                obj.insert("tag".to_string(), Value::String(new_tag.clone()));
            }
            if !old.contains("§hide§") {
                members.push(new_tag);
            }
            outbounds.push(out);
        }
    }
    if let Some(in_eps) = input.get("endpoints").and_then(Value::as_array) {
        for item in in_eps {
            let Some(raw_obj) = item.as_object() else {
                continue;
            };
            if !keep_endpoint(raw_obj) {
                continue;
            }
            let old = raw_obj
                .get("tag")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let mut ep = item.clone();
            patch_warp_endpoint(&mut ep, true);
            let new_tag = renames
                .get(&old)
                .cloned()
                .unwrap_or_else(|| rename_hop_tag(&prefix, &old));
            if let Some(obj) = ep.as_object_mut() {
                chain_profile_detour(obj, detour, &renames);
                obj.insert("tag".to_string(), Value::String(new_tag.clone()));
            }
            if !old.contains("§hide§") {
                members.push(new_tag);
            }
            endpoints.push(ep);
        }
    }

    if members.is_empty() {
        return Err(format!(
            "{}: the hop's profile has no usable proxy",
            opt.chain_status
        ));
    }

    if members.len() == 1 {
        let default = members[0].clone();
        outbounds.push(json!({
            "type": "selector",
            "tag": tag,
            "outbounds": members,
            "default": default,
            "interrupt_exist_connections": true
        }));
        return Ok(());
    }

    let lowest = chain_hop_tag(&opt.chain_status, CHAIN_MODE_LOWEST);
    let mut sel_members = Vec::with_capacity(members.len() + 1);
    sel_members.push(lowest.clone());
    sel_members.extend(members.iter().cloned());

    outbounds.push(json!({
        "type": "balancer",
        "tag": lowest,
        "outbounds": members,
        "tolerance": BALANCER_TOLERANCE,
        "tolerance_ratio": BALANCER_TOLERANCE_RATIO,
        "interrupt_exist_connections": true,
        "strategy": "lowest-delay",
        "delay_acceptable_ratio": 2
    }));
    outbounds.push(json!({
        "type": "selector",
        "tag": tag,
        "outbounds": sel_members,
        "default": lowest,
        "interrupt_exist_connections": true
    }));
    Ok(())
}
