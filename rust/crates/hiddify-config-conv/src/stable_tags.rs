//! Stable proxy tags across subscription updates.
//!
//! 1:1 equivalent to `v2/config/stable_tags.go`, including bit-for-bit Go `encoding/json`
//! canonical key-sorted JSON serialization (with `<`, `>`, `&`, U+2028, U+2029 escaping)
//! before SHA-256 fingerprinting.

use crate::duplicates::free_name;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyItem {
    #[serde(rename = "Tag")]
    pub tag: String,
    #[serde(rename = "Fingerprint")]
    pub fingerprint: String,
}

const PREDEFINED_OUTBOUND_TAGS: &[&str] = &[
    "direct §hide§",
    "bypass §hide§",
    "select",
    "lowest",
    "direct-fragment §hide§",
    "extra-security §hide§",
    "unblocker §hide§",
    "direct",
    "bypass",
    "block",
];

const NON_USER_PROXY_TYPES: &[&str] = &["block", "selector", "urltest", "custom", "dns"];

const REFERENCE_KEYS: &[&str] = &["detour", "outbounds", "default", "outbound", "final"];

fn is_user_proxy(tag: &str, typ: &str) -> bool {
    if PREDEFINED_OUTBOUND_TAGS.contains(&tag) {
        return false;
    }
    if tag.contains("§hide§") {
        return false;
    }
    if NON_USER_PROXY_TYPES.contains(&typ) {
        return false;
    }
    true
}

/// Recursively sorts all JSON object keys in UTF-8 lexicographical order and serializes
/// identically to Go's `encoding/json.Marshal` (including HTML-safe escaping of `<`, `>`, `&`,
/// `\u2028`, and `\u2029`).
fn marshal_go_canonical(value: &Value) -> Result<Vec<u8>, String> {
    fn sort_value(v: &Value) -> Value {
        match v {
            Value::Object(map) => {
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                let mut sorted = Map::with_capacity(map.len());
                for k in keys {
                    if let Some(val) = map.get(k) {
                        sorted.insert(k.clone(), sort_value(val));
                    }
                }
                Value::Object(sorted)
            }
            Value::Array(arr) => Value::Array(arr.iter().map(sort_value).collect()),
            _ => v.clone(),
        }
    }

    let sorted = sort_value(value);
    let raw = serde_json::to_string(&sorted).map_err(|e| e.to_string())?;
    // Apply Go encoding/json's HTML escaping on serialized JSON text.
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(ch),
        }
    }
    Ok(out.into_bytes())
}

/// Extracts user proxy items `(tag, sha256_fingerprint)` from a sing-box JSON tree.
pub fn proxy_items(tree: &Map<String, Value>) -> Vec<ProxyItem> {
    let mut items = Vec::new();
    for key in ["outbounds", "endpoints"] {
        let Some(Value::Array(list)) = tree.get(key) else {
            continue;
        };
        for entry in list {
            let Value::Object(object) = entry else {
                continue;
            };
            let tag = object.get("tag").and_then(Value::as_str).unwrap_or("");
            let typ = object.get("type").and_then(Value::as_str).unwrap_or("");
            if tag.is_empty() || !is_user_proxy(tag, typ) {
                continue;
            }
            let mut copied = Map::with_capacity(object.len());
            for (k, v) in object {
                if k != "tag" && k != "detour" && k != "handshake_detour" {
                    copied.insert(k.clone(), v.clone());
                }
            }
            if let Some(Value::Object(masque)) = copied.get_mut("masque") {
                masque.remove("handshake_detour");
            }
            let Ok(content) = marshal_go_canonical(&Value::Object(copied)) else {
                continue;
            };
            let sum = Sha256::digest(&content);
            let mut fp = String::with_capacity(64);
            for b in sum {
                use std::fmt::Write as _;
                let _ = write!(&mut fp, "{b:02x}");
            }
            items.push(ProxyItem {
                tag: tag.to_string(),
                fingerprint: fp,
            });
        }
    }
    items
}

fn split_numbered_tag(tag: &str) -> (&str, usize, bool) {
    let Some((name, rest)) = tag.split_once(" § ") else {
        return (tag, 0, false);
    };
    match rest.trim().parse::<usize>() {
        Ok(n) => (name, n, true),
        Err(_) => (name, 0, false),
    }
}

fn highest_tag_number(old_items: &[ProxyItem], new_items: &[ProxyItem]) -> usize {
    let mut highest = 0usize;
    for item in old_items.iter().chain(new_items.iter()) {
        let (_, n, numbered) = split_numbered_tag(&item.tag);
        if numbered && n > highest {
            highest = n;
        }
    }
    highest
}

fn stable_renaming(old_items: &[ProxyItem], new_items: &[ProxyItem]) -> HashMap<String, String> {
    let mut old_by_fp: HashMap<&str, Vec<&str>> = HashMap::new();
    for item in old_items {
        old_by_fp
            .entry(item.fingerprint.as_str())
            .or_default()
            .push(item.tag.as_str());
    }

    let mut rename: HashMap<String, String> = HashMap::new();
    let mut taken: HashSet<String> = HashSet::new();
    let mut unmatched: Vec<&str> = Vec::new();

    for item in new_items {
        if let Some(tags) = old_by_fp.get_mut(item.fingerprint.as_str()) {
            if !tags.is_empty() {
                let old_tag = tags.remove(0);
                taken.insert(old_tag.to_string());
                if old_tag != item.tag {
                    rename.insert(item.tag.clone(), old_tag.to_string());
                }
                continue;
            }
        }
        unmatched.push(item.tag.as_str());
    }

    if rename.is_empty() {
        return rename;
    }

    let mut highest = highest_tag_number(old_items, new_items);
    for tag in unmatched {
        if !taken.contains(tag) {
            taken.insert(tag.to_string());
            continue;
        }
        let (base, _, _) = split_numbered_tag(tag);
        let candidate = free_name(base, highest + 1, |name| taken.contains(name));
        taken.insert(candidate.clone());
        let (_, n, _) = split_numbered_tag(&candidate);
        highest = n;
        rename.insert(tag.to_string(), candidate);
    }

    rename
}

fn rename_members(field: &mut Value, rename: &HashMap<String, String>) -> bool {
    let Value::Array(list) = field else {
        return false;
    };
    let mut tags = false;
    for item in list.iter_mut() {
        if let Value::String(tag) = item {
            tags = true;
            if let Some(to) = rename.get(tag.as_str()) {
                *tag = to.clone();
            }
        }
    }
    tags
}

fn walk_and_rename(value: &mut Value, rename: &HashMap<String, String>) {
    match value {
        Value::Object(map) => {
            for (key, field) in map.iter_mut() {
                if REFERENCE_KEYS.contains(&key.as_str()) {
                    if let Value::String(tag) = field {
                        if let Some(to) = rename.get(tag.as_str()) {
                            *tag = to.clone();
                        }
                        continue;
                    }
                    if rename_members(field, rename) {
                        continue;
                    }
                }
                walk_and_rename(field, rename);
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                walk_and_rename(item, rename);
            }
        }
        _ => {}
    }
}

fn rename_references(tree: &mut Map<String, Value>, rename: &HashMap<String, String>) {
    for key in ["outbounds", "endpoints"] {
        if let Some(Value::Array(list)) = tree.get_mut(key) {
            for entry in list.iter_mut() {
                if let Value::Object(obj) = entry {
                    if let Some(Value::String(tag)) = obj.get_mut("tag") {
                        if let Some(to) = rename.get(tag.as_str()) {
                            *tag = to.clone();
                        }
                    }
                }
            }
        }
    }
    let mut root = Value::Object(std::mem::take(tree));
    walk_and_rename(&mut root, rename);
    if let Value::Object(m) = root {
        *tree = m;
    }
}

/// Applies stable proxy tag renaming to a sing-box JSON document.
/// Returns `(updated_json_if_changed, items, renamed_count)`.
pub fn stable_proxy_tags(
    config_json: &[u8],
    previous: &[ProxyItem],
) -> Result<(Option<Vec<u8>>, Vec<ProxyItem>, usize), String> {
    let parsed: Value = serde_json::from_slice(config_json).map_err(|e| e.to_string())?;
    let Value::Object(mut tree) = parsed else {
        return Err("config must be a JSON object".to_string());
    };
    let mut items = proxy_items(&tree);
    let rename = stable_renaming(previous, &items);
    if rename.is_empty() {
        return Ok((None, items, 0));
    }
    let count = rename.len();
    rename_references(&mut tree, &rename);
    let out = serde_json::to_vec(&Value::Object(tree)).map_err(|e| e.to_string())?;
    for item in &mut items {
        if let Some(to) = rename.get(&item.tag) {
            item.tag = to.clone();
        }
    }
    Ok((Some(out), items, count))
}
