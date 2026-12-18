//! Tailscale endpoint detection and tailnet routing/DNS helpers.
//!
//! Mirrors `v2/config/tailnet.go`.

use crate::builder::options::{
    client_dns_strategy, insert_str_nonempty, DomainStrategy, HiddifyOptions, DEFAULT_DNS_TTL,
    DNS_TAILNET_TAG, TAILNET_DOMAIN_SUFFIX, VIRTUAL_NETWORK_PREFIXES,
};
use crate::builder::tun_options::route_exclude_prefixes;
use serde_json::{json, Map, Value};

pub fn is_tailnet(end: &Map<String, Value>) -> bool {
    end.get("type").and_then(Value::as_str) == Some("tailscale")
}

/// Reports whether `end` is selectable as a proxy by groups (every endpoint except a Tailscale
/// endpoint without an `exit_node`).
pub fn is_proxy_endpoint(end: &Map<String, Value>) -> bool {
    if !is_tailnet(end) {
        return true;
    }
    end.get("exit_node")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
}

pub fn tailnet_tag(endpoints: &[Value]) -> Option<&str> {
    for end in endpoints {
        let Some(obj) = end.as_object() else {
            continue;
        };
        if is_tailnet(obj) {
            if let Some(tag) = obj.get("tag").and_then(Value::as_str) {
                if !tag.is_empty() {
                    return Some(tag);
                }
            }
        }
    }
    None
}

pub fn tailnet_tag_from_input(input: &Value) -> Option<&str> {
    let endpoints = input.get("endpoints").and_then(Value::as_array)?;
    tailnet_tag(endpoints)
}

/// Keeps tailnet ranges inside the TUN when the profile brings its own Tailscale endpoint.
pub fn for_tailnet(hopt: &HiddifyOptions, input: &Value) -> HiddifyOptions {
    if (!hopt.tun_exclude_virtual_networks && hopt.route_exclude_address.is_empty())
        || tailnet_tag_from_input(input).is_none()
    {
        return hopt.clone();
    }
    let mut copied = hopt.clone();
    copied.tun_exclude_virtual_networks = false;
    if let Ok(kept) =
        route_exclude_prefixes(&hopt.route_exclude_address, &[], VIRTUAL_NETWORK_PREFIXES)
    {
        copied.route_exclude_address = kept;
    }
    copied
}

pub fn tailnet_dns_server(tag: &str) -> Value {
    json!({
        "type": "tailscale",
        "tag": DNS_TAILNET_TAG,
        "endpoint": tag
    })
}

pub fn tailnet_dns_rule(hopt: &HiddifyOptions) -> Value {
    let mut r = Map::new();
    r.insert("domain_suffix".to_string(), json!(TAILNET_DOMAIN_SUFFIX));
    r.insert("action".to_string(), Value::String("route".to_string()));
    r.insert(
        "server".to_string(),
        Value::String(DNS_TAILNET_TAG.to_string()),
    );
    let strat = client_dns_strategy(DomainStrategy::AsIs, hopt.ipv6_mode);
    insert_str_nonempty(&mut r, "strategy", strat.as_singbox_str());
    r.insert("rewrite_ttl".to_string(), Value::from(DEFAULT_DNS_TTL));
    Value::Object(r)
}

pub fn tailnet_route_rule(tag: &str) -> Value {
    json!({
        "ip_cidr": VIRTUAL_NETWORK_PREFIXES,
        "domain_suffix": TAILNET_DOMAIN_SUFFIX,
        "action": "route",
        "outbound": tag
    })
}
