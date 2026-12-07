//! App route rules (proto3 JSON `route-rule`) and full routing/DNS rule assembly.
//!
//! Mirrors `v2/config/route_rules.go` and `setRoutingOptions` in `v2/config/builder.go`.

use crate::builder::dns::build_force_direct_dns_rules;
use crate::builder::options::{
    client_dns_strategy, dns_strategy, format_go_duration_secs, insert_bool_true,
    insert_str_nonempty, ipv6_by_outbound, ipv6_for_clients, BuildContext, DomainStrategy,
    HiddifyOptions, DEFAULT_DNS_TTL, DNS_FAKE_TAG, DNS_MULTI_DIRECT_TAG, DNS_MULTI_REMOTE_TAG,
    OUTBOUND_DIRECT_FRAGMENT_TAG, OUTBOUND_DIRECT_TAG, OUTBOUND_SELECT_TAG,
};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

const RULE_SET_UPDATE_INTERVAL_SECS: i64 = 5 * 24 * 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleOutbound {
    Proxy,
    Direct,
    DirectWithFragment,
    Block,
}

fn parse_outbound(v: Option<&Value>) -> RuleOutbound {
    match v {
        Some(Value::String(s)) => match s.as_str() {
            "direct" => RuleOutbound::Direct,
            "direct_with_fragment" => RuleOutbound::DirectWithFragment,
            "block" => RuleOutbound::Block,
            _ => RuleOutbound::Proxy,
        },
        Some(Value::Number(n)) => match n.as_u64() {
            Some(1) => RuleOutbound::Direct,
            Some(2) => RuleOutbound::DirectWithFragment,
            Some(3) => RuleOutbound::Block,
            _ => RuleOutbound::Proxy,
        },
        _ => RuleOutbound::Proxy,
    }
}

fn parse_network(v: Option<&Value>) -> Option<&'static str> {
    match v {
        Some(Value::String(s)) => match s.as_str() {
            "tcp" => Some("tcp"),
            "udp" => Some("udp"),
            _ => None,
        },
        Some(Value::Number(n)) => match n.as_u64() {
            Some(1) => Some("tcp"),
            Some(2) => Some("udp"),
            _ => None,
        },
        _ => None,
    }
}

fn parse_protocol(v: &Value) -> Option<&'static str> {
    match v {
        Value::String(s) => match s.as_str() {
            "tls" => Some("tls"),
            "http" => Some("http"),
            "quic" => Some("quic"),
            "stun" => Some("stun"),
            "dns" => Some("dns"),
            "bittorrent" => Some("bittorrent"),
            _ => None,
        },
        Value::Number(n) => match n.as_u64() {
            Some(0) => Some("tls"),
            Some(1) => Some("http"),
            Some(2) => Some("quic"),
            Some(3) => Some("stun"),
            Some(4) => Some("dns"),
            Some(5) => Some("bittorrent"),
            _ => None,
        },
        _ => None,
    }
}

fn get_str_list(obj: &Map<String, Value>, keys: &[&str]) -> Vec<String> {
    for &k in keys {
        if let Some(Value::Array(arr)) = obj.get(k) {
            return arr
                .iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect();
        }
    }
    Vec::new()
}

fn get_u32(obj: &Map<String, Value>, keys: &[&str]) -> u32 {
    for &k in keys {
        if let Some(v) = obj.get(k) {
            if let Some(n) = v.as_u64() {
                return n as u32;
            }
            if let Some(s) = v.as_str() {
                if let Ok(n) = s.parse::<u32>() {
                    return n;
                }
            }
        }
    }
    0
}

fn get_bool(obj: &Map<String, Value>, k: &str) -> bool {
    obj.get(k).and_then(Value::as_bool).unwrap_or(false)
}

/// Parses CIDRs or bare IP addresses (converted to host prefix `/32` or `/128`).
/// Matches `prefixables` in `v2/config/route_rules.go`.
pub fn prefixables(items: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in items {
        let item = raw.trim();
        if let Some((ip_part, bits_part)) = item.split_once('/') {
            if let (Ok(ip), Ok(bits)) = (ip_part.parse::<IpAddr>(), bits_part.parse::<u8>()) {
                let max_bits = if ip.is_ipv4() { 32 } else { 128 };
                if bits <= max_bits {
                    out.push(format!("{ip}/{bits}"));
                    continue;
                }
            }
        }
        if let Ok(ip) = item.parse::<IpAddr>() {
            let bits = if ip.is_ipv4() { 32 } else { 128 };
            out.push(format!("{ip}/{bits}"));
        }
    }
    out
}

/// Separates single ports (`"443"`) from port ranges (`"1000:2000"`).
/// Matches `splitPorts` in `v2/config/route_rules.go`.
pub fn split_ports(values: &[String]) -> (Vec<u16>, Vec<String>) {
    let mut ports = Vec::new();
    let mut ranges = Vec::new();
    for raw in values {
        let v = raw.trim();
        if v.contains(':') {
            ranges.push(v.to_string());
        } else if let Ok(p) = v.parse::<u16>() {
            ports.push(p);
        }
    }
    (ports, ranges)
}

struct AppRouteRulesBuilder {
    region: String,
    fake_dns: bool,
    strategy: DomainStrategy,
    main_detour: String,
    route_rules: Vec<Value>,
    dns_rules: Vec<Value>,
    rule_sets: Vec<Value>,
    tag_by_url: HashMap<String, String>,
    used_tags: HashSet<String>,
}

impl AppRouteRulesBuilder {
    fn new(hopt: &HiddifyOptions, main_detour: &str) -> Self {
        Self {
            region: hopt.region.clone(),
            fake_dns: hopt.enable_fake_dns,
            strategy: hopt.direct_dns_domain_strategy,
            main_detour: main_detour.to_string(),
            route_rules: Vec::new(),
            dns_rules: Vec::new(),
            rule_sets: Vec::new(),
            tag_by_url: HashMap::new(),
            used_tags: HashSet::new(),
        }
    }

    fn rule_set(&mut self, raw_url: &str) -> Option<String> {
        let mut u = raw_url.trim().to_string();
        if u.contains("{region}") {
            if self.region.is_empty() || self.region == "other" {
                return None;
            }
            u = u.replace("{region}", &self.region);
        }
        if u.is_empty() {
            return None;
        }
        if let Some(tag) = self.tag_by_url.get(&u) {
            return Some(tag.clone());
        }
        let clean = u
            .split('?')
            .next()
            .unwrap_or(&u)
            .split('#')
            .next()
            .unwrap_or(&u);
        let base = clean.trim_end_matches('/').rsplit('/').next().unwrap_or("");
        let (mut name, format) = if let Some(stem) = base.strip_suffix(".json") {
            (stem.to_string(), "source")
        } else if let Some(stem) = base.strip_suffix(".srs") {
            (stem.to_string(), "binary")
        } else {
            (base.to_string(), "binary")
        };
        if name.is_empty() || name == "." || name == "/" {
            name = "rule-set".to_string();
        }
        let mut tag = name.clone();
        let mut i = 2u32;
        while self.used_tags.contains(&tag) {
            tag = format!("{name}-{i}");
            i += 1;
        }
        self.used_tags.insert(tag.clone());
        self.tag_by_url.insert(u.clone(), tag.clone());
        self.rule_sets.push(remote_rule_set(&tag, format, &u));
        Some(tag)
    }

    fn add_rule(&mut self, rule: &Map<String, Value>) {
        let raw_rule_sets = get_str_list(rule, &["rule_set", "ruleSets"]);
        let mut rule_sets = Vec::new();
        let mut dns_rule_sets = Vec::new();
        for u in &raw_rule_sets {
            if let Some(tag) = self.rule_set(u) {
                if !tag.starts_with("geoip-") {
                    dns_rule_sets.push(tag.clone());
                }
                rule_sets.push(tag);
            }
        }

        let domains = get_str_list(rule, &["domain", "domains"]);
        let domain_suffixes = get_str_list(rule, &["domain_suffix", "domainSuffixes"]);
        let domain_keywords = get_str_list(rule, &["domain_keyword", "domainKeywords"]);
        let domain_regexes = get_str_list(rule, &["domain_regex", "domainRegexes"]);
        let ip_cidrs = prefixables(&get_str_list(rule, &["ip_cidr", "ipCidrs"]));
        let source_ip_cidrs =
            prefixables(&get_str_list(rule, &["source_ip_cidr", "sourceIpCidrs"]));
        let (ports, port_ranges) = split_ports(&get_str_list(rule, &["port_range", "portRanges"]));
        let (source_ports, source_port_ranges) =
            split_ports(&get_str_list(rule, &["source_port_range", "sourcePortRanges"]));
        let process_names = get_str_list(rule, &["process_name", "processNames"]);
        let process_paths = get_str_list(rule, &["process_path", "processPaths"]);
        let package_names = get_str_list(rule, &["package_name", "packageNames"]);
        let network = parse_network(rule.get("network"));
        let protocols: Vec<&'static str> = rule
            .get("protocol")
            .or_else(|| rule.get("protocols"))
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(parse_protocol).collect())
            .unwrap_or_default();

        // Drop rule whose only destination was a dropped rule-set
        if !raw_rule_sets.is_empty()
            && rule_sets.is_empty()
            && domains.is_empty()
            && domain_suffixes.is_empty()
            && domain_keywords.is_empty()
            && domain_regexes.is_empty()
            && ip_cidrs.is_empty()
        {
            return;
        }
        let has_cond = !domains.is_empty()
            || !domain_suffixes.is_empty()
            || !domain_keywords.is_empty()
            || !domain_regexes.is_empty()
            || !ip_cidrs.is_empty()
            || !source_ip_cidrs.is_empty()
            || !ports.is_empty()
            || !port_ranges.is_empty()
            || !source_ports.is_empty()
            || !source_port_ranges.is_empty()
            || !process_names.is_empty()
            || !process_paths.is_empty()
            || !package_names.is_empty()
            || !rule_sets.is_empty()
            || network.is_some()
            || !protocols.is_empty();
        if !has_cond {
            return;
        }

        let outbound = parse_outbound(rule.get("outbound"));
        let mut r = Map::new();
        if let Some(net) = network {
            r.insert("network".to_string(), json!([net]));
        }
        if !protocols.is_empty() {
            r.insert("protocol".to_string(), json!(protocols));
        }
        insert_vec_nonempty(&mut r, "domain", &domains);
        insert_vec_nonempty(&mut r, "domain_suffix", &domain_suffixes);
        insert_vec_nonempty(&mut r, "domain_keyword", &domain_keywords);
        insert_vec_nonempty(&mut r, "domain_regex", &domain_regexes);
        insert_vec_nonempty(&mut r, "source_ip_cidr", &source_ip_cidrs);
        insert_vec_nonempty(&mut r, "ip_cidr", &ip_cidrs);
        if !source_ports.is_empty() {
            r.insert("source_port".to_string(), json!(source_ports));
        }
        insert_vec_nonempty(&mut r, "source_port_range", &source_port_ranges);
        if !ports.is_empty() {
            r.insert("port".to_string(), json!(ports));
        }
        insert_vec_nonempty(&mut r, "port_range", &port_ranges);
        insert_vec_nonempty(&mut r, "process_name", &process_names);
        insert_vec_nonempty(&mut r, "process_path", &process_paths);
        insert_vec_nonempty(&mut r, "package_name", &package_names);
        insert_vec_nonempty(&mut r, "rule_set", &rule_sets);

        match outbound {
            RuleOutbound::Direct => {
                r.insert("action".to_string(), Value::String("route".to_string()));
                r.insert(
                    "outbound".to_string(),
                    Value::String(OUTBOUND_DIRECT_TAG.to_string()),
                );
            }
            RuleOutbound::DirectWithFragment => {
                r.insert("action".to_string(), Value::String("route".to_string()));
                r.insert(
                    "outbound".to_string(),
                    Value::String(OUTBOUND_DIRECT_FRAGMENT_TAG.to_string()),
                );
            }
            RuleOutbound::Block => {
                r.insert("action".to_string(), Value::String("reject".to_string()));
                r.insert("method".to_string(), Value::String("default".to_string()));
            }
            RuleOutbound::Proxy => {
                r.insert("action".to_string(), Value::String("route".to_string()));
                r.insert(
                    "outbound".to_string(),
                    Value::String(self.main_detour.clone()),
                );
            }
        }
        self.route_rules.push(Value::Object(r));

        // Corresponding DNS rule (only if rule matches on names/process/rule_set alone)
        if network.is_some()
            || !protocols.is_empty()
            || !ports.is_empty()
            || !port_ranges.is_empty()
            || !source_ports.is_empty()
            || !source_port_ranges.is_empty()
            || !ip_cidrs.is_empty()
            || !source_ip_cidrs.is_empty()
        {
            return;
        }
        if !rule_sets.is_empty() && dns_rule_sets.is_empty() {
            return;
        }
        if domains.is_empty()
            && domain_suffixes.is_empty()
            && domain_keywords.is_empty()
            && domain_regexes.is_empty()
            && process_names.is_empty()
            && process_paths.is_empty()
            && package_names.is_empty()
            && dns_rule_sets.is_empty()
        {
            return;
        }
        let mut dr = Map::new();
        insert_vec_nonempty(&mut dr, "domain", &domains);
        insert_vec_nonempty(&mut dr, "domain_suffix", &domain_suffixes);
        insert_vec_nonempty(&mut dr, "domain_keyword", &domain_keywords);
        insert_vec_nonempty(&mut dr, "domain_regex", &domain_regexes);
        insert_vec_nonempty(&mut dr, "process_name", &process_names);
        insert_vec_nonempty(&mut dr, "process_path", &process_paths);
        insert_vec_nonempty(&mut dr, "package_name", &package_names);
        insert_vec_nonempty(&mut dr, "rule_set", &dns_rule_sets);

        match outbound {
            RuleOutbound::Direct | RuleOutbound::DirectWithFragment => {
                dr.insert("action".to_string(), Value::String("route".to_string()));
                dr.insert(
                    "server".to_string(),
                    Value::String(DNS_MULTI_DIRECT_TAG.to_string()),
                );
                insert_str_nonempty(&mut dr, "strategy", self.strategy.as_singbox_str());
                dr.insert("rewrite_ttl".to_string(), Value::from(DEFAULT_DNS_TTL));
            }
            RuleOutbound::Block => {
                dr.insert("action".to_string(), Value::String("predefined".to_string()));
                dr.insert("rcode".to_string(), Value::String("REFUSED".to_string()));
            }
            RuleOutbound::Proxy => {
                if self.fake_dns {
                    return;
                }
                dr.insert("action".to_string(), Value::String("route".to_string()));
                dr.insert(
                    "server".to_string(),
                    Value::String(DNS_MULTI_REMOTE_TAG.to_string()),
                );
            }
        }
        self.dns_rules.push(Value::Object(dr));
    }
}

fn insert_vec_nonempty(map: &mut Map<String, Value>, key: &str, items: &[String]) {
    if !items.is_empty() {
        map.insert(key.to_string(), json!(items));
    }
}

fn remote_rule_set(tag: &str, format: &str, url: &str) -> Value {
    json!({
        "type": "remote",
        "tag": tag,
        "format": format,
        "url": url,
        "download_detour": OUTBOUND_SELECT_TAG,
        "update_interval": format_go_duration_secs(RULE_SET_UPDATE_INTERVAL_SECS)
    })
}

fn reject_dns_rule(rule_sets: &[&str]) -> Value {
    json!({
        "rule_set": rule_sets,
        "action": "predefined",
        "rcode": "REFUSED"
    })
}

/// Builds `route` object and populates `dns.rules`. Mirrors `setRoutingOptions` in `v2/config/builder.go`.
pub fn build_routing_and_dns_rules(
    hopt: &HiddifyOptions,
    ctx: &BuildContext,
    main_detour: &str,
    dns: &mut Value,
) -> Value {
    let mut dns_rules = build_force_direct_dns_rules(hopt);
    let mut route_rules: Vec<Value> = Vec::new();
    let mut rule_sets: Vec<Value> = Vec::new();

    let use_app_rules = hopt
        .route_rule
        .as_ref()
        .is_some_and(|v| !v.is_null() && v.is_object());

    if hopt.bypass_lan && !use_app_rules {
        route_rules.push(json!({
            "ip_version": 6,
            "ip_is_private": true,
            "action": "route",
            "outbound": OUTBOUND_DIRECT_TAG
        }));
    }

    let mut ipv6_reject = Map::new();
    ipv6_reject.insert("ip_version".to_string(), Value::from(6));
    let unavail_via = ipv6_by_outbound(hopt.ipv6_mode, main_detour);
    insert_str_nonempty(&mut ipv6_reject, "ipv6_unavailable_via", &unavail_via);
    ipv6_reject.insert("action".to_string(), Value::String("reject".to_string()));
    ipv6_reject.insert("method".to_string(), Value::String("default".to_string()));
    route_rules.push(Value::Object(ipv6_reject));

    route_rules.push(json!({ "action": "sniff" }));
    route_rules.push(json!({
        "protocol": ["dns"],
        "action": "hijack-dns"
    }));
    // Upstream Go `v2/config/builder.go:774`: `resolve` runs right after `sniff` + `hijack-dns`,
    // and only when user/region rules from `user_rules_at` onward route by destination IP.
    let resolve_at = route_rules.len();
    route_rules.push(json!({
        "ip_cidr": ["10.10.34.0/24", "2001:4188:2:600:10:10:34:0/120"],
        "action": "route",
        "outbound": main_detour
    }));
    let user_rules_at = route_rules.len();

    let mut app_rules = AppRouteRulesBuilder::new(hopt, main_detour);
    if use_app_rules {
        if let Some(rules_arr) = hopt
            .route_rule
            .as_ref()
            .and_then(|v| v.get("rules"))
            .and_then(Value::as_array)
        {
            let mut sorted: Vec<&Map<String, Value>> =
                rules_arr.iter().filter_map(Value::as_object).collect();
            sorted.sort_by_key(|r| get_u32(r, &["list_order", "listOrder"]));
            for rule in sorted {
                if get_bool(rule, "enabled") {
                    app_rules.add_rule(rule);
                }
            }
        }
        route_rules.extend(app_rules.route_rules);
    }

    if !use_app_rules && hopt.bypass_lan {
        route_rules.push(json!({
            "ip_is_private": true,
            "action": "route",
            "outbound": OUTBOUND_DIRECT_TAG
        }));
    }

    if use_app_rules {
        strip_blocked_domains_from_force_direct_dns(&mut dns_rules, &app_rules.dns_rules);
        dns_rules.extend(app_rules.dns_rules);
        rule_sets.extend(app_rules.rule_sets);
    }

    if !use_app_rules && hopt.block_ads {
        for (tag, url) in [
            (
                "geosite-ads",
                "https://raw.githubusercontent.com/hiddify/hiddify-geo/rule-set/block/geosite-category-ads-all.srs",
            ),
            (
                "geosite-malware",
                "https://raw.githubusercontent.com/hiddify/hiddify-geo/rule-set/block/geosite-malware.srs",
            ),
            (
                "geosite-phishing",
                "https://raw.githubusercontent.com/hiddify/hiddify-geo/rule-set/block/geosite-phishing.srs",
            ),
            (
                "geosite-cryptominers",
                "https://raw.githubusercontent.com/hiddify/hiddify-geo/rule-set/block/geosite-cryptominers.srs",
            ),
            (
                "geoip-phishing",
                "https://raw.githubusercontent.com/hiddify/hiddify-geo/rule-set/block/geoip-phishing.srs",
            ),
            (
                "geoip-malware",
                "https://raw.githubusercontent.com/hiddify/hiddify-geo/rule-set/block/geoip-malware.srs",
            ),
        ] {
            rule_sets.push(remote_rule_set(tag, "binary", url));
        }
        route_rules.push(json!({
            "rule_set": [
                "geosite-ads",
                "geosite-malware",
                "geosite-phishing",
                "geosite-cryptominers",
                "geoip-malware",
                "geoip-phishing"
            ],
            "action": "reject",
            "method": "default"
        }));
        dns_rules.push(reject_dns_rule(&[
            "geosite-ads",
            "geosite-malware",
            "geosite-phishing",
            "geosite-cryptominers",
        ]));
    }

    if !use_app_rules && hopt.region != "other" {
        let direct_client_strat =
            client_dns_strategy(hopt.direct_dns_domain_strategy, hopt.ipv6_mode);
        let direct_ipv6_via = ipv6_by_outbound(hopt.ipv6_mode, OUTBOUND_DIRECT_TAG);
        let region_suffix = format!(".{}", hopt.region);
        let geosite_tag = format!("geosite-{}", hopt.region);
        let geoip_tag = format!("geoip-{}", hopt.region);

        let mut d1 = Map::new();
        d1.insert("domain_suffix".to_string(), json!([region_suffix]));
        d1.insert("action".to_string(), Value::String("route".to_string()));
        d1.insert(
            "server".to_string(),
            Value::String(DNS_MULTI_DIRECT_TAG.to_string()),
        );
        insert_str_nonempty(&mut d1, "strategy", direct_client_strat.as_singbox_str());
        d1.insert("rewrite_ttl".to_string(), Value::from(DEFAULT_DNS_TTL));
        insert_str_nonempty(&mut d1, "ipv6_by_outbound", &direct_ipv6_via);
        dns_rules.push(Value::Object(d1));

        route_rules.push(json!({
            "domain_suffix": [region_suffix],
            "action": "route",
            "outbound": OUTBOUND_DIRECT_TAG
        }));

        let mut d2 = Map::new();
        d2.insert("rule_set".to_string(), json!([geosite_tag]));
        d2.insert("action".to_string(), Value::String("route".to_string()));
        d2.insert(
            "server".to_string(),
            Value::String(DNS_MULTI_DIRECT_TAG.to_string()),
        );
        insert_str_nonempty(&mut d2, "strategy", direct_client_strat.as_singbox_str());
        d2.insert("rewrite_ttl".to_string(), Value::from(DEFAULT_DNS_TTL));
        insert_str_nonempty(&mut d2, "ipv6_by_outbound", &direct_ipv6_via);
        dns_rules.push(Value::Object(d2));

        rule_sets.push(remote_rule_set(
            &geoip_tag,
            "binary",
            &format!(
                "https://raw.githubusercontent.com/hiddify/hiddify-geo/rule-set/country/geoip-{}.srs",
                hopt.region
            ),
        ));
        rule_sets.push(remote_rule_set(
            &geosite_tag,
            "binary",
            &format!(
                "https://raw.githubusercontent.com/hiddify/hiddify-geo/rule-set/country/geosite-{}.srs",
                hopt.region
            ),
        ));
        route_rules.push(json!({
            "rule_set": [geoip_tag, geosite_tag],
            "action": "route",
            "outbound": OUTBOUND_DIRECT_TAG
        }));
    }

    if hopt.block_quic {
        route_rules.push(json!({
            "protocol": ["quic"],
            "action": "reject",
            "method": "default",
            "no_drop": true
        }));
    }

    // Add conditional `resolve` rule when `resolve_destination` is enabled (default true),
    // Fake DNS is off, and at least one route rule from `user_rules_at` onward OR an enabled
    // global blocklist entry matches by IP (`v2/config/resolve_destination.go` `04da6120`).
    if hopt.resolve_destination && !hopt.enable_fake_dns {
        let blocklist_has_ip = hopt.blocklist.as_ref().is_some_and(blocklist_has_enabled_ip);
        let needs_ip_resolve =
            blocklist_has_ip || route_rules[user_rules_at..].iter().any(rule_routes_by_ip);
        if needs_ip_resolve {
            let resolve_strat = client_dns_strategy(DomainStrategy::AsIs, hopt.ipv6_mode);
            let mut resolve_rule = Map::new();
            resolve_rule.insert("action".to_string(), Value::String("resolve".to_string()));
            insert_str_nonempty(&mut resolve_rule, "strategy", resolve_strat.as_singbox_str());
            route_rules.insert(resolve_at, Value::Object(resolve_rule));
        }
    }

    let remote_client_strat = client_dns_strategy(hopt.remote_dns_domain_strategy, hopt.ipv6_mode);
    let main_ipv6_via = ipv6_by_outbound(hopt.ipv6_mode, main_detour);

    if hopt.enable_fake_dns {
        let mut fake = Map::new();
        fake.insert("action".to_string(), Value::String("route".to_string()));
        fake.insert(
            "server".to_string(),
            Value::String(DNS_FAKE_TAG.to_string()),
        );
        insert_str_nonempty(&mut fake, "strategy", remote_client_strat.as_singbox_str());
        fake.insert("disable_cache".to_string(), Value::Bool(true));
        fake.insert("rewrite_ttl".to_string(), Value::from(DEFAULT_DNS_TTL));
        fake.insert("bypass_if_failed".to_string(), Value::Bool(true));
        insert_str_nonempty(&mut fake, "ipv6_by_outbound", &main_ipv6_via);
        dns_rules.push(Value::Object(fake));
    }

    let mut final_dns = Map::new();
    final_dns.insert("action".to_string(), Value::String("route".to_string()));
    final_dns.insert(
        "server".to_string(),
        Value::String(DNS_MULTI_REMOTE_TAG.to_string()),
    );
    insert_str_nonempty(
        &mut final_dns,
        "strategy",
        remote_client_strat.as_singbox_str(),
    );
    final_dns.insert("rewrite_ttl".to_string(), Value::from(DEFAULT_DNS_TTL));
    insert_str_nonempty(&mut final_dns, "ipv6_by_outbound", &main_ipv6_via);
    dns_rules.push(Value::Object(final_dns));

    if let Some(dns_obj) = dns.as_object_mut() {
        dns_obj.insert("rules".to_string(), Value::Array(dns_rules));
    }

    let default_resolver_strat = dns_strategy(hopt.direct_dns_domain_strategy, hopt.ipv6_mode);
    let mut default_resolver = Map::new();
    default_resolver.insert(
        "server".to_string(),
        Value::String(DNS_MULTI_DIRECT_TAG.to_string()),
    );
    insert_str_nonempty(
        &mut default_resolver,
        "strategy",
        default_resolver_strat.as_singbox_str(),
    );

    let mut route = Map::new();
    route.insert("rules".to_string(), Value::Array(route_rules));
    if !rule_sets.is_empty() {
        route.insert("rule_set".to_string(), Value::Array(rule_sets));
    }
    route.insert("final".to_string(), Value::String(main_detour.to_string()));
    insert_bool_true(
        &mut route,
        "auto_detect_interface",
        (!ctx.is_android() && !ctx.is_ios()) && (hopt.enable_tun || hopt.enable_tun_service),
    );
    route.insert(
        "default_domain_resolver".to_string(),
        Value::Object(default_resolver),
    );
    insert_bool_true(&mut route, "ipv6_fallback", ipv6_for_clients(hopt.ipv6_mode));
    if let Some(bl) = hopt.blocklist.as_ref().filter(|v| v.is_object()) {
        route.insert("blocklist".to_string(), bl.clone());
    }

    Value::Object(route)
}

fn blocklist_has_enabled_ip(bl: &Value) -> bool {
    let Some(entries) = bl.get("entries").and_then(Value::as_array) else {
        return false;
    };
    entries.iter().any(|entry| {
        let Some(obj) = entry.as_object() else {
            return false;
        };
        let enabled = obj.get("enabled").and_then(Value::as_bool).unwrap_or(true);
        if !enabled {
            return false;
        }
        matches!(
            obj.get("kind").and_then(Value::as_str).map(|s| s.to_ascii_lowercase()).as_deref(),
            Some("ip" | "cidr")
        )
    })
}

fn rule_routes_by_ip(rule: &Value) -> bool {
    let Some(obj) = rule.as_object() else {
        return false;
    };
    if obj.get("type").and_then(Value::as_str) == Some("logical") {
        return obj
            .get("rules")
            .and_then(Value::as_array)
            .is_some_and(|arr| arr.iter().any(rule_routes_by_ip));
    }
    if obj.get("ip_is_private").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    for key in ["ip_cidr", "geoip"] {
        if obj
            .get(key)
            .is_some_and(|v| match v {
                Value::Array(a) => !a.is_empty(),
                Value::String(s) => !s.is_empty(),
                _ => false,
            })
        {
            return true;
        }
    }
    if obj
        .get("rule_set_ip_cidr_match_source")
        .and_then(Value::as_bool)
        == Some(true)
    {
        return false;
    }
    if let Some(rs) = obj.get("rule_set") {
        match rs {
            Value::String(s) => return s.starts_with("geoip-"),
            Value::Array(a) => {
                return a
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|s| s.starts_with("geoip-"));
            }
            _ => {}
        }
    }
    false
}

/// Removes any domain explicitly targeted by a user `Block` (`predefined: REFUSED`) DNS rule
/// from the built-in `force_direct_dns_rules` so explicit user domain blocks also take effect
/// at the DNS layer (e.g. when blocking `google.com`).
fn strip_blocked_domains_from_force_direct_dns(
    force_direct_rules: &mut Vec<Value>,
    app_dns_rules: &[Value],
) {
    let mut blocked_exact: HashSet<String> = HashSet::new();
    let mut blocked_suffixes: Vec<String> = Vec::new();
    for rule in app_dns_rules {
        let Some(obj) = rule.as_object() else {
            continue;
        };
        if obj.get("action").and_then(Value::as_str) != Some("predefined") {
            continue;
        }
        if let Some(arr) = obj.get("domain").and_then(Value::as_array) {
            for d in arr.iter().filter_map(Value::as_str) {
                let norm = d.trim().trim_end_matches('.').to_ascii_lowercase();
                if !norm.is_empty() {
                    blocked_exact.insert(norm);
                }
            }
        }
        if let Some(arr) = obj.get("domain_suffix").and_then(Value::as_array) {
            for s in arr.iter().filter_map(Value::as_str) {
                let norm = s.trim().trim_end_matches('.').to_ascii_lowercase();
                if !norm.is_empty() {
                    blocked_suffixes.push(norm);
                }
            }
        }
    }
    if blocked_exact.is_empty() && blocked_suffixes.is_empty() {
        return;
    }

    let is_blocked = |host: &str| -> bool {
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if blocked_exact.contains(&h) {
            return true;
        }
        blocked_suffixes.iter().any(|suf| {
            if let Some(sub) = suf.strip_prefix('.') {
                !sub.is_empty() && h.ends_with(suf)
            } else {
                h == *suf || h.ends_with(&format!(".{suf}"))
            }
        })
    };

    force_direct_rules.retain_mut(|rule| {
        let Some(obj) = rule.as_object_mut() else {
            return true;
        };
        let Some(arr) = obj.get_mut("domain").and_then(Value::as_array_mut) else {
            return true;
        };
        arr.retain(|v| !v.as_str().is_some_and(is_blocked));
        !arr.is_empty()
    });
}
