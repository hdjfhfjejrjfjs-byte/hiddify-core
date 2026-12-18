//! DNS server, sequential DNS group, force-direct DNS rules, and IPv6-only resolver rewriting.
//!
//! Mirrors `v2/config/dns.go` and `v2/config/ipv6_only.go` (`useIPv6Resolvers`).

use crate::builder::options::{
    dial_detour, dns_strategy, format_go_duration_ms, format_go_duration_secs, insert_bool_true,
    insert_str_nonempty, insert_u64_nonzero, BuildContext, HiddifyOptions,
    CHAIN_STATUS_EXTRA_SECURITY, DEFAULT_DNS_TTL, DNS_DIRECT_TAG, DNS_FAKE_TAG, DNS_LOCAL_TAG,
    DNS_MULTI_DIRECT_TAG, DNS_MULTI_REMOTE_TAG, DNS_REMOTE_NO_WARP_TAG, DNS_REMOTE_TAG,
    DNS_REMOTE_TAG_FALLBACK, DNS_REMOTE_VIA_PROFILE_TAG, DNS_STATIC_TAG, DNS_TRICKS_DIRECT_TAG,
    FAKE_IP_RANGES, OUTBOUND_DIRECT_FRAGMENT_TAG, OUTBOUND_SELECT_TAG, OUTBOUND_WARP_CONFIG_DETOUR,
};
use crate::builder::route::prefixables;
use crate::builder::tailnet::tailnet_dns_server;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use url::Url;

pub const REMOTE_VIA_PROFILE_SERVERS: &[(&str, &str)] = &[
    ("google", "https://8.8.8.8/dns-query"),
    ("rethinkdns", "https://sky.rethinkdns.com/dns-query"),
    ("cloudflare", "https://1.1.1.1/dns-query"),
];

const DNS_GROUP_IGNORE_RANGES: &[&str] = &["10.10.34.0/24", "2001:4188:2:600:10:10:34:0/120"];

const RESOLVER_IPV6: &[(&str, &str)] = &[
    ("8.8.8.8", "2001:4860:4860::8888"),
    ("8.8.4.4", "2001:4860:4860::8844"),
    ("1.1.1.1", "2606:4700:4700::1111"),
    ("1.0.0.1", "2606:4700:4700::1001"),
    ("9.9.9.9", "2620:fe::fe"),
    ("149.112.112.112", "2620:fe::9"),
    ("94.140.14.14", "2a10:50c0::ad1:ff"),
    ("94.140.15.15", "2a10:50c0::ad2:ff"),
];

fn is_non_global_dns_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_private()
                    || v4.is_loopback()
                    || v4.is_link_local()
                    || v4.is_unspecified();
            }
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            is_ula || is_link_local || v6.is_loopback() || v6.is_unspecified()
        }
    }
}

/// Routes connections to every remote DNS server through `detour` ahead of user routing rules.
/// Mirrors `remoteDNSRouteRule` in `v2/config/dns.go`.
pub fn remote_dns_route_rule(opt: &HiddifyOptions, detour: &str) -> Option<Value> {
    let mut addresses = dns_group_addresses(&opt.remote_dns_address);
    for &(_, addr) in REMOTE_VIA_PROFILE_SERVERS {
        addresses.push(addr.to_string());
    }
    let mut ips: Vec<String> = Vec::new();
    let mut domains: Vec<String> = Vec::new();
    for address in addresses {
        let Ok(u) = Url::parse(&address) else {
            continue;
        };
        let Some(raw_host) = u.host_str() else {
            continue;
        };
        let host = raw_host.trim_matches(|c| c == '[' || c == ']');
        if host.is_empty() {
            continue;
        }
        let Ok(parsed_ip) = host.parse::<IpAddr>() else {
            let h = host.to_string();
            if !domains.contains(&h) {
                domains.push(h);
            }
            continue;
        };
        let ip = match parsed_ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(parsed_ip),
            v4 => v4,
        };
        if is_non_global_dns_ip(ip) {
            continue;
        }
        let ip_str = ip.to_string();
        let v6_pair = RESOLVER_IPV6
            .iter()
            .find(|&&(v4, _)| v4 == ip_str)
            .map(|&(_, v6)| v6);
        if !ips.contains(&ip_str) {
            ips.push(ip_str);
        }
        if let Some(v6) = v6_pair {
            let v6_s = v6.to_string();
            if !ips.contains(&v6_s) {
                ips.push(v6_s);
            }
        }
    }
    if ips.is_empty() && domains.is_empty() {
        return None;
    }
    let mut rule = Map::new();
    let cidrs = prefixables(&ips);
    if !cidrs.is_empty() {
        rule.insert("ip_cidr".to_string(), json!(cidrs));
    }
    if !domains.is_empty() {
        rule.insert("domain".to_string(), json!(domains));
    }
    rule.insert("action".to_string(), Value::String("route".to_string()));
    rule.insert("outbound".to_string(), Value::String(detour.to_string()));
    Some(Value::Object(rule))
}

pub fn get_dns_address(d: &str) -> String {
    if d == "local" {
        return d.to_string();
    }
    if !d.contains("://") {
        return format!("udp://{d}");
    }
    d.to_string()
}

/// Mirrors Go's `getHostnameIfNotIP` in `v2/config/builder.go`.
pub fn get_hostname_if_not_ip(inp: &str) -> Option<String> {
    if inp.is_empty() {
        return None;
    }
    let trimmed = inp.trim_matches(|c| c == '[' || c == ']');
    if trimmed.parse::<IpAddr>().is_ok() {
        return None;
    }
    let candidate = if inp.contains("://") {
        inp.to_string()
    } else {
        format!("http://{inp}")
    };
    match Url::parse(&candidate) {
        Ok(u) => {
            let host = u.host_str().unwrap_or("");
            let host_with_port = match u.port() {
                Some(p) => format!("{host}:{p}"),
                None => host.to_string(),
            };
            let bare = host_with_port.trim_matches(|c| c == '[' || c == ']');
            if bare.parse::<IpAddr>().is_err() && !host_with_port.is_empty() {
                Some(host_with_port)
            } else {
                None
            }
        }
        Err(_) => Some(inp.to_string()),
    }
}

fn supports_ip_doh(host: &str) -> bool {
    matches!(
        host,
        "1.1.1.1"
            | "1.0.0.1"
            | "8.8.8.8"
            | "8.8.4.4"
            | "9.9.9.9"
            | "149.112.112.112"
            | "223.5.5.5"
            | "223.6.6.6"
    )
}

/// Mirrors `dnsGroupAddresses` in `v2/config/dns.go`, augmented with RFC 8484 DoH (port 443)
/// fallbacks for well-known IP resolvers so proxies that drop outbound port 53/853 still resolve DNS.
pub fn dns_group_addresses(selected: &str) -> Vec<String> {
    let selected_norm = if selected != "local" && selected != "fakeip" {
        get_dns_address(selected)
    } else {
        selected.to_string()
    };
    let mut host = String::new();
    if let Ok(u) = Url::parse(&selected_norm) {
        if matches!(
            u.scheme(),
            "udp" | "tcp" | "tls" | "https" | "h3" | "quic"
        ) {
            if let Some(h) = u.host_str() {
                host = h.trim_matches(|c| c == '[' || c == ']').to_string();
            }
        }
    }
    if host.contains(':') {
        host = format!("[{host}]");
    }
    let fallback = if host == "8.8.8.8" {
        "1.1.1.1"
    } else {
        "8.8.8.8"
    };

    let mut candidates = vec![selected_norm];
    if !host.is_empty() {
        if supports_ip_doh(&host) {
            candidates.push(format!("https://{host}/dns-query"));
        }
        candidates.push(format!("udp://{host}"));
        candidates.push(format!("tcp://{host}"));
        candidates.push(format!("tls://{host}"));
    }
    candidates.push(format!("https://{fallback}/dns-query"));
    candidates.push(format!("udp://{fallback}"));
    candidates.push(format!("tcp://{fallback}"));
    candidates.push(format!("tls://{fallback}"));

    let mut addresses = Vec::with_capacity(candidates.len());
    for c in candidates {
        if !addresses.contains(&c) {
            addresses.push(c);
        }
    }
    addresses
}

/// Mirrors `tcpFirstOrder` in `v2/config/dns.go`.
pub fn tcp_first_order(addresses: &[String]) -> Vec<String> {
    let rank = |addr: &str| -> u8 {
        if addr.starts_with("udp://") || addr.starts_with("h3://") || addr.starts_with("quic://") {
            1
        } else if addr.starts_with("tls://") {
            2
        } else {
            0
        }
    };
    let mut out = addresses.to_vec();
    out.sort_by_key(|a| rank(a));
    out
}

/// Parses `host` or `host:port` (including bracketed IPv6 `[::1]` / `[::1]:53` and bare IPv6),
/// matching `M.ParseSocksaddr` for valid DNS server addresses.
fn parse_socksaddr(host_port: &str) -> Option<(String, u16)> {
    let s = host_port.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &rest[..close];
        let after = &rest[close + 1..];
        let port = if after.is_empty() {
            0
        } else if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else {
            return None;
        };
        if host.is_empty() {
            return None;
        }
        return Some((host.to_string(), port));
    }
    // Check if it's a bare IPv6 address (contains multiple colons)
    if s.matches(':').count() > 1 {
        if s.parse::<IpAddr>().is_ok() {
            return Some((s.to_string(), 0));
        }
        return None;
    }
    if let Some((host, port_str)) = s.rsplit_once(':') {
        if host.is_empty() {
            return None;
        }
        let port = port_str.parse::<u16>().ok()?;
        return Some((host.to_string(), port));
    }
    Some((s.to_string(), 0))
}

fn url_host_port(u: &Url) -> Option<String> {
    let host = u.host_str()?;
    Some(match u.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    })
}

fn insert_dialer_fields(map: &mut Map<String, Value>, detour: &str, domain_resolver: &str) {
    insert_str_nonempty(map, "detour", dial_detour(detour));
    if !domain_resolver.is_empty() {
        map.insert(
            "domain_resolver".to_string(),
            json!({
                "server": domain_resolver,
                "strategy": "prefer_ipv4"
            }),
        );
    }
}

/// Mirrors `getDNSServerOptions` in `v2/config/dns.go`.
pub fn get_dns_server_options(
    tag: &str,
    dnsurl: &str,
    domain_resolver: &str,
    detour: &str,
) -> Result<Value, String> {
    let parsed_url = Url::parse(dnsurl).ok();
    let server_type = if let Some(u) = parsed_url.as_ref().filter(|u| !u.scheme().is_empty()) {
        u.scheme().to_string()
    } else {
        match dnsurl {
            "local" | "fakeip" => dnsurl.to_string(),
            _ => "udp".to_string(),
        }
    };
    let effective_resolver = if get_hostname_if_not_ip(dnsurl).is_none() {
        ""
    } else {
        domain_resolver
    };

    let mut obj = Map::new();
    obj.insert("type".to_string(), Value::String(server_type.clone()));
    obj.insert("tag".to_string(), Value::String(tag.to_string()));

    match server_type.as_str() {
        "local" => {
            insert_dialer_fields(&mut obj, detour, effective_resolver);
            obj.insert("prefer_go".to_string(), Value::Bool(true));
        }
        "udp" => {
            insert_dialer_fields(&mut obj, detour, effective_resolver);
            let host_str = match parsed_url.as_ref().filter(|u| !u.scheme().is_empty()) {
                Some(u) => url_host_port(u).unwrap_or_default(),
                None => dnsurl.to_string(),
            };
            let (server, port) =
                parse_socksaddr(&host_str).ok_or_else(|| "invalid server address".to_string())?;
            obj.insert("server".to_string(), Value::String(server));
            if port != 0 && port != 53 {
                insert_u64_nonzero(&mut obj, "server_port", port as u64);
            }
            obj.insert(
                "connect_timeout".to_string(),
                Value::String(format_go_duration_secs(5)),
            );
            obj.insert("disable_tcp_keep_alive".to_string(), Value::Bool(true));
        }
        "tcp" => {
            insert_dialer_fields(&mut obj, detour, effective_resolver);
            let u = parsed_url
                .as_ref()
                .ok_or_else(|| "invalid server address".to_string())?;
            let host_str = url_host_port(u).ok_or_else(|| "invalid server address".to_string())?;
            let (server, port) =
                parse_socksaddr(&host_str).ok_or_else(|| "invalid server address".to_string())?;
            obj.insert("server".to_string(), Value::String(server));
            if port != 0 && port != 53 {
                insert_u64_nonzero(&mut obj, "server_port", port as u64);
            }
        }
        "tls" | "quic" => {
            insert_dialer_fields(&mut obj, detour, effective_resolver);
            let u = parsed_url
                .as_ref()
                .ok_or_else(|| "invalid server address".to_string())?;
            let host_str = url_host_port(u).ok_or_else(|| "invalid server address".to_string())?;
            let (server, port) =
                parse_socksaddr(&host_str).ok_or_else(|| "invalid server address".to_string())?;
            obj.insert("server".to_string(), Value::String(server));
            if port != 0 && port != 853 {
                insert_u64_nonzero(&mut obj, "server_port", port as u64);
            }
        }
        "https" | "h3" => {
            insert_dialer_fields(&mut obj, detour, effective_resolver);
            let u = parsed_url
                .as_ref()
                .ok_or_else(|| "invalid server address".to_string())?;
            let host_str = url_host_port(u).ok_or_else(|| "invalid server address".to_string())?;
            let (server, port) =
                parse_socksaddr(&host_str).ok_or_else(|| "invalid server address".to_string())?;
            obj.insert("server".to_string(), Value::String(server));
            if port != 0 && port != 443 {
                insert_u64_nonzero(&mut obj, "server_port", port as u64);
            }
            if u.path() != "/dns-query" {
                insert_str_nonempty(&mut obj, "path", u.path());
            }
            let mut tls = Map::new();
            tls.insert("enabled".to_string(), Value::Bool(true));
            if let Some(idx) = dnsurl.rfind("#fragment=") {
                tls.insert("fragment".to_string(), Value::String("record".to_string()));
                let data = &dnsurl[idx + "#fragment=".len()..];
                if let Ok(delay) = data.parse::<i64>() {
                    if delay >= 0 {
                        tls.insert(
                            "fragment_fallback_delay".to_string(),
                            Value::String(format_go_duration_ms(delay)),
                        );
                    }
                }
            }
            obj.insert("tls".to_string(), Value::Object(tls));
        }
        "dhcp" => {
            let u = parsed_url
                .as_ref()
                .ok_or_else(|| "invalid server address".to_string())?;
            if let Some(h) = u.host_str() {
                if !h.is_empty() && h != "auto" {
                    obj.insert("interface".to_string(), Value::String(h.to_string()));
                }
            }
        }
        "fakeip" => {}
        other => return Err(format!("unsupported DNS server scheme: {other}")),
    }

    Ok(Value::Object(obj))
}

fn get_dns_group_options<'a>(
    tag: &str,
    selected_tag: &str,
    selected_address: &str,
    domain_resolver: &str,
    tcp_first: bool,
    detour_fn: impl Fn(&str) -> &'a str,
) -> Result<(Value, Vec<Value>), String> {
    let addresses = dns_group_addresses(selected_address);
    let ordered = if tcp_first {
        tcp_first_order(&addresses)
    } else {
        addresses.clone()
    };
    let mut members = Vec::with_capacity(ordered.len());
    let mut servers = Vec::new();
    for addr in &ordered {
        if addr == &addresses[0] {
            members.push(selected_tag.to_string());
            continue;
        }
        let member_tag = format!("{tag}-{}", servers.len() + 1);
        let server = get_dns_server_options(&member_tag, addr, domain_resolver, detour_fn(addr))
            .map_err(|e| format!("dns group {tag}: {addr}: {e}"))?;
        members.push(member_tag);
        servers.push(server);
    }
    let group = json!({
        "type": "group",
        "tag": tag,
        "servers": members,
        "mode": "fastest",
        "ignore_ranges": DNS_GROUP_IGNORE_RANGES
    });
    Ok((group, servers))
}

fn get_static_dns_server_options(
    tag: &str,
    static_ips: &BTreeMap<String, Vec<String>>,
) -> Result<Value, String> {
    let mut predefined = Map::new();
    for (domain, ips) in static_ips {
        let mut parsed = Vec::with_capacity(ips.len());
        for ip in ips {
            let addr: IpAddr = ip
                .parse()
                .map_err(|e| format!("invalid static IP {ip}: {e}"))?;
            parsed.push(Value::String(addr.to_string()));
        }
        predefined.insert(domain.clone(), Value::Array(parsed));
    }
    let mut obj = Map::new();
    obj.insert("type".to_string(), Value::String("hosts".to_string()));
    obj.insert("tag".to_string(), Value::String(tag.to_string()));
    obj.insert("predefined".to_string(), Value::Object(predefined));
    Ok(Value::Object(obj))
}

/// Mirrors `setDns` in `v2/config/dns.go`.
pub fn build_dns(
    opt: &HiddifyOptions,
    ctx: &BuildContext,
    static_ips: &BTreeMap<String, Vec<String>>,
    main_detour: &str,
) -> Result<Value, String> {
    build_dns_with_tailnet(opt, ctx, static_ips, main_detour, None)
}

/// Variant of [`build_dns`] that appends a Tailscale MagicDNS server when `tailnet_tag` is set.
pub fn build_dns_with_tailnet(
    opt: &HiddifyOptions,
    ctx: &BuildContext,
    static_ips: &BTreeMap<String, Vec<String>>,
    main_detour: &str,
    tailnet_tag: Option<&str>,
) -> Result<Value, String> {
    let remote_addr = get_dns_address(&opt.remote_dns_address);
    let fallback_addr = if remote_addr == "https://8.8.8.8/dns-query" {
        "https://1.0.0.1/dns-query"
    } else {
        "https://8.8.8.8/dns-query"
    };

    let remote_dns =
        get_dns_server_options(DNS_REMOTE_TAG, &remote_addr, DNS_DIRECT_TAG, main_detour)?;
    let remote_dns_fallback = get_dns_server_options(
        DNS_REMOTE_TAG_FALLBACK,
        fallback_addr,
        DNS_DIRECT_TAG,
        main_detour,
    )?;
    let remote_no_warp_dns = get_dns_server_options(
        DNS_REMOTE_NO_WARP_TAG,
        &opt.remote_dns_address,
        DNS_DIRECT_TAG,
        OUTBOUND_WARP_CONFIG_DETOUR,
    )?;

    let direct_detour = if opt.direct_dns_address.starts_with("udp://")
        || !opt.direct_dns_address.contains("://")
    {
        ""
    } else {
        OUTBOUND_DIRECT_FRAGMENT_TAG
    };
    let direct_dns = get_dns_server_options(
        DNS_DIRECT_TAG,
        &opt.direct_dns_address,
        DNS_LOCAL_TAG,
        direct_detour,
    )?;
    let trick_dns = get_dns_server_options(
        DNS_TRICKS_DIRECT_TAG,
        "https://dns.cloudflare.com/dns-query#fragment=300",
        DNS_DIRECT_TAG,
        OUTBOUND_DIRECT_FRAGMENT_TAG,
    )?;
    let local_dns = get_dns_server_options(DNS_LOCAL_TAG, "local", "", "")?;
    let static_dns = get_static_dns_server_options(DNS_STATIC_TAG, static_ips)?;

    let (mut remote_group, mut remote_members) = get_dns_group_options(
        DNS_MULTI_REMOTE_TAG,
        DNS_REMOTE_TAG,
        &remote_addr,
        DNS_DIRECT_TAG,
        true,
        |_| main_detour,
    )?;

    if opt.chain_status == CHAIN_STATUS_EXTRA_SECURITY {
        for &(name, addr) in REMOTE_VIA_PROFILE_SERVERS {
            let ftag = format!("{DNS_REMOTE_VIA_PROFILE_TAG}-{name}");
            let srv = get_dns_server_options(&ftag, addr, DNS_DIRECT_TAG, OUTBOUND_SELECT_TAG)?;
            remote_members.push(srv);
            if let Some(srvs) = remote_group
                .get_mut("servers")
                .and_then(Value::as_array_mut)
            {
                srvs.push(Value::String(ftag));
            }
        }
    }

    let (direct_group, direct_members) = get_dns_group_options(
        DNS_MULTI_DIRECT_TAG,
        DNS_DIRECT_TAG,
        &opt.direct_dns_address,
        DNS_LOCAL_TAG,
        false,
        |addr| {
            if addr.starts_with("udp://") {
                ""
            } else {
                OUTBOUND_DIRECT_FRAGMENT_TAG
            }
        },
    )?;

    let mut servers = vec![
        static_dns,
        remote_dns,
        remote_dns_fallback,
        trick_dns,
        direct_dns,
        local_dns,
        remote_no_warp_dns,
        remote_group,
        direct_group,
    ];
    if opt.enable_fake_dns {
        servers.push(json!({
            "type": "fakeip",
            "tag": DNS_FAKE_TAG,
            "inet4_range": FAKE_IP_RANGES[0],
            "inet6_range": FAKE_IP_RANGES[1]
        }));
    }
    servers.extend(remote_members);
    servers.extend(direct_members);
    if let Some(tag) = tailnet_tag {
        servers.push(tailnet_dns_server(tag));
    }

    let mut dns = Map::new();
    dns.insert("servers".to_string(), Value::Array(servers));
    dns.insert("rules".to_string(), Value::Array(Vec::new()));
    dns.insert(
        "final".to_string(),
        Value::String(DNS_MULTI_REMOTE_TAG.to_string()),
    );
    dns.insert(
        "cache_capacity".to_string(),
        Value::from(if ctx.is_ios() { 1024u32 } else { 4096u32 }),
    );
    dns.insert(
        "optimistic".to_string(),
        json!({ "enabled": true, "timeout": "72h" }),
    );
    dns.insert("reverse_mapping".to_string(), Value::Bool(true));
    insert_bool_true(
        &mut dns,
        "independent_cache",
        opt.independent_dns_cache && !ctx.is_ios(),
    );

    Ok(Value::Object(dns))
}

/// Mirrors `addForceDirect` in `v2/config/dns.go`.
pub fn build_force_direct_dns_rules(hopt: &HiddifyOptions) -> Vec<Value> {
    let strat = dns_strategy(hopt.direct_dns_domain_strategy, hopt.ipv6_mode);
    let mut rules = Vec::new();

    let mut cf_rule = Map::new();
    cf_rule.insert("domain".to_string(), json!(["api.cloudflareclient.com"]));
    cf_rule.insert("action".to_string(), Value::String("route".to_string()));
    cf_rule.insert(
        "server".to_string(),
        Value::String(DNS_REMOTE_NO_WARP_TAG.to_string()),
    );
    insert_str_nonempty(&mut cf_rule, "strategy", strat.as_singbox_str());
    cf_rule.insert("rewrite_ttl".to_string(), Value::from(DEFAULT_DNS_TTL));
    rules.push(Value::Object(cf_rule));

    let mut domains = BTreeSet::new();
    domains.insert("api.cloudflareclient.com".to_string());
    for u in &hopt.connection_test_urls {
        if let Some(host) = get_hostname_if_not_ip(u) {
            domains.insert(host);
        }
    }
    if !domains.is_empty() {
        let domain_list: Vec<String> = domains.into_iter().collect();
        let mut r = Map::new();
        r.insert("domain".to_string(), json!(domain_list));
        r.insert("action".to_string(), Value::String("route".to_string()));
        r.insert(
            "server".to_string(),
            Value::String(DNS_MULTI_DIRECT_TAG.to_string()),
        );
        insert_str_nonempty(&mut r, "strategy", strat.as_singbox_str());
        r.insert("rewrite_ttl".to_string(), Value::from(DEFAULT_DNS_TTL));
        rules.push(Value::Object(r));
    }
    rules
}

/// Mirrors `useIPv6Resolvers` in `v2/config/ipv6_only.go`.
pub fn use_ipv6_resolvers(dns: &mut Value) {
    let Some(servers) = dns.get_mut("servers").and_then(Value::as_array_mut) else {
        return;
    };
    for srv in servers.iter_mut() {
        let Some(obj) = srv.as_object_mut() else {
            continue;
        };
        let typ = obj.get("type").and_then(Value::as_str).unwrap_or("");
        if !matches!(typ, "udp" | "tcp" | "tls" | "quic" | "https" | "h3") {
            continue;
        }
        if let Some(s) = obj.get("server").and_then(Value::as_str) {
            if let Some(&(_, v6)) = RESOLVER_IPV6.iter().find(|&&(v4, _)| v4 == s) {
                obj.insert("server".to_string(), Value::String(v6.to_string()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dns_group_addresses() {
        assert_eq!(
            dns_group_addresses("udp://1.1.1.1"),
            vec![
                "udp://1.1.1.1",
                "https://1.1.1.1/dns-query",
                "tcp://1.1.1.1",
                "tls://1.1.1.1",
                "https://8.8.8.8/dns-query",
                "udp://8.8.8.8",
                "tcp://8.8.8.8",
                "tls://8.8.8.8",
            ]
        );
        assert_eq!(
            dns_group_addresses("8.8.8.8"),
            vec![
                "udp://8.8.8.8",
                "https://8.8.8.8/dns-query",
                "tcp://8.8.8.8",
                "tls://8.8.8.8",
                "https://1.1.1.1/dns-query",
                "udp://1.1.1.1",
                "tcp://1.1.1.1",
                "tls://1.1.1.1",
            ]
        );
        assert_eq!(
            dns_group_addresses("local"),
            vec![
                "local",
                "https://8.8.8.8/dns-query",
                "udp://8.8.8.8",
                "tcp://8.8.8.8",
                "tls://8.8.8.8",
            ]
        );
        assert_eq!(
            dns_group_addresses("udp://[2606:4700:4700::1111]"),
            vec![
                "udp://[2606:4700:4700::1111]",
                "tcp://[2606:4700:4700::1111]",
                "tls://[2606:4700:4700::1111]",
                "https://8.8.8.8/dns-query",
                "udp://8.8.8.8",
                "tcp://8.8.8.8",
                "tls://8.8.8.8",
            ]
        );
    }

    #[test]
    fn test_tcp_first_order() {
        assert_eq!(
            tcp_first_order(&dns_group_addresses("udp://1.1.1.1")),
            vec![
                "https://1.1.1.1/dns-query",
                "tcp://1.1.1.1",
                "https://8.8.8.8/dns-query",
                "tcp://8.8.8.8",
                "udp://1.1.1.1",
                "udp://8.8.8.8",
                "tls://1.1.1.1",
                "tls://8.8.8.8",
            ]
        );
        assert_eq!(
            tcp_first_order(&dns_group_addresses("https://dns.google/dns-query")),
            vec![
                "https://dns.google/dns-query",
                "tcp://dns.google",
                "https://8.8.8.8/dns-query",
                "tcp://8.8.8.8",
                "udp://dns.google",
                "udp://8.8.8.8",
                "tls://dns.google",
                "tls://8.8.8.8",
            ]
        );
    }
}
