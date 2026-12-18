//! Chain hops (`extra_security` / `unblocker`): WARP (WG/AWG/MASQUE/Auto), Psiphon, and Selectable.
//!
//! Mirrors `v2/config/chain.go`.

use crate::builder::chain_profile::chain_profile_hop;
use crate::builder::options::{
    dial_detour, dns_strategy, format_go_duration_ms, format_go_duration_secs, insert_bool_true,
    insert_i64_nonzero, insert_str_nonempty, insert_u64_nonzero, ChainHopOptions,
    ChainPsiphonOptions, ChainPsiphonScannerOptions, ChainSearchOptions, ChainWarpAwgOptions,
    ChainWarpMasqueOptions, ChainWarpOptions, ChainWarpScannerOptions, HiddifyOptions,
    BALANCER_TOLERANCE, BALANCER_TOLERANCE_RATIO, CHAIN_EXTRA_SECURITY_PREFIX, CHAIN_MODE_LOWEST,
    CHAIN_MODE_PROFILE, CHAIN_MODE_PSIPHON, CHAIN_MODE_SELECTABLE, CHAIN_MODE_WARP,
    CHAIN_MODE_WARP_AUTO, CHAIN_MODE_WARP_AWG, CHAIN_MODE_WARP_MASQUE, CHAIN_STATUS_EXTRA_SECURITY,
    CHAIN_STATUS_OFF, CHAIN_STATUS_UNBLOCKER, CHAIN_UNBLOCKER_PREFIX, DNS_MULTI_DIRECT_TAG,
    OUTBOUND_DIRECT_TAG, OUTBOUND_SELECT_TAG,
};
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::net::IpAddr;

const PSIPHON_REGION_AUTO: &str = "AUTO";
const CHAIN_NESTED_WIREGUARD_MTU: u32 = 1240;
const CHAIN_NESTED_MASQUE_MTU: u32 = 1280;

pub const WARP_ENDPOINT_PROFILE: &str = "profile";
pub const WARP_ENDPOINT_SCAN: &str = "scan";
pub const WARP_ENDPOINT_CUSTOM: &str = "custom";

const CHAIN_SELECTABLE_MODES: &[&str] = &[
    CHAIN_MODE_WARP_AUTO,
    CHAIN_MODE_WARP,
    CHAIN_MODE_WARP_AWG,
    CHAIN_MODE_WARP_MASQUE,
    CHAIN_MODE_PSIPHON,
];

/// Known noise preset names (matching `hiddify-sing-box/replace/wireguard-go/hiddify/presets.go`).
pub fn is_noise_preset_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "xray-random"
            | "random"
            | "quic"
            | "dns-google"
            | "dns"
            | "dns-cloudflare"
            | "dns-www-cloudflare"
            | "quic-mimic"
            | "sip"
            | "stun"
    )
}

pub fn chain_mode_display_name(mode: &str) -> &str {
    match mode {
        CHAIN_MODE_WARP => "WARP · WireGuard",
        CHAIN_MODE_WARP_MASQUE => "WARP · MASQUE",
        CHAIN_MODE_WARP_AWG => "WARP · AmneziaWG",
        CHAIN_MODE_WARP_AUTO => "WARP · Auto",
        CHAIN_MODE_PSIPHON => "Psiphon",
        CHAIN_MODE_PROFILE => "Profile",
        CHAIN_MODE_SELECTABLE => "Selectable",
        CHAIN_MODE_LOWEST => "Lowest",
        other => other,
    }
}

pub fn chain_hop_tag(status: &str, mode: &str) -> String {
    let name = chain_mode_display_name(mode);
    match status {
        CHAIN_STATUS_EXTRA_SECURITY => format!("{CHAIN_EXTRA_SECURITY_PREFIX} · {name} §hide§"),
        CHAIN_STATUS_UNBLOCKER => format!("{CHAIN_UNBLOCKER_PREFIX} · {name} §hide§"),
        _ => format!("{name} §hide§"),
    }
}

pub fn chain_tag_display(tag: &str) -> &str {
    tag.split('§').next().unwrap_or(tag).trim()
}

pub fn is_chain_extra_security_tag(tag: &str) -> bool {
    chain_tag_display(tag).starts_with(CHAIN_EXTRA_SECURITY_PREFIX)
}

pub fn is_chain_unblocker_tag(tag: &str) -> bool {
    chain_tag_display(tag).starts_with(CHAIN_UNBLOCKER_PREFIX)
}

pub fn chain_uses_psiphon(opt: &HiddifyOptions) -> bool {
    match opt.chain_status.as_str() {
        CHAIN_STATUS_EXTRA_SECURITY => {
            opt.extra_security.mode == CHAIN_MODE_PSIPHON
                || opt.extra_security.mode == CHAIN_MODE_SELECTABLE
        }
        CHAIN_STATUS_UNBLOCKER => {
            opt.unblocker.mode == CHAIN_MODE_PSIPHON || opt.unblocker.mode == CHAIN_MODE_SELECTABLE
        }
        _ => false,
    }
}

/// Outbound/endpoint types that do NOT carry DialerOptions (so `chainDialer` / `redirectRemovedPsiphon`
/// skip them just like Go's `option.DialerOptionsWrapper` check).
pub fn supports_dialer_options(typ: &str) -> bool {
    !matches!(
        typ,
        "selector" | "urltest" | "balancer" | "block" | "dns" | "hinvalid" | "custom"
    )
}

/// Returns the tag of the first non-hidden Psiphon outbound, or empty when every Psiphon is hidden.
pub fn first_visible_psiphon(outbounds: &[Value]) -> String {
    for ob in outbounds {
        let Some(obj) = ob.as_object() else {
            continue;
        };
        if obj.get("type").and_then(Value::as_str) == Some("psiphon") {
            let tag = obj.get("tag").and_then(Value::as_str).unwrap_or("");
            if !tag.contains("§hide§") {
                return tag.to_string();
            }
        }
    }
    String::new()
}

pub fn redirect_removed_psiphon(
    outbounds: &mut [Value],
    endpoints: &mut [Value],
    removed: &HashSet<String>,
    kept: &str,
) {
    if removed.is_empty() {
        return;
    }
    let redirect = |item: &mut Value| {
        let Some(obj) = item.as_object_mut() else {
            return;
        };
        let typ = obj.get("type").and_then(Value::as_str).unwrap_or("");
        if !supports_dialer_options(typ) {
            return;
        }
        let detour = obj.get("detour").and_then(Value::as_str).unwrap_or("");
        if !removed.contains(detour) {
            return;
        }
        if kept.is_empty() {
            obj.remove("detour");
        } else {
            obj.insert("detour".to_string(), Value::String(kept.to_string()));
        }
    };
    let redirect_handshake = |obj: &mut Map<String, Value>| {
        let detour = obj
            .get("handshake_detour")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !removed.contains(detour) {
            return;
        }
        if kept.is_empty() {
            obj.remove("handshake_detour");
        } else {
            obj.insert(
                "handshake_detour".to_string(),
                Value::String(kept.to_string()),
            );
        }
    };
    for ob in outbounds.iter_mut() {
        redirect(ob);
        if let Some(obj) = ob.as_object_mut() {
            if obj.get("type").and_then(Value::as_str) == Some("masque") {
                redirect_handshake(obj);
            }
        }
    }
    for ep in endpoints.iter_mut() {
        redirect(ep);
        if let Some(obj) = ep.as_object_mut() {
            if obj.get("type").and_then(Value::as_str) == Some("warp") {
                if let Some(masque) = obj.get_mut("masque").and_then(Value::as_object_mut) {
                    redirect_handshake(masque);
                }
            }
        }
    }
}

pub fn set_chain_hop(
    opt: &HiddifyOptions,
    outbounds: &mut Vec<Value>,
    endpoints: &mut Vec<Value>,
) -> Result<String, String> {
    let (hop, tag, detour) = match opt.chain_status.as_str() {
        "" | CHAIN_STATUS_OFF => return Ok(OUTBOUND_SELECT_TAG.to_string()),
        CHAIN_STATUS_EXTRA_SECURITY => (
            &opt.extra_security,
            chain_hop_tag(CHAIN_STATUS_EXTRA_SECURITY, &opt.extra_security.mode),
            OUTBOUND_SELECT_TAG,
        ),
        CHAIN_STATUS_UNBLOCKER => (
            &opt.unblocker,
            chain_hop_tag(CHAIN_STATUS_UNBLOCKER, &opt.unblocker.mode),
            dial_detour(OUTBOUND_DIRECT_TAG),
        ),
        other => return Err(format!("unknown chain status: {other}")),
    };

    if hop.mode == CHAIN_MODE_SELECTABLE {
        chain_selectable_hop(&opt.chain_status, hop, &tag, detour, outbounds, endpoints);
    } else if hop.mode == CHAIN_MODE_PROFILE {
        chain_profile_hop(opt, &hop.profile, &tag, detour, outbounds, endpoints)?;
    } else {
        add_chain_hop(
            &opt.chain_status,
            hop,
            &hop.mode,
            &tag,
            detour,
            outbounds,
            endpoints,
        )?;
    }

    if opt.chain_status == CHAIN_STATUS_EXTRA_SECURITY {
        return Ok(tag);
    }

    let strat = dns_strategy(opt.direct_dns_domain_strategy, opt.ipv6_mode);
    let mut resolver = Map::new();
    resolver.insert(
        "server".to_string(),
        Value::String(DNS_MULTI_DIRECT_TAG.to_string()),
    );
    insert_str_nonempty(&mut resolver, "strategy", strat.as_singbox_str());
    let resolver_val = Value::Object(resolver);

    let directs: HashSet<String> = outbounds
        .iter()
        .filter_map(|ob| {
            let obj = ob.as_object()?;
            if obj.get("type").and_then(Value::as_str) == Some("direct") {
                let t = obj.get("tag").and_then(Value::as_str).unwrap_or("");
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
            None
        })
        .collect();

    for ob in outbounds.iter_mut() {
        chain_dialer(ob, &tag, &resolver_val, &directs);
    }
    for ep in endpoints.iter_mut() {
        chain_dialer(ep, &tag, &resolver_val, &directs);
    }
    Ok(OUTBOUND_SELECT_TAG.to_string())
}

fn add_chain_hop(
    status: &str,
    hop: &ChainHopOptions,
    mode: &str,
    tag: &str,
    detour: &str,
    outbounds: &mut Vec<Value>,
    endpoints: &mut Vec<Value>,
) -> Result<(), String> {
    match mode {
        CHAIN_MODE_WARP | CHAIN_MODE_WARP_AWG | CHAIN_MODE_WARP_MASQUE | CHAIN_MODE_WARP_AUTO => {
            endpoints.push(chain_warp_endpoint(tag, status, &hop.warp, detour, mode));
            Ok(())
        }
        CHAIN_MODE_PSIPHON => {
            outbounds.push(chain_psiphon_outbound(tag, status, &hop.psiphon, detour));
            Ok(())
        }
        CHAIN_MODE_PROFILE => Err(format!("{status}: profile mode is not a single hop")),
        other => Err(format!("{status}: unknown mode: {other}")),
    }
}

fn chain_selectable_hop(
    status: &str,
    hop: &ChainHopOptions,
    tag: &str,
    detour: &str,
    outbounds: &mut Vec<Value>,
    endpoints: &mut Vec<Value>,
) {
    let mut members = Vec::with_capacity(CHAIN_SELECTABLE_MODES.len());
    for &mode in CHAIN_SELECTABLE_MODES {
        let member_tag = chain_hop_tag(status, mode);
        let _ = add_chain_hop(status, hop, mode, &member_tag, detour, outbounds, endpoints);
        members.push(member_tag);
    }
    let lowest = chain_hop_tag(status, CHAIN_MODE_LOWEST);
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
}

fn chain_dialer(item: &mut Value, hop_tag: &str, resolver: &Value, directs: &HashSet<String>) {
    let Some(obj) = item.as_object_mut() else {
        return;
    };
    let outbound_tag = obj.get("tag").and_then(Value::as_str).unwrap_or("");
    if outbound_tag == hop_tag || is_chain_unblocker_tag(outbound_tag) {
        return;
    }
    let typ = obj.get("type").and_then(Value::as_str).unwrap_or("");
    if typ == "direct" || !supports_dialer_options(typ) {
        return;
    }
    if let Some(cur_detour) = obj.get("detour").and_then(Value::as_str) {
        if !cur_detour.is_empty() && !directs.contains(cur_detour) {
            return;
        }
    }
    obj.insert("detour".to_string(), Value::String(hop_tag.to_string()));
    let has_resolver = match obj.get("domain_resolver") {
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Object(m)) => m
            .get("server")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty()),
        _ => false,
    };
    if !has_resolver {
        obj.insert("domain_resolver".to_string(), resolver.clone());
    }
}

fn chain_warp_mode_str(mode: &str) -> &'static str {
    match mode {
        CHAIN_MODE_WARP => "wg",
        CHAIN_MODE_WARP_AWG => "awg",
        CHAIN_MODE_WARP_MASQUE => "masque",
        CHAIN_MODE_WARP_AUTO => "auto",
        _ => "",
    }
}

pub fn chain_warp_endpoint_source(
    chain_status: &str,
    warp: &ChainWarpOptions,
    detour: &str,
    warp_mode: &str,
) -> &'static str {
    let by_default = if chain_status == CHAIN_STATUS_UNBLOCKER {
        WARP_ENDPOINT_SCAN
    } else {
        WARP_ENDPOINT_PROFILE
    };
    let ep_lower = warp.endpoint.trim().to_ascii_lowercase();
    let mut source: &str = if ep_lower.is_empty() {
        match warp.clean_ip.trim().to_ascii_lowercase().as_str() {
            "" => by_default,
            "auto" | "auto4" | "auto6" | "default" | "random" => WARP_ENDPOINT_SCAN,
            _ => WARP_ENDPOINT_CUSTOM,
        }
    } else {
        match ep_lower.as_str() {
            WARP_ENDPOINT_PROFILE => WARP_ENDPOINT_PROFILE,
            WARP_ENDPOINT_SCAN => WARP_ENDPOINT_SCAN,
            WARP_ENDPOINT_CUSTOM => WARP_ENDPOINT_CUSTOM,
            "auto" | "auto4" | "auto6" | "default" | "random" => WARP_ENDPOINT_SCAN,
            _ => by_default,
        }
    };
    if source == WARP_ENDPOINT_CUSTOM
        && (warp_mode == "masque" || warp.clean_ip.trim().is_empty())
    {
        source = by_default;
    }
    if source == WARP_ENDPOINT_SCAN && !detour.is_empty() {
        return WARP_ENDPOINT_PROFILE;
    }
    source
}

fn chain_warp_endpoint(
    tag: &str,
    chain_status: &str,
    warp: &ChainWarpOptions,
    detour: &str,
    mode: &str,
) -> Value {
    let warp_mode = chain_warp_mode_str(mode);
    let mut obj = Map::new();
    obj.insert("type".to_string(), Value::String("warp".to_string()));
    obj.insert("tag".to_string(), Value::String(tag.to_string()));

    let mut profile = Map::new();
    insert_str_nonempty(&mut profile, "license", &warp.license_key);
    insert_str_nonempty(&mut profile, "detour", dial_detour(detour));
    if !profile.is_empty() {
        obj.insert("profile".to_string(), Value::Object(profile));
    }

    insert_str_nonempty(&mut obj, "detour", detour);
    obj.insert(
        "unique_identifier".to_string(),
        Value::String(format!("chain-{chain_status}-{mode}")),
    );

    match chain_warp_endpoint_source(chain_status, warp, detour, warp_mode) {
        WARP_ENDPOINT_CUSTOM => {
            insert_str_nonempty(&mut obj, "server", warp.clean_ip.trim());
            insert_u64_nonzero(&mut obj, "server_port", warp.clean_port as u64);
        }
        WARP_ENDPOINT_SCAN => {
            obj.insert(
                "scanner".to_string(),
                chain_warp_scanner(chain_status, warp.scanner.as_ref()),
            );
        }
        _ => {}
    }

    if let Some(noise) = chain_warp_noise(warp) {
        obj.insert("noise".to_string(), noise);
    }

    insert_str_nonempty(&mut obj, "mode", warp_mode);

    let mut mtu = warp.mtu;
    if warp_mode == "masque" || warp_mode == "auto" {
        obj.insert(
            "masque".to_string(),
            chain_warp_masque(warp.masque.as_ref(), detour),
        );
        if let Some(m) = warp.masque.as_ref() {
            if m.udp_timeout > 0 {
                obj.insert(
                    "udp_timeout".to_string(),
                    Value::String(format_go_duration_secs(m.udp_timeout)),
                );
            }
        }
    }
    if warp_mode == "awg" || warp_mode == "auto" {
        if let Some(awg) = chain_warp_awg(warp.awg.as_ref()) {
            obj.insert("awg".to_string(), awg);
        }
    }
    if !detour.is_empty() && warp.mtu == 0 {
        match warp_mode {
            "wg" | "awg" => mtu = CHAIN_NESTED_WIREGUARD_MTU,
            "auto" => mtu = CHAIN_NESTED_MASQUE_MTU,
            _ => {}
        }
    }
    insert_u64_nonzero(&mut obj, "mtu", mtu as u64);

    Value::Object(obj)
}

fn insert_edge_search(map: &mut Map<String, Value>, chain_status: &str, s: &ChainSearchOptions) {
    if chain_status != CHAIN_STATUS_UNBLOCKER {
        return;
    }
    if s.search_timeout != 0 {
        map.insert(
            "search_timeout".to_string(),
            Value::String(format_go_duration_secs(s.search_timeout)),
        );
    }
    insert_i64_nonzero(map, "deep_concurrency", s.deep_concurrency as i64);
    insert_i64_nonzero(map, "block_bits_ipv4", s.block_bits_ipv4 as i64);
    insert_i64_nonzero(map, "block_bits_ipv6", s.block_bits_ipv6 as i64);
}

fn chain_warp_scanner(chain_status: &str, scanner: Option<&ChainWarpScannerOptions>) -> Value {
    let mut obj = Map::new();
    obj.insert("enabled".to_string(), Value::Bool(true));
    let mut search_noise = true;
    if let Some(sc) = scanner {
        if let Some(sn) = sc.search_noise {
            search_noise = sn;
        }
        if !sc.ports.is_empty() {
            obj.insert("ports".to_string(), json!(sc.ports));
        }
        let cidrs: Vec<String> = sc
            .cidrs
            .iter()
            .filter_map(|c| parse_cidr_canonical(c.trim(), false))
            .collect();
        if !cidrs.is_empty() {
            obj.insert("cidrs".to_string(), json!(cidrs));
        }
        if sc.max_rtt != 0 {
            obj.insert(
                "max_rtt".to_string(),
                Value::String(format_go_duration_ms(sc.max_rtt)),
            );
        }
        if sc.timeout != 0 {
            obj.insert(
                "timeout".to_string(),
                Value::String(format_go_duration_ms(sc.timeout)),
            );
        }
        insert_i64_nonzero(&mut obj, "count", sc.count as i64);
        insert_i64_nonzero(&mut obj, "concurrency", sc.concurrency as i64);
        insert_bool_true(&mut obj, "search_noise", search_noise);
        if !sc.noise_presets.is_empty() {
            obj.insert("noise_presets".to_string(), json!(sc.noise_presets));
        }
        insert_edge_search(&mut obj, chain_status, &sc.search);
    } else {
        obj.insert("search_noise".to_string(), Value::Bool(search_noise));
    }
    Value::Object(obj)
}

fn chain_warp_masque(masque: Option<&ChainWarpMasqueOptions>, detour: &str) -> Value {
    let mut obj = Map::new();
    obj.insert("enabled".to_string(), Value::Bool(true));
    let Some(m) = masque else {
        let vhttp = if !detour.is_empty() { "h2" } else { "auto" };
        obj.insert("vhttp".to_string(), Value::String(vhttp.to_string()));
        return Value::Object(obj);
    };

    if let Some(tls) = chain_warp_masque_tls(m) {
        obj.insert("tls".to_string(), tls);
    }
    insert_bool_true(&mut obj, "use_ipv6", m.use_ipv6);
    if m.udp_keepalive_period != 0 {
        obj.insert(
            "udp_keepalive_period".to_string(),
            Value::String(format_go_duration_secs(m.udp_keepalive_period)),
        );
    }
    insert_u64_nonzero(
        &mut obj,
        "udp_initial_packet_size",
        m.udp_initial_packet_size as u64,
    );
    if m.reconnect_delay != 0 {
        obj.insert(
            "reconnect_delay".to_string(),
            Value::String(format_go_duration_secs(m.reconnect_delay)),
        );
    }
    let vhttp = if !detour.is_empty() {
        "h2"
    } else {
        m.vhttp.trim()
    };
    insert_str_nonempty(&mut obj, "vhttp", vhttp);
    insert_str_nonempty(&mut obj, "server_name", m.server_name.trim());
    Value::Object(obj)
}

fn chain_warp_masque_tls(m: &ChainWarpMasqueOptions) -> Option<Value> {
    let mut tls = Map::new();
    insert_bool_true(&mut tls, "insecure", m.tls_insecure);
    insert_bool_true(&mut tls, "fragment", m.tls_fragment);
    if m.tls_fragment_fallback_delay != 0 {
        tls.insert(
            "fragment_fallback_delay".to_string(),
            Value::String(format_go_duration_ms(m.tls_fragment_fallback_delay)),
        );
    }
    insert_bool_true(&mut tls, "record_fragment", m.tls_record_fragment);
    if m.ech_enabled {
        let mut ech = Map::new();
        ech.insert("enabled".to_string(), Value::Bool(true));
        let cfg = m.ech_config.trim();
        if !cfg.is_empty() {
            ech.insert("config".to_string(), json!([cfg]));
        }
        insert_str_nonempty(&mut ech, "query_server_name", m.ech_query_server_name.trim());
        tls.insert("ech".to_string(), Value::Object(ech));
    }
    if tls.is_empty() {
        None
    } else {
        Some(Value::Object(tls))
    }
}

fn chain_warp_awg(awg: Option<&ChainWarpAwgOptions>) -> Option<Value> {
    let a = awg?;
    if *a == ChainWarpAwgOptions::default() {
        return None;
    }
    let mut obj = Map::new();
    insert_i64_nonzero(&mut obj, "jc", a.jc as i64);
    insert_i64_nonzero(&mut obj, "jmin", a.jmin as i64);
    insert_i64_nonzero(&mut obj, "jmax", a.jmax as i64);
    insert_i64_nonzero(&mut obj, "s1", a.s1 as i64);
    insert_i64_nonzero(&mut obj, "s2", a.s2 as i64);
    insert_i64_nonzero(&mut obj, "s3", a.s3 as i64);
    insert_i64_nonzero(&mut obj, "s4", a.s4 as i64);
    insert_str_nonempty(&mut obj, "h1", &a.h1);
    insert_str_nonempty(&mut obj, "h2", &a.h2);
    insert_str_nonempty(&mut obj, "h3", &a.h3);
    insert_str_nonempty(&mut obj, "h4", &a.h4);
    insert_str_nonempty(&mut obj, "i1", &a.i1);
    insert_str_nonempty(&mut obj, "i2", &a.i2);
    insert_str_nonempty(&mut obj, "i3", &a.i3);
    insert_str_nonempty(&mut obj, "i4", &a.i4);
    insert_str_nonempty(&mut obj, "i5", &a.i5);
    Some(Value::Object(obj))
}

/// Parses a `hiddify.Range` string (`"5"` -> `(5, 5)`, `"5-10"` -> `(5, 10)`), returning `None`
/// if empty or invalid (including `from > to`), matching `wireguard-go/hiddify/options.go`.
fn parse_noise_range(s: &str) -> Option<(i32, i32)> {
    if s.is_empty() {
        return None;
    }
    let (from, to) = match s.split_once('-') {
        Some((a, b)) if !b.contains('-') => {
            let f = a.parse::<i32>().ok()?;
            let t = b.parse::<i32>().ok()?;
            (f, t)
        }
        None => {
            let v = s.parse::<i32>().ok()?;
            (v, v)
        }
        _ => return None,
    };
    if from > to || (from == 0 && to == 0) {
        return None;
    }
    Some((from, to))
}

fn chain_warp_noise(warp: &ChainWarpOptions) -> Option<Value> {
    let count = parse_noise_range(&warp.noise);
    let size = parse_noise_range(&warp.noise_size);
    let delay = parse_noise_range(&warp.noise_delay);
    let enabled = count.is_some() || is_noise_preset_name(&warp.noise_mode);

    let mut fake = Map::new();
    insert_bool_true(&mut fake, "enabled", enabled);
    if let Some((f, t)) = count {
        fake.insert("count".to_string(), Value::String(format!("{f}-{t}")));
    }
    if let Some((f, t)) = size {
        fake.insert("size".to_string(), Value::String(format!("{f}-{t}")));
    }
    if let Some((f, t)) = delay {
        fake.insert("delay".to_string(), Value::String(format!("{f}-{t}")));
    }
    insert_str_nonempty(&mut fake, "mode", &warp.noise_mode);

    if fake.is_empty() {
        // In Go `NoiseOptions` is a non-pointer struct with `FakePacket` non-omitempty,
        // marshaled as `{"fake_packet":{}}` only if noise itself is non-zero; when all fields
        // are zero `omitempty` omits `noise` entirely.
        None
    } else {
        Some(json!({ "fake_packet": Value::Object(fake) }))
    }
}

fn is_country_code(region: &str) -> bool {
    region.len() == 2 && region.bytes().all(|b| b.is_ascii_uppercase())
}

fn chain_psiphon_outbound(
    tag: &str,
    chain_status: &str,
    psiphon: &ChainPsiphonOptions,
    detour: &str,
) -> Value {
    let upper_region = psiphon.region.trim().to_ascii_uppercase();
    let region = if upper_region == PSIPHON_REGION_AUTO || !is_country_code(&upper_region) {
        ""
    } else {
        upper_region.as_str()
    };
    let mut obj = Map::new();
    obj.insert("type".to_string(), Value::String("psiphon".to_string()));
    obj.insert("tag".to_string(), Value::String(tag.to_string()));
    insert_str_nonempty(&mut obj, "detour", detour);
    obj.insert("config".to_string(), Value::String("hiddify".to_string()));
    insert_str_nonempty(&mut obj, "egress_region", region);
    let mut scanner = if chain_status == CHAIN_STATUS_UNBLOCKER {
        chain_psiphon_scanner(chain_status, psiphon.scanner.as_ref())
    } else {
        None
    };

    let mut protocol_mode = psiphon.protocol_mode.trim().to_ascii_lowercase();
    let mut compartment_id = String::new();
    if protocol_mode == "inproxy" {
        if chain_status == CHAIN_STATUS_UNBLOCKER {
            compartment_id = psiphon.conduit_pairing_id.trim().to_string();
        } else {
            protocol_mode.clear();
        }
    }
    if protocol_mode == "auto" {
        protocol_mode.clear();
    }
    insert_str_nonempty(&mut obj, "protocol_mode", &protocol_mode);
    insert_str_nonempty(&mut obj, "inproxy_personal_compartment_id", &compartment_id);
    insert_str_nonempty(
        &mut obj,
        "obfuscated_server_list_root_url",
        psiphon.osl_root_url.trim(),
    );

    if psiphon.beast_mode && chain_status == CHAIN_STATUS_UNBLOCKER {
        let mut sc_map = match scanner {
            Some(Value::Object(m)) => m,
            _ => Map::new(),
        };
        if sc_map.get("enabled").and_then(Value::as_bool) != Some(false) {
            sc_map.insert(
                "search_timeout".to_string(),
                Value::String(format_go_duration_secs(-1)),
            );
        }
        scanner = Some(Value::Object(sc_map));
    }
    if let Some(sc) = scanner {
        obj.insert("scanner".to_string(), sc);
    }
    Value::Object(obj)
}

fn chain_psiphon_scanner(
    chain_status: &str,
    scanner: Option<&ChainPsiphonScannerOptions>,
) -> Option<Value> {
    let sc = scanner?;
    let mut obj = Map::new();
    if let Some(en) = sc.enabled {
        obj.insert("enabled".to_string(), Value::Bool(en));
    }
    let cidrs: Vec<String> = sc
        .cidrs
        .iter()
        .filter_map(|c| parse_cidr_canonical(c.trim(), true))
        .collect();
    if !cidrs.is_empty() {
        obj.insert("cidrs".to_string(), json!(cidrs));
    }
    if !sc.server_names.is_empty() {
        obj.insert("server_names".to_string(), json!(sc.server_names));
    }
    if !sc.sets.is_empty() {
        obj.insert("sets".to_string(), json!(sc.sets));
    }
    if sc.max_rtt != 0 {
        obj.insert(
            "max_rtt".to_string(),
            Value::String(format_go_duration_ms(sc.max_rtt)),
        );
    }
    if sc.timeout != 0 {
        obj.insert(
            "timeout".to_string(),
            Value::String(format_go_duration_ms(sc.timeout)),
        );
    }
    insert_i64_nonzero(&mut obj, "count", sc.count as i64);
    insert_i64_nonzero(&mut obj, "concurrency", sc.concurrency as i64);
    insert_edge_search(&mut obj, chain_status, &sc.search);
    insert_i64_nonzero(&mut obj, "candidates", sc.candidates as i64);
    Some(Value::Object(obj))
}

/// Parses a CIDR `ip/bits`, returning canonical `ip/bits` string (matching Go's `netip.ParsePrefix`).
pub fn parse_cidr_canonical(s: &str, ipv4_only: bool) -> Option<String> {
    let (ip_str, bits_str) = s.split_once('/')?;
    let ip: IpAddr = ip_str.parse().ok()?;
    let bits: u8 = bits_str.parse().ok()?;
    match ip {
        IpAddr::V4(v4) if bits <= 32 => Some(format!("{v4}/{bits}")),
        IpAddr::V6(v6) if !ipv4_only && bits <= 128 => Some(format!("{v6}/{bits}")),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chain_warp_endpoint_source() {
        let mut w = ChainWarpOptions::default();
        assert_eq!(
            chain_warp_endpoint_source(CHAIN_STATUS_UNBLOCKER, &w, "", "wg"),
            WARP_ENDPOINT_SCAN
        );
        assert_eq!(
            chain_warp_endpoint_source(CHAIN_STATUS_EXTRA_SECURITY, &w, "select", "wg"),
            WARP_ENDPOINT_PROFILE
        );
        w.clean_ip = "162.159.192.1".to_string();
        assert_eq!(
            chain_warp_endpoint_source(CHAIN_STATUS_EXTRA_SECURITY, &w, "select", "wg"),
            WARP_ENDPOINT_CUSTOM
        );
        assert_eq!(
            chain_warp_endpoint_source(CHAIN_STATUS_EXTRA_SECURITY, &w, "select", "masque"),
            WARP_ENDPOINT_PROFILE
        );
        w.endpoint = "scan".to_string();
        assert_eq!(
            chain_warp_endpoint_source(CHAIN_STATUS_EXTRA_SECURITY, &w, "select", "wg"),
            WARP_ENDPOINT_PROFILE
        );
    }

    #[test]
    fn test_chain_noise_preset_enables_fake_packet() {
        let mut w = ChainWarpOptions::default();
        w.noise_mode = "dns-google".to_string();
        let n = chain_warp_noise(&w).unwrap();
        assert_eq!(n["fake_packet"]["enabled"], true);
        assert_eq!(n["fake_packet"]["mode"], "dns-google");
    }
}
