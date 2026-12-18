//! Outbound/endpoint patching, WARP auto/scanner conversion, WireGuard-in-WireGuard MTU/fallback,
//! TLS engine selection, proxy detail formatting, and outbound group assembly.
//!
//! Mirrors `v2/config/outbound.go`, `v2/config/warp.go` (config patching),
//! `v2/config/wireguard_chain.go`, `v2/config/tls_engine.go`, `v2/config/proxy_detail.go`,
//! and `setOutbounds` in `v2/config/builder.go`.

use crate::builder::chain::{
    chain_uses_psiphon, first_visible_psiphon, is_chain_extra_security_tag,
    redirect_removed_psiphon, set_chain_hop, supports_dialer_options,
};
use crate::builder::options::{
    dial_detour, insert_bool_true, insert_str_nonempty, is_predefined_outbound_tag, BuildContext,
    HiddifyOptions, BALANCER_TOLERANCE, BALANCER_TOLERANCE_RATIO, DEFAULT_PROXY_FIRST,
    OUTBOUND_DIRECT_FRAGMENT_TAG, OUTBOUND_DIRECT_TAG, OUTBOUND_ROUND_ROBIN_TAG,
    OUTBOUND_SELECT_TAG, OUTBOUND_URL_TEST_TAG, OUTBOUND_WARP_CONFIG_DETOUR,
};
use crate::builder::tailnet::{is_proxy_endpoint, tailnet_tag};
use crate::builder::tls_spoof::{patch_outbounds_tls_spoof, TLS_ENGINE_PROTOCOLS};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const WARP_PUBLIC_KEY: &str = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
const WARP_DEFAULT_PORT: u16 = 2408;
const WARP_DEFAULT_IPV4: &str = "162.159.192.1";
const WARP_DEFAULT_IPV6: &str = "2606:4700:d0::a29f:c001";
const MIN_WARP_MTU: u32 = 1280;

const WIREGUARD_DEFAULT_MTU: u32 = 1408;
const WIREGUARD_IPV4_OVERHEAD: u32 = 60;
const WIREGUARD_IPV6_OVERHEAD: u32 = 80;
const NETWORK_MTU: u32 = 1500;

/// Exact CIDR list from `hiddify-sing-box/hiddify/warpscan/wireguard.go`.
const WARP_WIREGUARD_CIDRS: &[&str] = &[
    "162.159.192.0/24",
    "162.159.193.0/24",
    "162.159.195.0/24",
    "188.114.96.0/24",
    "188.114.97.0/24",
    "188.114.98.0/24",
    "188.114.99.0/24",
    "2606:4700:d0::/64",
    "2606:4700:d1::/64",
    "162.159.192.0/21",
    "188.114.96.0/20",
    "8.6.112.0/24",
    "8.34.70.0/24",
    "8.34.146.0/24",
    "8.35.211.0/24",
    "8.39.125.0/24",
    "8.39.204.0/24",
    "8.39.214.0/24",
    "8.47.69.0/24",
    "2606:4700:100::/48",
    "2606:4700:d0::/48",
];

pub fn is_dns_outbound(obj: &Map<String, Value>) -> bool {
    let typ = obj.get("type").and_then(Value::as_str).unwrap_or("");
    if typ == "dns" {
        return true;
    }
    if typ == "hinvalid" {
        return obj
            .get("original_type")
            .and_then(Value::as_str)
            .is_some_and(|t| t == "dns");
    }
    false
}

fn is_outbound_reality(obj: &Map<String, Value>) -> bool {
    if obj.get("type").and_then(Value::as_str) != Some("vless") {
        return false;
    }
    let Some(tls) = obj.get("tls").and_then(Value::as_object) else {
        return false;
    };
    if !tls.get("enabled").and_then(Value::as_bool).unwrap_or(false) {
        return false;
    }
    tls.get("reality")
        .and_then(Value::as_object)
        .and_then(|r| r.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn patch_outbound_fragment(obj: &mut Map<String, Value>, opt: &HiddifyOptions) {
    if !opt.tls_tricks.enable_fragment {
        return;
    }
    let typ = obj.get("type").and_then(Value::as_str).unwrap_or("");
    if !supports_dialer_options(typ) {
        return;
    }
    obj.remove("tcp_fast_open");
    let already = obj
        .get("tls_fragment")
        .and_then(Value::as_object)
        .and_then(|f| f.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !already {
        let mut frag = Map::new();
        frag.insert("enabled".to_string(), Value::Bool(true));
        insert_str_nonempty(&mut frag, "size", &opt.tls_tricks.fragment_size);
        insert_str_nonempty(&mut frag, "sleep", &opt.tls_tricks.fragment_sleep);
        obj.insert("tls_fragment".to_string(), Value::Object(frag));
    }
}

fn patch_outbound_tls_tricks(obj: &mut Map<String, Value>, opt: &HiddifyOptions) {
    let typ = obj
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if matches!(typ.as_str(), "selector" | "urltest" | "block") {
        return;
    }
    if is_outbound_reality(obj) {
        return;
    }

    // Migrate legacy `tls.tls_fragment` onto dialer (issue #2399)
    let migrated_frag = obj
        .get_mut("tls")
        .and_then(Value::as_object_mut)
        .and_then(|tls| {
            let enabled = tls
                .get("tls_fragment")
                .and_then(Value::as_object)
                .and_then(|f| f.get("enabled"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if enabled {
                tls.remove("tls_fragment")
            } else {
                None
            }
        });
    if let Some(frag_val) = migrated_frag {
        if supports_dialer_options(&typ) {
            let dialer_already = obj
                .get("tls_fragment")
                .and_then(Value::as_object)
                .and_then(|f| f.get("enabled"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !dialer_already {
                obj.remove("tcp_fast_open");
                obj.insert("tls_fragment".to_string(), frag_val);
            }
        }
    }

    if typ == "direct" {
        patch_outbound_fragment(obj, opt);
        return;
    }

    let is_v2ray = matches!(typ.as_str(), "vless" | "trojan" | "vmess");
    if !is_v2ray {
        return;
    }
    let tls_enabled = obj
        .get("tls")
        .and_then(Value::as_object)
        .and_then(|t| t.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let transport_type = obj
        .get("transport")
        .and_then(Value::as_object)
        .and_then(|t| t.get("type"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if !tls_enabled
        || !matches!(
            transport_type,
            "ws" | "grpc" | "httpupgrade" | "xhttp" | "http"
        )
    {
        return;
    }

    patch_outbound_fragment(obj, opt);

    if let Some(tls) = obj.get_mut("tls").and_then(Value::as_object_mut) {
        let existing_mixed = tls
            .get("tls_tricks")
            .and_then(Value::as_object)
            .and_then(|t| t.get("mixedcase_sni"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mixed = existing_mixed || opt.tls_tricks.mixed_sni_case;
        if let Some(tricks) = tls.get_mut("tls_tricks").and_then(Value::as_object_mut) {
            if mixed {
                tricks.insert("mixedcase_sni".to_string(), Value::Bool(true));
            }
        } else if mixed {
            tls.insert(
                "tls_tricks".to_string(),
                json!({ "mixedcase_sni": true }),
            );
        }
    }
}

fn patch_outbound_discovery_country(obj: &mut Map<String, Value>, opt: &HiddifyOptions) {
    if opt.region.is_empty() || opt.region == "other" {
        return;
    }
    let typ = obj.get("type").and_then(Value::as_str).unwrap_or("");
    let default_enabled = match typ {
        "soar" => true,
        "masterdns" | "dnstt" => false,
        _ => return,
    };
    if !obj.get("smart_pool").is_some_and(Value::is_object) {
        let mut pool = Map::new();
        insert_bool_true(&mut pool, "enabled", default_enabled);
        obj.insert("smart_pool".to_string(), Value::Object(pool));
    }
    let pool = obj.get_mut("smart_pool").unwrap().as_object_mut().unwrap();
    if !pool.get("discovery").is_some_and(Value::is_object) {
        pool.insert("discovery".to_string(), Value::Object(Map::new()));
    }
    let disc = pool.get_mut("discovery").unwrap().as_object_mut().unwrap();
    let has_country = disc
        .get("country")
        .and_then(Value::as_str)
        .is_some_and(|c| !c.is_empty());
    if !has_country {
        disc.insert("country".to_string(), Value::String(opt.region.clone()));
    }
}

pub fn patch_outbound(outbound: &mut Value, opt: &HiddifyOptions) {
    if let Some(obj) = outbound.as_object_mut() {
        patch_outbound_tls_tricks(obj, opt);
        patch_outbound_discovery_country(obj, opt);
    }
}

fn is_warp_endpoint(obj: &Map<String, Value>) -> bool {
    let typ = obj.get("type").and_then(Value::as_str).unwrap_or("");
    if typ == "warp" {
        return true;
    }
    if typ == "wireguard" || typ == "awg" {
        return obj
            .get("peers")
            .and_then(Value::as_array)
            .and_then(|p| p.first())
            .and_then(Value::as_object)
            .and_then(|p| p.get("public_key"))
            .and_then(Value::as_str)
            == Some(WARP_PUBLIC_KEY);
    }
    false
}

fn wireguard_auto_family(obj: &Map<String, Value>) -> (Option<&'static str>, bool) {
    let peers = obj.get("peers").and_then(Value::as_array);
    let Some(peers) = peers else {
        return (None, true);
    };
    if peers.is_empty() {
        return (None, true);
    }
    let Some(peer) = peers[0].as_object() else {
        return (None, true);
    };
    let addr = peer.get("address").and_then(Value::as_str).unwrap_or("");
    let port = peer.get("port").and_then(Value::as_u64).unwrap_or(0) as u16;
    match addr.to_ascii_lowercase().as_str() {
        "" | "auto" | "default" | "random" => return (None, true),
        "auto4" => return (Some("4"), true),
        "auto6" => return (Some("6"), true),
        _ => {}
    }
    if is_warp_endpoint(obj) && (addr.parse::<IpAddr>().is_err() || port == 0) {
        return (None, true);
    }
    (None, false)
}

fn warp_inline_config(obj: &Map<String, Value>, family: Option<&str>, port: u16) -> Option<Value> {
    let private_key = obj
        .get("private_key")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())?;
    let mut v4_addr = String::new();
    let mut v6_addr = String::new();
    if let Some(addrs) = obj.get("address") {
        let items: Vec<&str> = match addrs {
            Value::Array(arr) => arr.iter().filter_map(Value::as_str).collect(),
            Value::String(s) => vec![s.as_str()],
            _ => Vec::new(),
        };
        for prefix in items {
            let ip_part = prefix.split('/').next().unwrap_or(prefix);
            if let Ok(ip) = ip_part.parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(v4) if v4_addr.is_empty() => v4_addr = v4.to_string(),
                    IpAddr::V6(v6) if v6_addr.is_empty() => v6_addr = v6.to_string(),
                    _ => {}
                }
            }
        }
    }
    let effective_port = if port == 0 { WARP_DEFAULT_PORT } else { port };
    let public_key = obj
        .get("peers")
        .and_then(Value::as_array)
        .and_then(|p| p.first())
        .and_then(Value::as_object)
        .and_then(|p| p.get("public_key"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(WARP_PUBLIC_KEY);

    let ep_v4 = if family != Some("6") {
        SocketAddr::new(
            IpAddr::V4(WARP_DEFAULT_IPV4.parse::<Ipv4Addr>().unwrap()),
            effective_port,
        )
        .to_string()
    } else {
        String::new()
    };
    let ep_v6 = if family != Some("4") {
        SocketAddr::new(
            IpAddr::V6(WARP_DEFAULT_IPV6.parse::<Ipv6Addr>().unwrap()),
            effective_port,
        )
        .to_string()
    } else {
        String::new()
    };

    Some(json!({
        "private_key": private_key,
        "interface": {
            "addresses": {
                "v4": v4_addr,
                "v6": v6_addr
            }
        },
        "peers": [{
            "public_key": public_key,
            "endpoint": {
                "v4": ep_v4,
                "v6": ep_v6,
                "host": format!("engage.cloudflareclient.com:{effective_port}"),
                "ports": null
            }
        }]
    }))
}

fn wireguard_to_warp_endpoint(obj: &Map<String, Value>, family: Option<&str>) -> Map<String, Value> {
    let port = obj
        .get("peers")
        .and_then(Value::as_array)
        .and_then(|p| p.first())
        .and_then(Value::as_object)
        .and_then(|p| p.get("port"))
        .and_then(Value::as_u64)
        .unwrap_or(0) as u16;

    let mut scanner = Map::new();
    scanner.insert("enabled".to_string(), Value::Bool(true));
    scanner.insert("search_noise".to_string(), Value::Bool(true));
    if port != 0 {
        scanner.insert("ports".to_string(), json!([port]));
    }
    if let Some(fam) = family {
        let want_v4 = fam == "4";
        let cidrs: Vec<&str> = WARP_WIREGUARD_CIDRS
            .iter()
            .copied()
            .filter(|c| c.contains('.') == want_v4)
            .collect();
        if !cidrs.is_empty() {
            scanner.insert("cidrs".to_string(), json!(cidrs));
        }
    }

    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("warp".to_string()));
    if let Some(tag) = obj.get("tag") {
        out.insert("tag".to_string(), tag.clone());
    }
    // Preserve endpoint/dialer fields carried over by Go's `wireGuardToWarpEndpoint`
    for key in [
        "system",
        "name",
        "listen_port",
        "udp_timeout",
        "workers",
        "detour",
        "bind_interface",
        "inet4_bind_address",
        "inet6_bind_address",
        "routing_mark",
        "reuse_addr",
        "netns",
        "connect_timeout",
        "tcp_fast_open",
        "tcp_multi_path",
        "disable_tcp_keep_alive",
        "tcp_keep_alive",
        "tcp_keep_alive_interval",
        "udp_fragment",
        "domain_resolver",
        "network_strategy",
        "network_type",
        "fallback_network_type",
        "fallback_delay",
        "tls_fragment",
        "finalmask",
        "awg",
        "mtu_discovery",
        "fallback_address",
    ] {
        if let Some(v) = obj.get(key) {
            out.insert(key.to_string(), v.clone());
        }
    }
    let has_detour = obj
        .get("detour")
        .and_then(Value::as_str)
        .is_some_and(|d| !d.is_empty());
    if !has_detour {
        if let Some(noise) = obj.get("noise") {
            out.insert("noise".to_string(), noise.clone());
        }
    }
    out.insert("scanner".to_string(), Value::Object(scanner));
    if let Some(mtu) = obj.get("mtu").and_then(Value::as_u64) {
        if mtu != 0 {
            out.insert(
                "mtu".to_string(),
                Value::from((mtu as u32).max(MIN_WARP_MTU)),
            );
        }
    }
    // Embedded `*C.WARPConfig` flattens its fields (`private_key`, `interface`, `peers`) into top-level!
    if let Some(Value::Object(inline)) = warp_inline_config(obj, family, port) {
        for (k, v) in inline {
            out.insert(k, v);
        }
    }
    out
}

/// Patches a WARP/WireGuard endpoint (mirrors Go's `patchWarp`).
/// - `final_stage = false`: used during `ParseConfig` (clears `server`/`server_port` on `warp` and sets `profile.detour`).
/// - `final_stage = true`: used during `BuildConfig` (also converts auto-peer `wireguard` to `warp` endpoint).
pub fn patch_warp_endpoint(endpoint: &mut Value, final_stage: bool) {
    let Some(obj) = endpoint.as_object_mut() else {
        return;
    };
    let typ = obj
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if typ == "warp" {
        obj.remove("server");
        obj.remove("server_port");
        let detour = dial_detour(OUTBOUND_WARP_CONFIG_DETOUR);
        if let Some(profile) = obj.get_mut("profile").and_then(Value::as_object_mut) {
            if detour.is_empty() {
                profile.remove("detour");
            } else {
                profile.insert("detour".to_string(), Value::String(detour.to_string()));
            }
        } else if !detour.is_empty() {
            obj.insert("profile".to_string(), json!({ "detour": detour }));
        }
        return;
    }

    if final_stage && typ == "wireguard" {
        let (family, auto) = wireguard_auto_family(obj);
        if auto {
            *obj = wireguard_to_warp_endpoint(obj, family);
        } else if obj
            .get("detour")
            .and_then(Value::as_str)
            .is_some_and(|d| !d.is_empty())
        {
            obj.remove("noise");
        }
    }
}

/// Patches every `endpoints` entry during `ParseConfig` (`final_stage = false`).
pub fn patch_warp_parse(doc: &mut Value) {
    if let Some(endpoints) = doc.get_mut("endpoints").and_then(Value::as_array_mut) {
        for ep in endpoints.iter_mut() {
            patch_warp_endpoint(ep, false);
        }
    }
}

fn wireguard_overhead(addr: &str) -> u32 {
    if let Ok(ip) = addr.parse::<IpAddr>() {
        let unmapped = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            v4 => v4,
        };
        if unmapped.is_ipv4() {
            return WIREGUARD_IPV4_OVERHEAD;
        }
    }
    WIREGUARD_IPV6_OVERHEAD
}

fn is_warp_ipv6(ip: IpAddr) -> bool {
    let IpAddr::V6(v6) = ip else {
        return false;
    };
    let segs = v6.segments();
    segs[0] == 0x2606 && segs[1] == 0x4700 && (segs[2] == 0x00d0 || segs[2] == 0x00d1)
}

fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

/// Mirrors `fitWireGuardInWireGuard` in `v2/config/wireguard_chain.go`.
pub fn fit_wireguard_in_wireguard(endpoints: &mut [Value]) {
    struct TunnelMeta {
        idx: usize,
        tag: String,
        detour: String,
        warp: bool,
        is_wireguard: bool,
    }

    let mut metas = Vec::new();
    let mut by_tag: HashMap<String, usize> = HashMap::new();

    for (idx, ep) in endpoints.iter_mut().enumerate() {
        let Some(obj) = ep.as_object_mut() else {
            continue;
        };
        let is_wireguard = obj.get("type").and_then(Value::as_str) == Some("wireguard");
        let is_awg = obj.get("type").and_then(Value::as_str) == Some("awg");
        if !is_wireguard && !is_awg {
            continue;
        }
        let mtu = obj.get("mtu").and_then(Value::as_u64).unwrap_or(0) as u32;
        if mtu == 0 {
            obj.insert("mtu".to_string(), Value::from(WIREGUARD_DEFAULT_MTU));
        }
        let tag = obj
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let detour = obj
            .get("detour")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let warp = is_warp_endpoint(obj);
        by_tag.insert(tag.clone(), metas.len());
        metas.push(TunnelMeta {
            idx,
            tag,
            detour,
            warp,
            is_wireguard,
        });
    }

    let tunnel_overhead = |ep: &Value| -> u32 {
        let mut overhead = WIREGUARD_IPV4_OVERHEAD;
        if let Some(peers) = ep.get("peers").and_then(Value::as_array) {
            for p in peers {
                if let Some(addr) = p.get("address").and_then(Value::as_str) {
                    overhead = overhead.max(wireguard_overhead(addr));
                }
            }
        }
        overhead
    };

    for m in &metas {
        if m.detour.is_empty() {
            continue;
        }
        let first_meta = by_tag.get(&m.detour).map(|&i| &metas[i]);
        let replace_v6 = first_meta.is_some_and(|f| f.warp) || is_chain_extra_security_tag(&m.tag);

        if replace_v6 {
            let mut add_fallbacks: Vec<String> = Vec::new();
            let peer_count = endpoints[m.idx]
                .get("peers")
                .and_then(Value::as_array)
                .map(|a| a.len())
                .unwrap_or(0);
            if let Some(peers) = endpoints[m.idx]
                .get_mut("peers")
                .and_then(Value::as_array_mut)
            {
                for p in peers.iter_mut() {
                    if let Some(pobj) = p.as_object_mut() {
                        if let Some(addr_str) = pobj.get("address").and_then(Value::as_str) {
                            if let Ok(parsed) = addr_str.parse::<IpAddr>() {
                                let unmapped = unmap_ip(parsed);
                                if is_warp_ipv6(unmapped) {
                                    if let Ok(rand_ep) =
                                        hiddify_warp::random_warp_endpoint(true, false)
                                    {
                                        pobj.insert(
                                            "address".to_string(),
                                            Value::String(rand_ep.ip().to_string()),
                                        );
                                        if m.is_wireguard && peer_count == 1 {
                                            add_fallbacks.push(unmapped.to_string());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if !add_fallbacks.is_empty() {
                if let Some(obj) = endpoints[m.idx].as_object_mut() {
                    let mut existing: Vec<Value> = match obj.get("fallback_address") {
                        Some(Value::Array(arr)) => arr.clone(),
                        Some(Value::String(s)) if !s.is_empty() => vec![Value::String(s.clone())],
                        _ => Vec::new(),
                    };
                    for fb in add_fallbacks {
                        existing.push(Value::String(fb));
                    }
                    obj.insert("fallback_address".to_string(), Value::Array(existing));
                }
            }
        }

        let Some(first) = first_meta else {
            continue;
        };
        if first.detour.is_empty() {
            let first_ov = tunnel_overhead(&endpoints[first.idx]);
            let cur_first_mtu = endpoints[first.idx]
                .get("mtu")
                .and_then(Value::as_u64)
                .unwrap_or(WIREGUARD_DEFAULT_MTU as u64) as u32;
            let raised = cur_first_mtu.max(NETWORK_MTU.saturating_sub(first_ov));
            if let Some(fobj) = endpoints[first.idx].as_object_mut() {
                fobj.insert("mtu".to_string(), Value::from(raised));
            }
        }
        let first_mtu = endpoints[first.idx]
            .get("mtu")
            .and_then(Value::as_u64)
            .unwrap_or(WIREGUARD_DEFAULT_MTU as u64) as u32;
        let exit_ov = tunnel_overhead(&endpoints[m.idx]);
        let exit_mtu = endpoints[m.idx]
            .get("mtu")
            .and_then(Value::as_u64)
            .unwrap_or(WIREGUARD_DEFAULT_MTU as u64) as u32;
        if exit_mtu.saturating_add(exit_ov) > first_mtu {
            let lowered = first_mtu.saturating_sub(exit_ov);
            if let Some(eobj) = endpoints[m.idx].as_object_mut() {
                eobj.insert("mtu".to_string(), Value::from(lowered));
            }
        }
    }
}

/// Mirrors `warpBehindDetour` in `v2/config/wireguard_chain.go`.
pub fn warp_behind_detour(outbounds: &mut [Value], endpoints: &mut [Value]) {
    for ob in outbounds.iter_mut() {
        let Some(obj) = ob.as_object_mut() else {
            continue;
        };
        if obj.get("type").and_then(Value::as_str) == Some("masque")
            && obj
                .get("detour")
                .and_then(Value::as_str)
                .is_some_and(|d| !d.is_empty())
        {
            if let Some(sc) = obj.get_mut("scanner").and_then(Value::as_object_mut) {
                sc.remove("enabled");
            }
        }
    }
    for ep in endpoints.iter_mut() {
        let Some(obj) = ep.as_object_mut() else {
            continue;
        };
        if obj.get("type").and_then(Value::as_str) != Some("warp") {
            continue;
        }
        if !obj
            .get("detour")
            .and_then(Value::as_str)
            .is_some_and(|d| !d.is_empty())
        {
            continue;
        }
        if let Some(sc) = obj.get_mut("scanner").and_then(Value::as_object_mut) {
            sc.remove("enabled");
            sc.remove("search_noise");
        }
        let has_fallback = match obj.get("fallback_address") {
            Some(Value::Array(arr)) => !arr.is_empty(),
            Some(Value::String(s)) => !s.is_empty(),
            _ => false,
        };
        if !has_fallback {
            let ipv4_only = obj
                .get("peers")
                .and_then(Value::as_array)
                .and_then(|p| p.first())
                .and_then(Value::as_object)
                .and_then(|p| p.get("endpoint"))
                .and_then(Value::as_object)
                .and_then(|e| e.get("v6"))
                .and_then(Value::as_str)
                .is_some_and(|v6| v6.is_empty());
            if let Ok(fallback) = hiddify_warp::random_warp_endpoint(ipv4_only, !ipv4_only) {
                obj.insert(
                    "fallback_address".to_string(),
                    json!([fallback.ip().to_string()]),
                );
            }
        }
    }
}

fn is_nonempty_list_or_str(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Array(arr)) => !arr.is_empty(),
        Some(Value::String(s)) => !s.is_empty(),
        _ => false,
    }
}

fn system_tls_can(tls: &Map<String, Value>, dialer_obj: &Map<String, Value>) -> bool {
    let b = |m: &Map<String, Value>, k: &str| m.get(k).and_then(Value::as_bool).unwrap_or(false);
    let s = |m: &Map<String, Value>, k: &str| {
        m.get(k)
            .and_then(Value::as_str)
            .is_some_and(|v| !v.is_empty())
    };
    if b(tls, "disable_sni")
        || is_nonempty_list_or_str(tls.get("cipher_suites"))
        || is_nonempty_list_or_str(tls.get("curve_preferences"))
        || is_nonempty_list_or_str(tls.get("client_certificate"))
        || s(tls, "client_certificate_path")
        || is_nonempty_list_or_str(tls.get("client_key"))
        || s(tls, "client_key_path")
        || s(tls, "fragment")
        || b(tls, "fragment")
        || b(tls, "record_fragment")
        || b(tls, "kernel_tx")
        || b(tls, "kernel_rx")
        || s(tls, "spoof")
        || s(tls, "spoof_method")
        || tls
            .get("ech")
            .and_then(Value::as_object)
            .is_some_and(|e| b(e, "enabled"))
        || tls
            .get("tls_fragment")
            .and_then(Value::as_object)
            .is_some_and(|f| b(f, "enabled"))
    {
        return false;
    }
    if let Some(tricks) = tls.get("tls_tricks").and_then(Value::as_object) {
        if b(tricks, "mixedcase_sni") || s(tricks, "padding_mode") || s(tricks, "padding_sni") {
            return false;
        }
    }
    if dialer_obj
        .get("tls_fragment")
        .and_then(Value::as_object)
        .is_some_and(|f| b(f, "enabled"))
    {
        return false;
    }
    if let Some(fm) = dialer_obj.get("finalmask").and_then(Value::as_object) {
        if is_nonempty_list_or_str(fm.get("tcp")) || is_nonempty_list_or_str(fm.get("udp")) {
            return false;
        }
    }
    true
}

fn choose_tls_engine_on(
    tls: &mut Map<String, Value>,
    dialer_snapshot: &Map<String, Value>,
    system_engine: &str,
) {
    if !tls.get("enabled").and_then(Value::as_bool).unwrap_or(false) {
        return;
    }
    if tls
        .get("engine")
        .and_then(Value::as_str)
        .is_some_and(|e| !e.is_empty())
    {
        return;
    }
    if tls
        .get("utls")
        .and_then(Value::as_object)
        .and_then(|u| u.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return;
    }
    if tls
        .get("reality")
        .and_then(Value::as_object)
        .and_then(|r| r.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return;
    }
    let has_h3 = match tls.get("alpn") {
        Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some("h3")),
        Some(Value::String(s)) => s == "h3",
        _ => false,
    };
    if has_h3 {
        return;
    }
    if !system_engine.is_empty() && system_tls_can(tls, dialer_snapshot) {
        tls.insert(
            "engine".to_string(),
            Value::String(system_engine.to_string()),
        );
        return;
    }
    tls.insert(
        "utls".to_string(),
        json!({
            "enabled": true,
            "fingerprint": "chrome"
        }),
    );
}

/// Mirrors `chooseTLSEngines` in `v2/config/tls_engine.go`.
pub fn choose_tls_engines(outbounds: &mut [Value], system_engine: &str) {
    for ob in outbounds.iter_mut() {
        let Some(obj) = ob.as_object_mut() else {
            continue;
        };
        let typ = obj.get("type").and_then(Value::as_str).unwrap_or("");
        if !TLS_ENGINE_PROTOCOLS.contains(&typ) {
            continue;
        }
        let transport_type = obj
            .get("transport")
            .and_then(Value::as_object)
            .and_then(|t| t.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if transport_type == "quic" {
            continue;
        }
        // Snapshot dialer-level fields needed by `system_tls_can`.
        let mut dialer_snap = Map::new();
        if let Some(tf) = obj.get("tls_fragment") {
            dialer_snap.insert("tls_fragment".to_string(), tf.clone());
        }
        if let Some(fm) = obj.get("finalmask") {
            dialer_snap.insert("finalmask".to_string(), fm.clone());
        }

        if let Some(tls) = obj.get_mut("tls").and_then(Value::as_object_mut) {
            choose_tls_engine_on(tls, &dialer_snap, system_engine);
        }
        if transport_type == "xhttp" {
            if let Some(dl_tls) = obj
                .get_mut("transport")
                .and_then(Value::as_object_mut)
                .and_then(|t| t.get_mut("download"))
                .and_then(Value::as_object_mut)
                .and_then(|d| d.get_mut("tls"))
                .and_then(Value::as_object_mut)
            {
                choose_tls_engine_on(dl_tls, &dialer_snap, system_engine);
            }
        }
    }
}

/// Mirrors `ProxyDetail` & `ProxyDetails` in `v2/config/proxy_detail.go`.
pub fn proxy_detail_of(obj: &Map<String, Value>) -> String {
    let typ = obj.get("type").and_then(Value::as_str).unwrap_or("");
    if !matches!(typ, "vless" | "vmess" | "trojan") {
        return String::new();
    }
    let transport = match obj
        .get("transport")
        .and_then(Value::as_object)
        .and_then(|t| t.get("type"))
        .and_then(Value::as_str)
    {
        None | Some("") | Some("raw") => "TCP",
        Some("ws") => "WS",
        Some("grpc") => "gRPC",
        Some("http") => "HTTP",
        Some("httpupgrade") => "HTTPUpgrade",
        Some("xhttp") => "XHTTP",
        Some("quic") => "QUIC",
        Some("kcp") | Some("mkcp") => "mKCP",
        Some("xdrive") => "XDrive",
        Some(other) => other,
    };
    let security = match obj.get("tls").and_then(Value::as_object) {
        Some(tls) if tls.get("enabled").and_then(Value::as_bool).unwrap_or(false) => {
            if tls
                .get("reality")
                .and_then(Value::as_object)
                .and_then(|r| r.get("enabled"))
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                "REALITY"
            } else {
                "TLS"
            }
        }
        _ => "",
    };
    if security.is_empty() {
        transport.to_string()
    } else {
        format!("{transport} · {security}")
    }
}

pub fn proxy_details_from_doc(doc: &Value) -> BTreeMap<String, String> {
    let mut details = BTreeMap::new();
    for key in ["outbounds", "endpoints"] {
        if let Some(items) = doc.get(key).and_then(Value::as_array) {
            for item in items {
                if let Some(obj) = item.as_object() {
                    let detail = proxy_detail_of(obj);
                    if !detail.is_empty() {
                        if let Some(tag) = obj.get("tag").and_then(Value::as_str) {
                            details.insert(tag.to_string(), detail);
                        }
                    }
                }
            }
        }
    }
    details
}

/// Builds a balance group outbound for `members` using the goal-based mode in `opt`.
/// Mirrors `balanceGroupOptions` in `v2/config/auto_mode.go`.
pub fn build_balance_group(tag: &str, opt: &HiddifyOptions, members: &[String]) -> Value {
    let (val, _) = build_balance_group_with_mode(tag, opt, members);
    val
}

fn build_balance_group_with_mode<'a>(
    tag: &str,
    opt: &'a HiddifyOptions,
    members: &[String],
) -> (Value, &'a str) {
    let mut balancer_map = Map::new();
    balancer_map.insert("type".to_string(), Value::String("balancer".to_string()));
    balancer_map.insert("tag".to_string(), Value::String(tag.to_string()));
    balancer_map.insert("outbounds".to_string(), json!(members));
    balancer_map.insert("interrupt_exist_connections".to_string(), Value::Bool(true));

    // Goal-based auto modes (`v2/config/auto_mode.go` `36129fff` + `70036760` parity).
    let mut eff_mode = opt.default_proxy.as_str();
    let mut sub_strategy =
        crate::builder::options::normalize_subscription_strategy(&opt.balancer_strategy);
    if sub_strategy == crate::builder::options::DEFAULT_PROXY_FIRST_ALIVE {
        if !matches!(
            eff_mode,
            crate::builder::options::DEFAULT_PROXY_STABLE
                | crate::builder::options::DEFAULT_PROXY_GAMING
                | crate::builder::options::DEFAULT_PROXY_STREAMING
        ) {
            eff_mode = crate::builder::options::DEFAULT_PROXY_FIRST_ALIVE;
        }
        sub_strategy = "";
    }
    match eff_mode {
        crate::builder::options::DEFAULT_PROXY_STABLE => {
            balancer_map.insert(
                "strategy".to_string(),
                Value::String("lowest-delay".to_string()),
            );
            balancer_map.insert("tolerance".to_string(), Value::from(100));
            balancer_map.insert("tolerance_ratio".to_string(), json!(1.0));
        }
        crate::builder::options::DEFAULT_PROXY_FIRST_ALIVE => {
            balancer_map.insert("strategy".to_string(), Value::String("pool".to_string()));
            balancer_map.insert("pool".to_string(), Value::from(1));
        }
        crate::builder::options::DEFAULT_PROXY_GAMING => {
            balancer_map.insert(
                "strategy".to_string(),
                Value::String("lowest-delay".to_string()),
            );
            balancer_map.insert("tolerance".to_string(), Value::from(100));
            balancer_map.insert("tolerance_ratio".to_string(), json!(0.2));
            balancer_map.insert("jitter_weight".to_string(), json!(2.0));
        }
        crate::builder::options::DEFAULT_PROXY_STREAMING => {
            balancer_map.insert(
                "strategy".to_string(),
                Value::String("lowest-delay".to_string()),
            );
            balancer_map.insert("tolerance".to_string(), Value::from(100));
            balancer_map.insert("tolerance_ratio".to_string(), json!(0.3));
            balancer_map.insert("jitter_weight".to_string(), json!(1.0));
        }
        _ => {
            if !sub_strategy.is_empty() {
                balancer_map.insert(
                    "strategy".to_string(),
                    Value::String(sub_strategy.to_string()),
                );
                balancer_map.insert("delay_acceptable_ratio".to_string(), Value::from(2));
            } else {
                balancer_map.insert("strategy".to_string(), Value::String("pool".to_string()));
                balancer_map.insert("tolerance".to_string(), Value::from(100));
                balancer_map.insert("tolerance_ratio".to_string(), json!(0.5));
            }
        }
    }
    (Value::Object(balancer_map), eff_mode)
}

/// Builds the full `outbounds` and `endpoints` lists and returns `main_detour`.
/// Mirrors `setOutbounds` in `v2/config/builder.go`.
pub fn build_outbounds(
    input: &Value,
    opt: &HiddifyOptions,
    ctx: &BuildContext,
) -> Result<(Vec<Value>, Vec<Value>, String), String> {
    let (obs, eps, detour, _) = build_outbounds_with_warnings(input, opt, ctx)?;
    Ok((obs, eps, detour))
}

/// Variant of [`build_outbounds`] that also returns non-fatal warnings (e.g. skipped SNI spoof).
pub fn build_outbounds_with_warnings(
    input: &Value,
    opt: &HiddifyOptions,
    ctx: &BuildContext,
) -> Result<(Vec<Value>, Vec<Value>, String, Vec<String>), String> {
    let mut outbounds = Vec::new();
    let mut endpoints = Vec::new();
    let mut tags = Vec::new();

    let chain_psiphon = chain_uses_psiphon(opt);
    let mut kept_psiphon = String::new();
    let mut removed_psiphon: HashSet<String> = HashSet::new();

    if let Some(in_outbounds) = input.get("outbounds").and_then(Value::as_array) {
        let wanted_psiphon = first_visible_psiphon(in_outbounds);
        for raw_out in in_outbounds {
            let Some(raw_obj) = raw_out.as_object() else {
                continue;
            };
            let tag = raw_obj
                .get("tag")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if is_predefined_outbound_tag(&tag) || is_dns_outbound(raw_obj) {
                continue;
            }
            let mut out = raw_out.clone();
            patch_outbound(&mut out, opt);

            let typ = out
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            match typ.as_str() {
                "block" | "selector" | "urltest" | "custom" => continue,
                _ => {
                    if matches!(tag.as_str(), "direct" | "bypass" | "block") {
                        continue;
                    }
                    if typ == "psiphon" {
                        if chain_psiphon
                            || !kept_psiphon.is_empty()
                            || (!wanted_psiphon.is_empty() && tag != wanted_psiphon)
                        {
                            removed_psiphon.insert(tag);
                            continue;
                        }
                        kept_psiphon = tag.clone();
                    }
                    if !tag.contains("§hide§") {
                        tags.push(tag);
                    }
                    outbounds.push(out);
                }
            }
        }
    }

    if let Some(in_endpoints) = input.get("endpoints").and_then(Value::as_array) {
        for raw_ep in in_endpoints {
            let Some(raw_obj) = raw_ep.as_object() else {
                continue;
            };
            let tag = raw_obj
                .get("tag")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if is_predefined_outbound_tag(&tag) {
                continue;
            }
            let mut ep = raw_ep.clone();
            patch_warp_endpoint(&mut ep, true);
            let selectable = ep
                .as_object()
                .map_or(false, is_proxy_endpoint);
            if selectable && !tag.contains("§hide§") {
                tags.push(tag);
            }
            endpoints.push(ep);
        }
    }

    redirect_removed_psiphon(&mut outbounds, &mut endpoints, &removed_psiphon, &kept_psiphon);
    let main_detour = set_chain_hop(opt, &mut outbounds, &mut endpoints)?;
    fit_wireguard_in_wireguard(&mut endpoints);
    warp_behind_detour(&mut outbounds, &mut endpoints);
    let warnings = patch_outbounds_tls_spoof(&mut outbounds, opt, ctx);

    let system_engine = if opt.use_system_tls_engine.unwrap_or(true) {
        ctx.system_tls_engine.as_str()
    } else {
        ""
    };
    choose_tls_engines(&mut outbounds, system_engine);

    if tags.is_empty() {
        if tailnet_tag(&endpoints).is_some() {
            return Err("profile has no usable outbound: its Tailscale endpoint has no exit_node, so it reaches only the tailnet; add a proxy or set exit_node".to_string());
        }
        return Err("profile has no usable outbound".to_string());
    }

    let mut default_select = tags[0].clone();
    for tag in &tags {
        if tag.contains("§default§") {
            default_select = "§default§".to_string();
        }
    }

    let url_test = json!({
        "type": "balancer",
        "tag": OUTBOUND_URL_TEST_TAG,
        "outbounds": tags,
        "tolerance": BALANCER_TOLERANCE,
        "tolerance_ratio": BALANCER_TOLERANCE_RATIO,
        "interrupt_exist_connections": true,
        "strategy": "lowest-delay",
        "delay_acceptable_ratio": 2
    });

    let (balancer, eff_mode) = build_balance_group_with_mode(OUTBOUND_ROUND_ROBIN_TAG, opt, &tags);

    let mut selector_tags = tags.clone();
    if tags.len() > 1 {
        let mut prefix = vec![balancer, url_test];
        prefix.extend(outbounds);
        outbounds = prefix;

        let mut st = vec![
            OUTBOUND_URL_TEST_TAG.to_string(),
            OUTBOUND_ROUND_ROBIN_TAG.to_string(),
        ];
        st.extend(selector_tags);
        selector_tags = st;

        if crate::builder::options::starts_on_balance(eff_mode) {
            default_select = OUTBOUND_ROUND_ROBIN_TAG.to_string();
        } else if eff_mode == DEFAULT_PROXY_FIRST {
            // keep first tag
        } else {
            default_select = OUTBOUND_URL_TEST_TAG.to_string();
        }
    }

    let selector = json!({
        "type": "selector",
        "tag": OUTBOUND_SELECT_TAG,
        "outbounds": selector_tags,
        "default": default_select,
        "interrupt_exist_connections": true
    });

    let mut final_outbounds = Vec::with_capacity(outbounds.len() + 3);
    final_outbounds.push(selector);
    final_outbounds.extend(outbounds);
    final_outbounds.push(json!({
        "type": "direct",
        "tag": OUTBOUND_DIRECT_TAG
    }));

    let mut df_frag = Map::new();
    df_frag.insert("enabled".to_string(), Value::Bool(true));
    insert_str_nonempty(&mut df_frag, "size", &opt.tls_tricks.fragment_size);
    insert_str_nonempty(&mut df_frag, "sleep", &opt.tls_tricks.fragment_sleep);
    final_outbounds.push(json!({
        "type": "direct",
        "tag": OUTBOUND_DIRECT_FRAGMENT_TAG,
        "tls_fragment": Value::Object(df_frag)
    }));

    Ok((final_outbounds, endpoints, main_detour, warnings))
}
