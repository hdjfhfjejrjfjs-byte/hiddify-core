//! Pure-Rust share-link to sing-box JSON converter (`ray2sing`).
//!
//! 1:1 equivalent to `github.com/hiddify/ray2sing/ray2sing` (`convert.go`, `h_ipv6_hint.go`,
//! and `wasm.go`). Supports all 40+ proxy and censorship-resistant tunnel schemes,
//! multi-hop `" -> "` chains, OpenVPN `.ovpn`, WireGuard/AmneziaWG `.conf`, Base64/HTML
//! decoding, finalmask validation, and `experimental.monitoring.ipv6_declared`.

pub mod common;
pub mod finalmask;
pub mod protocols;
pub mod tunnels;
pub mod v2ray;
pub mod wireguard;
pub mod xray_outbounds;

use common::{
    decode_base64_if_needed, expand_decoded_config, parse_go_url, parse_query_pairs,
    unescape_html_ampersand,
};
use finalmask::apply_finalmask;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use tunnels::{
    aether_singbox, dnst_singbox, dnstt_singbox, expand_aether_link, expand_dnst_link,
    expand_inner_links, expand_slipnet_link, masque_link_singbox, masterdns_singbox,
    slipnet_singbox, soar_singbox, MasqueResult,
};
use wireguard::{
    awg_singbox, awg_singbox_txt, disable_masque_scanner, is_openvpn_profile, openvpn_singbox,
    parse_ovpn, warp_behind_detour, warp_singbox,
};

enum OutEnd {
    Outbound(Map<String, Value>),
    Endpoint(Map<String, Value>),
}

fn expand_links(config: &str) -> String {
    let s1 = expand_aether_link(config);
    let s2 = expand_inner_links(&s1);
    let s3 = expand_slipnet_link(&s2);
    expand_dnst_link(&s3)
}

fn is_subscription_info_entry(config: &str) -> bool {
    let Ok(u) = parse_go_url(config) else {
        return false;
    };
    parse_query_pairs(&u.raw_query)
        .into_iter()
        .any(|(k, v)| k == "sni" && v == "fake_ip_for_sub_link")
}

fn ipv6_hint(link: &str) -> Option<bool> {
    let u = parse_go_url(link).ok()?;
    if u.scheme.is_empty() {
        return None;
    }
    let val = parse_query_pairs(&u.raw_query)
        .into_iter()
        .find(|(k, _)| k == "ipv6")
        .map(|(_, v)| v.to_lowercase())?;
    match val.as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn process_single_config(config: &str, _use_xray_when_possible: bool) -> Result<OutEnd, String> {
    let mut outend = if config.starts_with("masque://") {
        match masque_link_singbox(config)? {
            MasqueResult::Outbound(o) => OutEnd::Outbound(o),
            MasqueResult::Endpoint(e) => OutEnd::Endpoint(e),
        }
    } else if config.starts_with("vmess://") || config.starts_with("svmess://") {
        OutEnd::Outbound(v2ray::vmess_singbox(config)?)
    } else if config.starts_with("vless://") || config.starts_with("svless://") {
        OutEnd::Outbound(v2ray::vless_singbox(config)?)
    } else if config.starts_with("trojan://") || config.starts_with("strojan://") {
        OutEnd::Outbound(v2ray::trojan_singbox(config)?)
    } else if config.starts_with("ss://") {
        OutEnd::Outbound(protocols::shadowsocks_singbox(config)?)
    } else if config.starts_with("tuic://") {
        OutEnd::Outbound(protocols::tuic_singbox(config)?)
    } else if config.starts_with("juicity://") {
        OutEnd::Outbound(protocols::juicity_singbox(config)?)
    } else if config.starts_with("gooserelay://") {
        OutEnd::Outbound(protocols::gooserelay_singbox(config)?)
    } else if config.starts_with("sq://") || config.starts_with("shadowquic://") {
        OutEnd::Outbound(protocols::shadowquic_singbox(config)?)
    } else if config.starts_with("hysteria://") {
        OutEnd::Outbound(protocols::hysteria_singbox(config)?)
    } else if config.starts_with("hysteria2://") || config.starts_with("hy2://") {
        OutEnd::Outbound(protocols::hysteria2_singbox(config)?)
    } else if config.starts_with("ssh://") {
        OutEnd::Outbound(protocols::ssh_singbox(config)?)
    } else if config.starts_with("naive://")
        || config.starts_with("naive+https://")
        || config.starts_with("naive+quic://")
    {
        OutEnd::Outbound(protocols::naive_singbox(config)?)
    } else if config.starts_with("anytls://") {
        OutEnd::Outbound(protocols::anytls_singbox(config)?)
    } else if config.starts_with("snell://") {
        OutEnd::Outbound(protocols::snell_singbox(config)?)
    } else if config.starts_with("ssconf://") {
        OutEnd::Outbound(protocols::beepass_singbox(config)?)
    } else if config.starts_with("direct://") {
        OutEnd::Outbound(protocols::direct_singbox(config)?)
    } else if config.starts_with("socks://") {
        OutEnd::Outbound(protocols::socks_singbox(config)?)
    } else if config.starts_with("phttp://") || config.starts_with("http://") {
        OutEnd::Outbound(protocols::http_singbox(config)?)
    } else if config.starts_with("phttps://") || config.starts_with("https://") {
        OutEnd::Outbound(protocols::https_singbox(config)?)
    } else if config.starts_with("xvmess://") {
        OutEnd::Outbound(xray_outbounds::vmess_xray(config)?)
    } else if config.starts_with("xvless://") {
        OutEnd::Outbound(xray_outbounds::vless_xray(config)?)
    } else if config.starts_with("xtrojan://") {
        OutEnd::Outbound(xray_outbounds::trojan_xray(config)?)
    } else if config.starts_with("xdirect://") {
        OutEnd::Outbound(xray_outbounds::direct_xray(config)?)
    } else if config.starts_with("mieru://") || config.starts_with("mierus://") {
        OutEnd::Outbound(protocols::mieru_singbox(config)?)
    } else if config.starts_with("psiphon://") {
        OutEnd::Outbound(protocols::psiphon_singbox(config)?)
    } else if config.starts_with("dnstt://") {
        OutEnd::Outbound(dnstt_singbox(config)?)
    } else if config.starts_with("masterdns://") {
        OutEnd::Outbound(masterdns_singbox(config)?)
    } else if config.starts_with("soar://") {
        OutEnd::Outbound(soar_singbox(config)?)
    } else if config.starts_with("slipnet://") || config.starts_with("slipnet-enc://") {
        OutEnd::Outbound(slipnet_singbox(config)?)
    } else if config.starts_with("dnst://") {
        OutEnd::Outbound(dnst_singbox(config)?)
    } else if config.starts_with("aether://") {
        OutEnd::Outbound(aether_singbox(config)?)
    } else if config.starts_with("tor://") {
        OutEnd::Outbound(protocols::tor_singbox(config)?)
    } else if config.starts_with("wg://")
        || config.starts_with("wireguard://")
        || config.starts_with("awg://")
    {
        OutEnd::Endpoint(awg_singbox(config)?)
    } else if config.starts_with("warp://") {
        OutEnd::Endpoint(warp_singbox(config)?)
    } else if config.starts_with("[Interface]") {
        OutEnd::Endpoint(awg_singbox_txt(config)?)
    } else if config.starts_with("ovpn://") {
        OutEnd::Endpoint(openvpn_singbox(config)?)
    } else {
        return Err("Not supported config type".to_string());
    };

    match &mut outend {
        OutEnd::Outbound(obj) | OutEnd::Endpoint(obj) => {
            apply_finalmask(config, obj)?;
            let tag_empty = obj
                .get("tag")
                .and_then(Value::as_str)
                .map(str::is_empty)
                .unwrap_or(true);
            if tag_empty {
                if let Some(typ) = obj.get("type").and_then(Value::as_str).map(str::to_string) {
                    obj.insert("tag".to_string(), Value::String(typ));
                }
            }
        }
    }

    Ok(outend)
}

pub fn generate_config_lite(input: &str, use_xray_when_possible: bool) -> Result<Value, String> {
    if is_openvpn_profile(input) {
        let mut ep = parse_ovpn(input, "", "", "")?;
        let tag = ep.get("tag").and_then(Value::as_str).unwrap_or("").to_string();
        ep.insert("tag".to_string(), Value::String(format!("{tag} § 0")));
        let mut root = Map::new();
        root.insert("endpoints".to_string(), Value::Array(vec![Value::Object(ep)]));
        return Ok(Value::Object(root));
    }

    let config_array = expand_decoded_config(input);
    let mut outbounds: Vec<Value> = Vec::new();
    let mut endpoints: Vec<Value> = Vec::new();
    let mut declared_ipv6: BTreeMap<String, bool> = BTreeMap::new();
    let mut counter: usize = 0;

    for raw_cfg in config_array {
        if raw_cfg.len() < 5 || raw_cfg.starts_with('#') || raw_cfg.starts_with('/') {
            continue;
        }
        let mut detour_tag = String::new();
        let unescaped = unescape_html_ampersand(&raw_cfg);
        let expanded = expand_links(&unescaped);
        let chains: Vec<&str> = expanded.split(" -> ").collect();

        for chain1 in chains.into_iter().rev() {
            let (chain, _) = decode_base64_if_needed(chain1);
            if is_subscription_info_entry(&chain) {
                continue;
            }
            let Ok(mut outend) = process_single_config(&chain, use_xray_when_possible) else {
                continue;
            };

            let base_tag = match &outend {
                OutEnd::Outbound(m) | OutEnd::Endpoint(m) => {
                    m.get("tag").and_then(Value::as_str).unwrap_or("").to_string()
                }
            };
            let final_tag = format!("{base_tag} § {counter}");

            if let Some(carried) = ipv6_hint(&chain) {
                declared_ipv6.insert(final_tag.clone(), carried);
            }

            match &mut outend {
                OutEnd::Outbound(obj) => {
                    obj.insert("tag".to_string(), Value::String(final_tag.clone()));
                    if !detour_tag.is_empty() {
                        obj.insert("detour".to_string(), Value::String(detour_tag.clone()));
                        disable_masque_scanner(obj);
                    }
                    detour_tag = final_tag;
                    outbounds.push(Value::Object(std::mem::take(obj)));
                }
                OutEnd::Endpoint(obj) => {
                    obj.insert("tag".to_string(), Value::String(final_tag.clone()));
                    if !detour_tag.is_empty() {
                        obj.insert("detour".to_string(), Value::String(detour_tag.clone()));
                        warp_behind_detour(obj);
                    }
                    detour_tag = final_tag;
                    endpoints.push(Value::Object(std::mem::take(obj)));
                }
            }
            counter += 1;
        }
    }

    if outbounds.is_empty() && endpoints.is_empty() {
        return Err("No outbounds found".to_string());
    }

    let mut root = Map::new();
    if !outbounds.is_empty() {
        root.insert("outbounds".to_string(), Value::Array(outbounds));
    }
    if !endpoints.is_empty() {
        root.insert("endpoints".to_string(), Value::Array(endpoints));
    }
    if !declared_ipv6.is_empty() {
        let mut ip_map = Map::new();
        for (k, v) in declared_ipv6 {
            ip_map.insert(k, Value::Bool(v));
        }
        let mut mon = Map::new();
        mon.insert("ipv6_declared".to_string(), Value::Object(ip_map));
        let mut exp = Map::new();
        exp.insert("monitoring".to_string(), Value::Object(mon));
        root.insert("experimental".to_string(), Value::Object(exp));
    }

    Ok(Value::Object(root))
}

/// Primary entrypoint equivalent to `ray2sing.Ray2Singbox(ctx, configs, useXrayWhenPossible)`.
pub fn ray_to_singbox_json(configs: &str, use_xray_when_possible: bool) -> Result<String, String> {
    let (decoded, _) = decode_base64_if_needed(configs);
    let val = generate_config_lite(&decoded, use_xray_when_possible)?;
    serde_json::to_string(&val).map_err(|e| e.to_string())
}

/// Feature-gated WASM-friendly entrypoint matching `ray2sing/wasm.go`.
#[cfg(feature = "wasm")]
pub fn ray2singbox_wasm(input: &str) -> Result<String, String> {
    ray_to_singbox_json(input, false)
}

#[cfg(test)]
mod shadowquic_tests {
    use super::*;

    #[test]
    fn parse_shadowquic_links() {
        let link = "sq://alice:secret@example.com:8443?sni=example.com&alpn=h3,h2&congestion_control=bbr&zero_rtt=1#SQ-Node";
        let val = generate_config_lite(link, false).expect("parse sq:// link");
        let obs = val["outbounds"].as_array().expect("outbounds array");
        assert_eq!(obs.len(), 1);
        let ob = &obs[0];
        assert_eq!(ob["type"], "shadowquic");
        assert_eq!(ob["server"], "example.com");
        assert_eq!(ob["server_port"], 8443);
        assert_eq!(ob["username"], "alice");
        assert_eq!(ob["password"], "secret");
        assert_eq!(ob["congestion_control"], "bbr");
        assert_eq!(ob["zero_rtt_handshake"], true);
        assert_eq!(ob["udp_over_stream"], true);
        assert_eq!(ob["server_name"], "example.com");
        assert_eq!(ob["alpn"], serde_json::json!(["h3", "h2"]));

        let link2 = "shadowquic://user:pass@sq.example.com?sni=www.example.com&udp_mode=datagram&cc=BBR";
        let val2 = generate_config_lite(link2, false).expect("parse shadowquic:// datagram link");
        let ob2 = &val2["outbounds"][0];
        assert_eq!(ob2["server_port"], 443);
        assert!(ob2.get("udp_over_stream").is_none());
        assert!(ob2.get("zero_rtt_handshake").is_none());
        assert_eq!(ob2["congestion_control"], "bbr");

        assert!(
            protocols::shadowquic_singbox("sq://user@sq.example.com:443?sni=www.example.com")
                .is_err()
        );
    }

    #[test]
    fn parse_snell_v5_and_gooserelay_links() {
        let snell_v5 = "snell://psk1@203.0.113.10:8443?version=5&obfs=tls&obfs-host=example.com#s5";
        let sv = generate_config_lite(snell_v5, false).expect("parse snell v5");
        let sob = &sv["outbounds"][0];
        assert_eq!(sob["type"], "snell");
        assert_eq!(sob["version"], 4);
        assert_eq!(sob["psk"], "psk1");
        assert_eq!(sob["obfs_mode"], "tls");
        assert_eq!(sob["obfs_host"], "example.com");

        let key = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let goose1 = format!(
            "gooserelay://{key}@216.239.38.120:443?script=AKfyc1,AKfyc2&sni=www.google.com,mail.google.com#my%20goose"
        );
        let gv1 = generate_config_lite(&goose1, false).expect("parse full gooserelay link");
        let gob1 = &gv1["outbounds"][0];
        assert_eq!(gob1["type"], "gooserelay");
        assert!(gob1["tag"].as_str().unwrap().starts_with("my goose"));
        assert_eq!(gob1["tunnel_key"], key);
        assert_eq!(gob1["google_host"], "216.239.38.120:443");
        assert_eq!(gob1["script_keys"], serde_json::json!(["AKfyc1", "AKfyc2"]));
        assert_eq!(
            gob1["sni"],
            serde_json::json!(["www.google.com", "mail.google.com"])
        );

        let goose_short = format!(
            "gooserelay://{key}@?script=https://script.google.com/macros/s/AKfyc1/exec#g1"
        );
        let gv2 = generate_config_lite(&goose_short, false).expect("parse short gooserelay link");
        let gob2 = &gv2["outbounds"][0];
        assert!(gob2.get("google_host").is_none());
        assert_eq!(gob2["tunnel_key"], key);
        assert_eq!(gob2["script_keys"], serde_json::json!(["AKfyc1"]));
    }
}
