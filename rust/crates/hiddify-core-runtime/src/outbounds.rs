use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use hiddify_config_conv::builder::chain::{is_chain_extra_security_tag, is_chain_unblocker_tag};
use prost_types::Timestamp;
use sing_box::Box as SingBox;
use sing_box_common::adapter::{Outbound, OutboundGroup as AdapterGroup, ProxyStatus};
use sing_box_common::monitoring::{ProxyIpInfo, URLTestHistory};
use sing_box_option::constant::TYPE_SELECTOR;
use sing_box_option::security::{endpoint_specific_insecure_reason, outbound_insecure_reason};

use crate::proto::hcore::{IpInfo, OutboundGroup, OutboundGroupList, OutboundInfo, Status};
use crate::speedtest::{SpeedDirection, SpeedTestManager};
use crate::used::UsedMarksManager;

pub const OUTBOUND_SELECT_TAG: &str = "select";

pub fn trim_tag_name(tag: &str) -> String {
    tag.split('§')
        .next()
        .unwrap_or(tag)
        .trim()
        .to_string()
}

pub fn is_chain_tag(tag: &str) -> bool {
    is_chain_extra_security_tag(tag)
        || is_chain_unblocker_tag(tag)
        || tag.starts_with("§chain-extra-security")
        || tag.starts_with("§chain-unblocker")
        || tag.contains("§chain")
}

fn map_proxy_status(s: ProxyStatus) -> i32 {
    match s {
        ProxyStatus::Ready => Status::Ready as i32,
        ProxyStatus::Connecting => Status::Connecting as i32,
        ProxyStatus::Reconnecting => Status::Reconnecting as i32,
        ProxyStatus::Searching => Status::Searching as i32,
        ProxyStatus::Failed => Status::Failed as i32,
        ProxyStatus::Registering => Status::Registering as i32,
    }
}

pub fn resolve_active_outbound(box_inst: &SingBox, start_tag: &str) -> String {
    let om = box_inst.outbound_manager();
    let mon = box_inst.monitoring();
    let mut tag = start_tag.to_string();
    for _ in 0..8 {
        let Some(ob) = om.outbound(&tag) else {
            return tag;
        };
        let Some(grp) = ob.as_group() else {
            return tag;
        };
        let mut next = grp.now_selected();
        if next.is_empty() {
            // Pick fastest tested member if group hasn't selected yet
            let mut best = String::new();
            let mut best_delay = u16::MAX;
            for m in grp.all_members() {
                if let Some(h) = mon.history(&m) {
                    if h.is_alive() && h.delay_ms < best_delay {
                        best_delay = h.delay_ms;
                        best = m;
                    }
                }
            }
            next = best;
        }
        if next.is_empty() || next == tag {
            return tag;
        }
        tag = next;
    }
    tag
}

pub fn current_outbound_display(box_inst: &SingBox) -> String {
    let om = box_inst.outbound_manager();
    let Some(sel_ob) = om.outbound(OUTBOUND_SELECT_TAG) else {
        return String::new();
    };
    let Some(sel_grp) = sel_ob.as_group() else {
        return String::new();
    };
    let current = sel_grp.now_selected();
    if current.is_empty() {
        return String::new();
    }
    let mut display = trim_tag_name(&current);
    if let Some(inner_ob) = om.outbound(&current) {
        if let Some(inner_grp) = inner_ob.as_group() {
            if !inner_grp.is_spreading_balancer() {
                let via = inner_grp.now_selected();
                if !via.is_empty() {
                    display = format!("{display}→{}", trim_tag_name(&via));
                }
            }
        }
    }
    display
}

pub fn find_chain_hop(box_inst: &SingBox) -> Option<String> {
    let om = box_inst.outbound_manager();
    let mut tags = Vec::new();
    let mut members = HashSet::new();
    for ob in om.outbounds() {
        if !is_chain_tag(ob.tag()) {
            continue;
        }
        tags.push(ob.tag().to_string());
        if let Some(grp) = ob.as_group() {
            for m in grp.all_members() {
                members.insert(m);
            }
        }
    }
    for mut tag in tags {
        if members.contains(&tag) {
            continue;
        }
        for _ in 0..3 {
            let Some(ob) = om.outbound(&tag) else {
                break;
            };
            let Some(grp) = ob.as_group() else {
                return Some(tag);
            };
            let mut next = grp.now_selected();
            if next.is_empty() {
                next = grp.all_members().into_iter().next().unwrap_or_default();
            }
            if next.is_empty() || next == tag {
                break;
            }
            tag = next;
        }
    }
    None
}

pub fn collect_chain_leaf_hops(box_inst: &SingBox) -> Vec<String> {
    let om = box_inst.outbound_manager();
    let mut hops = Vec::new();
    for ob in om.outbounds() {
        if is_chain_tag(ob.tag()) && ob.as_group().is_none() {
            hops.push(ob.tag().to_string());
        }
    }
    hops
}

fn extract_host_port_insecure(
    running_opts: &sing_box_option::Options,
    tag: &str,
    is_group: bool,
) -> (String, u32, String) {
    if is_group {
        return (String::new(), 0, String::new());
    }
    if let Some(ob) = running_opts.outbounds.iter().find(|o| o.tag == tag) {
        let insecure = outbound_insecure_reason(ob).to_string();
        let (host, port) = if let Ok(val) = serde_json::to_value(ob) {
            extract_json_server(&val)
        } else {
            (String::new(), 0)
        };
        return (host, u32::from(port), insecure);
    }
    if let Some(ep) = running_opts.endpoints.iter().find(|e| e.tag == tag) {
        let insecure = endpoint_specific_insecure_reason(&ep.specific).to_string();
        let (host, port) = if let Ok(val) = serde_json::to_value(ep) {
            extract_json_server(&val)
        } else {
            (String::new(), 0)
        };
        return (host, u32::from(port), insecure);
    }
    (String::new(), 0, String::new())
}

fn extract_json_server(val: &serde_json::Value) -> (String, u16) {
    if let Some(inner) = val.get("outbound") {
        let (h, p) = extract_json_server(inner);
        if !h.is_empty() || p != 0 {
            return (h, p);
        }
    }
    if let Some(inner_ep) = val.get("endpoint") {
        if inner_ep.is_object() {
            let (h, p) = extract_json_server(inner_ep);
            if !h.is_empty() || p != 0 {
                return (h, p);
            }
        }
    }
    if let Some(peers) = val.get("peers").and_then(|v| v.as_array()) {
        if let Some(first) = peers.first() {
            let host = first
                .get("address")
                .or_else(|| first.get("server"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let port = first
                .get("port")
                .or_else(|| first.get("server_port"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as u16;
            return (host, port);
        }
    }
    let host = val
        .get("server")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let port = val
        .get("server_port")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u16;
    (host, port)
}

pub fn proxy_use_key(box_inst: &SingBox, tag: &str) -> String {
    let addr = box_inst.outbound_manager().server_address(tag);
    if addr.is_empty() {
        tag.to_string()
    } else {
        format!("{tag}|{addr}")
    }
}

fn map_ip_info(info: &ProxyIpInfo, from_cache: bool) -> IpInfo {
    IpInfo {
        ip: info.ip.clone(),
        country_code: info.country_code.clone(),
        region: info.region.clone(),
        city: info.city.clone(),
        asn: info.asn,
        org: info.org.clone(),
        latitude: info.latitude,
        longitude: info.longitude,
        postal_code: info.postal_code.clone(),
        from_cache,
    }
}

fn map_server_ip_info(info: &ProxyIpInfo, from_cache: bool, protected: bool) -> IpInfo {
    let mut msg = map_ip_info(info, from_cache);
    if protected {
        msg.ip.clear();
        msg.region.clear();
        msg.city.clear();
        msg.latitude = 0.0;
        msg.longitude = 0.0;
        msg.postal_code.clear();
    }
    msg
}

pub fn build_outbound_group_list(
    box_inst: &SingBox,
    speed_mgr: &SpeedTestManager,
    only_main: bool,
) -> OutboundGroupList {
    build_outbound_group_list_with_options(box_inst, speed_mgr, None, false, only_main)
}

pub fn build_outbound_group_list_with_options(
    box_inst: &SingBox,
    speed_mgr: &SpeedTestManager,
    used_mgr: Option<&UsedMarksManager>,
    protected: bool,
    only_main: bool,
) -> OutboundGroupList {
    let om = box_inst.outbound_manager();
    let mon = box_inst.monitoring();
    let conn_mgr = box_inst.router().connection_manager();
    let histories: BTreeMap<String, URLTestHistory> = mon.all_histories();
    let running_opts = box_inst.running_options();

    let mut cache: HashMap<String, OutboundInfo> = HashMap::new();

    let build_item = |tag: &str, cache: &mut HashMap<String, OutboundInfo>| -> Option<OutboundInfo> {
        if let Some(existing) = cache.get(tag) {
            return Some(existing.clone());
        }
        let ob: Arc<dyn Outbound> = om.outbound(tag)?;
        let grp_opt: Option<&dyn AdapterGroup> = ob.as_group();
        let is_group = grp_opt.is_some();
        let group_selected_tag = grp_opt.map(|g| g.now_selected());
        let group_selected_tag_display = if let Some(grp) = grp_opt {
            if grp.is_spreading_balancer() {
                grp.balancer_strategy_name().map(str::to_string)
            } else {
                let leaf = resolve_active_outbound(box_inst, tag);
                if leaf != tag && !leaf.is_empty() {
                    Some(trim_tag_name(&leaf))
                } else {
                    None
                }
            }
        } else {
            None
        };

        let effective_hist_tag = if is_group {
            resolve_active_outbound(box_inst, tag)
        } else {
            tag.to_string()
        };
        let hist = histories.get(&effective_hist_tag).or_else(|| histories.get(tag));

        let (host, port, insecure_reason) = extract_host_port_insecure(&running_opts, tag, is_group);
        let is_secure = insecure_reason.is_empty();
        let (up_bytes, down_bytes) = conn_mgr.outbound_traffic(tag);

        let mut url_test_time = None;
        let mut url_test_delay = 0i32;
        let mut sort_delay = 0i32;
        let mut error = String::new();
        let mut ipinfo = None;
        let mut server_ipinfo = None;

        if let Some(h) = hist {
            if h.timestamp_unix_ms > 0 {
                url_test_time = Some(Timestamp {
                    seconds: (h.timestamp_unix_ms / 1000) as i64,
                    nanos: ((h.timestamp_unix_ms % 1000) * 1_000_000) as i32,
                });
            }
            url_test_delay = i32::from(h.delay_ms);
            sort_delay = url_test_delay;
            if h.is_from_cache {
                url_test_delay = 0;
            } else if let Some(ref e) = h.error {
                error = e.clone();
            }
            if let Some(ref info) = h.ip_info {
                ipinfo = Some(map_ip_info(info, info.from_cache || h.ip_info_from_cache));
            } else if h.exit_ip.is_some() || !h.country_code.is_empty() {
                ipinfo = Some(IpInfo {
                    ip: h.exit_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                    country_code: h.country_code.clone(),
                    from_cache: h.is_from_cache,
                    ..Default::default()
                });
            }
            if let Some(ref sinfo) = h.server_ip_info {
                server_ipinfo = Some(map_server_ip_info(
                    sinfo,
                    sinfo.from_cache || h.server_ip_info_from_cache,
                    protected,
                ));
            }
        }
        if let Some(st_err) = ob.status_error() {
            if !st_err.is_empty() {
                error = st_err;
            }
        }

        let speed_tag = if is_group {
            resolve_active_outbound(box_inst, tag)
        } else {
            tag.to_string()
        };
        let (up_spd, up_testing, up_queued, up_cached) =
            speed_mgr.speed_info_full(SpeedDirection::Upload, &speed_tag);
        let (dn_spd, dn_testing, dn_queued, dn_cached) =
            speed_mgr.speed_info_full(SpeedDirection::Download, &speed_tag);
        let last_use = if is_group {
            0
        } else {
            used_mgr
                .map(|u| u.last_use(&proxy_use_key(box_inst, tag)))
                .unwrap_or(0)
        };

        let detour = if ob.dependencies().len() == 1 {
            ob.dependencies()[0].clone()
        } else {
            String::new()
        };
        let resting = !is_group && !mon.keep_top().is_kept(tag);
        let deep_search_available = matches!(ob.outbound_type(), "warp" | "psiphon" | "masque")
            && ob.status() == ProxyStatus::Failed;

        let info = OutboundInfo {
            tag: tag.to_string(),
            r#type: ob.outbound_type().to_string(),
            url_test_time,
            url_test_delay,
            ipinfo,
            is_selected: false,
            is_group,
            group_selected_tag,
            group_selected_tag_display,
            is_secure,
            is_visible: !tag.contains("§hide§"),
            port,
            host,
            tag_display: trim_tag_name(tag),
            upload: up_bytes as i64,
            download: down_bytes as i64,
            detour,
            status: map_proxy_status(ob.status()),
            upload_speed: up_spd,
            upload_testing: up_testing,
            download_speed: dn_spd,
            download_testing: dn_testing,
            upload_speed_cached: up_cached,
            download_speed_cached: dn_cached,
            error,
            sort_delay,
            resting,
            insecure_reason,
            deep_search_available,
            needs_upgrade: Vec::new(),
            last_use,
            server_ipinfo,
            upload_queued: up_queued,
            download_queued: dn_queued,
        };
        cache.insert(tag.to_string(), info.clone());
        Some(info)
    };

    let mut groups = Vec::new();
    for ob in om.outbounds() {
        let Some(grp) = ob.as_group() else {
            continue;
        };
        let mut selected_tag = grp.now_selected();
        if selected_tag.is_empty() {
            let resolved = resolve_active_outbound(box_inst, ob.tag());
            if resolved != ob.tag() {
                selected_tag = resolved;
            }
        }
        let mut items = Vec::new();
        for member_tag in grp.all_members() {
            if only_main && member_tag != selected_tag {
                continue;
            }
            if let Some(mut item_info) = build_item(&member_tag, &mut cache) {
                item_info.is_selected = member_tag == selected_tag;
                item_info.is_visible = !member_tag.contains("§hide§");
                items.push(item_info);
            }
        }
        if items.is_empty() {
            continue;
        }
        groups.push(OutboundGroup {
            tag: ob.tag().to_string(),
            r#type: ob.outbound_type().to_string(),
            selected: selected_tag,
            selectable: ob.outbound_type() == TYPE_SELECTOR,
            is_expand: false,
            items,
            keep_top_picking: false,
        });
    }

    let chain_hop = if only_main {
        find_chain_hop(box_inst).and_then(|hop| build_item(&hop, &mut cache))
    } else {
        None
    };

    OutboundGroupList {
        items: groups,
        chain_hop,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sing_box_option::Options;

    #[test]
    fn chain_tag_matches_real_extra_security_and_unblocker_tags() {
        assert!(is_chain_tag("🔒 Extra Security · WARP · Auto §hide§"));
        assert!(is_chain_tag("🔒 Extra Security · Psiphon §hide§"));
        assert!(is_chain_tag("🔒 Extra Security · Selectable §hide§"));
        assert!(is_chain_tag("🔓 Unblocker · Psiphon §hide§"));
        assert!(!is_chain_tag("select"));
        assert!(!is_chain_tag("auto"));
        assert_eq!(
            trim_tag_name("🔒 Extra Security · WARP · Auto §hide§"),
            "🔒 Extra Security · WARP · Auto"
        );
    }

    #[tokio::test]
    async fn find_chain_hop_resolves_warp_and_psiphon_hops() {
        let warp_cfg = r#"{
            "endpoints": [
                {
                    "type": "warp",
                    "tag": "🔒 Extra Security · WARP · Auto §hide§",
                    "detour": "select",
                    "mode": "auto"
                }
            ],
            "outbounds": [
                { "type": "socks", "tag": "node-1", "server": "127.0.0.1", "server_port": 1080 },
                { "type": "selector", "tag": "select", "outbounds": ["node-1"], "default": "node-1" },
                { "type": "direct", "tag": "direct" }
            ],
            "route": { "final": "🔒 Extra Security · WARP · Auto §hide§" }
        }"#;
        let opts = Options::from_jsonc_str(warp_cfg).expect("parse warp options");
        let b = SingBox::new(opts).expect("build warp SingBox");
        assert_eq!(
            find_chain_hop(&b).as_deref(),
            Some("🔒 Extra Security · WARP · Auto §hide§")
        );
        assert_eq!(
            collect_chain_leaf_hops(&b),
            vec!["🔒 Extra Security · WARP · Auto §hide§".to_string()]
        );
        let main_list = build_outbound_group_list(&b, &SpeedTestManager::new(), true);
        let hop = main_list.chain_hop.expect("chain_hop populated");
        assert_eq!(hop.tag, "🔒 Extra Security · WARP · Auto §hide§");
        assert_eq!(hop.tag_display, "🔒 Extra Security · WARP · Auto");
    }

    #[test]
    fn server_ipinfo_redacts_address_fields_when_protected() {
        let raw = ProxyIpInfo {
            ip: "203.0.113.10".into(),
            country_code: "DE".into(),
            region: "Hesse".into(),
            city: "Frankfurt".into(),
            asn: 24940,
            org: "Hetzner".into(),
            latitude: 50.1,
            longitude: 8.6,
            postal_code: "60311".into(),
            from_cache: false,
        };
        let open = map_server_ip_info(&raw, false, false);
        assert_eq!(open.ip, "203.0.113.10");
        assert_eq!(open.city, "Frankfurt");
        assert_eq!(open.country_code, "DE");

        let redacted = map_server_ip_info(&raw, true, true);
        assert!(redacted.ip.is_empty());
        assert!(redacted.region.is_empty());
        assert!(redacted.city.is_empty());
        assert!(redacted.postal_code.is_empty());
        assert_eq!(redacted.latitude, 0.0);
        assert_eq!(redacted.longitude, 0.0);
        assert_eq!(redacted.country_code, "DE");
        assert_eq!(redacted.org, "Hetzner");
        assert!(redacted.from_cache);
    }
}
