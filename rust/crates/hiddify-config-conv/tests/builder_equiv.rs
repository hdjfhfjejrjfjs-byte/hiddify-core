use hiddify_config_conv::builder::inbounds::{drop_auto_redirect, system_proxy_op};
use hiddify_config_conv::builder::keep_top::{
    apply_keep_top, chosen_proxies, keep_only_proxies, keep_top_first_found_count, lazy_proxy_tags,
    user_proxy_tags,
};
use hiddify_config_conv::builder::options::{
    BuildContext, ChainWarpAwgOptions, ChainWarpMasqueOptions, DomainStrategy, HiddifyOptions,
    TransferCheckOptions, CHAIN_MODE_PROFILE, CHAIN_MODE_PSIPHON, CHAIN_MODE_SELECTABLE,
    CHAIN_MODE_WARP, CHAIN_MODE_WARP_AUTO, CHAIN_STATUS_EXTRA_SECURITY, CHAIN_STATUS_UNBLOCKER,
    DEFAULT_TRANSFER_CHECK_ENDPOINT, DNS_MULTI_DIRECT_TAG, DNS_MULTI_REMOTE_TAG, DNS_TAILNET_TAG,
    DNS_TRICKS_DIRECT_TAG, ERR_PREFIX_ROUTER_NEEDS_ROOT, ERR_PREFIX_ROUTER_UNSUPPORTED,
    INBOUND_APP_TAG, KEEP_TOP_ANSWERING, OUTBOUND_DIRECT_TAG, OUTBOUND_SELECT_TAG,
};
use hiddify_config_conv::builder::outbounds::proxy_details_from_doc;
use hiddify_config_conv::builder::route::is_rule_group_tag;
use hiddify_config_conv::builder::{build_config, default_clash_api_secret};
use hiddify_config_conv::stable_tags::proxy_items;
use hiddify_config_conv::xray::xray_json_to_share_links;
use serde_json::{json, Value};

fn base_ctx() -> BuildContext {
    BuildContext {
        os: "darwin".to_string(),
        is_admin: false,
        host_has_ipv4: true,
        ipv6_supported: true,
        auto_redirect_available: false,
        system_tls_engine: String::new(),
        clash_api_secret: Some("test-secret-0001".to_string()),
        skip_dns_block_check: true,
        ..BuildContext::default()
    }
}

fn one_proxy_json() -> Vec<u8> {
    json!({
        "outbounds": [{
            "type": "vless",
            "tag": "n1",
            "server": "edge.example.com",
            "server_port": 443,
            "uuid": "12345678-abcd-abcd-abcd-123456789abc",
            "tls": {"enabled": true, "server_name": "edge.example.com"},
            "transport": {"type": "ws", "path": "/ws"}
        }]
    })
    .to_string()
    .into_bytes()
}

#[test]
fn test_builder_dns_groups_and_ipv6_only_host() {
    let mut opt = HiddifyOptions::default_hiddify_options();
    opt.remote_dns_address = "udp://1.1.1.1".to_string();
    opt.direct_dns_address = "udp://9.9.9.9".to_string();
    opt.ipv6_mode = DomainStrategy::IPv4Only;

    let mut ctx = base_ctx();
    ctx.host_has_ipv4 = false;

    let res = build_config(&one_proxy_json(), &opt, &ctx).expect("build_config");
    assert_eq!(res.warnings.len(), 1);
    assert!(res.warnings[0].contains("prefer_ipv6"));

    let doc: Value = serde_json::from_str(&res.config_json).unwrap();
    assert_eq!(doc["dns"]["final"], DNS_MULTI_REMOTE_TAG);
    assert_eq!(doc["route"]["ipv6_fallback"], true);
    assert_eq!(doc["experimental"]["monitoring"]["verify_ipv6"], true);

    let servers = doc["dns"]["servers"].as_array().unwrap();
    let remote = servers.iter().find(|s| s["tag"] == "dns-remote").unwrap();
    assert_eq!(remote["server"], "2606:4700:4700::1111");
    let direct = servers.iter().find(|s| s["tag"] == "dns-direct").unwrap();
    assert_eq!(direct["server"], "2620:fe::fe");

    let remote_group = servers
        .iter()
        .find(|s| s["tag"] == DNS_MULTI_REMOTE_TAG)
        .unwrap();
    assert_eq!(remote_group["mode"], "fastest");
    let direct_group = servers
        .iter()
        .find(|s| s["tag"] == DNS_MULTI_DIRECT_TAG)
        .unwrap();
    assert_eq!(direct_group["servers"][0], "dns-direct");
}

#[test]
fn test_builder_router_mode_guards_and_drop_auto_redirect() {
    let mut opt = HiddifyOptions::default_hiddify_options();
    opt.router_mode = true;

    let err_mac = build_config(&one_proxy_json(), &opt, &base_ctx()).unwrap_err();
    assert!(err_mac.starts_with(ERR_PREFIX_ROUTER_UNSUPPORTED));

    let mut linux_user = base_ctx();
    linux_user.os = "linux".to_string();
    linux_user.is_admin = false;
    let err_nonroot = build_config(&one_proxy_json(), &opt, &linux_user).unwrap_err();
    assert!(err_nonroot.starts_with(ERR_PREFIX_ROUTER_NEEDS_ROOT));

    let mut linux_root = linux_user;
    linux_root.is_admin = true;
    let res = build_config(&one_proxy_json(), &opt, &linux_root).expect("linux root router mode");
    let mut doc: Value = serde_json::from_str(&res.config_json).unwrap();
    let tun = doc["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["type"] == "tun")
        .unwrap();
    assert_eq!(tun["auto_redirect"], true);

    drop_auto_redirect(&mut doc);
    let tun_after = doc["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["type"] == "tun")
        .unwrap();
    assert!(tun_after.get("auto_redirect").is_none());
}

#[test]
fn test_builder_inbound_ports_and_system_proxy_op() {
    let mut opt = HiddifyOptions::default_hiddify_options();
    opt.set_system_proxy = true;
    opt.local_proxy_auth = true;
    opt.proxy_secret = "pw".to_string();

    let res = build_config(&one_proxy_json(), &opt, &base_ctx()).unwrap();
    let mut doc: Value = serde_json::from_str(&res.config_json).unwrap();
    let inbounds = doc["inbounds"].as_array().unwrap();
    assert_eq!(inbounds.len(), 2);
    assert_eq!(inbounds[0]["listen"], "127.0.0.1");
    assert_eq!(inbounds[0]["set_system_proxy"], true);
    assert!(inbounds[0].get("users").is_none());
    assert_eq!(inbounds[1]["listen"], "::1");
    assert!(inbounds[1].get("set_system_proxy").is_none());

    let inspected = system_proxy_op(&mut doc, false).expect("system proxy target");
    assert_eq!(inspected.address, "127.0.0.1:12334");
    assert!(inspected.support_socks);

    let taken = system_proxy_op(&mut doc, true).expect("take system proxy");
    assert_eq!(taken.address, "127.0.0.1:12334");
    assert!(system_proxy_op(&mut doc, false).is_none());
}

#[test]
fn test_builder_chain_hops_and_keep_top_never_lazy_hops() {
    let input = json!({
        "outbounds": [
            {"type": "vless", "tag": "p1", "server": "1.1.1.1", "server_port": 443, "uuid": "12345678-abcd-abcd-abcd-123456789abc"},
            {"type": "vless", "tag": "p2", "server": "1.1.1.2", "server_port": 443, "uuid": "12345678-abcd-abcd-abcd-123456789abc"},
            {"type": "vless", "tag": "p3", "server": "1.1.1.3", "server_port": 443, "uuid": "12345678-abcd-abcd-abcd-123456789abc"}
        ],
        "endpoints": [
            {"type": "wireguard", "tag": "wg-client", "address": ["172.16.0.2/32"], "private_key": "k", "peers": [{"address": "2.2.2.2", "port": 51820, "public_key": "pk"}]},
            {"type": "wireguard", "tag": "wg-server", "listen_port": 51820, "address": ["172.16.0.1/32"], "private_key": "k", "peers": [{"address": "2.2.2.3", "port": 51820, "public_key": "pk"}]}
        ]
    });

    assert_eq!(
        user_proxy_tags(&input),
        vec!["p1", "p2", "p3", "wg-client", "wg-server"]
    );
    let lazy_candidates = lazy_proxy_tags(&input);
    assert_eq!(lazy_candidates, vec!["p1", "p2", "p3", "wg-client"]);
    assert_eq!(chosen_proxies(&input, &["p2".into(), "ghost".into()]), vec!["p2"]);

    let mut opt = HiddifyOptions::default_hiddify_options();
    opt.chain_status = CHAIN_STATUS_EXTRA_SECURITY.to_string();
    opt.extra_security.mode = CHAIN_MODE_WARP_AUTO.to_string();
    opt.extra_security.warp.awg = Some(ChainWarpAwgOptions {
        jc: 4,
        jmin: 40,
        jmax: 70,
        ..Default::default()
    });
    opt.extra_security.warp.masque = Some(ChainWarpMasqueOptions {
        vhttp: "h3".to_string(),
        ..Default::default()
    });
    opt.keep_top = 2;

    let built = build_config(&input.to_string().into_bytes(), &opt, &base_ctx()).unwrap();
    let mut doc: Value = serde_json::from_str(&built.config_json).unwrap();
    let managed = apply_keep_top(&mut doc, &opt, &lazy_candidates);
    assert_eq!(managed, 4);

    // Chain hop WARP endpoint must never become lazy and must force h2 behind detour
    let hop = doc["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["type"] == "warp")
        .unwrap();
    assert!(hop.get("lazy").is_none());
    assert_eq!(hop["masque"]["vhttp"], "h2");
    assert_eq!(hop["mtu"], 1280);
    assert_eq!(hop["detour"], OUTBOUND_SELECT_TAG);

    // KeepTopAnswering works with countries deduplicated & sorted
    opt.keep_top = KEEP_TOP_ANSWERING;
    opt.keep_top_countries = vec!["de".into(), "US".into(), "de".into(), "bad".into()];
    let mut doc2: Value = serde_json::from_str(&built.config_json).unwrap();
    assert_eq!(apply_keep_top(&mut doc2, &opt, &lazy_candidates), 4);
    assert_eq!(
        doc2["experimental"]["monitoring"]["keep_top"]["answering"],
        true
    );
    assert_eq!(
        doc2["experimental"]["monitoring"]["keep_top"]["countries"],
        json!(["DE", "US"])
    );
}

#[test]
fn test_keep_only_proxies_preserves_detour_chain_and_proxy_details() {
    let mut input = json!({
        "outbounds": [
            {"type": "vless", "tag": "exit", "detour": "mid", "server": "1.1.1.1", "server_port": 443, "uuid": "u", "tls": {"enabled": true, "reality": {"enabled": true}}, "transport": {"type": "xhttp"}},
            {"type": "vmess", "tag": "mid", "detour": "entry §hide§", "server": "1.1.1.2", "server_port": 443, "uuid": "u", "tls": {"enabled": true}, "transport": {"type": "ws"}},
            {"type": "trojan", "tag": "entry §hide§", "server": "1.1.1.3", "server_port": 443, "password": "p"},
            {"type": "shadowsocks", "tag": "unused", "server": "1.1.1.4", "server_port": 443, "method": "aes-128-gcm", "password": "p"}
        ]
    });

    let details = proxy_details_from_doc(&input);
    assert_eq!(details.get("exit").map(String::as_str), Some("XHTTP · REALITY"));
    assert_eq!(details.get("mid").map(String::as_str), Some("WS · TLS"));
    assert_eq!(details.get("entry §hide§").map(String::as_str), Some("TCP"));
    assert!(!details.contains_key("unused"));

    let dropped = keep_only_proxies(&mut input, &["exit".to_string()]);
    assert_eq!(dropped, 1);
    let remaining: Vec<&str> = input["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["tag"].as_str().unwrap())
        .collect();
    assert_eq!(remaining, vec!["exit", "mid", "entry §hide§"]);
}

#[test]
fn test_builder_unblocker_selectable_and_default_clash_secret_stable() {
    assert_eq!(default_clash_api_secret(), default_clash_api_secret());
    assert_eq!(default_clash_api_secret().len(), 16);

    let mut opt = HiddifyOptions::default_hiddify_options();
    opt.chain_status = CHAIN_STATUS_UNBLOCKER.to_string();
    opt.unblocker.mode = CHAIN_MODE_SELECTABLE.to_string();
    let built = build_config(&one_proxy_json(), &opt, &base_ctx()).unwrap();
    let doc: Value = serde_json::from_str(&built.config_json).unwrap();
    let n1 = doc["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "n1")
        .unwrap();
    assert!(n1["detour"].as_str().unwrap().contains("Unblocker · Selectable"));
    assert_eq!(n1["domain_resolver"]["server"], DNS_MULTI_DIRECT_TAG);

    // Extra security Psiphon adds direct fallback DoH via profile
    let mut opt2 = HiddifyOptions::default_hiddify_options();
    opt2.chain_status = CHAIN_STATUS_EXTRA_SECURITY.to_string();
    opt2.extra_security.mode = CHAIN_MODE_PSIPHON.to_string();
    let built2 = build_config(&one_proxy_json(), &opt2, &base_ctx()).unwrap();
    let doc2: Value = serde_json::from_str(&built2.config_json).unwrap();
    let remote_group = doc2["dns"]["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["tag"] == DNS_MULTI_REMOTE_TAG)
        .unwrap();
    let members: Vec<&str> = remote_group["servers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(members.contains(&"dns-remote-via-profile-google"));
    assert!(members.contains(&"dns-remote-via-profile-cloudflare"));

    // Verify CHAIN_MODE_WARP builds valid unblocker WARP scanner
    let mut opt3 = HiddifyOptions::default_hiddify_options();
    opt3.chain_status = CHAIN_STATUS_UNBLOCKER.to_string();
    opt3.unblocker.mode = CHAIN_MODE_WARP.to_string();
    let built3 = build_config(&one_proxy_json(), &opt3, &base_ctx()).unwrap();
    let doc3: Value = serde_json::from_str(&built3.config_json).unwrap();
    let ep = doc3["endpoints"].as_array().unwrap().first().unwrap();
    assert_eq!(ep["type"], "warp");
    assert_eq!(ep["scanner"]["enabled"], true);
}

#[test]
fn test_resolve_rule_placed_after_sniff_hijack_and_user_dns_block_precedence() {
    let mut opt = HiddifyOptions::default_hiddify_options();
    opt.resolve_destination = true;
    opt.enable_fake_dns = false;
    opt.route_rule = Some(json!({
        "rules": [
            {
                "list_order": 0,
                "enabled": true,
                "name": "IP Blocklist",
                "outbound": "block",
                "ip_cidr": ["17.57.145.134/32"]
            },
            {
                "list_order": 1,
                "enabled": true,
                "name": "Domain Blocklist",
                "outbound": "block",
                "domain": ["google.com"]
            }
        ]
    }));

    let built = build_config(&one_proxy_json(), &opt, &base_ctx()).unwrap();
    let doc: Value = serde_json::from_str(&built.config_json).unwrap();
    let route_rules = doc["route"]["rules"].as_array().unwrap();

    let sniff_pos = route_rules
        .iter()
        .position(|r| r["action"] == "sniff")
        .expect("sniff rule present");
    let hijack_pos = route_rules
        .iter()
        .position(|r| r["action"] == "hijack-dns")
        .expect("hijack-dns rule present");
    let resolve_pos = route_rules
        .iter()
        .position(|r| r["action"] == "resolve")
        .expect("resolve rule present");
    let block_ip_pos = route_rules
        .iter()
        .position(|r| r["ip_cidr"] == json!(["17.57.145.134/32"]))
        .expect("IP block rule present");

    assert!(
        resolve_pos > sniff_pos && resolve_pos > hijack_pos && resolve_pos < block_ip_pos,
        "resolve ({resolve_pos}) must sit after sniff ({sniff_pos}) & hijack-dns ({hijack_pos}) and before user IP block ({block_ip_pos})"
    );

    // Explicitly blocked `google.com` must be stripped from force-direct DNS rules so the
    // user's `predefined: REFUSED` DNS rule actually fires.
    let dns_rules = doc["dns"]["rules"].as_array().unwrap();
    let block_dns_idx = dns_rules
        .iter()
        .position(|r| r["action"] == "predefined" && r["domain"] == json!(["google.com"]))
        .expect("DNS REFUSED rule for google.com present");
    for (idx, r) in dns_rules.iter().enumerate() {
        if idx < block_dns_idx {
            if let Some(doms) = r["domain"].as_array() {
                assert!(
                    !doms.iter().any(|d| d == "google.com"),
                    "earlier force-direct DNS rule at idx {idx} must not shadow blocked google.com"
                );
            }
        }
    }
}

#[test]
fn global_blocklist_emitted_in_route_with_reverse_mapping_and_zero_blocking_resolve() {
    let mut opt = HiddifyOptions::default_hiddify_options();
    opt.region = "other".to_string();
    opt.enable_fake_dns = false;
    opt.resolve_destination = true;
    opt.blocklist = Some(json!({
        "reject_mode": "drop",
        "exempt_ips": ["1.1.1.1/32"],
        "entries": [
            { "id": "b1", "kind": "ip", "value": "203.0.113.10", "enabled": true, "note": "" },
            { "id": "b2", "kind": "domain_suffix", "value": "ads.example", "enabled": true, "note": "" },
            { "id": "b3", "kind": "asn", "value": "AS45090", "enabled": true, "prefixes": ["198.51.100.0/24"] }
        ]
    }));

    let built = build_config(&one_proxy_json(), &opt, &base_ctx()).unwrap();
    let doc: Value = serde_json::from_str(&built.config_json).unwrap();
    assert_eq!(doc["dns"]["reverse_mapping"], true);
    assert_eq!(doc["route"]["blocklist"]["reject_mode"], "drop");
    assert_eq!(
        doc["route"]["blocklist"]["entries"].as_array().unwrap().len(),
        3
    );
    let route_rules = doc["route"]["rules"].as_array().unwrap();
    assert!(
        !route_rules.iter().any(|r| r["action"] == "resolve"),
        "global blocklist IP/ASN rules must use zero-blocking cache-first checks instead of forcing global sync DNS resolve"
    );
}

#[test]
fn certificate_store_and_linux_default_mark_are_emitted() {
    let mut opt = HiddifyOptions::from_json_with_defaults(
        r#"{"certificate-store":"mozilla","enable-tun":true}"#,
    )
    .unwrap();
    let mut linux_ctx = base_ctx();
    linux_ctx.os = "linux".to_string();
    linux_ctx.is_admin = true;

    let built = build_config(&one_proxy_json(), &opt, &linux_ctx).unwrap();
    let doc: Value = serde_json::from_str(&built.config_json).unwrap();
    assert_eq!(doc["certificate"]["store"], "mozilla");
    assert_eq!(doc["route"]["default_mark"], 0x2024u32);

    opt.certificate_store = "system".to_string();
    let built_sys = build_config(&one_proxy_json(), &opt, &base_ctx()).unwrap();
    let doc_sys: Value = serde_json::from_str(&built_sys.config_json).unwrap();
    assert!(doc_sys.get("certificate").is_none());
}

#[test]
fn dns_cache_uses_optimistic_refresh_and_platform_capacity() {
    let mut opt = HiddifyOptions::default_hiddify_options();

    let built_desktop = build_config(&one_proxy_json(), &opt, &base_ctx()).unwrap();
    let doc_desktop: Value = serde_json::from_str(&built_desktop.config_json).unwrap();
    assert_eq!(doc_desktop["dns"]["cache_capacity"], 4096);
    assert_eq!(doc_desktop["dns"]["optimistic"]["enabled"], true);
    assert_eq!(doc_desktop["dns"]["optimistic"]["timeout"], "72h");
    assert!(doc_desktop["dns"].get("disable_expire").is_none());
    assert!(doc_desktop["experimental"]["cache_file"].get("store_dns").is_none());

    opt.persist_dns_cache = true;
    let built_persisted = build_config(&one_proxy_json(), &opt, &base_ctx()).unwrap();
    let doc_persisted: Value = serde_json::from_str(&built_persisted.config_json).unwrap();
    assert_eq!(doc_persisted["experimental"]["cache_file"]["store_dns"], true);

    let mut ios_ctx = base_ctx();
    ios_ctx.os = "ios".to_string();
    let built_ios = build_config(&one_proxy_json(), &opt, &ios_ctx).unwrap();
    let doc_ios: Value = serde_json::from_str(&built_ios.config_json).unwrap();
    assert_eq!(doc_ios["dns"]["cache_capacity"], 1024);
    assert_eq!(doc_ios["dns"]["optimistic"]["enabled"], true);
    assert_eq!(doc_ios["experimental"]["cache_file"]["store_dns"], true);
}

#[test]
fn unblocker_keeps_direct_off_hop_and_retargets_direct_detour() {
    let input = json!({
        "outbounds": [
            {"type": "direct", "tag": "frag-direct §hide§", "tls_fragment": {"enabled": true}},
            {"type": "direct", "tag": "serverless"},
            {"type": "vless", "tag": "via-direct", "detour": "frag-direct §hide§", "server": "a.example.com", "server_port": 443, "uuid": "u"},
            {"type": "vless", "tag": "via-proxy", "detour": "via-direct", "server": "b.example.com", "server_port": 443, "uuid": "u"}
        ]
    });
    let mut opt = HiddifyOptions::default_hiddify_options();
    opt.chain_status = CHAIN_STATUS_UNBLOCKER.to_string();
    opt.unblocker.mode = CHAIN_MODE_WARP.to_string();

    let built = build_config(&input.to_string().into_bytes(), &opt, &base_ctx()).unwrap();
    let doc: Value = serde_json::from_str(&built.config_json).unwrap();
    let obs = doc["outbounds"].as_array().unwrap();
    let find = |tag: &str| obs.iter().find(|o| o["tag"] == tag).unwrap();

    assert!(find("serverless").get("detour").is_none());
    assert!(find("frag-direct §hide§").get("detour").is_none());
    assert!(find("via-direct")["detour"]
        .as_str()
        .unwrap()
        .contains("Unblocker"));
    assert_eq!(find("via-proxy")["detour"], "via-direct");
}

#[test]
fn remote_dns_route_rule_precedes_user_rules_and_skips_private() {
    let mut opt = HiddifyOptions::default_hiddify_options();
    opt.remote_dns_address = "https://192.168.1.1/dns-query".to_string();
    opt.route_rule = Some(json!({
        "rules": [{
            "enabled": true,
            "outbound": "direct",
            "ip_cidr": ["8.8.8.8/32"]
        }]
    }));
    let built = build_config(&one_proxy_json(), &opt, &base_ctx()).unwrap();
    let doc: Value = serde_json::from_str(&built.config_json).unwrap();
    let rules = doc["route"]["rules"].as_array().unwrap();

    let dns_rule_pos = rules
        .iter()
        .position(|r| {
            r["action"] == "route"
                && r["outbound"] == OUTBOUND_SELECT_TAG
                && r.get("ip_cidr")
                    .and_then(Value::as_array)
                    .is_some_and(|a| a.iter().any(|v| v == "8.8.8.8/32"))
        })
        .expect("remote DNS route rule present");
    let user_pos = rules
        .iter()
        .position(|r| r["outbound"] == OUTBOUND_DIRECT_TAG && r["ip_cidr"] == json!(["8.8.8.8/32"]))
        .expect("user direct rule present");
    assert!(dns_rule_pos < user_pos);

    let cidrs = rules[dns_rule_pos]["ip_cidr"].as_array().unwrap();
    assert!(!cidrs.iter().any(|v| v == "192.168.1.1/32"));
    assert!(cidrs.iter().any(|v| v == "1.1.1.1/32"));
    assert!(cidrs.iter().any(|v| v == "2001:4860:4860::8888/128"));
    let domains = rules[dns_rule_pos]["domain"].as_array().unwrap();
    assert!(domains.iter().any(|v| v == "sky.rethinkdns.com"));
}

#[test]
fn unowned_tun_block_and_bypass_rules() {
    let mut opt = HiddifyOptions::default_hiddify_options();
    opt.enable_tun = true;
    opt.unowned_tun = "block".to_string();
    let doc: Value = serde_json::from_str(
        &build_config(&one_proxy_json(), &opt, &base_ctx())
            .unwrap()
            .config_json,
    )
    .unwrap();
    let rules = doc["route"]["rules"].as_array().unwrap();
    let block = rules
        .iter()
        .find(|r| r["type"] == "logical" && r["action"] == "reject")
        .expect("unowned block rule");
    assert_eq!(block["mode"], "and");
    assert_eq!(block["no_drop"], true);
    assert_eq!(block["rules"][1]["package_name_regex"], json!(["^"]));
    assert_eq!(block["rules"][1]["invert"], true);

    opt.unowned_tun = "bypass".to_string();
    let doc2: Value = serde_json::from_str(
        &build_config(&one_proxy_json(), &opt, &base_ctx())
            .unwrap()
            .config_json,
    )
    .unwrap();
    assert!(doc2["route"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["type"] == "logical" && r["outbound"] == OUTBOUND_DIRECT_TAG));
}

#[test]
fn proxy_filter_groups_single_match_and_keep_top_groups() {
    let input = json!({
        "outbounds": [
            {"type": "vless", "tag": "Germany 1", "server": "1.1.1.1", "server_port": 443, "uuid": "u"},
            {"type": "vless", "tag": "Germany 2 § 2", "server": "1.1.1.2", "server_port": 443, "uuid": "u"},
            {"type": "vless", "tag": "Japan 1", "server": "1.1.1.3", "server_port": 443, "uuid": "u"},
            {"type": "vless", "tag": "US 1", "server": "1.1.1.4", "server_port": 443, "uuid": "u"}
        ]
    });
    let mut opt = HiddifyOptions::default_hiddify_options();
    opt.ipv6_mode = DomainStrategy::PreferIPv4;
    opt.keep_top = 2;
    opt.keep_top_first_found = true;
    opt.route_rule = Some(json!({
        "rules": [
            {"enabled": true, "outbound": "proxy", "domain": ["de.example"], "proxy_filter": "germany"},
            {"enabled": true, "outbound": "proxy", "domain": ["de2.example"], "proxy_filter": "germany"},
            {"enabled": true, "outbound": "proxy", "domain": ["jp.example"], "proxy_filter": "japan"},
            {"enabled": true, "outbound": "proxy", "domain": ["bad.example"], "proxy_filter": "[invalid"}
        ]
    }));

    let doc: Value = serde_json::from_str(
        &build_config(&input.to_string().into_bytes(), &opt, &base_ctx())
            .unwrap()
            .config_json,
    )
    .unwrap();
    let rules = doc["route"]["rules"].as_array().unwrap();
    let de1_out = rules
        .iter()
        .find(|r| r["domain"] == json!(["de.example"]))
        .unwrap()["outbound"]
        .as_str()
        .unwrap();
    let de2_out = rules
        .iter()
        .find(|r| r["domain"] == json!(["de2.example"]))
        .unwrap()["outbound"]
        .as_str()
        .unwrap();
    assert!(is_rule_group_tag(de1_out));
    assert_eq!(de1_out, de2_out);

    let jp_out = rules
        .iter()
        .find(|r| r["domain"] == json!(["jp.example"]))
        .unwrap()["outbound"]
        .as_str()
        .unwrap();
    assert_eq!(jp_out, "Japan 1");

    let bad_out = rules
        .iter()
        .find(|r| r["domain"] == json!(["bad.example"]))
        .unwrap()["outbound"]
        .as_str()
        .unwrap();
    assert_eq!(bad_out, OUTBOUND_SELECT_TAG);

    // IPv6 reject rules emitted for both main detour, rule group, and single-match proxy
    assert!(rules
        .iter()
        .any(|r| r["ip_version"] == 6 && r["ipv6_unavailable_via"] == de1_out));
    assert!(rules
        .iter()
        .any(|r| r["ip_version"] == 6 && r["ipv6_unavailable_via"] == "Japan 1"));

    // keep_top first_found, first_found_count, and rule groups
    let kt = &doc["experimental"]["monitoring"]["keep_top"];
    assert_eq!(kt["first_found"], true);
    assert_eq!(kt["first_found_count"], keep_top_first_found_count(2));
    assert_eq!(keep_top_first_found_count(1), 4);
    assert_eq!(keep_top_first_found_count(5), 20);
    assert_eq!(keep_top_first_found_count(30), 60);
    assert_eq!(keep_top_first_found_count(0), 0);
    let groups = kt["groups"].as_array().unwrap();
    assert!(groups
        .iter()
        .any(|g| g["count"] == 2 && g["outbounds"] == json!(["Germany 1", "Germany 2 § 2"])));
    assert!(groups
        .iter()
        .any(|g| g["count"] == 1 && g["outbounds"] == json!(["Japan 1"])));
}

#[test]
fn tls_spoof_privilege_fake_ttl_and_dns_fragment_record() {
    let input = json!({
        "outbounds": [{
            "type": "vless",
            "tag": "p1",
            "server": "real.example.com",
            "server_port": 443,
            "uuid": "u",
            "tls": {"enabled": true, "server_name": "real.example.com"}
        }]
    });
    let bytes = input.to_string().into_bytes();

    // Unprivileged linux cannot run wrong-sequence -> stripped + warning
    let mut opt = HiddifyOptions::default_hiddify_options();
    opt.tls_tricks.spoof_sni = "allowed.example.com".to_string();
    opt.tls_tricks.spoof_method = "wrong-sequence".to_string();
    opt.tls_tricks.spoof_ttl = 5;
    let mut linux = base_ctx();
    linux.os = "linux".to_string();
    linux.is_admin = false;
    let res = build_config(&bytes, &opt, &linux).unwrap();
    assert!(res.warnings.iter().any(|w| w.contains("SNI spoof is off")));
    let doc: Value = serde_json::from_str(&res.config_json).unwrap();
    let p1 = doc["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "p1")
        .unwrap();
    assert!(p1["tls"].get("spoof").is_none());

    // fake-ttl works rootless on Linux and Android with valid TTL
    opt.tls_tricks.spoof_method = "fake-ttl".to_string();
    opt.tls_tricks.spoof_ttl = 7;
    let res2 = build_config(&bytes, &opt, &linux).unwrap();
    assert!(res2.warnings.is_empty());
    let doc2: Value = serde_json::from_str(&res2.config_json).unwrap();
    let p1_2 = doc2["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "p1")
        .unwrap();
    assert_eq!(p1_2["tls"]["spoof"], "allowed.example.com");
    assert_eq!(p1_2["tls"]["spoof_method"], "fake-ttl");
    assert_eq!(p1_2["tls"]["spoof_ttl"], 7);

    // DNS #fragment= emits fragment: "record" without record_fragment
    let trick = doc2["dns"]["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["tag"] == DNS_TRICKS_DIRECT_TAG)
        .unwrap();
    assert_eq!(trick["tls"]["fragment"], "record");
    assert!(trick["tls"].get("record_fragment").is_none());

    // fake-ttl is unsupported on darwin
    let res3 = build_config(&bytes, &opt, &base_ctx()).unwrap();
    assert!(res3
        .warnings
        .iter()
        .any(|w| w.contains("cannot be sent on this system")));
}

#[test]
fn tailnet_route_exclude_app_port_and_no_ipv6_tun() {
    let input = json!({
        "outbounds": [
            {"type": "vless", "tag": "n1", "server": "1.1.1.1", "server_port": 443, "uuid": "u"}
        ],
        "endpoints": [
            {"type": "tailscale", "tag": "ts-net", "auth_key": "k"}
        ]
    });
    let mut opt = HiddifyOptions::default_hiddify_options();
    opt.enable_tun = true;
    opt.tun_exclude_virtual_networks = true;
    opt.route_exclude_address = vec!["100.64.0.0/10".into(), "198.51.100.0/24".into()];
    opt.app_proxy_port = 12345;
    opt.app_proxy_secret = "appsec".to_string();
    opt.find_process = true;

    let mut ctx = base_ctx();
    ctx.ipv6_supported = false;
    ctx.host_has_ipv6 = false;

    let doc: Value = serde_json::from_str(
        &build_config(&input.to_string().into_bytes(), &opt, &ctx)
            .unwrap()
            .config_json,
    )
    .unwrap();

    // Tailscale endpoint without exit_node is not selectable
    let select = doc["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == OUTBOUND_SELECT_TAG)
        .unwrap();
    assert_eq!(select["outbounds"], json!(["n1"]));

    // Tailnet DNS server + first DNS rule + route rule
    assert!(doc["dns"]["servers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["tag"] == DNS_TAILNET_TAG && s["type"] == "tailscale" && s["endpoint"] == "ts-net"));
    assert_eq!(doc["dns"]["rules"][0]["server"], DNS_TAILNET_TAG);
    assert_eq!(doc["dns"]["rules"][0]["domain_suffix"], json!(["ts.net"]));
    assert!(doc["route"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["outbound"] == "ts-net" && r["domain_suffix"] == json!(["ts.net"])));
    assert_eq!(doc["route"]["find_process"], true);

    // TUN drops tailnet prefix (kept inside TUN), keeps 198.51.100.0/24, drops IPv6 address
    let inbounds = doc["inbounds"].as_array().unwrap();
    let tun = inbounds.iter().find(|i| i["type"] == "tun").unwrap();
    assert_eq!(tun["address"], json!(["172.19.0.1/28"]));
    assert_eq!(tun["route_exclude_address"], json!(["198.51.100.0/24"]));

    // Private app-in port on IPv4 loopback
    let app_in = inbounds.iter().find(|i| i["tag"] == INBOUND_APP_TAG).unwrap();
    assert_eq!(app_in["listen"], "127.0.0.1");
    assert_eq!(app_in["listen_port"], 12345);
    assert_eq!(app_in["users"][0]["password"], "appsec");

    // Tailscale-only profile without exit_node fails with explicit error
    let ts_only = json!({
        "endpoints": [{"type": "tailscale", "tag": "ts-net"}]
    });
    let err = build_config(&ts_only.to_string().into_bytes(), &opt, &ctx).unwrap_err();
    assert!(err.contains("exit_node"));
}

#[test]
fn route_exclude_rejects_zero_prefix_and_lan_sharing_guard_prepends() {
    let mut opt = HiddifyOptions::default_hiddify_options();
    opt.enable_tun = true;
    opt.route_exclude_address = vec!["0.0.0.0/0".into()];
    assert!(build_config(&one_proxy_json(), &opt, &base_ctx()).is_err());

    let mut opt2 = HiddifyOptions::default_hiddify_options();
    opt2.allow_connection_from_lan = true;
    opt2.lan_sharing_allowed_ips = vec!["192.168.1.50".into()];
    opt2.lan_sharing_trusted_wifi = vec!["HomeWiFi".into()];
    opt2.lan_sharing_trust_wired = true;
    opt2.transfer_check = TransferCheckOptions {
        enable: true,
        upload_bytes: 65536,
        download_bytes: 0,
        endpoints: vec!["not-a-url".into()],
    };
    let doc: Value = serde_json::from_str(
        &build_config(&one_proxy_json(), &opt2, &base_ctx())
            .unwrap()
            .config_json,
    )
    .unwrap();
    let rules = doc["route"]["rules"].as_array().unwrap();
    assert_eq!(rules[0]["type"], "logical");
    assert_eq!(rules[0]["action"], "reject");
    assert_eq!(
        rules[0]["rules"][1]["source_ip_cidr"],
        json!(["192.168.1.50/32", "127.0.0.0/8", "::1/128"])
    );
    assert_eq!(rules[1]["rules"][1]["wifi_ssid"], json!(["HomeWiFi", ""]));

    let mon = &doc["experimental"]["monitoring"];
    assert_eq!(
        mon["transfer_check"]["endpoints"],
        json!([DEFAULT_TRANSFER_CHECK_ENDPOINT])
    );
    assert_eq!(mon["transfer_check"]["upload_bytes"], 65536);
    assert!(mon["transfer_check"].get("download_bytes").is_none());
    assert_eq!(mon["transfer_check"]["candidates"], 4);
    assert_eq!(mon["transfer_check"]["timeout"], "10s");
    assert_eq!(
        mon["failure_check"],
        json!({"failures": 5, "window": "30s", "min_interval": "30s"})
    );
}

#[test]
fn chain_profile_hop_and_psiphon_mode_and_stable_tags_handshake_detour() {
    let hop_profile = json!({
        "outbounds": [
            {"type": "vless", "tag": "exit-a", "server": "9.9.9.1", "server_port": 443, "uuid": "u"},
            {"type": "vless", "tag": "exit-b", "detour": "exit-a", "server": "9.9.9.2", "server_port": 443, "uuid": "u"},
            {"type": "psiphon", "tag": "skip-me"},
            {"type": "direct", "tag": "direct"}
        ]
    });
    let mut opt = HiddifyOptions::default_hiddify_options();
    opt.chain_status = CHAIN_STATUS_EXTRA_SECURITY.to_string();
    opt.extra_security.mode = CHAIN_MODE_PROFILE.to_string();
    opt.extra_security.profile.content = hop_profile.to_string();
    let doc: Value = serde_json::from_str(
        &build_config(&one_proxy_json(), &opt, &base_ctx())
            .unwrap()
            .config_json,
    )
    .unwrap();
    let obs = doc["outbounds"].as_array().unwrap();
    assert!(!obs.iter().any(|o| o["type"] == "psiphon"));
    let exit_a = obs
        .iter()
        .find(|o| o["tag"] == "🔒 Extra Security · Profile · exit-a")
        .unwrap();
    let exit_b = obs
        .iter()
        .find(|o| o["tag"] == "🔒 Extra Security · Profile · exit-b")
        .unwrap();
    assert_eq!(exit_a["detour"], OUTBOUND_SELECT_TAG);
    assert_eq!(exit_b["detour"], "🔒 Extra Security · Profile · exit-a");

    // Psiphon unblocker mode + conduit + OSL + beast mode + uppercase region check
    let mut opt_p = HiddifyOptions::default_hiddify_options();
    opt_p.chain_status = CHAIN_STATUS_UNBLOCKER.to_string();
    opt_p.unblocker.mode = CHAIN_MODE_PSIPHON.to_string();
    opt_p.unblocker.psiphon.region = " de ".to_string();
    opt_p.unblocker.psiphon.protocol_mode = "inproxy".to_string();
    opt_p.unblocker.psiphon.conduit_pairing_id = "cid-1".to_string();
    opt_p.unblocker.psiphon.osl_root_url = "https://osl.example".to_string();
    opt_p.unblocker.psiphon.beast_mode = true;
    let doc_p: Value = serde_json::from_str(
        &build_config(&one_proxy_json(), &opt_p, &base_ctx())
            .unwrap()
            .config_json,
    )
    .unwrap();
    let psi = doc_p["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["type"] == "psiphon")
        .unwrap();
    assert_eq!(psi["egress_region"], "DE");
    assert_eq!(psi["protocol_mode"], "inproxy");
    assert_eq!(psi["inproxy_personal_compartment_id"], "cid-1");
    assert_eq!(psi["obfuscated_server_list_root_url"], "https://osl.example");
    assert_eq!(psi["scanner"]["search_timeout"], "-1s");

    // stable_tags ignores handshake_detour (top-level and nested in warp.masque)
    let tree1 = json!({
        "outbounds": [{"type": "masque", "tag": "m1", "handshake_detour": "h1"}],
        "endpoints": [{"type": "warp", "tag": "w1", "masque": {"enabled": true, "handshake_detour": "h1"}}]
    });
    let tree2 = json!({
        "outbounds": [{"type": "masque", "tag": "m1", "handshake_detour": "h2"}],
        "endpoints": [{"type": "warp", "tag": "w1", "masque": {"enabled": true, "handshake_detour": "h2"}}]
    });
    assert_eq!(
        proxy_items(tree1.as_object().unwrap()),
        proxy_items(tree2.as_object().unwrap())
    );
}

#[test]
fn xray_remarks_naming_and_serverless_masked_direct() {
    let sub = json!([
        {
            "remarks": "Automatic",
            "routing": {"balancers": [{"tag": "b"}]},
            "outbounds": [{
                "protocol": "vless",
                "tag": "proxy",
                "settings": {"vnext": [{"address": "x.example.com", "port": 443, "users": [{"id": "12345678-abcd-abcd-abcd-123456789abc", "encryption": "none"}]}]}
            }]
        },
        {
            "remarks": "Frankfurt 01",
            "outbounds": [{
                "protocol": "vless",
                "tag": "proxy",
                "settings": {"vnext": [{"address": "x.example.com", "port": 443, "users": [{"id": "12345678-abcd-abcd-abcd-123456789abc", "encryption": "none"}]}]}
            }]
        }
    ]);
    let (links, ok) = xray_json_to_share_links(&sub.to_string());
    assert!(ok);
    let lines: Vec<&str> = links.lines().collect();
    assert_eq!(lines.len(), 1);
    assert!(lines[0].ends_with("#Frankfurt%2001"));

    let serverless = json!({
        "remarks": "Serverless IR",
        "outbounds": [
            {
                "protocol": "freedom",
                "tag": "try-direct",
                "streamSettings": {
                    "sockopt": {
                        "fallback": {"noResponseFallbackDialerProxy": "masked"}
                    }
                }
            },
            {
                "protocol": "freedom",
                "tag": "masked",
                "streamSettings": {
                    "finalmask": {
                        "tcp": [{"type": "fragment", "settings": {"packets": "tlshello"}}],
                        "udp": [{"type": "noise"}]
                    },
                    "sockopt": {"dialMode": "oob.0"}
                }
            },
            {"protocol": "blackhole", "tag": "block"}
        ],
        "routing": {
            "rules": [
                {"network": "tcp", "port": "443", "outboundTag": "try-direct"}
            ]
        }
    });
    let (sl_links, sl_ok) = xray_json_to_share_links(&serverless.to_string());
    assert!(sl_ok);
    assert!(sl_links.starts_with("direct://?fm="));
    assert!(sl_links.contains("dialMode=oob.0"));
    assert!(sl_links.ends_with("#Serverless%20IR"));

    // Plain direct config with no mask is NOT treated as serverless
    let plain = json!({
        "outbounds": [{"protocol": "freedom", "tag": "direct"}]
    });
    let (p_links, p_ok) = xray_json_to_share_links(&plain.to_string());
    assert!(!p_ok);
    assert!(p_links.is_empty());

    // First-visible Psiphon + MASQUE handshake_detour redirection
    let psi_input = json!({
        "outbounds": [
            {"type": "psiphon", "tag": "helper §hide§"},
            {"type": "psiphon", "tag": "visible-psi"},
            {"type": "masque", "tag": "m1", "handshake_detour": "helper §hide§"}
        ],
        "endpoints": [
            {"type": "sstp-client", "tag": "sstp-1"}
        ]
    });
    assert!(lazy_proxy_tags(&psi_input).contains(&"sstp-1".to_string()));
    let psi_doc: Value = serde_json::from_str(
        &build_config(&psi_input.to_string().into_bytes(), &HiddifyOptions::default_hiddify_options(), &base_ctx())
            .unwrap()
            .config_json,
    )
    .unwrap();
    let m1 = psi_doc["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "m1")
        .unwrap();
    assert_eq!(m1["handshake_detour"], "visible-psi");
    assert!(psi_doc["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .any(|o| o["tag"] == "visible-psi"));
    assert!(!psi_doc["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .any(|o| o["tag"] == "helper §hide§"));
}
