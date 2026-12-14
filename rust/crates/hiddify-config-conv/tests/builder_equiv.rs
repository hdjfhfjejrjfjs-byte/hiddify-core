use hiddify_config_conv::builder::inbounds::{drop_auto_redirect, system_proxy_op};
use hiddify_config_conv::builder::keep_top::{
    apply_keep_top, chosen_proxies, keep_only_proxies, lazy_proxy_tags, user_proxy_tags,
};
use hiddify_config_conv::builder::options::{
    BuildContext, ChainWarpAwgOptions, ChainWarpMasqueOptions, DomainStrategy, HiddifyOptions,
    CHAIN_MODE_PSIPHON, CHAIN_MODE_SELECTABLE, CHAIN_MODE_WARP, CHAIN_MODE_WARP_AUTO,
    CHAIN_STATUS_EXTRA_SECURITY, CHAIN_STATUS_UNBLOCKER, DNS_MULTI_DIRECT_TAG,
    DNS_MULTI_REMOTE_TAG, ERR_PREFIX_ROUTER_NEEDS_ROOT, ERR_PREFIX_ROUTER_UNSUPPORTED,
    KEEP_TOP_ANSWERING, OUTBOUND_SELECT_TAG,
};
use hiddify_config_conv::builder::outbounds::proxy_details_from_doc;
use hiddify_config_conv::builder::{build_config, default_clash_api_secret};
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
