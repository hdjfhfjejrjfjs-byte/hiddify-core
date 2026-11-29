//! Comprehensive integration tests for `ray2sing`, `singbox_norm`, and `stable_tags`.

use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_RAW_URL};
use base64::Engine;
use hiddify_config_conv::{
    normalize_singbox_config, proxy_items, ray_to_singbox_json, stable_proxy_tags,
};
use serde_json::{json, Value};

fn parse_links(input: &str) -> Value {
    let out = ray_to_singbox_json(input, false).expect("ray_to_singbox_json should succeed");
    serde_json::from_str(&out).expect("valid sing-box json")
}

#[test]
fn test_vless_xhttp_extra_html_amp_ipv6_and_tfo() {
    let extra = r#"{"xPaddingBytes":"100-1000","noGRPCHeader":true,"headers":{"X-Custom":"val"},"downloadSettings":{"address":"dl.example.com","port":8443,"security":"reality","xhttpSettings":{"path":"/dl","host":"dl.host"},"realitySettings":{"serverName":"dl.sni","publicKey":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB","shortId":"12","fingerprint":"firefox"}}}"#;
    let enc_extra: String = url::form_urlencoded::byte_serialize(extra.as_bytes()).collect();
    let link = format!(
        "vless://12345678-abcd-abcd-abcd-123456789abc@edge.example.com:443?encryption=none&amp;security=reality&amp;sni=sni.example.com&amp;pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&amp;sid=1a2b&amp;fp=chrome&amp;type=xhttp&amp;path=%2Fxh&amp;host=h.example.com&amp;mode=packet-up&amp;extra={enc_extra}&amp;tfo=1&amp;ipv6=1#VlessXhttp"
    );
    let doc = parse_links(&link);
    let ob = &doc["outbounds"][0];
    assert_eq!(ob["type"], "vless");
    assert_eq!(ob["tag"], "VlessXhttp § 0");
    assert_eq!(ob["tcp_fast_open"], true);
    assert_eq!(ob["tls"]["reality"]["public_key"], "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    assert_eq!(ob["transport"]["type"], "xhttp");
    assert_eq!(ob["transport"]["no_grpc_header"], true);
    assert_eq!(ob["transport"]["headers"]["X-Custom"], "val");
    assert_eq!(ob["transport"]["download"]["server"], "dl.example.com");
    assert_eq!(ob["transport"]["download"]["server_port"], 8443);
    assert_eq!(ob["transport"]["download"]["path"], "/dl");
    assert_eq!(doc["experimental"]["monitoring"]["ipv6_declared"]["VlessXhttp § 0"], true);
}

#[test]
fn test_vmess_ws_and_reality() {
    let ws_json = json!({
        "v": "2", "ps": "VMessWS", "add": "vm.example.com", "port": "443",
        "id": "12345678-abcd-abcd-abcd-123456789abc", "aid": "0", "scy": "aes-128-gcm",
        "net": "ws", "host": "cdn.vm.example.com", "path": "/vm?ed=2048",
        "tls": "tls", "sni": "sni.vm.example.com", "fp": "chrome"
    });
    let doc = parse_links(&format!("vmess://{}", B64_STD.encode(ws_json.to_string())));
    let ob = &doc["outbounds"][0];
    assert_eq!(ob["type"], "vmess");
    assert_eq!(ob["tls"]["alpn"], json!(["http/1.1"]));
    assert_eq!(ob["transport"]["max_early_data"], 2048);
    assert_eq!(ob["transport"]["path"], "/vm");
}

#[test]
fn test_finalmask_merge_mirage_and_dial_mode_oob() {
    let fm = r#"{"tcp":[{"type":"merge","settings":{"times":100,"delayMs":30,"maxBytes":16384}}]}"#;
    let enc_fm: String = url::form_urlencoded::byte_serialize(fm.as_bytes()).collect();
    let link = format!(
        "vless://12345678-abcd-abcd-abcd-123456789abc@1.2.3.4:443?security=tls&sni=example.com&fm={enc_fm}&dialMode=oob.0,32,65#FmOob"
    );
    let doc = parse_links(&link);
    let tcp = doc["outbounds"][0]["finalmask"]["tcp"].as_array().unwrap();
    assert_eq!(tcp.len(), 2);
    assert_eq!(tcp[0]["type"], "merge");
    assert_eq!(tcp[1]["type"], "oob");
    assert_eq!(tcp[1]["settings"]["bytes"], json!([0, 32, 65]));

    // Invalid finalmask & dialMode are rejected
    for bad in [
        r#"{"tcp":[{"type":"nope"}]}"#,
        r#"{"tcp":[{"type":"mirage","settings":{"layout":"both"}}]}"#,
        r#"{"tcp":[{"type":"fragment","settings":{"packets":"0-3","length":"1-10"}}]}"#,
        r#"{"udp":[{"type":"xdns","settings":{}}]}"#,
    ] {
        let enc: String = url::form_urlencoded::byte_serialize(bad.as_bytes()).collect();
        let bad_link = format!("vless://12345678-abcd-abcd-abcd-123456789abc@1.2.3.4:443?security=tls&fm={enc}#bad");
        assert!(ray_to_singbox_json(&bad_link, false).is_err(), "expected error for {bad}");
    }
    assert!(ray_to_singbox_json("vless://12345678-abcd-abcd-abcd-123456789abc@1.2.3.4:443?security=tls&dialMode=oob.256#bad", false).is_err());
}

#[test]
fn test_hysteria2_finalmask_drops_duplicate_salamander_and_maps_quic_params() {
    let fm = r#"{"udp":[{"type":"salamander","settings":{"password":"p"}}],"quicParams":{"congestion":"brutal","brutalUp":"100 mbps","brutalDown":"200 mbps","bbrProfile":"aggressive","maxIdleTimeout":30,"keepAlivePeriod":10}}"#;
    let enc_fm: String = url::form_urlencoded::byte_serialize(fm.as_bytes()).collect();
    let link = format!("hy2://pass@hy2.example.com:443,10000-10100?sni=hy2.example.com&obfs=salamander&obfs-password=p&fm={enc_fm}#Hy2");
    let doc = parse_links(&link);
    let ob = &doc["outbounds"][0];
    assert!(ob.get("obfs").is_none());
    assert_eq!(ob["server_ports"], json!(["443:443", "10000:10100"]));
    assert_eq!(ob["up_mbps"], 105);
    assert_eq!(ob["down_mbps"], 210);
    assert_eq!(ob["bbr_profile"], "aggressive");
    assert_eq!(ob["idle_timeout"], "30s");
    assert_eq!(ob["keep_alive_period"], "10s");
}

#[test]
fn test_dns_tunnels_slipnet_dnst_masterdns_soar_whitedns() {
    // SlipNet -> chain socks -> dnstt
    let slip = "18|dnstt|SlipNode|t.example.com|8.8.8.8:53:0|||||||deadbeef|u|p|||||||||udp|||||||||||||||||1200";
    let doc = parse_links(&format!("slipnet://{}", B64_STD.encode(slip)));
    let obs = doc["outbounds"].as_array().unwrap();
    assert_eq!(obs.len(), 2);
    assert_eq!(obs[0]["type"], "dnstt");
    assert_eq!(obs[1]["type"], "socks");
    assert_eq!(obs[1]["detour"], obs[0]["tag"]);

    // DNST URL spec -> chain ssh -> dnstt
    let dnst = "dnst://t.example.com/vaydns/socks?pubkey=deadbeef&user=u&password=p#DnstNode";
    let doc2 = parse_links(dnst);
    assert_eq!(doc2["outbounds"][0]["type"], "dnstt");
    assert_eq!(doc2["outbounds"][1]["type"], "socks");

    // WhiteDNS Soar profile
    let soar_key = B64_RAW_URL.encode([7u8; 32]);
    let whitedns = json!({
        "schema": "whitedns.profile",
        "profile": {
            "name": "WhiteSoar",
            "server": { "domain": "s.example.com.", "public_key": soar_key },
            "resolvers": ["8.8.8.8"],
            "soarSettings": { "discovery": "true", "country": "ir", "holdMs": 200 }
        }
    });
    let doc3 = parse_links(&format!("soar://{}", B64_RAW_URL.encode(whitedns.to_string())));
    let soar = &doc3["outbounds"][0];
    assert_eq!(soar["type"], "soar");
    assert_eq!(soar["domain"], "s.example.com");
    assert_eq!(soar["hold"], "200ms");
    assert_eq!(soar["smart_pool"]["discovery"]["country"], "ir");
    assert_eq!(soar["resolvers"], json!(["8.8.8.8", "auto"]));
}

#[test]
fn test_masque_mahsang_warp_and_aether_chain() {
    // MahsaNG key-before-@ format to Cloudflare WARP range -> warp endpoint mode=masque
    let mlink = "masque://MHcCAQEEIA%2F%2F@162.159.198.2:8095?transport=h3&address=172.16.0.2/32&mtu=1280&sni=consumer-masque.cloudflareclient.com#Mahsa+Node";
    let doc = parse_links(mlink);
    let ep = &doc["endpoints"][0];
    assert_eq!(ep["type"], "warp");
    assert_eq!(ep["mode"], "masque");
    assert_eq!(ep["tag"], "Mahsa Node § 0");
    assert_eq!(ep["masque"]["device"]["private_key"], "MHcCAQEEIA//");
    assert_eq!(ep["masque"]["tls"]["insecure"], true);

    // Aether wg-over-masque -> 2 chained warp endpoints, inner behind detour has rotate_ports=false
    let aether = "aether://?protocol=wg-over-masque&scan=turbo&ip=v6&transport=h2#AetherTwo";
    let doc2 = parse_links(aether);
    let eps = doc2["endpoints"].as_array().unwrap();
    assert_eq!(eps.len(), 2);
    assert_eq!(eps[0]["mode"], "masque");
    assert_eq!(eps[1]["mode"], "wg");
    assert_eq!(eps[1]["detour"], eps[0]["tag"]);
    assert_eq!(eps[1]["rotate_ports"], false);
}

#[test]
fn test_wireguard_conf_awg_and_openvpn_and_splitter() {
    let multi = "# Name = ConfOne\n[Interface]\nPrivateKey = aGlkZGlmeS1oaWRkaWZ5LWhpZGRpZnktaGlkZGlmeT0=\nAddress = 172.16.0.2/32\nJc = 4\nJmin = 40\nJmax = 70\n\n[Peer]\nPublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\nEndpoint = 162.159.192.1:2408\nReserved = 1, 2, 3\n===\n# comment\ntor://#MyTor\n";
    let doc = parse_links(multi);
    // Reserved + noise-only AWG (s1..s4=0, h1..h4 empty) downgrades to wireguard with noise!
    assert_eq!(doc["endpoints"][0]["type"], "wireguard");
    assert_eq!(doc["endpoints"][0]["tag"], "ConfOne § 0");
    assert_eq!(doc["endpoints"][0]["noise"]["fake_packet"]["count"], "4-4");
    assert_eq!(doc["outbounds"][0]["type"], "tor");
    assert_eq!(doc["outbounds"][0]["tag"], "MyTor § 1");

    let ovpn = "client\ndev tun\nproto udp\nremote vpn.example.com 1194\ncipher AES-256-GCM\n<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>\n";
    let doc2 = parse_links(ovpn);
    assert_eq!(doc2["endpoints"][0]["type"], "openvpn-client");
    assert_eq!(doc2["endpoints"][0]["server"], "vpn.example.com");
    assert_eq!(doc2["endpoints"][0]["mode"], "tls");
}

#[test]
fn test_normalize_singbox_and_stable_proxy_tags() {
    let raw = json!({
        "outbounds": [
            {
                "type": "wireguard", "tag": "Dup", "server": "162.159.192.1", "server_port": 2408,
                "local_address": "172.16.0.2/32", "private_key": "pk", "peer_public_key": "pub",
                "jc": 4, "jmin": 40, "jmax": 70
            },
            {
                "type": "shadowsocks", "tag": "Dup", "server": "1.2.3.4", "server_port": 443,
                "method": "aes-128-gcm", "password": "p", "detour": "Dup"
            },
            {
                "type": "selector", "tag": "G", "outbounds": ["Dup", "Dup"]
            }
        ],
        "route": { "final": "G" }
    });
    let norm_str = normalize_singbox_config(raw, false).unwrap();
    let norm: Value = serde_json::from_str(&norm_str).unwrap();
    assert!(norm.get("route").is_none());
    assert_eq!(norm["endpoints"][0]["type"], "awg");
    assert_eq!(norm["endpoints"][0]["tag"], "Dup");
    assert_eq!(norm["outbounds"][0]["tag"], "Dup § 2");
    assert_eq!(norm["outbounds"][0]["detour"], "Dup");
    assert_eq!(norm["outbounds"][1]["outbounds"], json!(["Dup", "Dup § 2"]));

    // Stable proxy tags across subscription update + free number assignment
    let prev = json!({
        "outbounds": [
            {"type": "shadowsocks", "tag": "x § 0", "server": "a.example.com", "server_port": 443, "method": "aes-128-gcm", "password": "p&<1>"}
        ]
    });
    let prev_items = proxy_items(prev.as_object().unwrap());
    assert_eq!(prev_items.len(), 1);

    let next = json!({
        "outbounds": [
            {"type": "shadowsocks", "tag": "x § 0", "server": "new.example.com", "server_port": 443, "method": "aes-128-gcm", "password": "p"},
            {"type": "shadowsocks", "tag": "x § 1", "server": "a.example.com", "server_port": 443, "method": "aes-128-gcm", "password": "p&<1>"}
        ]
    });
    let (updated, items, renamed) =
        stable_proxy_tags(next.to_string().as_bytes(), &prev_items).unwrap();
    assert_eq!(renamed, 2);
    assert_eq!(items[0].tag, "x § 2");
    assert_eq!(items[1].tag, "x § 0");
    let updated_val: Value = serde_json::from_slice(&updated.unwrap()).unwrap();
    assert_eq!(updated_val["outbounds"][0]["tag"], "x § 2");
    assert_eq!(updated_val["outbounds"][1]["tag"], "x § 0");
}
