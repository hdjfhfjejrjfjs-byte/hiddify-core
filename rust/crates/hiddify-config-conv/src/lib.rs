//! Pure-Rust heterogeneous proxy config converters (`hiddify-config-conv`):
//! - Bidirectional Xray JSON <-> Share Links (`xray`)
//! - Clash / Clash.Meta YAML -> Sing-box JSON (`clash`)
//! - Share Links / WireGuard / OpenVPN -> Sing-box JSON (`ray2sing`)
//! - Sing-box JSON normalization & legacy WireGuard migration (`singbox_norm`)
//! - Duplicate proxy/group tag numbering (`duplicates`)
//! - Stable proxy tags & canonical SHA-256 fingerprinting (`stable_tags`)

pub mod builder;
pub mod clash;
pub mod duplicates;
pub mod parse_profile;
pub mod ray2sing;
pub mod singbox_norm;
pub mod stable_tags;
pub mod xray;

pub use clash::{clash_yaml_to_singbox_json, move_amnezia_wireguard_fields, parse_yaml_config, ClashParseResult};
pub use duplicates::{free_name, number_duplicates, DuplicateNames};
pub use parse_profile::{parse_profile, strip_json_comments, ProfileCandidate, ProfileParsePlan};
pub use ray2sing::ray_to_singbox_json;
pub use singbox_norm::{
    legacy_wireguard_outbound_to_endpoint, move_legacy_wireguard_outbounds,
    normalize_singbox_config, number_singbox_duplicates,
};
pub use stable_tags::{proxy_items, stable_proxy_tags, ProxyItem};
pub use xray::{share_links_to_xray_json, xray_json_to_share_links, xray_json_value_to_share_links};

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use serde_json::Value;

    const UUID: &str = "12345678-abcd-abcd-abcd-123456789abc";
    const PBK: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    #[test]
    fn test_xray_json_to_share_links_flattening_xdrive_and_dedup() {
        let xray_cfg = r#"[
            {
                "outbounds": [
                    {
                        "protocol": "vless",
                        "tag": "MyNode",
                        "settings": {
                            "vnext": [{
                                "address": "edge.example.com",
                                "port": 443,
                                "users": [{"id": "12345678-abcd-abcd-abcd-123456789abc", "encryption": "none", "flow": "xtls-rprx-vision"}]
                            }]
                        },
                        "streamSettings": {
                            "network": "tcp",
                            "security": "reality",
                            "tcpSettings": {
                                "header": {"type": "http", "request": {"path": ["/a"], "headers": {"Host": ["cdn.example.com"]}}}
                            },
                            "realitySettings": {
                                "publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                                "serverName": "sni.example.com",
                                "fingerprint": "chrome",
                                "shortId": "1a2b"
                            },
                            "sockopt": {"dialMode": "oob.0,32,65"}
                        }
                    },
                    {
                        "protocol": "freedom",
                        "tag": "direct"
                    }
                ]
            }
        ]"#;

        let (links, ok) = xray_json_to_share_links(xray_cfg);
        assert!(ok);
        assert!(links.starts_with("vless://12345678-abcd-abcd-abcd-123456789abc@edge.example.com:443?"));
        assert!(links.contains("pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
        assert!(links.contains("headerType=http"));
        assert!(links.contains("dialMode=oob.0%2C32%2C65"));
        assert!(links.ends_with("#MyNode"));
    }

    #[test]
    fn test_share_links_to_xray_preserves_xhttp_extra_and_vmess_reality() {
        let extra = r#"{"downloadSettings":{"security":"reality","realitySettings":{"serverName":"dl.example.com"}}}"#;
        let vless = format!(
            "vless://{UUID}@xh.example.com:443?encryption=none&amp;type=xhttp&amp;path=%2Fxh&amp;mode=auto&amp;extra={}#XNode",
            url::form_urlencoded::byte_serialize(extra.as_bytes()).collect::<String>()
        );
        let vmess_json = serde_json::json!({
            "v": "2",
            "ps": "VMessRL",
            "add": "vm.example.com",
            "port": "443",
            "id": UUID,
            "aid": "0",
            "net": "xhttp",
            "path": "/v",
            "tls": "reality",
            "sni": "sni.vm.com",
            "pbk": PBK,
            "sid": "abcd",
            "extra": extra,
        });
        let vmess = format!("vmess://{}", STANDARD.encode(vmess_json.to_string()));
        let combined = format!("{vless}\n{vmess}");

        let out_json = share_links_to_xray_json(&combined).expect("xray conversion");
        let parsed: Value = serde_json::from_str(&out_json).unwrap();
        let obs = parsed["outbounds"].as_array().unwrap();
        assert_eq!(obs.len(), 2);
        assert_eq!(obs[0]["tag"], "XNode");
        // Verify `target` was never injected as null into downloadSettings.realitySettings
        assert!(obs[0]["streamSettings"]["xhttpSettings"]["extra"]["downloadSettings"]["realitySettings"]
            .get("target")
            .is_none());
        assert_eq!(obs[1]["protocol"], "vmess");
        assert_eq!(obs[1]["streamSettings"]["security"], "reality");
        assert_eq!(obs[1]["streamSettings"]["realitySettings"]["fingerprint"], "chrome");
        assert_eq!(obs[1]["streamSettings"]["realitySettings"]["publicKey"], PBK);
    }

    #[test]
    fn test_yaml_wireguard_ini_rejected_and_clash_awg_converted() {
        assert!(parse_yaml_config(b"[Interface]\nPrivateKey = abc\n").is_none());

        let clash_yaml = br#"
proxies:
  - name: "NodeA"
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: 12345678-abcd-abcd-abcd-123456789abc
    tls: true
    servername: example.com
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: example.com
  - name: "NodeA"
    type: wireguard
    server: 162.159.192.1
    port: 2408
    ip: 172.16.0.2
    private-key: "YNXtAzepDqRv9H52osJVDQnznT5AL11eGFTK9ZPVtWU="
    public-key: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
    allowed-ips: ["0.0.0.0/0", "::/0"]
    persistent-keepalive: 25
    amnezia-wg-option:
      jc: 4
      jmin: 40
      jmax: 70
      s1: 15
      s2: 20
      h1: 100
"#;
        assert!(parse_yaml_config(clash_yaml).is_some());
        match clash_yaml_to_singbox_json(clash_yaml) {
            ClashParseResult::Converted(json_str) => {
                let doc: Value = serde_json::from_str(&json_str).unwrap();
                let obs = doc["outbounds"].as_array().unwrap();
                assert!(obs.iter().any(|o| o["tag"] == "NodeA" && o["type"] == "vless"));
                let eps = doc["endpoints"].as_array().unwrap();
                assert_eq!(eps.len(), 1);
                assert_eq!(eps[0]["tag"], "NodeA § 2");
                assert_eq!(eps[0]["type"], "awg");
                assert_eq!(eps[0]["awg"]["jc"], 4);
                assert_eq!(eps[0]["awg"]["h1"], "100");
                assert_eq!(eps[0]["peers"][0]["persistent_keepalive_interval"], 25);
            }
            _ => panic!("expected Clash conversion success"),
        }
    }
}
