//! Clash & Clash.Meta YAML -> Sing-box JSON converter matching `v2/config/parser.go`,
//! `github.com/xmdhs/clash2singbox`, and `ray2sing.MoveAmneziaWireGuardFields`.

use crate::duplicates::number_duplicates;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::IpAddr;

const CLASH_AMNEZIA_FIELDS: &[&str] = &[
    "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4",
    "i5",
];

const AWG_FIELDS: &[&str] = &[
    "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4",
    "i5", "ip", "id", "ib",
];

const WG_ONLY_FIELDS: &[&str] = &["system", "name", "workers", "udp_timeout", "noise"];

pub enum ClashParseResult {
    NotClash,
    Converted(String),
    Error(String),
}

/// Parses YAML and returns `Some(json_value)` iff it is a YAML mapping or a non-empty list of mappings
/// (excluding `[Interface]` WireGuard INI files which YAML parses as `["Interface"]`).
pub fn parse_yaml_config(content: &[u8]) -> Option<Value> {
    let yaml_val: serde_yaml::Value = serde_yaml::from_slice(content).ok()?;
    let is_valid = match &yaml_val {
        serde_yaml::Value::Mapping(_) => true,
        serde_yaml::Value::Sequence(seq) => {
            !seq.is_empty() && seq.iter().all(|item| item.is_mapping())
        }
        _ => false,
    };
    if !is_valid {
        return None;
    }
    serde_json::to_value(yaml_val).ok()
}

/// Converts Clash / Clash.Meta YAML into sing-box JSON config matching `parseClashContent`.
pub fn clash_yaml_to_singbox_json(content: &[u8]) -> ClashParseResult {
    let Ok(yaml_root) = serde_yaml::from_slice::<serde_yaml::Value>(content) else {
        return ClashParseResult::NotClash;
    };
    let Some(root_map) = yaml_root.as_mapping() else {
        return ClashParseResult::NotClash;
    };
    let Some(proxies_yaml) = root_map.get(serde_yaml::Value::String("proxies".to_string())) else {
        return ClashParseResult::NotClash;
    };
    if proxies_yaml.is_null() {
        return ClashParseResult::NotClash;
    }
    let Some(proxies_seq) = proxies_yaml.as_sequence() else {
        return ClashParseResult::NotClash;
    };
    if proxies_seq.is_empty() {
        return ClashParseResult::Error("[ClashParser] no outbounds found".to_string());
    }

    let Ok(Value::Array(mut raw_proxies)) = serde_json::to_value(proxies_seq) else {
        return ClashParseResult::NotClash;
    };
    let mut raw_groups: Vec<Value> = root_map
        .get(serde_yaml::Value::String("proxy-groups".to_string()))
        .and_then(|g| serde_json::to_value(g).ok())
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default();

    number_clash_duplicates(&mut raw_proxies, &mut raw_groups);

    let (converted, mut endpoints, conv_err) = clash_to_sing(&raw_proxies, &raw_groups);
    if let Some(err) = conv_err {
        return ClashParseResult::Error(format!(
            "[ClashParser] converting clash to sing-box error: {err}"
        ));
    }

    // Apply `addClashWireGuardFields` before `move_amnezia_wireguard_fields`
    apply_clash_wireguard_extras(&raw_proxies, &mut endpoints);
    move_amnezia_wireguard_fields(&mut endpoints);

    let tags: Vec<String> = converted
        .iter()
        .filter(|ob| {
            let ign = ob.get("_ignored").and_then(|v| v.as_bool()).unwrap_or(false);
            let tag = ob.get("tag").and_then(|v| v.as_str()).unwrap_or("");
            !ign && !tag.is_empty()
        })
        .filter_map(|ob| ob.get("tag").and_then(|v| v.as_str()).map(|s| s.to_string()))
        .collect();

    let mut outbounds: Vec<Value> = Vec::with_capacity(converted.len() + 4);
    if !tags.is_empty() {
        let mut sel_members = Vec::with_capacity(tags.len() + 1);
        sel_members.push(Value::String("urltest".to_string()));
        for t in &tags {
            sel_members.push(Value::String(t.clone()));
        }
        outbounds.push(json!({
            "type": "selector",
            "tag": "select",
            "outbounds": sel_members,
            "default": "urltest"
        }));
        outbounds.push(json!({
            "type": "urltest",
            "tag": "urltest",
            "outbounds": tags
        }));
    }

    for mut ob in converted {
        if let Some(m) = ob.as_object_mut() {
            m.remove("_ignored");
        }
        outbounds.push(ob);
    }
    outbounds.push(json!({ "type": "direct", "tag": "direct" }));
    outbounds.push(json!({ "type": "block", "tag": "block" }));

    let mut doc = Map::new();
    doc.insert("log".to_string(), json!({}));
    doc.insert("dns".to_string(), json!({}));
    doc.insert("inbounds".to_string(), json!([]));
    doc.insert("outbounds".to_string(), Value::Array(outbounds));
    doc.insert("route".to_string(), json!({}));
    doc.insert("experimental".to_string(), json!({}));
    if !endpoints.is_empty() {
        doc.insert("endpoints".to_string(), Value::Array(endpoints));
    }

    match serde_json::to_string(&Value::Object(doc)) {
        Ok(s) => ClashParseResult::Converted(s),
        Err(e) => ClashParseResult::Error(format!("[ClashParser] {e}")),
    }
}

fn number_clash_duplicates(proxies: &mut [Value], groups: &mut [Value]) {
    let mut names = Vec::with_capacity(proxies.len() + groups.len());
    for p in proxies.iter() {
        names.push(
            p.get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        );
    }
    for g in groups.iter() {
        names.push(
            g.get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        );
    }
    let (renamed, dups) = number_duplicates(&names);
    if !dups.has() {
        return;
    }
    for (i, p) in proxies.iter_mut().enumerate() {
        if let Some(obj) = p.as_object_mut() {
            obj.insert("name".to_string(), Value::String(renamed[i].clone()));
            if let Some(dp) = obj
                .get("dialer-proxy")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
            {
                obj.insert("dialer-proxy".to_string(), Value::String(dups.detour(i, &dp)));
            }
        }
    }
    for (j, g) in groups.iter_mut().enumerate() {
        let i = proxies.len() + j;
        if let Some(obj) = g.as_object_mut() {
            obj.insert("name".to_string(), Value::String(renamed[i].clone()));
            if let Some(arr) = obj.get("proxies").and_then(|v| v.as_array()) {
                let list: Vec<String> = arr
                    .iter()
                    .map(|x| x.as_str().unwrap_or("").to_string())
                    .collect();
                let updated: Vec<Value> = dups
                    .members(i, &list)
                    .into_iter()
                    .map(Value::String)
                    .collect();
                obj.insert("proxies".to_string(), Value::Array(updated));
            }
        }
    }
}

fn as_str<'a>(m: &'a Map<String, Value>, k: &str) -> &'a str {
    m.get(k).and_then(|v| v.as_str()).unwrap_or("")
}

fn as_string_loose(m: &Map<String, Value>, k: &str) -> String {
    match m.get(k) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

fn as_bool_clash(m: &Map<String, Value>, k: &str) -> bool {
    match m.get(k) {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64() == Some(1),
        Some(Value::String(s)) => s == "true" || s == "1",
        _ => false,
    }
}

fn as_i64_clash(m: &Map<String, Value>, k: &str) -> i64 {
    match m.get(k) {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0),
        Some(Value::String(s)) => s.parse::<i64>().unwrap_or(0),
        _ => 0,
    }
}

fn clash_type_map(t: &str) -> Option<&'static str> {
    match t {
        "ss" => Some("shadowsocks"),
        "vmess" => Some("vmess"),
        "vless" => Some("vless"),
        "trojan" => Some("trojan"),
        "socks5" => Some("socks"),
        "http" => Some("http"),
        "hysteria" => Some("hysteria"),
        "hysteria2" => Some("hysteria2"),
        "wireguard" => Some("wireguard"),
        "tuic" => Some("tuic"),
        "anytls" => Some("anytls"),
        _ => None,
    }
}

fn clash_to_sing(
    proxies: &[Value],
    groups: &[Value],
) -> (Vec<Value>, Vec<Value>, Option<String>) {
    let mut sl: Vec<Value> = Vec::with_capacity(proxies.len() + 1);
    let mut eps: Vec<Value> = Vec::new();
    let mut errs: Vec<String> = Vec::new();

    for v in proxies {
        let Some(p) = v.as_object() else {
            continue;
        };
        let p_type = as_str(p, "type");
        let Some(sing_type) = clash_type_map(p_type) else {
            errs.push(format!("comm: unsupported type {p_type}"));
            continue;
        };

        if sing_type == "wireguard" {
            match convert_wireguard_endpoint(p) {
                Ok(ep) => eps.push(ep),
                Err(e) => errs.push(e),
            }
            continue;
        }

        let mut base = match build_common_outbound(p, sing_type) {
            Ok(b) => b,
            Err(e) => {
                errs.push(e);
                continue;
            }
        };

        let res = match sing_type {
            "vmess" => convert_vmess(p, &mut base).map(|()| vec![Value::Object(base)]),
            "vless" => convert_vless(p, &mut base).map(|()| vec![Value::Object(base)]),
            "shadowsocks" => convert_ss(p, base),
            "trojan" => convert_trojan(p, &mut base).map(|()| vec![Value::Object(base)]),
            "http" | "socks" => convert_http_or_socks(p, &mut base).map(|()| vec![Value::Object(base)]),
            "hysteria" => convert_hysteria(p, &mut base).map(|()| vec![Value::Object(base)]),
            "hysteria2" => convert_hysteria2(p, &mut base).map(|()| vec![Value::Object(base)]),
            "tuic" => convert_tuic(p, &mut base).map(|()| vec![Value::Object(base)]),
            "anytls" => convert_anytls(p, &mut base).map(|()| vec![Value::Object(base)]),
            _ => Err(format!("unsupported type {sing_type}")),
        };
        match res {
            Ok(items) => sl.extend(items),
            Err(e) => errs.push(e),
        }
    }

    let mut slm: HashMap<String, Value> = HashMap::new();
    for item in &sl {
        if let Some(tag) = item.get("tag").and_then(|v| v.as_str()) {
            slm.insert(tag.to_string(), item.clone());
        }
    }
    for g in groups {
        let Some(gm) = g.as_object() else { continue };
        if as_str(gm, "type") != "relay" {
            continue;
        }
        let gname = as_str(gm, "name");
        let members: Vec<String> = gm
            .get("proxies")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        sl.extend(build_relay(&slm, &members, gname));
    }

    let joined_err = if errs.is_empty() {
        None
    } else {
        Some(errs.join("; "))
    };
    (sl, eps, joined_err)
}

fn build_relay(slm: &HashMap<String, Value>, pl: &[String], name: &str) -> Vec<Value> {
    if pl.len() < 2 {
        return Vec::new();
    }
    let Some(mut s0) = slm.get(&pl[pl.len() - 1]).cloned() else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(pl.len());
    for i in (0..=pl.len() - 2).rev() {
        let Some(mut s1) = slm.get(&pl[i]).cloned() else {
            return Vec::new();
        };
        let s0_tag = s0
            .get("tag")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if let Some(m) = s1.as_object_mut() {
            m.insert("detour".to_string(), Value::String(s0_tag));
            if i != 0 {
                m.insert("_ignored".to_string(), Value::Bool(true));
            }
            let cur_tag = m.get("tag").and_then(|v| v.as_str()).unwrap_or("");
            m.insert(
                "tag".to_string(),
                Value::String(format!("{cur_tag}-relay-{name}")),
            );
        }
        s0 = s1.clone();
        out.push(s1);
    }
    out
}

fn build_common_outbound(p: &Map<String, Value>, sing_type: &str) -> Result<Map<String, Value>, String> {
    let port_str = as_string_loose(p, "port");
    let port: i64 = if port_str.is_empty() && sing_type == "hysteria" && !as_str(p, "ports").is_empty() {
        0
    } else {
        port_str
            .parse::<i64>()
            .map_err(|e| format!("comm: invalid port {port_str:?}: {e}"))?
    };

    let mut s = Map::new();
    s.insert("type".to_string(), Value::String(sing_type.to_string()));
    let name = as_string_loose(p, "name");
    if !name.is_empty() {
        s.insert("tag".to_string(), Value::String(name));
    }
    let server = as_string_loose(p, "server");
    if !server.is_empty() {
        s.insert("server".to_string(), Value::String(server));
    }
    if port != 0 {
        s.insert("server_port".to_string(), json!(port));
    }
    let pw = as_string_loose(p, "password");
    if !pw.is_empty() {
        s.insert("password".to_string(), Value::String(pw));
    }
    let dp = as_string_loose(p, "dialer-proxy");
    if !dp.is_empty() {
        s.insert("detour".to_string(), Value::String(dp));
    }
    if let Some(smux) = p.get("smux").and_then(|v| v.as_object()) {
        if as_bool_clash(smux, "enabled") {
            let mut mux = Map::new();
            mux.insert("enabled".to_string(), Value::Bool(true));
            let max_streams = as_i64_clash(smux, "max-streams");
            if max_streams != 0 {
                mux.insert("max_streams".to_string(), json!(max_streams));
            } else {
                mux.insert(
                    "min_streams".to_string(),
                    json!(as_i64_clash(smux, "min-streams").max(4)),
                );
                mux.insert(
                    "max_connections".to_string(),
                    json!(as_i64_clash(smux, "max-connections").max(4)),
                );
            }
            if as_bool_clash(smux, "padding") {
                mux.insert("padding".to_string(), Value::Bool(true));
            }
            let proto = as_str(smux, "protocol");
            if !proto.is_empty() {
                mux.insert("protocol".to_string(), Value::String(proto.to_string()));
            }
            s.insert("multiplex".to_string(), Value::Object(mux));
        }
    }
    if as_bool_clash(p, "tfo") {
        s.insert("tcp_fast_open".to_string(), Value::Bool(true));
    }
    if as_bool_clash(p, "mptcp") {
        s.insert("tcp_multi_path".to_string(), Value::Bool(true));
    }
    Ok(s)
}

fn apply_tls(p: &Map<String, Value>, s: &mut Map<String, Value>, force_tls: bool) {
    let tls_on = force_tls || as_bool_clash(p, "tls");
    let mut tls_map = Map::new();
    if tls_on {
        tls_map.insert("enabled".to_string(), Value::Bool(true));
        if as_bool_clash(p, "disable-sni") {
            tls_map.insert("disable_sni".to_string(), Value::Bool(true));
        }
        let sni = if !as_str(p, "servername").is_empty() {
            as_str(p, "servername")
        } else if !as_str(p, "sni").is_empty() {
            as_str(p, "sni")
        } else {
            as_str(p, "server")
        };
        if !sni.is_empty() {
            tls_map.insert("server_name".to_string(), Value::String(sni.to_string()));
        }
        let cfp = as_str(p, "client-fingerprint");
        if !cfp.is_empty() {
            tls_map.insert(
                "utls".to_string(),
                json!({ "enabled": true, "fingerprint": cfp }),
            );
        }
        if as_bool_clash(p, "skip-cert-verify") {
            tls_map.insert("insecure".to_string(), Value::Bool(true));
        }
        if let Some(alpn) = p.get("alpn").and_then(|v| v.as_array()).filter(|a| !a.is_empty()) {
            tls_map.insert("alpn".to_string(), Value::Array(alpn.clone()));
        }
    }
    if let Some(ro) = p.get("reality-opts").and_then(|v| v.as_object()) {
        let pbk = as_str(ro, "public-key");
        if !pbk.is_empty() {
            let mut rl = Map::new();
            rl.insert("enabled".to_string(), Value::Bool(true));
            rl.insert("public_key".to_string(), Value::String(pbk.to_string()));
            let sid = as_string_loose(ro, "short-id");
            if !sid.is_empty() {
                rl.insert("short_id".to_string(), Value::String(sid));
            }
            tls_map.insert("reality".to_string(), Value::Object(rl));
        }
    }
    if !tls_map.is_empty() {
        s.insert("tls".to_string(), Value::Object(tls_map));
    }
}

fn packet_encoding_val(p: &Map<String, Value>) -> Option<&'static str> {
    let pe = if !as_str(p, "packet-encoding").is_empty() {
        as_str(p, "packet-encoding")
    } else {
        as_str(p, "packet_encoding")
    };
    match pe {
        "packetaddr" => Some("packetaddr"),
        "packet" => Some("packet"),
        "xudp" => Some("xudp"),
        _ => None,
    }
}

fn apply_ws_transport(p: &Map<String, Value>, s: &mut Map<String, Value>) {
    let ws_opts = p.get("ws-opts").and_then(|v| v.as_object());
    let http_upgrade = ws_opts
        .map(|w| as_bool_clash(w, "v2ray-http-upgrade"))
        .unwrap_or(false);
    let mut tr = Map::new();
    tr.insert(
        "type".to_string(),
        Value::String(if http_upgrade { "httpupgrade" } else { "ws" }.to_string()),
    );

    let mut headers = Map::new();
    if let Some(wh) = p.get("ws-headers").and_then(|v| v.as_object()).filter(|m| !m.is_empty()) {
        for (k, v) in wh {
            let vs = match v {
                Value::String(st) => st.clone(),
                _ => v.to_string(),
            };
            headers.insert(k.clone(), json!([vs]));
        }
    } else if let Some(wh) = ws_opts.and_then(|w| w.get("headers")).and_then(|v| v.as_object()) {
        for (k, v) in wh {
            let vs = match v {
                Value::String(st) => st.clone(),
                _ => v.to_string(),
            };
            headers.insert(k.clone(), json!([vs]));
        }
    }
    if http_upgrade {
        let mut host = as_str(p, "servername").to_string();
        if host.is_empty() {
            if let Some(wh) = ws_opts.and_then(|w| w.get("headers")).and_then(|v| v.as_object()) {
                host = as_string_loose(wh, "Host");
            }
        }
        if !host.is_empty() {
            tr.insert("host".to_string(), Value::String(host));
        }
    }
    if !headers.is_empty() {
        tr.insert("headers".to_string(), Value::Object(headers));
    }
    if let Some(w) = ws_opts {
        let path = as_str(w, "path");
        if !path.is_empty() {
            tr.insert("path".to_string(), Value::String(path.to_string()));
        }
        let edh = as_str(w, "early-data-header-name");
        if !edh.is_empty() {
            tr.insert("early_data_header_name".to_string(), Value::String(edh.to_string()));
        }
        let med = as_i64_clash(w, "max-early-data");
        if med != 0 {
            tr.insert("max_early_data".to_string(), json!(med));
        }
    }
    s.insert("transport".to_string(), Value::Object(tr));
}

fn convert_vmess(p: &Map<String, Value>, s: &mut Map<String, Value>) -> Result<(), String> {
    apply_tls(p, s, false);
    let aid = as_i64_clash(p, "alterId");
    if aid != 0 {
        s.insert("alter_id".to_string(), json!(aid));
    }
    let uuid = as_string_loose(p, "uuid");
    if !uuid.is_empty() {
        s.insert("uuid".to_string(), Value::String(uuid));
    }
    let cipher = as_str(p, "cipher");
    if !cipher.is_empty() {
        s.insert("security".to_string(), Value::String(cipher.to_string()));
    }
    if as_bool_clash(p, "global-padding") {
        s.insert("global_padding".to_string(), Value::Bool(true));
    }
    if as_bool_clash(p, "authenticated-length") {
        s.insert("authenticated_length".to_string(), Value::Bool(true));
    }
    if let Some(pe) = packet_encoding_val(p) {
        s.insert("packet_encoding".to_string(), Value::String(pe.to_string()));
    }

    let net = as_str(p, "network");
    let ws_path = p
        .get("ws-opts")
        .and_then(|v| v.as_object())
        .map(|w| as_str(w, "path"))
        .unwrap_or("");
    if !ws_path.is_empty() || net == "ws" {
        apply_ws_transport(p, s);
        return Ok(());
    }
    let grpc_sn = p
        .get("grpc-opts")
        .and_then(|v| v.as_object())
        .map(|g| as_str(g, "grpc-service-name"))
        .unwrap_or("");
    if !grpc_sn.is_empty() {
        s.insert(
            "transport".to_string(),
            json!({ "type": "grpc", "service_name": grpc_sn }),
        );
        return Ok(());
    }
    let h2_opts = p.get("h2-opts").and_then(|v| v.as_object());
    let h2_path = h2_opts.map(|h| as_str(h, "path")).unwrap_or("");
    if !h2_path.is_empty() || net == "h2" {
        let mut tr = Map::new();
        tr.insert("type".to_string(), Value::String("http".to_string()));
        if let Some(h) = h2_opts {
            if let Some(host) = h.get("host").filter(|v| !v.is_null()) {
                tr.insert("host".to_string(), host.clone());
            }
            if !h2_path.is_empty() {
                tr.insert("path".to_string(), Value::String(h2_path.to_string()));
            }
        }
        s.insert("transport".to_string(), Value::Object(tr));
        return Ok(());
    }
    let http_opts = p.get("http-opts").and_then(|v| v.as_object());
    let has_http = net == "http"
        || http_opts
            .map(|h| {
                h.get("path").and_then(|v| v.as_array()).map(|a| !a.is_empty()).unwrap_or(false)
                    || h.get("headers").and_then(|v| v.as_object()).map(|m| !m.is_empty()).unwrap_or(false)
                    || !as_str(h, "method").is_empty()
            })
            .unwrap_or(false);
    if has_http {
        let mut tr = Map::new();
        tr.insert("type".to_string(), Value::String("http".to_string()));
        if let Some(h) = http_opts {
            if let Some(headers) = h.get("headers").and_then(|v| v.as_object()) {
                if let Some(host) = headers.get("Host").and_then(|v| v.as_array()).filter(|a| !a.is_empty()) {
                    tr.insert("host".to_string(), Value::Array(host.clone()));
                }
                if !headers.is_empty() {
                    tr.insert("headers".to_string(), Value::Object(headers.clone()));
                }
            }
            if let Some(p0) = h
                .get("path")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
            {
                tr.insert("path".to_string(), Value::String(p0.to_string()));
            }
            let method = as_str(h, "method");
            if !method.is_empty() {
                tr.insert("method".to_string(), Value::String(method.to_string()));
            }
        }
        s.insert("transport".to_string(), Value::Object(tr));
    }
    Ok(())
}

fn convert_vless(p: &Map<String, Value>, s: &mut Map<String, Value>) -> Result<(), String> {
    convert_vmess(p, s)?;
    s.remove("security");
    s.remove("global_padding");
    s.remove("authenticated_length");
    if let Some(pe) = packet_encoding_val(p) {
        s.insert("packet_encoding".to_string(), Value::String(pe.to_string()));
    }
    let flow = as_str(p, "flow");
    if as_str(p, "network") != "ws" && !flow.is_empty() {
        if flow != "xtls-rprx-vision" {
            return Err(format!("vless: unsupported flow {flow}"));
        }
        s.insert("flow".to_string(), Value::String(flow.to_string()));
    }
    Ok(())
}

fn backslash_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(ch, '\\' | '=' | ';') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn convert_ss(p: &Map<String, Value>, mut s: Map<String, Value>) -> Result<Vec<Value>, String> {
    let cipher = as_str(p, "cipher");
    if !cipher.is_empty() {
        s.insert("method".to_string(), Value::String(cipher.to_string()));
    }
    if as_bool_clash(p, "udp-over-tcp") {
        let mut ver = as_i64_clash(p, "udp-over-tcp-version");
        if ver == 0 {
            ver = 1;
        }
        s.insert(
            "udp_over_tcp".to_string(),
            json!({ "enabled": true, "version": ver }),
        );
    }
    let plugin = as_str(p, "plugin");
    if !plugin.is_empty() {
        let popts = p.get("plugin-opts").and_then(|v| v.as_object());
        match plugin {
            "shadow-tls" => {
                let tag = s.get("tag").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let detour_tag = format!("{tag}-shadowtls");
                let server = s.remove("server").unwrap_or(Value::String(String::new()));
                let server_port = s.remove("server_port").unwrap_or(json!(0));
                s.insert("detour".to_string(), Value::String(detour_tag.clone()));

                let host = popts.map(|m| as_str(m, "host")).unwrap_or("");
                let pw = popts.map(|m| as_string_loose(m, "password")).unwrap_or_default();
                let ver = popts.map(|m| as_i64_clash(m, "version")).unwrap_or(0);

                let mut tls_obj = Map::new();
                tls_obj.insert("enabled".to_string(), Value::Bool(true));
                if !host.is_empty() {
                    tls_obj.insert("server_name".to_string(), Value::String(host.to_string()));
                }
                let cfp = as_str(p, "client-fingerprint");
                if !cfp.is_empty() {
                    tls_obj.insert(
                        "utls".to_string(),
                        json!({ "enabled": true, "fingerprint": cfp }),
                    );
                }

                let mut stls = Map::new();
                stls.insert("_ignored".to_string(), Value::Bool(true));
                stls.insert("type".to_string(), Value::String("shadowtls".to_string()));
                stls.insert("tag".to_string(), Value::String(detour_tag));
                stls.insert("server".to_string(), server);
                stls.insert("server_port".to_string(), server_port);
                if ver != 0 {
                    stls.insert("version".to_string(), json!(ver));
                }
                if !pw.is_empty() {
                    stls.insert("password".to_string(), Value::String(pw));
                }
                stls.insert("tls".to_string(), Value::Object(tls_obj));
                return Ok(vec![Value::Object(s), Value::Object(stls)]);
            }
            "v2ray-plugin" => {
                s.insert("plugin".to_string(), Value::String("v2ray-plugin".to_string()));
                let mut parts = Vec::new();
                if let Some(m) = popts {
                    if as_bool_clash(m, "tls") {
                        parts.push("tls".to_string());
                    }
                    let host = as_str(m, "host");
                    if !host.is_empty() {
                        parts.push(format!("host={}", backslash_escape(host)));
                    }
                    let path = as_str(m, "path");
                    if !path.is_empty() {
                        parts.push(format!("path={}", backslash_escape(path)));
                    }
                    let mode = as_str(m, "mode");
                    if !mode.is_empty() {
                        parts.push(format!("mode={}", backslash_escape(mode)));
                    }
                    if as_bool_clash(m, "mux") {
                        parts.push("mux".to_string());
                    }
                }
                if !parts.is_empty() {
                    s.insert("plugin_opts".to_string(), Value::String(parts.join(";")));
                }
            }
            "obfs" => {
                s.insert("plugin".to_string(), Value::String("obfs-local".to_string()));
                let mut parts = Vec::new();
                if let Some(m) = popts {
                    let mode = as_str(m, "mode");
                    if !mode.is_empty() {
                        parts.push(format!("obfs={}", backslash_escape(mode)));
                    }
                    let host = as_str(m, "host");
                    if !host.is_empty() {
                        parts.push(format!("obfs-host={}", backslash_escape(host)));
                    }
                }
                if !parts.is_empty() {
                    s.insert("plugin_opts".to_string(), Value::String(parts.join(";")));
                }
            }
            other => return Err(format!("ssPlugin: unsupported plugin {other}")),
        }
    }
    Ok(vec![Value::Object(s)])
}

fn convert_trojan(p: &Map<String, Value>, s: &mut Map<String, Value>) -> Result<(), String> {
    apply_tls(p, s, true);
    let ws_path = p
        .get("ws-opts")
        .and_then(|v| v.as_object())
        .map(|w| as_str(w, "path"))
        .unwrap_or("");
    if !ws_path.is_empty() || as_str(p, "network") == "ws" {
        apply_ws_transport(p, s);
    }
    let grpc_sn = p
        .get("grpc-opts")
        .and_then(|v| v.as_object())
        .map(|g| as_str(g, "grpc-service-name"))
        .unwrap_or("");
    if !grpc_sn.is_empty() {
        s.insert(
            "transport".to_string(),
            json!({ "type": "grpc", "service_name": grpc_sn }),
        );
    }
    Ok(())
}

fn convert_http_or_socks(p: &Map<String, Value>, s: &mut Map<String, Value>) -> Result<(), String> {
    apply_tls(p, s, false);
    let user = as_string_loose(p, "username");
    if !user.is_empty() {
        s.insert("username".to_string(), Value::String(user));
    }
    Ok(())
}

fn ports_to_ports(ports: &str) -> Result<Vec<Value>, String> {
    let mut list = Vec::new();
    for seg in ports.split(',') {
        for item in seg.split('/') {
            let trimmed = item.trim();
            if let Some((start_s, end_s)) = trimmed.split_once('-') {
                let start: u16 = start_s.parse().map_err(|e| format!("portsToPorts: {e}"))?;
                let end: u16 = end_s.parse().map_err(|e| format!("portsToPorts: {e}"))?;
                if end < start {
                    return Err("portsToPorts: invalid range".to_string());
                }
                list.push(Value::String(format!("{start}:{end}")));
            } else {
                list.push(Value::String(format!("{trimmed}:{trimmed}")));
            }
        }
    }
    Ok(list)
}

fn any_to_mbps(s: &str) -> Result<i64, String> {
    if s.is_empty() {
        return Ok(0);
    }
    if let Ok(mb) = s.parse::<i64>() {
        return Ok(mb);
    }
    let re = Regex::new(r"^(\d+)\s*([KMGT]?)([Bb])ps$").unwrap();
    let caps = re
        .captures(s)
        .ok_or_else(|| format!("anyToMbps: unsupported {s}"))?;
    let v: f64 = caps[1].parse().map_err(|_| "anyToMbps: invalid num".to_string())?;
    let mut mul = match &caps[2] {
        "K" => 1.0 / 1000.0,
        "M" | "" => 1.0,
        "G" => 1000.0,
        "T" => 1_000_000.0,
        _ => 1.0,
    };
    if &caps[3] == "B" {
        mul *= 8.0;
    }
    let mut mb = (v * mul) as i64;
    if mb == 0 {
        mb = 1;
    }
    Ok(mb)
}

fn convert_hysteria(p: &Map<String, Value>, s: &mut Map<String, Value>) -> Result<(), String> {
    apply_tls(p, s, true);
    let port_s = as_string_loose(p, "port");
    let ports_s = as_str(p, "ports");
    if port_s.is_empty() && ports_s.is_empty() {
        return Err("hysteria: missing port".to_string());
    }
    if !ports_s.is_empty() {
        let sp = ports_to_ports(ports_s)?;
        s.remove("server_port");
        s.insert("server_ports".to_string(), Value::Array(sp));
    }
    let auth = if !as_str(p, "auth-str").is_empty() {
        as_str(p, "auth-str")
    } else {
        as_str(p, "auth_str")
    };
    if !auth.is_empty() {
        s.insert("auth_str".to_string(), Value::String(auth.to_string()));
    }
    let obfs = as_str(p, "obfs");
    if !obfs.is_empty() {
        s.insert("obfs".to_string(), Value::String(obfs.to_string()));
    }
    let proto = as_str(p, "protocol");
    if !proto.is_empty() && proto != "udp" {
        return Err(format!("hysteria: unsupported protocol {proto}"));
    }
    let up = as_string_loose(p, "up");
    if !up.is_empty() {
        if let Ok(n) = up.parse::<i64>() {
            if n != 0 {
                s.insert("up_mbps".to_string(), json!(n));
            }
        } else {
            s.insert("up".to_string(), Value::String(up));
        }
    }
    let down = as_string_loose(p, "down");
    if !down.is_empty() {
        if let Ok(n) = down.parse::<i64>() {
            if n != 0 {
                s.insert("down_mbps".to_string(), json!(n));
            }
        } else {
            s.insert("down".to_string(), Value::String(down));
        }
    }
    let rw = if as_i64_clash(p, "recv-window") != 0 {
        as_i64_clash(p, "recv-window")
    } else {
        as_i64_clash(p, "recv_window")
    };
    if rw != 0 {
        s.insert("recv_window".to_string(), json!(rw));
    }
    let rwc = if as_i64_clash(p, "recv-window-conn") != 0 {
        as_i64_clash(p, "recv-window-conn")
    } else {
        as_i64_clash(p, "recv_window_conn")
    };
    if rwc != 0 {
        s.insert("recv_window_conn".to_string(), json!(rwc));
    }
    let ca = if !as_str(p, "ca-str").is_empty() {
        as_str(p, "ca-str")
    } else {
        as_str(p, "ca_str")
    };
    if !ca.is_empty() {
        if let Some(tls) = s.get_mut("tls").and_then(|v| v.as_object_mut()) {
            tls.insert("certificate".to_string(), json!([ca]));
        }
    }
    if as_bool_clash(p, "disable_mtu_discovery") {
        s.insert("disable_mtu_discovery".to_string(), Value::Bool(true));
    }
    let hi = as_i64_clash(p, "hop-interval");
    if hi != 0 {
        s.insert("hop_interval".to_string(), Value::String(format!("{hi}s")));
    }
    Ok(())
}

fn convert_hysteria2(p: &Map<String, Value>, s: &mut Map<String, Value>) -> Result<(), String> {
    apply_tls(p, s, true);
    let ports_s = as_str(p, "ports");
    if !ports_s.is_empty() {
        let sp = ports_to_ports(ports_s)?;
        s.insert("server_ports".to_string(), Value::Array(sp));
    }
    let up = any_to_mbps(&as_string_loose(p, "up"))?;
    if up != 0 {
        s.insert("up_mbps".to_string(), json!(up));
    }
    let down = any_to_mbps(&as_string_loose(p, "down"))?;
    if down != 0 {
        s.insert("down_mbps".to_string(), json!(down));
    }
    let hi = as_i64_clash(p, "hop-interval");
    if hi != 0 {
        s.insert("hop_interval".to_string(), Value::String(format!("{hi}s")));
    }
    let obfs = as_str(p, "obfs");
    let obfs_pw = as_string_loose(p, "obfs-password");
    if !obfs.is_empty() && !obfs_pw.is_empty() {
        s.insert(
            "obfs".to_string(),
            json!({ "type": obfs, "password": obfs_pw }),
        );
    }
    Ok(())
}

fn convert_tuic(p: &Map<String, Value>, s: &mut Map<String, Value>) -> Result<(), String> {
    apply_tls(p, s, true);
    let uuid = as_string_loose(p, "uuid");
    if !uuid.is_empty() {
        s.insert("uuid".to_string(), Value::String(uuid));
    }
    let cc = as_str(p, "congestion-controller");
    if !cc.is_empty() {
        s.insert("congestion_control".to_string(), Value::String(cc.to_string()));
    }
    let urm = as_str(p, "udp-relay-mode");
    if !urm.is_empty() {
        s.insert("udp_relay_mode".to_string(), Value::String(urm.to_string()));
    }
    if as_bool_clash(p, "udp-over-stream") {
        s.insert("udp_over_stream".to_string(), Value::Bool(true));
    }
    if as_bool_clash(p, "reduce-rtt") {
        s.insert("zero_rtt_handshake".to_string(), Value::Bool(true));
    }
    let hb = as_i64_clash(p, "heartbeat-interval");
    if hb != 0 {
        s.insert("heartbeat".to_string(), Value::String(format!("{hb}ms")));
    }
    let ip = as_str(p, "ip");
    if !ip.is_empty() {
        s.insert("server".to_string(), Value::String(ip.to_string()));
    }
    Ok(())
}

fn convert_anytls(p: &Map<String, Value>, s: &mut Map<String, Value>) -> Result<(), String> {
    apply_tls(p, s, true);
    s.remove("tcp_fast_open");
    let isci = as_i64_clash(p, "idle-session-check-interval");
    if isci != 0 {
        s.insert(
            "idle_session_check_interval".to_string(),
            Value::String(format!("{isci}s")),
        );
    }
    let ist = as_i64_clash(p, "idle-session-timeout");
    if ist != 0 {
        s.insert(
            "idle_session_timeout".to_string(),
            Value::String(format!("{ist}s")),
        );
    }
    let mis = as_i64_clash(p, "min-idle-session");
    if mis != 0 {
        s.insert("min_idle_session".to_string(), json!(mis));
    }
    Ok(())
}

fn add_cidr(ips: &[String]) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    for v in ips {
        if v.is_empty() {
            continue;
        }
        if let Some((ip_part, prefix_part)) = v.split_once('/') {
            let addr: IpAddr = ip_part.parse().map_err(|e| format!("addCidr: {e}"))?;
            let max_bits = if addr.is_ipv4() { 32u8 } else { 128u8 };
            let plen: u8 = prefix_part.parse().map_err(|e| format!("addCidr: {e}"))?;
            if plen > max_bits {
                return Err("addCidr: invalid prefix length".to_string());
            }
            out.push(Value::String(format!("{addr}/{plen}")));
            continue;
        }
        let addr: IpAddr = v.parse().map_err(|e| format!("addCidr: {e}"))?;
        let plen = if addr.is_ipv4() { 32 } else { 128 };
        out.push(Value::String(format!("{addr}/{plen}")));
    }
    Ok(out)
}

fn parse_wg_reserved(val: Option<&Value>) -> Option<Vec<Value>> {
    match val? {
        Value::String(s) if !s.is_empty() => {
            Some(s.as_bytes().iter().map(|&b| json!(b)).collect())
        }
        Value::Array(arr) if !arr.is_empty() => {
            let mut bytes = Vec::with_capacity(arr.len());
            for item in arr {
                let b = item.as_u64().and_then(|n| u8::try_from(n).ok())?;
                bytes.push(json!(b));
            }
            Some(bytes)
        }
        _ => None,
    }
}

fn convert_wireguard_endpoint(p: &Map<String, Value>) -> Result<Value, String> {
    let address = add_cidr(&[as_string_loose(p, "ip"), as_string_loose(p, "ipv6")])?;
    let mut ep = Map::new();
    ep.insert("type".to_string(), Value::String("wireguard".to_string()));
    let name = as_string_loose(p, "name");
    if !name.is_empty() {
        ep.insert("tag".to_string(), Value::String(name));
    }
    if !address.is_empty() {
        ep.insert("address".to_string(), Value::Array(address));
    }
    let pk = as_string_loose(p, "private-key");
    if !pk.is_empty() {
        ep.insert("private_key".to_string(), Value::String(pk));
    }
    let dp = as_string_loose(p, "dialer-proxy");
    if !dp.is_empty() {
        ep.insert("detour".to_string(), Value::String(dp));
    }
    let mtu = as_i64_clash(p, "mtu");
    if mtu > 0 {
        ep.insert("mtu".to_string(), json!(mtu as u32));
    }

    let mut peers_out = Vec::new();
    if let Some(peers) = p.get("peers").and_then(|v| v.as_array()).filter(|a| !a.is_empty()) {
        for peer_val in peers {
            let Some(peer) = peer_val.as_object() else { continue };
            let mut mp = Map::new();
            let srv = as_string_loose(peer, "server");
            if !srv.is_empty() {
                mp.insert("address".to_string(), Value::String(srv));
            }
            let port = as_i64_clash(peer, "port");
            if port > 0 {
                mp.insert("port".to_string(), json!(port as u16));
            }
            let pubk = as_string_loose(peer, "public-key");
            if !pubk.is_empty() {
                mp.insert("public_key".to_string(), Value::String(pubk));
            }
            let psk = as_string_loose(peer, "pre-shared-key");
            if !psk.is_empty() {
                mp.insert("pre_shared_key".to_string(), Value::String(psk));
            }
            if let Some(aips) = peer.get("allowed-ips").or_else(|| peer.get("allowed_ips")).and_then(|v| v.as_array()).filter(|a| !a.is_empty()) {
                mp.insert("allowed_ips".to_string(), Value::Array(aips.clone()));
            }
            if let Some(res) = parse_wg_reserved(peer.get("reserved")) {
                mp.insert("reserved".to_string(), Value::Array(res));
            }
            peers_out.push(Value::Object(mp));
        }
    } else {
        let port_str = as_string_loose(p, "port");
        let port: u16 = port_str
            .parse()
            .map_err(|e| format!("wireguard: invalid port {port_str:?}: {e}"))?;
        let mut mp = Map::new();
        let srv = as_string_loose(p, "server");
        if !srv.is_empty() {
            mp.insert("address".to_string(), Value::String(srv));
        }
        if port > 0 {
            mp.insert("port".to_string(), json!(port));
        }
        let pubk = as_string_loose(p, "public-key");
        if !pubk.is_empty() {
            mp.insert("public_key".to_string(), Value::String(pubk));
        }
        let psk = as_string_loose(p, "pre-shared-key");
        if !psk.is_empty() {
            mp.insert("pre_shared_key".to_string(), Value::String(psk));
        }
        if let Some(res) = parse_wg_reserved(p.get("reserved")) {
            mp.insert("reserved".to_string(), Value::Array(res));
        }
        peers_out.push(Value::Object(mp));
    }
    if !peers_out.is_empty() {
        ep.insert("peers".to_string(), Value::Array(peers_out));
    }
    Ok(Value::Object(ep))
}

fn apply_clash_wireguard_extras(raw_proxies: &[Value], endpoints: &mut [Value]) {
    let mut awg_by_tag: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut peer_fields_by_tag: HashMap<String, Map<String, Value>> = HashMap::new();

    for proxy_val in raw_proxies {
        let Some(proxy) = proxy_val.as_object() else { continue };
        if as_str(proxy, "type") != "wireguard" {
            continue;
        }
        let name = as_string_loose(proxy, "name");
        let mut pf = Map::new();
        if proxy.get("peers").map(|v| v.is_null()).unwrap_or(true) {
            if let Some(allowed) = proxy.get("allowed-ips").and_then(|v| v.as_array()) {
                pf.insert("allowed_ips".to_string(), Value::Array(allowed.clone()));
            }
        }
        if let Some(ka) = proxy.get("persistent-keepalive").filter(|v| !v.is_null()) {
            pf.insert("persistent_keepalive_interval".to_string(), ka.clone());
        }
        peer_fields_by_tag.insert(name.clone(), pf);

        if let Some(awg) = proxy.get("amnezia-wg-option").and_then(|v| v.as_object()) {
            let mut vals = Map::new();
            for (k, v) in awg {
                if CLASH_AMNEZIA_FIELDS.contains(&k.as_str()) {
                    vals.insert(k.clone(), v.clone());
                }
            }
            awg_by_tag.insert(name, vals);
        }
    }

    for ep_val in endpoints.iter_mut() {
        let Some(ep) = ep_val.as_object_mut() else { continue };
        let tag = ep.get("tag").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if let Some(vals) = awg_by_tag.get(&tag) {
            for (k, v) in vals {
                ep.insert(k.clone(), v.clone());
            }
        }
        if let Some(pf) = peer_fields_by_tag.get(&tag) {
            if let Some(peers) = ep.get_mut("peers").and_then(|v| v.as_array_mut()) {
                if peers.len() == 1 {
                    if let Some(peer) = peers[0].as_object_mut() {
                        for (k, v) in pf {
                            peer.insert(k.clone(), v.clone());
                        }
                    }
                }
            }
        }
    }
}

fn awg_value(key: &str, value: &Value) -> Value {
    match key {
        "h1" | "h2" | "h3" | "h4" => match value {
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    return Value::String(i.to_string());
                }
                if let Some(f) = n.as_f64() {
                    return Value::String((f as i64).to_string());
                }
            }
            _ => {}
        },
        "jc" | "jmin" | "jmax" | "s1" | "s2" | "s3" | "s4" => {
            if let Some(s) = value.as_str() {
                if let Ok(n) = s.parse::<i64>() {
                    return json!(n);
                }
            }
        }
        _ => {}
    }
    value.clone()
}

fn awg_reserved_allowed(values: &Map<String, Value>) -> bool {
    for k in ["s1", "s2", "s3", "s4"] {
        if values.get(k).and_then(|v| v.as_i64()).unwrap_or(0) != 0 {
            return false;
        }
    }
    for k in ["h1", "h2", "h3", "h4"] {
        if let Some(h) = values.get(k).and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            let Ok(v) = h.parse::<u64>() else { return false };
            if v == 0 || v > 255 {
                return false;
            }
        }
    }
    true
}

fn awg_as_wireguard_noise(values: &Map<String, Value>) -> Option<Value> {
    for k in ["s1", "s2", "s3", "s4"] {
        if values.get(k).and_then(|v| v.as_i64()).unwrap_or(0) != 0 {
            return None;
        }
    }
    for (idx, k) in ["h1", "h2", "h3", "h4"].iter().enumerate() {
        let h = values.get(*k).and_then(|v| v.as_str()).unwrap_or("");
        if !h.is_empty() && h != (idx + 1).to_string() {
            return None;
        }
    }
    let mut packets: Vec<String> = ["i1", "i2", "i3", "i4", "i5"]
        .iter()
        .map(|k| values.get(*k).and_then(|v| v.as_str()).unwrap_or("").to_string())
        .collect();
    let ip = values.get("ip").and_then(|v| v.as_str()).unwrap_or("");
    let id = values.get("id").and_then(|v| v.as_str()).unwrap_or("");
    let mode = "raw".to_string();
    if !ip.is_empty() || !id.is_empty() {
        if !packets[0].is_empty() {
            return None;
        }
        if ip.eq_ignore_ascii_case("quic") {
            if id.is_empty() {
                return None;
            }
            packets[0] = format!("<qi {id}>");
        } else {
            return None;
        }
    }
    let non_empty: Vec<Value> = packets
        .into_iter()
        .filter(|p| !p.is_empty())
        .map(Value::String)
        .collect();

    let jc = values.get("jc").and_then(|v| v.as_i64()).unwrap_or(0);
    let jmin = values.get("jmin").and_then(|v| v.as_i64()).unwrap_or(0);
    let jmax = values.get("jmax").and_then(|v| v.as_i64()).unwrap_or(0);

    let mut fake = Map::new();
    let enabled = !non_empty.is_empty() || (jc > 0 && jmax > 0);
    if enabled {
        fake.insert("enabled".to_string(), Value::Bool(true));
    }
    if jc > 0 && jmax > 0 {
        fake.insert("count".to_string(), Value::String(format!("{jc}-{jc}")));
        fake.insert("size".to_string(), Value::String(format!("{jmin}-{jmax}")));
    } else {
        fake.insert("count".to_string(), Value::String(String::new()));
        fake.insert("size".to_string(), Value::String(String::new()));
    }
    fake.insert("delay".to_string(), Value::String(String::new()));
    fake.insert("mode".to_string(), Value::String(mode));
    if !non_empty.is_empty() {
        fake.insert("packets".to_string(), Value::Array(non_empty));
    }
    Some(json!({ "fake_packet": fake }))
}

pub fn move_amnezia_wireguard_fields(endpoints: &mut [Value]) {
    for item in endpoints.iter_mut() {
        let Some(endpoint) = item.as_object_mut() else { continue };
        if endpoint.get("type").and_then(|v| v.as_str()) != Some("wireguard") {
            continue;
        }
        let mut reserved = false;
        let peers_len = endpoint
            .get("peers")
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        if let Some(peers) = endpoint.get_mut("peers").and_then(|v| v.as_array_mut()) {
            for p_item in peers.iter_mut() {
                if let Some(peer) = p_item.as_object_mut() {
                    if !peer.contains_key("allowed_ips") {
                        peer.insert("allowed_ips".to_string(), json!(["0.0.0.0/0", "::/0"]));
                    }
                    if let Some(r_arr) = peer.get("reserved").and_then(|v| v.as_array()) {
                        if !r_arr.is_empty() {
                            reserved = true;
                        }
                    } else if let Some(r_str) = peer.get("reserved").and_then(|v| v.as_str()) {
                        if !r_str.is_empty() {
                            reserved = true;
                        }
                    }
                }
            }
        }

        let mut values = Map::new();
        for &k in AWG_FIELDS {
            if let Some(val) = endpoint.remove(k) {
                values.insert(k.to_string(), awg_value(k, &val));
            }
        }
        if values.is_empty() {
            continue;
        }
        if reserved {
            if let Some(noise) = awg_as_wireguard_noise(&values) {
                endpoint.insert("noise".to_string(), noise);
                continue;
            }
        }
        let keep_reserved = awg_reserved_allowed(&values) && peers_len == 1;
        endpoint.insert("type".to_string(), Value::String("awg".to_string()));
        endpoint.insert("awg".to_string(), Value::Object(values));
        for &k in WG_ONLY_FIELDS {
            endpoint.remove(k);
        }
        if let Some(peers) = endpoint.get_mut("peers").and_then(|v| v.as_array_mut()) {
            for p_item in peers.iter_mut() {
                if let Some(peer) = p_item.as_object_mut() {
                    if !keep_reserved {
                        peer.remove("reserved");
                    }
                    peer.remove("name");
                    if let Some(psk) = peer.remove("pre_shared_key") {
                        peer.insert("preshared_key".to_string(), psk);
                    }
                }
            }
        }
    }
}
