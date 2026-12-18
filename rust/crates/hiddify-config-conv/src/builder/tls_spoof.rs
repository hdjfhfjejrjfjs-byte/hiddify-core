//! TLS SNI spoofing normalization and capability checks (including rootless `fake-ttl`).
//!
//! Mirrors `v2/config/tls_spoof.go`.

use crate::builder::options::{BuildContext, HiddifyOptions, TLSTricks};
use serde_json::{Map, Value};
use std::net::IpAddr;

pub const TLS_ENGINE_PROTOCOLS: &[&str] = &["vless", "vmess", "trojan", "anytls", "http"];

pub const SPOOF_METHOD_WRONG_SEQUENCE: &str = "wrong-sequence";
pub const SPOOF_METHOD_WRONG_CHECKSUM: &str = "wrong-checksum";
pub const SPOOF_METHOD_WRONG_ACK: &str = "wrong-ack";
pub const SPOOF_METHOD_WRONG_MD5: &str = "wrong-md5";
pub const SPOOF_METHOD_WRONG_TIMESTAMP: &str = "wrong-timestamp";
pub const SPOOF_METHOD_FAKE_TTL: &str = "fake-ttl";

#[derive(Default)]
struct SpoofSkips {
    rights: usize,
    platform: usize,
    unfit: usize,
}

fn known_spoof_method(method: &str) -> &'static str {
    match method.trim().to_ascii_lowercase().as_str() {
        SPOOF_METHOD_WRONG_SEQUENCE => SPOOF_METHOD_WRONG_SEQUENCE,
        SPOOF_METHOD_WRONG_CHECKSUM => SPOOF_METHOD_WRONG_CHECKSUM,
        SPOOF_METHOD_WRONG_ACK => SPOOF_METHOD_WRONG_ACK,
        SPOOF_METHOD_WRONG_MD5 => SPOOF_METHOD_WRONG_MD5,
        SPOOF_METHOD_WRONG_TIMESTAMP => SPOOF_METHOD_WRONG_TIMESTAMP,
        SPOOF_METHOD_FAKE_TTL => SPOOF_METHOD_FAKE_TTL,
        _ => "",
    }
}

fn is_recognized_method_str(method: &str) -> bool {
    method.is_empty() || !known_spoof_method(method).is_empty()
}

/// Reports whether the target platform supports `method` (matching `hiddify-tlsspoof`).
pub fn method_supported(ctx: &BuildContext, method: &str) -> bool {
    if method == SPOOF_METHOD_FAKE_TTL {
        return ctx.is_linux() || ctx.is_android();
    }
    let windows_arch_ok =
        !(cfg!(target_os = "windows") && !cfg!(any(target_arch = "x86_64", target_arch = "x86")));
    ctx.is_linux()
        || ctx.is_android()
        || ctx.is_darwin()
        || ctx.is_ios()
        || (ctx.is_windows() && windows_arch_ok)
}

pub fn method_needs_privilege(method: &str) -> bool {
    method != SPOOF_METHOD_FAKE_TTL
}

/// Reports whether `ctx` can emit `method` without failing at dial time.
pub fn can_spoof_tls(ctx: &BuildContext, method: &str) -> bool {
    let norm = method.trim().to_ascii_lowercase();
    if !is_recognized_method_str(&norm) || !method_supported(ctx, &norm) {
        return false;
    }
    !method_needs_privilege(&norm) || ctx.is_admin
}

fn spoof_ttl(method: &str, ttl: i64) -> i64 {
    if method == SPOOF_METHOD_FAKE_TTL && (1..=255).contains(&ttl) {
        ttl
    } else {
        0
    }
}

fn tls_takes_spoof(tls: &Map<String, Value>, server: &str, spoof: &str) -> bool {
    let engine = tls.get("engine").and_then(Value::as_str).unwrap_or("");
    if !engine.is_empty() && engine != "go" {
        return false;
    }
    if tls
        .get("disable_sni")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return false;
    }
    let server_name = tls
        .get("server_name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(server);
    if server_name.is_empty() {
        return false;
    }
    let bare = server_name.trim_matches(|c| c == '[' || c == ']');
    if bare.parse::<IpAddr>().is_ok() {
        return false;
    }
    !server_name.eq_ignore_ascii_case(spoof)
}

fn has_h3_alpn(tls: &Map<String, Value>) -> bool {
    match tls.get("alpn") {
        Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some("h3")),
        Some(Value::String(s)) => s == "h3",
        _ => false,
    }
}

fn apply_tls_spoof(
    tls: &mut Map<String, Value>,
    server: &str,
    tricks: &TLSTricks,
    ctx: &BuildContext,
    over_tcp: bool,
    own_conn: bool,
    skips: &mut SpoofSkips,
) {
    if !tls.get("enabled").and_then(Value::as_bool).unwrap_or(false) {
        return;
    }
    let mut spoof = tls
        .get("spoof")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let mut method_raw = tls
        .get("spoof_method")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let mut ttl_raw = tls.get("spoof_ttl").and_then(Value::as_i64).unwrap_or(0);

    if spoof.is_empty() {
        spoof = tricks.spoof_sni.trim().to_string();
        method_raw = tricks.spoof_method.clone();
        ttl_raw = tricks.spoof_ttl as i64;
    }

    tls.remove("spoof");
    tls.remove("spoof_method");
    tls.remove("spoof_ttl");

    let reality_enabled = tls
        .get("reality")
        .and_then(Value::as_object)
        .and_then(|r| r.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if spoof.is_empty() || !over_tcp || reality_enabled || has_h3_alpn(tls) {
        return;
    }

    let method = known_spoof_method(&method_raw);
    if !can_spoof_tls(ctx, method) {
        if method_supported(ctx, method) {
            skips.rights += 1;
        } else {
            skips.platform += 1;
        }
        return;
    }
    if !own_conn || !tls_takes_spoof(tls, server, &spoof) {
        skips.unfit += 1;
        return;
    }
    tls.insert("spoof".to_string(), Value::String(spoof));
    if !method.is_empty() {
        tls.insert("spoof_method".to_string(), Value::String(method.to_string()));
    }
    let ttl = spoof_ttl(method, ttl_raw);
    if ttl != 0 {
        tls.insert("spoof_ttl".to_string(), Value::from(ttl));
    }
}

fn has_tcp_finalmask(obj: &Map<String, Value>) -> bool {
    let Some(fm) = obj.get("finalmask").and_then(Value::as_object) else {
        return false;
    };
    match fm.get("tcp") {
        Some(Value::Array(arr)) => !arr.is_empty(),
        Some(Value::String(s)) => !s.is_empty(),
        _ => false,
    }
}

fn patch_outbound_tls_spoof(
    obj: &mut Map<String, Value>,
    opt: &HiddifyOptions,
    ctx: &BuildContext,
    skips: &mut SpoofSkips,
) {
    let typ = obj.get("type").and_then(Value::as_str).unwrap_or("");
    if !TLS_ENGINE_PROTOCOLS.contains(&typ) {
        return;
    }
    let server = obj
        .get("server")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let transport_type = obj
        .get("transport")
        .and_then(Value::as_object)
        .and_then(|t| t.get("type"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let over_tcp = transport_type != "quic";
    let own_conn = obj
        .get("detour")
        .and_then(Value::as_str)
        .unwrap_or("")
        .is_empty()
        && !obj
            .get("tcp_fast_open")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        && !obj
            .get("tls_fragment")
            .and_then(Value::as_object)
            .and_then(|f| f.get("enabled"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
        && !has_tcp_finalmask(obj);

    if let Some(tls) = obj.get_mut("tls").and_then(Value::as_object_mut) {
        apply_tls_spoof(tls, &server, &opt.tls_tricks, ctx, over_tcp, own_conn, skips);
    }

    if transport_type == "xhttp" {
        if let Some(download) = obj
            .get_mut("transport")
            .and_then(Value::as_object_mut)
            .and_then(|t| t.get_mut("download"))
            .and_then(Value::as_object_mut)
        {
            let dl_server = download
                .get("server")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(&server)
                .to_string();
            let dl_own_conn = own_conn
                && download
                    .get("detour")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .is_empty();
            if let Some(dl_tls) = download.get_mut("tls").and_then(Value::as_object_mut) {
                apply_tls_spoof(
                    dl_tls,
                    &dl_server,
                    &opt.tls_tricks,
                    ctx,
                    over_tcp,
                    dl_own_conn,
                    skips,
                );
            }
        }
    }
}

/// Applies SNI spoof settings across `outbounds` and strips unusable spoofs; returns warnings.
pub fn patch_outbounds_tls_spoof(
    outbounds: &mut [Value],
    opt: &HiddifyOptions,
    ctx: &BuildContext,
) -> Vec<String> {
    let mut skips = SpoofSkips::default();
    for outbound in outbounds.iter_mut() {
        if let Some(obj) = outbound.as_object_mut() {
            patch_outbound_tls_spoof(obj, opt, ctx, &mut skips);
        }
    }
    let mut warnings = Vec::new();
    if skips.rights > 0 {
        warnings.push(format!(
            "SNI spoof is off for {} proxies: its method needs administrator/root permission on a desktop system (Linux, macOS, Windows); fake-ttl needs none on Linux and Android",
            skips.rights
        ));
    }
    if skips.platform > 0 {
        warnings.push(format!(
            "SNI spoof is off for {} proxies: its method cannot be sent on this system (fake-ttl works only on Linux and Android)",
            skips.platform
        ));
    }
    if skips.unfit > 0 {
        warnings.push(format!(
            "SNI spoof is left out of {} proxies: they dial through another proxy, a TLS fragment or TCP fast open, send no server name, or their server name is the spoofed one",
            skips.unfit
        ));
    }
    warnings
}
