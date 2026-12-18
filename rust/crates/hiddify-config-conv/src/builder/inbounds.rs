//! Inbound construction and system-proxy target extraction/delegation.
//!
//! Mirrors `v2/config/inbound_ports.go`, `v2/config/system_proxy.go`,
//! `v2/config/router_mode.go` (`DropAutoRedirect`), and `setInbound` in `v2/config/builder.go`.

use crate::builder::options::{
    insert_bool_true, insert_str_nonempty, insert_u64_nonzero, tun_auto_redirect, tun_stack,
    BuildContext, HiddifyOptions, INBOUND_APP_TAG, INBOUND_DIRECT_TAG, INBOUND_LAN_SHARING_TAG,
    INBOUND_MIXED_TAG, INBOUND_REDIRECT, INBOUND_TPROXY, INBOUND_TUN_TAG, PROXY_USER,
    TUN_ADDRESSES,
};
use crate::builder::tun_options::tun_route_exclude_address;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemProxyTarget {
    pub address: String,
    pub support_socks: bool,
}

fn transparent_ports_open(hopt: &HiddifyOptions) -> bool {
    !hopt.enable_tun || hopt.allow_connection_from_lan
}

fn port_enabled(enabled: Option<bool>, port: u16, by_default: bool) -> bool {
    match enabled {
        None => port > 0 && by_default,
        Some(v) => port > 0 && v,
    }
}

fn local_port_open(hopt: &HiddifyOptions) -> bool {
    port_enabled(hopt.enable_mixed_port, hopt.mixed_port, true)
        && (!hopt.enable_tun || hopt.local_proxy_in_vpn)
}

fn secret_users(secret: &str) -> Vec<Value> {
    if secret.is_empty() {
        Vec::new()
    } else {
        vec![json!({
            "username": PROXY_USER,
            "password": secret,
        })]
    }
}

fn local_users(hopt: &HiddifyOptions) -> Vec<Value> {
    if !hopt.local_proxy_auth || hopt.set_system_proxy {
        secret_users("")
    } else {
        secret_users(&hopt.proxy_secret)
    }
}

struct ProxyListener {
    tag: String,
    addr: String,
    port: u16,
    users: Vec<Value>,
    system_proxy: bool,
}

fn proxy_listeners(hopt: &HiddifyOptions, ipv6: bool) -> Vec<ProxyListener> {
    let shared = hopt.allow_connection_from_lan && hopt.lan_sharing_port > 0;
    let mut listeners = Vec::new();
    if local_port_open(hopt) && !(shared && hopt.lan_sharing_port == hopt.mixed_port) {
        let mut loopback = vec![("127.0.0.1", true)];
        if ipv6 {
            loopback.push(("::1", false));
        }
        for (addr, is_v4) in loopback {
            listeners.push(ProxyListener {
                tag: format!("{INBOUND_MIXED_TAG}{addr}"),
                addr: addr.to_string(),
                port: hopt.mixed_port,
                users: local_users(hopt),
                system_proxy: hopt.set_system_proxy && is_v4,
            });
        }
    }
    if hopt.enable_tun && hopt.app_proxy_port > 0 && !hopt.app_proxy_secret.is_empty() {
        let taken = (shared && hopt.lan_sharing_port == hopt.app_proxy_port)
            || listeners.iter().any(|l| l.port == hopt.app_proxy_port);
        if !taken {
            listeners.push(ProxyListener {
                tag: INBOUND_APP_TAG.to_string(),
                addr: "127.0.0.1".to_string(),
                port: hopt.app_proxy_port,
                users: secret_users(&hopt.app_proxy_secret),
                system_proxy: false,
            });
        }
    }
    if shared {
        let every = if ipv6 { "::" } else { "0.0.0.0" };
        listeners.push(ProxyListener {
            tag: format!("{INBOUND_LAN_SHARING_TAG}{every}"),
            addr: every.to_string(),
            port: hopt.lan_sharing_port,
            users: secret_users(&hopt.proxy_secret),
            system_proxy: hopt.set_system_proxy
                && hopt.lan_sharing_port == hopt.mixed_port
                && local_port_open(hopt),
        });
    }
    listeners
}

fn tproxy_available(ctx: &BuildContext) -> bool {
    ctx.is_linux() && !ctx.is_android() && ctx.is_admin
}

fn redirect_available(ctx: &BuildContext) -> bool {
    (ctx.is_linux() || ctx.is_darwin()) && !ctx.is_android() && !ctx.is_ios()
}

/// Appends Hiddify's inbounds (TUN, mixed/LAN sharing, optional transparent ports) to `inbounds`.
pub fn append_inbounds(inbounds: &mut Vec<Value>, hopt: &HiddifyOptions, ctx: &BuildContext) {
    let _ = try_append_inbounds(inbounds, hopt, ctx);
}

/// Fallible counterpart of [`append_inbounds`] returning validation errors (e.g. invalid
/// `route-exclude-address`) and non-fatal warnings.
pub fn try_append_inbounds(
    inbounds: &mut Vec<Value>,
    hopt: &HiddifyOptions,
    ctx: &BuildContext,
) -> Result<Vec<String>, String> {
    let ipv6_enable = ctx.ipv6_supported;
    let mut warnings = Vec::new();

    if hopt.enable_tun {
        let (route_exclude, warn) = tun_route_exclude_address(hopt, ctx)?;
        if let Some(w) = warn {
            warnings.push(w);
        }
        let mut tun = Map::new();
        tun.insert("type".to_string(), Value::String("tun".to_string()));
        tun.insert("tag".to_string(), Value::String(INBOUND_TUN_TAG.to_string()));
        insert_u64_nonzero(&mut tun, "mtu", hopt.mtu as u64);
        let addresses: Vec<&str> = if ctx.host_has_ipv6 {
            TUN_ADDRESSES.to_vec()
        } else {
            TUN_ADDRESSES
                .iter()
                .copied()
                .filter(|a| !a.contains(':'))
                .collect()
        };
        tun.insert("address".to_string(), json!(addresses));
        tun.insert("auto_route".to_string(), Value::Bool(true));
        if !route_exclude.is_empty() {
            tun.insert("route_exclude_address".to_string(), json!(route_exclude));
        }
        insert_bool_true(&mut tun, "auto_redirect", tun_auto_redirect(hopt, ctx));
        insert_bool_true(&mut tun, "strict_route", hopt.strict_route);
        insert_str_nonempty(&mut tun, "stack", tun_stack(&hopt.tun_stack));
        inbounds.push(Value::Object(tun));
    }

    for listener in proxy_listeners(hopt, ipv6_enable) {
        let mut mixed = Map::new();
        mixed.insert("type".to_string(), Value::String("mixed".to_string()));
        mixed.insert("tag".to_string(), Value::String(listener.tag));
        mixed.insert("listen".to_string(), Value::String(listener.addr));
        insert_u64_nonzero(&mut mixed, "listen_port", listener.port as u64);
        if !listener.users.is_empty() {
            mixed.insert("users".to_string(), Value::Array(listener.users));
        }
        insert_bool_true(&mut mixed, "set_system_proxy", listener.system_proxy);
        inbounds.push(Value::Object(mixed));
    }

    if !transparent_ports_open(hopt) {
        return Ok(warnings);
    }

    let binds: Vec<&str> = if hopt.allow_connection_from_lan {
        if ipv6_enable {
            vec!["::"]
        } else {
            vec!["0.0.0.0"]
        }
    } else if ipv6_enable {
        vec!["127.0.0.1", "::1"]
    } else {
        vec!["127.0.0.1"]
    };

    for bind in binds {
        if tproxy_available(ctx) && port_enabled(hopt.enable_tproxy_port, hopt.tproxy_port, false) {
            let mut m = Map::new();
            m.insert("type".to_string(), Value::String("tproxy".to_string()));
            m.insert("tag".to_string(), Value::String(format!("{INBOUND_TPROXY}{bind}")));
            m.insert("listen".to_string(), Value::String(bind.to_string()));
            insert_u64_nonzero(&mut m, "listen_port", hopt.tproxy_port as u64);
            inbounds.push(Value::Object(m));
        }
        if redirect_available(ctx)
            && port_enabled(hopt.enable_redirect_port, hopt.redirect_port, false)
        {
            let mut m = Map::new();
            m.insert("type".to_string(), Value::String("redirect".to_string()));
            m.insert("tag".to_string(), Value::String(format!("{INBOUND_REDIRECT}{bind}")));
            m.insert("listen".to_string(), Value::String(bind.to_string()));
            insert_u64_nonzero(&mut m, "listen_port", hopt.redirect_port as u64);
            inbounds.push(Value::Object(m));
        }
        if !ctx.is_android()
            && !ctx.is_ios()
            && port_enabled(hopt.enable_direct_port, hopt.direct_port, false)
        {
            let mut m = Map::new();
            m.insert("type".to_string(), Value::String("direct".to_string()));
            m.insert(
                "tag".to_string(),
                Value::String(format!("{INBOUND_DIRECT_TAG}{bind}")),
            );
            m.insert("listen".to_string(), Value::String(bind.to_string()));
            insert_u64_nonzero(&mut m, "listen_port", hopt.direct_port as u64);
            inbounds.push(Value::Object(m));
        }
    }
    Ok(warnings)
}

/// Inspects (`take = false`) or clears (`take = true`) `set_system_proxy` on mixed/http inbounds.
/// Mirrors Go's `SystemProxyOf` and `TakeSystemProxy`.
pub fn system_proxy_op(doc: &mut Value, take: bool) -> Option<SystemProxyTarget> {
    let inbounds = doc.get_mut("inbounds")?.as_array_mut()?;
    let mut target: Option<SystemProxyTarget> = None;
    for inbound in inbounds.iter_mut() {
        let Some(obj) = inbound.as_object_mut() else {
            continue;
        };
        let is_mixed = obj.get("type").and_then(Value::as_str) == Some("mixed");
        let is_http = obj.get("type").and_then(Value::as_str) == Some("http");
        if !is_mixed && !is_http {
            continue;
        }
        let is_set = obj
            .get("set_system_proxy")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !is_set {
            continue;
        }
        if take {
            obj.remove("set_system_proxy");
        }
        if target.is_some() {
            continue;
        }
        let listen_str = obj.get("listen").and_then(Value::as_str).unwrap_or("");
        let host = listen_str
            .parse::<IpAddr>()
            .ok()
            .filter(|ip| !ip.is_unspecified())
            .unwrap_or(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        let port = obj
            .get("listen_port")
            .and_then(Value::as_u64)
            .unwrap_or(0) as u16;
        let addr = SocketAddr::new(host, port).to_string();
        target = Some(SystemProxyTarget {
            address: addr,
            support_socks: is_mixed,
        });
        if !take {
            break;
        }
    }
    target
}

/// Turns off `auto_redirect` on every TUN inbound in `doc`. Mirrors `DropAutoRedirect`.
pub fn drop_auto_redirect(doc: &mut Value) {
    if let Some(inbounds) = doc.get_mut("inbounds").and_then(Value::as_array_mut) {
        for inbound in inbounds.iter_mut() {
            if let Some(obj) = inbound.as_object_mut() {
                if obj.get("type").and_then(Value::as_str) == Some("tun") {
                    obj.remove("auto_redirect");
                }
            }
        }
    }
}
