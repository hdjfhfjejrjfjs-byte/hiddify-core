//! Unified C-ABI (`libhiddify_core_rs.a` / `hiddify-core.dylib` / `libhiddify-core.so` / `hiddify-core.dll`)
//! exporting `desktop.h`, Apple framework C-ABI (`hiddify_apple_*`), and `hiddify_rs_call`.

pub mod apple_ffi;
pub mod desktop_ffi;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use hiddify_config_conv::{ClashParseResult, ProxyItem};
use hiddify_diagnostics::ExportDiagnosticsParams;
use hiddify_service_ctl::AdminBgStartRequest;
use hiddify_warp::WarpWireguardConfig;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::ffi::{c_char, CString};
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::slice;

fn ok_json(mut payload: Value) -> Vec<u8> {
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("ok".to_string(), Value::Bool(true));
    }
    serde_json::to_vec(&payload).unwrap_or_else(|_| br#"{"ok":true}"#.to_vec())
}

fn err_json(msg: impl AsRef<str>) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "ok": false,
        "error": msg.as_ref(),
    }))
    .unwrap_or_else(|_| br#"{"ok":false,"error":"internal serialization error"}"#.to_vec())
}

pub fn dispatch_op(op: &str, req: &[u8]) -> Vec<u8> {
    match op {
        // --------------------------------------------------------------------
        // Subsystem 1: Config Converters (Xray, Clash, YAML)
        // --------------------------------------------------------------------
        "xray_to_links" => {
            let raw_str = String::from_utf8_lossy(req);
            let (links, matched) = hiddify_config_conv::xray_json_to_share_links(&raw_str);
            ok_json(json!({ "matched": matched, "links": links }))
        }

        "links_to_xray" => {
            let text = String::from_utf8_lossy(req);
            match hiddify_config_conv::share_links_to_xray_json(&text) {
                Ok(xray_json) => ok_json(json!({ "xray_json": xray_json })),
                Err(e) => err_json(e),
            }
        }

        "parse_yaml" => match hiddify_config_conv::parse_yaml_config(req) {
            Some(val) => ok_json(json!({ "is_yaml": true, "json": val })),
            None => ok_json(json!({ "is_yaml": false })),
        },

        "clash_to_singbox" => match hiddify_config_conv::clash_yaml_to_singbox_json(req) {
            ClashParseResult::NotClash => ok_json(json!({ "is_clash": false })),
            ClashParseResult::Converted(singbox_json) => ok_json(json!({
                "is_clash": true,
                "singbox_b64": B64_STD.encode(singbox_json.as_bytes()),
            })),
            ClashParseResult::Error(e) => ok_json(json!({
                "is_clash": true,
                "error": e,
            })),
        },

        "ray_to_singbox" => {
            #[derive(Deserialize)]
            struct Req {
                content: String,
                #[serde(default)]
                use_xray_when_possible: bool,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            match hiddify_config_conv::ray_to_singbox_json(
                &parsed.content,
                parsed.use_xray_when_possible,
            ) {
                Ok(singbox_json) => ok_json(json!({
                    "singbox_b64": B64_STD.encode(singbox_json.as_bytes()),
                })),
                Err(e) => err_json(e),
            }
        }

        "xray_to_singbox" => {
            #[derive(Deserialize)]
            struct Req {
                structured: Value,
                #[serde(default)]
                use_xray_when_possible: bool,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            let (links, matched) =
                hiddify_config_conv::xray_json_value_to_share_links(&parsed.structured);
            if !matched {
                return ok_json(json!({ "matched": false }));
            }
            match hiddify_config_conv::ray_to_singbox_json(&links, parsed.use_xray_when_possible) {
                Ok(singbox_json) => ok_json(json!({
                    "matched": true,
                    "singbox_b64": B64_STD.encode(singbox_json.as_bytes()),
                })),
                Err(e) => ok_json(json!({
                    "matched": true,
                    "error": e,
                })),
            }
        }

        "normalize_singbox" => {
            #[derive(Deserialize)]
            struct Req {
                structured: Value,
                #[serde(default)]
                full_config: bool,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            match hiddify_config_conv::normalize_singbox_config(
                parsed.structured,
                parsed.full_config,
            ) {
                Ok(singbox_json) => ok_json(json!({
                    "singbox_b64": B64_STD.encode(singbox_json.as_bytes()),
                })),
                Err(e) => err_json(e),
            }
        }

        "stable_proxy_tags" => {
            #[derive(Deserialize)]
            struct Req {
                config_b64: String,
                #[serde(default)]
                previous: Vec<ProxyItem>,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            let cfg_bytes = match B64_STD.decode(&parsed.config_b64) {
                Ok(b) => b,
                Err(e) => return err_json(format!("decode config_b64: {e}")),
            };
            match hiddify_config_conv::stable_proxy_tags(&cfg_bytes, &parsed.previous) {
                Ok((updated, items, renamed)) => {
                    let changed = updated.is_some();
                    let out_b64 = updated
                        .map(|b| B64_STD.encode(b))
                        .unwrap_or_default();
                    ok_json(json!({
                        "changed": changed,
                        "config_b64": out_b64,
                        "items": items,
                        "renamed": renamed,
                    }))
                }
                Err(e) => err_json(e),
            }
        }

        "proxy_items" => {
            let parsed: Value = match serde_json::from_slice(req) {
                Ok(v) => v,
                Err(e) => return err_json(e.to_string()),
            };
            let Some(tree) = parsed.as_object() else {
                return err_json("expected JSON object");
            };
            let items = hiddify_config_conv::proxy_items(tree);
            ok_json(json!({ "items": items }))
        }

        "parse_profile" => {
            #[derive(Deserialize)]
            struct Req {
                content_b64: String,
                #[serde(default)]
                use_xray_when_possible: bool,
                #[serde(default)]
                full_config: bool,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            let content = match B64_STD.decode(&parsed.content_b64) {
                Ok(b) => b,
                Err(e) => return err_json(format!("decode content_b64: {e}")),
            };
            let plan = hiddify_config_conv::parse_profile(
                &content,
                parsed.use_xray_when_possible,
                parsed.full_config,
            );
            let candidates: Vec<Value> = plan
                .candidates
                .into_iter()
                .map(|c| {
                    json!({
                        "parser": c.parser,
                        "singbox_b64": c.singbox_json.map(|s| B64_STD.encode(s.as_bytes())).unwrap_or_default(),
                        "error": c.error.unwrap_or_default(),
                        "terminal": c.terminal,
                    })
                })
                .collect();
            ok_json(json!({
                "candidates": candidates,
                "fatal_error": plan.fatal_error.unwrap_or_default(),
                "singbox_error": plan.singbox_error.unwrap_or_default(),
            }))
        }

        "build_config" => {
            #[derive(Deserialize)]
            struct Req {
                input_b64: String,
                options_json: String,
                #[serde(default)]
                context: hiddify_config_conv::builder::options::BuildContext,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            let input_bytes = match B64_STD.decode(&parsed.input_b64) {
                Ok(b) => b,
                Err(e) => return err_json(format!("decode input_b64: {e}")),
            };
            let hopt: hiddify_config_conv::builder::options::HiddifyOptions =
                match serde_json::from_str(&parsed.options_json) {
                    Ok(o) => o,
                    Err(e) => return err_json(format!("decode options_json: {e}")),
                };
            match hiddify_config_conv::builder::build_config(&input_bytes, &hopt, &parsed.context) {
                Ok(res) => ok_json(json!({
                    "config_b64": B64_STD.encode(res.config_json.as_bytes()),
                    "warnings": res.warnings,
                })),
                Err(e) => err_json(e),
            }
        }

        "patch_warp_parse" => {
            #[derive(Deserialize)]
            struct Req {
                config_b64: String,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            let bytes = match B64_STD.decode(&parsed.config_b64) {
                Ok(b) => b,
                Err(e) => return err_json(format!("decode config_b64: {e}")),
            };
            let mut doc: Value = match serde_json::from_slice(&bytes) {
                Ok(v) => v,
                Err(e) => return err_json(format!("parse config JSON: {e}")),
            };
            hiddify_config_conv::builder::outbounds::patch_warp_parse(&mut doc);
            match serde_json::to_vec(&doc) {
                Ok(out) => ok_json(json!({ "config_b64": B64_STD.encode(out) })),
                Err(e) => err_json(e.to_string()),
            }
        }

        "keep_top_inspect" => {
            #[derive(Deserialize)]
            struct Req {
                config_b64: String,
                #[serde(default)]
                chosen: Vec<String>,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            let bytes = match B64_STD.decode(&parsed.config_b64) {
                Ok(b) => b,
                Err(e) => return err_json(format!("decode config_b64: {e}")),
            };
            let doc: Value = match serde_json::from_slice(&bytes) {
                Ok(v) => v,
                Err(e) => return err_json(format!("parse config JSON: {e}")),
            };
            let user_tags = hiddify_config_conv::builder::keep_top::user_proxy_tags(&doc);
            let lazy_tags = hiddify_config_conv::builder::keep_top::lazy_proxy_tags(&doc);
            let chosen_tags =
                hiddify_config_conv::builder::keep_top::chosen_proxies(&doc, &parsed.chosen);
            ok_json(json!({
                "user_tags": user_tags,
                "lazy_tags": lazy_tags,
                "chosen_tags": chosen_tags,
            }))
        }

        "keep_only_proxies" => {
            #[derive(Deserialize)]
            struct Req {
                config_b64: String,
                #[serde(default)]
                keep: Vec<String>,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            let bytes = match B64_STD.decode(&parsed.config_b64) {
                Ok(b) => b,
                Err(e) => return err_json(format!("decode config_b64: {e}")),
            };
            let mut doc: Value = match serde_json::from_slice(&bytes) {
                Ok(v) => v,
                Err(e) => return err_json(format!("parse config JSON: {e}")),
            };
            let dropped =
                hiddify_config_conv::builder::keep_top::keep_only_proxies(&mut doc, &parsed.keep);
            match serde_json::to_vec(&doc) {
                Ok(out) => ok_json(json!({
                    "config_b64": B64_STD.encode(out),
                    "dropped": dropped,
                })),
                Err(e) => err_json(e.to_string()),
            }
        }

        "apply_keep_top" => {
            #[derive(Deserialize)]
            struct Req {
                config_b64: String,
                options_json: String,
                #[serde(default)]
                candidates: Vec<String>,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            let bytes = match B64_STD.decode(&parsed.config_b64) {
                Ok(b) => b,
                Err(e) => return err_json(format!("decode config_b64: {e}")),
            };
            let mut doc: Value = match serde_json::from_slice(&bytes) {
                Ok(v) => v,
                Err(e) => return err_json(format!("parse config JSON: {e}")),
            };
            let hopt: hiddify_config_conv::builder::options::HiddifyOptions =
                match serde_json::from_str(&parsed.options_json) {
                    Ok(o) => o,
                    Err(e) => return err_json(format!("decode options_json: {e}")),
                };
            let managed = hiddify_config_conv::builder::keep_top::apply_keep_top(
                &mut doc,
                &hopt,
                &parsed.candidates,
            );
            match serde_json::to_vec(&doc) {
                Ok(out) => ok_json(json!({
                    "config_b64": B64_STD.encode(out),
                    "managed": managed,
                })),
                Err(e) => err_json(e.to_string()),
            }
        }

        "proxy_details" => {
            #[derive(Deserialize)]
            struct Req {
                config_b64: String,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            let bytes = match B64_STD.decode(&parsed.config_b64) {
                Ok(b) => b,
                Err(e) => return err_json(format!("decode config_b64: {e}")),
            };
            let doc: Value = match serde_json::from_slice(&bytes) {
                Ok(v) => v,
                Err(e) => return err_json(format!("parse config JSON: {e}")),
            };
            let details = hiddify_config_conv::builder::outbounds::proxy_details_from_doc(&doc);
            ok_json(json!({ "details": details }))
        }

        "system_proxy_op" => {
            #[derive(Deserialize)]
            struct Req {
                config_b64: String,
                #[serde(default)]
                take: bool,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            let bytes = match B64_STD.decode(&parsed.config_b64) {
                Ok(b) => b,
                Err(e) => return err_json(format!("decode config_b64: {e}")),
            };
            let mut doc: Value = match serde_json::from_slice(&bytes) {
                Ok(v) => v,
                Err(e) => return err_json(format!("parse config JSON: {e}")),
            };
            let target =
                hiddify_config_conv::builder::inbounds::system_proxy_op(&mut doc, parsed.take);
            let out_b64 = if parsed.take {
                match serde_json::to_vec(&doc) {
                    Ok(out) => B64_STD.encode(out),
                    Err(e) => return err_json(e.to_string()),
                }
            } else {
                String::new()
            };
            match target {
                Some(t) => ok_json(json!({
                    "found": true,
                    "address": t.address,
                    "support_socks": t.support_socks,
                    "config_b64": out_b64,
                })),
                None => ok_json(json!({
                    "found": false,
                    "address": "",
                    "support_socks": false,
                    "config_b64": out_b64,
                })),
            }
        }

        "drop_auto_redirect" => {
            #[derive(Deserialize)]
            struct Req {
                config_b64: String,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            let bytes = match B64_STD.decode(&parsed.config_b64) {
                Ok(b) => b,
                Err(e) => return err_json(format!("decode config_b64: {e}")),
            };
            let mut doc: Value = match serde_json::from_slice(&bytes) {
                Ok(v) => v,
                Err(e) => return err_json(format!("parse config JSON: {e}")),
            };
            hiddify_config_conv::builder::inbounds::drop_auto_redirect(&mut doc);
            match serde_json::to_vec(&doc) {
                Ok(out) => ok_json(json!({ "config_b64": B64_STD.encode(out) })),
                Err(e) => err_json(e.to_string()),
            }
        }

        // --------------------------------------------------------------------
        // Subsystem 2: Admin BG Service Control, Secrets, Elevation & h2c Client
        // --------------------------------------------------------------------
        "service_ctl" => {
            #[derive(Deserialize)]
            struct Req {
                action: String,
                #[serde(default)]
                executable: String,
                #[serde(default)]
                owner: String,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            if !parsed.owner.is_empty() {
                std::env::set_var("HIDDIFY_ADMIN_BG_OWNER", &parsed.owner);
            }
            let exe_opt = if parsed.executable.is_empty() {
                None
            } else {
                Some(PathBuf::from(&parsed.executable))
            };
            let (code, message) =
                hiddify_service_ctl::control_service(&parsed.action, exe_opt.as_deref());
            ok_json(json!({ "code": code, "message": message }))
        }

        "service_cli" => {
            #[derive(Deserialize)]
            struct Req {
                args: Vec<String>,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            match hiddify_service_ctl::try_dispatch_cli(&parsed.args) {
                Some(code) => ok_json(json!({ "handled": true, "code": code })),
                None => ok_json(json!({ "handled": false, "code": 0 })),
            }
        }

        "ensure_secret" => {
            #[derive(Deserialize)]
            struct Req {
                #[serde(default)]
                owner: String,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            match hiddify_service_ctl::ensure_control_secret(&parsed.owner) {
                Ok(secret) => ok_json(json!({ "secret": secret })),
                Err(e) => err_json(e),
            }
        }

        "load_secret" => match hiddify_service_ctl::load_control_secret() {
            Ok(secret) => ok_json(json!({ "secret": secret })),
            Err(e) => err_json(e),
        },

        "write_stamp" => {
            #[derive(Deserialize)]
            struct Req {
                build_id: String,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            match hiddify_service_ctl::write_running_binary_stamp(&parsed.build_id) {
                Ok(()) => ok_json(json!({})),
                Err(e) => err_json(e),
            }
        }

        "read_stamp" => match hiddify_service_ctl::read_binary_stamp() {
            Ok(id) => ok_json(json!({ "build_id": id })),
            Err(e) => err_json(e),
        },

        "same_build" => {
            #[derive(Deserialize)]
            struct Req {
                expected: String,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            match hiddify_service_ctl::same_build(&parsed.expected) {
                Ok(same) => ok_json(json!({ "same": same })),
                Err(e) => err_json(e),
            }
        }

        "connect_from_file" => {
            #[derive(Deserialize)]
            struct Req {
                path: String,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            match hiddify_service_ctl::connect_from_file(Path::new(&parsed.path)) {
                Ok(()) => ok_json(json!({})),
                Err(e) => err_json(e),
            }
        }

        "disconnect_admin_bg" => match hiddify_service_ctl::disconnect_admin_bg() {
            Ok(()) => ok_json(json!({})),
            Err(e) => err_json(e),
        },

        "activate_admin_bg" => {
            #[derive(Deserialize)]
            struct Req {
                #[serde(default)]
                config_content: String,
                #[serde(default)]
                config_name: String,
                #[serde(default)]
                settings_json: String,
                #[serde(default)]
                resources_b64: BTreeMap<String, String>,
                #[serde(default)]
                ipv6: bool,
                #[serde(default)]
                server_port: i32,
                #[serde(default)]
                server_username: String,
                #[serde(default)]
                server_password: String,
                #[serde(default)]
                strict_route: bool,
                #[serde(default)]
                endpoint_independent_nat: bool,
                #[serde(default)]
                stack: String,
                #[serde(default)]
                disable_memory_limit: bool,
                #[serde(default)]
                owner_pid: i32,
                #[serde(default)]
                proxy_only: bool,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            let mut resources = HashMap::new();
            for (k, v) in parsed.resources_b64 {
                if let Ok(b) = B64_STD.decode(&v) {
                    resources.insert(k, b);
                }
            }
            let opt = AdminBgStartRequest {
                config_content: parsed.config_content,
                config_name: parsed.config_name,
                settings_json: parsed.settings_json,
                resources,
                ipv6: parsed.ipv6,
                server_port: parsed.server_port,
                server_username: parsed.server_username,
                server_password: parsed.server_password,
                strict_route: parsed.strict_route,
                endpoint_independent_nat: parsed.endpoint_independent_nat,
                stack: parsed.stack,
                disable_memory_limit: parsed.disable_memory_limit,
                owner_pid: parsed.owner_pid,
                proxy_only: parsed.proxy_only,
            };
            match hiddify_service_ctl::activate_admin_bg_service(&opt) {
                Ok(()) => ok_json(json!({})),
                Err(e) => err_json(e),
            }
        }

        "deactivate_admin_bg" => match hiddify_service_ctl::deactivate_admin_bg_service() {
            Ok(()) => ok_json(json!({})),
            Err(e) => err_json(e),
        },

        "exit_admin_bg" => match hiddify_service_ctl::exit_admin_bg_service() {
            Ok(exited) => ok_json(json!({ "exited": exited })),
            Err(e) => err_json(e),
        },

        "is_admin" => ok_json(json!({ "admin": hiddify_service_ctl::is_admin() })),

        "tun_allowed" => ok_json(json!({ "allowed": hiddify_service_ctl::tun_allowed() })),

        "execute_cmd" => {
            #[derive(Deserialize)]
            struct Req {
                exe: String,
                background: bool,
                #[serde(default)]
                args: Vec<String>,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            let arg_refs: Vec<&str> = parsed.args.iter().map(|s| s.as_str()).collect();
            match hiddify_service_ctl::execute_cmd(&parsed.exe, parsed.background, &arg_refs) {
                Ok(output) => ok_json(json!({ "output": output })),
                Err(e) => err_json(e),
            }
        }

        "process_raise_priority" => {
            #[derive(Deserialize, Default)]
            struct Req {
                #[serde(default)]
                pid: i32,
            }
            let parsed: Req = if req.is_empty() {
                Req::default()
            } else {
                match serde_json::from_slice(req) {
                    Ok(r) => r,
                    Err(e) => return err_json(e.to_string()),
                }
            };
            hiddify_service_ctl::raise_priority(parsed.pid);
            ok_json(json!({}))
        }

        "process_alive" => {
            #[derive(Deserialize)]
            struct Req {
                pid: i32,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            ok_json(json!({ "alive": hiddify_service_ctl::process_alive(parsed.pid) }))
        }

        "prepare_router_host" => {
            let res = hiddify_service_ctl::prepare_router_host();
            ok_json(json!({ "logs": res.logs, "saved": res.saved }))
        }

        "restore_router_host" => {
            #[derive(Deserialize, Default)]
            struct Req {
                #[serde(default)]
                saved: Option<BTreeMap<String, String>>,
            }
            let parsed: Req = if req.is_empty() {
                Req::default()
            } else {
                match serde_json::from_slice(req) {
                    Ok(r) => r,
                    Err(e) => return err_json(e.to_string()),
                }
            };
            hiddify_service_ctl::restore_router_host(parsed.saved);
            ok_json(json!({}))
        }

        "restore_system_proxy_darwin" => {
            #[derive(Deserialize)]
            struct Req {
                address: String,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            match hiddify_service_ctl::restore_system_proxy_darwin(&parsed.address) {
                Ok(()) => ok_json(json!({})),
                Err(e) => err_json(e),
            }
        }

        "restore_system_proxy" => {
            #[derive(Deserialize)]
            struct Req {
                address: String,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            match hiddify_service_ctl::restore_system_proxy(&parsed.address) {
                Ok(()) => ok_json(json!({})),
                Err(e) => err_json(e),
            }
        }

        "cert_generate_pair" => match hiddify_service_ctl::generate_certificate_pair() {
            Ok(pair) => ok_json(json!({
                "certificate_b64": B64_STD.encode(&pair.certificate),
                "private_key_b64": B64_STD.encode(&pair.private_key),
            })),
            Err(e) => err_json(e),
        },

        "cert_has_loopback_san" => {
            #[derive(Deserialize)]
            struct Req {
                cert_b64: String,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            let cert_pem = match B64_STD.decode(&parsed.cert_b64) {
                Ok(b) => b,
                Err(_) => return ok_json(json!({ "ok_san": false })),
            };
            ok_json(json!({
                "ok_san": hiddify_service_ctl::certificate_has_loopback_san(&cert_pem),
            }))
        }

        "cert_generate_file" => {
            #[derive(Deserialize)]
            struct Req {
                #[serde(default)]
                base_dir: String,
                cert_path: String,
                key_path: String,
                #[serde(default)]
                skip_if_exist: bool,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            let base = if parsed.base_dir.is_empty() {
                None
            } else {
                Some(Path::new(&parsed.base_dir))
            };
            match hiddify_service_ctl::generate_certificate_file(
                base,
                Path::new(&parsed.cert_path),
                Path::new(&parsed.key_path),
                parsed.skip_if_exist,
            ) {
                Ok(()) => ok_json(json!({})),
                Err(e) => err_json(e),
            }
        }

        "kv_get" => {
            #[derive(Deserialize)]
            struct Req {
                base_dir: String,
                table: String,
                id: String,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            match hiddify_service_ctl::kv_get(
                Path::new(&parsed.base_dir),
                &parsed.table,
                &parsed.id,
            ) {
                Ok(raw) => ok_json(json!({ "data_b64": B64_STD.encode(&raw) })),
                Err(e) => err_json(e.to_wire_string()),
            }
        }

        "kv_all" => {
            #[derive(Deserialize)]
            struct Req {
                base_dir: String,
                table: String,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            match hiddify_service_ctl::kv_all(Path::new(&parsed.base_dir), &parsed.table) {
                Ok(entries) => {
                    let items: Vec<Value> = entries
                        .into_iter()
                        .map(|(name, raw)| {
                            json!({
                                "name": name,
                                "data_b64": B64_STD.encode(&raw),
                            })
                        })
                        .collect();
                    ok_json(json!({ "items": items }))
                }
                Err(e) => err_json(e.to_wire_string()),
            }
        }

        "kv_put_batch" => {
            #[derive(Deserialize)]
            struct EntryReq {
                id: String,
                data_b64: String,
            }
            #[derive(Deserialize)]
            struct Req {
                base_dir: String,
                table: String,
                #[serde(default)]
                entries: Vec<EntryReq>,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            let mut decoded = Vec::with_capacity(parsed.entries.len());
            for item in parsed.entries {
                match B64_STD.decode(&item.data_b64) {
                    Ok(raw) => decoded.push((item.id, raw)),
                    Err(e) => return err_json(format!("decode entry {}: {e}", item.id)),
                }
            }
            match hiddify_service_ctl::kv_put_batch(
                Path::new(&parsed.base_dir),
                &parsed.table,
                &decoded,
            ) {
                Ok(()) => ok_json(json!({})),
                Err(e) => err_json(e.to_wire_string()),
            }
        }

        "kv_delete_batch" => {
            #[derive(Deserialize)]
            struct Req {
                base_dir: String,
                table: String,
                #[serde(default)]
                ids: Vec<String>,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            match hiddify_service_ctl::kv_delete_batch(
                Path::new(&parsed.base_dir),
                &parsed.table,
                &parsed.ids,
            ) {
                Ok(()) => ok_json(json!({})),
                Err(e) => err_json(e.to_wire_string()),
            }
        }

        "get_lan_ip" => match hiddify_service_ctl::find_lan_ip() {
            Ok(ip) => ok_json(json!({ "ip": ip })),
            Err(e) => err_json(e),
        },

        "host_has_ipv4" => ok_json(json!({ "has_ipv4": hiddify_service_ctl::host_has_ipv4() })),

        "host_interfaces_summary" => {
            let interfaces = hiddify_service_ctl::host_interfaces_summary();
            ok_json(json!({ "interfaces": interfaces }))
        }

        "control_data_dir" => {
            let dir = hiddify_service_ctl::control_data_dir();
            ok_json(json!({ "dir": dir.to_string_lossy() }))
        }

        "routed_vpn_interface" => {
            let iface = hiddify_service_ctl::routed_vpn_interface();
            ok_json(json!({ "interface": iface }))
        }

        "write_resources" => {
            #[derive(Deserialize)]
            struct Req {
                directory: String,
                #[serde(default)]
                resources_b64: BTreeMap<String, String>,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            let mut resources = BTreeMap::new();
            for (name, b64) in parsed.resources_b64 {
                match B64_STD.decode(&b64) {
                    Ok(bytes) => {
                        resources.insert(name, bytes);
                    }
                    Err(e) => return err_json(format!("decode resource {name}: {e}")),
                }
            }
            match hiddify_service_ctl::write_resources(Path::new(&parsed.directory), &resources) {
                Ok(()) => ok_json(json!({})),
                Err(e) => err_json(e),
            }
        }

        // --------------------------------------------------------------------
        // Subsystem 3: Cloudflare WARP Provisioning & Endpoint Randomizer
        // --------------------------------------------------------------------
        "warp_info" => {
            #[derive(Deserialize)]
            struct Req {
                #[serde(default)]
                license: String,
                #[serde(default)]
                old_account_id: String,
                #[serde(default)]
                old_access_token: String,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            match hiddify_warp::generate_warp_info(
                &parsed.license,
                &parsed.old_account_id,
                &parsed.old_access_token,
            ) {
                Ok((identity, log, cfg)) => ok_json(json!({
                    "account_id": identity.id,
                    "access_token": identity.token,
                    "log": log,
                    "config": cfg,
                })),
                Err(e) => err_json(e),
            }
        }

        "warp_account_json" => {
            #[derive(Deserialize)]
            struct Req {
                #[serde(default)]
                license: String,
                #[serde(default)]
                account_id: String,
                #[serde(default)]
                access_token: String,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            match hiddify_warp::generate_warp_account_json(
                &parsed.license,
                &parsed.account_id,
                &parsed.access_token,
            ) {
                Ok(j) => ok_json(json!({ "json": j })),
                Err(e) => err_json(e),
            }
        }

        "warp_singbox_json" => {
            #[derive(Deserialize)]
            struct Req {
                config: WarpWireguardConfig,
                #[serde(default)]
                host: String,
                #[serde(default)]
                port: u16,
                #[serde(default)]
                noise: Option<Value>,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            match hiddify_warp::wireguard_to_singbox_endpoint_json(
                &parsed.config,
                &parsed.host,
                parsed.port,
                parsed.noise.as_ref(),
            ) {
                Ok(j) => ok_json(json!({ "json": j })),
                Err(e) => err_json(e),
            }
        }

        "warp_random_endpoint" => {
            #[derive(Deserialize)]
            struct Req {
                v4: bool,
                v6: bool,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            match hiddify_warp::random_warp_endpoint(parsed.v4, parsed.v6) {
                Ok(ep) => ok_json(json!({
                    "addr": ep.to_string(),
                    "ip": ep.ip().to_string(),
                    "port": ep.port(),
                })),
                Err(e) => err_json(e),
            }
        }

        // --------------------------------------------------------------------
        // Subsystem 4: Diagnostics Scrubbing & Zip Export
        // --------------------------------------------------------------------
        "sanitize_config_json" => match hiddify_diagnostics::sanitize_config_json(req) {
            Some(sanitized) => ok_json(json!({
                "valid": true,
                "json_b64": B64_STD.encode(sanitized),
            })),
            None => ok_json(json!({ "valid": false })),
        },

        "list_crash_reports" => {
            #[derive(Deserialize)]
            struct Req {
                working_path: String,
                #[serde(default)]
                live_files: Option<Vec<String>>,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            let reports = hiddify_diagnostics::list_crash_reports(
                Path::new(&parsed.working_path),
                parsed.live_files.as_deref(),
            );
            ok_json(json!({ "reports": reports }))
        }

        "app_relative_path" => {
            let p = String::from_utf8_lossy(req);
            ok_json(json!({ "path": hiddify_diagnostics::app_relative_path(&p) }))
        }

        "add_app_summary" => {
            #[derive(Deserialize)]
            struct Req {
                metadata: Map<String, Value>,
                app_info_b64: String,
            }
            let mut parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            let app_info = B64_STD.decode(&parsed.app_info_b64).unwrap_or_default();
            hiddify_diagnostics::add_app_summary(&mut parsed.metadata, &app_info);
            ok_json(json!({ "metadata": parsed.metadata }))
        }

        "report_name" => {
            #[derive(Deserialize)]
            struct Req {
                working_path: String,
                stamp: String,
                inline: bool,
                copy_of_last: bool,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            let name = hiddify_diagnostics::report_name(
                Path::new(&parsed.working_path),
                &parsed.stamp,
                parsed.inline,
                parsed.copy_of_last,
            );
            ok_json(json!({ "name": name }))
        }

        "export_diagnostics" => {
            #[derive(Deserialize)]
            struct Req {
                working_path: String,
                temp_path: String,
                #[serde(default)]
                destination_path: String,
                #[serde(default)]
                inline: bool,
                #[serde(default)]
                generic_files_b64: BTreeMap<String, String>,
                #[serde(default)]
                extra_files_b64: BTreeMap<String, String>,
                #[serde(default)]
                mode: String,
                #[serde(default)]
                os: String,
                #[serde(default)]
                arch: String,
                #[serde(default)]
                core_version: String,
                #[serde(default)]
                core_commit: String,
                #[serde(default)]
                go_version: String,
                #[serde(default)]
                core_state: String,
                #[serde(default)]
                network_diagnostics: Value,
                #[serde(default)]
                live_crash_files: Option<Vec<String>>,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            let mut generic_files = BTreeMap::new();
            for (k, v) in parsed.generic_files_b64 {
                if let Ok(b) = B64_STD.decode(&v) {
                    generic_files.insert(k, b);
                }
            }
            let mut extra_files = BTreeMap::new();
            for (k, v) in parsed.extra_files_b64 {
                if let Ok(b) = B64_STD.decode(&v) {
                    extra_files.insert(k, b);
                }
            }
            let params = ExportDiagnosticsParams {
                working_path: PathBuf::from(parsed.working_path),
                temp_path: PathBuf::from(parsed.temp_path),
                destination_path: parsed.destination_path,
                inline: parsed.inline,
                generic_files,
                extra_files,
                mode: parsed.mode,
                os: parsed.os,
                arch: parsed.arch,
                core_version: parsed.core_version,
                core_commit: parsed.core_commit,
                go_version: parsed.go_version,
                core_state: parsed.core_state,
                network_diagnostics: parsed.network_diagnostics,
                live_crash_files: parsed.live_crash_files,
            };
            match hiddify_diagnostics::export_diagnostics(&params) {
                Ok((path, encrypted)) => ok_json(json!({ "path": path, "encrypted": encrypted })),
                Err(e) => err_json(e),
            }
        }

        "create_zip_archive" => {
            #[derive(Deserialize)]
            struct Req {
                source: String,
                destination: String,
            }
            let parsed: Req = match serde_json::from_slice(req) {
                Ok(r) => r,
                Err(e) => return err_json(e.to_string()),
            };
            match hiddify_diagnostics::create_sanitized_zip_archive(
                Path::new(&parsed.source),
                Path::new(&parsed.destination),
            ) {
                Ok(()) => ok_json(json!({})),
                Err(e) => err_json(e),
            }
        }

        _ => err_json(format!("unknown rustbridge op: {op}")),
    }
}

/// Primary C-ABI entrypoint called by `v2/internal/rustbridge`.
///
/// # Safety
/// `op_ptr` (`op_len` bytes) and `req_ptr` (`req_len` bytes) must be valid readable ranges when non-zero length.
/// Returns a heap-allocated NUL-terminated UTF-8 JSON string that MUST be freed with `hiddify_rs_free_string`.
#[no_mangle]
pub unsafe extern "C" fn hiddify_rs_call(
    op_ptr: *const u8,
    op_len: usize,
    req_ptr: *const u8,
    req_len: usize,
) -> *mut c_char {
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
        let op_bytes = if op_len == 0 || op_ptr.is_null() {
            &[][..]
        } else {
            slice::from_raw_parts(op_ptr, op_len)
        };
        let req_bytes = if req_len == 0 || req_ptr.is_null() {
            &[][..]
        } else {
            slice::from_raw_parts(req_ptr, req_len)
        };
        let op = String::from_utf8_lossy(op_bytes);
        dispatch_op(&op, req_bytes)
    }));

    let mut resp = match outcome {
        Ok(bytes) => bytes,
        Err(_) => err_json("panic caught across Rust FFI boundary"),
    };
    resp.retain(|&b| b != 0);
    // Safety: interior NULs stripped above.
    CString::from_vec_unchecked(resp).into_raw()
}

/// Frees a C string previously returned by `hiddify_rs_call`.
///
/// # Safety
/// `ptr` must be null or returned by `hiddify_rs_call` and freed at most once.
#[no_mangle]
pub unsafe extern "C" fn hiddify_rs_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        drop(CString::from_raw(ptr));
    }
}
