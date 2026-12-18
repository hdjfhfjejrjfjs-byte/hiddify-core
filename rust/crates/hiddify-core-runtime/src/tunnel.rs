use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, SocketAddr, TcpStream as StdTcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use hiddify_net::sys_metrics::{SocketOwnerInfo, find_socket_owner};
use hiddify_service_ctl::{
    MIN_SECRET_LENGTH, ensure_control_secret, load_control_secret, process_alive, raise_priority,
    restore_router_host, restore_system_proxy, routed_vpn_interface, service_data_directory,
    write_resources, write_running_binary_stamp,
};
use libbox::{PlatformInterface, StartedService};
use parking_lot::Mutex;
use serde_json::{Value, json};
use sing::CancelToken;
use tokio::sync::Mutex as AsyncMutex;
use tonic::{Request, Response, Status};

use crate::grpc_server::spawn_tunnel_control_server;
use crate::proto::adminbgservice::hiddify_admin_bg_server::HiddifyAdminBg;
use crate::proto::adminbgservice::{AdminBgResponse, AdminBgStartRequest};
use crate::proto::hcommon::Empty;
use crate::proto::hcore::{
    ChangeHiddifySettingsRequest, CoreStates, MessageType, SetupMode, SetupRequest, StartRequest,
};
use crate::state::global_core;

pub const DEFAULT_ADMIN_BG_PORT: u16 = 18020;

#[derive(Debug, Clone, Default)]
pub struct TunnelOptions {
    pub base_path: String,
    pub working_path: String,
    pub temp_path: String,
    pub config_content: String,
    pub config_name: String,
    pub settings_json: String,
    pub secret: String,
    pub port: i32,
    pub disable_memory_limit: bool,
    pub proxy_only: bool,
    pub native_tun: bool,
}

struct TunnelGlobalState {
    engine_running: bool,
    control_cancel: Option<CancelToken>,
}

static TUNNEL_STATE: OnceLock<Mutex<TunnelGlobalState>> = OnceLock::new();
static TUNNEL_OP_LOCK: OnceLock<AsyncMutex<()>> = OnceLock::new();

fn tunnel_state() -> &'static Mutex<TunnelGlobalState> {
    TUNNEL_STATE.get_or_init(|| {
        Mutex::new(TunnelGlobalState {
            engine_running: false,
            control_cancel: None,
        })
    })
}

fn tunnel_op_lock() -> &'static AsyncMutex<()> {
    TUNNEL_OP_LOCK.get_or_init(|| AsyncMutex::new(()))
}

fn system_proxy_delegation_supported() -> bool {
    cfg!(any(target_os = "windows", target_os = "linux"))
}

fn validate_tunnel_options(
    options: &TunnelOptions,
    has_platform: bool,
) -> Result<(), String> {
    if options.secret.len() < MIN_SECRET_LENGTH || options.config_content.is_empty() {
        return Err("missing tunnel configuration or credentials".to_string());
    }
    if !has_platform && !options.native_tun {
        return Err("missing tunnel platform interface".to_string());
    }
    Ok(())
}

/// Hardens `SettingsJSON` identically to `v2/hcore/adminbg/adminbg.go:applySettings`.
fn apply_hardened_tunnel_settings(options: &TunnelOptions) -> Result<(), String> {
    let raw = if options.settings_json.trim().is_empty() {
        "{}"
    } else {
        options.settings_json.as_str()
    };
    let mut map: serde_json::Map<String, Value> =
        serde_json::from_str(raw).map_err(|e| format!("parse tunnel settings JSON: {e}"))?;
    map.insert("enable-tun".to_string(), Value::Bool(!options.proxy_only));
    map.insert("enable-tun-service".to_string(), Value::Bool(false));
    if system_proxy_delegation_supported() {
        map.insert("delegate-system-proxy".to_string(), Value::Bool(true));
    } else {
        map.insert("set-system-proxy".to_string(), Value::Bool(false));
    }
    map.insert("allow-connection-from-lan".to_string(), Value::Bool(false));
    map.insert("tproxy-port".to_string(), Value::Number(0.into()));

    let hardened = serde_json::to_string(&map).map_err(|e| e.to_string())?;
    let mgr = global_core();
    mgr.change_hiddify_settings(
        &ChangeHiddifySettingsRequest {
            hiddify_settings_json: hardened,
        },
        false,
    )?;
    Ok(())
}

async fn apply_async_inner(
    options: &TunnelOptions,
    platform: Option<Arc<dyn PlatformInterface>>,
) -> Result<(), String> {
    validate_tunnel_options(options, platform.is_some())?;
    if tunnel_state().lock().engine_running {
        return Err("tunnel already running".to_string());
    }
    let mgr = global_core();
    mgr.setup(
        &SetupRequest {
            base_path: options.base_path.clone(),
            working_dir: options.working_path.clone(),
            temp_dir: options.temp_path.clone(),
            mode: SetupMode::Old as i32,
            debug: false,
            ..Default::default()
        },
        platform,
    )?;

    if let Err(e) = apply_hardened_tunnel_settings(options) {
        let _ = mgr.stop_service_wait().await;
        return Err(e);
    }

    let req = StartRequest {
        config_content: options.config_content.clone(),
        config_name: options.config_name.clone(),
        disable_memory_limit: options.disable_memory_limit,
        ..Default::default()
    };
    match mgr.start_service_wait(&req).await {
        Ok(info) => {
            let st = CoreStates::try_from(info.core_state).unwrap_or(CoreStates::Stopped);
            if !matches!(
                st,
                CoreStates::Started | CoreStates::Waiting | CoreStates::NoAvailableProxies
            ) {
                let _ = mgr.stop_service_wait().await;
                let detail = if info.message.is_empty() {
                    format!("{st:?}")
                } else {
                    info.message
                };
                return Err(format!("background core did not start: {detail}"));
            }
            tunnel_state().lock().engine_running = true;
            Ok(())
        }
        Err(err) => {
            let _ = mgr.stop_service_wait().await;
            Err(format!("start background core: {err}"))
        }
    }
}

pub async fn tunnel_apply_async(
    options: &TunnelOptions,
    platform: Option<Arc<dyn PlatformInterface>>,
) -> Result<(), String> {
    let _op = tunnel_op_lock().lock().await;
    apply_async_inner(options, platform).await
}

pub fn tunnel_apply(
    options: &TunnelOptions,
    platform: Option<Arc<dyn PlatformInterface>>,
) -> Result<(), String> {
    let mgr = global_core();
    let opts = options.clone();
    mgr.rt
        .block_on(async move { tunnel_apply_async(&opts, platform).await })
}

pub async fn tunnel_reload_async(
    options: &TunnelOptions,
    platform: Option<Arc<dyn PlatformInterface>>,
) -> Result<(), String> {
    let _op = tunnel_op_lock().lock().await;
    validate_tunnel_options(options, platform.is_some())?;
    if !tunnel_state().lock().engine_running {
        return Err("tunnel is not running".to_string());
    }
    apply_hardened_tunnel_settings(options)?;
    let mgr = global_core();
    let req = StartRequest {
        config_content: options.config_content.clone(),
        config_name: options.config_name.clone(),
        disable_memory_limit: options.disable_memory_limit,
        ..Default::default()
    };
    let info = mgr.hot_reload(&req).await?;
    let msg_type = MessageType::try_from(info.message_type).unwrap_or(MessageType::UnexpectedError);
    if msg_type != MessageType::Empty {
        let detail = if info.message.is_empty() {
            format!("{msg_type:?}")
        } else {
            info.message
        };
        return Err(format!("hot reload not applied: {detail}"));
    }
    Ok(())
}

pub fn tunnel_reload(
    options: &TunnelOptions,
    platform: Option<Arc<dyn PlatformInterface>>,
) -> Result<(), String> {
    let mgr = global_core();
    let opts = options.clone();
    mgr.rt
        .block_on(async move { tunnel_reload_async(&opts, platform).await })
}

pub fn tunnel_start(
    options: &TunnelOptions,
    platform: Option<Arc<dyn PlatformInterface>>,
) -> Result<(), String> {
    let mgr = global_core();
    let opts = options.clone();
    mgr.rt.block_on(async move {
        let _op = tunnel_op_lock().lock().await;
        if opts.port < 1024 || opts.port > 65535 {
            return Err("invalid control port".to_string());
        }
        if tunnel_state().lock().control_cancel.is_some() {
            return Err("tunnel already running".to_string());
        }

        let addr = SocketAddr::from(([127, 0, 0, 1], opts.port as u16));
        let std_lis =
            std::net::TcpListener::bind(addr).map_err(|e| format!("listen on {addr}: {e}"))?;
        std_lis
            .set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking: {e}"))?;

        if let Err(err) = apply_async_inner(&opts, platform).await {
            drop(std_lis);
            return Err(err);
        }

        let cancel = spawn_tunnel_control_server(mgr, std_lis, opts.secret.clone(), None);
        tunnel_state().lock().control_cancel = Some(cancel);
        Ok(())
    })
}

pub async fn tunnel_stop_engine_async() -> Result<(), String> {
    let _op = tunnel_op_lock().lock().await;
    if !tunnel_state().lock().engine_running {
        return Ok(());
    }
    let mgr = global_core();
    let res = mgr.stop_service_wait().await;
    tunnel_state().lock().engine_running = false;
    res.map(|_| ())
}

pub fn tunnel_stop_engine() -> Result<(), String> {
    let mgr = global_core();
    mgr.rt.block_on(tunnel_stop_engine_async())
}

pub fn tunnel_stop() -> Result<(), String> {
    let mgr = global_core();
    mgr.rt.block_on(async {
        let _op = tunnel_op_lock().lock().await;
        let running = {
            let mut state = tunnel_state().lock();
            if let Some(cancel) = state.control_cancel.take() {
                cancel.cancel();
            }
            state.engine_running
        };
        if !running {
            return Ok(());
        }
        let res = mgr.stop_service_wait().await;
        tunnel_state().lock().engine_running = false;
        res.map(|_| ())
    })
}

pub fn tunnel_pause() {
    global_core().pause();
}

pub fn tunnel_wake() {
    global_core().wake();
}

pub fn tunnel_wake_now() {
    global_core().wake_now();
}

pub fn tunnel_find_connection_owner(
    ip_protocol: i32,
    source_ip: &str,
    source_port: i32,
) -> Option<SocketOwnerInfo> {
    if !(1..=65535).contains(&source_port) {
        return None;
    }
    let src_addr: IpAddr = source_ip.parse().ok()?;
    find_socket_owner(ip_protocol, src_addr, source_port as u16)
}

// ============================================================================
// Privileged `HiddifyAdminBG` Daemon & `core-service` Foreground Service
// ============================================================================

struct AdminBgInner {
    op_lock: AsyncMutex<()>,
    state: Mutex<AdminBgMutable>,
    running: AtomicBool,
    secret_override: Option<String>,
}

struct AdminBgMutable {
    bridge_service: Option<Arc<StartedService>>,
    full_core: bool,
    watch_cancel: Option<CancelToken>,
}

#[derive(Clone)]
pub struct AdminBgGrpcService {
    inner: Arc<AdminBgInner>,
}

impl AdminBgGrpcService {
    pub fn new(secret_override: Option<String>) -> Self {
        Self {
            inner: Arc::new(AdminBgInner {
                op_lock: AsyncMutex::new(()),
                state: Mutex::new(AdminBgMutable {
                    bridge_service: None,
                    full_core: false,
                    watch_cancel: None,
                }),
                running: AtomicBool::new(false),
                secret_override,
            }),
        }
    }

    pub async fn close_running(&self) -> Result<(), String> {
        let _guard = self.inner.op_lock.lock().await;
        self.close_running_locked().await
    }

    async fn close_running_locked(&self) -> Result<(), String> {
        let (was_full_core, bridge) = {
            let mut st = self.inner.state.lock();
            if let Some(tok) = st.watch_cancel.take() {
                tok.cancel();
            }
            (st.full_core, st.bridge_service.take())
        };

        let mut res = Ok(());
        if was_full_core {
            eprintln!("adminbg: stopping full-core engine");
            res = tunnel_stop_engine_async().await;
            self.inner.state.lock().full_core = false;
        }
        if let Some(ss) = bridge {
            eprintln!("adminbg: stopping bridge service");
            res = ss.close_service().await;
        }
        self.inner.running.store(false, Ordering::Release);
        res
    }

    fn full_core_options(&self, req: &AdminBgStartRequest) -> Result<TunnelOptions, String> {
        let (base, work) = full_core_directories();
        let temp = base.join("temp");
        for dir in [&base, &work, &temp, &work.join("data")] {
            fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        }
        let resources_map: BTreeMap<String, Vec<u8>> = req
            .resources
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        write_resources(&work.join("resources"), &resources_map)?;

        let secret = match self.inner.secret_override {
            Some(ref s) if !s.is_empty() => s.clone(),
            _ => load_control_secret()?,
        };
        let settings = if req.settings_json.is_empty() {
            "{}".to_string()
        } else {
            req.settings_json.clone()
        };
        Ok(TunnelOptions {
            base_path: base.to_string_lossy().into_owned(),
            working_path: work.to_string_lossy().into_owned(),
            temp_path: temp.to_string_lossy().into_owned(),
            config_content: req.config_content.clone(),
            config_name: req.config_name.clone(),
            settings_json: settings,
            secret,
            port: 0,
            disable_memory_limit: req.disable_memory_limit,
            proxy_only: req.proxy_only,
            native_tun: true,
        })
    }

    async fn start_full_core_locked(&self, req: &AdminBgStartRequest) -> Result<(), String> {
        let _ = self.close_running_locked().await;
        let opts = self.full_core_options(req)?;
        tunnel_apply_async(&opts, None).await?;

        let watch_tok = CancelToken::new();
        {
            let mut st = self.inner.state.lock();
            st.full_core = true;
            st.watch_cancel = Some(watch_tok.clone());
        }
        self.inner.running.store(true, Ordering::Release);

        if req.owner_pid > 0 {
            let svc = self.clone();
            let pid = req.owner_pid;
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = watch_tok.cancelled() => return,
                        _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                    }
                    if !process_alive(pid) {
                        eprintln!("adminbg: owner pid={pid} exited, stopping engine");
                        let _ = svc.close_running().await;
                        return;
                    }
                }
            });
        }
        Ok(())
    }

    async fn start_bridge_locked(
        &self,
        req: &AdminBgStartRequest,
    ) -> Result<AdminBgResponse, String> {
        let _ = self.close_running_locked().await;
        let server_port = if req.server_port <= 0 {
            12334u16
        } else {
            req.server_port as u16
        };
        let auto_redirect = cfg!(target_os = "linux");
        let cfg_json = build_bridge_tunnel_json(req, server_port, auto_redirect);
        let ss = StartedService::new(None, false, 0);
        let mut res = ss.start_or_reload_service(&cfg_json, None).await;
        if res.is_err() && auto_redirect {
            let fallback_json = build_bridge_tunnel_json(req, server_port, false);
            res = ss.start_or_reload_service(&fallback_json, None).await;
        }
        res?;

        let watch_tok = CancelToken::new();
        {
            let mut st = self.inner.state.lock();
            st.bridge_service = Some(ss);
            st.full_core = false;
            st.watch_cancel = Some(watch_tok.clone());
        }
        self.inner.running.store(true, Ordering::Release);

        let svc = self.clone();
        tokio::spawn(async move {
            let addr = SocketAddr::from(([127, 0, 0, 1], server_port));
            let mut failures = 0u32;
            loop {
                tokio::select! {
                    _ = watch_tok.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                }
                let ok = tokio::task::spawn_blocking(move || {
                    StdTcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_ok()
                })
                .await
                .unwrap_or(false);
                if ok {
                    failures = 0;
                } else {
                    failures += 1;
                    if failures >= 3 {
                        let _ = svc.close_running().await;
                        return;
                    }
                }
            }
        });

        Ok(AdminBgResponse {
            message: "OK".to_string(),
            system_proxy: String::new(),
            system_proxy_socks: false,
        })
    }
}

#[tonic::async_trait]
impl HiddifyAdminBg for AdminBgGrpcService {
    async fn start(
        &self,
        request: Request<AdminBgStartRequest>,
    ) -> Result<Response<AdminBgResponse>, Status> {
        let req = request.into_inner();
        let _guard = self.inner.op_lock.lock().await;
        if !req.config_content.is_empty() {
            eprintln!(
                "adminbg: Start full-core configName={:?} proxyOnly={} ownerPid={}",
                req.config_name, req.proxy_only, req.owner_pid
            );
            match self.start_full_core_locked(&req).await {
                Ok(()) => {
                    eprintln!("adminbg: Start full-core succeeded");
                    let dp = global_core().delegated_proxy.read().clone();
                    Ok(Response::new(AdminBgResponse {
                        message: "OK".to_string(),
                        system_proxy: dp.address,
                        system_proxy_socks: dp.support_socks,
                    }))
                }
                Err(e) => {
                    eprintln!("adminbg: Start full-core failed: {e}");
                    Err(Status::internal(e))
                }
            }
        } else {
            self.start_bridge_locked(&req)
                .await
                .map(Response::new)
                .map_err(Status::internal)
        }
    }

    async fn reload(
        &self,
        request: Request<AdminBgStartRequest>,
    ) -> Result<Response<AdminBgResponse>, Status> {
        let req = request.into_inner();
        let _guard = self.inner.op_lock.lock().await;
        let is_full = self.inner.state.lock().full_core;
        if !is_full || req.config_content.is_empty() {
            return Err(Status::failed_precondition("no running engine to reload"));
        }
        let opts = self
            .full_core_options(&req)
            .map_err(Status::invalid_argument)?;
        eprintln!("adminbg: Reload full-core configName={:?}", req.config_name);
        tunnel_reload_async(&opts, None).await.map_err(|e| {
            eprintln!("adminbg: Reload full-core failed: {e}");
            Status::internal(e)
        })?;
        eprintln!("adminbg: Reload full-core succeeded");
        let dp = global_core().delegated_proxy.read().clone();
        Ok(Response::new(AdminBgResponse {
            message: "OK".to_string(),
            system_proxy: dp.address,
            system_proxy_socks: dp.support_socks,
        }))
    }

    async fn restart(
        &self,
        request: Request<AdminBgStartRequest>,
    ) -> Result<Response<AdminBgResponse>, Status> {
        let req = request.into_inner();
        if req.config_content.is_empty() {
            return Err(Status::invalid_argument("missing tunnel configuration"));
        }
        let _guard = self.inner.op_lock.lock().await;
        self.start_full_core_locked(&req)
            .await
            .map(|()| {
                let dp = global_core().delegated_proxy.read().clone();
                Response::new(AdminBgResponse {
                    message: "OK".to_string(),
                    system_proxy: dp.address,
                    system_proxy_socks: dp.support_socks,
                })
            })
            .map_err(Status::internal)
    }

    async fn stop(&self, _request: Request<Empty>) -> Result<Response<AdminBgResponse>, Status> {
        let _guard = self.inner.op_lock.lock().await;
        let active = {
            let st = self.inner.state.lock();
            st.full_core || st.bridge_service.is_some()
        };
        if !active {
            return Ok(Response::new(AdminBgResponse {
                message: "Not Started".to_string(),
                ..Default::default()
            }));
        }
        self.close_running_locked()
            .await
            .map(|()| {
                Response::new(AdminBgResponse {
                    message: "OK".to_string(),
                    ..Default::default()
                })
            })
            .map_err(Status::internal)
    }

    async fn status(&self, _request: Request<Empty>) -> Result<Response<AdminBgResponse>, Status> {
        if self.inner.running.load(Ordering::Acquire) {
            let dp = global_core().delegated_proxy.read().clone();
            return Ok(Response::new(AdminBgResponse {
                message: "started".to_string(),
                system_proxy: dp.address,
                system_proxy_socks: dp.support_socks,
            }));
        }
        Ok(Response::new(AdminBgResponse {
            message: "stopped".to_string(),
            ..Default::default()
        }))
    }

    async fn exit(&self, _request: Request<Empty>) -> Result<Response<AdminBgResponse>, Status> {
        let _ = self.close_running().await;
        #[cfg(target_os = "windows")]
        if windows_scm_request_stop() {
            return Ok(Response::new(AdminBgResponse {
                message: "OK".to_string(),
                ..Default::default()
            }));
        }
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            std::process::exit(0);
        });
        Ok(Response::new(AdminBgResponse {
            message: "OK".to_string(),
            ..Default::default()
        }))
    }
}

pub fn full_core_directories() -> (PathBuf, PathBuf) {
    let base = service_data_directory().join("core");
    let work = base.join("work");
    (base, work)
}

pub fn cleanup_service_leftovers() {
    restore_router_host(None);
    let _ = restore_system_proxy("127.0.0.1:12334");
}

fn build_bridge_tunnel_json(
    req: &AdminBgStartRequest,
    server_port: u16,
    auto_redirect: bool,
) -> String {
    let mut ips = vec!["172.20.0.1/30"];
    if req.ipv6 {
        ips.push("fdfe:dcba:9876::1/126");
    }
    let iface_name = if cfg!(target_os = "macos") {
        ""
    } else {
        "HiddifyAdminBg"
    };
    let stack = match req.stack.as_str() {
        "" | "sing15" => "system",
        other => other,
    };
    let default_iface = routed_vpn_interface();
    let mut route_obj = json!({
        "auto_detect_interface": true,
        "default_interface": default_iface,
        "final": "socks-out",
        "rules": [{
            "process_name": [
                "Hiddify.exe",
                "Hiddify",
                "HiddifyCli",
                "HiddifyCli.exe",
                "HiddifyCore.exe"
            ],
            "action": "route",
            "outbound": "direct-out"
        }]
    });
    if cfg!(target_os = "linux") {
        if let Some(map) = route_obj.as_object_mut() {
            map.insert("default_mark".to_string(), json!(0x2024u32));
        }
    }
    let doc = json!({
        "log": { "level": "warn" },
        "inbounds": [{
            "type": "tun",
            "tag": "tun-in",
            "interface_name": iface_name,
            "address": ips,
            "auto_route": true,
            "strict_route": req.strict_route,
            "stack": stack,
            "auto_redirect": auto_redirect,
        }],
        "outbounds": [
            {
                "type": "socks",
                "tag": "socks-out",
                "server": "127.0.0.1",
                "server_port": server_port,
                "username": req.server_username,
                "password": req.server_password,
                "version": "5",
            },
            {
                "type": "direct",
                "tag": "direct-out",
            }
        ],
        "route": route_obj
    });
    serde_json::to_string(&doc).unwrap_or_else(|_| "{}".to_string())
}

pub struct ForegroundHandle {
    pub admin_bg: AdminBgGrpcService,
    pub cancel: CancelToken,
}

impl ForegroundHandle {
    pub fn close(&self) {
        let svc = self.admin_bg.clone();
        let mgr = global_core();
        let _ = mgr.rt.block_on(async move { svc.close_running().await });
        self.cancel.cancel();
    }
}

pub fn run_foreground_service(listen: &str, secret: &str) -> Result<ForegroundHandle, String> {
    if secret.len() < MIN_SECRET_LENGTH {
        return Err("the control secret is too short".to_string());
    }
    cleanup_service_leftovers();
    let sock_addr: SocketAddr = listen
        .parse()
        .map_err(|e| format!("invalid listen address {listen}: {e}"))?;
    let std_lis = std::net::TcpListener::bind(sock_addr)
        .map_err(|e| format!("listen on {listen}: {e}"))?;
    std_lis
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking: {e}"))?;

    let admin_bg = AdminBgGrpcService::new(Some(secret.to_string()));
    let cancel = spawn_tunnel_control_server(
        global_core(),
        std_lis,
        secret.to_string(),
        Some(admin_bg.clone()),
    );
    Ok(ForegroundHandle { admin_bg, cancel })
}

/// Runs the installed root/Administrator `admin_bgservice` (`tunnel run`) daemon on `127.0.0.1:18020`.
pub fn run_admin_bg_daemon() -> Result<(), String> {
    let data_dir = service_data_directory();
    fs::create_dir_all(&data_dir)
        .map_err(|e| format!("create {}: {e}", data_dir.display()))?;
    let _ = std::env::set_current_dir(&data_dir);
    crate::state::pin_daemon_stderr_to_file(&data_dir.join("tunnel.log"));
    raise_priority(0);

    write_running_binary_stamp(crate::state::build_id())
        .map_err(|e| format!("record tunnel binary stamp: {e}"))?;
    eprintln!(
        "adminbg: daemon starting (build_id={}, pid={})",
        crate::state::build_id(),
        std::process::id()
    );
    let secret = match load_control_secret() {
        Ok(s) => s,
        Err(_) => ensure_control_secret("").unwrap_or_default(),
    };

    cleanup_service_leftovers();
    let addr = SocketAddr::from(([127, 0, 0, 1], DEFAULT_ADMIN_BG_PORT));
    let std_lis = std::net::TcpListener::bind(addr)
        .map_err(|e| format!("listen on {addr}: {e}"))?;
    std_lis
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking: {e}"))?;

    let admin_bg = AdminBgGrpcService::new(None);
    let cancel = spawn_tunnel_control_server(
        global_core(),
        std_lis,
        secret,
        Some(admin_bg.clone()),
    );

    let mgr = global_core();
    #[cfg(target_os = "windows")]
    {
        if run_windows_scm_if_service(&admin_bg, &cancel) {
            return Ok(());
        }
    }
    mgr.rt.block_on(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut sigterm = signal(SignalKind::terminate()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    eprintln!("adminbg: received SIGINT, shutting down");
                }
                _ = async {
                    match sigterm.as_mut() {
                        Some(s) => { let _ = s.recv().await; }
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    eprintln!("adminbg: received SIGTERM, shutting down");
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
            eprintln!("adminbg: received ctrl-c, shutting down");
        }
        let _ = admin_bg.close_running().await;
        cancel.cancel();
    });
    Ok(())
}

#[cfg(target_os = "windows")]
struct WindowsScmContext {
    stop_tok: CancelToken,
    under_scm: AtomicBool,
}

#[cfg(target_os = "windows")]
static WINDOWS_SCM_CTX: OnceLock<WindowsScmContext> = OnceLock::new();

#[cfg(target_os = "windows")]
fn windows_scm_ctx() -> &'static WindowsScmContext {
    WINDOWS_SCM_CTX.get_or_init(|| WindowsScmContext {
        stop_tok: CancelToken::new(),
        under_scm: AtomicBool::new(false),
    })
}

#[cfg(target_os = "windows")]
fn windows_scm_request_stop() -> bool {
    let ctx = windows_scm_ctx();
    if ctx.under_scm.load(Ordering::Acquire) {
        ctx.stop_tok.cancel();
        true
    } else {
        false
    }
}

#[cfg(target_os = "windows")]
fn run_windows_scm_if_service(admin_bg: &AdminBgGrpcService, cancel: &CancelToken) -> bool {
    use core::ffi::c_void;
    use core::ptr;
    use std::sync::atomic::AtomicIsize;

    const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;
    const SERVICE_STOPPED: u32 = 0x0000_0001;
    const SERVICE_STOP_PENDING: u32 = 0x0000_0003;
    const SERVICE_RUNNING: u32 = 0x0000_0004;
    const SERVICE_ACCEPT_STOP: u32 = 0x0000_0001;
    const SERVICE_ACCEPT_SHUTDOWN: u32 = 0x0000_0004;
    const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;
    const SERVICE_CONTROL_INTERROGATE: u32 = 0x0000_0004;
    const SERVICE_CONTROL_SHUTDOWN: u32 = 0x0000_0005;
    const NO_ERROR: u32 = 0;
    const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;
    const ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: u32 = 1063;

    #[repr(C)]
    struct ServiceTableEntryW {
        service_name: *const u16,
        service_proc: Option<unsafe extern "system" fn(u32, *mut *mut u16)>,
    }

    #[repr(C)]
    struct ServiceStatus {
        service_type: u32,
        current_state: u32,
        controls_accepted: u32,
        win32_exit_code: u32,
        service_specific_exit_code: u32,
        check_point: u32,
        wait_hint: u32,
    }

    type LphandlerFunctionEx =
        Option<unsafe extern "system" fn(u32, u32, *mut c_void, *mut c_void) -> u32>;

    #[link(name = "advapi32")]
    extern "system" {
        fn StartServiceCtrlDispatcherW(service_start_table: *const ServiceTableEntryW) -> i32;
        fn RegisterServiceCtrlHandlerExW(
            service_name: *const u16,
            handler_proc: LphandlerFunctionEx,
            context: *mut c_void,
        ) -> isize;
        fn SetServiceStatus(status_handle: isize, service_status: *const ServiceStatus) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetLastError() -> u32;
    }

    static STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);
    static SHUTDOWN_HOOK: OnceLock<Mutex<Option<(AdminBgGrpcService, CancelToken)>>> =
        OnceLock::new();

    unsafe fn report_state(state: u32, controls: u32, wait_hint: u32) {
        let h = STATUS_HANDLE.load(Ordering::Acquire);
        if h == 0 {
            return;
        }
        let st = ServiceStatus {
            service_type: SERVICE_WIN32_OWN_PROCESS,
            current_state: state,
            controls_accepted: controls,
            win32_exit_code: 0,
            service_specific_exit_code: 0,
            check_point: 0,
            wait_hint,
        };
        let _ = unsafe { SetServiceStatus(h, &st) };
    }

    unsafe extern "system" fn scm_ctrl_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut c_void,
        _context: *mut c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                unsafe { report_state(SERVICE_STOP_PENDING, 0, 10_000) };
                windows_scm_ctx().stop_tok.cancel();
                NO_ERROR
            }
            SERVICE_CONTROL_INTERROGATE => NO_ERROR,
            _ => ERROR_CALL_NOT_IMPLEMENTED,
        }
    }

    unsafe extern "system" fn scm_service_main(_argc: u32, _argv: *mut *mut u16) {
        let empty_name: [u16; 1] = [0];
        let h = unsafe {
            RegisterServiceCtrlHandlerExW(
                empty_name.as_ptr(),
                Some(scm_ctrl_handler),
                ptr::null_mut(),
            )
        };
        if h == 0 {
            return;
        }
        STATUS_HANDLE.store(h, Ordering::Release);
        let ctx = windows_scm_ctx();
        ctx.under_scm.store(true, Ordering::Release);
        unsafe {
            report_state(
                SERVICE_RUNNING,
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
                0,
            );
        }

        let mgr = global_core();
        mgr.rt.block_on(async {
            ctx.stop_tok.cancelled().await;
            if let Some(hook_cell) = SHUTDOWN_HOOK.get() {
                let taken = hook_cell.lock().take();
                if let Some((svc, srv_cancel)) = taken {
                    let _ = svc.close_running().await;
                    srv_cancel.cancel();
                }
            }
        });

        ctx.under_scm.store(false, Ordering::Release);
        unsafe { report_state(SERVICE_STOPPED, 0, 0) };
    }

    *SHUTDOWN_HOOK
        .get_or_init(|| Mutex::new(None))
        .lock() = Some((admin_bg.clone(), cancel.clone()));

    let empty_name: [u16; 1] = [0];
    let table = [
        ServiceTableEntryW {
            service_name: empty_name.as_ptr(),
            service_proc: Some(scm_service_main),
        },
        ServiceTableEntryW {
            service_name: ptr::null(),
            service_proc: None,
        },
    ];

    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok != 0 {
        return true;
    }
    let err = unsafe { GetLastError() };
    if err == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT {
        if let Some(hook_cell) = SHUTDOWN_HOOK.get() {
            let _ = hook_cell.lock().take();
        }
        return false;
    }
    eprintln!("adminbg: StartServiceCtrlDispatcherW failed with Win32 error {err}");
    false
}
