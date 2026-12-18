use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hiddify_config_conv::builder::inbounds::{drop_auto_redirect, system_proxy_op};
use hiddify_config_conv::builder::options::{
    BuildContext, HiddifyOptions, OUTBOUND_BYPASS_TAG, OUTBOUND_DIRECT_FRAGMENT_TAG,
    OUTBOUND_DIRECT_TAG, OUTBOUND_URL_TEST_TAG,
};
use hiddify_config_conv::builder::{build_config, default_clash_api_secret};
use hiddify_config_conv::parse_profile::parse_profile;
use hiddify_diagnostics::archive::{
    ExportDiagnosticsParams, default_live_crash_files, export_diagnostics, list_crash_reports,
};
use hiddify_service_ctl::elevate::{is_admin, tun_allowed};
use hiddify_service_ctl::host_net::{
    enable_system_proxy, find_lan_ip, host_has_ipv4, host_interfaces_summary, prepare_router_host,
    restore_router_host, restore_system_proxy,
};
use libbox::{
    CommandServer, DEFAULT_APPLE_NE_MEMORY_LIMIT, PlatformInterface, SetupOptions as LibboxSetup,
    StartedService, setup as libbox_setup,
};
use parking_lot::{Mutex, RwLock};
use prost_types::Timestamp;
use sing::CancelToken;
use sing_box::Box as SingBox;
use sing_box_common::adapter::Outbound;
use sing_box_common::log::LogLevel as SbLogLevel;
use sing_box_option::Options as SingBoxOptions;
use tokio::sync::{Mutex as AsyncMutex, broadcast};
use tokio::task::JoinHandle;

use crate::app_control::AppControlRelay;
use crate::mtls::MtlsState;
use crate::outbounds::{
    OUTBOUND_SELECT_TAG, build_outbound_group_list_with_options, collect_chain_leaf_hops,
    current_outbound_display, find_chain_hop, proxy_use_key, resolve_active_outbound,
};
use crate::proto::hcommon::{Response as HResponse, ResponseCode};
use crate::proto::hcore::{
    ChangeHiddifySettingsRequest, CoreInfoResponse, CoreStates, CrashReport, CrashReportList,
    ExportDiagnosticsRequest, ExportDiagnosticsResponse, LogLevel, LogMessage, LogType,
    MessageType, OutboundGroupList, ParseRequest, ParseResponse, Protection, SelectOutboundRequest,
    SetupMode, SetupRequest, SpeedTestRequest, StartRequest, SystemInfo, UrlTestRequest,
};
use crate::settings::{SettingValue, get_bool_setting, get_string_setting, put_settings};
use crate::speedtest::{SpeedDirection, SpeedTestManager};
use crate::used::UsedMarksManager;

pub type CoreStoppedCallback = Arc<dyn Fn(i32, String) + Send + Sync + 'static>;

#[derive(Debug, Clone, Default)]
pub struct DelegatedProxyInfo {
    pub address: String,
    pub support_socks: bool,
}

pub struct CorePaths {
    pub base_path: PathBuf,
    pub working_dir: PathBuf,
    pub temp_dir: PathBuf,
    pub setup_mode: SetupMode,
    pub debug: bool,
}

impl Default for CorePaths {
    fn default() -> Self {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        Self {
            base_path: cwd.clone(),
            working_dir: cwd.clone(),
            temp_dir: cwd,
            setup_mode: SetupMode::Old,
            debug: false,
        }
    }
}

pub struct CoreManager {
    pub rt: tokio::runtime::Runtime,
    pub mtls: MtlsState,
    pub paths: RwLock<CorePaths>,
    pub hiddify_options: RwLock<HiddifyOptions>,
    pub log_level: AtomicI32,
    pub setup_debug: AtomicBool,
    pub log_level_gen: AtomicU64,
    pub log_level_timer: Mutex<Option<JoinHandle<()>>>,
    pub core_state: AtomicI32,
    pub last_core_info: RwLock<CoreInfoResponse>,
    pub core_info_tx: broadcast::Sender<CoreInfoResponse>,
    pub log_tx: broadcast::Sender<(u64, LogMessage)>,
    pub log_ring: Mutex<Vec<(u64, LogMessage)>>,
    pub log_seq: AtomicU64,
    pub log_streamed_seq: AtomicU64,
    pub speed_mgr: Arc<SpeedTestManager>,
    pub used_marks: Arc<UsedMarksManager>,
    pub app_control: Arc<AppControlRelay>,
    pub device_pause_lock: Mutex<()>,
    pub protected_run: AtomicBool,
    pub started_service: RwLock<Option<Arc<StartedService>>>,
    pub command_server: Mutex<Option<(Arc<CommandServer>, JoinHandle<()>)>>,
    pub platform_interface: RwLock<Option<Arc<dyn PlatformInterface>>>,
    pub stopped_listener: RwLock<Option<CoreStoppedCallback>>,
    pub current_profile_name: RwLock<String>,
    pub delegated_proxy: RwLock<DelegatedProxyInfo>,
    pub system_proxy_applied: AtomicBool,
    pub last_system_proxy_addr: RwLock<String>,
    pub router_mode_active: AtomicBool,
    pub router_saved_sysctl: Mutex<Option<BTreeMap<String, String>>>,
    pub device_memory_limit: AtomicI64,
    pub device_low_memory: AtomicBool,
    pub memory_limit_enabled: AtomicBool,
    pub app_version: RwLock<String>,
    pub app_marketing_version: RwLock<String>,
    pub op_lock: AsyncMutex<()>,
    pub start_cancel: Mutex<CancelToken>,
    pub run_cancel: Mutex<CancelToken>,
    pub grpc_servers: Mutex<HashMap<i32, CancelToken>>,
    pub grpc_addresses: Mutex<HashMap<i32, String>>,
}

static GLOBAL_CORE: OnceLock<Arc<CoreManager>> = OnceLock::new();

pub fn global_core() -> &'static Arc<CoreManager> {
    GLOBAL_CORE.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut rt_builder = tokio::runtime::Builder::new_multi_thread();
        rt_builder.enable_all().thread_name("hiddify-core-rt");
        if cfg!(target_os = "ios") {
            rt_builder.worker_threads(2).thread_stack_size(1024 * 1024);
        } else {
            rt_builder.thread_stack_size(8 * 1024 * 1024);
        }
        let rt = rt_builder
            .build()
            .expect("initialize hiddify-core tokio runtime");
        let (core_info_tx, _) = broadcast::channel(128);
        let (log_tx, _) = broadcast::channel(1024);
        let default_hopt = HiddifyOptions::default_hiddify_options();
        let initial_log_level = core_log_level(&default_hopt.log_level) as i32;
        let mgr = Arc::new(CoreManager {
            rt,
            mtls: MtlsState::new(),
            paths: RwLock::new(CorePaths::default()),
            hiddify_options: RwLock::new(default_hopt),
            log_level: AtomicI32::new(initial_log_level),
            setup_debug: AtomicBool::new(false),
            log_level_gen: AtomicU64::new(0),
            log_level_timer: Mutex::new(None),
            core_state: AtomicI32::new(CoreStates::Stopped as i32),
            last_core_info: RwLock::new(CoreInfoResponse {
                core_state: CoreStates::Stopped as i32,
                message_type: MessageType::Empty as i32,
                message: String::new(),
            }),
            core_info_tx,
            log_tx,
            log_ring: Mutex::new(Vec::with_capacity(512)),
            log_seq: AtomicU64::new(0),
            log_streamed_seq: AtomicU64::new(0),
            speed_mgr: SpeedTestManager::new(),
            used_marks: UsedMarksManager::new(),
            app_control: AppControlRelay::new(),
            device_pause_lock: Mutex::new(()),
            protected_run: AtomicBool::new(false),
            started_service: RwLock::new(None),
            command_server: Mutex::new(None),
            platform_interface: RwLock::new(None),
            stopped_listener: RwLock::new(None),
            current_profile_name: RwLock::new(String::new()),
            delegated_proxy: RwLock::new(DelegatedProxyInfo::default()),
            system_proxy_applied: AtomicBool::new(false),
            last_system_proxy_addr: RwLock::new("127.0.0.1:12334".to_string()),
            router_mode_active: AtomicBool::new(false),
            router_saved_sysctl: Mutex::new(None),
            device_memory_limit: AtomicI64::new(0),
            device_low_memory: AtomicBool::new(false),
            memory_limit_enabled: AtomicBool::new(cfg!(target_os = "ios")),
            app_version: RwLock::new(String::new()),
            app_marketing_version: RwLock::new(String::new()),
            op_lock: AsyncMutex::new(()),
            start_cancel: Mutex::new(CancelToken::new()),
            run_cancel: Mutex::new(CancelToken::new()),
            grpc_servers: Mutex::new(HashMap::new()),
            grpc_addresses: Mutex::new(HashMap::new()),
        });

        if std::env::var_os("RUST_TEST_THREADS").is_none() {
            let prev_hook = std::panic::take_hook();
            let hook_mgr = Arc::downgrade(&mgr);
            std::panic::set_hook(Box::new(move |info| {
                let msg = format!("PANIC: {info}");
                eprintln!("{msg}");
                if let Some(m) = hook_mgr.upgrade() {
                    let wd = m.paths.read().working_dir.clone();
                    if !wd.as_os_str().is_empty() {
                        let _ = fs::write(wd.join("data").join("panic.log"), format!("{msg}\n"));
                    }
                    m.emit_log(LogLevel::Fatal, LogType::Core, msg);
                }
                prev_hook(info);
            }));
        }

        mgr
    })
}

pub fn build_id() -> &'static str {
    env!("HIDDIFY_EMBED_BUILD_ID")
}

pub fn core_commit() -> &'static str {
    env!("HIDDIFY_EMBED_COMMIT")
}

pub fn core_version() -> &'static str {
    env!("HIDDIFY_EMBED_VERSION")
}

/// Maps `HiddifyOptions.log_level` string to `LogLevel` (`v2/hcore/log_level_until.go:coreLogLevel` parity).
/// The core has no separate `panic` level; `fatal` is the nearest.
pub fn core_log_level(name: &str) -> LogLevel {
    match name.trim().to_ascii_lowercase().as_str() {
        "trace" => LogLevel::Trace,
        "debug" => LogLevel::Debug,
        "info" => LogLevel::Info,
        "warn" | "warning" => LogLevel::Warning,
        "error" => LogLevel::Error,
        "fatal" | "panic" => LogLevel::Fatal,
        _ => LogLevel::Info,
    }
}

fn parse_rfc3339_system_time(raw: &str) -> Result<SystemTime, String> {
    let ts = Timestamp::from_str(raw.trim()).map_err(|e| e.to_string())?;
    if ts.seconds >= 0 {
        let nanos = ts.nanos.max(0) as u32;
        UNIX_EPOCH
            .checked_add(Duration::new(ts.seconds as u64, nanos))
            .ok_or_else(|| "timestamp overflow".to_string())
    } else {
        let abs_secs = (-ts.seconds) as u64;
        let nanos = ts.nanos.max(0) as u32;
        let sub = if nanos > 0 {
            Duration::new(abs_secs - 1, 1_000_000_000 - nanos)
        } else {
            Duration::from_secs(abs_secs)
        };
        UNIX_EPOCH
            .checked_sub(sub)
            .ok_or_else(|| "timestamp underflow".to_string())
    }
}

impl CoreManager {
    pub fn current_log_level(&self) -> LogLevel {
        LogLevel::try_from(self.log_level.load(Ordering::Acquire)).unwrap_or(LogLevel::Info)
    }

    pub fn apply_log_level(&self, name: &str) {
        let level = core_log_level(name);
        self.log_level.store(level as i32, Ordering::Release);
        {
            let mut paths = self.paths.write();
            paths.debug = self.setup_debug.load(Ordering::Acquire)
                || (level as i32) <= (LogLevel::Debug as i32);
        }
        if let Some(box_inst) = self.box_instance() {
            if !name.is_empty() {
                let _ = box_inst.log_factory().set_level_str(name);
            }
        }
    }

    pub fn current_state(&self) -> CoreStates {
        CoreStates::try_from(self.core_state.load(Ordering::Acquire))
            .unwrap_or(CoreStates::Stopped)
    }

    pub fn set_core_status(
        &self,
        state: CoreStates,
        msg_type: MessageType,
        message: impl Into<String>,
    ) -> CoreInfoResponse {
        let msg = message.into();
        self.core_state.store(state as i32, Ordering::Release);
        let resp = CoreInfoResponse {
            core_state: state as i32,
            message_type: msg_type as i32,
            message: msg,
        };
        *self.last_core_info.write() = resp.clone();
        let _ = self.core_info_tx.send(resp.clone());
        resp
    }

    pub fn emit_log(&self, level: LogLevel, log_type: LogType, message: impl Into<String>) {
        if (level as i32) < self.log_level.load(Ordering::Acquire) {
            return;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let entry = LogMessage {
            level: level as i32,
            r#type: log_type as i32,
            message: message.into(),
            time: Some(Timestamp {
                seconds: now.as_secs() as i64,
                nanos: now.subsec_nanos() as i32,
            }),
        };
        let seq = self.log_seq.fetch_add(1, Ordering::AcqRel) + 1;
        {
            let mut ring = self.log_ring.lock();
            if ring.len() >= 512 {
                ring.remove(0);
            }
            ring.push((seq, entry.clone()));
        }
        let _ = self.log_tx.send((seq, entry));
    }

    pub fn set_device_memory(&self, memory_limit: i64, low_memory: bool) {
        self.device_memory_limit
            .store(memory_limit, Ordering::Release);
        self.device_low_memory.store(low_memory, Ordering::Release);
    }

    pub fn set_app_version(&self, version: String, marketing_version: String) {
        *self.app_version.write() = version;
        *self.app_marketing_version.write() = marketing_version;
    }

    pub fn cancel_start(&self) {
        self.start_cancel.lock().cancel();
    }

    pub fn set_memory_limit_enabled(&self, enabled: bool) {
        self.memory_limit_enabled.store(enabled, Ordering::Release);
    }

    pub fn set_stopped_listener(&self, listener: Option<CoreStoppedCallback>) {
        *self.stopped_listener.write() = listener;
    }

    fn notify_unexpected_stop(&self, msg_type: MessageType, reason: &str) {
        if let Some(cb) = self.stopped_listener.read().clone() {
            let text = reason.to_string();
            let code = msg_type as i32;
            std::thread::spawn(move || cb(code, text));
        }
    }

    pub fn box_instance(&self) -> Option<Arc<SingBox>> {
        self.started_service
            .read()
            .as_ref()
            .and_then(|ss| ss.instance())
            .map(|di| Arc::clone(di.box_instance()))
    }

    pub fn setup(
        self: &Arc<Self>,
        params: &SetupRequest,
        platform: Option<Arc<dyn PlatformInterface>>,
    ) -> Result<(), String> {
        let mode = SetupMode::try_from(params.mode).unwrap_or(SetupMode::Old);
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let base_path = if params.base_path.is_empty() {
            cwd.clone()
        } else {
            PathBuf::from(&params.base_path)
        };
        let working_dir = if params.working_dir.is_empty() {
            base_path.clone()
        } else {
            PathBuf::from(&params.working_dir)
        };
        let temp_dir = if params.temp_dir.is_empty() {
            working_dir.join("temp")
        } else {
            PathBuf::from(&params.temp_dir)
        };

        fs::create_dir_all(&base_path).map_err(|e| format!("create base_path: {e}"))?;
        fs::create_dir_all(working_dir.join("data"))
            .map_err(|e| format!("create working_dir/data: {e}"))?;
        fs::create_dir_all(&temp_dir).map_err(|e| format!("create temp_dir: {e}"))?;

        let oom_limit = {
            let dev = self.device_memory_limit.load(Ordering::Acquire);
            if dev > 0 {
                dev
            } else if cfg!(target_os = "ios") {
                DEFAULT_APPLE_NE_MEMORY_LIMIT
            } else {
                0
            }
        };

        libbox_setup(&LibboxSetup {
            base_path: base_path.to_string_lossy().into_owned(),
            working_path: working_dir.to_string_lossy().into_owned(),
            temp_path: temp_dir.to_string_lossy().into_owned(),
            fix_android_stack: params.fix_android_stack,
            log_max_lines: 200,
            debug: params.debug,
            oom_killer_enabled: oom_limit > 0,
            oom_memory_limit: oom_limit,
            ..Default::default()
        })
        .map_err(|e| format!("libbox setup: {e}"))?;

        redirect_stderr_to_file(&working_dir.join("data").join(format!(
            "stderr{}.log",
            setup_mode_name(mode)
        )));

        if let Some(p) = platform {
            *self.platform_interface.write() = Some(p);
        }
        self.setup_debug.store(params.debug, Ordering::Release);
        {
            let mut paths = self.paths.write();
            paths.base_path = base_path.clone();
            paths.working_dir = working_dir.clone();
            paths.temp_dir = temp_dir;
            paths.setup_mode = mode;
            paths.debug = params.debug
                || (self.log_level.load(Ordering::Acquire) <= LogLevel::Debug as i32);
        }
        self.speed_mgr.set_working_dir(&working_dir);
        self.used_marks.set_working_dir(&working_dir);
        let _ = std::env::set_current_dir(&working_dir);

        // Clean leftover system proxy from a previous crashed run (desktop modes)
        if !cfg!(target_os = "ios") && !cfg!(target_os = "android") && mode != SetupMode::Old {
            self.cleanup_leftover_system_proxy(&working_dir);
        }

        // Start gRPC server when `mode != OLD`
        if mode != SetupMode::Old && !params.listen.is_empty() {
            let is_mtls = matches!(mode, SetupMode::GrpcNormal | SetupMode::GrpcBackground);
            if is_mtls {
                let _ = self.mtls.ensure_server_certificate(&working_dir)?;
                let _ = self.mtls.trust_stored_client_certificate(&base_path);
            }
            crate::grpc_server::start_grpc_server_by_mode(self, &params.listen, mode)?;
        }

        // Load saved HiddifySettingsJson if present
        let saved_json = get_string_setting(&working_dir, "HiddifySettingsJson").unwrap_or_default();
        let _ = self.change_hiddify_settings(
            &ChangeHiddifySettingsRequest {
                hiddify_settings_json: saved_json,
            },
            false,
        );

        Ok(())
    }

    pub fn change_hiddify_settings(
        self: &Arc<Self>,
        req: &ChangeHiddifySettingsRequest,
        persist: bool,
    ) -> Result<CoreInfoResponse, String> {
        if let Some(prev_timer) = self.log_level_timer.lock().take() {
            prev_timer.abort();
        }
        let gen = self.log_level_gen.fetch_add(1, Ordering::AcqRel) + 1;

        if req.hiddify_settings_json.trim().is_empty() {
            let defaults = HiddifyOptions::default_hiddify_options();
            self.apply_log_level(&defaults.log_level);
            *self.hiddify_options.write() = defaults;
            // Upstream Go `v2/hcore/buildconfighelper.go` returns `&CoreInfoResponse{}`
            // (`MessageType::Empty`); returning `last_core_info` would replay a stale
            // `START_SERVICE` / `ERROR_BUILDING_CONFIG` failure on every subsequent
            // `ChangeHiddifySettings` call and block recovery.
            return Ok(CoreInfoResponse::default());
        }
        if persist {
            let wd = self.paths.read().working_dir.clone();
            let _ = put_settings(
                &wd,
                &[(
                    "HiddifySettingsJson",
                    SettingValue::String(req.hiddify_settings_json.clone()),
                )],
            );
        }
        let mut parsed = HiddifyOptions::from_json_with_defaults(&req.hiddify_settings_json)?;
        self.apply_log_level(&parsed.log_level);

        if !parsed.log_level_until.is_empty() && !parsed.log_level_after.is_empty() {
            let now = SystemTime::now();
            match parse_rfc3339_system_time(&parsed.log_level_until) {
                Err(err) => {
                    self.emit_log(
                        LogLevel::Warning,
                        LogType::Core,
                        format!(
                            "log level end {} unreadable, ending it now: {err}",
                            parsed.log_level_until
                        ),
                    );
                    let after = std::mem::take(&mut parsed.log_level_after);
                    parsed.log_level_until.clear();
                    parsed.log_level = after;
                    self.apply_log_level(&parsed.log_level);
                }
                Ok(until) => match until.duration_since(now) {
                    Err(_) => {
                        let prev = parsed.log_level.clone();
                        let after = std::mem::take(&mut parsed.log_level_after);
                        parsed.log_level_until.clear();
                        self.emit_log(
                            LogLevel::Info,
                            LogType::Core,
                            format!("log level {prev} ended, back to {after}"),
                        );
                        parsed.log_level = after;
                        self.apply_log_level(&parsed.log_level);
                    }
                    Ok(wait) => {
                        let until_str = parsed.log_level_until.clone();
                        let cur_lvl = parsed.log_level.clone();
                        let after = parsed.log_level_after.clone();
                        self.emit_log(
                            LogLevel::Info,
                            LogType::Core,
                            format!("log level {cur_lvl} until {until_str}, then {after}"),
                        );
                        let mgr = Arc::clone(self);
                        let handle = self.rt.spawn(async move {
                            tokio::time::sleep(wait).await;
                            if mgr.log_level_gen.load(Ordering::Acquire) != gen {
                                return;
                            }
                            let prev = {
                                let mut hopt = mgr.hiddify_options.write();
                                let p = hopt.log_level.clone();
                                hopt.log_level = after.clone();
                                hopt.log_level_until.clear();
                                hopt.log_level_after.clear();
                                p
                            };
                            mgr.emit_log(
                                LogLevel::Info,
                                LogType::Core,
                                format!("log level {prev} ended, back to {after}"),
                            );
                            mgr.apply_log_level(&after);
                        });
                        *self.log_level_timer.lock() = Some(handle);
                    }
                },
            }
        }

        *self.hiddify_options.write() = parsed;
        Ok(CoreInfoResponse::default())
    }

    pub async fn parse_config(&self, req: &ParseRequest) -> Result<ParseResponse, String> {
        let mut raw_bytes = if !req.content.is_empty() {
            req.content.as_bytes().to_vec()
        } else {
            let src_path = if !req.temp_path.is_empty() {
                &req.temp_path
            } else {
                &req.config_path
            };
            fs::read(src_path).map_err(|e| format!("read profile {src_path}: {e}"))?
        };

        // Unwrap encodify-disguised payloads before decrypting/parsing.
        if let Ok(text) = std::str::from_utf8(&raw_bytes) {
            let secrets = if req.password.is_empty() {
                Vec::new()
            } else {
                vec![req.password.clone()]
            };
            let decoded = crate::protect::handle_encodify_decode(
                &crate::proto::hcore::EncodifyDecodeRequest {
                    text: text.to_string(),
                    secrets,
                },
            );
            if decoded.status == crate::proto::hcore::EncodifyStatus::EncodifyDecoded as i32
                && !decoded.content.is_empty()
            {
                raw_bytes = decoded.content;
            } else if decoded.status
                == crate::proto::hcore::EncodifyStatus::EncodifyNeedPassword as i32
            {
                return Ok(ParseResponse {
                    response_code: ResponseCode::Failed as i32,
                    content: String::new(),
                    message: "password required to decode disguised config".to_string(),
                    protection: crate::proto::hcore::Protection::None as i32,
                    has_password: true,
                    need_password: true,
                });
            }
        }

        let (plain_bytes, protection, has_password) =
            match crate::protect::open_protected_config(&raw_bytes, &req.password, req.unlock) {
                Ok(v) => v,
                Err((msg, need_password)) => {
                    return Ok(ParseResponse {
                        response_code: ResponseCode::Failed as i32,
                        content: String::new(),
                        message: msg,
                        protection: crate::proto::hcore::Protection::None as i32,
                        has_password: need_password,
                        need_password,
                    });
                }
            };

        let hopt = self.hiddify_options.read().clone();
        let parsed_json = parse_and_validate_profile(&plain_bytes, &hopt).await?;

        let is_full_protected = protection == crate::proto::hcore::Protection::Full && !req.unlock;
        let is_fields_protected =
            protection == crate::proto::hcore::Protection::Fields && !req.unlock;
        if !req.config_path.is_empty() {
            if let Some(parent) = Path::new(&req.config_path).parent() {
                let _ = fs::create_dir_all(parent);
            }
            let bytes_to_store = if is_full_protected || is_fields_protected {
                raw_bytes.as_slice()
            } else {
                parsed_json.as_bytes()
            };
            fs::write(&req.config_path, bytes_to_store)
                .map_err(|e| format!("write parsed profile {}: {e}", req.config_path))?;
        }

        Ok(ParseResponse {
            response_code: ResponseCode::Ok as i32,
            content: if is_full_protected {
                String::new()
            } else if is_fields_protected {
                String::from_utf8_lossy(&raw_bytes).into_owned()
            } else {
                parsed_json
            },
            message: String::new(),
            protection: protection as i32,
            has_password,
            need_password: false,
        })
    }

    /// Queues an asynchronous start and returns `STARTING` immediately (`Core.Start` gRPC semantics).
    pub fn queue_start_background(self: &Arc<Self>, req: StartRequest) -> CoreInfoResponse {
        let st = self.current_state();
        if matches!(
            st,
            CoreStates::Starting | CoreStates::Waiting | CoreStates::Started | CoreStates::NoAvailableProxies
        ) {
            return CoreInfoResponse {
                core_state: st as i32,
                message_type: MessageType::AlreadyStarted as i32,
                message: "instance already started".to_string(),
            };
        }
        if st != CoreStates::Stopped {
            return CoreInfoResponse {
                core_state: st as i32,
                message_type: MessageType::InstanceNotStopped as i32,
                message: "the core can be started only once it is stopped".to_string(),
            };
        }
        let resp = self.set_core_status(CoreStates::Starting, MessageType::Empty, "");
        let cancel = CancelToken::new();
        *self.start_cancel.lock() = cancel.clone();
        let mgr = Arc::clone(self);
        self.rt.spawn(async move {
            let _guard = mgr.op_lock.lock().await;
            if cancel.is_cancelled() {
                if mgr.current_state() == CoreStates::Starting {
                    mgr.set_core_status(
                        CoreStates::Stopped,
                        MessageType::InstanceNotStarted,
                        "start cancelled",
                    );
                }
                return;
            }
            let _ = mgr.start_service_locked(&req, &cancel).await;
        });
        resp
    }

    /// Starts synchronously (waiting for the operation lock) and returns final outcome (`WAITING` / error).
    pub async fn start_service_wait(
        self: &Arc<Self>,
        req: &StartRequest,
    ) -> Result<CoreInfoResponse, String> {
        let cancel = CancelToken::new();
        *self.start_cancel.lock() = cancel.clone();
        let _guard = self.op_lock.lock().await;
        if cancel.is_cancelled() {
            return Err("start cancelled".to_string());
        }
        self.start_service_locked(req, &cancel).await
    }

    async fn start_service_locked(
        self: &Arc<Self>,
        raw_req: &StartRequest,
        cancel: &CancelToken,
    ) -> Result<CoreInfoResponse, String> {
        let cur = self.current_state();
        if !matches!(cur, CoreStates::Stopped | CoreStates::Starting) {
            return Ok(CoreInfoResponse {
                core_state: cur as i32,
                message_type: MessageType::AlreadyStarted as i32,
                message: "instance already started".to_string(),
            });
        }
        self.set_core_status(CoreStates::Starting, MessageType::Empty, "");

        let req = match self.load_or_resolve_start_request(raw_req) {
            Ok(r) => r,
            Err(e) => {
                self.set_core_status(
                    CoreStates::Stopped,
                    MessageType::ErrorBuildingConfig,
                    &e,
                );
                self.notify_unexpected_stop(MessageType::ErrorBuildingConfig, &e);
                return Err(e);
            }
        };

        let (mut built_json, delegated_proxy, local_proxy, protected) =
            match self.build_running_config_json(&req).await {
                Ok(v) => v,
                Err(e) => {
                    let r = self.set_core_status(
                        CoreStates::Stopped,
                        MessageType::ErrorBuildingConfig,
                        &e,
                    );
                    self.notify_unexpected_stop(MessageType::ErrorBuildingConfig, &e);
                    let _ = r;
                    return Err(e);
                }
            };

        if cancel.is_cancelled() {
            let r = self.set_core_status(
                CoreStates::Stopped,
                MessageType::InstanceNotStarted,
                "start cancelled",
            );
            return Ok(r);
        }

        self.save_last_start_request(&req);
        let wd = self.paths.read().working_dir.clone();
        let base_path = self.paths.read().base_path.clone();
        let _ = fs::write(wd.join("data").join("current-config.json"), built_json.as_bytes());

        if req.delay_start {
            tokio::select! {
                _ = cancel.cancelled() => {
                    return Ok(self.set_core_status(CoreStates::Stopped, MessageType::InstanceNotStarted, "start cancelled"));
                }
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
        }

        let hopt = self.hiddify_options.read().clone();
        let router_mode = hopt.router_mode;
        if router_mode {
            let prep = prepare_router_host();
            *self.router_saved_sysctl.lock() = Some(prep.saved);
            self.router_mode_active.store(true, Ordering::Release);
        }

        let mem_limit_on = cfg!(target_os = "ios")
            || (!req.disable_memory_limit && self.memory_limit_enabled.load(Ordering::Acquire));
        let oom_limit = if mem_limit_on {
            let dev = self.device_memory_limit.load(Ordering::Acquire);
            if dev > 0 {
                dev as u64
            } else if cfg!(target_os = "ios") {
                DEFAULT_APPLE_NE_MEMORY_LIMIT as u64
            } else {
                0
            }
        } else {
            0
        };

        let plat = self.platform_interface.read().clone();
        let ss = StartedService::new(plat, oom_limit > 0, oom_limit);
        let ss_cancel = Arc::clone(&ss);
        let cancel_watch = cancel.clone();
        let interrupt_guard = tokio::spawn(async move {
            cancel_watch.cancelled().await;
            ss_cancel.interrupt_start();
        });
        let mut start_res = ss.start_or_reload_service(&built_json, None).await;

        // Graceful fallback without `auto_redirect` if Linux nftables/iptables is unavailable
        if let Err(ref err_msg) = start_res {
            if !cancel.is_cancelled()
                && !router_mode
                && (err_msg.contains("auto_redirect")
                    || err_msg.contains("nft")
                    || err_msg.contains("iptables"))
            {
                if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&built_json) {
                    drop_auto_redirect(&mut val);
                    if let Ok(re_json) = serde_json::to_string_pretty(&val) {
                        built_json = re_json;
                        let _ = fs::write(
                            wd.join("data").join("current-config.json"),
                            built_json.as_bytes(),
                        );
                        start_res = ss.start_or_reload_service(&built_json, None).await;
                    }
                }
            }
        }
        interrupt_guard.abort();

        if let Err(err_msg) = start_res {
            if router_mode {
                let saved = self.router_saved_sysctl.lock().take();
                restore_router_host(saved);
                self.router_mode_active.store(false, Ordering::Release);
            }
            eprintln!("hiddify-core: start service failed: {err_msg}");
            self.emit_log(
                LogLevel::Error,
                LogType::Core,
                format!("start service failed: {err_msg}"),
            );
            self.set_core_status(CoreStates::Stopped, MessageType::StartService, &err_msg);
            self.notify_unexpected_stop(MessageType::StartService, &err_msg);
            return Err(err_msg);
        }

        if cancel.is_cancelled() {
            let _ = ss.close_service().await;
            if router_mode {
                let saved = self.router_saved_sysctl.lock().take();
                restore_router_host(saved);
                self.router_mode_active.store(false, Ordering::Release);
            }
            return Ok(self.set_core_status(
                CoreStates::Stopped,
                MessageType::InstanceNotStarted,
                "start cancelled",
            ));
        }

        if !local_proxy.address.is_empty() {
            if let Err(err_msg) = self.apply_local_system_proxy(&wd, &local_proxy, !hopt.enable_tun)
            {
                let _ = ss.close_service().await;
                if router_mode {
                    let saved = self.router_saved_sysctl.lock().take();
                    restore_router_host(saved);
                    self.router_mode_active.store(false, Ordering::Release);
                }
                self.emit_log(
                    LogLevel::Error,
                    LogType::Core,
                    format!("set system proxy failed: {err_msg}"),
                );
                self.set_core_status(CoreStates::Stopped, MessageType::StartService, &err_msg);
                self.notify_unexpected_stop(MessageType::StartService, &err_msg);
                return Err(err_msg);
            }
        } else {
            self.clear_local_system_proxy(&wd);
        }

        *self.delegated_proxy.write() = delegated_proxy;
        self.protected_run.store(protected, Ordering::Release);
        *self.started_service.write() = Some(Arc::clone(&ss));

        // Start Unix/TCP CommandServer so `LibboxNewStandaloneCommandClient` (iOS Runner) works
        self.start_command_server(&base_path, Arc::clone(&ss));

        // Publish `WAITING` BEFORE starting connectivity watcher (`v2/hcore/start.go:327-332` parity)
        let resp = self.set_core_status(CoreStates::Waiting, MessageType::Empty, "");

        // Wire SingBox log stream into `CoreManager::log_tx` + spawn connectivity watcher
        let run_cancel = CancelToken::new();
        *self.run_cancel.lock() = run_cancel.clone();
        if let Some(inst) = ss.instance() {
            self.spawn_box_log_forwarder(Arc::clone(inst.box_instance()), run_cancel.clone());
            self.spawn_connectivity_watcher(Arc::clone(inst.box_instance()), run_cancel);
        }

        self.emit_log(
            LogLevel::Info,
            LogType::Core,
            "core is up (WAITING for connectivity probe)",
        );
        Ok(resp)
    }

    pub fn queue_stop_background(self: &Arc<Self>) -> CoreInfoResponse {
        self.start_cancel.lock().cancel();
        let cur = self.current_state();
        if cur == CoreStates::Stopped {
            return CoreInfoResponse {
                core_state: CoreStates::Stopped as i32,
                message_type: MessageType::Empty as i32,
                message: String::new(),
            };
        }
        let resp = self.set_core_status(CoreStates::Stopping, MessageType::Empty, "");
        let mgr = Arc::clone(self);
        self.rt.spawn(async move {
            let _guard = mgr.op_lock.lock().await;
            let _ = mgr.stop_service_locked().await;
        });
        resp
    }

    pub async fn stop_service_wait(self: &Arc<Self>) -> Result<CoreInfoResponse, String> {
        self.start_cancel.lock().cancel();
        let _guard = self.op_lock.lock().await;
        self.stop_service_locked().await
    }

    async fn stop_service_locked(&self) -> Result<CoreInfoResponse, String> {
        self.run_cancel.lock().cancel();
        self.stop_command_server().await;
        let taken = self.started_service.write().take();
        if let Some(ss) = taken {
            let _ = ss.close_service().await;
        }
        if self.router_mode_active.swap(false, Ordering::AcqRel) {
            let saved = self.router_saved_sysctl.lock().take();
            restore_router_host(saved);
        }
        let wd = self.paths.read().working_dir.clone();
        self.clear_local_system_proxy(&wd);
        *self.delegated_proxy.write() = DelegatedProxyInfo::default();
        self.protected_run.store(false, Ordering::Release);
        self.speed_mgr.mark_cached_on_stop();
        Ok(self.set_core_status(CoreStates::Stopped, MessageType::Empty, ""))
    }

    pub fn queue_restart_background(self: &Arc<Self>, req: StartRequest) -> CoreInfoResponse {
        self.start_cancel.lock().cancel();
        let resp = self.set_core_status(CoreStates::Stopping, MessageType::Empty, "");
        let cancel = CancelToken::new();
        *self.start_cancel.lock() = cancel.clone();
        let mgr = Arc::clone(self);
        self.rt.spawn(async move {
            let _guard = mgr.op_lock.lock().await;
            let _ = mgr.stop_service_locked().await;
            if !cancel.is_cancelled() {
                let _ = mgr.start_service_locked(&req, &cancel).await;
            }
        });
        resp
    }

    pub async fn hot_reload(
        self: &Arc<Self>,
        req: &StartRequest,
    ) -> Result<CoreInfoResponse, String> {
        let cur = self.current_state();
        if cur == CoreStates::Stopped {
            return Ok(self.queue_start_background(req.clone()));
        }
        let _guard = self.op_lock.lock().await;
        let Some(ss) = self.started_service.read().clone() else {
            return Ok(CoreInfoResponse {
                core_state: CoreStates::Stopped as i32,
                message_type: MessageType::InstanceNotStarted as i32,
                message: "core is not running".to_string(),
            });
        };

        let resolved = self.load_or_resolve_start_request(req)?;
        let (built_json, delegated_proxy, local_proxy, protected) =
            self.build_running_config_json(&resolved).await?;
        let new_opts = SingBoxOptions::from_jsonc_str(&built_json)
            .map_err(|e| format!("decode hot-reload options: {e}"))?;

        if ss.is_tun_changed(&new_opts).await.unwrap_or(true) {
            return Ok(CoreInfoResponse {
                core_state: self.current_state() as i32,
                message_type: MessageType::HotReloadFailed as i32,
                message: "TUN configuration changed; full restart required".to_string(),
            });
        }

        let prev_state = self.current_state();
        self.set_core_status(CoreStates::HotReloading, MessageType::Empty, "");
        match ss.hot_reload(&new_opts).await {
            Ok(_) => {
                self.save_last_start_request(&resolved);
                let wd = self.paths.read().working_dir.clone();
                let _ = fs::write(
                    wd.join("data").join("current-config.json"),
                    built_json.as_bytes(),
                );
                if local_proxy.address.is_empty() {
                    self.clear_local_system_proxy(&wd);
                } else {
                    let _ = self.apply_local_system_proxy(&wd, &local_proxy, false);
                }
                *self.delegated_proxy.write() = delegated_proxy;
                self.protected_run.store(protected, Ordering::Release);
                let run_cancel = self.run_cancel.lock().clone();
                let restored = if let Some(inst) = ss.instance() {
                    let b = Arc::clone(inst.box_instance());
                    self.spawn_probe_leaves_and_chain_hop(Arc::clone(&b), run_cancel);
                    Self::decide_connectivity_state(&b)
                } else if matches!(
                    prev_state,
                    CoreStates::Started | CoreStates::Waiting | CoreStates::NoAvailableProxies
                ) {
                    prev_state
                } else {
                    CoreStates::Started
                };
                Ok(self.set_core_status(restored, MessageType::Empty, ""))
            }
            Err(err) => {
                self.set_core_status(prev_state, MessageType::Empty, "");
                Ok(CoreInfoResponse {
                    core_state: prev_state as i32,
                    message_type: MessageType::HotReloadFailed as i32,
                    message: err,
                })
            }
        }
    }

    fn start_command_server(&self, base_path: &Path, ss: Arc<StartedService>) {
        if let Some((prev_srv, prev_handle)) = self.command_server.lock().take() {
            prev_handle.abort();
            self.rt.spawn(async move {
                prev_srv.close().await;
            });
        }
        let srv = CommandServer::new(ss, base_path, 0, String::new());
        let srv_clone = Arc::clone(&srv);
        let handle = self.rt.spawn(async move {
            let _ = srv_clone.start().await;
        });
        *self.command_server.lock() = Some((srv, handle));
    }

    async fn stop_command_server(&self) {
        let taken = self.command_server.lock().take();
        if let Some((srv, handle)) = taken {
            handle.abort();
            srv.close().await;
        }
    }

    fn spawn_box_log_forwarder(self: &Arc<Self>, box_inst: Arc<SingBox>, cancel: CancelToken) {
        let mut rx = box_inst.log_factory().subscribe();
        let initial_entries = box_inst.log_factory().recent_entries();
        let mgr = Arc::clone(self);
        let map_entry = |entry: sing_box_common::log::LogEntry| -> (LogLevel, String) {
            let lvl = match entry.level {
                SbLogLevel::Trace => LogLevel::Trace,
                SbLogLevel::Debug => LogLevel::Debug,
                SbLogLevel::Info => LogLevel::Info,
                SbLogLevel::Warn => LogLevel::Warning,
                SbLogLevel::Error => LogLevel::Error,
                SbLogLevel::Fatal | SbLogLevel::Panic => LogLevel::Fatal,
            };
            let clean = strip_ansi_colors(&entry.message);
            let text = if entry.tag.is_empty() {
                clean
            } else {
                format!("[{}] {clean}", entry.tag)
            };
            (lvl, text)
        };
        let min_level = mgr.log_level.load(Ordering::Acquire);
        for entry in initial_entries {
            let (lvl, text) = map_entry(entry);
            if (lvl as i32) >= min_level {
                mgr.emit_log(lvl, LogType::Singbox, text);
            }
        }
        self.rt.spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    res = rx.recv() => {
                        match res {
                            Ok(entry) => {
                                let (lvl, text) = map_entry(entry);
                                if (lvl as i32) >= mgr.log_level.load(Ordering::Acquire) {
                                    mgr.emit_log(lvl, LogType::Singbox, text);
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        });
    }

    fn collect_probe_leaves(b: &SingBox) -> Vec<String> {
        let is_builtin_direct = |tag: &str| {
            matches!(
                tag,
                OUTBOUND_DIRECT_TAG
                    | OUTBOUND_BYPASS_TAG
                    | OUTBOUND_DIRECT_FRAGMENT_TAG
                    | "direct"
                    | "block"
            )
        };
        let om = b.outbound_manager();
        let root_tag = if om.outbound(OUTBOUND_URL_TEST_TAG).is_some() {
            OUTBOUND_URL_TEST_TAG
        } else {
            OUTBOUND_SELECT_TAG
        };
        let mut out = Vec::new();
        if let Some(root) = om.outbound(root_tag) {
            if let Some(grp) = root.as_group() {
                for member in grp.all_members() {
                    if is_builtin_direct(&member) {
                        continue;
                    }
                    if let Some(m_ob) = om.outbound(&member) {
                        if m_ob.as_group().is_some() {
                            continue;
                        }
                        out.push(member);
                    }
                }
            } else if !is_builtin_direct(root.tag()) {
                out.push(root.tag().to_string());
            }
        }
        if out.is_empty() {
            let leaf = resolve_active_outbound(b, OUTBOUND_SELECT_TAG);
            if !leaf.is_empty() && !is_builtin_direct(&leaf) {
                out.push(leaf);
            }
        }
        out
    }

    fn decide_connectivity_state(b: &SingBox) -> CoreStates {
        let leaves = Self::collect_probe_leaves(b);
        if leaves.is_empty() {
            return CoreStates::Started;
        }
        let histories = b.monitoring().all_histories();
        if let Some(grp_h) = histories.get(OUTBOUND_URL_TEST_TAG) {
            if grp_h.is_alive() {
                return CoreStates::Started;
            }
        }
        let mut any_pending = false;
        for tag in &leaves {
            match histories.get(tag) {
                Some(h) if h.is_alive() => {
                    return CoreStates::Started;
                }
                // Flag-emoji cached seeds (`is_from_cache && delay_ms == 0`) and staged
                // tentative misses (`tentative == true`) mean the probe is still in progress
                // rather than confirmed dead (`ed1cfac82`, `32eba1293`, `491e27a95`).
                Some(h) if h.tentative || (h.is_from_cache && h.delay_ms == 0) => {
                    any_pending = true;
                }
                Some(_) => {}
                None => {
                    any_pending = true;
                }
            }
        }
        if any_pending {
            CoreStates::Waiting
        } else {
            CoreStates::NoAvailableProxies
        }
    }

    /// Probes untested/replaced leaf proxies and, as soon as an upstream leaf proxy is alive,
    /// probes the active Extra Security / Unblocker `chain_hop` (`h_registry.go:testChanged` +
    /// `h_chain.go:scheduleChainRecovery` 1:1 parity).
    fn spawn_probe_leaves_and_chain_hop(&self, box_probe: Arc<SingBox>, probe_cancel: CancelToken) {
        self.rt.spawn(async move {
            let all_leaves = Self::collect_probe_leaves(&box_probe);
            let due_leaves: Vec<String> = all_leaves
                .iter()
                .filter(|tag| {
                    box_probe
                        .monitoring()
                        .history(tag)
                        .is_none_or(|h| h.is_from_cache)
                })
                .cloned()
                .collect();

            if !due_leaves.is_empty() {
                let sem = Arc::new(tokio::sync::Semaphore::new(8));
                for tag in &due_leaves {
                    if let Some(ob) = box_probe.outbound_manager().outbound(tag) {
                        let sem_c = Arc::clone(&sem);
                        let b_c = Arc::clone(&box_probe);
                        let tok_c = probe_cancel.clone();
                        tokio::spawn(async move {
                            let Ok(_permit) = sem_c.acquire().await else {
                                return;
                            };
                            if tok_c.is_cancelled() {
                                return;
                            }
                            let logger = b_c.log_factory().logger("monitoring");
                            match b_c.monitoring().url_test_outbound(&tok_c, &ob, None).await {
                                Ok(ms) => {
                                    let ip_suffix = b_c
                                        .monitoring()
                                        .history(ob.tag())
                                        .and_then(|h| h.ip_info)
                                        .map(|info| {
                                            format!(
                                                ", IP: {}, Country: {}, Org: {}",
                                                info.ip, info.country_code, info.org
                                            )
                                        })
                                        .unwrap_or_default();
                                    logger.info(format!(
                                        "MONITORING result {}: {} ms{}",
                                        ob.tag(),
                                        ms,
                                        ip_suffix
                                    ));
                                }
                                Err(e) => {
                                    logger.warn(format!("MONITORING failed {}: {}", ob.tag(), e));
                                }
                            }
                        });
                    }
                }
            }

            let due_hops: Vec<String> = collect_chain_leaf_hops(&box_probe)
                .into_iter()
                .filter(|hop_tag| {
                    box_probe
                        .monitoring()
                        .history(hop_tag)
                        .is_none_or(|h| h.is_from_cache || !h.is_alive())
                })
                .collect();
            if due_hops.is_empty() {
                let active_leaf = resolve_active_outbound(&box_probe, OUTBOUND_SELECT_TAG);
                if !active_leaf.is_empty()
                    && !due_leaves.iter().any(|t| t == &active_leaf)
                    && box_probe.monitoring().needs_selected_probe(&active_leaf)
                {
                    if let Some(ob) = box_probe.outbound_manager().outbound(&active_leaf) {
                        let logger = box_probe.log_factory().logger("monitoring");
                        if let Ok(ms) = box_probe
                            .monitoring()
                            .url_test_outbound(&probe_cancel, &ob, None)
                            .await
                        {
                            logger.info(format!("MONITORING result {}: {} ms", ob.tag(), ms));
                        }
                    }
                }
                return;
            }

            let is_unblocker = due_hops
                .iter()
                .any(|t| hiddify_config_conv::builder::chain::is_chain_unblocker_tag(t));
            if !is_unblocker && !all_leaves.is_empty() {
                let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(12);
                while tokio::time::Instant::now() < wait_deadline {
                    if probe_cancel.is_cancelled() {
                        return;
                    }
                    let any_alive = all_leaves.iter().any(|t| {
                        box_probe
                            .monitoring()
                            .history(t)
                            .is_some_and(|h| h.is_alive())
                    });
                    let all_done = all_leaves
                        .iter()
                        .all(|t| box_probe.monitoring().history(t).is_some());
                    if any_alive || all_done {
                        break;
                    }
                    tokio::select! {
                        _ = probe_cancel.cancelled() => return,
                        _ = tokio::time::sleep(Duration::from_millis(150)) => {}
                    }
                }
            }

            for hop_tag in due_hops {
                let Some(hop_ob) = box_probe.outbound_manager().outbound(&hop_tag) else {
                    continue;
                };
                let b_hop = Arc::clone(&box_probe);
                let tok_hop = probe_cancel.clone();
                tokio::spawn(async move {
                    let logger = b_hop.log_factory().logger("monitoring");
                    let retry_delays = [
                        Duration::ZERO,
                        Duration::from_secs(2),
                        Duration::from_secs(4),
                    ];
                    for (attempt, delay) in retry_delays.into_iter().enumerate() {
                        if !delay.is_zero() {
                            tokio::select! {
                                _ = tok_hop.cancelled() => return,
                                _ = tokio::time::sleep(delay) => {}
                            }
                        }
                        if tok_hop.is_cancelled() {
                            return;
                        }
                        match b_hop.monitoring().url_test_outbound(&tok_hop, &hop_ob, None).await {
                            Ok(ms) => {
                                let ip_suffix = b_hop
                                    .monitoring()
                                    .history(hop_ob.tag())
                                    .and_then(|h| h.ip_info)
                                    .map(|info| {
                                        format!(
                                            ", IP: {}, Country: {}, Org: {}",
                                            info.ip, info.country_code, info.org
                                        )
                                    })
                                    .unwrap_or_default();
                                logger.info(format!(
                                    "MONITORING chain_hop {}: {} ms{}",
                                    hop_ob.tag(),
                                    ms,
                                    ip_suffix
                                ));
                                return;
                            }
                            Err(err) => {
                                logger.warn(format!(
                                    "MONITORING chain_hop {} attempt #{} failed ({err})",
                                    hop_ob.tag(),
                                    attempt + 1
                                ));
                            }
                        }
                    }
                });
            }
        });
    }

    fn spawn_connectivity_watcher(self: &Arc<Self>, box_inst: Arc<SingBox>, cancel: CancelToken) {
        self.spawn_probe_leaves_and_chain_hop(Arc::clone(&box_inst), cancel.clone());
        let mgr = Arc::clone(self);
        self.rt.spawn(async move {
            let mon = box_inst.monitoring();
            let mut rx = mon.subscribe();

            let mut ticker = tokio::time::interval(Duration::from_secs(2));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {}
                    res = rx.recv() => {
                        match res {
                            Ok(_) => {
                                tokio::select! {
                                    _ = cancel.cancelled() => break,
                                    _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
                let cur = mgr.current_state();
                if !matches!(
                    cur,
                    CoreStates::Waiting | CoreStates::Started | CoreStates::NoAvailableProxies
                ) {
                    continue;
                }
                let next = Self::decide_connectivity_state(&box_inst);
                if next != cur {
                    mgr.set_core_status(next, MessageType::Empty, "");
                }
            }
        });
    }

    fn load_or_resolve_start_request(&self, in_req: &StartRequest) -> Result<StartRequest, String> {
        if !in_req.config_content.is_empty() || !in_req.config_path.is_empty() {
            return Ok(in_req.clone());
        }
        let wd = self.paths.read().working_dir.clone();
        let last_path = get_string_setting(&wd, "lastStartRequestPath").unwrap_or_default();
        let last_content = get_string_setting(&wd, "lastStartRequestContent").unwrap_or_default();
        let last_name = get_string_setting(&wd, "lastStartRequestName").unwrap_or_default();
        if last_path.is_empty() && last_content.is_empty() {
            return Err("no saved start configuration found".to_string());
        }
        let resolved_path = resolve_in_working_dir(&wd, &last_path);
        let disable_mem =
            get_bool_setting(&wd, "lastStartRequestDisableMemoryLimit").unwrap_or(false);
        Ok(StartRequest {
            config_path: resolved_path,
            config_content: last_content,
            config_name: last_name,
            disable_memory_limit: disable_mem,
            ..Default::default()
        })
    }

    fn save_last_start_request(&self, req: &StartRequest) {
        if req.config_content.is_empty() && req.config_path.is_empty() {
            return;
        }
        *self.current_profile_name.write() = req.config_name.clone();
        let wd = self.paths.read().working_dir.clone();
        let rel_path = make_working_relative(&wd, &req.config_path);
        let _ = put_settings(
            &wd,
            &[
                ("lastStartRequestPath", SettingValue::String(rel_path)),
                (
                    "lastStartRequestContent",
                    SettingValue::String(req.config_content.clone()),
                ),
                (
                    "lastStartRequestName",
                    SettingValue::String(req.config_name.clone()),
                ),
                (
                    "lastStartRequestDisableMemoryLimit",
                    SettingValue::Bool(req.disable_memory_limit),
                ),
            ],
        );
    }

    fn cleanup_leftover_system_proxy(&self, working_dir: &Path) {
        if working_dir.as_os_str().is_empty() {
            return;
        }
        let marker = working_dir.join("data").join("system-proxy.on");
        if let Ok(content) = fs::read_to_string(&marker) {
            for addr in content.split_whitespace() {
                let _ = restore_system_proxy(addr);
            }
            let _ = fs::remove_file(&marker);
        }
        if let Some(prev_addr) = get_string_setting(working_dir, "lastSystemProxyAddress") {
            if !prev_addr.is_empty() {
                let _ = restore_system_proxy(&prev_addr);
                let _ = put_settings(
                    working_dir,
                    &[("lastSystemProxyAddress", SettingValue::String(String::new()))],
                );
            }
        }
    }

    fn record_system_proxy_marker(&self, working_dir: &Path, address: &str) {
        if working_dir.as_os_str().is_empty() {
            return;
        }
        let marker = working_dir.join("data").join("system-proxy.on");
        if address.is_empty() {
            let _ = fs::remove_file(&marker);
        } else {
            if let Some(parent) = marker.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::write(&marker, address.as_bytes());
        }
        let _ = put_settings(
            working_dir,
            &[(
                "lastSystemProxyAddress",
                SettingValue::String(address.to_string()),
            )],
        );
    }

    fn apply_local_system_proxy(
        &self,
        working_dir: &Path,
        target: &DelegatedProxyInfo,
        strict_fail: bool,
    ) -> Result<(), String> {
        if target.address.is_empty() {
            return Ok(());
        }
        if self.system_proxy_applied.load(Ordering::Acquire) {
            let prev = self.last_system_proxy_addr.read().clone();
            if !prev.is_empty() && prev != target.address {
                let _ = restore_system_proxy(&prev);
            }
        }
        match enable_system_proxy(&target.address, target.support_socks) {
            Ok(()) => {
                *self.last_system_proxy_addr.write() = target.address.clone();
                self.system_proxy_applied.store(true, Ordering::Release);
                self.record_system_proxy_marker(working_dir, &target.address);
                Ok(())
            }
            Err(err) => {
                if strict_fail {
                    Err(format!("set system proxy: {err}"))
                } else {
                    self.emit_log(
                        LogLevel::Warning,
                        LogType::Core,
                        format!("set system proxy failed: {err}"),
                    );
                    Ok(())
                }
            }
        }
    }

    fn clear_local_system_proxy(&self, working_dir: &Path) {
        if self.system_proxy_applied.swap(false, Ordering::AcqRel) {
            let addr = self.last_system_proxy_addr.read().clone();
            if !addr.is_empty() {
                let _ = restore_system_proxy(&addr);
            }
        }
        self.record_system_proxy_marker(working_dir, "");
    }

    pub fn set_system_proxy_rpc(
        &self,
        is_enabled: bool,
        address: &str,
        support_socks: bool,
    ) -> Result<(), String> {
        let wd = self.paths.read().working_dir.clone();
        if is_enabled {
            let target_addr = if !address.is_empty() {
                address.to_string()
            } else {
                self.last_system_proxy_addr.read().clone()
            };
            self.apply_local_system_proxy(
                &wd,
                &DelegatedProxyInfo {
                    address: target_addr,
                    support_socks,
                },
                true,
            )
        } else {
            self.cleanup_leftover_system_proxy(&wd);
            if !address.is_empty() {
                let _ = restore_system_proxy(address);
            }
            self.clear_local_system_proxy(&wd);
            Ok(())
        }
    }

    async fn build_running_config_json(
        &self,
        req: &StartRequest,
    ) -> Result<(String, DelegatedProxyInfo, DelegatedProxyInfo, bool), String> {
        let raw_bytes = if !req.config_content.is_empty() {
            req.config_content.as_bytes().to_vec()
        } else if !req.config_path.is_empty() {
            fs::read(&req.config_path)
                .map_err(|e| format!("read config {}: {e}", req.config_path))?
        } else {
            return Err("empty configuration".to_string());
        };

        if req.enable_raw_config {
            let text = String::from_utf8(raw_bytes)
                .map_err(|_| "raw config is not valid UTF-8".to_string())?;
            let _ = SingBoxOptions::from_jsonc_str(&text)
                .map_err(|e| format!("parse raw sing-box config: {e}"))?;
            let mut local_proxy = DelegatedProxyInfo::default();
            let mut out_text = text;
            if let Ok(mut raw_val) = serde_json::from_str::<serde_json::Value>(&out_text) {
                if let Some(op) = system_proxy_op(&mut raw_val, true) {
                    if !op.address.is_empty() {
                        local_proxy = DelegatedProxyInfo {
                            address: op.address,
                            support_socks: op.support_socks,
                        };
                        if let Ok(stripped) = serde_json::to_string_pretty(&raw_val) {
                            out_text = stripped;
                        }
                    }
                }
            }
            return Ok((out_text, DelegatedProxyInfo::default(), local_proxy, false));
        }

        let (raw_bytes, protection, _) = crate::protect::open_protected_config(&raw_bytes, "", false)
            .map_err(|(e, _)| e)?;
        let protected = protection != Protection::None;

        let hopt = self.hiddify_options.read().clone();
        let parsed_singbox_json = parse_and_validate_profile(&raw_bytes, &hopt).await?;

        let ctx = BuildContext {
            is_admin: is_admin(),
            host_has_ipv4: host_has_ipv4(),
            ipv6_supported: true,
            auto_redirect_available: cfg!(target_os = "linux") && is_admin(),
            system_tls_engine: String::new(),
            clash_api_secret: Some(default_clash_api_secret()),
            skip_dns_block_check: false,
            ..BuildContext::default()
        };

        let build_res = build_config(parsed_singbox_json.as_bytes(), &hopt, &ctx)?;
        let mut root_val: serde_json::Value = serde_json::from_str(&build_res.config_json)
            .map_err(|e| format!("decode built config JSON: {e}"))?;

        // Strip `tun` inbound if neither platform interface nor root TUN permission is available
        let has_platform = self.platform_interface.read().is_some();
        if !has_platform && !tun_allowed() && !cfg!(target_os = "ios") && !cfg!(target_os = "android")
        {
            if let Some(inbounds) = root_val.get_mut("inbounds").and_then(|v| v.as_array_mut()) {
                inbounds.retain(|ib| ib.get("type").and_then(|t| t.as_str()) != Some("tun"));
            }
        }

        let mut delegated = DelegatedProxyInfo::default();
        let mut local_proxy = DelegatedProxyInfo::default();
        if let Some(op) = system_proxy_op(&mut root_val, true) {
            if !op.address.is_empty() {
                if hopt.delegate_system_proxy {
                    delegated = DelegatedProxyInfo {
                        address: op.address,
                        support_socks: op.support_socks,
                    };
                } else {
                    local_proxy = DelegatedProxyInfo {
                        address: op.address,
                        support_socks: op.support_socks,
                    };
                }
            }
        }

        let final_json = serde_json::to_string_pretty(&root_val).map_err(|e| e.to_string())?;
        Ok((final_json, delegated, local_proxy, protected))
    }

    pub fn read_system_info(&self, prev: Option<&SystemInfo>) -> SystemInfo {
        let mem = hiddify_net::sys_metrics::process_memory_bytes() as i64;
        let mut info = SystemInfo {
            memory: mem,
            goroutines: 1,
            ..Default::default()
        };
        if let Some(ss) = self.started_service.read().as_ref() {
            let st = ss.read_status();
            info.downlink_total = st.downlink_total as i64;
            info.uplink_total = st.uplink_total as i64;
            info.connections_in = st.connections_in as i32;
            info.connections_out = st.connections_out as i32;
            info.traffic_available = st.traffic_available;
            if let Some(p) = prev {
                info.uplink = (info.uplink_total - p.uplink_total).max(0);
                info.downlink = (info.downlink_total - p.downlink_total).max(0);
            }
            if let Some(box_inst) = self.box_instance() {
                info.current_outbound = current_outbound_display(&box_inst);
            }
            let mut prof = self.current_profile_name.read().clone();
            if prof.is_empty() {
                let wd = self.paths.read().working_dir.clone();
                prof = get_string_setting(&wd, "lastStartRequestName").unwrap_or_default();
            }
            info.current_profile = prof;
        }
        info
    }

    pub fn select_outbound(&self, req: &SelectOutboundRequest) -> Result<HResponse, String> {
        let Some(ss) = self.started_service.read().clone() else {
            return Err("service not started".to_string());
        };
        ss.select_outbound(&req.group_tag, &req.outbound_tag)?;

        // Wake & priority-probe the newly selected leaf outbound if needed (`h_selected.go:testSelected` parity)
        if let Some(box_inst) = self.box_instance() {
            if let Some(picked) = box_inst.outbound_manager().outbound(&req.outbound_tag) {
                if picked.as_group().is_none() {
                    self.used_marks
                        .mark_used_now(&proxy_use_key(&box_inst, picked.tag()));
                }
            }
            let leaf_tag = resolve_active_outbound(&box_inst, &req.outbound_tag);
            if !leaf_tag.is_empty() {
                box_inst
                    .monitoring()
                    .keep_top()
                    .pin_selector_choice(leaf_tag.clone());
                let need_leaf = box_inst.monitoring().needs_selected_probe(&leaf_tag);
                let chain_hop_ob = find_chain_hop(&box_inst)
                    .and_then(|ht| box_inst.outbound_manager().outbound(&ht))
                    .filter(|ob| ob.dependencies().iter().any(|d| d == &req.group_tag));

                if need_leaf || chain_hop_ob.is_some() {
                    let leaf_ob_opt = if need_leaf {
                        box_inst
                            .outbound_manager()
                            .outbound(&leaf_tag)
                            .filter(|ob| {
                                ob.as_group().is_none()
                                    && !matches!(
                                        ob.outbound_type(),
                                        "direct" | "block" | "dns" | "hinvalid"
                                    )
                            })
                    } else {
                        None
                    };
                    if leaf_ob_opt.is_some() || chain_hop_ob.is_some() {
                        let mon = Arc::clone(box_inst.monitoring());
                        let logger = box_inst.log_factory().logger("monitoring");
                        let cancel = self.run_cancel.lock().clone();
                        self.rt.spawn(async move {
                            if let Some(leaf_ob) = leaf_ob_opt {
                                match mon.url_test_outbound(&cancel, &leaf_ob, None).await {
                                    Ok(ms) => {
                                        let ip_suffix = mon
                                            .history(leaf_ob.tag())
                                            .and_then(|h| h.ip_info)
                                            .map(|info| {
                                                format!(
                                                    ", IP: {}, Country: {}, Org: {}",
                                                    info.ip, info.country_code, info.org
                                                )
                                            })
                                            .unwrap_or_default();
                                        logger.info(format!(
                                            "MONITORING selected {}: {} ms{}",
                                            leaf_ob.tag(),
                                            ms,
                                            ip_suffix
                                        ));
                                    }
                                    Err(e) => {
                                        logger.warn(format!(
                                            "MONITORING selected failed {}: {}",
                                            leaf_ob.tag(),
                                            e
                                        ));
                                    }
                                }
                            }
                            if let Some(hop_ob) = chain_hop_ob {
                                if !cancel.is_cancelled() {
                                    let _ = mon.url_test_outbound(&cancel, &hop_ob, None).await;
                                }
                            }
                        });
                    }
                }
            }
        }

        Ok(HResponse {
            code: ResponseCode::Ok as i32,
            message: String::new(),
        })
    }

    pub async fn url_test(&self, req: &UrlTestRequest) -> Result<HResponse, String> {
        let Some(box_inst) = self.box_instance() else {
            return Err("service not started".to_string());
        };
        let om = box_inst.outbound_manager();
        let mon = Arc::clone(box_inst.monitoring());
        let mut tags: Vec<String> = if !req.tags.is_empty() {
            req.tags.clone()
        } else if !req.tag.is_empty() {
            if let Some(ob) = om.outbound(&req.tag) {
                if let Some(grp) = ob.as_group() {
                    grp.all_members()
                } else {
                    vec![req.tag.clone()]
                }
            } else {
                vec![req.tag.clone()]
            }
        } else {
            om.outbounds()
                .into_iter()
                .filter(|o| o.as_group().is_none())
                .map(|o| o.tag().to_string())
                .collect()
        };
        tags.dedup();

        let targets: Vec<Arc<dyn Outbound>> =
            tags.into_iter().filter_map(|t| om.outbound(&t)).collect();
        let cancel = self.run_cancel.lock().clone();
        tokio::spawn(async move {
            let sem = Arc::new(tokio::sync::Semaphore::new(8));
            let mut handles = Vec::new();
            for ob in targets {
                let sem_c = Arc::clone(&sem);
                let mon_c = Arc::clone(&mon);
                let tok = cancel.clone();
                handles.push(tokio::spawn(async move {
                    let Ok(_p) = sem_c.acquire().await else {
                        return;
                    };
                    let _ = mon_c.url_test_outbound(&tok, &ob, None).await;
                }));
            }
            for h in handles {
                let _ = h.await;
            }
        });

        Ok(HResponse {
            code: ResponseCode::Ok as i32,
            message: String::new(),
        })
    }

    pub async fn url_test_active(&self) -> Result<HResponse, String> {
        let Some(box_inst) = self.box_instance() else {
            return Err("service not started".to_string());
        };
        let active = resolve_active_outbound(&box_inst, OUTBOUND_SELECT_TAG);
        let mut tags = Vec::new();
        if !active.is_empty() {
            tags.push(active);
        }
        if let Some(hop) = find_chain_hop(&box_inst).filter(|h| !tags.contains(h)) {
            tags.push(hop);
        }
        self.url_test(&UrlTestRequest {
            tag: String::new(),
            tags,
        })
        .await
    }

    pub fn trigger_speed_test(
        &self,
        dir: SpeedDirection,
        req: &SpeedTestRequest,
    ) -> Result<HResponse, String> {
        let Some(box_inst) = self.box_instance() else {
            return Err("the core is not running".to_string());
        };
        let om = box_inst.outbound_manager();
        let target_tag = if req.tag.is_empty() {
            resolve_active_outbound(&box_inst, OUTBOUND_SELECT_TAG)
        } else {
            req.tag.clone()
        };
        let Some(root_ob) = om.outbound(&target_tag) else {
            return Err(format!("outbound not found: {target_tag}"));
        };
        let mut targets = Vec::new();
        if let Some(grp) = root_ob.as_group() {
            for m in grp.all_members() {
                if let Some(mob) = om.outbound(&m) {
                    if mob.as_group().is_none() {
                        targets.push((m, mob));
                    }
                }
            }
        } else {
            targets.push((target_tag, root_ob));
        }
        let cancel = self.run_cancel.lock().clone();
        self.speed_mgr.spawn_batch(dir, targets, req.size, cancel);
        Ok(HResponse {
            code: ResponseCode::Ok as i32,
            message: String::new(),
        })
    }

    pub fn snapshot_outbounds(&self, only_main: bool) -> Option<OutboundGroupList> {
        let box_inst = self.box_instance()?;
        Some(build_outbound_group_list_with_options(
            &box_inst,
            &self.speed_mgr,
            Some(&self.used_marks),
            self.protected_run.load(Ordering::Acquire),
            only_main,
        ))
    }

    pub fn get_lan_ip(&self) -> String {
        find_lan_ip().unwrap_or_default()
    }

    pub fn list_crash_reports(&self) -> CrashReportList {
        let wd = self.paths.read().working_dir.clone();
        let reports = list_crash_reports(&wd, None)
            .into_iter()
            .map(|e| CrashReport {
                name: e.name,
                crashed_at: e.crashed_at,
                source: e.source,
                is_crash: e.is_crash,
            })
            .collect();
        CrashReportList { reports }
    }

    pub fn export_diagnostics(
        &self,
        req: &ExportDiagnosticsRequest,
    ) -> Result<ExportDiagnosticsResponse, String> {
        let (wd, td, mode) = {
            let p = self.paths.read();
            (
                p.working_dir.clone(),
                p.temp_dir.clone(),
                setup_mode_name(p.setup_mode).to_string(),
            )
        };
        let generic_files: BTreeMap<String, Vec<u8>> = req
            .generic_files
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let extra_files: BTreeMap<String, Vec<u8>> = req
            .extra_files
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let net_val = serde_json::to_value(host_interfaces_summary()).unwrap_or(serde_json::Value::Null);
        let input = ExportDiagnosticsParams {
            working_path: wd,
            temp_path: td,
            destination_path: req.destination_path.clone(),
            inline: req.inline,
            generic_files,
            extra_files,
            mode,
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            core_version: core_version().to_string(),
            core_commit: core_commit().to_string(),
            go_version: libbox::runtime_version(),
            core_state: format!("{:?}", self.current_state()),
            network_diagnostics: net_val,
            live_crash_files: Some(default_live_crash_files()),
        };
        let (zip_path, encrypted) = export_diagnostics(&input)?;
        let content = if req.inline {
            fs::read(&zip_path).map_err(|e| format!("read diagnostics zip: {e}"))?
        } else {
            Vec::new()
        };
        Ok(ExportDiagnosticsResponse {
            path: zip_path,
            content,
            encrypted,
        })
    }

    pub fn pause(&self) {
        let ss = self.started_service.read().clone();
        let Some(ss) = ss else {
            return;
        };
        pause_with_lock(
            &self.device_pause_lock,
            || {
                if let Some(inst) = ss.instance() {
                    inst.box_instance().close_idle_connections();
                }
            },
            || ss.pause(),
        );
    }

    pub fn wake(&self) {
        self.wake_now();
    }

    pub fn wake_now(&self) {
        let ss = self.started_service.read().clone();
        let Some(ss) = ss else {
            return;
        };
        wake_with_lock(&self.device_pause_lock, || ss.wake_now());
    }

    pub fn grpc_listen_address(&self, mode: SetupMode) -> String {
        self.grpc_addresses
            .lock()
            .get(&(mode as i32))
            .cloned()
            .unwrap_or_default()
    }

    pub fn close_mode(self: &Arc<Self>, mode: SetupMode) {
        let key = mode as i32;
        if let Some(tok) = self.grpc_servers.lock().remove(&key) {
            tok.cancel();
        }
        self.grpc_addresses.lock().remove(&key);
        let mgr = Arc::clone(self);
        let _ = self.rt.block_on(async move { mgr.stop_service_wait().await });
    }
}

fn pause_with_lock(lock: &Mutex<()>, close_idle: impl FnOnce(), device_pause: impl FnOnce()) {
    let _guard = lock.lock();
    close_idle();
    device_pause();
}

fn wake_with_lock(lock: &Mutex<()>, device_wake: impl FnOnce()) {
    let _guard = lock.lock();
    device_wake();
}

fn strip_ansi_colors(message: &str) -> String {
    let bytes = message.as_bytes();
    if !bytes.contains(&0x1b) {
        return message.to_string();
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            let mut j = i + 2;
            while j < bytes.len() && (bytes[j] == b';' || bytes[j].is_ascii_digit()) {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'm' {
                i = j + 1;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| message.to_string())
}

pub async fn parse_and_validate_profile(
    raw_bytes: &[u8],
    hopt: &HiddifyOptions,
) -> Result<String, String> {
    let plan = parse_profile(
        raw_bytes,
        hopt.use_xray_core_when_possible,
        hopt.enable_full_config,
    );
    if let Some(fatal) = plan.fatal_error {
        return Err(fatal);
    }
    let mut last_err = plan
        .singbox_error
        .unwrap_or_else(|| "unable to parse profile".to_string());
    for cand in plan.candidates {
        if let Some(err) = cand.error {
            last_err = err;
            if cand.terminal {
                break;
            }
            continue;
        }
        if let Some(json_str) = cand.singbox_json {
            match libbox::check_config(&json_str).await {
                Ok(()) => return Ok(json_str),
                Err(e) => {
                    last_err = format!("{}: {e}", cand.parser);
                    if cand.terminal {
                        break;
                    }
                }
            }
        }
    }
    Err(last_err)
}

fn setup_mode_name(mode: SetupMode) -> &'static str {
    match mode {
        SetupMode::Old => "OLD",
        SetupMode::GrpcNormal => "GRPC_NORMAL",
        SetupMode::GrpcBackground => "GRPC_BACKGROUND",
        SetupMode::GrpcNormalInsecure => "GRPC_NORMAL_INSECURE",
        SetupMode::GrpcBackgroundInsecure => "GRPC_BACKGROUND_INSECURE",
    }
}

fn make_working_relative(working_dir: &Path, path: &str) -> String {
    let p = Path::new(path);
    if !p.is_absolute() {
        return path.to_string();
    }
    if let Ok(rel) = p.strip_prefix(working_dir) {
        return rel.to_string_lossy().into_owned();
    }
    path.to_string()
}

fn resolve_in_working_dir(working_dir: &Path, path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let p = Path::new(path);
    if !p.is_absolute() {
        return working_dir.join(p).to_string_lossy().into_owned();
    }
    if p.exists() {
        return path.to_string();
    }
    if let Some(base_name) = working_dir.file_name().and_then(|s| s.to_str()) {
        let marker = format!(
            "{}{base_name}{}",
            std::path::MAIN_SEPARATOR,
            std::path::MAIN_SEPARATOR
        );
        if let Some(idx) = path.rfind(&marker) {
            let moved = working_dir.join(&path[idx + marker.len()..]);
            if moved.exists() {
                return moved.to_string_lossy().into_owned();
            }
        }
    }
    path.to_string()
}

static DAEMON_STDERR_PINNED: AtomicBool = AtomicBool::new(false);

pub(crate) fn pin_daemon_stderr_to_file(log_path: &Path) {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        if std::env::var_os("RUST_TEST_THREADS").is_some() {
            return;
        }
        if let Ok(file) = OpenOptions::new().create(true).append(true).open(log_path) {
            unsafe {
                let _ = libc::fchmod(file.as_raw_fd(), 0o644);
                let _ = libc::dup2(file.as_raw_fd(), libc::STDERR_FILENO);
            }
            DAEMON_STDERR_PINNED.store(true, Ordering::Release);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = log_path;
    }
}

pub(crate) fn redirect_stderr_to_file(log_path: &Path) {
    if DAEMON_STDERR_PINNED.load(Ordering::Acquire) {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        // Skip redirecting stderr during `cargo test` so test failure output remains visible
        if std::env::var_os("RUST_TEST_THREADS").is_some() {
            return;
        }
        if let Ok(file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)
        {
            unsafe {
                let _ = libc::dup2(file.as_raw_fd(), libc::STDERR_FILENO);
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = log_path;
    }
}

#[cfg(test)]
pub(crate) static GLOBAL_CORE_TEST_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
mod log_level_tests {
    use super::*;

    fn format_rfc3339_utc(t: SystemTime) -> String {
        let dur = t.duration_since(UNIX_EPOCH).unwrap_or_default();
        let ts = Timestamp {
            seconds: dur.as_secs() as i64,
            nanos: dur.subsec_nanos() as i32,
        };
        ts.to_string()
    }

    #[test]
    fn test_core_log_level_panic_is_fatal() {
        assert_eq!(core_log_level("panic"), LogLevel::Fatal);
        assert_eq!(core_log_level("fatal"), LogLevel::Fatal);
        assert_eq!(core_log_level("trace"), LogLevel::Trace);
        assert_eq!(core_log_level("warn"), LogLevel::Warning);
        assert_eq!(core_log_level("unknown"), LogLevel::Info);
    }

    #[test]
    fn test_log_level_ends_in_the_core_and_replaced_settings_cancel_old_timer() {
        let _lock = GLOBAL_CORE_TEST_LOCK.lock();
        let core = Arc::clone(global_core());

        // 1. Future expiration reverts trace -> warn automatically
        let until_future = format_rfc3339_utc(SystemTime::now() + Duration::from_millis(120));
        core.change_hiddify_settings(
            &ChangeHiddifySettingsRequest {
                hiddify_settings_json: format!(
                    r#"{{"log-level":"trace","log-level-until":"{until_future}","log-level-after":"warn"}}"#
                ),
            },
            false,
        )
        .unwrap();
        assert_eq!(core.current_log_level(), LogLevel::Trace);
        assert!(core.paths.read().debug);

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while core.current_log_level() != LogLevel::Warning && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(core.current_log_level(), LogLevel::Warning);
        assert_eq!(core.hiddify_options.read().log_level, "warn");
        assert!(core.hiddify_options.read().log_level_until.is_empty());

        // 2. Already-expired timestamp reverts immediately
        let until_past = format_rfc3339_utc(SystemTime::now() - Duration::from_secs(60));
        core.change_hiddify_settings(
            &ChangeHiddifySettingsRequest {
                hiddify_settings_json: format!(
                    r#"{{"log-level":"trace","log-level-until":"{until_past}","log-level-after":"warn"}}"#
                ),
            },
            false,
        )
        .unwrap();
        assert_eq!(core.current_log_level(), LogLevel::Warning);
        assert_eq!(core.hiddify_options.read().log_level, "warn");

        // 3. Replacing settings cancels previous timer
        let until_short = format_rfc3339_utc(SystemTime::now() + Duration::from_millis(80));
        core.change_hiddify_settings(
            &ChangeHiddifySettingsRequest {
                hiddify_settings_json: format!(
                    r#"{{"log-level":"trace","log-level-until":"{until_short}","log-level-after":"warn"}}"#
                ),
            },
            false,
        )
        .unwrap();
        core.change_hiddify_settings(
            &ChangeHiddifySettingsRequest {
                hiddify_settings_json: r#"{"log-level":"trace"}"#.to_string(),
            },
            false,
        )
        .unwrap();
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(core.current_log_level(), LogLevel::Trace);
        assert_eq!(core.hiddify_options.read().log_level, "trace");

        // Cleanup back to defaults
        core.change_hiddify_settings(&ChangeHiddifySettingsRequest::default(), false)
            .unwrap();
    }

    #[test]
    fn test_change_hiddify_settings_does_not_replay_stale_start_service_error() {
        let _lock = GLOBAL_CORE_TEST_LOCK.lock();
        let core = Arc::clone(global_core());
        core.set_core_status(
            CoreStates::Stopped,
            MessageType::StartService,
            "start clash_api: Address already in use (os error 48)",
        );

        let resp_json = core
            .change_hiddify_settings(
                &ChangeHiddifySettingsRequest {
                    hiddify_settings_json: r#"{"log-level":"info"}"#.to_string(),
                },
                false,
            )
            .unwrap();
        assert_eq!(resp_json.message_type, MessageType::Empty as i32);
        assert!(resp_json.message.is_empty());

        let resp_empty = core
            .change_hiddify_settings(&ChangeHiddifySettingsRequest::default(), false)
            .unwrap();
        assert_eq!(resp_empty.message_type, MessageType::Empty as i32);
        assert!(resp_empty.message.is_empty());

        core.set_core_status(CoreStates::Stopped, MessageType::Empty, "");
    }

    #[test]
    fn test_pause_wake_serialization_never_loses_wake() {
        use std::sync::mpsc;

        let lock = Arc::new(Mutex::new(()));
        let paused = Arc::new(AtomicBool::new(false));
        let events = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();

        let lock_p = Arc::clone(&lock);
        let paused_p = Arc::clone(&paused);
        let events_p = Arc::clone(&events);
        let pause_thread = std::thread::spawn(move || {
            pause_with_lock(
                &lock_p,
                || {
                    events_p.lock().push("close_idle");
                    let _ = entered_tx.send(());
                    let _ = release_rx.recv();
                },
                || {
                    paused_p.store(true, Ordering::Release);
                    events_p.lock().push("pause");
                },
            );
        });

        entered_rx.recv().unwrap();

        let lock_w = Arc::clone(&lock);
        let paused_w = Arc::clone(&paused);
        let events_w = Arc::clone(&events);
        let wake_thread = std::thread::spawn(move || {
            wake_with_lock(&lock_w, || {
                paused_w.store(false, Ordering::Release);
                events_w.lock().push("wake");
            });
        });

        std::thread::sleep(Duration::from_millis(30));
        let _ = release_tx.send(());

        pause_thread.join().unwrap();
        wake_thread.join().unwrap();

        assert!(!paused.load(Ordering::Acquire));
        assert_eq!(*events.lock(), vec!["close_idle", "pause", "wake"]);
    }

    #[test]
    fn test_strip_ansi_colors() {
        assert_eq!(strip_ansi_colors("plain line"), "plain line");
        assert_eq!(
            strip_ansi_colors("\x1b[32mINFO\x1b[0m [dns] ok \x1b[1;33mwarn\x1b[0m"),
            "INFO [dns] ok warn"
        );
    }
}
