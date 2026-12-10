//! C-ABI bridge backing Apple Objective-C ARC frameworks:
//! - `HiddifyCore.xcframework` (iOS `Mobile*` + `Libbox*`)
//! - `HiddifyTunnelCore.xcframework` (macOS `Tunnel*` + `Libbox*`)

use std::collections::HashMap;
use std::ffi::{CString, c_char, c_long, c_void};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::panic::{self, AssertUnwindSafe};
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use hiddify_core_runtime::proto::hcore::{SetupMode, SetupRequest, StartRequest, UrlTestRequest};
use hiddify_core_runtime::{
    TunnelOptions, global_core, tunnel_apply, tunnel_find_connection_owner, tunnel_pause,
    tunnel_start, tunnel_stop, tunnel_wake,
};
use ipnet::IpNet;
use libbox::{
    CommandClient, CommandEndpoint, ConnectionOwner, InterfaceUpdateListener, IpcRequest,
    IpcResponse, NetworkInterface, Notification, PlatformInterface, WIFIState,
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sing_box_option::protocol::TunInboundOptions;

use crate::desktop_ffi::{alloc_malloc_c_str, c_str_to_string};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct HiddifyApplePlatformCallbacks {
    pub ctx: *mut c_void,
    pub release_ctx: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
    pub under_network_extension: Option<unsafe extern "C" fn(ctx: *mut c_void) -> bool>,
    pub include_all_networks: Option<unsafe extern "C" fn(ctx: *mut c_void) -> bool>,
    pub use_auto_detect_control: Option<unsafe extern "C" fn(ctx: *mut c_void) -> bool>,
    pub auto_detect_control:
        Option<unsafe extern "C" fn(ctx: *mut c_void, fd: i32, err_out: *mut *mut c_char) -> bool>,
    pub open_tun: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            tun_json: *const c_char,
            fd_out: *mut i32,
            err_out: *mut *mut c_char,
        ) -> bool,
    >,
    pub clear_dns_cache: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
    pub start_default_interface_monitor: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            listener_id: usize,
            err_out: *mut *mut c_char,
        ) -> bool,
    >,
    pub close_default_interface_monitor:
        Option<unsafe extern "C" fn(ctx: *mut c_void, err_out: *mut *mut c_char) -> bool>,
    pub get_interfaces_json:
        Option<unsafe extern "C" fn(ctx: *mut c_void, err_out: *mut *mut c_char) -> *mut c_char>,
    pub find_connection_owner_json: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            ip_protocol: i32,
            source_addr: *const c_char,
            source_port: i32,
            dest_addr: *const c_char,
            dest_port: i32,
            err_out: *mut *mut c_char,
        ) -> *mut c_char,
    >,
    pub read_wifi_state_json: Option<unsafe extern "C" fn(ctx: *mut c_void) -> *mut c_char>,
    pub send_notification: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            notif_json: *const c_char,
            err_out: *mut *mut c_char,
        ) -> bool,
    >,
}

unsafe impl Send for HiddifyApplePlatformCallbacks {}
unsafe impl Sync for HiddifyApplePlatformCallbacks {}

pub(crate) static NEXT_LISTENER_ID: AtomicUsize = AtomicUsize::new(1);
static ACTIVE_LISTENERS: OnceLock<Mutex<HashMap<usize, Arc<dyn InterfaceUpdateListener>>>> =
    OnceLock::new();

pub(crate) fn listener_registry() -> &'static Mutex<HashMap<usize, Arc<dyn InterfaceUpdateListener>>> {
    ACTIVE_LISTENERS.get_or_init(|| Mutex::new(HashMap::new()))
}

#[derive(Serialize)]
struct SerializedRoutePrefix {
    address: String,
    prefix: i32,
    mask: String,
    cidr: String,
}

#[derive(Serialize)]
struct SerializedTunOptions {
    mtu: i32,
    auto_route: bool,
    strict_route: bool,
    dns_mode: String,
    dns_servers: Vec<String>,
    inet4_address: Vec<SerializedRoutePrefix>,
    inet6_address: Vec<SerializedRoutePrefix>,
    inet4_route_address: Vec<SerializedRoutePrefix>,
    inet6_route_address: Vec<SerializedRoutePrefix>,
    inet4_route_exclude_address: Vec<SerializedRoutePrefix>,
    inet6_route_exclude_address: Vec<SerializedRoutePrefix>,
    http_proxy_enabled: bool,
    http_proxy_server: String,
    http_proxy_port: i32,
    http_proxy_bypass_domain: Vec<String>,
    http_proxy_match_domain: Vec<String>,
    include_package: Vec<String>,
    exclude_package: Vec<String>,
}

fn ipv4_prefix_to_mask(prefix_len: u8) -> String {
    let bits = if prefix_len == 0 {
        0u32
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    };
    Ipv4Addr::from(bits).to_string()
}

fn to_route_prefix(net: &IpNet) -> SerializedRoutePrefix {
    let addr = net.addr();
    let pfx = net.prefix_len();
    let mask = match addr {
        IpAddr::V4(_) => ipv4_prefix_to_mask(pfx),
        IpAddr::V6(_) => String::new(),
    };
    SerializedRoutePrefix {
        address: addr.to_string(),
        prefix: i32::from(pfx),
        mask,
        cidr: format!("{addr}/{pfx}"),
    }
}

pub(crate) fn serialize_tun_options(opts: &TunInboundOptions) -> String {
    let mut v4_addrs = Vec::new();
    let mut v6_addrs = Vec::new();
    for net in opts.address.iter().chain(opts.inet4_address.iter()).chain(opts.inet6_address.iter()) {
        match net.addr() {
            IpAddr::V4(_) => v4_addrs.push(to_route_prefix(net)),
            IpAddr::V6(_) => v6_addrs.push(to_route_prefix(net)),
        }
    }

    let mut v4_routes = Vec::new();
    let mut v6_routes = Vec::new();
    for net in opts
        .route_address
        .iter()
        .chain(opts.inet4_route_address.iter())
        .chain(opts.inet6_route_address.iter())
    {
        match net.addr() {
            IpAddr::V4(_) => v4_routes.push(to_route_prefix(net)),
            IpAddr::V6(_) => v6_routes.push(to_route_prefix(net)),
        }
    }

    let mut v4_excl = Vec::new();
    let mut v6_excl = Vec::new();
    for net in opts
        .route_exclude_address
        .iter()
        .chain(opts.inet4_route_exclude_address.iter())
        .chain(opts.inet6_route_exclude_address.iter())
    {
        match net.addr() {
            IpAddr::V4(_) => v4_excl.push(to_route_prefix(net)),
            IpAddr::V6(_) => v6_excl.push(to_route_prefix(net)),
        }
    }

    let mut dns_servers: Vec<String> = opts.dns_address.iter().map(|ip| ip.to_string()).collect();
    if dns_servers.is_empty() && opts.dns_mode != "disabled" {
        // Apple NetworkExtension hijacks DNS sent to the peer IP of the TUN's IPv4 subnet (`addr + 1`).
        if let Some(first_v4) = opts
            .address
            .iter()
            .chain(opts.inet4_address.iter())
            .find_map(|n| match n.addr() {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            })
        {
            let next_ip = Ipv4Addr::from(u32::from(first_v4).wrapping_add(1));
            dns_servers.push(next_ip.to_string());
        } else {
            dns_servers.push("1.1.1.1".to_string());
        }
    }

    let (hp_enabled, hp_srv, hp_port, hp_bypass, hp_match) = match opts
        .platform
        .as_ref()
        .and_then(|p| p.http_proxy.as_ref())
    {
        Some(hp) => (
            hp.enabled,
            hp.server.clone(),
            i32::from(hp.server_port),
            hp.bypass_domain.to_vec(),
            hp.match_domain.to_vec(),
        ),
        None => (false, String::new(), 0, Vec::new(), Vec::new()),
    };

    let mtu = if opts.mtu == 0 {
        9000
    } else {
        opts.mtu as i32
    };

    let payload = SerializedTunOptions {
        mtu,
        auto_route: opts.auto_route,
        strict_route: opts.strict_route,
        dns_mode: opts.dns_mode.clone(),
        dns_servers,
        inet4_address: v4_addrs,
        inet6_address: v6_addrs,
        inet4_route_address: v4_routes,
        inet6_route_address: v6_routes,
        inet4_route_exclude_address: v4_excl,
        inet6_route_exclude_address: v6_excl,
        http_proxy_enabled: hp_enabled,
        http_proxy_server: hp_srv,
        http_proxy_port: hp_port,
        http_proxy_bypass_domain: hp_bypass,
        http_proxy_match_domain: hp_match,
        include_package: opts.include_package.to_vec(),
        exclude_package: opts.exclude_package.to_vec(),
    };
    serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string())
}

unsafe fn take_malloc_c_str(ptr: *mut c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let s = c_str_to_string(ptr);
    libc::free(ptr as *mut c_void);
    s
}

struct AppleObjcPlatform {
    cb: HiddifyApplePlatformCallbacks,
    active_listener_id: Mutex<Option<usize>>,
}

impl Drop for AppleObjcPlatform {
    fn drop(&mut self) {
        if let Some(id) = self.active_listener_id.lock().take() {
            listener_registry().lock().remove(&id);
        }
        if !self.cb.ctx.is_null() {
            if let Some(release) = self.cb.release_ctx {
                unsafe {
                    release(self.cb.ctx);
                }
            }
        }
    }
}

impl PlatformInterface for AppleObjcPlatform {
    fn under_network_extension(&self) -> bool {
        self.cb
            .under_network_extension
            .map(|f| unsafe { f(self.cb.ctx) })
            .unwrap_or(true)
    }

    fn include_all_networks(&self) -> bool {
        self.cb
            .include_all_networks
            .map(|f| unsafe { f(self.cb.ctx) })
            .unwrap_or(false)
    }

    fn use_platform_auto_detect_interface_control(&self) -> bool {
        self.cb
            .use_auto_detect_control
            .map(|f| unsafe { f(self.cb.ctx) })
            .unwrap_or(false)
    }

    fn auto_detect_interface_control(&self, fd: i32) -> io::Result<()> {
        let Some(f) = self.cb.auto_detect_control else {
            return Ok(());
        };
        let mut err_ptr: *mut c_char = ptr::null_mut();
        let ok = unsafe { f(self.cb.ctx, fd, &mut err_ptr) };
        let err_msg = unsafe { take_malloc_c_str(err_ptr) };
        if ok {
            Ok(())
        } else {
            Err(io::Error::other(if err_msg.is_empty() {
                "autoDetectInterfaceControl failed".into()
            } else {
                err_msg
            }))
        }
    }

    fn open_tun(&self, options: &TunInboundOptions) -> io::Result<i32> {
        let Some(f) = self.cb.open_tun else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "openTun callback missing",
            ));
        };
        let json_str = serialize_tun_options(options);
        let c_json = CString::new(json_str).unwrap_or_default();
        let mut fd_out: i32 = -1;
        let mut err_ptr: *mut c_char = ptr::null_mut();
        let ok = unsafe { f(self.cb.ctx, c_json.as_ptr(), &mut fd_out, &mut err_ptr) };
        let err_msg = unsafe { take_malloc_c_str(err_ptr) };
        if ok && fd_out >= 0 {
            Ok(fd_out)
        } else {
            Err(io::Error::other(if err_msg.is_empty() {
                "openTun failed".into()
            } else {
                err_msg
            }))
        }
    }

    fn clear_dns_cache(&self) {
        if let Some(f) = self.cb.clear_dns_cache {
            unsafe {
                f(self.cb.ctx);
            }
        }
    }

    fn start_default_interface_monitor(
        &self,
        listener: Arc<dyn InterfaceUpdateListener>,
    ) -> io::Result<()> {
        let Some(f) = self.cb.start_default_interface_monitor else {
            return Ok(());
        };
        let id = NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed);
        listener_registry().lock().insert(id, listener);
        if let Some(prev) = self.active_listener_id.lock().replace(id) {
            listener_registry().lock().remove(&prev);
        }

        let mut err_ptr: *mut c_char = ptr::null_mut();
        let ok = unsafe { f(self.cb.ctx, id, &mut err_ptr) };
        let err_msg = unsafe { take_malloc_c_str(err_ptr) };
        if ok {
            Ok(())
        } else {
            listener_registry().lock().remove(&id);
            Err(io::Error::other(if err_msg.is_empty() {
                "startDefaultInterfaceMonitor failed".into()
            } else {
                err_msg
            }))
        }
    }

    fn close_default_interface_monitor(&self) -> io::Result<()> {
        if let Some(id) = self.active_listener_id.lock().take() {
            listener_registry().lock().remove(&id);
        }
        let Some(f) = self.cb.close_default_interface_monitor else {
            return Ok(());
        };
        let mut err_ptr: *mut c_char = ptr::null_mut();
        let ok = unsafe { f(self.cb.ctx, &mut err_ptr) };
        let err_msg = unsafe { take_malloc_c_str(err_ptr) };
        if ok {
            Ok(())
        } else {
            Err(io::Error::other(err_msg))
        }
    }

    fn get_interfaces(&self) -> io::Result<Vec<NetworkInterface>> {
        let Some(f) = self.cb.get_interfaces_json else {
            return Ok(Vec::new());
        };
        let mut err_ptr: *mut c_char = ptr::null_mut();
        let json_ptr = unsafe { f(self.cb.ctx, &mut err_ptr) };
        let err_msg = unsafe { take_malloc_c_str(err_ptr) };
        let raw_json = unsafe { take_malloc_c_str(json_ptr) };
        if !err_msg.is_empty() {
            return Err(io::Error::other(err_msg));
        }
        if raw_json.is_empty() {
            return Ok(Vec::new());
        }
        serde_json::from_str(&raw_json).map_err(|e| io::Error::other(e.to_string()))
    }

    fn find_connection_owner(
        &self,
        ip_protocol: i32,
        source_address: &str,
        source_port: i32,
        destination_address: &str,
        destination_port: i32,
    ) -> io::Result<ConnectionOwner> {
        let Some(f) = self.cb.find_connection_owner_json else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "findConnectionOwner unsupported",
            ));
        };
        let c_src = CString::new(source_address).unwrap_or_default();
        let c_dst = CString::new(destination_address).unwrap_or_default();
        let mut err_ptr: *mut c_char = ptr::null_mut();
        let json_ptr = unsafe {
            f(
                self.cb.ctx,
                ip_protocol,
                c_src.as_ptr(),
                source_port,
                c_dst.as_ptr(),
                destination_port,
                &mut err_ptr,
            )
        };
        let err_msg = unsafe { take_malloc_c_str(err_ptr) };
        let raw_json = unsafe { take_malloc_c_str(json_ptr) };
        if !err_msg.is_empty() || raw_json.is_empty() {
            return Err(io::Error::other(if err_msg.is_empty() {
                "connection owner not found".into()
            } else {
                err_msg
            }));
        }
        serde_json::from_str(&raw_json).map_err(|e| io::Error::other(e.to_string()))
    }

    fn read_wifi_state(&self) -> Option<WIFIState> {
        let f = self.cb.read_wifi_state_json?;
        let raw = unsafe { take_malloc_c_str(f(self.cb.ctx)) };
        if raw.is_empty() {
            return None;
        }
        serde_json::from_str(&raw).ok()
    }

    fn send_notification(&self, notification: &Notification) -> io::Result<()> {
        let Some(f) = self.cb.send_notification else {
            return Ok(());
        };
        let raw = serde_json::to_string(notification).unwrap_or_else(|_| "{}".into());
        let c_raw = CString::new(raw).unwrap_or_default();
        let mut err_ptr: *mut c_char = ptr::null_mut();
        let ok = unsafe { f(self.cb.ctx, c_raw.as_ptr(), &mut err_ptr) };
        let err_msg = unsafe { take_malloc_c_str(err_ptr) };
        if ok {
            Ok(())
        } else {
            Err(io::Error::other(err_msg))
        }
    }
}

fn wrap_platform(cb: *const HiddifyApplePlatformCallbacks) -> Option<Arc<dyn PlatformInterface>> {
    if cb.is_null() {
        return None;
    }
    let copied = unsafe { *cb };
    if copied.ctx.is_null() {
        return None;
    }
    Some(Arc::new(AppleObjcPlatform {
        cb: copied,
        active_listener_id: Mutex::new(None),
    }))
}

unsafe fn set_err_out(err_out: *mut *mut c_char, err: Result<(), String>) -> bool {
    match err {
        Ok(()) => true,
        Err(msg) => {
            if !err_out.is_null() {
                *err_out = alloc_malloc_c_str(&msg);
            }
            false
        }
    }
}

// ============================================================================
// Listener callbacks invoked from Objective-C `LibboxInterfaceUpdateListener`
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn hiddify_apple_interface_listener_update(
    listener_id: usize,
    interface_name: *const c_char,
    interface_index: i32,
    is_expensive: bool,
    is_constrained: bool,
) {
    let listener = listener_registry().lock().get(&listener_id).cloned();
    if let Some(l) = listener {
        let name = c_str_to_string(interface_name);
        l.update_default_interface(&name, interface_index, is_expensive, is_constrained);
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_apple_interface_listener_path(
    listener_id: usize,
    network_path: *const c_char,
) {
    let listener = listener_registry().lock().get(&listener_id).cloned();
    if let Some(l) = listener {
        if network_path.is_null() {
            l.update_network_path(None);
        } else {
            let p = c_str_to_string(network_path);
            l.update_network_path(Some(&p));
        }
    }
}

// ============================================================================
// `Mobile*` C-ABI (`HiddifyCore.xcframework`)
// ============================================================================

#[repr(C)]
pub struct HiddifyMobileSetupOptions {
    pub base_path: *const c_char,
    pub working_dir: *const c_char,
    pub temp_dir: *const c_char,
    pub listen: *const c_char,
    pub secret: *const c_char,
    pub debug: bool,
    pub mode: c_long,
    pub fix_android_stack: bool,
    pub memory_limit: i64,
    pub low_memory: bool,
    pub app_version: *const c_char,
    pub app_marketing_version: *const c_char,
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_apple_mobile_setup(
    opts: *const HiddifyMobileSetupOptions,
    platform_cb: *const HiddifyApplePlatformCallbacks,
    err_out: *mut *mut c_char,
) -> bool {
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
        if opts.is_null() {
            return Err("nil MobileSetupOptions".to_string());
        }
        let o = &*opts;
        let mgr = global_core();
        mgr.set_device_memory(o.memory_limit, o.low_memory);
        mgr.set_app_version(
            c_str_to_string(o.app_version),
            c_str_to_string(o.app_marketing_version),
        );
        let req = SetupRequest {
            base_path: c_str_to_string(o.base_path),
            working_dir: c_str_to_string(o.working_dir),
            temp_dir: c_str_to_string(o.temp_dir),
            listen: c_str_to_string(o.listen),
            secret: c_str_to_string(o.secret),
            debug: o.debug,
            mode: o.mode as i32,
            fix_android_stack: o.fix_android_stack,
            flutter_status_port: 0,
        };
        let plat = wrap_platform(platform_cb);
        mgr.setup(&req, plat)
    }));
    match outcome {
        Ok(res) => set_err_out(err_out, res),
        Err(_) => set_err_out(err_out, Err("panic in MobileSetup".into())),
    }
}

#[no_mangle]
pub extern "C" fn hiddify_apple_mobile_cancel_start() {
    let _ = panic::catch_unwind(|| {
        global_core().cancel_start();
    });
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_apple_mobile_start(
    config_path: *const c_char,
    config_content: *const c_char,
    err_out: *mut *mut c_char,
) -> bool {
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
        let req = StartRequest {
            config_path: c_str_to_string(config_path),
            config_content: c_str_to_string(config_content),
            ..Default::default()
        };
        let mgr = global_core();
        let mgr_c = mgr.clone();
        mgr.rt
            .block_on(async move { mgr_c.start_service_wait(&req).await })
            .map(|_| ())
    }));
    match outcome {
        Ok(res) => set_err_out(err_out, res),
        Err(_) => set_err_out(err_out, Err("panic in MobileStart".into())),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_apple_mobile_stop(err_out: *mut *mut c_char) -> bool {
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
        let mgr = global_core();
        let mgr_c = mgr.clone();
        mgr.rt
            .block_on(async move { mgr_c.stop_service_wait().await })
            .map(|_| ())
    }));
    match outcome {
        Ok(res) => set_err_out(err_out, res),
        Err(_) => set_err_out(err_out, Err("panic in MobileStop".into())),
    }
}

#[no_mangle]
pub extern "C" fn hiddify_apple_mobile_close(mode: c_long) {
    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
        let setup_mode = SetupMode::try_from(mode as i32).unwrap_or(SetupMode::Old);
        global_core().close_mode(setup_mode);
    }));
}

#[no_mangle]
pub extern "C" fn hiddify_apple_mobile_pause() {
    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
        global_core().pause();
    }));
}

#[no_mangle]
pub extern "C" fn hiddify_apple_mobile_wake() {
    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
        global_core().wake();
    }));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_apple_mobile_get_server_public_key(
    out_len: *mut usize,
) -> *mut u8 {
    if !out_len.is_null() {
        *out_len = 0;
    }
    let Some(pem) = global_core().mtls.server_public_key_pem() else {
        return ptr::null_mut();
    };
    if pem.is_empty() {
        return ptr::null_mut();
    }
    let buf = libc::malloc(pem.len()) as *mut u8;
    if buf.is_null() {
        return ptr::null_mut();
    }
    ptr::copy_nonoverlapping(pem.as_ptr(), buf, pem.len());
    if !out_len.is_null() {
        *out_len = pem.len();
    }
    buf
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_apple_mobile_add_client_public_key(
    data: *const u8,
    len: usize,
    err_out: *mut *mut c_char,
) -> bool {
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
        if data.is_null() || len == 0 {
            return Err("empty client certificate".to_string());
        }
        let slice = std::slice::from_raw_parts(data, len);
        global_core().mtls.add_client_certificate_pem(slice)
    }));
    match outcome {
        Ok(res) => set_err_out(err_out, res),
        Err(_) => set_err_out(err_out, Err("panic in MobileAddGrpcClientPublicKey".into())),
    }
}

pub type ObjcStoppedFn =
    unsafe extern "C" fn(ctx: *mut c_void, msg_type: i32, message: *const c_char);
pub type ObjcReleaseFn = unsafe extern "C" fn(ctx: *mut c_void);

struct StoppedCtxHolder {
    ctx: *mut c_void,
    cb: ObjcStoppedFn,
    release: Option<ObjcReleaseFn>,
}

unsafe impl Send for StoppedCtxHolder {}
unsafe impl Sync for StoppedCtxHolder {}

impl Drop for StoppedCtxHolder {
    fn drop(&mut self) {
        if !self.ctx.is_null() {
            if let Some(rel) = self.release {
                unsafe {
                    rel(self.ctx);
                }
            }
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_apple_mobile_set_stopped_listener(
    ctx: *mut c_void,
    cb: Option<ObjcStoppedFn>,
    release: Option<ObjcReleaseFn>,
) {
    if ctx.is_null() || cb.is_none() {
        global_core().set_stopped_listener(None);
        if !ctx.is_null() {
            if let Some(rel) = release {
                rel(ctx);
            }
        }
        return;
    }
    let holder = Arc::new(StoppedCtxHolder {
        ctx,
        cb: cb.unwrap(),
        release,
    });
    global_core().set_stopped_listener(Some(Arc::new(move |code, msg| {
        let c_msg = CString::new(msg).unwrap_or_default();
        unsafe {
            (holder.cb)(holder.ctx, code, c_msg.as_ptr());
        }
    })));
}

// ============================================================================
// `Tunnel*` C-ABI (`HiddifyTunnelCore.xcframework`)
// ============================================================================

#[repr(C)]
pub struct HiddifyTunnelOptionsC {
    pub base_path: *const c_char,
    pub working_path: *const c_char,
    pub temp_path: *const c_char,
    pub config_content: *const c_char,
    pub config_name: *const c_char,
    pub settings_json: *const c_char,
    pub secret: *const c_char,
    pub port: i32,
    pub disable_memory_limit: bool,
    pub proxy_only: bool,
    pub native_tun: bool,
}

unsafe fn parse_tunnel_opts_c(raw: *const HiddifyTunnelOptionsC) -> Result<TunnelOptions, String> {
    if raw.is_null() {
        return Err("missing tunnel options".into());
    }
    let o = &*raw;
    Ok(TunnelOptions {
        base_path: c_str_to_string(o.base_path),
        working_path: c_str_to_string(o.working_path),
        temp_path: c_str_to_string(o.temp_path),
        config_content: c_str_to_string(o.config_content),
        config_name: c_str_to_string(o.config_name),
        settings_json: c_str_to_string(o.settings_json),
        secret: c_str_to_string(o.secret),
        port: o.port,
        disable_memory_limit: o.disable_memory_limit,
        proxy_only: o.proxy_only,
        native_tun: o.native_tun,
    })
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_apple_tunnel_apply(
    opts: *const HiddifyTunnelOptionsC,
    platform_cb: *const HiddifyApplePlatformCallbacks,
    err_out: *mut *mut c_char,
) -> bool {
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
        let parsed = parse_tunnel_opts_c(opts)?;
        let plat = wrap_platform(platform_cb);
        tunnel_apply(&parsed, plat)
    }));
    match outcome {
        Ok(res) => set_err_out(err_out, res),
        Err(_) => set_err_out(err_out, Err("panic in TunnelApply".into())),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_apple_tunnel_start(
    opts: *const HiddifyTunnelOptionsC,
    platform_cb: *const HiddifyApplePlatformCallbacks,
    err_out: *mut *mut c_char,
) -> bool {
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
        let parsed = parse_tunnel_opts_c(opts)?;
        let plat = wrap_platform(platform_cb);
        tunnel_start(&parsed, plat)
    }));
    match outcome {
        Ok(res) => set_err_out(err_out, res),
        Err(_) => set_err_out(err_out, Err("panic in TunnelStart".into())),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_apple_tunnel_stop(err_out: *mut *mut c_char) -> bool {
    let outcome = panic::catch_unwind(AssertUnwindSafe(tunnel_stop));
    match outcome {
        Ok(res) => set_err_out(err_out, res),
        Err(_) => set_err_out(err_out, Err("panic in TunnelStop".into())),
    }
}

#[no_mangle]
pub extern "C" fn hiddify_apple_tunnel_pause() {
    let _ = panic::catch_unwind(AssertUnwindSafe(tunnel_pause));
}

#[no_mangle]
pub extern "C" fn hiddify_apple_tunnel_wake() {
    let _ = panic::catch_unwind(AssertUnwindSafe(tunnel_wake));
}

#[derive(Serialize, Deserialize)]
struct OwnerJson {
    user_id: i32,
    user_name: String,
    process_path: String,
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_apple_tunnel_find_connection_owner(
    ip_protocol: i32,
    source_address: *const c_char,
    source_port: i32,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    let src = c_str_to_string(source_address);
    match tunnel_find_connection_owner(ip_protocol, &src, source_port) {
        Some(owner) => {
            let json = serde_json::to_string(&OwnerJson {
                user_id: owner.uid as i32,
                user_name: owner.user_name,
                process_path: owner.process_path,
            })
            .unwrap_or_default();
            alloc_malloc_c_str(&json)
        }
        None => {
            if !err_out.is_null() {
                *err_out = alloc_malloc_c_str("socket owner not found");
            }
            ptr::null_mut()
        }
    }
}

// ============================================================================
// `Libbox*` Utility C-ABI (`HiddifyCore.xcframework` & `HiddifyTunnelCore.xcframework`)
// ============================================================================

#[no_mangle]
pub extern "C" fn hiddify_apple_libbox_set_memory_limit(enabled: bool) {
    global_core().set_memory_limit_enabled(enabled);
}

#[no_mangle]
pub extern "C" fn hiddify_apple_libbox_get_tunnel_fd() -> i32 {
    hiddify_net::sys_metrics::find_utun_fd()
}

#[no_mangle]
pub extern "C" fn hiddify_apple_libbox_version() -> *mut c_char {
    alloc_malloc_c_str(libbox::version())
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_apple_libbox_standalone_select_outbound(
    group_tag: *const c_char,
    outbound_tag: *const c_char,
    err_out: *mut *mut c_char,
) -> bool {
    let grp = c_str_to_string(group_tag);
    let out = c_str_to_string(outbound_tag);
    let mgr = global_core();

    // Try in-process first; if core runs in the PacketTunnel extension process, dial `command.sock`
    if mgr.started_service.read().is_some() {
        let res = mgr
            .select_outbound(&hiddify_core_runtime::proto::hcore::SelectOutboundRequest {
                group_tag: grp,
                outbound_tag: out,
            })
            .map(|_| ());
        return set_err_out(err_out, res);
    }

    let sock_path = mgr.paths.read().base_path.join("command.sock");
    let client = CommandClient::new(CommandEndpoint::Unix(sock_path), "");
    let res = mgr
        .rt
        .block_on(async move { client.select_outbound(&grp, &out).await });
    set_err_out(err_out, res)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_apple_libbox_standalone_url_test(
    group_tag: *const c_char,
    err_out: *mut *mut c_char,
) -> bool {
    let grp = c_str_to_string(group_tag);
    let mgr = global_core();

    if mgr.started_service.read().is_some() {
        let mgr_c = mgr.clone();
        let res = mgr.rt.block_on(async move {
            mgr_c
                .url_test(&UrlTestRequest {
                    tag: grp,
                    tags: Vec::new(),
                })
                .await
                .map(|_| ())
        });
        return set_err_out(err_out, res);
    }

    let sock_path = mgr.paths.read().base_path.join("command.sock");
    let client = CommandClient::new(CommandEndpoint::Unix(sock_path), "");
    let res = mgr.rt.block_on(async move {
        match client
            .call(IpcRequest::UrlTest {
                outbound_tag: grp,
                url: None,
            })
            .await?
        {
            IpcResponse::DelayMs(_) | IpcResponse::Ok => Ok(()),
            IpcResponse::Error(e) => Err(e),
            other => Err(format!("unexpected response: {other:?}")),
        }
    });
    set_err_out(err_out, res)
}
