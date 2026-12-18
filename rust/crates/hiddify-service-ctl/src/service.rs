//! Cross-platform OS service lifecycle (`HiddifyAdminBG` on Windows SCM, Linux systemd, macOS launchd),
//! matching `v2/hcore/adminbgservice/platform_service.go` and `systemd_unit.go`.

use crate::secret::{
    control_data_dir, ensure_control_secret, install_owner, prepare_service_directory,
};
use std::env;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

pub const OS_SERVICE_NAME: &str = "HiddifyAdminBG";
pub const SERVICE_DISPLAY_NAME: &str = "Hiddify VPN";
pub const SERVICE_DESCRIPTION: &str = "Hiddify virtual private network";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    Running,
    Stopped,
    Unknown,
}

pub fn data_directory_for(directory: &Path) -> PathBuf {
    if directory.file_name().and_then(|s| s.to_str()) == Some("MacOS") {
        if let Some(contents) = directory.parent() {
            if contents.file_name().and_then(|s| s.to_str()) == Some("Contents") {
                if let Some(app_dir) = contents.parent() {
                    if app_dir.extension().and_then(|s| s.to_str()) == Some("app") {
                        if let Some(parent) = app_dir.parent() {
                            return parent.join("data");
                        }
                    }
                }
            }
        }
    }
    directory.to_path_buf()
}

pub fn service_data_directory() -> PathBuf {
    if !cfg!(target_os = "macos") {
        return control_data_dir();
    }
    let exe_dir = env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_default();
    data_directory_for(&exe_dir)
}

pub fn service_run_arguments() -> Vec<&'static str> {
    if cfg!(target_os = "macos") {
        vec!["--tunnel", "run"]
    } else {
        vec!["admin_bgservice", "run"]
    }
}

/// Executes `install`, `uninstall`, `start`, `stop`, or `status` for `HiddifyAdminBG`,
/// returning `(exit_code, message)` identical to `StartAdminBgService` in `platform_service.go`.
pub fn control_service(action: &str, executable_override: Option<&Path>) -> (i32, String) {
    let data_dir = service_data_directory();
    if let Err(e) = prepare_service_directory(&data_dir, action) {
        return (3, format!("Error: {e}"));
    }
    if action == "install" {
        if let Err(e) = ensure_control_secret(&install_owner()) {
            return (3, format!("Error: {e}"));
        }
    }
    let exe_path = match executable_override {
        Some(p) => p.to_path_buf(),
        None => match env::current_exe() {
            Ok(p) => p,
            Err(e) => return (1, format!("Error: {e}")),
        },
    };

    let mut status = platform_status();
    let err: Result<(), String> = match action {
        "uninstall" => {
            if status == ServiceState::Running {
                let _ = platform_stop();
            }
            platform_uninstall()
        }
        "start" => {
            if status == ServiceState::Running {
                return (0, "Tunnel Service Already Running.".to_string());
            } else if status == ServiceState::Unknown {
                let _ = platform_uninstall();
                let _ = platform_install(&exe_path, &data_dir);
                status = platform_status();
            }
            if status != ServiceState::Running {
                platform_start()
            } else {
                Ok(())
            }
        }
        "install" => {
            if status == ServiceState::Running {
                let _ = platform_stop();
            }
            let _ = platform_uninstall();
            let mut inst_res = install_when_removed(&exe_path, &data_dir);
            status = platform_status();
            if status != ServiceState::Running {
                inst_res = platform_start();
            }
            inst_res
        }
        "stop" => {
            if status == ServiceState::Stopped {
                return (0, "Tunnel Service Already Stopped.".to_string());
            }
            platform_stop()
        }
        "status" => {
            let label = match status {
                ServiceState::Running => "running",
                ServiceState::Stopped => "stopped",
                ServiceState::Unknown => "unknown",
            };
            return (0, label.to_string());
        }
        other => Err(format!("unknown action {other}")),
    };

    match err {
        Ok(()) => (0, format!("Tunnel Service {action}ed Successfully.")),
        Err(e) => (2, format!("Error: {e}")),
    }
}

fn install_when_removed(exe_path: &Path, data_dir: &Path) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match platform_install(exe_path, data_dir) {
            Ok(()) => return Ok(()),
            Err(e) => {
                if !e.contains("already exists") || Instant::now() > deadline {
                    return Err(e);
                }
                thread::sleep(Duration::from_millis(250));
            }
        }
    }
}

// ============================================================================
// Linux (`systemd`)
// ============================================================================
#[cfg(target_os = "linux")]
fn systemd_unit_path() -> PathBuf {
    PathBuf::from(format!("/etc/systemd/system/{OS_SERVICE_NAME}.service"))
}

#[cfg(target_os = "linux")]
fn render_systemd_unit(exe_path: &Path, working_dir: &Path) -> String {
    let exe_escaped = exe_path.to_string_lossy().replace('"', "\\\"");
    let args = service_run_arguments().join(" ");
    let wd = working_dir.to_string_lossy();
    format!(
        "[Unit]\n\
Description={SERVICE_DESCRIPTION}\n\
ConditionFileIsExecutable=\"{exe_escaped}\"\n\
After=network.target\n\
\n\
[Service]\n\
StartLimitInterval=5\n\
StartLimitBurst=10\n\
ExecStart=\"{exe_escaped}\" {args}\n\
WorkingDirectory={wd}\n\
Restart=always\n\
RestartSec=2\n\
EnvironmentFile=-/etc/sysconfig/{OS_SERVICE_NAME}\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n"
    )
}

#[cfg(target_os = "linux")]
fn run_systemctl(args: &[&str]) -> Result<(), String> {
    let out = Command::new("systemctl")
        .args(args)
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

#[cfg(target_os = "linux")]
fn platform_status() -> ServiceState {
    let unit = systemd_unit_path();
    if !unit.exists() {
        return ServiceState::Unknown;
    }
    match Command::new("systemctl")
        .args(["is-active", &format!("{OS_SERVICE_NAME}.service")])
        .output()
    {
        Ok(out) => {
            let s = String::from_utf8_lossy(&out.stdout);
            if s.trim() == "active" {
                ServiceState::Running
            } else {
                ServiceState::Stopped
            }
        }
        Err(_) => ServiceState::Unknown,
    }
}

#[cfg(target_os = "linux")]
fn platform_install(exe_path: &Path, data_dir: &Path) -> Result<(), String> {
    let unit = systemd_unit_path();
    if unit.exists() {
        return Err("service already exists".to_string());
    }
    fs::write(&unit, render_systemd_unit(exe_path, data_dir)).map_err(|e| e.to_string())?;
    let _ = run_systemctl(&["daemon-reload"]);
    run_systemctl(&["enable", &format!("{OS_SERVICE_NAME}.service")])
}

#[cfg(target_os = "linux")]
fn platform_uninstall() -> Result<(), String> {
    let _ = run_systemctl(&["disable", &format!("{OS_SERVICE_NAME}.service")]);
    let unit = systemd_unit_path();
    if unit.exists() {
        fs::remove_file(&unit).map_err(|e| e.to_string())?;
    }
    let _ = run_systemctl(&["daemon-reload"]);
    Ok(())
}

#[cfg(target_os = "linux")]
fn platform_start() -> Result<(), String> {
    run_systemctl(&["start", &format!("{OS_SERVICE_NAME}.service")])
}

#[cfg(target_os = "linux")]
fn platform_stop() -> Result<(), String> {
    run_systemctl(&["stop", &format!("{OS_SERVICE_NAME}.service")])
}

// ============================================================================
// macOS (`launchd`)
// ============================================================================
#[cfg(target_os = "macos")]
fn launchd_plist_path() -> PathBuf {
    PathBuf::from(format!("/Library/LaunchDaemons/{OS_SERVICE_NAME}.plist"))
}

#[cfg(target_os = "macos")]
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(target_os = "macos")]
fn render_launchd_plist(exe_path: &Path, working_dir: &Path) -> String {
    let exe = xml_escape(&exe_path.to_string_lossy());
    let wd = xml_escape(&working_dir.to_string_lossy());
    format!(
        "<?xml version='1.0' encoding='UTF-8'?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple Computer//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version='1.0'>\n\
<dict>\n\
    <key>Label</key><string>{OS_SERVICE_NAME}</string>\n\
    <key>ProgramArguments</key>\n\
    <array>\n\
        <string>{exe}</string>\n\
        <string>--tunnel</string>\n\
        <string>run</string>\n\
    </array>\n\
    <key>WorkingDirectory</key><string>{wd}</string>\n\
    <key>RunAtLoad</key><true/>\n\
    <key>KeepAlive</key><true/>\n\
    <key>ExitTimeOut</key><integer>5</integer>\n\
</dict>\n\
</plist>\n"
    )
}

#[cfg(target_os = "macos")]
fn force_kill_lingering_admin_bg() {
    let _ = Command::new("pkill")
        .args([
            "-9",
            "-f",
            "AdminBgService/Hiddify\\.app/Contents/MacOS/Hiddify --tunnel run",
        ])
        .output();
}

#[cfg(target_os = "macos")]
fn platform_status() -> ServiceState {
    let plist = launchd_plist_path();
    if !plist.exists() {
        return ServiceState::Unknown;
    }
    match Command::new("launchctl").args(["list", OS_SERVICE_NAME]).output() {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let t = line.trim();
                if t.starts_with("\"PID\"") && t.contains('=') {
                    return ServiceState::Running;
                }
            }
            ServiceState::Stopped
        }
        _ => ServiceState::Stopped,
    }
}

#[cfg(target_os = "macos")]
fn platform_install(exe_path: &Path, data_dir: &Path) -> Result<(), String> {
    let plist = launchd_plist_path();
    if plist.exists() {
        return Err("service already exists".to_string());
    }
    fs::write(&plist, render_launchd_plist(exe_path, data_dir)).map_err(|e| e.to_string())
}

#[cfg(target_os = "macos")]
fn platform_uninstall() -> Result<(), String> {
    let plist = launchd_plist_path();
    if plist.exists() {
        let _ = Command::new("launchctl")
            .args(["unload", &plist.to_string_lossy()])
            .output();
        fs::remove_file(&plist).map_err(|e| e.to_string())?;
    }
    force_kill_lingering_admin_bg();
    Ok(())
}

#[cfg(target_os = "macos")]
fn platform_start() -> Result<(), String> {
    let plist = launchd_plist_path();
    let out = Command::new("launchctl")
        .args(["load", "-w", &plist.to_string_lossy()])
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

#[cfg(target_os = "macos")]
fn platform_stop() -> Result<(), String> {
    let plist = launchd_plist_path();
    let out = Command::new("launchctl")
        .args(["unload", &plist.to_string_lossy()])
        .output()
        .map_err(|e| e.to_string())?;
    force_kill_lingering_admin_bg();
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

// ============================================================================
// Windows (`advapi32` SCM)
// ============================================================================
#[cfg(target_os = "windows")]
mod win_scm {
    use super::*;
    use core::ffi::c_void;
    use core::ptr;
    use std::os::windows::ffi::OsStrExt;

    type ScHandle = *mut c_void;

    const SC_MANAGER_ALL_ACCESS: u32 = 0xF003F;
    const SC_MANAGER_CONNECT: u32 = 0x0001;
    const SERVICE_ALL_ACCESS: u32 = 0xF01FF;
    const SERVICE_QUERY_STATUS: u32 = 0x0004;
    const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;
    const SERVICE_AUTO_START: u32 = 0x0000_0002;
    const SERVICE_ERROR_NORMAL: u32 = 0x0000_0001;
    const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;
    const SERVICE_CONFIG_DESCRIPTION: u32 = 1;
    const SERVICE_STOPPED: u32 = 0x0000_0001;
    const SERVICE_RUNNING: u32 = 0x0000_0004;
    const SERVICE_START_PENDING: u32 = 0x0000_0002;
    const ERROR_SERVICE_EXISTS: u32 = 1073;
    const ERROR_SERVICE_MARKED_FOR_DELETE: u32 = 1072;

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

    #[repr(C)]
    struct ServiceDescriptionW {
        description: *mut u16,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenSCManagerW(machine: *const u16, db: *const u16, access: u32) -> ScHandle;
        fn OpenServiceW(scm: ScHandle, name: *const u16, access: u32) -> ScHandle;
        fn CreateServiceW(
            scm: ScHandle,
            service_name: *const u16,
            display_name: *const u16,
            desired_access: u32,
            service_type: u32,
            start_type: u32,
            error_control: u32,
            binary_path_name: *const u16,
            load_order_group: *const u16,
            tag_id: *mut u32,
            dependencies: *const u16,
            service_start_name: *const u16,
            password: *const u16,
        ) -> ScHandle;
        fn ChangeServiceConfig2W(service: ScHandle, info_level: u32, info: *mut c_void) -> i32;
        fn StartServiceW(service: ScHandle, num_args: u32, arg_vectors: *const *const u16) -> i32;
        fn ControlService(service: ScHandle, control: u32, status: *mut ServiceStatus) -> i32;
        fn QueryServiceStatus(service: ScHandle, status: *mut ServiceStatus) -> i32;
        fn DeleteService(service: ScHandle) -> i32;
        fn CloseServiceHandle(handle: ScHandle) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetLastError() -> u32;
    }

    fn to_w(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(core::iter::once(0)).collect()
    }

    pub fn status() -> ServiceState {
        unsafe {
            let scm = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                return ServiceState::Unknown;
            }
            let name_w = to_w(OS_SERVICE_NAME);
            let svc = OpenServiceW(scm, name_w.as_ptr(), SERVICE_QUERY_STATUS);
            if svc.is_null() {
                CloseServiceHandle(scm);
                return ServiceState::Unknown;
            }
            let mut st = core::mem::zeroed::<ServiceStatus>();
            let ok = QueryServiceStatus(svc, &mut st);
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            if ok == 0 {
                return ServiceState::Unknown;
            }
            if st.current_state == SERVICE_RUNNING || st.current_state == SERVICE_START_PENDING {
                ServiceState::Running
            } else {
                ServiceState::Stopped
            }
        }
    }

    pub fn install(exe_path: &Path) -> Result<(), String> {
        let mut cmd_w: Vec<u16> = Vec::new();
        cmd_w.push(b'"' as u16);
        cmd_w.extend(exe_path.as_os_str().encode_wide());
        cmd_w.extend("\" admin_bgservice run\0".encode_utf16());

        let name_w = to_w(OS_SERVICE_NAME);
        let disp_w = to_w(SERVICE_DISPLAY_NAME);
        let mut desc_w = to_w(SERVICE_DESCRIPTION);

        unsafe {
            let scm = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ALL_ACCESS);
            if scm.is_null() {
                return Err(format!("OpenSCManagerW error {}", GetLastError()));
            }
            let svc = CreateServiceW(
                scm,
                name_w.as_ptr(),
                disp_w.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                cmd_w.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
            );
            if svc.is_null() {
                let err = GetLastError();
                CloseServiceHandle(scm);
                if err == ERROR_SERVICE_EXISTS || err == ERROR_SERVICE_MARKED_FOR_DELETE {
                    return Err(format!("service already exists (code {err})"));
                }
                return Err(format!("CreateServiceW error {err}"));
            }
            let mut desc = ServiceDescriptionW {
                description: desc_w.as_mut_ptr(),
            };
            let _ = ChangeServiceConfig2W(
                svc,
                SERVICE_CONFIG_DESCRIPTION,
                &mut desc as *mut _ as *mut c_void,
            );
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
        Ok(())
    }

    pub fn uninstall() -> Result<(), String> {
        unsafe {
            let scm = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ALL_ACCESS);
            if scm.is_null() {
                return Err(format!("OpenSCManagerW error {}", GetLastError()));
            }
            let name_w = to_w(OS_SERVICE_NAME);
            let svc = OpenServiceW(scm, name_w.as_ptr(), SERVICE_ALL_ACCESS);
            if svc.is_null() {
                CloseServiceHandle(scm);
                return Ok(());
            }
            let ok = DeleteService(svc);
            let err = GetLastError();
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            if ok == 0 && err != ERROR_SERVICE_MARKED_FOR_DELETE {
                return Err(format!("DeleteService error {err}"));
            }
            Ok(())
        }
    }

    pub fn start() -> Result<(), String> {
        unsafe {
            let scm = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ALL_ACCESS);
            if scm.is_null() {
                return Err(format!("OpenSCManagerW error {}", GetLastError()));
            }
            let name_w = to_w(OS_SERVICE_NAME);
            let svc = OpenServiceW(scm, name_w.as_ptr(), SERVICE_ALL_ACCESS);
            if svc.is_null() {
                let err = GetLastError();
                CloseServiceHandle(scm);
                return Err(format!("OpenServiceW error {err}"));
            }
            let ok = StartServiceW(svc, 0, ptr::null());
            let err = GetLastError();
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            if ok == 0 {
                return Err(format!("StartServiceW error {err}"));
            }
            Ok(())
        }
    }

    pub fn stop() -> Result<(), String> {
        unsafe {
            let scm = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ALL_ACCESS);
            if scm.is_null() {
                return Err(format!("OpenSCManagerW error {}", GetLastError()));
            }
            let name_w = to_w(OS_SERVICE_NAME);
            let svc = OpenServiceW(scm, name_w.as_ptr(), SERVICE_ALL_ACCESS);
            if svc.is_null() {
                let err = GetLastError();
                CloseServiceHandle(scm);
                return Err(format!("OpenServiceW error {err}"));
            }
            let mut st = core::mem::zeroed::<ServiceStatus>();
            let ok = ControlService(svc, SERVICE_CONTROL_STOP, &mut st);
            let err = GetLastError();
            if ok != 0 {
                let deadline = Instant::now() + Duration::from_secs(10);
                while Instant::now() < deadline {
                    if QueryServiceStatus(svc, &mut st) == 0 || st.current_state == SERVICE_STOPPED {
                        break;
                    }
                    thread::sleep(Duration::from_millis(200));
                }
            }
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            if ok == 0 {
                return Err(format!("ControlService stop error {err}"));
            }
            Ok(())
        }
    }
}

#[cfg(target_os = "windows")]
fn platform_status() -> ServiceState {
    win_scm::status()
}

#[cfg(target_os = "windows")]
fn platform_install(exe_path: &Path, _data_dir: &Path) -> Result<(), String> {
    win_scm::install(exe_path)
}

#[cfg(target_os = "windows")]
fn platform_uninstall() -> Result<(), String> {
    win_scm::uninstall()
}

#[cfg(target_os = "windows")]
fn platform_start() -> Result<(), String> {
    win_scm::start()
}

#[cfg(target_os = "windows")]
fn platform_stop() -> Result<(), String> {
    win_scm::stop()
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn platform_status() -> ServiceState {
    ServiceState::Unknown
}
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn platform_install(_exe_path: &Path, _data_dir: &Path) -> Result<(), String> {
    Err("unsupported platform".to_string())
}
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn platform_uninstall() -> Result<(), String> {
    Err("unsupported platform".to_string())
}
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn platform_start() -> Result<(), String> {
    Err("unsupported platform".to_string())
}
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn platform_stop() -> Result<(), String> {
    Err("unsupported platform".to_string())
}
