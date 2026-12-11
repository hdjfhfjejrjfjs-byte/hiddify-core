//! Cross-platform privilege detection and one-shot elevation (`ExecuteCmd`),
//! matching `v2/hutils/windows_utils.go`, `linux_utils.go`, and `stub_utils.go`.

use std::env;
#[cfg(all(target_os = "linux", not(target_os = "android")))]
use std::path::Path;
#[cfg(all(target_os = "linux", not(target_os = "android")))]
use std::process::{Command, Stdio};

#[cfg(target_os = "windows")]
pub fn is_admin() -> bool {
    use core::ffi::c_void;
    use core::ptr;
    const WIN_BUILTIN_ADMINISTRATORS_SID: u32 = 26;

    #[link(name = "advapi32")]
    extern "system" {
        fn CreateWellKnownSid(
            well_known_sid_type: u32,
            domain_sid: *mut c_void,
            sid: *mut c_void,
            cb_sid: *mut u32,
        ) -> i32;
        fn CheckTokenMembership(
            token_handle: *mut c_void,
            sid_to_check: *mut c_void,
            is_member: *mut i32,
        ) -> i32;
    }

    let mut sid = [0u8; 68];
    let mut sid_len = sid.len() as u32;
    if unsafe {
        CreateWellKnownSid(
            WIN_BUILTIN_ADMINISTRATORS_SID,
            ptr::null_mut(),
            sid.as_mut_ptr() as *mut c_void,
            &mut sid_len,
        )
    } == 0
    {
        return false;
    }
    let mut is_member: i32 = 0;
    if unsafe { CheckTokenMembership(ptr::null_mut(), sid.as_mut_ptr() as *mut c_void, &mut is_member) } == 0 {
        return false;
    }
    is_member != 0
}

#[cfg(all(target_os = "linux", not(target_os = "android")))]
pub fn is_admin() -> bool {
    extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() == 0 }
}

#[cfg(target_os = "macos")]
pub fn is_admin() -> bool {
    extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() == 0 }
}

#[cfg(not(any(
    target_os = "windows",
    target_os = "macos",
    all(target_os = "linux", not(target_os = "android"))
)))]
pub fn is_admin() -> bool {
    false
}

#[cfg(target_os = "windows")]
pub fn tun_allowed() -> bool {
    is_admin()
}

#[cfg(target_os = "macos")]
pub fn tun_allowed() -> bool {
    is_admin()
}

#[cfg(all(target_os = "linux", not(target_os = "android")))]
pub fn tun_allowed() -> bool {
    if is_admin() {
        return true;
    }
    // Check CapEff bit 12 (`CAP_NET_ADMIN`) in `/proc/self/status` (portable across all Linux arches/libcs without raw syscall nr variance).
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(hex) = line.strip_prefix("CapEff:") {
                if let Ok(eff) = u64::from_str_radix(hex.trim(), 16) {
                    const CAP_NET_ADMIN: u64 = 12;
                    return (eff & (1u64 << CAP_NET_ADMIN)) != 0;
                }
            }
        }
    }
    false
}

#[cfg(not(any(
    target_os = "windows",
    target_os = "macos",
    all(target_os = "linux", not(target_os = "android"))
)))]
pub fn tun_allowed() -> bool {
    false
}

pub fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '"'))
    {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            out.push(ch);
            backslashes = 0;
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

pub fn format_windows_cmdline_args(args: &[&str]) -> String {
    args.iter()
        .map(|a| quote_windows_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(target_os = "windows")]
pub fn execute_cmd(executable_path: &str, _background: bool, args: &[&str]) -> Result<String, String> {
    use core::ffi::c_void;
    use core::ptr;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: *mut c_void,
            operation: *const u16,
            file: *const u16,
            parameters: *const u16,
            directory: *const u16,
            show_cmd: i32,
        ) -> isize;
    }

    let cwd = env::current_dir().map_err(|e| e.to_string())?;
    let verb_w: Vec<u16> = "runas\0".encode_utf16().collect();
    let exe_w: Vec<u16> = executable_path.encode_utf16().chain(core::iter::once(0)).collect();
    let arg_w: Vec<u16> = format_windows_cmdline_args(args)
        .encode_utf16()
        .chain(core::iter::once(0))
        .collect();
    let cwd_w: Vec<u16> = cwd.as_os_str().encode_wide().chain(core::iter::once(0)).collect();

    let rc = unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            verb_w.as_ptr(),
            exe_w.as_ptr(),
            arg_w.as_ptr(),
            cwd_w.as_ptr(),
            0, // SW_HIDE
        )
    };
    if rc <= 32 {
        return Err(format!("ShellExecuteW failed with code {rc}"));
    }
    Ok(String::new())
}

#[cfg(all(target_os = "linux", not(target_os = "android")))]
pub fn execute_cmd(executable_path: &str, background: bool, args: &[&str]) -> Result<String, String> {
    let cwd = Path::new(executable_path)
        .parent()
        .unwrap_or_else(|| Path::new("."));
    let mut exe = executable_path.to_string();
    if let Ok(appimage) = env::var("APPIMAGE") {
        if !appimage.is_empty() {
            exe = appimage;
            if !background {
                return Err("appimage cannot have service".to_string());
            }
        }
    }

    let candidates: [(&str, &[&str]); 2] = [
        ("pkexec", &[]),
        ("sudo", &["-n"]),
    ];

    let mut last_err = String::from("elevation failed");
    for (prog, prefix) in candidates {
        let mut cmd = Command::new(prog);
        cmd.args(prefix).arg(&exe).args(args);
        cmd.current_dir(cwd);
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::inherit());
        cmd.stderr(Stdio::inherit());
        if let Ok(owner) = env::var("USER") {
            if !owner.is_empty() {
                cmd.env("HIDDIFY_TUNNEL_OWNER", owner);
            }
        }
        if background {
            match cmd.spawn() {
                Ok(_) => return Ok("Ok".to_string()),
                Err(e) => last_err = e.to_string(),
            }
        } else {
            match cmd.status() {
                Ok(st) if st.success() => return Ok("Ok".to_string()),
                Ok(st) if prog == "pkexec" && matches!(st.code(), Some(126) | Some(127)) => {
                    return Err(format!(
                        "permission denied: authentication dismissed or not authorized ({st})"
                    ));
                }
                Ok(st) => last_err = format!("exit status {st}"),
                Err(e) => last_err = e.to_string(),
            }
        }
    }
    Err(format!("error elevating tunnel service install: {last_err}"))
}

#[cfg(not(any(target_os = "windows", all(target_os = "linux", not(target_os = "android")))))]
pub fn execute_cmd(_executable_path: &str, _background: bool, _args: &[&str]) -> Result<String, String> {
    Err(format!("not supported on {}", env::consts::OS))
}
