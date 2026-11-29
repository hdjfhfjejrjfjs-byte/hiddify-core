//! Windows `HiddifyAdmin.exe` binary (`GUI` subsystem, `requireAdministrator` manifest).
//!
//! Handles `admin_bgservice` / `tunnel` `install`/`uninstall`/`start`/`stop` in 100% pure Rust
//! without importing or loading `hiddify-core.dll`. If invoked by Windows SCM for `run`, lazily
//! loads `hiddify-core.dll` via `LoadLibraryExW` and delegates to `parseCli`.

#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use std::env;
use std::process;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() <= 1 {
        process::exit(2);
    }
    if let Some(code) = hiddify_service_ctl::try_dispatch_cli(&args) {
        process::exit(code);
    }
    #[cfg(target_os = "windows")]
    {
        process::exit(windows_fallback::run_core_dll(&args));
    }
    #[cfg(not(target_os = "windows"))]
    {
        process::exit(2);
    }
}

#[cfg(target_os = "windows")]
mod windows_fallback {
    use core::ffi::c_void;
    use std::env;
    use std::ffi::CString;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    type ParseCliFn = unsafe extern "C" fn(argc: i32, argv: *mut *mut u8) -> *mut u8;
    type FreeStringFn = unsafe extern "C" fn(s: *mut u8);

    const LOAD_WITH_ALTERED_SEARCH_PATH: u32 = 0x0000_0008;

    #[link(name = "kernel32")]
    extern "system" {
        fn SetDllDirectoryW(path_name: *const u16) -> i32;
        fn LoadLibraryExW(filename: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, proc_name: *const u8) -> *mut c_void;
    }

    pub fn run_core_dll(args: &[String]) -> i32 {
        let Ok(exe) = env::current_exe() else {
            return 127;
        };
        let Some(dir) = exe.parent() else {
            return 127;
        };
        let mut dir_w: Vec<u16> = dir.as_os_str().encode_wide().collect();
        dir_w.push(0);
        let dll_path = dir.join("hiddify-core.dll");
        let mut dll_w: Vec<u16> = dll_path.as_os_str().encode_wide().collect();
        dll_w.push(0);

        unsafe {
            let _ = SetDllDirectoryW(dir_w.as_ptr());
            let module =
                LoadLibraryExW(dll_w.as_ptr(), ptr::null_mut(), LOAD_WITH_ALTERED_SEARCH_PATH);
            if module.is_null() {
                return 127;
            }
            let parse_sym = GetProcAddress(module, b"parseCli\0".as_ptr());
            if parse_sym.is_null() {
                return 127;
            }
            let free_sym = GetProcAddress(module, b"freeString\0".as_ptr());
            let parse_cli: ParseCliFn = core::mem::transmute(parse_sym);
            let free_str: Option<FreeStringFn> = if free_sym.is_null() {
                None
            } else {
                Some(core::mem::transmute(free_sym))
            };

            let cstrings: Vec<CString> = args
                .iter()
                .map(|a| CString::new(a.as_bytes()).unwrap_or_default())
                .collect();
            let mut ptrs: Vec<*mut u8> = cstrings
                .iter()
                .map(|c| c.as_ptr() as *mut u8)
                .collect();
            ptrs.push(ptr::null_mut());

            let res = parse_cli(cstrings.len() as i32, ptrs.as_mut_ptr());
            if res.is_null() {
                return 0;
            }
            let is_empty = *res == 0;
            if let Some(f) = free_str {
                f(res);
            }
            if is_empty { 0 } else { 1 }
        }
    }
}
