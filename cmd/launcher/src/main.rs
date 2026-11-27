//! Unified minimal `#![no_std]` cross-platform launcher for `hiddify-core`.
//!
//! Built across all desktop targets from one source with zero external crate dependencies:
//! - Windows (`HiddifyCore.exe` console, `HiddifyAdmin.exe` GUI + UAC manifest, `HiddifyCoreEngine.exe` GUI)
//! - macOS (`Contents/Helpers/Hiddify Core.app` with AppKit check-in and App Nap activity lock)
//! - Linux (`HiddifyCli` with `$ORIGIN/lib` runpath linking `hiddify-core.so`)

#![no_std]
#![no_main]
#![cfg_attr(all(target_os = "windows", feature = "gui"), windows_subsystem = "windows")]
#![cfg_attr(
    all(target_os = "windows", not(feature = "gui")),
    windows_subsystem = "console"
)]

use core::ffi::c_void;
#[cfg(any(target_os = "windows", has_launcher_library, feature = "macos_app"))]
use core::ptr;

type ParseCliFn = unsafe extern "C" fn(argc: i32, argv: *mut *mut u8) -> *mut u8;
type FreeStringFn = unsafe extern "C" fn(str: *mut u8);

struct CoreLib {
    parse_cli: ParseCliFn,
    free_string: Option<FreeStringFn>,
}

#[cfg(not(has_launcher_library))]
extern "C" {
    fn parseCli(argc: i32, argv: *mut *mut u8) -> *mut u8;
    fn freeString(str: *mut u8);
}

#[cfg(any(not(feature = "gui"), all(unix, has_launcher_library)))]
unsafe fn c_strlen(mut s: *const u8) -> usize {
    if s.is_null() {
        return 0;
    }
    let mut len = 0usize;
    while *s != 0 {
        len += 1;
        s = s.add(1);
    }
    len
}

// ============================================================================
// Windows implementation
// ============================================================================
#[cfg(target_os = "windows")]
mod platform {
    use super::*;

    #[cfg(has_launcher_library)]
    type HMODULE = *mut c_void;
    type HANDLE = *mut c_void;
    #[cfg(has_launcher_library)]
    type FARPROC = *mut c_void;
    type DWORD = u32;
    type BOOL = i32;

    const CP_UTF8: u32 = 65001;
    const HEAP_ZERO_MEMORY: DWORD = 0x0000_0008;
    #[cfg(not(feature = "gui"))]
    const STD_OUTPUT_HANDLE: DWORD = (-11i32) as u32;
    #[cfg(has_launcher_library)]
    const LOAD_WITH_ALTERED_SEARCH_PATH: DWORD = 0x0000_0008;
    #[cfg(has_launcher_library)]
    const MAX_PATH_BUF: usize = 520;

    extern "system" {
        fn GetCommandLineW() -> *const u16;
        fn CommandLineToArgvW(cmd_line: *const u16, num_args: *mut i32) -> *mut *mut u16;
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
        fn WideCharToMultiByte(
            code_page: u32,
            flags: DWORD,
            wide_str: *const u16,
            wide_len: i32,
            multi_str: *mut u8,
            multi_len: i32,
            default_char: *const u8,
            used_default: *mut BOOL,
        ) -> i32;
        fn GetProcessHeap() -> HANDLE;
        fn HeapAlloc(heap: HANDLE, flags: DWORD, bytes: usize) -> *mut c_void;
        #[cfg(not(feature = "gui"))]
        fn GetStdHandle(std_handle: DWORD) -> HANDLE;
        #[cfg(not(feature = "gui"))]
        fn WriteFile(
            file: HANDLE,
            buf: *const u8,
            bytes_to_write: DWORD,
            bytes_written: *mut DWORD,
            overlapped: *mut c_void,
        ) -> BOOL;
        pub fn ExitProcess(exit_code: u32) -> !;
        #[cfg(has_launcher_library)]
        fn GetModuleFileNameW(module: HMODULE, filename: *mut u16, size: DWORD) -> DWORD;
        #[cfg(has_launcher_library)]
        fn GetFullPathNameW(
            filename: *const u16,
            buf_len: DWORD,
            buf: *mut u16,
            file_part: *mut *mut u16,
        ) -> DWORD;
        #[cfg(has_launcher_library)]
        fn SetDllDirectoryW(path_name: *const u16) -> BOOL;
        #[cfg(has_launcher_library)]
        fn LoadLibraryExW(filename: *const u16, file: HANDLE, flags: DWORD) -> HMODULE;
        #[cfg(has_launcher_library)]
        fn GetProcAddress(module: HMODULE, proc_name: *const u8) -> FARPROC;
    }

    #[cfg(has_launcher_library)]
    pub unsafe fn load_core_lib() -> Option<CoreLib> {
        let rel = env!("HIDDIFY_LAUNCHER_LIBRARY");
        let mut path = [0u16; MAX_PATH_BUF];
        let mut full = [0u16; MAX_PATH_BUF];
        let n = GetModuleFileNameW(ptr::null_mut(), path.as_mut_ptr(), MAX_PATH_BUF as DWORD) as usize;
        if n == 0 || n >= MAX_PATH_BUF {
            return None;
        }
        let mut slash_idx = None;
        let mut i = 0usize;
        while i < n {
            if path[i] == b'\\' as u16 || path[i] == b'/' as u16 {
                slash_idx = Some(i);
            }
            i += 1;
        }
        let mut pos = slash_idx? + 1;
        for ch in rel.encode_utf16() {
            if pos + 1 >= MAX_PATH_BUF {
                return None;
            }
            path[pos] = if ch == b'/' as u16 { b'\\' as u16 } else { ch };
            pos += 1;
        }
        path[pos] = 0;

        let full_len = GetFullPathNameW(
            path.as_ptr(),
            MAX_PATH_BUF as DWORD,
            full.as_mut_ptr(),
            ptr::null_mut(),
        ) as usize;
        if full_len == 0 || full_len >= MAX_PATH_BUF {
            return None;
        }

        let mut dir = [0u16; MAX_PATH_BUF];
        let mut j = 0usize;
        let mut dir_slash = None;
        while j < full_len {
            dir[j] = full[j];
            if dir[j] == b'\\' as u16 || dir[j] == b'/' as u16 {
                dir_slash = Some(j);
            }
            j += 1;
        }
        let ds = dir_slash?;
        dir[ds] = 0;
        let _ = SetDllDirectoryW(dir.as_ptr());

        let core = LoadLibraryExW(full.as_ptr(), ptr::null_mut(), LOAD_WITH_ALTERED_SEARCH_PATH);
        if core.is_null() {
            return None;
        }
        let parse_sym = GetProcAddress(core, b"parseCli\0".as_ptr());
        if parse_sym.is_null() {
            return None;
        }
        let free_sym = GetProcAddress(core, b"freeString\0".as_ptr());
        Some(CoreLib {
            parse_cli: core::mem::transmute::<FARPROC, ParseCliFn>(parse_sym),
            free_string: if free_sym.is_null() {
                None
            } else {
                Some(core::mem::transmute::<FARPROC, FreeStringFn>(free_sym))
            },
        })
    }

    #[cfg(not(has_launcher_library))]
    pub unsafe fn load_core_lib() -> Option<CoreLib> {
        Some(CoreLib {
            parse_cli: parseCli,
            free_string: Some(freeString),
        })
    }

    unsafe fn wide_to_utf8(heap: HANDLE, w: *const u16) -> *mut u8 {
        let n = WideCharToMultiByte(
            CP_UTF8,
            0,
            w,
            -1,
            ptr::null_mut(),
            0,
            ptr::null(),
            ptr::null_mut(),
        );
        let alloc_len = if n > 0 { n as usize } else { 1 };
        let buf = HeapAlloc(heap, HEAP_ZERO_MEMORY, alloc_len) as *mut u8;
        if buf.is_null() {
            return ptr::null_mut();
        }
        if n > 0 {
            let _ = WideCharToMultiByte(
                CP_UTF8,
                0,
                w,
                -1,
                buf,
                n,
                ptr::null(),
                ptr::null_mut(),
            );
        } else {
            *buf = 0;
        }
        buf
    }

    pub unsafe fn utf8_arguments(argc_out: *mut i32) -> *mut *mut u8 {
        let mut argc: i32 = 0;
        let wargv = CommandLineToArgvW(GetCommandLineW(), &mut argc);
        if wargv.is_null() || argc < 1 {
            return ptr::null_mut();
        }
        let heap = GetProcessHeap();
        if heap.is_null() {
            let _ = LocalFree(wargv as *mut c_void);
            return ptr::null_mut();
        }
        let argv = HeapAlloc(
            heap,
            HEAP_ZERO_MEMORY,
            (argc as usize + 1) * core::mem::size_of::<*mut u8>(),
        ) as *mut *mut u8;
        if argv.is_null() {
            let _ = LocalFree(wargv as *mut c_void);
            return ptr::null_mut();
        }
        let mut i = 0usize;
        while i < argc as usize {
            let s = wide_to_utf8(heap, *wargv.add(i));
            if s.is_null() {
                let _ = LocalFree(wargv as *mut c_void);
                return ptr::null_mut();
            }
            *argv.add(i) = s;
            i += 1;
        }
        let _ = LocalFree(wargv as *mut c_void);
        *argc_out = argc;
        argv
    }

    #[cfg(not(feature = "gui"))]
    pub unsafe fn write_stdout(buf: *const u8, len: usize) {
        if len == 0 {
            return;
        }
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        if handle.is_null() {
            return;
        }
        let mut written: DWORD = 0;
        let _ = WriteFile(
            handle,
            buf,
            len as DWORD,
            &mut written,
            ptr::null_mut(),
        );
    }
}

// ============================================================================
// Unix (macOS & Linux) implementation
// ============================================================================
#[cfg(unix)]
mod platform {
    use super::*;

    #[cfg(has_launcher_library)]
    const RTLD_NOW: i32 = 2;
    #[cfg(all(target_os = "macos", has_launcher_library))]
    const PATH_MAX: usize = 1024;
    #[cfg(all(target_os = "linux", has_launcher_library))]
    const PATH_MAX: usize = 4096;

    extern "C" {
        pub fn abort() -> !;
        #[cfg(any(has_launcher_library, all(target_os = "linux", not(feature = "gui"))))]
        pub fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
        #[cfg(has_launcher_library)]
        fn realpath(file_name: *const u8, resolved_name: *mut u8) -> *mut u8;
        #[cfg(has_launcher_library)]
        fn dlopen(filename: *const u8, flags: i32) -> *mut c_void;
        #[cfg(has_launcher_library)]
        fn dlsym(handle: *mut c_void, symbol: *const u8) -> *mut c_void;
        #[cfg(has_launcher_library)]
        fn dlerror() -> *const u8;
        #[cfg(all(target_os = "macos", has_launcher_library))]
        fn _NSGetExecutablePath(buf: *mut u8, bufsize: *mut u32) -> i32;
        #[cfg(all(target_os = "linux", has_launcher_library))]
        fn readlink(path: *const u8, buf: *mut u8, bufsiz: usize) -> isize;
    }

    #[cfg(has_launcher_library)]
    unsafe fn executable_path(buf: &mut [u8; PATH_MAX]) -> Option<usize> {
        #[cfg(target_os = "macos")]
        {
            let mut size = PATH_MAX as u32;
            if _NSGetExecutablePath(buf.as_mut_ptr(), &mut size) != 0 {
                return None;
            }
            Some(c_strlen(buf.as_ptr()))
        }
        #[cfg(target_os = "linux")]
        {
            let n = readlink(
                b"/proc/self/exe\0".as_ptr(),
                buf.as_mut_ptr(),
                PATH_MAX - 1,
            );
            if n <= 0 {
                return None;
            }
            let len = n as usize;
            buf[len] = 0;
            Some(len)
        }
    }

    #[cfg(has_launcher_library)]
    pub unsafe fn load_core_lib() -> Option<CoreLib> {
        let rel = env!("HIDDIFY_LAUNCHER_LIBRARY").as_bytes();
        let mut exe = [0u8; PATH_MAX];
        let exe_len = executable_path(&mut exe)?;
        let mut slash_idx = None;
        let mut i = 0usize;
        while i < exe_len {
            if exe[i] == b'/' {
                slash_idx = Some(i);
            }
            i += 1;
        }
        let dir_len = slash_idx? + 1;
        let mut combined = [0u8; PATH_MAX * 2];
        if dir_len + rel.len() + 1 > combined.len() {
            return None;
        }
        ptr::copy_nonoverlapping(exe.as_ptr(), combined.as_mut_ptr(), dir_len);
        ptr::copy_nonoverlapping(rel.as_ptr(), combined.as_mut_ptr().add(dir_len), rel.len());
        combined[dir_len + rel.len()] = 0;

        let mut resolved = [0u8; PATH_MAX];
        if realpath(combined.as_ptr(), resolved.as_mut_ptr()).is_null() {
            return None;
        }

        let core = dlopen(resolved.as_ptr(), RTLD_NOW);
        if core.is_null() {
            let err = dlerror();
            if !err.is_null() {
                let _ = write(2, err as *const c_void, c_strlen(err));
                let _ = write(2, b"\n".as_ptr() as *const c_void, 1);
            }
            return None;
        }

        let parse_sym = dlsym(core, b"parseCli\0".as_ptr());
        if parse_sym.is_null() {
            return None;
        }
        let free_sym = dlsym(core, b"freeString\0".as_ptr());
        Some(CoreLib {
            parse_cli: core::mem::transmute::<*mut c_void, ParseCliFn>(parse_sym),
            free_string: if free_sym.is_null() {
                None
            } else {
                Some(core::mem::transmute::<*mut c_void, FreeStringFn>(free_sym))
            },
        })
    }

    #[cfg(not(has_launcher_library))]
    pub unsafe fn load_core_lib() -> Option<CoreLib> {
        Some(CoreLib {
            parse_cli: parseCli,
            free_string: Some(freeString),
        })
    }

    #[cfg(all(target_os = "macos", feature = "macos_app"))]
    pub unsafe fn become_background_app() {
        // NSActivityUserInitiatedAllowingIdleSystemSleep: prevents App Nap from throttling I/O and
        // scheduling priority while still allowing idle system sleep (hiddify-app#2343).
        const HIDDIFY_ACTIVITY_OPTIONS: u64 = 0x00FF_FFFFu64 & !(1u64 << 20);
        const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

        extern "C" {
            fn objc_getClass(name: *const u8) -> *mut c_void;
            fn sel_registerName(str: *const u8) -> *mut c_void;
            fn objc_msgSend();
            fn CFStringCreateWithCString(
                alloc: *const c_void,
                c_str: *const u8,
                encoding: u32,
            ) -> *mut c_void;
        }

        let application = objc_getClass(b"NSApplication\0".as_ptr());
        let process_info = objc_getClass(b"NSProcessInfo\0".as_ptr());
        if application.is_null() || process_info.is_null() {
            return;
        }

        let send0 = core::mem::transmute::<
            *const (),
            unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void,
        >(objc_msgSend as *const ());
        let send_activity = core::mem::transmute::<
            *const (),
            unsafe extern "C" fn(*mut c_void, *mut c_void, u64, *mut c_void) -> *mut c_void,
        >(objc_msgSend as *const ());

        let _ = send0(application, sel_registerName(b"sharedApplication\0".as_ptr()));
        let info = send0(process_info, sel_registerName(b"processInfo\0".as_ptr()));
        if info.is_null() {
            return;
        }
        let reason = CFStringCreateWithCString(
            ptr::null(),
            b"Hiddify core\0".as_ptr(),
            K_CF_STRING_ENCODING_UTF8,
        );
        if reason.is_null() {
            return;
        }
        let activity = send_activity(
            info,
            sel_registerName(b"beginActivityWithOptions:reason:\0".as_ptr()),
            HIDDIFY_ACTIVITY_OPTIONS,
            reason,
        );
        if !activity.is_null() {
            // Kept alive for the lifetime of the helper process.
            let _ = send0(activity, sel_registerName(b"retain\0".as_ptr()));
        }
    }
}

unsafe fn run(argc: i32, argv: *mut *mut u8) -> i32 {
    let Some(lib) = platform::load_core_lib() else {
        return 3;
    };
    if argv.is_null() {
        return 1;
    }
    #[cfg(feature = "gui")]
    if argc < 2 {
        return 2; // nothing to do without a command
    }

    let result = (lib.parse_cli)(argc, argv);
    let has_err = !result.is_null() && *result != 0;

    #[cfg(all(target_os = "windows", not(feature = "gui")))]
    if has_err {
        platform::write_stdout(result, c_strlen(result));
        platform::write_stdout(b"\n".as_ptr(), 1);
    }

    #[cfg(all(target_os = "linux", not(feature = "gui")))]
    if has_err {
        let _ = platform::write(1, result as *const c_void, c_strlen(result));
        let _ = platform::write(1, b"\n".as_ptr() as *const c_void, 1);
    }

    if !result.is_null() {
        if let Some(free_fn) = lib.free_string {
            free_fn(result);
        }
    }

    if has_err { 1 } else { 0 }
}

#[cfg(all(target_os = "windows", feature = "gui"))]
#[no_mangle]
pub unsafe extern "system" fn WinMain(
    _h_instance: *mut c_void,
    _h_prev_instance: *mut c_void,
    _lp_cmd_line: *mut u8,
    _n_cmd_show: i32,
) -> i32 {
    let mut argc: i32 = 0;
    let argv = platform::utf8_arguments(&mut argc);
    run(argc, argv)
}

#[cfg(all(target_os = "windows", not(feature = "gui")))]
#[no_mangle]
pub unsafe extern "C" fn main() -> i32 {
    let mut argc: i32 = 0;
    let argv = platform::utf8_arguments(&mut argc);
    run(argc, argv)
}

#[cfg(unix)]
#[no_mangle]
pub unsafe extern "C" fn main(argc: i32, argv: *mut *mut u8) -> i32 {
    #[cfg(all(target_os = "macos", feature = "macos_app"))]
    platform::become_background_app();
    run(argc, argv)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    #[cfg(target_os = "windows")]
    unsafe {
        platform::ExitProcess(101)
    }
    #[cfg(unix)]
    unsafe {
        platform::abort()
    }
}
