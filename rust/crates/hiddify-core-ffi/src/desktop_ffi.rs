//! Desktop C-ABI (`desktop.h`) exported by `hiddify-core.dylib` / `libhiddify-core.so` / `hiddify-core.dll`.
//!
//! All returned `char*` pointers are allocated via `libc::malloc` so they can be safely freed
//! by EITHER `freeString(ptr)` (Dart FFI) OR `libc::free(ptr)` (`macos/Runner/AppDelegate.swift`).

use std::ffi::{CStr, c_char, c_int, c_longlong, c_void};
use std::panic::{self, AssertUnwindSafe};
use std::ptr;

use hiddify_core_runtime::proto::hcore::{SetupMode, SetupRequest, StartRequest};
use hiddify_core_runtime::{global_core, parse_cli, start_standalone_core_grpc_server};

pub fn alloc_malloc_c_str(s: &str) -> *mut c_char {
    // Strip interior NUL bytes so C consumers see the full message
    let clean: Vec<u8> = s.bytes().filter(|&b| b != 0).collect();
    let total = clean.len() + 1;
    unsafe {
        let raw = libc::malloc(total) as *mut u8;
        if raw.is_null() {
            return ptr::null_mut();
        }
        if !clean.is_empty() {
            ptr::copy_nonoverlapping(clean.as_ptr(), raw, clean.len());
        }
        *raw.add(clean.len()) = 0;
        raw as *mut c_char
    }
}

pub unsafe fn c_str_to_string(ptr: *const c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    CStr::from_ptr(ptr).to_string_lossy().into_owned()
}

fn empty_or_err_c(res: Result<(), String>) -> *mut c_char {
    match res {
        Ok(()) => alloc_malloc_c_str(""),
        Err(err) => alloc_malloc_c_str(&err),
    }
}

#[no_mangle]
pub unsafe extern "C" fn parseCli(argc: c_int, argv: *mut *mut c_char) -> *mut c_char {
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
        if argc <= 1 || argv.is_null() {
            return Ok(());
        }
        let mut args = Vec::with_capacity((argc - 1) as usize);
        for idx in 1..(argc as usize) {
            let arg_ptr = *argv.add(idx);
            args.push(c_str_to_string(arg_ptr));
        }
        parse_cli(&args)
    }));
    match outcome {
        Ok(res) => empty_or_err_c(res),
        Err(_) => alloc_malloc_c_str("panic in parseCli"),
    }
}

#[no_mangle]
pub extern "C" fn cleanup() {}

#[no_mangle]
pub unsafe extern "C" fn setup(
    base_dir: *mut c_char,
    working_dir: *mut c_char,
    temp_dir: *mut c_char,
    mode: c_int,
    listen: *mut c_char,
    secret: *mut c_char,
    status_port: c_longlong,
    debug: u8,
) -> *mut c_char {
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
        let req = SetupRequest {
            base_path: c_str_to_string(base_dir),
            working_dir: c_str_to_string(working_dir),
            temp_dir: c_str_to_string(temp_dir),
            flutter_status_port: status_port as i64,
            listen: c_str_to_string(listen),
            secret: c_str_to_string(secret),
            debug: debug != 0,
            mode,
            fix_android_stack: false,
        };
        global_core().setup(&req, None)
    }));
    match outcome {
        Ok(res) => empty_or_err_c(res),
        Err(_) => alloc_malloc_c_str("panic in setup"),
    }
}

#[no_mangle]
pub unsafe extern "C" fn freeString(str_ptr: *mut c_char) {
    if !str_ptr.is_null() {
        libc::free(str_ptr as *mut c_void);
    }
}

#[no_mangle]
pub unsafe extern "C" fn start(config_path: *mut c_char, disable_memory_limit: u8) -> *mut c_char {
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
        let req = StartRequest {
            config_path: c_str_to_string(config_path),
            enable_old_command_server: true,
            disable_memory_limit: disable_memory_limit != 0,
            ..Default::default()
        };
        let _ = global_core().queue_start_background(req);
        Ok(())
    }));
    match outcome {
        Ok(res) => empty_or_err_c(res),
        Err(_) => alloc_malloc_c_str("panic in start"),
    }
}

#[no_mangle]
pub extern "C" fn stop() -> *mut c_char {
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
        let mgr = global_core();
        let mgr_c = mgr.clone();
        mgr.rt
            .block_on(async move { mgr_c.stop_service_wait().await })
            .map(|_| ())
    }));
    match outcome {
        Ok(res) => empty_or_err_c(res),
        Err(_) => alloc_malloc_c_str("panic in stop"),
    }
}

#[no_mangle]
pub unsafe extern "C" fn restart(
    config_path: *mut c_char,
    disable_memory_limit: u8,
) -> *mut c_char {
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
        let req = StartRequest {
            config_path: c_str_to_string(config_path),
            enable_old_command_server: true,
            disable_memory_limit: disable_memory_limit != 0,
            ..Default::default()
        };
        let _ = global_core().queue_restart_background(req);
        Ok(())
    }));
    match outcome {
        Ok(res) => empty_or_err_c(res),
        Err(_) => alloc_malloc_c_str("panic in restart"),
    }
}

#[no_mangle]
pub extern "C" fn GetServerPublicKey() -> *mut c_char {
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
        global_core()
            .mtls
            .server_public_key_pem()
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_default()
    }));
    match outcome {
        Ok(pem) => alloc_malloc_c_str(&pem),
        Err(_) => alloc_malloc_c_str(""),
    }
}

#[no_mangle]
pub unsafe extern "C" fn AddGrpcClientPublicKey(client_public_key: *mut c_char) -> *mut c_char {
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
        let pem = c_str_to_string(client_public_key);
        global_core()
            .mtls
            .add_client_certificate_pem(pem.as_bytes())
    }));
    match outcome {
        Ok(res) => empty_or_err_c(res),
        Err(_) => alloc_malloc_c_str("panic in AddGrpcClientPublicKey"),
    }
}

#[no_mangle]
pub extern "C" fn closeGrpc(mode: c_int) {
    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
        let setup_mode = SetupMode::try_from(mode).unwrap_or(SetupMode::Old);
        if let Some(tok) = global_core().grpc_servers.lock().remove(&(setup_mode as i32)) {
            tok.cancel();
        }
    }));
}

#[no_mangle]
pub unsafe extern "C" fn StartCoreGrpcServer(listen_address: *mut c_char) -> *mut c_char {
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
        let addr = c_str_to_string(listen_address);
        let mgr = global_core();
        start_standalone_core_grpc_server(mgr, &addr).map(|_| ())
    }));
    match outcome {
        Ok(res) => empty_or_err_c(res),
        Err(_) => alloc_malloc_c_str("panic in StartCoreGrpcServer"),
    }
}
