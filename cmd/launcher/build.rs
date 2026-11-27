use std::env;

fn main() {
    println!("cargo:rustc-check-cfg=cfg(has_launcher_library)");
    println!("cargo:rerun-if-env-changed=HIDDIFY_LAUNCHER_LIBRARY");
    println!("cargo:rerun-if-env-changed=HIDDIFY_CORE_LIB_DIR");
    println!("cargo:rerun-if-env-changed=HIDDIFY_CORE_LIB_FILE");
    println!("cargo:rerun-if-env-changed=HIDDIFY_WINRES_SYSO");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let launcher_lib = env::var("HIDDIFY_LAUNCHER_LIBRARY").unwrap_or_default();
    let core_lib_dir = env::var("HIDDIFY_CORE_LIB_DIR").unwrap_or_default();
    let core_lib_file = env::var("HIDDIFY_CORE_LIB_FILE").unwrap_or_default();
    let winres_syso = env::var("HIDDIFY_WINRES_SYSO").unwrap_or_default();

    let has_dlopen_path = !launcher_lib.trim().is_empty();
    if has_dlopen_path {
        println!("cargo:rustc-cfg=has_launcher_library");
    }

    if !core_lib_dir.trim().is_empty() {
        println!("cargo:rustc-link-search=native={}", core_lib_dir.trim());
    }

    match target_os.as_str() {
        "windows" => {
            println!("cargo:rustc-link-lib=dylib=kernel32");
            println!("cargo:rustc-link-lib=dylib=shell32");
            if target_env == "msvc" {
                println!("cargo:rustc-link-lib=dylib=msvcrt");
            }
            if !has_dlopen_path {
                let file = if core_lib_file.trim().is_empty() {
                    "hiddify-core.dll"
                } else {
                    core_lib_file.trim()
                };
                if target_env == "gnu" {
                    println!("cargo:rustc-link-lib=dylib:+verbatim={file}");
                } else {
                    let stem = file.strip_suffix(".dll").unwrap_or(file);
                    println!("cargo:rustc-link-lib=dylib={stem}");
                }
            }
            if !winres_syso.trim().is_empty() {
                let syso = winres_syso.trim();
                println!("cargo:rerun-if-changed={syso}");
                println!("cargo:rustc-link-arg-bins={syso}");
            }
        }
        "macos" => {
            println!("cargo:rustc-link-lib=dylib=System");
            if env::var_os("CARGO_FEATURE_MACOS_APP").is_some() {
                println!("cargo:rustc-link-lib=dylib=objc");
                println!("cargo:rustc-link-lib=framework=CoreFoundation");
                println!("cargo:rustc-link-lib=framework=Foundation");
                println!("cargo:rustc-link-lib=framework=AppKit");
            }
            if !has_dlopen_path {
                if core_lib_dir.trim().is_empty() {
                    panic!("HIDDIFY_LAUNCHER_LIBRARY must name the core library on macOS");
                }
                let file = if core_lib_file.trim().is_empty() {
                    "hiddify-core.dylib"
                } else {
                    core_lib_file.trim()
                };
                println!("cargo:rustc-link-lib=dylib:+verbatim={file}");
            }
        }
        "linux" => {
            println!("cargo:rustc-link-lib=dylib=c");
            if has_dlopen_path {
                println!("cargo:rustc-link-lib=dylib=dl");
            } else {
                let file = if core_lib_file.trim().is_empty() {
                    "hiddify-core.so"
                } else {
                    core_lib_file.trim()
                };
                println!("cargo:rustc-link-lib=dylib:+verbatim={file}");
                println!("cargo:rustc-link-arg-bins=-Wl,-rpath,$ORIGIN/lib");
            }
        }
        _ => {}
    }
}
