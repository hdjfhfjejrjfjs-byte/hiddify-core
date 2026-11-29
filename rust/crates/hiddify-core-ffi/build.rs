use std::env;

fn main() {
    println!("cargo:rerun-if-env-changed=HIDDIFY_WINRES_SYSO");
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "windows" {
        if let Ok(syso) = env::var("HIDDIFY_WINRES_SYSO") {
            let trimmed = syso.trim();
            if !trimmed.is_empty() {
                println!("cargo:rerun-if-changed={trimmed}");
                println!("cargo:rustc-link-arg-bin=hiddify-admin={trimmed}");
            }
        }
    }
}
