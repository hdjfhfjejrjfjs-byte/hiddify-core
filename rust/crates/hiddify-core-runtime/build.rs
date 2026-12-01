use std::env;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let core_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .expect("resolve hiddify-core root");

    let protos = [
        "v2/hcommon/common.proto",
        "v2/config/route_rule.proto",
        "v2/hiddifyoptions/hiddify_options.proto",
        "v2/hello/hello.proto",
        "v2/hello/hello_service.proto",
        "v2/hcore/hcore.proto",
        "v2/hcore/hcore_service.proto",
        "v2/hcore/adminbgservice/admin_bg.proto",
        "v2/hcore/adminbgservice/admin_bg_service.proto",
    ];

    let proto_paths: Vec<PathBuf> = protos.iter().map(|rel| core_root.join(rel)).collect();
    for p in &proto_paths {
        println!("cargo:rerun-if-changed={}", p.display());
    }

    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(&proto_paths, &[core_root.to_path_buf()])
        .expect("compile hiddify-core protobuf definitions");

    for var in [
        "HIDDIFY_BUILD_ID",
        "HIDDIFY_COMMIT",
        "HIDDIFY_VERSION",
        "HIDDIFY_SECRET_KEY",
        "PSIPHON_CONFIG_ENCRYPTED",
        "DIAGNOSTICS_PUBLIC_KEY",
    ] {
        println!("cargo:rerun-if-env-changed={var}");
    }

    let build_id = env::var("HIDDIFY_BUILD_ID")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "00000000-0000-4000-8000-hiddifycore5".to_string());
    let commit = env::var("HIDDIFY_COMMIT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "rust-v5".to_string());
    let version = env::var("HIDDIFY_VERSION")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "5.0.0".to_string());

    println!("cargo:rustc-env=HIDDIFY_EMBED_BUILD_ID={}", build_id.trim());
    println!("cargo:rustc-env=HIDDIFY_EMBED_COMMIT={}", commit.trim());
    println!("cargo:rustc-env=HIDDIFY_EMBED_VERSION={}", version.trim());
}
