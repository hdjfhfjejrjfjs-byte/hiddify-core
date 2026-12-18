use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, SystemTime};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use hiddify_config_conv::builder::options::{BuildContext, HiddifyOptions};
use hiddify_config_conv::builder::{build_config, default_clash_api_secret};
use hiddify_config_conv::xray::share_links_to_xray_json;
use hiddify_service_ctl::{host_has_ipv4, is_admin, process_alive, raise_priority, try_dispatch_cli};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use serde::Deserialize;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tonic::transport::{Endpoint, Uri};
use tower::service_fn;

use crate::mtls::build_pinned_mtls_client_config;
use crate::proto::hcore::core_client::CoreClient;
use crate::proto::hcore::{AppControlRequest, SetupMode, SetupRequest, StartRequest};
use crate::state::{
    build_id, core_commit, core_version, global_core, parse_and_validate_profile,
};
use crate::tunnel::{cleanup_service_leftovers, run_admin_bg_daemon, run_foreground_service};

pub const CORE_READY_PREFIX: &str = "HIDDIFY_CORE_READY ";
pub const CORE_LISTEN_PREFIX: &str = "HIDDIFY_CORE_LISTEN ";
pub const CORE_ERROR_PREFIX: &str = "HIDDIFY_CORE_ERROR ";
pub const CORE_SERVICE_READY_LINE: &str = "HIDDIFY_SERVICE_READY";
pub const CORE_SECRET_ENV: &str = "HIDDIFY_CORE_SECRET";
pub const APP_CONTROL_FILE: &str = "app-control.json";

/// Executes CLI subcommands passed via `HiddifyCli` or `parseCli(argc, argv)`.
/// Note: `args` here does NOT include `argv[0]` (matching Go's `cmd.ParseCli(args[1:])`),
/// though a leading `--tunnel` flag is also normalized cleanly.
pub fn parse_cli(raw_args: &[String]) -> Result<(), String> {
    let mut working_dir = String::new();
    let mut args = Vec::with_capacity(raw_args.len());
    let mut i = 0;
    while i < raw_args.len() {
        match raw_args[i].as_str() {
            "-D" | "--directory" => {
                if let Some(val) = raw_args.get(i + 1) {
                    working_dir = val.clone();
                    i += 2;
                    continue;
                }
            }
            "--disable-color" => {
                i += 1;
                continue;
            }
            s if s.starts_with("--directory=") => {
                working_dir = s["--directory=".len()..].to_string();
                i += 1;
                continue;
            }
            _ => {}
        }
        args.push(raw_args[i].clone());
        i += 1;
    }

    if !working_dir.is_empty() {
        let _ = fs::create_dir_all(&working_dir);
        std::env::set_current_dir(&working_dir)
            .map_err(|e| format!("chdir {working_dir}: {e}"))?;
    }

    let Some(cmd) = args.first().map(|s| s.as_str()) else {
        return Ok(());
    };

    match cmd {
        "core" => {
            let code = run_core_cmd(&args[1..]);
            std::process::exit(code);
        }
        "core-service" => {
            let code = run_core_service_cmd(&args[1..]);
            std::process::exit(code);
        }
        "app" => run_app_cmd(&args[1..]),
        "admin_bgservice" | "tunnel" | "--tunnel" => run_admin_bg_cmd(&args),
        "version" => run_version_cmd(&args[1..]),
        "parse" => run_parse_cmd(&args[1..]),
        "build" | "gen" => run_build_cmd(&args[1..]),
        "run" => run_hiddify_run_cmd(&args[1..]),
        "srun" => run_sing_run_cmd(&args[1..]),
        "-h" | "--help" | "help" => {
            println!(
                "HiddifyCli (pure-Rust hiddify-core {} / sing-box {})\nCommands: app, core, core-service, tunnel, admin_bgservice, parse, build, run, srun, version",
                core_version(),
                libbox::version()
            );
            Ok(())
        }
        other => Err(format!("unknown command: {other}")),
    }
}

fn run_core_cmd(args: &[String]) -> i32 {
    let mut base_dir = String::new();
    let mut working_dir = String::new();
    let mut temp_dir = String::new();
    let mut listen = "127.0.0.1:17078".to_string();
    let mut mode = SetupMode::GrpcNormal as i32;
    let mut owner_pid: i32 = 0;
    let mut debug = false;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let next = args.get(i + 1).map(|s| s.as_str());
        match flag {
            "--base-dir" => {
                if let Some(v) = next {
                    base_dir = v.to_string();
                    i += 2;
                    continue;
                }
            }
            "--working-dir" => {
                if let Some(v) = next {
                    working_dir = v.to_string();
                    i += 2;
                    continue;
                }
            }
            "--temp-dir" => {
                if let Some(v) = next {
                    temp_dir = v.to_string();
                    i += 2;
                    continue;
                }
            }
            "--listen" => {
                if let Some(v) = next {
                    listen = v.to_string();
                    i += 2;
                    continue;
                }
            }
            "--mode" => {
                if let Some(v) = next {
                    mode = v.parse::<i32>().unwrap_or(mode);
                    i += 2;
                    continue;
                }
            }
            "--owner-pid" => {
                if let Some(v) = next {
                    owner_pid = v.parse::<i32>().unwrap_or(0);
                    i += 2;
                    continue;
                }
            }
            "--debug" => {
                if let Some(v) = next.filter(|v| !v.starts_with('-')) {
                    debug = v == "true" || v == "1";
                    i += 2;
                    continue;
                }
                debug = true;
            }
            _ => {
                if let Some(v) = flag.strip_prefix("--base-dir=") {
                    base_dir = v.to_string();
                } else if let Some(v) = flag.strip_prefix("--working-dir=") {
                    working_dir = v.to_string();
                } else if let Some(v) = flag.strip_prefix("--temp-dir=") {
                    temp_dir = v.to_string();
                } else if let Some(v) = flag.strip_prefix("--listen=") {
                    listen = v.to_string();
                } else if let Some(v) = flag.strip_prefix("--mode=") {
                    mode = v.parse::<i32>().unwrap_or(mode);
                } else if let Some(v) = flag.strip_prefix("--owner-pid=") {
                    owner_pid = v.parse::<i32>().unwrap_or(0);
                } else if let Some(v) = flag.strip_prefix("--debug=") {
                    debug = v == "true" || v == "1";
                }
            }
        }
        i += 1;
    }

    raise_priority(0);
    let mgr = global_core();
    let setup_mode = SetupMode::try_from(mode).unwrap_or(SetupMode::GrpcNormal);
    let secret = std::env::var(CORE_SECRET_ENV).unwrap_or_default();

    let res = mgr.setup(
        &SetupRequest {
            base_path: base_dir,
            working_dir,
            temp_dir,
            listen,
            secret,
            debug,
            mode: setup_mode as i32,
            ..Default::default()
        },
        None,
    );
    if let Err(err) = res {
        write_core_line(&format!("{CORE_ERROR_PREFIX}{}", one_line(&err)));
        return 1;
    }

    let listen_addr = mgr.grpc_listen_address(setup_mode);
    write_core_line(&format!("{CORE_LISTEN_PREFIX}{listen_addr}"));
    let cert_b64 = mgr
        .mtls
        .server_public_key_pem()
        .map(|pem| BASE64_STD.encode(&pem))
        .unwrap_or_default();
    write_core_line(&format!("{CORE_READY_PREFIX}{cert_b64}"));
    detach_stdout();

    let reason = wait_for_owner_or_eof(io::stdin(), owner_pid);
    eprintln!("hiddify core: stopping ({reason})");

    let (done_tx, done_rx) = mpsc::channel();
    let mgr_c = mgr.clone();
    std::thread::spawn(move || {
        mgr_c.close_mode(setup_mode);
        let _ = done_tx.send(());
    });
    let _ = done_rx.recv_timeout(Duration::from_secs(8));
    0
}

fn run_core_service_cmd(args: &[String]) -> i32 {
    let mut listen = "127.0.0.1:18021".to_string();
    let mut owner_pid: i32 = 0;
    let mut cleanup = false;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let next = args.get(i + 1).map(|s| s.as_str());
        match flag {
            "--listen" => {
                if let Some(v) = next {
                    listen = v.to_string();
                    i += 2;
                    continue;
                }
            }
            "--owner-pid" => {
                if let Some(v) = next {
                    owner_pid = v.parse::<i32>().unwrap_or(0);
                    i += 2;
                    continue;
                }
            }
            "--cleanup" => {
                cleanup = true;
            }
            _ => {
                if let Some(v) = flag.strip_prefix("--listen=") {
                    listen = v.to_string();
                } else if let Some(v) = flag.strip_prefix("--owner-pid=") {
                    owner_pid = v.parse::<i32>().unwrap_or(0);
                } else if flag == "--cleanup=true" {
                    cleanup = true;
                }
            }
        }
        i += 1;
    }

    if cleanup {
        cleanup_service_leftovers();
        return 0;
    }

    raise_priority(0);
    let stdin = io::stdin();
    let mut reader = io::BufReader::new(stdin);
    let mut secret_line = String::new();
    if reader.read_line(&mut secret_line).unwrap_or(0) == 0 {
        write_core_line(&format!("{CORE_ERROR_PREFIX}no control secret on stdin"));
        return 1;
    }
    let handle = match run_foreground_service(&listen, secret_line.trim()) {
        Ok(h) => h,
        Err(err) => {
            write_core_line(&format!("{CORE_ERROR_PREFIX}{}", one_line(&err)));
            return 1;
        }
    };

    write_core_line(CORE_SERVICE_READY_LINE);
    detach_stdout();

    let reason = wait_for_owner_or_eof(reader, owner_pid);
    eprintln!("hiddify core service: stopping ({reason})");

    let (done_tx, done_rx) = mpsc::channel();
    std::thread::spawn(move || {
        handle.close();
        let _ = done_tx.send(());
    });
    let _ = done_rx.recv_timeout(Duration::from_secs(8));
    0
}

#[derive(Deserialize)]
struct AppControlFileInfo {
    address: String,
    server_certificate: String,
}

fn run_app_cmd(args: &[String]) -> Result<(), String> {
    let mut app_dir = std::env::var("HIDDIFY_APP_DIR").unwrap_or_default();
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if positional.is_empty() && arg == "--app-dir" {
            if let Some(v) = args.get(i + 1) {
                app_dir = v.clone();
                i += 2;
                continue;
            }
            return Err("missing value for --app-dir".to_string());
        }
        if positional.is_empty() {
            if let Some(v) = arg.strip_prefix("--app-dir=") {
                app_dir = v.to_string();
                i += 1;
                continue;
            }
            if matches!(arg, "-h" | "--help") {
                println!(
                    "Usage: HiddifyCli app [--app-dir <dir>] <command> [args]\n\nCommands:\n  status | connect | disconnect | toggle\n  profiles | profile <name or id>\n  proxies | proxy <name>\n  mode <proxy|system-proxy|vpn>"
                );
                return Ok(());
            }
        }
        positional.push(args[i].clone());
        i += 1;
    }
    let Some(command) = positional.first().cloned() else {
        return Err("usage: HiddifyCli app [--app-dir <dir>] <command> [args]".to_string());
    };
    let cmd_args = positional[1..].to_vec();

    let dir = find_app_dir(&app_dir)?;
    let grpc_dir = dir.join("grpc");
    let control_path = grpc_dir.join(APP_CONTROL_FILE);
    let raw = fs::read(&control_path)
        .map_err(|e| format!("the app is not running here ({e})"))?;
    let info: AppControlFileInfo = serde_json::from_slice(&raw)
        .map_err(|_| format!("unreadable {}", control_path.display()))?;
    if info.address.is_empty() || info.server_certificate.is_empty() {
        return Err(format!("unreadable {}", control_path.display()));
    }
    let client_cert = fs::read(grpc_dir.join("client.crt"))
        .map_err(|e| format!("read the app's client certificate: {e}"))?;
    let client_key = fs::read(grpc_dir.join("client.key"))
        .map_err(|e| format!("read the app's client certificate: {e}"))?;
    let tls_cfg = build_pinned_mtls_client_config(
        info.server_certificate.as_bytes(),
        &client_cert,
        &client_key,
    )?;
    let connector = TlsConnector::from(tls_cfg);
    let address = info.address;

    let mgr = global_core();
    let msg = mgr.rt.block_on(async move {
        let ep = Endpoint::try_from("http://127.0.0.1:1").map_err(|e| e.to_string())?;
        let ch = tokio::time::timeout(
            Duration::from_secs(10),
            ep.connect_with_connector(service_fn(move |_: Uri| {
                let conn = connector.clone();
                let addr = address.clone();
                async move {
                    let tcp = TcpStream::connect(&addr).await?;
                    let sni = ServerName::from(IpAddr::V4(Ipv4Addr::LOCALHOST));
                    let tls = conn.connect(sni, tcp).await?;
                    Ok::<_, io::Error>(TokioIo::new(tls))
                }
            })),
        )
        .await
        .map_err(|_| "connect to the running app timed out".to_string())?
        .map_err(|e| format!("connect to the running app: {e}"))?;

        let mut client = CoreClient::new(ch);
        let resp = tokio::time::timeout(
            Duration::from_secs(180),
            client.app_control(AppControlRequest {
                id: String::new(),
                command,
                args: cmd_args,
            }),
        )
        .await
        .map_err(|_| "the app did not answer".to_string())?
        .map_err(|status| status.message().to_string())?
        .into_inner();
        if !resp.ok {
            return Err(resp.message);
        }
        Ok::<String, String>(resp.message)
    })?;
    if !msg.is_empty() {
        println!("{msg}");
    }
    Ok(())
}

fn find_app_dir(given: &str) -> Result<PathBuf, String> {
    if !given.is_empty() {
        return Ok(PathBuf::from(given));
    }
    let mut found: Vec<(PathBuf, SystemTime)> = Vec::new();
    for base in app_dir_candidates() {
        let control = base.join("grpc").join(APP_CONTROL_FILE);
        if let Ok(meta) = fs::metadata(&control) {
            let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            found.push((base, mtime));
        }
    }
    if found.is_empty() {
        return Err(
            "the app is not running, or its folder was not found: give it with --app-dir"
                .to_string(),
        );
    }
    found.sort_by(|a, b| b.1.cmp(&a.1));
    Ok(found[0].0.clone())
}

fn app_dir_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    let push_children = |parent: PathBuf, dst: &mut Vec<PathBuf>| {
        if let Ok(rd) = fs::read_dir(parent) {
            for entry in rd.flatten() {
                dst.push(entry.path());
            }
        }
    };
    #[cfg(target_os = "linux")]
    {
        let data = std::env::var_os("XDG_DATA_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| home.as_ref().map(|h| h.join(".local").join("share")));
        if let Some(d) = data {
            out.push(d.join("hiddify"));
            out.push(d.join("app.hiddify.com"));
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(app_data) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
            push_children(PathBuf::from(app_data).join("Hiddify"), &mut out);
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(ref h) = home {
            push_children(h.join("Library").join("Application Support"), &mut out);
            let containers = h.join("Library").join("Containers");
            if let Ok(rd) = fs::read_dir(containers) {
                for entry in rd.flatten() {
                    push_children(
                        entry
                            .path()
                            .join("Data")
                            .join("Library")
                            .join("Application Support"),
                        &mut out,
                    );
                }
            }
        }
    }
    let _ = (&home, &push_children);
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            out.push(dir.join("..").join("data"));
            out.push(dir.join("data"));
        }
    }
    out
}

fn run_admin_bg_cmd(args: &[String]) -> Result<(), String> {
    let sub = args.get(1).map(|s| s.as_str()).unwrap_or("");
    if sub == "build-id" {
        println!("{}", build_id());
        return Ok(());
    }
    if sub == "run" {
        return run_admin_bg_daemon();
    }
    let mut full_argv = Vec::with_capacity(args.len() + 1);
    full_argv.push("HiddifyCli".to_string());
    full_argv.extend_from_slice(args);
    if let Some(code) = try_dispatch_cli(&full_argv) {
        if code != 0 {
            std::process::exit(code);
        }
        return Ok(());
    }
    Err(format!("unknown admin_bgservice subcommand: {sub}"))
}

fn run_version_cmd(args: &[String]) -> Result<(), String> {
    let name_only = args.iter().any(|a| a == "-n" || a == "--name");
    if name_only {
        println!("{}", libbox::version());
        return Ok(());
    }
    println!(
        "hiddify-core version {} hiddify-sing-box version {}\n\nEnvironment: {} {}/{}\nRevision: {}\nCGO: disabled",
        core_version(),
        libbox::version(),
        libbox::runtime_version(),
        std::env::consts::OS,
        std::env::consts::ARCH,
        core_commit(),
    );
    Ok(())
}

fn run_parse_cmd(args: &[String]) -> Result<(), String> {
    let mut out_path = String::new();
    let mut xray = false;
    let mut input_path = String::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--output" => {
                if let Some(v) = args.get(i + 1) {
                    out_path = v.clone();
                    i += 2;
                    continue;
                }
            }
            "--xray" => {
                xray = true;
            }
            other if !other.starts_with('-') && input_path.is_empty() => {
                input_path = other.to_string();
            }
            _ => {}
        }
        i += 1;
    }
    if input_path.is_empty() {
        return Err("usage: HiddifyCli parse [--xray] [-o output] <path>".to_string());
    }
    let raw = fs::read(&input_path).map_err(|e| format!("read {input_path}: {e}"))?;
    let rendered = if xray {
        let text = String::from_utf8(raw).map_err(|_| "input is not UTF-8".to_string())?;
        share_links_to_xray_json(&text)?
    } else {
        let mgr = global_core();
        let hopt = HiddifyOptions::default_hiddify_options();
        mgr.rt
            .block_on(async move { parse_and_validate_profile(&raw, &hopt).await })?
    };

    if !out_path.is_empty() {
        let abs = fs::canonicalize(Path::new(&out_path).parent().unwrap_or(Path::new(".")))
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(Path::new(&out_path).file_name().unwrap_or_default());
        fs::write(&abs, rendered.as_bytes()).map_err(|e| format!("write {}: {e}", abs.display()))?;
        println!("result successfully written to {}", abs.display());
    } else {
        print!("{rendered}");
        let _ = io::stdout().flush();
    }
    Ok(())
}

fn run_build_cmd(args: &[String]) -> Result<(), String> {
    let mut config_path = String::new();
    let mut settings_path = String::new();
    let mut out_path = String::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-c" | "--config" => {
                if let Some(v) = args.get(i + 1) {
                    config_path = v.clone();
                    i += 2;
                    continue;
                }
            }
            "-d" | "--hiddify" => {
                if let Some(v) = args.get(i + 1) {
                    settings_path = v.clone();
                    i += 2;
                    continue;
                }
            }
            "-o" | "--output" => {
                if let Some(v) = args.get(i + 1) {
                    out_path = v.clone();
                    i += 2;
                    continue;
                }
            }
            other if !other.starts_with('-') && config_path.is_empty() => {
                config_path = other.to_string();
            }
            _ => {}
        }
        i += 1;
    }
    if config_path.is_empty() {
        return Err("missing input config path".to_string());
    }
    let raw = fs::read(&config_path).map_err(|e| format!("read {config_path}: {e}"))?;
    let hopt = if !settings_path.is_empty() {
        let s = fs::read_to_string(&settings_path)
            .map_err(|e| format!("read {settings_path}: {e}"))?;
        HiddifyOptions::from_json_with_defaults(&s)?
    } else {
        HiddifyOptions::default_hiddify_options()
    };

    let mgr = global_core();
    let hopt_c = hopt.clone();
    let parsed = mgr
        .rt
        .block_on(async move { parse_and_validate_profile(&raw, &hopt_c).await })?;
    let ctx = BuildContext {
        is_admin: is_admin(),
        host_has_ipv4: host_has_ipv4(),
        ipv6_supported: true,
        auto_redirect_available: cfg!(target_os = "linux") && is_admin(),
        clash_api_secret: Some(default_clash_api_secret()),
        ..BuildContext::default()
    };
    let res = build_config(parsed.as_bytes(), &hopt, &ctx)?;
    if !out_path.is_empty() {
        fs::write(&out_path, res.config_json.as_bytes())
            .map_err(|e| format!("write {out_path}: {e}"))?;
    } else {
        println!("{}", res.config_json);
    }
    Ok(())
}

fn run_hiddify_run_cmd(args: &[String]) -> Result<(), String> {
    let mut config_path = String::new();
    let mut settings_path = String::new();
    let mut listen = "127.0.0.1:17078".to_string();
    let mut web_port: Option<u16> = None;
    let mut router_mode = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-c" | "--config" => {
                if let Some(v) = args.get(i + 1) {
                    config_path = v.clone();
                    i += 2;
                    continue;
                }
            }
            "-d" | "--hiddify" => {
                if let Some(v) = args.get(i + 1) {
                    settings_path = v.clone();
                    i += 2;
                    continue;
                }
            }
            "--listen" => {
                if let Some(v) = args.get(i + 1) {
                    listen = v.clone();
                    i += 2;
                    continue;
                }
            }
            "--web-port" => {
                if let Some(v) = args.get(i + 1) {
                    web_port = v.parse::<u16>().ok();
                    i += 2;
                    continue;
                }
            }
            "--router" => {
                router_mode = true;
            }
            other if other.starts_with("--listen=") => {
                listen = other["--listen=".len()..].to_string();
            }
            other if other.starts_with("--web-port=") => {
                web_port = other["--web-port=".len()..].parse::<u16>().ok();
            }
            other if !other.starts_with('-') && config_path.is_empty() => {
                config_path = other.to_string();
            }
            _ => {}
        }
        i += 1;
    }
    if config_path.is_empty() {
        return Err("missing --config <path>".to_string());
    }

    let mode = SetupMode::GrpcNormalInsecure;
    let mgr = global_core();
    mgr.setup(
        &SetupRequest {
            base_path: "./".into(),
            working_dir: "./".into(),
            temp_dir: "./tmp".into(),
            listen,
            mode: mode as i32,
            ..Default::default()
        },
        None,
    )?;
    println!("gRPC API on {}", mgr.grpc_listen_address(mode));

    if !settings_path.is_empty() || router_mode || web_port.is_some() {
        let mut hopt = if !settings_path.is_empty() {
            let s = fs::read_to_string(&settings_path)
                .map_err(|e| format!("read {settings_path}: {e}"))?;
            HiddifyOptions::from_json_with_defaults(&s)?
        } else {
            HiddifyOptions::default_hiddify_options()
        };
        if router_mode {
            hopt.router_mode = true;
        }
        if let Some(p) = web_port {
            hopt.clash_api_port = p;
        }
        *mgr.hiddify_options.write() = hopt;
    }

    let req = StartRequest {
        config_path,
        ..Default::default()
    };
    let mgr_c = mgr.clone();
    mgr.rt.block_on(async move {
        mgr_c.start_service_wait(&req).await?;
        let _ = tokio::signal::ctrl_c().await;
        let _ = mgr_c.stop_service_wait().await;
        Ok::<(), String>(())
    })
}

fn run_sing_run_cmd(args: &[String]) -> Result<(), String> {
    let mut config_path = "config.json".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-c" | "--config" => {
                if let Some(v) = args.get(i + 1) {
                    config_path = v.clone();
                    i += 2;
                    continue;
                }
            }
            other if !other.starts_with('-') => {
                config_path = other.to_string();
            }
            _ => {}
        }
        i += 1;
    }
    let mgr = global_core();
    mgr.setup(
        &SetupRequest {
            base_path: "./".into(),
            working_dir: "./".into(),
            temp_dir: "./tmp".into(),
            mode: SetupMode::Old as i32,
            ..Default::default()
        },
        None,
    )?;
    let req = StartRequest {
        config_path,
        enable_raw_config: true,
        ..Default::default()
    };
    let mgr_c = mgr.clone();
    mgr.rt.block_on(async move {
        mgr_c.start_service_wait(&req).await?;
        let _ = tokio::signal::ctrl_c().await;
        let _ = mgr_c.stop_service_wait().await;
        Ok::<(), String>(())
    })
}

fn write_core_line(line: &str) {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

fn one_line(msg: &str) -> String {
    msg.chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect()
}

fn detach_stdout() {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        if let Ok(devnull) = fs::OpenOptions::new().write(true).open("/dev/null") {
            unsafe {
                let _ = libc::dup2(devnull.as_raw_fd(), libc::STDOUT_FILENO);
            }
        }
    }
}

fn wait_for_owner_or_eof<R: Read + Send + 'static>(mut stdin: R, owner_pid: i32) -> String {
    let (tx, rx) = mpsc::channel::<String>();

    let tx_stdin = tx.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => continue,
            }
        }
        let _ = tx_stdin.send("the app closed its pipe".to_string());
    });

    if owner_pid > 0 {
        let tx_owner = tx.clone();
        let pid = owner_pid;
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(1));
                if !process_alive(pid) {
                    let _ = tx_owner.send("the app exited".to_string());
                    break;
                }
            }
        });
    }

    let mgr = global_core();
    let tx_sig = tx;
    mgr.rt.spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut sigterm = signal(SignalKind::terminate()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    let _ = tx_sig.send("signal SIGINT".to_string());
                }
                _ = async {
                    if let Some(ref mut s) = sigterm {
                        let _ = s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    let _ = tx_sig.send("signal SIGTERM".to_string());
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
            let _ = tx_sig.send("signal SIGINT".to_string());
        }
    });

    rx.recv()
        .unwrap_or_else(|_| "channel closed".to_string())
}
