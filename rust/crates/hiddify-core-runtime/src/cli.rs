use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use hiddify_config_conv::builder::options::{BuildContext, HiddifyOptions};
use hiddify_config_conv::builder::{build_config, default_clash_api_secret};
use hiddify_config_conv::xray::share_links_to_xray_json;
use hiddify_service_ctl::{host_has_ipv4, is_admin, process_alive, raise_priority, try_dispatch_cli};

use crate::proto::hcore::{SetupMode, SetupRequest, StartRequest};
use crate::state::{
    build_id, core_commit, core_version, global_core, parse_and_validate_profile,
};
use crate::tunnel::{cleanup_service_leftovers, run_admin_bg_daemon, run_foreground_service};

pub const CORE_READY_PREFIX: &str = "HIDDIFY_CORE_READY ";
pub const CORE_ERROR_PREFIX: &str = "HIDDIFY_CORE_ERROR ";
pub const CORE_SERVICE_READY_LINE: &str = "HIDDIFY_SERVICE_READY";
pub const CORE_SECRET_ENV: &str = "HIDDIFY_CORE_SECRET";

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
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
        "core-service" => {
            let code = run_core_service_cmd(&args[1..]);
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
        "admin_bgservice" | "tunnel" | "--tunnel" => run_admin_bg_cmd(&args),
        "version" => run_version_cmd(&args[1..]),
        "parse" => run_parse_cmd(&args[1..]),
        "build" | "gen" => run_build_cmd(&args[1..]),
        "run" => run_hiddify_run_cmd(&args[1..]),
        "srun" => run_sing_run_cmd(&args[1..]),
        "-h" | "--help" | "help" => {
            println!(
                "HiddifyCli (pure-Rust hiddify-core {} / sing-box {})\nCommands: core, core-service, tunnel, admin_bgservice, parse, build, run, srun, version",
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
            "--router" => {
                router_mode = true;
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

    let mgr = global_core();
    mgr.setup(
        &SetupRequest {
            base_path: "./".into(),
            working_dir: "./".into(),
            temp_dir: "./tmp".into(),
            listen: "127.0.0.1:17078".into(),
            mode: SetupMode::GrpcNormalInsecure as i32,
            ..Default::default()
        },
        None,
    )?;

    if !settings_path.is_empty() || router_mode {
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
