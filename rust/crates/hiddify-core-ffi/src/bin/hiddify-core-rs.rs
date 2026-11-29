//! Standalone helper CLI for `!cgo` (`CGO_ENABLED=0`) environments, direct service management,
//! and Mach-O staticlib compact-unwind neutralization (`strip-macho-unwind`).

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process;

fn strip_macho_unwind(path: &Path) -> Result<usize, String> {
    let mut buf = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    if buf.len() < 8 || &buf[..8] != b"!<arch>\n" {
        return Ok(0);
    }
    let len = buf.len();
    let mut pos = 8usize;
    let mut patched = 0usize;

    while pos + 60 <= len {
        let size_str = String::from_utf8_lossy(&buf[pos + 48..pos + 58]);
        let Ok(member_size) = size_str.trim().parse::<usize>() else {
            break;
        };
        let data_start = pos + 60;
        let obj_end = data_start.saturating_add(member_size);
        if obj_end > len {
            break;
        }
        let name_field = String::from_utf8_lossy(&buf[pos..pos + 16]);
        let mut obj_start = data_start;
        if let Some(ext_len_str) = name_field.trim().strip_prefix("#1/") {
            if let Ok(ext_len) = ext_len_str.parse::<usize>() {
                obj_start = obj_start.saturating_add(ext_len);
            }
        }
        if obj_start + 32 <= obj_end {
            let magic = u32::from_le_bytes(buf[obj_start..obj_start + 4].try_into().unwrap());
            let filetype =
                u32::from_le_bytes(buf[obj_start + 12..obj_start + 16].try_into().unwrap());
            let ncmds =
                u32::from_le_bytes(buf[obj_start + 16..obj_start + 20].try_into().unwrap());
            // MH_MAGIC_64 (0xfeedfacf) && MH_OBJECT (1): neutralize prebuilt libstd unwind sections
            // in panic=abort archives so Apple ld does not exceed its 3-personality compact-unwind limit
            // when linked alongside libcronet.a.
            if magic == 0xfeed_facf && filetype == 1 {
                let mut cmd_off = obj_start + 32;
                for _ in 0..ncmds {
                    if cmd_off + 8 > obj_end {
                        break;
                    }
                    let cmd = u32::from_le_bytes(buf[cmd_off..cmd_off + 4].try_into().unwrap());
                    let cmdsize =
                        u32::from_le_bytes(buf[cmd_off + 4..cmd_off + 8].try_into().unwrap())
                            as usize;
                    if cmdsize < 8 || cmd_off + cmdsize > obj_end {
                        break;
                    }
                    if cmd == 0x19 && cmd_off + 72 <= obj_end {
                        // LC_SEGMENT_64
                        let nsects = u32::from_le_bytes(
                            buf[cmd_off + 64..cmd_off + 68].try_into().unwrap(),
                        ) as usize;
                        let mut sect_off = cmd_off + 72;
                        for _ in 0..nsects {
                            if sect_off + 80 > cmd_off + cmdsize {
                                break;
                            }
                            let sectname = &buf[sect_off..sect_off + 16];
                            let segname = &buf[sect_off + 16..sect_off + 32];
                            let is_cu = segname.starts_with(b"__LD\0")
                                && sectname.starts_with(b"__compact_unwind");
                            let is_eh = segname.starts_with(b"__TEXT\0")
                                && sectname.starts_with(b"__eh_frame\0");
                            if is_cu || is_eh {
                                let mut new_sect = [0u8; 16];
                                let mut new_seg = [0u8; 16];
                                let s_tag: &[u8] = if is_cu {
                                    b"__debug_ruw"
                                } else {
                                    b"__debug_reh"
                                };
                                new_sect[..s_tag.len()].copy_from_slice(s_tag);
                                new_seg[..7].copy_from_slice(b"__DWARF");
                                buf[sect_off..sect_off + 16].copy_from_slice(&new_sect);
                                buf[sect_off + 16..sect_off + 32].copy_from_slice(&new_seg);
                                // Clear relocations (nreloc = 0) and mark S_ATTR_DEBUG (0x0200_0000)
                                buf[sect_off + 60..sect_off + 64]
                                    .copy_from_slice(&0u32.to_le_bytes());
                                let flags = u32::from_le_bytes(
                                    buf[sect_off + 64..sect_off + 68].try_into().unwrap(),
                                ) | 0x0200_0000;
                                buf[sect_off + 64..sect_off + 68]
                                    .copy_from_slice(&flags.to_le_bytes());
                                patched += 1;
                            }
                            sect_off += 80;
                        }
                    }
                    cmd_off += cmdsize;
                }
            }
        }
        pos = obj_end + (obj_end % 2);
    }

    if patched > 0 {
        fs::write(path, &buf).map_err(|e| format!("write {}: {e}", path.display()))?;
    }
    Ok(patched)
}

fn run_warp_cli() -> Result<String, String> {
    let (_identity, _log, wg) = hiddify_warp::generate_warp_info("", "", "")?;
    hiddify_warp::wireguard_to_singbox_endpoint_json(&wg, "", 0, None)
}

fn run_parse_xray_cli(args: &[String]) -> Result<i32, String> {
    let mut xray = false;
    let mut output_path: Option<String> = None;
    let mut input_path: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--xray" => xray = true,
            "-o" | "--output" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    return Err("missing value for -o/--output".to_string());
                };
                output_path = Some(p.clone());
            }
            s if s.starts_with("--output=") => {
                output_path = Some(s.trim_start_matches("--output=").to_string());
            }
            s if s.starts_with('-') => {
                return Err(format!("unknown flag for parse: {s}"));
            }
            s => {
                if input_path.is_some() {
                    return Err("parse expects exactly one input file".to_string());
                }
                input_path = Some(s.to_string());
            }
        }
        i += 1;
    }
    if !xray {
        return Err("hiddify-core-rs parse only handles --xray (use HiddifyCli parse for full sing-box validation)".to_string());
    }
    let Some(path) = input_path else {
        return Err("usage: hiddify-core-rs parse --xray [-o <output>] <input>".to_string());
    };
    let data = fs::read_to_string(&path).map_err(|e| format!("read {path}: {e}"))?;
    let out = hiddify_config_conv::share_links_to_xray_json(&data)
        .map_err(|e| format!("convert share links to xray json: {e}"))?;
    if let Some(dest) = output_path {
        fs::write(&dest, out.as_bytes()).map_err(|e| format!("write {dest}: {e}"))?;
        println!("result successfully written to  {dest}");
    } else {
        io::stdout()
            .write_all(out.as_bytes())
            .map_err(|e| format!("write stdout: {e}"))?;
    }
    Ok(0)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if let Some(code) = hiddify_service_ctl::try_dispatch_cli(&args) {
        process::exit(code);
    }
    if args.len() >= 3 && args[1] == "strip-macho-unwind" {
        for p in &args[2..] {
            if let Err(e) = strip_macho_unwind(Path::new(p)) {
                eprintln!("strip-macho-unwind error: {e}");
                process::exit(1);
            }
        }
        return;
    }
    if args.len() >= 3 && args[1] == "call" {
        let op = &args[2];
        let mut req = Vec::new();
        let _ = io::stdin().read_to_end(&mut req);
        let resp = hiddify_core_rs::dispatch_op(op, &req);
        let _ = io::stdout().write_all(&resp);
        let _ = io::stdout().flush();
        return;
    }
    if args.len() == 2 && args[1] == "warp" {
        match run_warp_cli() {
            Ok(json) => {
                println!("{json}");
                return;
            }
            Err(e) => {
                eprintln!("warp error: {e}");
                process::exit(1);
            }
        }
    }
    if args.len() >= 2 && args[1] == "parse" {
        match run_parse_xray_cli(&args[2..]) {
            Ok(code) => process::exit(code),
            Err(e) => {
                eprintln!("{e}");
                process::exit(1);
            }
        }
    }
    if args.len() == 3 && args[1] == "restore-system-proxy" {
        if let Err(e) = hiddify_service_ctl::restore_system_proxy(&args[2]) {
            eprintln!("restore-system-proxy error: {e}");
            process::exit(1);
        }
        return;
    }
    if args.len() >= 2 && args[1] == "build" {
        match run_build_cli(&args[2..]) {
            Ok(code) => process::exit(code),
            Err(e) => {
                eprintln!("{e}");
                process::exit(1);
            }
        }
    }
    eprintln!("usage: hiddify-core-rs <call <op> | build -c <cfg> [-d <opts.json>] [-o <out>] | warp | parse --xray [-o <out>] <in> | restore-system-proxy <addr> | strip-macho-unwind <lib.a> | admin_bgservice <subcmd> | tunnel <subcmd>>");
    process::exit(2);
}

fn run_build_cli(args: &[String]) -> Result<i32, String> {
    use hiddify_config_conv::builder::options::{BuildContext, HiddifyOptions};

    let mut config_path: Option<String> = None;
    let mut options_path: Option<String> = None;
    let mut output_path: Option<String> = None;
    let mut hopt = HiddifyOptions::default_hiddify_options();
    let mut flag_overrides: Vec<(String, String)> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        let next_val = |idx: &mut usize, name: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {name}"))
        };
        match arg {
            "-c" | "--config" => config_path = Some(next_val(&mut i, arg)?),
            "-d" | "--hiddify" => options_path = Some(next_val(&mut i, arg)?),
            "-o" | "--output" => output_path = Some(next_val(&mut i, arg)?),
            "--full-config" => flag_overrides.push(("full-config".into(), "true".into())),
            "--tun" => flag_overrides.push(("tun".into(), "true".into())),
            "--tun-service" => flag_overrides.push(("tun-service".into(), "true".into())),
            "--system-proxy" => flag_overrides.push(("system-proxy".into(), "true".into())),
            "--router" => flag_overrides.push(("router".into(), "true".into())),
            "--fragment" => flag_overrides.push(("fragment".into(), "true".into())),
            "--mixed-sni-case" => flag_overrides.push(("mixed-sni-case".into(), "true".into())),
            "--log" => {
                let v = next_val(&mut i, arg)?;
                flag_overrides.push(("log".into(), v));
            }
            "--in-proxy-port" => {
                let v = next_val(&mut i, arg)?;
                flag_overrides.push(("in-proxy-port".into(), v));
            }
            "--fragment-size" => {
                let v = next_val(&mut i, arg)?;
                flag_overrides.push(("fragment-size".into(), v));
            }
            "--fragment-sleep" => {
                let v = next_val(&mut i, arg)?;
                flag_overrides.push(("fragment-sleep".into(), v));
            }
            s if s.starts_with('-') => return Err(format!("unknown flag for build: {s}")),
            s => {
                if config_path.is_none() {
                    config_path = Some(s.to_string());
                } else {
                    return Err(format!("unexpected positional argument: {s}"));
                }
            }
        }
        i += 1;
    }

    let Some(cfg_path) = config_path else {
        return Err("usage: hiddify-core-rs build -c <config> [-d <hiddify.json>] [-o <out>]".into());
    };
    if let Some(opt_path) = options_path {
        let raw = fs::read_to_string(&opt_path).map_err(|e| format!("read {opt_path}: {e}"))?;
        hopt = HiddifyOptions::from_json_with_defaults(&raw)?;
    }
    for (k, v) in flag_overrides {
        match k.as_str() {
            "full-config" => hopt.enable_full_config = true,
            "tun" => hopt.enable_tun = true,
            "tun-service" => hopt.enable_tun_service = true,
            "system-proxy" => hopt.set_system_proxy = true,
            "router" => hopt.router_mode = true,
            "fragment" => hopt.tls_tricks.enable_fragment = true,
            "mixed-sni-case" => hopt.tls_tricks.mixed_sni_case = true,
            "log" => hopt.log_level = v,
            "in-proxy-port" => {
                hopt.mixed_port = v
                    .parse::<u16>()
                    .map_err(|e| format!("invalid --in-proxy-port {v}: {e}"))?;
            }
            "fragment-size" => hopt.tls_tricks.fragment_size = v,
            "fragment-sleep" => hopt.tls_tricks.fragment_sleep = v,
            _ => {}
        }
    }

    let raw_input = fs::read(&cfg_path).map_err(|e| format!("read {cfg_path}: {e}"))?;
    let plan = hiddify_config_conv::parse_profile(
        &raw_input,
        hopt.use_xray_core_when_possible,
        hopt.enable_full_config,
    );
    if let Some(fatal) = plan.fatal_error {
        return Err(fatal);
    }
    let mut singbox_json: Option<String> = None;
    let mut last_err: Option<String> = plan.singbox_error;
    for cand in plan.candidates {
        if let Some(err) = cand.error {
            if cand.terminal {
                return Err(err);
            }
            if last_err.is_none() {
                last_err = Some(err);
            }
            continue;
        }
        if let Some(json_str) = cand.singbox_json {
            singbox_json = Some(json_str);
            break;
        }
    }
    let Some(mut input_str) = singbox_json else {
        return Err(last_err.unwrap_or_else(|| "unable to determine config format".into()));
    };
    if let Ok(mut doc) = serde_json::from_str::<serde_json::Value>(&input_str) {
        hiddify_config_conv::builder::outbounds::patch_warp_parse(&mut doc);
        if let Ok(s) = serde_json::to_string(&doc) {
            input_str = s;
        }
    }

    let is_admin = hiddify_service_ctl::elevate::is_admin();
    let ctx = BuildContext {
        is_admin,
        host_has_ipv4: hiddify_service_ctl::host_net::host_has_ipv4(),
        ipv6_supported: cfg!(any(target_os = "macos", target_os = "ios"))
            || std::net::TcpListener::bind("[::1]:0").is_ok(),
        auto_redirect_available: cfg!(all(target_os = "linux", not(target_os = "android")))
            && is_admin,
        ..BuildContext::default()
    };
    let built = hiddify_config_conv::builder::build_config(input_str.as_bytes(), &hopt, &ctx)?;
    if let Some(dest) = output_path {
        fs::write(&dest, built.config_json.as_bytes())
            .map_err(|e| format!("write {dest}: {e}"))?;
        println!("result successfully written to  {dest}");
    } else {
        io::stdout()
            .write_all(built.config_json.as_bytes())
            .map_err(|e| format!("write stdout: {e}"))?;
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_xray_cli_to_file() {
        let dir = std::env::temp_dir().join(format!("hiddify-parse-xray-cli-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let in_file = dir.join("links.txt");
        let out_file = dir.join("xray.json");
        fs::write(
            &in_file,
            "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&type=ws&path=%2Fws#TestNode\n",
        )
        .unwrap();

        let args = vec![
            "--xray".to_string(),
            "-o".to_string(),
            out_file.to_string_lossy().into_owned(),
            in_file.to_string_lossy().into_owned(),
        ];
        assert_eq!(run_parse_xray_cli(&args).unwrap(), 0);
        let written = fs::read_to_string(&out_file).unwrap();
        assert!(written.contains("\"outbounds\""));
        assert!(written.contains("example.com"));

        let _ = fs::remove_dir_all(&dir);
    }
}
