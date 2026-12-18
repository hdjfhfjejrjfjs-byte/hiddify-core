//! Cross-platform privileged service management, credential DACL/chown, elevation,
//! and synchronous `h2c` gRPC control client (`hiddify-service-ctl`).

pub mod cert;
pub mod elevate;
pub mod grpc_client;
pub mod host_net;
pub mod kv_store;
pub mod process;
pub mod secret;
pub mod service;

pub use cert::{
    certificate_has_loopback_san, generate_certificate_file, generate_certificate_pair,
    CertificatePair,
};
pub use elevate::{
    execute_cmd, format_windows_cmdline_args, is_admin, quote_windows_arg, tun_allowed,
};
pub use grpc_client::{
    activate_admin_bg_service, connect_from_file, deactivate_admin_bg_service,
    decode_admin_bg_response, disconnect_admin_bg, encode_start_request, exit_admin_bg_service,
    invoke_admin_bg_unary, is_port_in_use, AdminBgResponse, AdminBgStartRequest,
};
pub use host_net::{
    attach_egress_routing, build_linux_proxy_disable_plan, build_linux_proxy_enable_plan,
    egress_routing_from_families, enable_system_proxy, enable_system_proxy_darwin,
    enumerate_host_interfaces, find_lan_ip, find_lan_ip_from, host_has_ipv4, host_has_ipv4_from,
    host_interfaces_summary, interface_egress_routing, parse_network_services, parse_passwd_entry,
    parse_proc_environ_dbus, parse_proc_status_uid_ppid, parse_routed_vpn_interface,
    prepare_router_host, prepare_router_host_at, proxy_points_at, restore_router_host,
    restore_router_host_at, restore_system_proxy, restore_system_proxy_darwin,
    routed_vpn_interface, routes_through_tun_config, split_host_port, summarize_host_interfaces,
    validate_proxy_address, EgressRouting, EgressRoutingWatch, HostInterface, HostInterfaceSummary,
    HostLogEntry, RouterHostPrepareResult,
};
pub use kv_store::{key_file_name, kv_all, kv_delete_batch, kv_get, kv_put_batch, KvError};
pub use process::{process_alive, raise_priority};
pub use secret::{
    build_stamp_path, control_data_dir, control_secret_path, ensure_control_secret, install_owner,
    is_valid_resource_name, load_control_secret, prepare_service_directory, read_binary_stamp,
    same_build, write_resources, write_running_binary_stamp, LINUX_CONTROL_DATA_DIR,
    MAX_VPN_RESOURCES_BYTES, MIN_SECRET_LENGTH,
};
pub use service::{control_service, data_directory_for, service_data_directory, ServiceState};

/// Dispatches CLI arguments of `admin_bgservice` / `tunnel` that do NOT require starting the Go
/// proxy engine (`install`, `uninstall`, `start`, `stop`, `status`, `activate`, `deactivate`,
/// `exit`, `connect`, `disconnect`). Returns `Some(exit_code)` if handled in Rust, or `None` for
/// `run` / `build-id` which belong to the Go daemon binary.
pub fn try_dispatch_cli(args: &[String]) -> Option<i32> {
    // Supported forms:
    //   HiddifyCli admin_bgservice <subcmd> [arg]
    //   HiddifyCli tunnel <subcmd> [arg]
    //   Hiddify --tunnel <subcmd> [arg]
    if args.len() < 3 {
        return None;
    }
    let idx = args
        .iter()
        .skip(1)
        .position(|a| a == "admin_bgservice" || a == "tunnel" || a == "--tunnel")?
        + 1;
    let subcmd = args.get(idx + 1)?.as_str();
    match subcmd {
        "run" | "build-id" => None,
        "activate" => {
            let _ = activate_admin_bg_service(&AdminBgStartRequest {
                ipv6: true,
                server_port: 12334,
                ..Default::default()
            });
            std::thread::sleep(std::time::Duration::from_secs(1));
            Some(0)
        }
        "deactivate" => {
            let _ = deactivate_admin_bg_service();
            Some(0)
        }
        "exit" => {
            let _ = exit_admin_bg_service();
            Some(0)
        }
        "connect" => {
            let Some(req_path) = args.get(idx + 2) else {
                eprintln!("usage: admin_bgservice connect <request.json>");
                return Some(2);
            };
            match connect_from_file(std::path::Path::new(req_path)) {
                Ok(()) => Some(0),
                Err(e) => {
                    eprintln!("{e}");
                    Some(1)
                }
            }
        }
        "disconnect" => match disconnect_admin_bg() {
            Ok(()) => Some(0),
            Err(e) => {
                eprintln!("{e}");
                Some(1)
            }
        },
        "install" => {
            if let Some(owner) = args.get(idx + 2).filter(|s| !s.is_empty()) {
                std::env::set_var("HIDDIFY_ADMIN_BG_OWNER", owner);
            }
            let (code, out) = control_service("install", None);
            print!("exitCode:{code} msg={out}");
            Some(code)
        }
        "uninstall" | "start" | "stop" | "status" => {
            let (code, out) = control_service(subcmd, None);
            print!("exitCode:{code} msg={out}");
            Some(code)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::Path;
    use std::sync::Mutex;
    use std::time::Duration;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn test_data_directory_for_macos_app_bundle() {
        let p = Path::new("/Applications/Hiddify.app/Contents/MacOS");
        assert_eq!(data_directory_for(p), Path::new("/Applications/data"));
        let plain = Path::new("/opt/hiddify");
        assert_eq!(data_directory_for(plain), Path::new("/opt/hiddify"));
    }

    #[test]
    fn test_control_secret_generation_and_build_stamp() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = std::env::temp_dir().join(format!("hiddify-sec-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::env::set_var("HIDDIFY_ADMIN_BG_DATA", &tmp);

        let sec1 = ensure_control_secret("").expect("generate secret");
        assert!(sec1.len() >= MIN_SECRET_LENGTH);
        let sec2 = load_control_secret().expect("load secret");
        assert_eq!(sec1, sec2);
        let sec3 = ensure_control_secret("").expect("idempotent ensure");
        assert_eq!(sec1, sec3);

        std::fs::write(build_stamp_path(), "abc1234\n").unwrap();
        assert!(same_build("abc1234").unwrap());
        assert!(!same_build("other").unwrap());

        std::env::remove_var("HIDDIFY_ADMIN_BG_DATA");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_write_resources_validation_and_limits() {
        use std::collections::BTreeMap;

        assert!(is_valid_resource_name("geoip.db"));
        assert!(is_valid_resource_name("Rule_1-a.srs"));
        assert!(!is_valid_resource_name(""));
        assert!(!is_valid_resource_name(".hidden"));
        assert!(!is_valid_resource_name("../escape"));
        assert!(!is_valid_resource_name("sub/file"));
        assert!(!is_valid_resource_name("bad name"));

        let tmp = std::env::temp_dir().join(format!("hiddify-res-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("stale.dat"), b"old").unwrap();

        let mut ok_res = BTreeMap::new();
        ok_res.insert("cert.pem".to_string(), b"hello".to_vec());
        write_resources(&tmp, &ok_res).expect("write valid resources");
        assert!(!tmp.join("stale.dat").exists());
        assert_eq!(std::fs::read(tmp.join("cert.pem")).unwrap(), b"hello");

        let mut bad_name = BTreeMap::new();
        bad_name.insert("../evil".to_string(), b"x".to_vec());
        assert_eq!(
            write_resources(&tmp, &bad_name).unwrap_err(),
            "invalid saved VPN resource name"
        );

        let mut too_big = BTreeMap::new();
        too_big.insert("a.bin".to_string(), vec![0u8; MAX_VPN_RESOURCES_BYTES]);
        too_big.insert("b.bin".to_string(), vec![1u8]);
        assert_eq!(
            write_resources(&tmp, &too_big).unwrap_err(),
            "saved VPN resources exceed the 32 MB limit"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_protobuf_and_h2c_unary_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut preface = [0u8; 24];
            sock.read_exact(&mut preface).unwrap();
            assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

            // Read client SETTINGS, HEADERS, DATA
            for _ in 0..3 {
                let mut hdr = [0u8; 9];
                sock.read_exact(&mut hdr).unwrap();
                let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
                let mut body = vec![0u8; len];
                sock.read_exact(&mut body).unwrap();
            }

            // Send server SETTINGS + HEADERS (:status 200, grpc-status 0 with Huffman "0" = 0x81 0x07) + DATA
            let mut out = Vec::new();
            // SETTINGS frame (empty)
            out.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
            // Response protobuf: field 1 ("OK"), field 2 ("127.0.0.1:12334"), field 3 (true)
            let mut pb = Vec::new();
            pb.extend_from_slice(&[0x0a, 2, b'O', b'K']);
            pb.extend_from_slice(&[0x12, 15]);
            pb.extend_from_slice(b"127.0.0.1:12334");
            pb.extend_from_slice(&[0x18, 1]);

            let mut grpc_data = vec![0u8];
            grpc_data.extend_from_slice(&(pb.len() as u32).to_be_bytes());
            grpc_data.extend_from_slice(&pb);

            // HEADERS stream 1: indexed :status 200 (0x88)
            let h1 = [0x88u8];
            out.extend_from_slice(&[0, 0, 1, 1, 0x04, 0, 0, 0, 1]);
            out.extend_from_slice(&h1);

            // DATA stream 1
            let dlen = grpc_data.len() as u32;
            out.extend_from_slice(&[((dlen >> 16) & 0xff) as u8, ((dlen >> 8) & 0xff) as u8, (dlen & 0xff) as u8, 0, 0, 0, 0, 0, 1]);
            out.extend_from_slice(&grpc_data);

            // Trailing HEADERS stream 1 (END_STREAM | END_HEADERS = 0x05) with Huffman-encoded "0" (`00000111` -> 5-bit `00000` + EOS `111` = `0x07`)
            let mut tr = Vec::new();
            tr.push(0x00);
            tr.push(11);
            tr.extend_from_slice(b"grpc-status");
            tr.push(0x81); // Huffman flag | len 1
            tr.push(0x07); // '0' (0b00000) + 0b111 padding
            out.extend_from_slice(&[0, 0, tr.len() as u8, 1, 0x05, 0, 0, 0, 1]);
            out.extend_from_slice(&tr);

            sock.write_all(&out).unwrap();
            sock.flush().unwrap();
        });

        let req = AdminBgStartRequest {
            ipv6: true,
            server_port: 12334,
            config_content: "{}".to_string(),
            ..Default::default()
        };
        let resp = invoke_admin_bg_unary(
            addr,
            Some("supersecret012345678901234567890123"),
            "Start",
            &encode_start_request(&req),
            Duration::from_secs(5),
        )
        .expect("h2c unary call");

        assert_eq!(resp.message, "OK");
        assert_eq!(resp.system_proxy, "127.0.0.1:12334");
        assert!(resp.system_proxy_socks);
        server.join().unwrap();
    }
}
