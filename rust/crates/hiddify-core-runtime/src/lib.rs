//! Pure-Rust `hiddify-core` runtime (`hiddify-core-runtime`).
//!
//! Replaces the legacy Go `v2/hcore`, `v2/hcore/adminbg`, `v2/hcore/adminbgservice`,
//! `v2/hcore/tunnel`, `v2/db`, and `cmd/*` packages on top of the pure-Rust `hiddify-sing-box` `v5`.

pub mod app_control;
pub mod cli;
pub mod connections;
mod dns_wire;
pub mod fetch;
pub mod grpc_server;
pub mod mtls;
pub mod network_check;
pub mod outbounds;
pub mod protect;
pub mod proto;
pub mod service_check;
pub mod settings;
pub mod speedtest;
pub mod state;
pub mod tunnel;
pub mod used;

pub use cli::parse_cli;
pub use grpc_server::{
    grpc_listen_address, start_grpc_server_by_mode, start_standalone_core_grpc_server,
};
pub use state::{
    CoreManager, CoreStoppedCallback, build_id, core_commit, core_version, global_core,
};
pub use tunnel::{
    TunnelOptions, tunnel_apply, tunnel_find_connection_owner, tunnel_pause, tunnel_reload,
    tunnel_start, tunnel_stop, tunnel_stop_engine, tunnel_wake, tunnel_wake_now,
};

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Cursor;
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::time::Duration;

    use hiddify_service_ctl::generate_certificate_pair;
    use hyper_util::rt::TokioIo;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::{ring::default_provider, verify_tls12_signature, verify_tls13_signature};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;
    use tonic::Request;
    use tonic::metadata::MetadataValue;
    use tonic::transport::{Channel, Endpoint, Uri};
    use tower::service_fn;

    use super::*;
    use crate::grpc_server::spawn_tunnel_control_server;
    use crate::proto::hcommon::{Empty, ResponseCode};
    use crate::proto::hcore::core_client::CoreClient;
    use crate::proto::hcore::{
        CoreStates, ExportDiagnosticsRequest, ParseRequest, SetupMode, SetupRequest, StartRequest,
    };
    use crate::proto::hello::HelloRequest;
    use crate::proto::hello::hello_client::HelloClient;
    use crate::settings::{
        SettingValue, get_bool_setting, get_setting, get_string_setting, put_settings,
    };

    #[derive(Debug)]
    struct PinnedServerVerifier {
        expected_der: Vec<u8>,
    }

    impl ServerCertVerifier for PinnedServerVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, TlsError> {
            if end_entity.as_ref() == self.expected_der.as_slice() {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(TlsError::General("server cert pin mismatch".into()))
            }
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, TlsError> {
            verify_tls12_signature(
                message,
                cert,
                dss,
                &default_provider().signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, TlsError> {
            verify_tls13_signature(
                message,
                cert,
                dss,
                &default_provider().signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    async fn connect_pinned_mtls(
        port: u16,
        server_cert_pem: &[u8],
        client_cert_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<Channel, tonic::transport::Error> {
        let srv_certs: Vec<CertificateDer<'static>> =
            rustls_pemfile::certs(&mut Cursor::new(server_cert_pem))
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
        let cli_certs: Vec<CertificateDer<'static>> =
            rustls_pemfile::certs(&mut Cursor::new(client_cert_pem))
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
        let cli_key: PrivateKeyDer<'static> =
            rustls_pemfile::private_key(&mut Cursor::new(client_key_pem))
                .unwrap()
                .unwrap();

        let mut client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedServerVerifier {
                expected_der: srv_certs[0].as_ref().to_vec(),
            }))
            .with_client_auth_cert(cli_certs, cli_key)
            .unwrap();
        client_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = TlsConnector::from(Arc::new(client_cfg));

        Endpoint::try_from(format!("http://127.0.0.1:{port}"))
            .unwrap()
            .connect_with_connector(service_fn(move |_: Uri| {
                let conn = connector.clone();
                async move {
                    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
                    let sni = ServerName::try_from("localhost").unwrap();
                    let tls = conn.connect(sni, tcp).await?;
                    Ok::<_, std::io::Error>(TokioIo::new(tls))
                }
            }))
            .await
    }

    fn free_port() -> u16 {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[test]
    fn test_app_settings_wire_compatibility() {
        let dir = std::env::temp_dir().join(format!("hcore_settings_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        put_settings(
            &dir,
            &[
                (
                    "HiddifySettingsJson",
                    SettingValue::String(r#"{"region":"other"}"#.into()),
                ),
                (
                    "lastStartRequestDisableMemoryLimit",
                    SettingValue::Bool(true),
                ),
                (
                    "grpc_server_public_key",
                    SettingValue::Bytes(b"CERT-BYTES".to_vec()),
                ),
            ],
        )
        .unwrap();

        assert_eq!(
            get_string_setting(&dir, "HiddifySettingsJson").as_deref(),
            Some(r#"{"region":"other"}"#)
        );
        assert_eq!(
            get_bool_setting(&dir, "lastStartRequestDisableMemoryLimit"),
            Some(true)
        );
        match get_setting(&dir, "grpc_server_public_key").unwrap() {
            SettingValue::Bytes(b) => assert_eq!(b, b"CERT-BYTES"),
            other => panic!("unexpected setting variant: {other:?}"),
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_mtls_grpc_dynamic_client_cert_and_core_lifecycle() {
        let _guard = crate::state::GLOBAL_CORE_TEST_LOCK.lock();
        let dir = std::env::temp_dir().join(format!("hcore_mtls_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let port = free_port();
        let listen = format!("127.0.0.1:{port}");
        let mgr = global_core();

        mgr.setup(
            &SetupRequest {
                base_path: dir.to_string_lossy().into_owned(),
                working_dir: dir.to_string_lossy().into_owned(),
                temp_dir: dir.join("temp").to_string_lossy().into_owned(),
                listen: listen.clone(),
                mode: SetupMode::GrpcNormal as i32,
                debug: false,
                ..Default::default()
            },
            None,
        )
        .expect("setup GRPC_NORMAL mTLS");

        let server_cert_pem = mgr
            .mtls
            .server_public_key_pem()
            .expect("server public key PEM");

        // Dynamically generate a leaf client identity AFTER server started (simulating AddGrpcClientPublicKey)
        let client_pair = generate_certificate_pair().expect("generate client cert");
        mgr.mtls
            .add_client_certificate_pem(&client_pair.certificate)
            .expect("trust client cert dynamically");

        let mgr_c = mgr.clone();
        mgr.rt.block_on(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;

            // 1. Untrusted client must fail handshake / RPC
            let untrusted_pair = generate_certificate_pair().unwrap();
            if let Ok(ch) = connect_pinned_mtls(
                port,
                &server_cert_pem,
                &untrusted_pair.certificate,
                &untrusted_pair.private_key,
            )
            .await
            {
                let mut bad_hello = HelloClient::new(ch);
                assert!(
                    bad_hello
                        .say_hello(HelloRequest { name: "eve".into() })
                        .await
                        .is_err()
                );
            }

            // 2. Trusted mTLS client succeeds on Hello + Core RPCs
            let ch = connect_pinned_mtls(
                port,
                &server_cert_pem,
                &client_pair.certificate,
                &client_pair.private_key,
            )
            .await
            .expect("connect mTLS channel");

            let mut hello = HelloClient::new(ch.clone());
            let greet = hello
                .say_hello(HelloRequest {
                    name: "Hiddify".into(),
                })
                .await
                .unwrap()
                .into_inner();
            assert_eq!(greet.message, "Hello, Hiddify");

            let mut core = CoreClient::new(ch);
            let parsed = core
                .parse(ParseRequest {
                    content: "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&type=ws&path=%2Fws#TestNode\n".into(),
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner();
            assert_eq!(parsed.response_code, ResponseCode::Ok as i32);
            assert!(parsed.content.contains("example.com"));

            let sys = core.get_system_info(Empty {}).await.unwrap().into_inner();
            assert!(sys.memory > 0);

            // Verify ChangeHiddifySettings with Dart SingboxConfigOption.toJson() (containing explicit JSON nulls)
            // followed by non-raw StartService (full build_config -> SingBox::new_with_platform -> start)
            let mixed_port = free_port();
            let clash_port = free_port();
            let dart_settings = format!(
                r#"{{
                    "region": "other",
                    "balancer-strategy": "round-robin",
                    "default-proxy": "balance",
                    "use-system-tls-engine": true,
                    "execute-config-as-is": false,
                    "log-level": "warn",
                    "log-level-until": null,
                    "log-level-after": null,
                    "resolve-destination": false,
                    "ipv6-mode": "ipv4_only",
                    "remote-dns-address": "1.1.1.1",
                    "remote-dns-domain-strategy": "",
                    "direct-dns-address": "1.1.1.1",
                    "direct-dns-domain-strategy": "",
                    "mixed-port": {mixed_port},
                    "tproxy-port": 0,
                    "direct-port": 0,
                    "redirect-port": 0,
                    "enable-mixed-port": true,
                    "enable-tproxy-port": false,
                    "enable-direct-port": false,
                    "enable-redirect-port": false,
                    "tun-implementation": "sing15",
                    "mtu": 9000,
                    "strict-route": true,
                    "connection-test-url": "http://cp.cloudflare.com/",
                    "ipinfo-url": null,
                    "keep-top": -1,
                    "keep-top-quick": false,
                    "keep-top-countries": [],
                    "keep-top-pinned": [],
                    "keep-tags": [],
                    "url-test-interval": 600,
                    "enable-clash-api": true,
                    "clash-api-port": {clash_port},
                    "enable-tun": false,
                    "router-mode": false,
                    "set-system-proxy": false,
                    "allow-connection-from-lan": false,
                    "lan-sharing-password": "",
                    "lan-sharing-port": 0,
                    "local-proxy-auth": false,
                    "local-proxy-in-vpn": false,
                    "enable-fake-dns": false,
                    "independent-dns-cache": false,
                    "route-rule": {{}},
                    "tls-tricks": {{
                        "enable-fragment": false,
                        "fragment-size": "10-100",
                        "fragment-sleep": "50-200",
                        "mixed-sni-case": false,
                        "enable-padding": false,
                        "padding-size": "1200-1500"
                    }},
                    "chain-status": "off",
                    "extra-security": {{
                        "mode": "warp",
                        "warp": {{ "license-key": "", "endpoint": "profile", "clean-ip": "", "clean-port": 0, "mtu": 0, "masque": null, "awg": null }},
                        "psiphon": {{ "region": "AUTO", "conduit-pairing-id": "" }},
                        "profile": {{ "id": null }}
                    }},
                    "unblocker": {{
                        "mode": "warp",
                        "warp": {{ "license-key": "", "endpoint": "scan", "clean-ip": "", "clean-port": 0, "mtu": 0, "scanner": null, "masque": null, "awg": null, "noise": "", "noise-size": "", "noise-delay": "", "noise-mode": "none" }},
                        "psiphon": {{ "region": "AUTO", "conduit-pairing-id": "" }},
                        "profile": {{ "id": null }}
                    }}
                }}"#
            );
            core.change_hiddify_settings(proto::hcore::ChangeHiddifySettingsRequest {
                hiddify_settings_json: dart_settings,
            })
            .await
            .expect("ChangeHiddifySettings with Dart JSON must succeed");

            let full_started = core
                .start_service(StartRequest {
                    config_content: parsed.content.clone(),
                    enable_raw_config: false,
                    delay_start: false,
                    ..Default::default()
                })
                .await
                .expect("full Hiddify build_config + SingBox start_service must succeed")
                .into_inner();
            let started_state = CoreStates::try_from(full_started.core_state);
            assert!(
                matches!(
                    started_state,
                    Ok(CoreStates::Waiting | CoreStates::Started | CoreStates::NoAvailableProxies)
                ),
                "expected active state after StartService, got {:?}: {}",
                full_started.core_state,
                full_started.message
            );
            // Let background connectivity watcher dial the domain outbound to verify no DNS recursion crash.
            tokio::time::sleep(Duration::from_millis(250)).await;

            // Verify hot_reload while `data/clash.db` is open (must not fail with `cache database already open`)
            let reloaded = mgr_c
                .hot_reload(&StartRequest {
                    config_content: parsed.content.clone(),
                    enable_raw_config: false,
                    ..Default::default()
                })
                .await
                .expect("hot_reload with active clash.db must succeed");
            assert_eq!(
                reloaded.message_type,
                proto::hcore::MessageType::Empty as i32,
                "{}",
                reloaded.message
            );

            // Verify immediate stop -> start cycle reopens `data/clash.db` cleanly even with active background tasks
            let _ = mgr_c.stop_service_wait().await.unwrap();
            let restarted = core
                .start_service(StartRequest {
                    config_content: parsed.content.clone(),
                    enable_raw_config: false,
                    delay_start: false,
                    ..Default::default()
                })
                .await
                .expect("immediate second start_service on data/clash.db must succeed")
                .into_inner();
            assert!(
                matches!(
                    CoreStates::try_from(restarted.core_state),
                    Ok(CoreStates::Waiting | CoreStates::Started | CoreStates::NoAvailableProxies)
                ),
                "expected active state on immediate restart, got {:?}: {}",
                restarted.core_state,
                restarted.message
            );
            let _ = mgr_c.stop_service_wait().await.unwrap();
        });

        mgr.close_mode(SetupMode::GrpcNormal);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tunnel_auth_layer_secret_and_method_whitelist() {
        let mgr = global_core();
        let std_lis = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = std_lis.local_addr().unwrap().port();
        std_lis.set_nonblocking(true).unwrap();

        let secret = "0123456789abcdef0123456789abcdef".to_string();
        let cancel = spawn_tunnel_control_server(mgr, std_lis, secret.clone(), None);

        mgr.rt.block_on(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let ch = Channel::from_shared(format!("http://127.0.0.1:{port}"))
                .unwrap()
                .connect()
                .await
                .unwrap();

            // Missing secret -> Unauthenticated
            let mut hello = HelloClient::new(ch.clone());
            let err = hello
                .say_hello(HelloRequest { name: "x".into() })
                .await
                .unwrap_err();
            assert_eq!(err.code(), tonic::Code::Unauthenticated);

            // Valid secret on allowed method (`SayHello`) -> OK
            let mut req = Request::new(HelloRequest { name: "tun".into() });
            req.metadata_mut().insert(
                "x-hiddify-secret",
                MetadataValue::try_from(secret.as_str()).unwrap(),
            );
            let ok = hello.say_hello(req).await.unwrap().into_inner();
            assert_eq!(ok.message, "Hello, tun");

            // Valid secret on disallowed lifecycle method (`Stop`) -> PermissionDenied
            let mut core = CoreClient::new(ch);
            let mut stop_req = Request::new(Empty {});
            stop_req.metadata_mut().insert(
                "x-hiddify-secret",
                MetadataValue::try_from(secret.as_str()).unwrap(),
            );
            let denied = core.stop(stop_req).await.unwrap_err();
            assert_eq!(denied.code(), tonic::Code::PermissionDenied);

            // Valid secret on `ExportDiagnostics` with non-inline destination -> PermissionDenied
            let mut diag_req = Request::new(ExportDiagnosticsRequest {
                inline: false,
                destination_path: "/tmp/evil.zip".into(),
                ..Default::default()
            });
            diag_req.metadata_mut().insert(
                "x-hiddify-secret",
                MetadataValue::try_from(secret.as_str()).unwrap(),
            );
            let diag_denied = core.export_diagnostics(diag_req).await.unwrap_err();
            assert_eq!(diag_denied.code(), tonic::Code::PermissionDenied);
        });

        cancel.cancel();
    }
}
