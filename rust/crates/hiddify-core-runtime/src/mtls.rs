use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;

use hiddify_service_ctl::cert::{
    CertificatePair, certificate_has_loopback_san, generate_certificate_pair,
};
use parking_lot::{Mutex, RwLock};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring::default_provider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, Error as TlsError, ServerConfig,
    SignatureScheme,
};

use crate::settings::{SettingValue, SettingsError, get_setting, put_settings};

pub const STORED_CLIENT_CERT_REL: &str = "grpc/client.crt";

#[derive(Default)]
pub struct MtlsState {
    server_cert: Mutex<Option<CertificatePair>>,
    trusted_client_ders: Arc<RwLock<Vec<Vec<u8>>>>,
}

impl MtlsState {
    pub fn new() -> Self {
        Self {
            server_cert: Mutex::new(None),
            trusted_client_ders: Arc::new(RwLock::new(Vec::new())),
        }
    }

    pub fn server_public_key_pem(&self) -> Option<Vec<u8>> {
        self.server_cert
            .lock()
            .as_ref()
            .map(|p| p.certificate.clone())
    }

    /// Loads or creates the process-wide gRPC server certificate in `AppSettings.db`,
    /// preserving the exact cross-process pinning behavior of `grpc_server.go:loadServerCertificate`.
    pub fn ensure_server_certificate(&self, working_dir: &Path) -> Result<CertificatePair, String> {
        let mut guard = self.server_cert.lock();
        if let Some(ref existing) = *guard {
            return Ok(existing.clone());
        }

        let priv_res = get_setting(working_dir, "grpc_server_private_key");
        let pub_res = get_setting(working_dir, "grpc_server_public_key");

        match (&priv_res, &pub_res) {
            (Err(SettingsError::StoreError(e)), _) => {
                return Err(format!("read the gRPC server certificate: {e}"));
            }
            (_, Err(SettingsError::StoreError(e))) => {
                return Err(format!("read the gRPC server certificate: {e}"));
            }
            (Ok(SettingValue::Bytes(priv_pem)), Ok(SettingValue::Bytes(pub_pem)))
                if certificate_has_loopback_san(pub_pem) =>
            {
                let pair = CertificatePair {
                    certificate: pub_pem.clone(),
                    private_key: priv_pem.clone(),
                };
                *guard = Some(pair.clone());
                return Ok(pair);
            }
            _ => {}
        }

        let pair = generate_certificate_pair()?;
        let _ = put_settings(
            working_dir,
            &[
                (
                    "grpc_server_public_key",
                    SettingValue::Bytes(pair.certificate.clone()),
                ),
                (
                    "grpc_server_private_key",
                    SettingValue::Bytes(pair.private_key.clone()),
                ),
            ],
        );
        *guard = Some(pair.clone());
        Ok(pair)
    }

    pub fn add_client_certificate_pem(&self, client_pem: &[u8]) -> Result<(), String> {
        let text = std::str::from_utf8(client_pem)
            .map_err(|_| "client PEM is not valid UTF-8".to_string())?;
        if text.contains("-----BEGIN PUBLIC KEY-----")
            && !text.contains("-----BEGIN CERTIFICATE-----")
        {
            return Err("client CERTIFICATE PEM required for mTLS, got PUBLIC KEY".to_string());
        }
        let mut cursor = Cursor::new(client_pem);
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cursor)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("failed to decode client PEM: {e}"))?;
        if certs.is_empty() {
            return Err("failed to decode client PEM: no CERTIFICATE block found".to_string());
        }
        let mut pool = self.trusted_client_ders.write();
        for cert in certs {
            let raw = cert.as_ref().to_vec();
            if !pool.iter().any(|existing| existing == &raw) {
                pool.push(raw);
            }
        }
        Ok(())
    }

    pub fn trust_stored_client_certificate(&self, base_path: &Path) -> Result<(), String> {
        let cert_path = base_path.join(STORED_CLIENT_CERT_REL);
        let pem = fs::read(&cert_path)
            .map_err(|e| format!("read {}: {e}", cert_path.display()))?;
        self.add_client_certificate_pem(&pem)
    }

    pub fn build_tls_server_config(&self, working_dir: &Path) -> Result<Arc<ServerConfig>, String> {
        let pair = self.ensure_server_certificate(working_dir)?;
        let mut cert_reader = Cursor::new(&pair.certificate);
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("parse server cert PEM: {e}"))?;
        if certs.is_empty() {
            return Err("server certificate PEM contained no certificates".into());
        }

        let mut key_reader = Cursor::new(&pair.private_key);
        let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
            .map_err(|e| format!("parse server key PEM: {e}"))?
            .ok_or_else(|| "server private key PEM contained no key".to_string())?;

        let verifier = Arc::new(PinnedClientCertVerifier {
            trusted_ders: Arc::clone(&self.trusted_client_ders),
        });

        let provider = Arc::new(default_provider());
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("tls protocol versions: {e}"))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|e| format!("configure server TLS cert: {e}"))?;
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        Ok(Arc::new(cfg))
    }
}

#[derive(Debug)]
struct PinnedClientCertVerifier {
    trusted_ders: Arc<RwLock<Vec<Vec<u8>>>>,
}

impl ClientCertVerifier for PinnedClientCertVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        let raw = end_entity.as_ref();
        let trusted = self.trusted_ders.read();
        // Constant-time comparison across pinned client certificates
        let mut matched = false;
        for candidate in trusted.iter() {
            if candidate.len() == raw.len() {
                let mut diff = 0u8;
                for (&a, &b) in candidate.iter().zip(raw.iter()) {
                    diff |= a ^ b;
                }
                if diff == 0 {
                    matched = true;
                }
            }
        }
        if matched {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(TlsError::General(
                "untrusted mTLS client certificate".to_string(),
            ))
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

pub(crate) fn build_pinned_mtls_client_config(
    server_cert_pem: &[u8],
    client_cert_pem: &[u8],
    client_key_pem: &[u8],
) -> Result<Arc<ClientConfig>, String> {
    let srv_certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut Cursor::new(server_cert_pem))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("parse server certificate PEM: {e}"))?;
    let expected_ders: Vec<Vec<u8>> = srv_certs.into_iter().map(|c| c.as_ref().to_vec()).collect();
    if expected_ders.is_empty() {
        return Err("no server certificate found in PEM".to_string());
    }
    let cli_certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut Cursor::new(client_cert_pem))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("parse client certificate PEM: {e}"))?;
    if cli_certs.is_empty() {
        return Err("no client certificate found in PEM".to_string());
    }
    let cli_key: PrivateKeyDer<'static> =
        rustls_pemfile::private_key(&mut Cursor::new(client_key_pem))
            .map_err(|e| format!("parse client private key PEM: {e}"))?
            .ok_or_else(|| "no client private key found in PEM".to_string())?;

    let mut cfg = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls protocol versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedServerCertVerifier { expected_ders }))
        .with_client_auth_cert(cli_certs, cli_key)
        .map_err(|e| format!("configure client TLS auth: {e}"))?;
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct PinnedServerCertVerifier {
    expected_ders: Vec<Vec<u8>>,
}

impl ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let raw = end_entity.as_ref();
        let mut matched = false;
        for candidate in &self.expected_ders {
            if candidate.len() == raw.len() {
                let mut diff = 0u8;
                for (&a, &b) in candidate.iter().zip(raw.iter()) {
                    diff |= a ^ b;
                }
                if diff == 0 {
                    matched = true;
                }
            }
        }
        if matched {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::General("server certificate pin mismatch".into()))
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
