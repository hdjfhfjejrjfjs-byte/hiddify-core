//! Pure-Rust Cloudflare WARP registration, account licensing, endpoint randomization,
//! Sing-box endpoint generation, and WireGuard INI parsing (`v2/config/warp.go`,
//! `v2/config/warp_account.go`, `cmd/cmd_warp.go`, `github.com/hiddify/warp-plus/warp`).

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use chrono::{SecondsFormat, Utc};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;
use x25519_dalek::{PublicKey, StaticSecret};

pub const WARP_API_BASE: &str = "https://api.cloudflareclient.com/v0a4005";

pub const WARP_PORTS: &[u16] = &[
    500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942, 943, 945, 946,
    955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1701, 1843, 2371, 2408,
    2506, 3138, 3476, 3581, 3854, 4177, 4198, 4233, 4500, 5279, 5956, 7103, 7152, 7156, 7281,
    7559, 8319, 8742, 8854, 8886,
];

const WARP_V4_PREFIXES: &[[u8; 3]] = &[
    [162, 159, 192],
    [162, 159, 193],
    [162, 159, 195],
    [188, 114, 96],
    [188, 114, 97],
    [188, 114, 98],
    [188, 114, 99],
];

const WARP_V6_PREFIXES: &[u128] = &[
    0x2606_4700_00d0_0000_0000_0000_0000_0000,
    0x2606_4700_00d1_0000_0000_0000_0000_0000,
];

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WarpAccount {
    #[serde(rename = "account-id", default, skip_serializing_if = "String::is_empty")]
    pub account_id: String,
    #[serde(rename = "access-token", default, skip_serializing_if = "String::is_empty")]
    pub access_token: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WarpWireguardConfig {
    #[serde(rename = "private-key", default, skip_serializing_if = "String::is_empty")]
    pub private_key: String,
    #[serde(rename = "local-address-ipv4", default, skip_serializing_if = "String::is_empty")]
    pub local_address_ipv4: String,
    #[serde(rename = "local-address-ipv6", default, skip_serializing_if = "String::is_empty")]
    pub local_address_ipv6: String,
    #[serde(rename = "peer-public-key", default, skip_serializing_if = "String::is_empty")]
    pub peer_public_key: String,
    #[serde(rename = "client-id", default, skip_serializing_if = "String::is_empty")]
    pub client_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WarpGenerationResponse {
    #[serde(flatten)]
    pub account: WarpAccount,
    pub log: String,
    pub config: WarpWireguardConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IdentityAccount {
    #[serde(default)]
    pub created: String,
    #[serde(default)]
    pub updated: String,
    #[serde(default)]
    pub license: String,
    #[serde(default)]
    pub premium_data: i64,
    #[serde(default)]
    pub warp_plus: bool,
    #[serde(default)]
    pub account_type: String,
    #[serde(default)]
    pub referral_renewal_countdown: i64,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub quota: i64,
    #[serde(default)]
    pub usage: i64,
    #[serde(default)]
    pub referral_count: i64,
    #[serde(default)]
    pub ttl: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IdentityConfigPeerEndpoint {
    #[serde(default)]
    pub v4: String,
    #[serde(default)]
    pub v6: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IdentityConfigPeer {
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub endpoint: IdentityConfigPeerEndpoint,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IdentityConfigInterfaceAddresses {
    #[serde(default)]
    pub v4: String,
    #[serde(default)]
    pub v6: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IdentityConfigInterface {
    #[serde(default)]
    pub addresses: IdentityConfigInterfaceAddresses,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IdentityConfig {
    #[serde(default)]
    pub peers: Vec<IdentityConfigPeer>,
    #[serde(default)]
    pub interface: IdentityConfigInterface,
    #[serde(default)]
    pub client_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Identity {
    #[serde(default)]
    pub private_key: String,
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub account: IdentityAccount,
    #[serde(default)]
    pub config: IdentityConfig,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WireGuardIniConfig {
    #[serde(rename = "Interface")]
    pub interface: WireGuardIniInterface,
    #[serde(rename = "Peer")]
    pub peer: WireGuardIniPeer,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WireGuardIniInterface {
    #[serde(rename = "PrivateKey")]
    pub private_key: String,
    #[serde(rename = "DNS")]
    pub dns: String,
    #[serde(rename = "Address")]
    pub address: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WireGuardIniPeer {
    #[serde(rename = "PublicKey")]
    pub public_key: String,
    #[serde(rename = "AllowedIPs")]
    pub allowed_ips: Vec<String>,
    #[serde(rename = "Endpoint")]
    pub endpoint: String,
}

/// Generates a clamped Curve25519 WireGuard keypair `(private_b64, public_b64)` matching `warp-plus/warp/key.go`.
pub fn generate_wireguard_keypair() -> Result<(String, String), String> {
    let mut raw = [0u8; 32];
    getrandom::getrandom(&mut raw).map_err(|e| format!("getrandom failed: {e}"))?;
    raw[0] &= 248;
    raw[31] &= 127;
    raw[31] |= 64;
    let secret = StaticSecret::from(raw);
    let public = PublicKey::from(&secret);
    Ok((
        B64_STD.encode(secret.to_bytes()),
        B64_STD.encode(public.as_bytes()),
    ))
}

/// Picks a random Cloudflare WARP IPv4/IPv6 endpoint matching `warp.RandomWarpEndpoint(v4, v6)`.
pub fn random_warp_endpoint(v4: bool, v6: bool) -> Result<SocketAddr, String> {
    if !v4 && !v6 {
        return Err("neither IPv4 nor IPv6 enabled for WARP endpoint".to_string());
    }
    let total_prefixes = (if v4 { WARP_V4_PREFIXES.len() } else { 0 })
        + (if v6 { WARP_V6_PREFIXES.len() } else { 0 });
    let mut rand_buf = [0u8; 16];
    getrandom::getrandom(&mut rand_buf).map_err(|e| format!("getrandom failed: {e}"))?;

    let prefix_choice = (u32::from_le_bytes([rand_buf[0], rand_buf[1], rand_buf[2], rand_buf[3]])
        as usize)
        % total_prefixes;
    let port_idx = (u32::from_le_bytes([rand_buf[4], rand_buf[5], rand_buf[6], rand_buf[7]])
        as usize)
        % WARP_PORTS.len();
    let port = WARP_PORTS[port_idx];

    let v4_count = if v4 { WARP_V4_PREFIXES.len() } else { 0 };
    let ip = if prefix_choice < v4_count {
        let p = WARP_V4_PREFIXES[prefix_choice];
        let host = rand_buf[8];
        IpAddr::V4(Ipv4Addr::new(p[0], p[1], p[2], host))
    } else {
        let p = WARP_V6_PREFIXES[prefix_choice - v4_count];
        let host = u64::from_le_bytes([
            rand_buf[8],
            rand_buf[9],
            rand_buf[10],
            rand_buf[11],
            rand_buf[12],
            rand_buf[13],
            rand_buf[14],
            rand_buf[15],
        ]) as u128;
        IpAddr::V6(Ipv6Addr::from(p | host))
    };
    Ok(SocketAddr::new(ip, port))
}

fn parse_url_parts(full_url: &str) -> Result<(bool, String, u16, String), String> {
    let (https, rest) = if let Some(r) = full_url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = full_url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!("unsupported URL scheme: {full_url}"));
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some(rest_v6) = authority.strip_prefix('[') {
        let close = rest_v6
            .find(']')
            .ok_or_else(|| format!("invalid IPv6 authority: {authority}"))?;
        let h = &rest_v6[..close];
        let after = &rest_v6[close + 1..];
        let p = if let Some(p_str) = after.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|e| format!("invalid port in {authority}: {e}"))?
        } else if https {
            443
        } else {
            80
        };
        (h.to_string(), p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|e| format!("invalid port in {authority}: {e}"))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), if https { 443 } else { 80 })
    };
    Ok((https, host, port, path.to_string()))
}

fn connect_cloudflare_or_host(host: &str, port: u16) -> Result<TcpStream, String> {
    let timeout = Duration::from_secs(5);
    // Match warp-plus/warp/tls.go: try a random 141.101.113.0/24:443 edge first for api.cloudflareclient.com,
    // falling back cleanly to normal DNS resolution if blocked or unreachable.
    if host.eq_ignore_ascii_case("api.cloudflareclient.com") && port == 443 {
        let mut b = [0u8; 1];
        let _ = getrandom::getrandom(&mut b);
        let edge = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(141, 101, 113, b[0])), 443);
        if let Ok(s) = TcpStream::connect_timeout(&edge, timeout) {
            let _ = s.set_read_timeout(Some(Duration::from_secs(15)));
            let _ = s.set_write_timeout(Some(Duration::from_secs(15)));
            return Ok(s);
        }
    }
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host}:{port}: {e}"))?
        .collect();
    let mut last_err = format!("no addresses resolved for {host}:{port}");
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                let _ = s.set_read_timeout(Some(Duration::from_secs(15)));
                let _ = s.set_write_timeout(Some(Duration::from_secs(15)));
                return Ok(s);
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(format!("connect {host}:{port}: {last_err}"))
}

fn read_http_response<R: Read>(reader: R) -> Result<(u16, String, Vec<u8>), String> {
    let mut buf = BufReader::new(reader);
    let mut status_line = String::new();
    buf.read_line(&mut status_line)
        .map_err(|e| format!("read status line: {e}"))?;
    let status_trimmed = status_line.trim_end_matches(&['\r', '\n'][..]);
    let mut parts = status_trimmed.splitn(3, ' ');
    let _http_ver = parts.next().unwrap_or("");
    let code_str = parts
        .next()
        .ok_or_else(|| format!("malformed HTTP status line: {status_trimmed}"))?;
    let code = code_str
        .parse::<u16>()
        .map_err(|e| format!("invalid HTTP status code {code_str}: {e}"))?;
    let status_text = format!("{} {}", code, parts.next().unwrap_or("")).trim().to_string();

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    loop {
        let mut line = String::new();
        let n = buf
            .read_line(&mut line)
            .map_err(|e| format!("read header: {e}"))?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "content-length" {
                content_length = val.parse::<usize>().ok();
            } else if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }

    let mut body = Vec::new();
    if chunked {
        loop {
            let mut size_line = String::new();
            buf.read_line(&mut size_line)
                .map_err(|e| format!("read chunk size: {e}"))?;
            let hex_part = size_line
                .trim()
                .split(';')
                .next()
                .unwrap_or("")
                .trim();
            let chunk_size = usize::from_str_radix(hex_part, 16)
                .map_err(|e| format!("invalid chunk size {hex_part:?}: {e}"))?;
            if chunk_size == 0 {
                let mut trailer = String::new();
                let _ = buf.read_line(&mut trailer);
                break;
            }
            let start = body.len();
            body.resize(start + chunk_size, 0);
            buf.read_exact(&mut body[start..])
                .map_err(|e| format!("read chunk body: {e}"))?;
            let mut crlf = [0u8; 2];
            buf.read_exact(&mut crlf)
                .map_err(|e| format!("read chunk CRLF: {e}"))?;
        }
    } else if let Some(len) = content_length {
        body.resize(len, 0);
        buf.read_exact(&mut body)
            .map_err(|e| format!("read body ({len} bytes): {e}"))?;
    } else {
        buf.read_to_end(&mut body)
            .map_err(|e| format!("read body to EOF: {e}"))?;
    }
    Ok((code, status_text, body))
}

fn http_json_request(
    method: &str,
    full_url: &str,
    auth_token: Option<&str>,
    body: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    let (https, host, port, path) = parse_url_parts(full_url)?;
    let tcp = connect_cloudflare_or_host(&host, port)?;

    let payload = body.unwrap_or(&[]);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Content-Type: application/json; charset=UTF-8\r\n\
         User-Agent: okhttp/3.12.1\r\n\
         CF-Client-Version: a-6.30-3596\r\n\
         Accept: application/json\r\n\
         Connection: close\r\n"
    );
    if let Some(tok) = auth_token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if body.is_some() {
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");

    let (code, status_text, resp_body) = if https {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = ClientConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS protocol config: {e}"))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let server_name = ServerName::try_from(host.clone())
            .map_err(|e| format!("invalid TLS server name {host}: {e}"))?;
        let conn = ClientConnection::new(Arc::new(tls_cfg), server_name)
            .map_err(|e| format!("TLS connection init: {e}"))?;
        let mut tls_stream = StreamOwned::new(conn, tcp);
        tls_stream
            .write_all(req.as_bytes())
            .and_then(|_| tls_stream.write_all(payload))
            .and_then(|_| tls_stream.flush())
            .map_err(|e| format!("TLS write: {e}"))?;
        read_http_response(tls_stream)?
    } else {
        let mut stream = tcp;
        stream
            .write_all(req.as_bytes())
            .and_then(|_| stream.write_all(payload))
            .and_then(|_| stream.flush())
            .map_err(|e| format!("HTTP write: {e}"))?;
        read_http_response(stream)?
    };

    if !(200..300).contains(&code) {
        return Err(format!("API request failed with status: {status_text}"));
    }
    Ok(resp_body)
}

fn unwrap_result_envelope(raw: &[u8]) -> Result<Value, String> {
    let val: Value = serde_json::from_slice(raw).map_err(|e| format!("invalid JSON: {e}"))?;
    if let Some(res) = val.get("result") {
        if res.is_object() {
            return Ok(res.clone());
        }
    }
    Ok(val)
}

pub fn register_device_at(api_base: &str, public_key: &str) -> Result<Identity, String> {
    let tos = Utc::now().to_rfc3339_opts(SecondsFormat::Nanos, true);
    let body = serde_json::to_vec(&json!({
        "fcm_token": "",
        "install_id": "",
        "key": public_key,
        "locale": "en_US",
        "model": "PC",
        "tos": tos,
        "type": "Android",
        "warp_enabled": true,
    }))
    .map_err(|e| e.to_string())?;
    let url = format!("{}/reg", api_base.trim_end_matches('/'));
    let raw = http_json_request("POST", &url, None, Some(&body))?;
    let unwrapped = unwrap_result_envelope(&raw)?;
    serde_json::from_value(unwrapped).map_err(|e| format!("parse Identity: {e}"))
}

pub fn update_account_license_at(
    api_base: &str,
    auth_token: &str,
    device_id: &str,
    license: &str,
) -> Result<IdentityAccount, String> {
    let body = serde_json::to_vec(&json!({ "license": license })).map_err(|e| e.to_string())?;
    let url = format!("{}/reg/{}/account", api_base.trim_end_matches('/'), device_id);
    let raw = http_json_request("PUT", &url, Some(auth_token), Some(&body))?;
    let unwrapped = unwrap_result_envelope(&raw)?;
    serde_json::from_value(unwrapped).map_err(|e| format!("parse IdentityAccount: {e}"))
}

pub fn delete_device_at(api_base: &str, auth_token: &str, device_id: &str) -> Result<(), String> {
    let url = format!("{}/reg/{}", api_base.trim_end_matches('/'), device_id);
    let _ = http_json_request("DELETE", &url, Some(auth_token), None)?;
    Ok(())
}

pub fn create_identity_only_at(api_base: &str, license: &str) -> Result<Identity, String> {
    let (private_key, public_key) = generate_wireguard_keypair()?;
    let mut identity = register_device_at(api_base, &public_key)?;
    if identity.config.peers.is_empty() {
        return Err("identity contains 0 peers".to_string());
    }
    if !license.is_empty() {
        let acct = update_account_license_at(api_base, &identity.token, &identity.id, license)?;
        identity.account = acct;
    }
    identity.private_key = private_key;
    Ok(identity)
}

/// Exact port of `GenerateWarpInfo` in `v2/config/warp.go`.
pub fn generate_warp_info_at(
    api_base: &str,
    license: &str,
    old_account_id: &str,
    old_access_token: &str,
) -> Result<(Identity, String, WarpWireguardConfig), String> {
    if !old_account_id.is_empty() && !old_access_token.is_empty() {
        let _ = delete_device_at(api_base, old_access_token, old_account_id);
    }
    let identity = create_identity_only_at(api_base, license)?;
    let log = format!(
        "Warp+ enabled: {}\n\nAccount type: {}\n",
        identity.account.warp_plus, identity.account.account_type
    );
    let peer_pub = identity
        .config
        .peers
        .first()
        .map(|p| p.public_key.clone())
        .unwrap_or_default();
    let cfg = WarpWireguardConfig {
        private_key: identity.private_key.clone(),
        peer_public_key: peer_pub,
        local_address_ipv4: identity.config.interface.addresses.v4.clone(),
        local_address_ipv6: identity.config.interface.addresses.v6.clone(),
        client_id: identity.config.client_id.clone(),
    };
    Ok((identity, log, cfg))
}

pub fn generate_warp_info(
    license: &str,
    old_account_id: &str,
    old_access_token: &str,
) -> Result<(Identity, String, WarpWireguardConfig), String> {
    generate_warp_info_at(WARP_API_BASE, license, old_account_id, old_access_token)
}

/// Exact port of `GenerateWarpAccount` in `v2/config/warp_account.go`.
pub fn generate_warp_account_json_at(
    api_base: &str,
    license_key: &str,
    account_id: &str,
    access_token: &str,
) -> Result<String, String> {
    let (identity, log, wg) = generate_warp_info_at(api_base, license_key, account_id, access_token)?;
    let resp = WarpGenerationResponse {
        account: WarpAccount {
            account_id: identity.id,
            access_token: identity.token,
        },
        log,
        config: wg,
    };
    serde_json::to_string(&resp).map_err(|e| e.to_string())
}

pub fn generate_warp_account_json(
    license_key: &str,
    account_id: &str,
    access_token: &str,
) -> Result<String, String> {
    generate_warp_account_json_at(WARP_API_BASE, license_key, account_id, access_token)
}

/// Converts `WarpWireguardConfig` into Sing-box `option.Endpoint` JSON (`wireGuardToSingbox` + `GenerateWarpSingbox`).
pub fn wireguard_to_singbox_endpoint_json(
    wg_config: &WarpWireguardConfig,
    host: &str,
    port: u16,
    noise_json: Option<&Value>,
) -> Result<String, String> {
    let server = if host.is_empty() { "auto4" } else { host };
    let decoded = B64_STD.decode(&wg_config.client_id).unwrap_or_default();
    let reserved_bytes: [u8; 3] = if decoded.len() >= 3 {
        [decoded[0], decoded[1], decoded[2]]
    } else {
        [0, 0, 0]
    };
    let reserved_b64 = B64_STD.encode(reserved_bytes);

    let mut addresses = Vec::new();
    if !wg_config.local_address_ipv4.is_empty() {
        let v4: Ipv4Addr = wg_config
            .local_address_ipv4
            .parse()
            .map_err(|e| format!("invalid WARP IPv4 {}: {e}", wg_config.local_address_ipv4))?;
        addresses.push(format!("{v4}/24"));
    }
    if !wg_config.local_address_ipv6.is_empty() {
        let v6: Ipv6Addr = wg_config
            .local_address_ipv6
            .parse()
            .map_err(|e| format!("invalid WARP IPv6 {}: {e}", wg_config.local_address_ipv6))?;
        addresses.push(format!("{v6}/128"));
    }

    let mut peer = json!({
        "address": server,
        "public_key": wg_config.peer_public_key,
        "allowed_ips": ["0.0.0.0/0", "::/0"],
        "reserved": reserved_b64,
    });
    if port != 0 {
        peer["port"] = json!(port);
    }

    let mut endpoint = json!({
        "type": "wireguard",
        "tag": "WARP",
        "address": addresses,
        "private_key": wg_config.private_key,
        "peers": [peer],
        "mtu": 1330,
    });
    if let Some(noise) = noise_json {
        if !noise.is_null() && noise.as_object().map(|o| !o.is_empty()).unwrap_or(false) {
            endpoint["noise"] = noise.clone();
        }
    }
    serde_json::to_string_pretty(&endpoint).map_err(|e| e.to_string())
}

/// Parses a standard WireGuard `.conf` INI file (`readWireGuardConfig` in `cmd/cmd_warp.go`).
pub fn parse_wireguard_ini(content: &str) -> WireGuardIniConfig {
    let mut cfg = WireGuardIniConfig::default();
    let mut section = "";
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim();
            continue;
        }
        if section == "Interface" {
            if let Some((_, val)) = line.split_once('=') {
                let v = val.trim().to_string();
                if line.starts_with("PrivateKey") {
                    cfg.interface.private_key = v;
                } else if line.starts_with("DNS") {
                    cfg.interface.dns = v;
                } else if line.starts_with("Address") {
                    cfg.interface.address.push(v);
                }
            }
        } else if section == "Peer" {
            if let Some((_, val)) = line.split_once('=') {
                let v = val.trim().to_string();
                if line.starts_with("PublicKey") {
                    cfg.peer.public_key = v;
                } else if line.starts_with("AllowedIPs") {
                    cfg.peer.allowed_ips.push(v);
                } else if line.starts_with("Endpoint") {
                    cfg.peer.endpoint = v;
                }
            }
        }
    }
    cfg
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn test_wireguard_keygen_and_random_endpoint() {
        let (priv_k, pub_k) = generate_wireguard_keypair().unwrap();
        let priv_bytes = B64_STD.decode(&priv_k).unwrap();
        let pub_bytes = B64_STD.decode(&pub_k).unwrap();
        assert_eq!(priv_bytes.len(), 32);
        assert_eq!(pub_bytes.len(), 32);
        assert_eq!(priv_bytes[0] & 7, 0);
        assert_eq!(priv_bytes[31] & 128, 0);
        assert_eq!(priv_bytes[31] & 64, 64);

        let ep4 = random_warp_endpoint(true, false).unwrap();
        assert!(ep4.ip().is_ipv4());
        assert!(WARP_PORTS.contains(&ep4.port()));

        let ep6 = random_warp_endpoint(false, true).unwrap();
        assert!(ep6.ip().is_ipv6());
        assert!(WARP_PORTS.contains(&ep6.port()));
    }

    #[test]
    fn test_mock_warp_registration_and_singbox_endpoint() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            // 1. POST /reg
            let (mut s1, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = s1.read(&mut buf).unwrap();
            let body1 = r#"{"id":"dev-123","token":"tok-abc","account":{"account_type":"free","warp_plus":false},"config":{"client_id":"AQID","peers":[{"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="}],"interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110:8a36::1"}}}}"#;
            let resp1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body1.len(),
                body1
            );
            s1.write_all(resp1.as_bytes()).unwrap();

            // 2. PUT /reg/dev-123/account
            let (mut s2, _) = listener.accept().unwrap();
            let _ = s2.read(&mut buf).unwrap();
            let body2 = r#"{"account_type":"unlimited","warp_plus":true,"license":"12345678-12345678-12345678"}"#;
            let resp2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body2.len(),
                body2
            );
            s2.write_all(resp2.as_bytes()).unwrap();
        });

        let api_base = format!("http://{addr}");
        let json_str = generate_warp_account_json_at(
            &api_base,
            "12345678-12345678-12345678",
            "",
            "",
        )
        .unwrap();
        handle.join().unwrap();

        let parsed: WarpGenerationResponse = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed.account.account_id, "dev-123");
        assert_eq!(parsed.account.access_token, "tok-abc");
        assert!(parsed.log.contains("Warp+ enabled: true"));
        assert!(parsed.log.contains("Account type: unlimited"));
        assert_eq!(parsed.config.local_address_ipv4, "172.16.0.2");
        assert_eq!(parsed.config.client_id, "AQID");

        let sb_json =
            wireguard_to_singbox_endpoint_json(&parsed.config, "", 0, None).unwrap();
        let sb_val: Value = serde_json::from_str(&sb_json).unwrap();
        assert_eq!(sb_val["type"], "wireguard");
        assert_eq!(sb_val["tag"], "WARP");
        assert_eq!(sb_val["mtu"], 1330);
        assert_eq!(sb_val["peers"][0]["address"], "auto4");
        assert_eq!(sb_val["peers"][0]["reserved"], "AQID");
    }

    #[test]
    fn test_parse_wireguard_ini() {
        let ini = "[Interface]\nPrivateKey = priv123\nAddress = 172.16.0.2/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = pub456\nAllowedIPs = 0.0.0.0/0\nEndpoint = engage.cloudflareclient.com:2408\n";
        let parsed = parse_wireguard_ini(ini);
        assert_eq!(parsed.interface.private_key, "priv123");
        assert_eq!(parsed.interface.dns, "1.1.1.1");
        assert_eq!(parsed.interface.address, vec!["172.16.0.2/32"]);
        assert_eq!(parsed.peer.public_key, "pub456");
        assert_eq!(parsed.peer.endpoint, "engage.cloudflareclient.com:2408");
    }
}
