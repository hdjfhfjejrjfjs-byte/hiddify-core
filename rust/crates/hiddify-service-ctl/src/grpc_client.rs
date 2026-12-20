//! Synchronous `std::net` HTTP/2 Cleartext (`h2c` prior-knowledge) unary gRPC client and Protobuf codec
//! for `adminbgservice.HiddifyAdminBG` (`127.0.0.1:18020`), matching `client.go` & `admin_service_commander.go`.

use crate::elevate::execute_cmd;
use crate::secret::load_control_secret;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Deserializer};
use std::collections::{HashMap, VecDeque};
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

pub const ADMIN_BG_PORT: u16 = 18020;
pub const SECRET_HEADER: &str = "x-hiddify-secret";

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const FRAME_DATA: u8 = 0x0;
const FRAME_HEADERS: u8 = 0x1;
const FRAME_RST_STREAM: u8 = 0x3;
const FRAME_SETTINGS: u8 = 0x4;
const FRAME_PING: u8 = 0x6;
const FRAME_GOAWAY: u8 = 0x7;
const FRAME_WINDOW_UPDATE: u8 = 0x8;
const FRAME_CONTINUATION: u8 = 0x9;

const FLAG_END_STREAM: u8 = 0x1;
const FLAG_ACK: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;
const FLAG_PADDED: u8 = 0x8;
const FLAG_PRIORITY: u8 = 0x20;

const H2_DEFAULT_WINDOW_SIZE: i64 = 65_535;
const H2_DEFAULT_MAX_FRAME_SIZE: usize = 16_384;
const H2_MAX_FRAME_SIZE_LIMIT: usize = 16_777_215;
const SETTINGS_INITIAL_WINDOW_SIZE: u16 = 0x0004;
const SETTINGS_MAX_FRAME_SIZE: u16 = 0x0005;

#[derive(Debug, Clone, Default)]
pub struct AdminBgStartRequest {
    pub ipv6: bool,
    pub server_port: i32,
    pub server_username: String,
    pub server_password: String,
    pub strict_route: bool,
    pub endpoint_independent_nat: bool,
    pub stack: String,
    pub config_content: String,
    pub config_name: String,
    pub settings_json: String,
    pub resources: HashMap<String, Vec<u8>>,
    pub disable_memory_limit: bool,
    pub owner_pid: i32,
    pub proxy_only: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdminBgResponse {
    pub message: String,
    pub system_proxy: String,
    pub system_proxy_socks: bool,
}

#[derive(Debug, Deserialize)]
pub struct ConnectRequestJson {
    #[serde(default, rename = "configContent")]
    pub config_content: String,
    #[serde(default, rename = "configName")]
    pub config_name: String,
    #[serde(default, rename = "settingsJSON")]
    pub settings_json: String,
    #[serde(default, deserialize_with = "deserialize_resources")]
    pub resources: HashMap<String, Vec<u8>>,
    #[serde(default, rename = "disableMemoryLimit")]
    pub disable_memory_limit: bool,
    #[serde(default, rename = "ownerPid")]
    pub owner_pid: i32,
    #[serde(default, rename = "proxyOnly")]
    pub proxy_only: bool,
}

fn deserialize_resources<'de, D>(deserializer: D) -> Result<HashMap<String, Vec<u8>>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw: Option<HashMap<String, serde_json::Value>> = Option::deserialize(deserializer)?;
    let Some(map) = raw else {
        return Ok(HashMap::new());
    };
    let mut out = HashMap::with_capacity(map.len());
    for (k, v) in map {
        match v {
            serde_json::Value::String(s) => {
                let bytes = STANDARD.decode(s.as_bytes()).map_err(serde::de::Error::custom)?;
                out.insert(k, bytes);
            }
            serde_json::Value::Array(arr) => {
                let mut bytes = Vec::with_capacity(arr.len());
                for item in arr {
                    let b = item
                        .as_u64()
                        .and_then(|n| u8::try_from(n).ok())
                        .ok_or_else(|| serde::de::Error::custom("invalid byte in resources"))?;
                    bytes.push(b);
                }
                out.insert(k, bytes);
            }
            serde_json::Value::Null => {}
            _ => return Err(serde::de::Error::custom("invalid resource value")),
        }
    }
    Ok(out)
}

// ============================================================================
// High-level operations matching `client.go` & `admin_service_commander.go`
// ============================================================================

pub fn is_port_in_use(port: u16) -> bool {
    TcpListener::bind(("127.0.0.1", port)).is_err()
}

pub fn connect_from_file(path: &Path) -> Result<(), String> {
    let content = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let req: ConnectRequestJson = serde_json::from_str(&content).map_err(|e| e.to_string())?;
    if req.config_content.is_empty() {
        return Err("missing tunnel configuration".to_string());
    }
    let secret = load_control_secret().map_err(|e| format!("read tunnel control secret: {e}"))?;
    let addr: SocketAddr = ([127, 0, 0, 1], ADMIN_BG_PORT).into();
    let deadline = Instant::now() + Duration::from_secs(60);

    let pre = invoke_admin_bg_unary(addr, Some(&secret), "Status", &[], Duration::from_secs(10));
    if let Ok(resp) = pre {
        if resp.message == "started" {
            let _ = invoke_admin_bg_unary(addr, Some(&secret), "Stop", &[], Duration::from_secs(15));
        }
    }

    let start_req = AdminBgStartRequest {
        config_content: req.config_content,
        config_name: req.config_name,
        settings_json: req.settings_json,
        resources: req.resources,
        disable_memory_limit: req.disable_memory_limit,
        owner_pid: req.owner_pid,
        proxy_only: req.proxy_only,
        ..Default::default()
    };
    let rem = deadline.saturating_duration_since(Instant::now()).max(Duration::from_secs(5));
    let res = invoke_admin_bg_unary(
        addr,
        Some(&secret),
        "Start",
        &encode_start_request(&start_req),
        rem,
    )
    .map_err(|e| format!("VPN service failed to start the background core: {e}"))?;

    if res.message != "OK" {
        let msg = if res.message.is_empty() {
            "unknown error"
        } else {
            &res.message
        };
        return Err(format!("VPN service failed to start the background core: {msg}"));
    }

    let status_rem = deadline.saturating_duration_since(Instant::now()).max(Duration::from_secs(5));
    let status = invoke_admin_bg_unary(addr, Some(&secret), "Status", &[], status_rem)
        .map_err(|e| format!("VPN service started but status check failed: {e}"))?;
    if status.message != "started" {
        return Err(format!(
            "VPN service started but engine status is {:?}",
            status.message
        ));
    }
    Ok(())
}

pub fn disconnect_admin_bg() -> Result<(), String> {
    let secret = load_control_secret().map_err(|e| format!("read tunnel control secret: {e}"))?;
    let addr: SocketAddr = ([127, 0, 0, 1], ADMIN_BG_PORT).into();
    invoke_admin_bg_unary(addr, Some(&secret), "Stop", &[], Duration::from_secs(15)).map(|_| ())
}

pub fn activate_admin_bg_service(opt: &AdminBgStartRequest) -> Result<(), String> {
    start_tunnel_request(opt, true).map(|_| ())
}

pub fn deactivate_admin_bg_service() -> Result<(), String> {
    let secret = load_control_secret().ok();
    let addr: SocketAddr = ([127, 0, 0, 1], ADMIN_BG_PORT).into();
    match invoke_admin_bg_unary(addr, secret.as_deref(), "Stop", &[], Duration::from_secs(20)) {
        Ok(_) => Ok(()),
        Err(e) => {
            let _ = invoke_admin_bg_unary(addr, secret.as_deref(), "Stop", &[], Duration::from_secs(5));
            Err(e)
        }
    }
}

pub fn exit_admin_bg_service() -> Result<bool, String> {
    let secret = load_control_secret().ok();
    let addr: SocketAddr = ([127, 0, 0, 1], ADMIN_BG_PORT).into();
    invoke_admin_bg_unary(addr, secret.as_deref(), "Exit", &[], Duration::from_secs(1)).map(|_| true)
}

fn get_tunnel_service_path() -> PathBuf {
    let bin_folder = env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    let bin_name = if cfg!(target_os = "windows") {
        "HiddifyCore.exe"
    } else {
        "HiddifyCli"
    };
    bin_folder.join(bin_name)
}

fn run_tunnel_service(opt: &AdminBgStartRequest) -> Result<bool, String> {
    let exe_path = get_tunnel_service_path();
    let exe_str = exe_path.to_string_lossy();
    let mut res = execute_cmd(&exe_str, false, &["tunnel", "install"]);
    if res.is_err() {
        res = execute_cmd(&exe_str, true, &["tunnel", "run"]);
    }
    if res.is_ok() {
        thread::sleep(Duration::from_secs(1));
    }
    start_tunnel_request(opt, false)
}

fn start_tunnel_request(opt: &AdminBgStartRequest, install_service: bool) -> Result<bool, String> {
    if !is_port_in_use(ADMIN_BG_PORT) {
        if install_service {
            return run_tunnel_service(opt);
        }
        return Err("service is not running".to_string());
    }
    let secret = load_control_secret().ok();
    let addr: SocketAddr = ([127, 0, 0, 1], ADMIN_BG_PORT).into();
    let _ = invoke_admin_bg_unary(addr, secret.as_deref(), "Stop", &[], Duration::from_secs(5));
    match invoke_admin_bg_unary(
        addr,
        secret.as_deref(),
        "Start",
        &encode_start_request(opt),
        Duration::from_secs(5),
    ) {
        Ok(_) => Ok(true),
        Err(e) => {
            if install_service {
                let _ = exit_admin_bg_service();
                return run_tunnel_service(opt);
            }
            Err(e)
        }
    }
}

// ============================================================================
// Protobuf Wire Codec for `AdminBgStartRequest` & `AdminBgResponse`
// ============================================================================

fn put_varint(buf: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        buf.push(((v as u8) & 0x7F) | 0x80);
        v >>= 7;
    }
    buf.push(v as u8);
}

fn put_bool(buf: &mut Vec<u8>, field: u32, v: bool) {
    if v {
        put_varint(buf, ((field as u64) << 3) | 0);
        buf.push(1);
    }
}

fn put_int32(buf: &mut Vec<u8>, field: u32, v: i32) {
    if v != 0 {
        put_varint(buf, ((field as u64) << 3) | 0);
        put_varint(buf, v as i64 as u64);
    }
}

fn put_bytes_field(buf: &mut Vec<u8>, field: u32, data: &[u8]) {
    if !data.is_empty() {
        put_varint(buf, ((field as u64) << 3) | 2);
        put_varint(buf, data.len() as u64);
        buf.extend_from_slice(data);
    }
}

pub fn encode_start_request(req: &AdminBgStartRequest) -> Vec<u8> {
    let mut buf = Vec::new();
    put_bool(&mut buf, 1, req.ipv6);
    put_int32(&mut buf, 2, req.server_port);
    put_bytes_field(&mut buf, 3, req.server_username.as_bytes());
    put_bytes_field(&mut buf, 4, req.server_password.as_bytes());
    put_bool(&mut buf, 5, req.strict_route);
    put_bool(&mut buf, 6, req.endpoint_independent_nat);
    put_bytes_field(&mut buf, 7, req.stack.as_bytes());
    put_bytes_field(&mut buf, 8, req.config_content.as_bytes());
    put_bytes_field(&mut buf, 9, req.config_name.as_bytes());
    put_bytes_field(&mut buf, 10, req.settings_json.as_bytes());
    for (k, v) in &req.resources {
        let mut entry = Vec::with_capacity(k.len() + v.len() + 8);
        // Map entry always writes key (field 1) and value (field 2)
        put_varint(&mut entry, (1 << 3) | 2);
        put_varint(&mut entry, k.len() as u64);
        entry.extend_from_slice(k.as_bytes());
        put_varint(&mut entry, (2 << 3) | 2);
        put_varint(&mut entry, v.len() as u64);
        entry.extend_from_slice(v);

        put_varint(&mut buf, (11 << 3) | 2);
        put_varint(&mut buf, entry.len() as u64);
        buf.extend_from_slice(&entry);
    }
    put_bool(&mut buf, 12, req.disable_memory_limit);
    put_int32(&mut buf, 13, req.owner_pid);
    put_bool(&mut buf, 14, req.proxy_only);
    buf
}

fn read_varint(data: &[u8], pos: &mut usize) -> Result<u64, String> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while *pos < data.len() && shift < 64 {
        let b = data[*pos];
        *pos += 1;
        result |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err("truncated protobuf varint".to_string())
}

pub fn decode_admin_bg_response(data: &[u8]) -> Result<AdminBgResponse, String> {
    let mut resp = AdminBgResponse::default();
    let mut pos = 0usize;
    while pos < data.len() {
        let tag = read_varint(data, &mut pos)?;
        let field = (tag >> 3) as u32;
        let wire = (tag & 0x7) as u8;
        match wire {
            0 => {
                let v = read_varint(data, &mut pos)?;
                if field == 3 {
                    resp.system_proxy_socks = v != 0;
                }
            }
            1 => {
                pos = pos.checked_add(8).filter(|&p| p <= data.len()).ok_or("eof")?;
            }
            2 => {
                let len = read_varint(data, &mut pos)? as usize;
                let end = pos.checked_add(len).filter(|&p| p <= data.len()).ok_or("eof")?;
                let slice = &data[pos..end];
                pos = end;
                match field {
                    1 => resp.message = String::from_utf8_lossy(slice).into_owned(),
                    2 => resp.system_proxy = String::from_utf8_lossy(slice).into_owned(),
                    _ => {}
                }
            }
            5 => {
                pos = pos.checked_add(4).filter(|&p| p <= data.len()).ok_or("eof")?;
            }
            other => return Err(format!("unexpected wire type {other}")),
        }
    }
    Ok(resp)
}

// ============================================================================
// HTTP/2 Cleartext (`h2c`) Unary gRPC Transport + RFC 7541 HPACK Decoder
// ============================================================================

pub fn invoke_admin_bg_unary(
    addr: SocketAddr,
    secret: Option<&str>,
    method: &str,
    proto_payload: &[u8],
    timeout: Duration,
) -> Result<AdminBgResponse, String> {
    let mut stream = TcpStream::connect_timeout(&addr, timeout).map_err(|e| e.to_string())?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let path = format!("/adminbgservice.HiddifyAdminBG/{method}");
    let authority = addr.to_string();

    // Send connection preface + client SETTINGS + HEADERS first, then stream DATA strictly
    // within RFC 7540 connection and stream flow-control windows so payloads > 65,535 bytes
    // never trigger GOAWAY(FLOW_CONTROL_ERROR) before the server delivers WINDOW_UPDATE.
    let mut init_buf = Vec::with_capacity(256);
    init_buf.extend_from_slice(H2_PREFACE);
    let mut settings_payload = Vec::with_capacity(6);
    settings_payload.extend_from_slice(&SETTINGS_INITIAL_WINDOW_SIZE.to_be_bytes());
    settings_payload.extend_from_slice(&(4u32 << 20).to_be_bytes());
    write_h2_frame(&mut init_buf, FRAME_SETTINGS, 0, 0, &settings_payload);

    // HEADERS frame on stream 1
    let mut hdr_block = Vec::with_capacity(192);
    encode_hpack_literal(&mut hdr_block, ":method", "POST");
    encode_hpack_literal(&mut hdr_block, ":scheme", "http");
    encode_hpack_literal(&mut hdr_block, ":path", &path);
    encode_hpack_literal(&mut hdr_block, ":authority", &authority);
    encode_hpack_literal(&mut hdr_block, "content-type", "application/grpc");
    encode_hpack_literal(&mut hdr_block, "te", "trailers");
    encode_hpack_literal(&mut hdr_block, "user-agent", "grpc-rust-hiddify/0.1");
    if let Some(sec) = secret.filter(|s| !s.is_empty()) {
        encode_hpack_literal(&mut hdr_block, SECRET_HEADER, sec);
    }
    write_h2_frame(
        &mut init_buf,
        FRAME_HEADERS,
        FLAG_END_HEADERS,
        1,
        &hdr_block,
    );

    stream.write_all(&init_buf).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;

    // gRPC length-prefixed DATA message on stream 1
    let mut grpc_msg = Vec::with_capacity(5 + proto_payload.len());
    grpc_msg.push(0u8); // uncompressed
    grpc_msg.extend_from_slice(&(proto_payload.len() as u32).to_be_bytes());
    grpc_msg.extend_from_slice(proto_payload);

    let mut conn_send_window: i64 = H2_DEFAULT_WINDOW_SIZE;
    let mut stream_send_window: i64 = H2_DEFAULT_WINDOW_SIZE;
    let mut peer_initial_window_size: i64 = H2_DEFAULT_WINDOW_SIZE;
    let mut peer_max_frame_size: usize = H2_DEFAULT_MAX_FRAME_SIZE;
    let mut sent_offset: usize = 0;
    flush_request_data(
        &mut stream,
        &grpc_msg,
        &mut sent_offset,
        &mut conn_send_window,
        &mut stream_send_window,
        peer_max_frame_size,
    )?;

    let mut dyn_table: VecDeque<(String, String)> = VecDeque::new();
    let mut data_buf: Vec<u8> = Vec::new();
    let mut grpc_status: Option<String> = None;
    let mut grpc_message: String = String::new();
    let mut end_stream = false;

    while !end_stream {
        let (ftype, flags, stream_id, payload) = read_h2_frame(&mut stream)?;
        match ftype {
            FRAME_SETTINGS => {
                if (flags & FLAG_ACK) == 0 {
                    for pair in payload.chunks_exact(6) {
                        let id = u16::from_be_bytes([pair[0], pair[1]]);
                        let val = u32::from_be_bytes([pair[2], pair[3], pair[4], pair[5]]);
                        match id {
                            SETTINGS_INITIAL_WINDOW_SIZE => {
                                let next_win = i64::from(val);
                                stream_send_window += next_win - peer_initial_window_size;
                                peer_initial_window_size = next_win;
                            }
                            SETTINGS_MAX_FRAME_SIZE => {
                                let next_max = val as usize;
                                if (H2_DEFAULT_MAX_FRAME_SIZE..=H2_MAX_FRAME_SIZE_LIMIT)
                                    .contains(&next_max)
                                {
                                    peer_max_frame_size = next_max;
                                }
                            }
                            _ => {}
                        }
                    }
                    let mut ack = Vec::with_capacity(9);
                    write_h2_frame(&mut ack, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
                    let _ = stream.write_all(&ack);
                    let _ = stream.flush();
                    flush_request_data(
                        &mut stream,
                        &grpc_msg,
                        &mut sent_offset,
                        &mut conn_send_window,
                        &mut stream_send_window,
                        peer_max_frame_size,
                    )?;
                }
            }
            FRAME_PING => {
                if (flags & FLAG_ACK) == 0 && payload.len() == 8 {
                    let mut ack = Vec::with_capacity(17);
                    write_h2_frame(&mut ack, FRAME_PING, FLAG_ACK, 0, &payload);
                    let _ = stream.write_all(&ack);
                    let _ = stream.flush();
                }
            }
            FRAME_WINDOW_UPDATE => {
                if payload.len() == 4 {
                    let inc = (u32::from_be_bytes([
                        payload[0], payload[1], payload[2], payload[3],
                    ]) & 0x7fff_ffff) as i64;
                    if inc > 0 {
                        if stream_id == 0 {
                            conn_send_window += inc;
                        } else if stream_id == 1 {
                            stream_send_window += inc;
                        }
                        flush_request_data(
                            &mut stream,
                            &grpc_msg,
                            &mut sent_offset,
                            &mut conn_send_window,
                            &mut stream_send_window,
                            peer_max_frame_size,
                        )?;
                    }
                }
            }
            FRAME_HEADERS if stream_id == 1 => {
                let mut block = strip_headers_padding_priority(flags, &payload)?;
                let mut cur_flags = flags;
                while (cur_flags & FLAG_END_HEADERS) == 0 {
                    let (ct, cf, csid, cpay) = read_h2_frame(&mut stream)?;
                    if ct != FRAME_CONTINUATION || csid != 1 {
                        return Err("expected CONTINUATION frame".to_string());
                    }
                    block.extend_from_slice(&cpay);
                    cur_flags = cf;
                }
                for (k, v) in decode_hpack_block(&block, &mut dyn_table)? {
                    if k == "grpc-status" {
                        grpc_status = Some(v);
                    } else if k == "grpc-message" {
                        grpc_message = percent_decode_str(&v);
                    }
                }
                if (flags & FLAG_END_STREAM) != 0 {
                    end_stream = true;
                }
            }
            FRAME_DATA if stream_id == 1 => {
                let slice = strip_data_padding(flags, &payload)?;
                data_buf.extend_from_slice(slice);
                if !slice.is_empty() {
                    let inc = (slice.len() as u32).to_be_bytes();
                    let mut wu = Vec::with_capacity(26);
                    write_h2_frame(&mut wu, FRAME_WINDOW_UPDATE, 0, 0, &inc);
                    write_h2_frame(&mut wu, FRAME_WINDOW_UPDATE, 0, 1, &inc);
                    let _ = stream.write_all(&wu);
                    let _ = stream.flush();
                }
                if (flags & FLAG_END_STREAM) != 0 {
                    end_stream = true;
                }
            }
            FRAME_RST_STREAM if stream_id == 1 => {
                return Err("gRPC stream reset by server".to_string());
            }
            FRAME_GOAWAY => {
                if data_buf.is_empty() && grpc_status.is_none() {
                    return Err(format_goaway_error(&payload));
                }
                break;
            }
            _ => {}
        }
    }

    if let Some(st) = grpc_status {
        if st != "0" {
            if grpc_message.is_empty() {
                return Err(format!("rpc error: code = {st}"));
            }
            return Err(format!("rpc error: code = {st} desc = {grpc_message}"));
        }
    }

    if data_buf.is_empty() {
        return Ok(AdminBgResponse::default());
    }
    if data_buf.len() < 5 {
        return Err("truncated gRPC frame header".to_string());
    }
    if data_buf[0] != 0 {
        return Err("compressed gRPC response unsupported".to_string());
    }
    let msg_len = u32::from_be_bytes([data_buf[1], data_buf[2], data_buf[3], data_buf[4]]) as usize;
    if data_buf.len() < 5 + msg_len {
        return Err("truncated gRPC message body".to_string());
    }
    decode_admin_bg_response(&data_buf[5..5 + msg_len])
}

fn write_h2_frame(out: &mut Vec<u8>, ftype: u8, flags: u8, stream_id: u32, payload: &[u8]) {
    let len = payload.len() as u32;
    out.push(((len >> 16) & 0xFF) as u8);
    out.push(((len >> 8) & 0xFF) as u8);
    out.push((len & 0xFF) as u8);
    out.push(ftype);
    out.push(flags);
    out.extend_from_slice(&(stream_id & 0x7FFF_FFFF).to_be_bytes());
    out.extend_from_slice(payload);
}

fn read_h2_frame<R: Read>(r: &mut R) -> Result<(u8, u8, u32, Vec<u8>), String> {
    let mut hdr = [0u8; 9];
    r.read_exact(&mut hdr).map_err(|e| e.to_string())?;
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let ftype = hdr[3];
    let flags = hdr[4];
    let stream_id = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) & 0x7FFF_FFFF;
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload).map_err(|e| e.to_string())?;
    }
    Ok((ftype, flags, stream_id, payload))
}

fn strip_data_padding(flags: u8, payload: &[u8]) -> Result<&[u8], String> {
    if (flags & FLAG_PADDED) == 0 {
        return Ok(payload);
    }
    if payload.is_empty() {
        return Err("empty padded DATA frame".to_string());
    }
    let pad = payload[0] as usize;
    if 1 + pad > payload.len() {
        return Err("invalid DATA padding".to_string());
    }
    Ok(&payload[1..payload.len() - pad])
}

fn strip_headers_padding_priority(flags: u8, payload: &[u8]) -> Result<Vec<u8>, String> {
    let mut start = 0usize;
    let mut end = payload.len();
    if (flags & FLAG_PADDED) != 0 {
        if payload.is_empty() {
            return Err("empty padded HEADERS frame".to_string());
        }
        let pad = payload[0] as usize;
        start += 1;
        end = end.checked_sub(pad).ok_or("invalid HEADERS padding")?;
    }
    if (flags & FLAG_PRIORITY) != 0 {
        start += 5;
    }
    if start > end {
        return Err("invalid HEADERS frame bounds".to_string());
    }
    Ok(payload[start..end].to_vec())
}

fn encode_hpack_int(out: &mut Vec<u8>, first_mask: u8, prefix_bits: u8, mut val: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(first_mask | (val as u8));
        return;
    }
    out.push(first_mask | (max_prefix as u8));
    val -= max_prefix;
    while val >= 128 {
        out.push(((val & 0x7F) as u8) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

fn encode_hpack_str(out: &mut Vec<u8>, s: &str) {
    encode_hpack_int(out, 0x00, 7, s.len());
    out.extend_from_slice(s.as_bytes());
}

fn encode_hpack_literal(out: &mut Vec<u8>, name: &str, value: &str) {
    // Literal Header Field without Indexing — New Name (0x00)
    out.push(0x00);
    encode_hpack_str(out, name);
    encode_hpack_str(out, value);
}

fn decode_hpack_int(buf: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<usize, String> {
    if *pos >= buf.len() {
        return Err("hpack int eof".to_string());
    }
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = (buf[*pos] & mask) as usize;
    *pos += 1;
    if val < (mask as usize) {
        return Ok(val);
    }
    let mut m = 0u32;
    while *pos < buf.len() {
        let b = buf[*pos];
        *pos += 1;
        val = val
            .checked_add(((b & 0x7F) as usize) << m)
            .ok_or("hpack int overflow")?;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        m += 7;
    }
    Err("truncated hpack int".to_string())
}

fn decode_hpack_str(buf: &[u8], pos: &mut usize) -> Result<String, String> {
    if *pos >= buf.len() {
        return Err("hpack str eof".to_string());
    }
    let is_huffman = (buf[*pos] & 0x80) != 0;
    let len = decode_hpack_int(buf, pos, 7)?;
    let end = pos.checked_add(len).filter(|&e| e <= buf.len()).ok_or("hpack str truncated")?;
    let raw = &buf[*pos..end];
    *pos = end;
    let bytes = if is_huffman {
        huffman_decode(raw)?
    } else {
        raw.to_vec()
    };
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn lookup_hpack_index(
    index: usize,
    dyn_table: &VecDeque<(String, String)>,
) -> Result<(String, String), String> {
    if index == 0 {
        return Err("invalid hpack index 0".to_string());
    }
    if index <= HPACK_STATIC_TABLE.len() {
        let (k, v) = HPACK_STATIC_TABLE[index - 1];
        return Ok((k.to_string(), v.to_string()));
    }
    let dyn_idx = index - HPACK_STATIC_TABLE.len() - 1;
    dyn_table
        .get(dyn_idx)
        .cloned()
        .ok_or_else(|| format!("hpack dynamic index {index} out of range"))
}

fn decode_hpack_block(
    buf: &[u8],
    dyn_table: &mut VecDeque<(String, String)>,
) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        let first = buf[pos];
        if (first & 0x80) != 0 {
            let idx = decode_hpack_int(buf, &mut pos, 7)?;
            out.push(lookup_hpack_index(idx, dyn_table)?);
        } else if (first & 0x40) != 0 {
            let idx = decode_hpack_int(buf, &mut pos, 6)?;
            let name = if idx == 0 {
                decode_hpack_str(buf, &mut pos)?
            } else {
                lookup_hpack_index(idx, dyn_table)?.0
            };
            let val = decode_hpack_str(buf, &mut pos)?;
            dyn_table.push_front((name.clone(), val.clone()));
            if dyn_table.len() > 256 {
                dyn_table.pop_back();
            }
            out.push((name, val));
        } else if (first & 0x20) != 0 {
            let _max_size = decode_hpack_int(buf, &mut pos, 5)?;
        } else {
            let idx = decode_hpack_int(buf, &mut pos, 4)?;
            let name = if idx == 0 {
                decode_hpack_str(buf, &mut pos)?
            } else {
                lookup_hpack_index(idx, dyn_table)?.0
            };
            let val = decode_hpack_str(buf, &mut pos)?;
            out.push((name, val));
        }
    }
    Ok(out)
}

fn percent_decode_str(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const HPACK_STATIC_TABLE: &[(&str, &str)] = &[
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

// RFC 7541 Appendix B Canonical Huffman Code Table (symbols 0..=256, where 256 is EOS).
const HUFFMAN_CODES: &[(u32, u8); 257] = &[
    (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28), (0xfffffe4, 28), (0xfffffe5, 28), (0xfffffe6, 28), (0xfffffe7, 28),
    (0xfffffe8, 28), (0xffffea, 24), (0x3ffffffc, 30), (0xfffffe9, 28), (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28), (0xfffffec, 28),
    (0xfffffed, 28), (0xfffffee, 28), (0xfffffef, 28), (0xffffff0, 28), (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28),
    (0xffffff4, 28), (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28), (0xffffff8, 28), (0xffffff9, 28), (0xffffffa, 28), (0xffffffb, 28),
    (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12), (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11),
    (0x3fa, 10), (0x3fb, 10), (0xf9, 8), (0x7fb, 11), (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6),
    (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6), (0x1a, 6), (0x1b, 6), (0x1c, 6), (0x1d, 6),
    (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8), (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10),
    (0x1ffa, 13), (0x21, 6), (0x5d, 7), (0x5e, 7), (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7),
    (0x63, 7), (0x64, 7), (0x65, 7), (0x66, 7), (0x67, 7), (0x68, 7), (0x69, 7), (0x6a, 7),
    (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7), (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7),
    (0xfc, 8), (0x73, 7), (0xfd, 8), (0x1ffb, 13), (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14), (0x22, 6),
    (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5), (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6),
    (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7), (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5),
    (0x2b, 6), (0x76, 7), (0x2c, 6), (0x8, 5), (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),
    (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15), (0x7fc, 11), (0x3ffd, 14), (0x1ffd, 13), (0xffffffc, 28),
    (0xfffe6, 20), (0x3fffd2, 22), (0xfffe7, 20), (0xfffe8, 20), (0x3fffd3, 22), (0x3fffd4, 22), (0x3fffd5, 22), (0x7fffd9, 23),
    (0x3fffd6, 22), (0x7fffda, 23), (0x7fffdb, 23), (0x7fffdc, 23), (0x7fffdd, 23), (0x7fffde, 23), (0xffffeb, 24), (0x7fffdf, 23),
    (0xffffec, 24), (0xffffed, 24), (0x3fffd7, 22), (0x7fffe0, 23), (0xffffee, 24), (0x7fffe1, 23), (0x7fffe2, 23), (0x7fffe3, 23),
    (0x7fffe4, 23), (0x1fffdc, 21), (0x3fffd8, 22), (0x7fffe5, 23), (0x3fffd9, 22), (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24),
    (0x3fffda, 22), (0x1fffdd, 21), (0xfffe9, 20), (0x3fffdb, 22), (0x3fffdc, 22), (0x7fffe8, 23), (0x7fffe9, 23), (0x1fffde, 21),
    (0x7fffea, 23), (0x3fffdd, 22), (0x3fffde, 22), (0xfffff0, 24), (0x1fffdf, 21), (0x3fffdf, 22), (0x7fffeb, 23), (0x7fffec, 23),
    (0x1fffe0, 21), (0x1fffe1, 21), (0x3fffe0, 22), (0x1fffe2, 21), (0x7fffed, 23), (0x3fffe1, 22), (0x7fffee, 23), (0x7fffef, 23),
    (0xfffea, 20), (0x3fffe2, 22), (0x3fffe3, 22), (0x3fffe4, 22), (0x7ffff0, 23), (0x3fffe5, 22), (0x3fffe6, 22), (0x7ffff1, 23),
    (0x3ffffe0, 26), (0x3ffffe1, 26), (0xfffeb, 20), (0x7fff1, 19), (0x3fffe7, 22), (0x7ffff2, 23), (0x3fffe8, 22), (0x1ffffec, 25),
    (0x3ffffe2, 26), (0x3ffffe3, 26), (0x3ffffe4, 26), (0x7ffffde, 27), (0x7ffffdf, 27), (0x3ffffe5, 26), (0xfffff1, 24), (0x1ffffed, 25),
    (0x7fff2, 19), (0x1fffe3, 21), (0x3ffffe6, 26), (0x7ffffe0, 27), (0x7ffffe1, 27), (0x3ffffe7, 26), (0x7ffffe2, 27), (0xfffff2, 24),
    (0x1fffe4, 21), (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26), (0xffffffd, 28), (0x7ffffe3, 27), (0x7ffffe4, 27), (0x7ffffe5, 27),
    (0xfffec, 20), (0xfffff3, 24), (0xfffed, 20), (0x1fffe6, 21), (0x3fffe9, 22), (0x1fffe7, 21), (0x1fffe8, 21), (0x7ffff3, 23),
    (0x3fffea, 22), (0x3fffeb, 22), (0x1ffffee, 25), (0x1ffffef, 25), (0xfffff4, 24), (0xfffff5, 24), (0x3ffffea, 26), (0x7ffff4, 23),
    (0x3ffffeb, 26), (0x7ffffe6, 27), (0x3ffffec, 26), (0x3ffffed, 26), (0x7ffffe7, 27), (0x7ffffe8, 27), (0x7ffffe9, 27), (0x7ffffea, 27),
    (0x7ffffeb, 27), (0xffffffe, 28), (0x7ffffec, 27), (0x7ffffed, 27), (0x7ffffee, 27), (0x7ffffef, 27), (0x7fffff0, 27), (0x3ffffee, 26),
    (0x3fffffff, 30),
];

fn huffman_decode(src: &[u8]) -> Result<Vec<u8>, String> {
    // Build binary trie on demand (tiny ~514 nodes)
    #[derive(Clone, Copy, Default)]
    struct Node {
        left: u16,
        right: u16,
        sym: i16,
    }
    let mut tree = Vec::with_capacity(520);
    tree.push(Node { left: 0, right: 0, sym: -1 });
    for (sym, &(code, len)) in HUFFMAN_CODES.iter().enumerate() {
        let mut cur = 0usize;
        for bit_idx in (0..len).rev() {
            let bit = (code >> bit_idx) & 1;
            let next = if bit == 0 { tree[cur].left } else { tree[cur].right };
            let next_idx = if next == 0 {
                let id = tree.len() as u16;
                tree.push(Node { left: 0, right: 0, sym: -1 });
                if bit == 0 {
                    tree[cur].left = id;
                } else {
                    tree[cur].right = id;
                }
                id as usize
            } else {
                next as usize
            };
            cur = next_idx;
        }
        tree[cur].sym = sym as i16;
    }

    let mut out = Vec::with_capacity(src.len() * 2);
    let mut cur = 0usize;
    let mut cur_bits = 0u8;
    let mut cur_val = 0u32;
    for &byte in src {
        for shift in (0..8).rev() {
            let bit = ((byte >> shift) & 1) as u32;
            cur_val = (cur_val << 1) | bit;
            cur_bits += 1;
            let next = if bit == 0 { tree[cur].left } else { tree[cur].right };
            if next == 0 {
                return Err("invalid hpack huffman sequence".to_string());
            }
            cur = next as usize;
            if tree[cur].sym >= 0 {
                if tree[cur].sym == 256 {
                    return Err("unexpected huffman EOS".to_string());
                }
                out.push(tree[cur].sym as u8);
                cur = 0;
                cur_bits = 0;
                cur_val = 0;
            }
        }
    }
    if cur_bits > 7 || (cur_bits > 0 && cur_val != (1u32 << cur_bits) - 1) {
        return Err("invalid hpack huffman padding".to_string());
    }
    Ok(out)
}

fn flush_request_data(
    stream: &mut TcpStream,
    grpc_msg: &[u8],
    sent_offset: &mut usize,
    conn_send_window: &mut i64,
    stream_send_window: &mut i64,
    max_frame_size: usize,
) -> Result<(), String> {
    if *sent_offset >= grpc_msg.len() {
        return Ok(());
    }
    let mut out = Vec::new();
    while *sent_offset < grpc_msg.len() {
        let avail = (*conn_send_window).min(*stream_send_window);
        if avail <= 0 {
            break;
        }
        let remaining = grpc_msg.len() - *sent_offset;
        let chunk_len = remaining.min(max_frame_size).min(avail as usize);
        let next_offset = *sent_offset + chunk_len;
        let flags = if next_offset == grpc_msg.len() {
            FLAG_END_STREAM
        } else {
            0
        };
        write_h2_frame(&mut out, FRAME_DATA, flags, 1, &grpc_msg[*sent_offset..next_offset]);
        *sent_offset = next_offset;
        *conn_send_window -= chunk_len as i64;
        *stream_send_window -= chunk_len as i64;
    }
    if !out.is_empty() {
        stream.write_all(&out).map_err(|e| e.to_string())?;
        stream.flush().map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn format_goaway_error(payload: &[u8]) -> String {
    if payload.len() < 8 {
        return "server sent GOAWAY".to_string();
    }
    let code = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let name = match code {
        0 => "NO_ERROR",
        1 => "PROTOCOL_ERROR",
        2 => "INTERNAL_ERROR",
        3 => "FLOW_CONTROL_ERROR",
        4 => "SETTINGS_TIMEOUT",
        5 => "STREAM_CLOSED",
        6 => "FRAME_SIZE_ERROR",
        7 => "REFUSED_STREAM",
        8 => "CANCEL",
        9 => "COMPRESSION_ERROR",
        10 => "CONNECT_ERROR",
        11 => "ENHANCE_YOUR_CALM",
        12 => "INADEQUATE_SECURITY",
        13 => "HTTP_1_1_REQUIRED",
        _ => "UNKNOWN",
    };
    let debug = String::from_utf8_lossy(&payload[8..]).trim().to_string();
    if debug.is_empty() {
        format!("server sent GOAWAY ({name} [{code}])")
    } else {
        format!("server sent GOAWAY ({name} [{code}]: {debug})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_goaway_error_decodes_code_and_debug() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&3u32.to_be_bytes());
        assert_eq!(
            format_goaway_error(&payload),
            "server sent GOAWAY (FLOW_CONTROL_ERROR [3])"
        );
        payload.extend_from_slice(b"window exceeded");
        assert_eq!(
            format_goaway_error(&payload),
            "server sent GOAWAY (FLOW_CONTROL_ERROR [3]: window exceeded)"
        );
    }

    #[test]
    fn test_invoke_admin_bg_unary_respects_h2_flow_control_for_large_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let payload = vec![0x42u8; 200_000];
        let expected_grpc_len = 5 + payload.len();

        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut preface = [0u8; 24];
            sock.read_exact(&mut preface).unwrap();
            assert_eq!(&preface, H2_PREFACE);

            let mut conn_recv_window: i64 = H2_DEFAULT_WINDOW_SIZE;
            let mut stream_recv_window: i64 = H2_DEFAULT_WINDOW_SIZE;
            let mut total_data = 0usize;
            let mut opened_window = false;
            loop {
                let (ftype, flags, sid, pay) = read_h2_frame(&mut sock).unwrap();
                if ftype == FRAME_DATA && sid == 1 {
                    conn_recv_window -= pay.len() as i64;
                    stream_recv_window -= pay.len() as i64;
                    assert!(
                        conn_recv_window >= 0 && stream_recv_window >= 0,
                        "client violated RFC 7540 initial send window"
                    );
                    total_data += pay.len();
                    if !opened_window {
                        opened_window = true;
                        let mut frames = Vec::new();
                        let mut settings = Vec::new();
                        settings.extend_from_slice(&SETTINGS_INITIAL_WINDOW_SIZE.to_be_bytes());
                        settings.extend_from_slice(&(1u32 << 20).to_be_bytes());
                        write_h2_frame(&mut frames, FRAME_SETTINGS, 0, 0, &settings);
                        let inc = (1u32 << 20).to_be_bytes();
                        write_h2_frame(&mut frames, FRAME_WINDOW_UPDATE, 0, 0, &inc);
                        write_h2_frame(&mut frames, FRAME_WINDOW_UPDATE, 0, 1, &inc);
                        conn_recv_window += 1 << 20;
                        stream_recv_window += 1 << 20;
                        sock.write_all(&frames).unwrap();
                        sock.flush().unwrap();
                    }
                    if (flags & FLAG_END_STREAM) != 0 {
                        break;
                    }
                }
            }
            assert_eq!(total_data, expected_grpc_len);

            let mut resp = Vec::new();
            let mut hdr = Vec::new();
            encode_hpack_literal(&mut hdr, ":status", "200");
            encode_hpack_literal(&mut hdr, "content-type", "application/grpc");
            write_h2_frame(&mut resp, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hdr);

            let proto = [0x0a, 0x02, b'O', b'K'];
            let mut body = Vec::with_capacity(5 + proto.len());
            body.push(0);
            body.extend_from_slice(&(proto.len() as u32).to_be_bytes());
            body.extend_from_slice(&proto);
            write_h2_frame(&mut resp, FRAME_DATA, 0, 1, &body);

            let mut trl = Vec::new();
            encode_hpack_literal(&mut trl, "grpc-status", "0");
            write_h2_frame(
                &mut resp,
                FRAME_HEADERS,
                FLAG_END_HEADERS | FLAG_END_STREAM,
                1,
                &trl,
            );
            sock.write_all(&resp).unwrap();
            sock.flush().unwrap();
        });

        let resp = invoke_admin_bg_unary(addr, None, "Start", &payload, Duration::from_secs(5))
            .unwrap();
        assert_eq!(resp.message, "OK");
        server.join().unwrap();
    }
}
