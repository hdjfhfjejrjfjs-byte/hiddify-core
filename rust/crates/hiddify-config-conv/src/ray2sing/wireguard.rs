//! WireGuard, AmneziaWG (URL + INI), WARP, and OpenVPN (`ovpn://` + `.ovpn`) parsers.
//!
//! 1:1 equivalent to `wireguard.go`, `awg.go`, `amnezia_wireguard.go`, `warp.go`,
//! `openvpn.go`, and `wireguard-go/hiddify/presets.go` + `ExpandPacket`.

use super::common::{
    decode_base64_fault_tolerant, decode_base64_if_needed, decode_hex, format_go_duration_ns,
    get_one_of_default, normalize_str, parse_url, percent_decode_lossy, parse_query_pairs,
    split_host_port, split_list, to_bool, to_int, warp_duration_ns,
};
use super::protocols::{apply_edge_search_options, is_valid_cidr};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::OnceLock;

// ============================================================================
// WireGuard Noise Presets & ExpandPacket validator (wireguard-go/hiddify)
// ============================================================================

#[derive(Debug, Clone, Copy, Default)]
pub struct NoiseRange {
    pub from: i32,
    pub to: i32,
}

impl NoiseRange {
    pub fn parse(s: &str) -> Self {
        let s = s.trim();
        if s.is_empty() {
            return Self::default();
        }
        let (from, to) = match s.split_once('-') {
            Some((a, b)) => {
                let Ok(fa) = a.parse::<i32>() else {
                    return Self::default();
                };
                let Ok(fb) = b.parse::<i32>() else {
                    return Self::default();
                };
                (fa, fb)
            }
            None => {
                let Ok(x) = s.parse::<i32>() else {
                    return Self::default();
                };
                (x, x)
            }
        };
        if from > to {
            return Self::default();
        }
        Self { from, to }
    }

    pub fn is_zero(&self) -> bool {
        self.from == 0 && self.to == 0
    }

    pub fn to_json_string(&self) -> String {
        if self.is_zero() {
            String::new()
        } else {
            format!("{}-{}", self.from, self.to)
        }
    }
}

#[derive(Debug, Clone)]
pub struct FakePacketOpts {
    pub enabled: bool,
    pub count: NoiseRange,
    pub size: NoiseRange,
    pub delay: NoiseRange,
    pub mode: String,
    pub packets: Vec<String>,
    pub sni: String,
    pub header: Vec<u8>,
    pub no_modify: bool,
}

impl Default for FakePacketOpts {
    fn default() -> Self {
        Self {
            enabled: false,
            count: NoiseRange::default(),
            size: NoiseRange::default(),
            delay: NoiseRange::default(),
            mode: String::new(),
            packets: Vec::new(),
            sni: String::new(),
            header: Vec::new(),
            no_modify: false,
        }
    }
}

impl FakePacketOpts {
    pub fn quic_server_name(&self) -> &str {
        if self.sni.is_empty() {
            "www.google.com"
        } else {
            &self.sni
        }
    }

    pub fn to_noise_json(&self) -> Option<Value> {
        let mut fp = Map::new();
        if self.enabled {
            fp.insert("enabled".to_string(), Value::Bool(true));
        }
        if !self.count.is_zero() {
            fp.insert("count".to_string(), Value::String(self.count.to_json_string()));
        }
        if !self.size.is_zero() {
            fp.insert("size".to_string(), Value::String(self.size.to_json_string()));
        }
        if !self.delay.is_zero() {
            fp.insert("delay".to_string(), Value::String(self.delay.to_json_string()));
        }
        if !self.mode.is_empty() {
            fp.insert("mode".to_string(), Value::String(self.mode.clone()));
        }
        if !self.packets.is_empty() {
            fp.insert("packets".to_string(), json!(self.packets));
        }
        if !self.sni.is_empty() {
            fp.insert("sni".to_string(), Value::String(self.sni.clone()));
        }
        if !self.header.is_empty() {
            fp.insert("header".to_string(), Value::String(B64_STD.encode(&self.header)));
        }
        if self.no_modify {
            fp.insert("no_modify".to_string(), Value::Bool(true));
        }
        if fp.is_empty() {
            None
        } else {
            Some(json!({ "fake_packet": Value::Object(fp) }))
        }
    }
}

#[derive(Debug, Clone)]
pub struct NoisePreset {
    pub name: &'static str,
    pub noise: FakePacketOpts,
}

impl NoisePreset {
    pub fn to_awg_map(&self) -> Map<String, Value> {
        let mut packets = self.noise.packets.clone();
        let mut awg = Map::new();
        if self.noise.mode == "quic" {
            let sni = self.noise.quic_server_name();
            for _ in 0..self.noise.count.to {
                packets.push(format!("<qi {sni}>"));
            }
        } else {
            if self.noise.count.to != 0 {
                awg.insert("jc".to_string(), json!(self.noise.count.to));
            }
            if self.noise.size.from != 0 {
                awg.insert("jmin".to_string(), json!(self.noise.size.from));
            }
            if self.noise.size.to != 0 {
                awg.insert("jmax".to_string(), json!(self.noise.size.to));
            }
        }
        for (i, key) in ["i1", "i2", "i3", "i4", "i5"].iter().enumerate() {
            if let Some(pkt) = packets.get(i) {
                if !pkt.is_empty() {
                    awg.insert((*key).to_string(), Value::String(pkt.clone()));
                }
            }
        }
        awg
    }
}

pub fn noise_preset_by_name(name: &str) -> Option<NoisePreset> {
    let trimmed = name.trim().to_lowercase();
    let canonical = match trimmed.as_str() {
        "dns" => "dns-google",
        "random" => "xray-random",
        other => other,
    };
    let preset = match canonical {
        "xray-random" => NoisePreset {
            name: "xray-random",
            noise: FakePacketOpts {
                enabled: false,
                mode: "raw".to_string(),
                count: NoiseRange { from: 5, to: 5 },
                size: NoiseRange { from: 5, to: 10 },
                delay: NoiseRange { from: 2, to: 5 },
                ..Default::default()
            },
        },
        "quic" => NoisePreset {
            name: "quic",
            noise: FakePacketOpts {
                enabled: false,
                mode: "quic".to_string(),
                count: NoiseRange { from: 2, to: 4 },
                delay: NoiseRange { from: 10, to: 30 },
                ..Default::default()
            },
        },
        "dns-google" => NoisePreset {
            name: "dns-google",
            noise: FakePacketOpts {
                enabled: false,
                packets: vec![
                    "<r 2><b 0x0100000100000000000106676f6f676c6503636f6d00000100010000291000000000000000>".to_string(),
                    "<r 2><b 0x0100000100000000000106676f6f676c6503636f6d00001c00010000291000000000000000>".to_string(),
                    "<r 2><b 0x0100000100000000000106676f6f676c6503636f6d000041000100002904d0000000000000>".to_string(),
                ],
                mode: "raw".to_string(),
                count: NoiseRange { from: 6, to: 6 },
                size: NoiseRange { from: 56, to: 160 },
                ..Default::default()
            },
        },
        "dns-cloudflare" => NoisePreset {
            name: "dns-cloudflare",
            noise: FakePacketOpts {
                enabled: false,
                packets: vec![
                    "<r 2><b 0x010000010000000000010a636c6f7564666c61726503636f6d000001000100002904d0000000000000>".to_string(),
                    "<r 2><b 0x010000010000000000010a636c6f7564666c61726503636f6d00001c000100002904d0000000000000>".to_string(),
                ],
                mode: "raw".to_string(),
                count: NoiseRange { from: 9, to: 9 },
                size: NoiseRange { from: 81, to: 224 },
                ..Default::default()
            },
        },
        "dns-www-cloudflare" => NoisePreset {
            name: "dns-www-cloudflare",
            noise: FakePacketOpts {
                enabled: false,
                packets: vec![
                    "<r 2><b 0x01000001000000000001037777770a636c6f7564666c61726503636f6d000001000100002904d0000000000000>".to_string(),
                    "<r 2><b 0x01000001000000000001037777770a636c6f7564666c61726503636f6d00001c00010000291000000000000000>".to_string(),
                ],
                mode: "raw".to_string(),
                count: NoiseRange { from: 6, to: 6 },
                size: NoiseRange { from: 43, to: 109 },
                ..Default::default()
            },
        },
        "quic-mimic" => NoisePreset {
            name: "quic-mimic",
            noise: FakePacketOpts {
                enabled: false,
                packets: vec![
                    "<b 0xc30000000108f9a15db6b62f2eca00004102a86db502291b19dedd8bae27fc40532582410069940fe6d06c77e2312ea305087f47592f26b626d87812ce68e2ae6fdeac49f3137eb88bbaa540b7de515deb24733a58af75f03acc9dd676ac9a7ee96ea837006e8ed1a0d110adc21be31caf11d83a4ec7fbe330b944ee4b278783551a1090c8d38f142e9ee102442cd8e1210a5fcf727222887cf1d7b47c536083ed4644569bdeefa8388efbc80a7a86a7b526273f43d3063df805db3a5aa8d4a35e9a097f32bd1eb4770ce59a589694016d0d14baeb2c415b50b04d06f06e0ea0626678accbfda916a61d3f623cfd5286d8723a8c946ab1ab2541ef0a1c959e96bc9accbb5a598bc2722ffdc391c5c35ef91c06fb><r 934>".to_string(),
                    "<b 0x47e4a9a16a11ea385d><r 29>".to_string(),
                ],
                mode: "raw".to_string(),
                count: NoiseRange { from: 4, to: 4 },
                size: NoiseRange { from: 60, to: 199 },
                ..Default::default()
            },
        },
        "sip" => NoisePreset {
            name: "sip",
            noise: FakePacketOpts {
                enabled: false,
                packets: vec![
                    "<b 0x494e56495445207369703a6672616e6b407369702e6578616d706c652e6f7267205349502f322e300d0a5669613a205349502f322e302f55445020706331372e736f667470686f6e652e6578616d706c652e6e65743b6272616e63683d7a39684734624b446b366f536e54327839377a384279620d0a4d61782d466f7277617264733a2036390d0a546f3a204672616e6b203c7369703a6672616e6b407369702e6578616d706c652e6f72673e0d0a46726f6d3a204572696e203c7369703a6572696e40736f667470686f6e652e6578616d706c652e6e65743e3b7461673d35353531323230380d0a43616c6c2d49443a203238643533656365616438613430306240706331372e736f667470686f6e652e6578616d706c652e6e65740d0a435365713a2036363038333720494e564954450d0a436f6e746163743a203c7369703a6572696e40706331372e736f667470686f6e652e6578616d706c652e6e65743e0d0a436f6e74656e742d547970653a206170706c69636174696f6e2f7364700d0a436f6e74656e742d4c656e6774683a20300d0a0d0a>".to_string(),
                    "<b 0x5349502f322e302031303020547279696e670d0a5669613a205349502f322e302f55445020706331372e736f667470686f6e652e6578616d706c652e6e65743b6272616e63683d7a39684734624b446b366f536e54327839377a384279620d0a546f3a204672616e6b203c7369703a6672616e6b407369702e6578616d706c652e6f72673e0d0a46726f6d3a204572696e203c7369703a6572696e40736f667470686f6e652e6578616d706c652e6e65743e3b7461673d35353531323230380d0a43616c6c2d49443a203238643533656365616438613430306240706331372e736f667470686f6e652e6578616d706c652e6e65740d0a435365713a2036363038333720494e564954450d0a436f6e74656e742d547970653a206170706c69636174696f6e2f7364700d0a436f6e74656e742d4c656e6774683a20300d0a0d0a>".to_string(),
                ],
                mode: "raw".to_string(),
                count: NoiseRange { from: 10, to: 10 },
                size: NoiseRange { from: 42, to: 224 },
                ..Default::default()
            },
        },
        "stun" => NoisePreset {
            name: "stun",
            noise: FakePacketOpts {
                enabled: false,
                packets: vec![
                    "<b 0x000100002112a442><r 12>".to_string(),
                    "<b 0x000100082112a442><r 12><b 0x0024000400000000>".to_string(),
                ],
                mode: "raw".to_string(),
                count: NoiseRange { from: 4, to: 4 },
                size: NoiseRange { from: 40, to: 120 },
                ..Default::default()
            },
        },
        _ => return None,
    };
    Some(preset)
}

/// Validates AmneziaWG I1–I5 packet templates identically to `hiddify.ExpandPacket`.
pub fn expand_packet_valid(template: &str) -> bool {
    let mut remaining = template;
    let mut produced_len: usize = 0;
    loop {
        let Some(start) = remaining.find('<') else {
            if !remaining.trim().is_empty() {
                return false;
            }
            break;
        };
        if !remaining[..start].trim().is_empty() {
            return false;
        }
        let after_lt = &remaining[start..];
        let Some(end) = after_lt.find('>') else {
            return false;
        };
        let fields: Vec<&str> = after_lt[1..end].split_whitespace().collect();
        remaining = &after_lt[end + 1..];
        if fields.is_empty() {
            return false;
        }
        let val = fields.get(1).copied().unwrap_or("");
        match fields[0] {
            "b" => {
                let hex_str = val
                    .strip_prefix("0x")
                    .or_else(|| val.strip_prefix("0X"))
                    .unwrap_or(val);
                let Some(bytes) = decode_hex(hex_str) else {
                    return false;
                };
                produced_len += bytes.len();
            }
            "r" | "rc" | "rd" => {
                let Ok(n) = val.parse::<i64>() else {
                    return false;
                };
                if !(0..=65535).contains(&n) {
                    return false;
                }
                produced_len += n as usize;
            }
            "t" => {
                produced_len += 4;
            }
            "qi" => {
                produced_len += 1200;
            }
            _ => return false,
        }
    }
    produced_len > 0
}

fn default_wireguard_noise() -> FakePacketOpts {
    FakePacketOpts {
        enabled: true,
        count: NoiseRange::parse("2-10"),
        size: NoiseRange::parse("30-50"),
        delay: NoiseRange::parse("30-50"),
        ..Default::default()
    }
}

fn get_wireguard_noise(d: &HashMap<String, String>, add_default: bool) -> FakePacketOpts {
    let count = NoiseRange::parse(&get_one_of_default(d, "", &["ifp", "wnoisecount"]));
    let delay = NoiseRange::parse(&get_one_of_default(d, "", &["ifpd", "wnoisedelay"]));
    let size = NoiseRange::parse(&get_one_of_default(d, "", &["ifps", "wpayloadsize"]));
    let mut mode = d.get("ifpm").cloned().unwrap_or_default();
    if let Some(wnoise) = d.get("wnoise") {
        match wnoise.as_str() {
            "quic" => mode = "quic".to_string(),
            "random" => mode = "raw".to_string(),
            other => {
                if noise_preset_by_name(other).is_some() {
                    mode = other.to_string();
                }
            }
        }
    }
    if count.to == 0 && delay.to == 0 && size.to == 0 && mode.is_empty() {
        if add_default {
            return default_wireguard_noise();
        }
        return FakePacketOpts::default();
    }
    FakePacketOpts {
        enabled: true,
        count,
        size,
        delay,
        mode,
        ..Default::default()
    }
}

// ============================================================================
// AmneziaWG options & WireGuard noise conversion (awg.go & amnezia_wireguard.go)
// ============================================================================

#[derive(Debug, Clone, Default)]
struct AwgOpts {
    jc: i64,
    jmin: i64,
    jmax: i64,
    s1: i64,
    s2: i64,
    s3: i64,
    s4: i64,
    h1: String,
    h2: String,
    h3: String,
    h4: String,
    i1: String,
    i2: String,
    i3: String,
    i4: String,
    i5: String,
    header_protection_key: String,
    content_padding_addition: String,
    rekey_after_time: String,
    rekey_timeout: String,
    reject_after_time: String,
    keepalive_timeout: String,
    max_handshake_attempts: String,
    random_trailers: bool,
    disable_cookies: bool,
    ip: String,
    id: String,
    ib: String,
}

impl AwgOpts {
    fn is_available(&self) -> bool {
        self.jc != 0
            || self.jmin != 0
            || self.jmax != 0
            || self.s1 != 0
            || self.s2 != 0
            || self.s3 != 0
            || self.s4 != 0
            || !self.h1.is_empty()
            || !self.h2.is_empty()
            || !self.h3.is_empty()
            || !self.h4.is_empty()
            || !self.i1.is_empty()
            || !self.i2.is_empty()
            || !self.i3.is_empty()
            || !self.i4.is_empty()
            || !self.i5.is_empty()
            || !self.header_protection_key.is_empty()
            || !self.content_padding_addition.is_empty()
            || !self.rekey_after_time.is_empty()
            || !self.rekey_timeout.is_empty()
            || !self.reject_after_time.is_empty()
            || !self.keepalive_timeout.is_empty()
            || !self.max_handshake_attempts.is_empty()
            || self.random_trailers
            || self.disable_cookies
            || !self.ip.is_empty()
            || !self.id.is_empty()
            || !self.ib.is_empty()
    }

    fn reserved_message_types_ok(&self) -> bool {
        if self.s1 != 0 || self.s2 != 0 || self.s3 != 0 || self.s4 != 0 {
            return false;
        }
        if !self.header_protection_key.is_empty() {
            return false;
        }
        for h in [&self.h1, &self.h2, &self.h3, &self.h4] {
            if !h.is_empty() {
                let Ok(v) = h.parse::<u32>() else {
                    return false;
                };
                if v == 0 || v > 255 {
                    return false;
                }
            }
        }
        true
    }

    fn as_wireguard_noise(&self) -> Option<FakePacketOpts> {
        if self.s1 != 0
            || self.s2 != 0
            || self.s3 != 0
            || self.s4 != 0
            || !self.header_protection_key.is_empty()
            || !self.content_padding_addition.is_empty()
            || !self.rekey_after_time.is_empty()
            || !self.rekey_timeout.is_empty()
            || !self.reject_after_time.is_empty()
            || !self.keepalive_timeout.is_empty()
            || !self.max_handshake_attempts.is_empty()
            || self.random_trailers
            || self.disable_cookies
        {
            return None;
        }
        for (i, h) in [&self.h1, &self.h2, &self.h3, &self.h4].iter().enumerate() {
            if !h.is_empty() && *h != &(i + 1).to_string() {
                return None;
            }
        }
        let mut packets = vec![
            self.i1.clone(),
            self.i2.clone(),
            self.i3.clone(),
            self.i4.clone(),
            self.i5.clone(),
        ];
        let mut mode = "raw".to_string();
        if !self.ip.is_empty() || !self.id.is_empty() {
            if !self.i1.is_empty() {
                return None;
            }
            if self.ip.eq_ignore_ascii_case("quic") {
                if self.id.is_empty() {
                    return None;
                }
                packets[0] = format!("<qi {}>", self.id);
            } else if noise_preset_by_name(&self.ip).is_some() {
                mode = self.ip.clone();
            } else {
                return None;
            }
        }
        let mut fake = FakePacketOpts {
            mode: mode.clone(),
            ..Default::default()
        };
        for pkt in packets {
            if pkt.is_empty() {
                continue;
            }
            if !expand_packet_valid(&pkt) {
                return None;
            }
            fake.packets.push(pkt);
        }
        if self.jc > 0 && self.jmax > 0 {
            fake.count = NoiseRange {
                from: self.jc as i32,
                to: self.jc as i32,
            };
            fake.size = NoiseRange {
                from: self.jmin as i32,
                to: self.jmax as i32,
            };
        }
        fake.enabled = !fake.packets.is_empty() || fake.count.to > 0 || mode != "raw";
        Some(fake)
    }

    fn to_json_map(&self) -> Map<String, Value> {
        let mut m = Map::new();
        for (k, v) in [
            ("jc", self.jc),
            ("jmin", self.jmin),
            ("jmax", self.jmax),
            ("s1", self.s1),
            ("s2", self.s2),
            ("s3", self.s3),
            ("s4", self.s4),
        ] {
            if v != 0 {
                m.insert(k.to_string(), json!(v));
            }
        }
        for (k, v) in [
            ("h1", &self.h1),
            ("h2", &self.h2),
            ("h3", &self.h3),
            ("h4", &self.h4),
            ("i1", &self.i1),
            ("i2", &self.i2),
            ("i3", &self.i3),
            ("i4", &self.i4),
            ("i5", &self.i5),
            ("header_protection_key", &self.header_protection_key),
            ("content_padding_addition", &self.content_padding_addition),
            ("rekey_after_time", &self.rekey_after_time),
            ("rekey_timeout", &self.rekey_timeout),
            ("reject_after_time", &self.reject_after_time),
            ("keepalive_timeout", &self.keepalive_timeout),
            ("max_handshake_attempts", &self.max_handshake_attempts),
            ("ip", &self.ip),
            ("id", &self.id),
            ("ib", &self.ib),
        ] {
            if !v.is_empty() {
                m.insert(k.to_string(), Value::String(v.clone()));
            }
        }
        if self.random_trailers {
            m.insert("random_trailers".to_string(), Value::Bool(true));
        }
        if self.disable_cookies {
            m.insert("disable_cookies".to_string(), Value::Bool(true));
        }
        m
    }
}

fn link_key(s: &str) -> String {
    s.trim().replace(' ', "+")
}

fn awg_header_protection_key(s: &str) -> String {
    let s = link_key(s);
    if s.len() == 64 && decode_hex(&s).is_some() {
        return s;
    }
    if let Ok(key) = B64_STD.decode(&s) {
        if key.len() == 32 {
            let mut hex_out = String::with_capacity(64);
            for b in key {
                use std::fmt::Write as _;
                let _ = write!(&mut hex_out, "{b:02x}");
            }
            return hex_out;
        }
    }
    s
}

fn awg_bool(value: &str) -> bool {
    if let Ok(n) = value.parse::<u32>() {
        return n != 0;
    }
    to_bool(value, false)
}

fn set_awg3_option(awg: &mut AwgOpts, key: &str, value: &str) -> bool {
    let value = value.trim();
    match key {
        "headerprotectionkey" => awg.header_protection_key = awg_header_protection_key(value),
        "contentpaddingaddition" => awg.content_padding_addition = value.to_string(),
        "rekeyaftertime" => awg.rekey_after_time = value.to_string(),
        "rekeytimeout" => awg.rekey_timeout = value.to_string(),
        "rejectaftertime" => awg.reject_after_time = value.to_string(),
        "keepalivetimeout" => awg.keepalive_timeout = value.to_string(),
        "maxhandshakeattempts" => awg.max_handshake_attempts = value.to_string(),
        "randomtrailers" => awg.random_trailers = awg_bool(value),
        "disablecookies" => awg.disable_cookies = awg_bool(value),
        _ => return false,
    }
    true
}

#[derive(Debug, Clone)]
struct WgPeer {
    address: String,
    port: u16,
    public_key: String,
    preshared_key: String,
    allowed_ips: Vec<String>,
    keepalive: u16,
    reserved: Vec<u8>,
}

struct WgEndpointData {
    private_key: String,
    addresses: Vec<String>,
    mtu: u32,
    workers: i64,
    peers: Vec<WgPeer>,
    noise: FakePacketOpts,
}

fn amnezia_wireguard_endpoint(tag: &str, mut wg: WgEndpointData, awg: AwgOpts) -> Map<String, Value> {
    let has_reserved = wg.peers.iter().any(|p| !p.reserved.is_empty());
    if !awg.is_available() {
        return build_wireguard_json(tag, wg);
    }
    if has_reserved {
        if let Some(noise) = awg.as_wireguard_noise() {
            wg.noise = noise;
            return build_wireguard_json(tag, wg);
        }
    }
    let reserved_ok = awg.reserved_message_types_ok();
    let single_peer = wg.peers.len() == 1;
    let peers_json: Vec<Value> = wg
        .peers
        .into_iter()
        .map(|p| {
            let mut pm = Map::new();
            if !p.address.is_empty() {
                pm.insert("address".to_string(), Value::String(p.address));
            }
            if p.port != 0 {
                pm.insert("port".to_string(), json!(p.port));
            }
            if !p.public_key.is_empty() {
                pm.insert("public_key".to_string(), Value::String(p.public_key));
            }
            if !p.preshared_key.is_empty() {
                pm.insert("preshared_key".to_string(), Value::String(p.preshared_key));
            }
            if !p.allowed_ips.is_empty() {
                pm.insert("allowed_ips".to_string(), json!(p.allowed_ips));
            }
            if p.keepalive != 0 {
                pm.insert("persistent_keepalive_interval".to_string(), json!(p.keepalive));
            }
            if reserved_ok && single_peer && !p.reserved.is_empty() {
                pm.insert("reserved".to_string(), json!(p.reserved));
            }
            Value::Object(pm)
        })
        .collect();

    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("awg".to_string()));
    out.insert("tag".to_string(), Value::String(tag.to_string()));
    out.insert("useIntegratedTun".to_string(), Value::Bool(false));
    out.insert("private_key".to_string(), Value::String(wg.private_key));
    out.insert("address".to_string(), json!(wg.addresses));
    if wg.mtu != 0 {
        out.insert("mtu".to_string(), json!(wg.mtu));
    }
    let awg_map = awg.to_json_map();
    if !awg_map.is_empty() {
        out.insert("awg".to_string(), Value::Object(awg_map));
    }
    if !peers_json.is_empty() {
        out.insert("peers".to_string(), Value::Array(peers_json));
    }
    out
}

fn build_wireguard_json(tag: &str, wg: WgEndpointData) -> Map<String, Value> {
    let peers_json: Vec<Value> = wg
        .peers
        .into_iter()
        .map(|p| {
            let mut pm = Map::new();
            if !p.address.is_empty() {
                pm.insert("address".to_string(), Value::String(p.address));
            }
            if p.port != 0 {
                pm.insert("port".to_string(), json!(p.port));
            }
            if !p.public_key.is_empty() {
                pm.insert("public_key".to_string(), Value::String(p.public_key));
            }
            if !p.preshared_key.is_empty() {
                pm.insert("pre_shared_key".to_string(), Value::String(p.preshared_key));
            }
            if !p.allowed_ips.is_empty() {
                pm.insert("allowed_ips".to_string(), json!(p.allowed_ips));
            }
            if p.keepalive != 0 {
                pm.insert("persistent_keepalive_interval".to_string(), json!(p.keepalive));
            }
            if !p.reserved.is_empty() {
                pm.insert("reserved".to_string(), json!(p.reserved));
            }
            Value::Object(pm)
        })
        .collect();

    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("wireguard".to_string()));
    out.insert("tag".to_string(), Value::String(tag.to_string()));
    out.insert("address".to_string(), json!(wg.addresses));
    out.insert("private_key".to_string(), Value::String(wg.private_key));
    if wg.mtu != 0 {
        out.insert("mtu".to_string(), json!(wg.mtu));
    }
    if wg.workers != 0 {
        out.insert("workers".to_string(), json!(wg.workers));
    }
    if !peers_json.is_empty() {
        out.insert("peers".to_string(), Value::Array(peers_json));
    }
    if let Some(noise_val) = wg.noise.to_noise_json() {
        out.insert("noise".to_string(), noise_val);
    }
    out
}

fn parse_prefix_strict(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if is_valid_cidr(s) {
        return Ok(s.to_string());
    }
    Err(format!("invalid prefix: {s}"))
}

fn parse_prefix_or_ip(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if is_valid_cidr(s) {
        return Ok(s.to_string());
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        let bits = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        return Ok(format!("{ip}/{bits}"));
    }
    Err(format!("invalid prefix/ip: {s}"))
}

pub fn awg_singbox_txt(content: &str) -> Result<Map<String, Value>, String> {
    let mut private_key = String::new();
    let mut mtu: u32 = 0;
    let mut addresses = Vec::new();
    let mut awg = AwgOpts::default();
    let mut peer = WgPeer {
        address: String::new(),
        port: 0,
        public_key: String::new(),
        preshared_key: String::new(),
        allowed_ips: Vec::new(),
        keepalive: 0,
        reserved: Vec::new(),
    };
    let mut section = String::new();
    let mut name = String::new();

    for raw in content.split('\n') {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].to_lowercase();
            continue;
        }
        let Some((k_raw, v_raw)) = line.split_once('=') else {
            continue;
        };
        let key = k_raw.trim();
        let val = v_raw.trim();
        match section.as_str() {
            "interface" => match key {
                "Name" => name = val.to_string(),
                "PrivateKey" => private_key = val.to_string(),
                "MTU" => mtu = val.parse::<i64>().unwrap_or(0) as u32,
                "Address" => {
                    for add in val.split(',') {
                        let pfx = parse_prefix_strict(add)
                            .map_err(|e| format!("invalid Address: {e}"))?;
                        addresses.push(pfx);
                    }
                }
                "Jc" => awg.jc = val.parse().unwrap_or(0),
                "Jmin" => awg.jmin = val.parse().unwrap_or(0),
                "Jmax" => awg.jmax = val.parse().unwrap_or(0),
                "S1" => awg.s1 = val.parse().unwrap_or(0),
                "S2" => awg.s2 = val.parse().unwrap_or(0),
                "S3" => awg.s3 = val.parse().unwrap_or(0),
                "S4" => awg.s4 = val.parse().unwrap_or(0),
                "H1" => awg.h1 = val.to_string(),
                "H2" => awg.h2 = val.to_string(),
                "H3" => awg.h3 = val.to_string(),
                "H4" => awg.h4 = val.to_string(),
                "I1" => awg.i1 = val.to_string(),
                "I2" => awg.i2 = val.to_string(),
                "I3" => awg.i3 = val.to_string(),
                "I4" => awg.i4 = val.to_string(),
                "I5" => awg.i5 = val.to_string(),
                _ => {
                    set_awg3_option(&mut awg, &normalize_str(key), val);
                }
            },
            "peer" => match key {
                "PublicKey" => peer.public_key = val.to_string(),
                "PresharedKey" => peer.preshared_key = val.to_string(),
                "AllowedIPs" => {
                    for ip in val.split(',') {
                        let pfx = parse_prefix_strict(ip)
                            .map_err(|e| format!("invalid AllowedIPs: {e}"))?;
                        peer.allowed_ips.push(pfx);
                    }
                }
                "Endpoint" => {
                    let Some((host, port_str)) = split_host_port(val) else {
                        return Err(format!("invalid Endpoint: {val}"));
                    };
                    let port: u16 = port_str
                        .parse()
                        .map_err(|e| format!("invalid Endpoint port: {e}"))?;
                    peer.address = host;
                    peer.port = port;
                }
                "PersistentKeepalive" => {
                    peer.keepalive = val.parse::<i64>().unwrap_or(0) as u16;
                }
                "Reserved" => {
                    for part in val.split(',') {
                        if let Ok(num) = part.trim().parse::<u8>() {
                            peer.reserved.push(num);
                        }
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }

    if private_key.is_empty() {
        return Err("missing PrivateKey".to_string());
    }
    if peer.address.is_empty() || peer.port == 0 {
        return Err("missing peer Endpoint".to_string());
    }
    if peer.allowed_ips.is_empty() {
        peer.allowed_ips = vec!["0.0.0.0/0".to_string(), "::/0".to_string()];
    }

    let is_awg = awg.is_available();
    let mut wg = WgEndpointData {
        private_key,
        addresses,
        mtu,
        workers: 0,
        peers: vec![peer],
        noise: FakePacketOpts::default(),
    };
    if !is_awg {
        if name.is_empty() {
            name = "wireguard".to_string();
        }
        wg.noise = default_wireguard_noise();
    } else if name.is_empty() {
        name = "awg".to_string();
    }
    Ok(amnezia_wireguard_endpoint(&name, wg, awg))
}

pub fn awg_singbox(raw_in: &str) -> Result<Map<String, Value>, String> {
    let mut raw = raw_in.to_string();
    let mut content = raw_in.to_string();
    if let Some((scheme, rest)) = raw_in.split_once("://") {
        let (d, _) = decode_base64_if_needed(rest);
        raw = format!("{scheme}://{d}");
        content = d;
    }

    let parsed = parse_url(&raw, 0);
    let mut u = match parsed {
        Ok(u) if !u.params.is_empty() => u,
        other => {
            if let Ok(ep) = awg_singbox_txt(&content) {
                return Ok(ep);
            }
            return match other {
                Err(e) => Err(e),
                Ok(_) => Err("missing WireGuard parameters".to_string()),
            };
        }
    };

    if let Some(obfs_param) = u.params.get("obfsparam").cloned() {
        let values: Value = serde_json::from_str(&obfs_param)
            .map_err(|e| format!("invalid obfsParam: {e}"))?;
        if let Value::Object(map) = values {
            for (k, v) in map {
                let nk = normalize_str(&k);
                u.params.entry(nk).or_insert_with(|| match v {
                    Value::String(s) => s,
                    other => other.to_string(),
                });
            }
        }
    }

    let parse_prefixes = |raw: &str| -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        for s in raw.split(',') {
            if !s.is_empty() {
                out.push(parse_prefix_or_ip(s)?);
            }
        }
        Ok(out)
    };

    let addresses = parse_prefixes(&get_one_of_default(
        &u.params,
        "",
        &["ip", "address", "localaddress"],
    ))?;
    let mut allowed_ips = parse_prefixes(&get_one_of_default(&u.params, "", &["allowedips"]))?;
    if allowed_ips.is_empty() {
        allowed_ips = vec!["0.0.0.0/0".to_string(), "::/0".to_string()];
    }

    let peer_pub = link_key(&get_one_of_default(
        &u.params,
        "",
        &["peerpublickey", "publickey", "pub", "peerpub", "peerpk"],
    ));
    let preshared = link_key(&get_one_of_default(&u.params, "", &["presharedkey", "psk"]));
    let keepalive = to_int(&get_one_of_default(
        &u.params,
        "",
        &["keepalive", "persistentkeepaliveinterval", "persistentkeepalive"],
    )) as u16;

    let mut pk = link_key(&get_one_of_default(&u.params, "", &["privatekey", "pk"]));
    if pk.is_empty() {
        pk = u.username.clone();
    }
    if pk.is_empty() {
        return Err("missing private_key".to_string());
    }
    if peer_pub.is_empty() {
        return Err("missing peer_public_key".to_string());
    }

    let get_int = |k: &str| -> i64 {
        u.params
            .get(k)
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(0)
    };
    let mut awg = AwgOpts {
        jc: get_int("jc"),
        jmin: get_int("jmin"),
        jmax: get_int("jmax"),
        s1: get_int("s1"),
        s2: get_int("s2"),
        s3: get_int("s3"),
        s4: get_int("s4"),
        h1: get_one_of_default(&u.params, "", &["h1"]),
        h2: get_one_of_default(&u.params, "", &["h2"]),
        h3: get_one_of_default(&u.params, "", &["h3"]),
        h4: get_one_of_default(&u.params, "", &["h4"]),
        i1: get_one_of_default(&u.params, "", &["i1"]),
        i2: get_one_of_default(&u.params, "", &["i2"]),
        i3: get_one_of_default(&u.params, "", &["i3"]),
        i4: get_one_of_default(&u.params, "", &["i4"]),
        i5: get_one_of_default(&u.params, "", &["i5"]),
        ..Default::default()
    };
    for (k, v) in &u.params {
        set_awg3_option(&mut awg, k, v);
    }

    let mut awg_mtu: u32 = 0;
    if let Some(mtu_str) = u.params.get("mtu") {
        if let Ok(m) = mtu_str.parse::<u32>() {
            awg_mtu = m;
        }
    }
    let is_awg = awg.is_available();
    let mtu = if is_awg {
        awg_mtu
    } else {
        to_int(&get_one_of_default(&u.params, "1280", &["mtu"])) as u32
    };

    let mut reserved = Vec::new();
    if let Some(res_str) = u.params.get("reserved") {
        for part in res_str.split(',') {
            let num = part
                .parse::<u8>()
                .map_err(|e| format!("invalid reserved byte: {e}"))?;
            reserved.push(num);
        }
    }
    let workers = u
        .params
        .get("workers")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);

    let tag = if !u.name.is_empty() {
        u.name.clone()
    } else if is_awg {
        "AWG".to_string()
    } else {
        "WG".to_string()
    };

    let wg = WgEndpointData {
        private_key: pk,
        addresses,
        mtu,
        workers,
        peers: vec![WgPeer {
            address: u.hostname,
            port: u.port,
            public_key: peer_pub,
            preshared_key: preshared,
            allowed_ips,
            keepalive,
            reserved,
        }],
        noise: get_wireguard_noise(&u.params, false),
    };
    Ok(amnezia_wireguard_endpoint(&tag, wg, awg))
}

// ============================================================================
// WARP endpoint (warp.go)
// ============================================================================

pub fn warp_singbox(url: &str) -> Result<Map<String, Value>, String> {
    let u = parse_url(url, 0)?;
    let param = |keys: &[&str]| get_one_of_default(&u.params, "", keys);
    let has = |keys: &[&str]| keys.iter().any(|k| u.params.contains_key(&normalize_str(k)));
    let get_int = |k: &str| to_int(&param(&[k]));

    let mode = match param(&["mode"]).to_lowercase().as_str() {
        "wg" | "wireguard" => "wg",
        "awg" => "awg",
        "masque" => "masque",
        _ => "auto",
    };

    let server = match u.hostname.to_lowercase().as_str() {
        "auto" | "auto4" | "auto6" | "default" | "random" => String::new(),
        _ => u.hostname.clone(),
    };

    let mut noise = get_wireguard_noise(&u.params, false);
    let preset_opt = noise_preset_by_name(&param(&["ifpm"]));
    if let Some(ref preset) = preset_opt {
        let explicit = noise.clone();
        noise = preset.noise.clone();
        noise.enabled = true;
        if explicit.count.to != 0 {
            noise.count = explicit.count;
        }
        if explicit.size.to != 0 {
            noise.size = explicit.size;
        }
        if explicit.delay.to != 0 {
            noise.delay = explicit.delay;
        }
    }
    if has(&["ifpsni", "ifpp", "ifph", "ifpnomodify"]) {
        noise.enabled = true;
        noise.sni = param(&["ifpsni"]);
        let pkts = param(&["ifpp"]);
        if !pkts.is_empty() {
            noise.packets.extend(pkts.split(',').map(str::to_string));
        }
        let header = param(&["ifph"]);
        if !header.is_empty() {
            let h = header.to_lowercase();
            let h = h.strip_prefix("0x").unwrap_or(&h);
            if let Some(bytes) = decode_hex(h) {
                noise.header = bytes;
            }
        }
        noise.no_modify = to_bool(&param(&["ifpnomodify"]), false);
    }

    let awg_opts = AwgOpts {
        jc: get_int("jc"),
        jmin: get_int("jmin"),
        jmax: get_int("jmax"),
        s1: get_int("s1"),
        s2: get_int("s2"),
        s3: get_int("s3"),
        s4: get_int("s4"),
        h1: param(&["h1"]),
        h2: param(&["h2"]),
        h3: param(&["h3"]),
        h4: param(&["h4"]),
        i1: param(&["i1"]),
        i2: param(&["i2"]),
        i3: param(&["i3"]),
        i4: param(&["i4"]),
        i5: param(&["i5"]),
        header_protection_key: param(&["header_protection_key"]),
        content_padding_addition: param(&["content_padding_addition"]),
        rekey_after_time: param(&["rekey_after_time"]),
        rekey_timeout: param(&["rekey_timeout"]),
        reject_after_time: param(&["reject_after_time"]),
        keepalive_timeout: param(&["keepalive_timeout"]),
        max_handshake_attempts: param(&["max_handshake_attempts"]),
        random_trailers: to_bool(&param(&["random_trailers"]), false),
        disable_cookies: to_bool(&param(&["disable_cookies"]), false),
        ip: param(&["ip"]),
        id: param(&["id"]),
        ib: param(&["ib"]),
    };
    let awg_json: Option<Map<String, Value>> = if awg_opts.is_available() {
        Some(awg_opts.to_json_map())
    } else {
        preset_opt.as_ref().map(|p| p.to_awg_map())
    };

    let masque_json: Option<Value> = if has(&[
        "vhttp",
        "masque_sni",
        "masque_insecure",
        "masque_ipv6",
        "udp_keepalive_period",
        "udp_initial_packet_size",
        "reconnect_delay",
        "fragment",
        "fragment_fallback_delay",
        "record_fragment",
        "cipher_suites",
        "curve_preferences",
        "kernel_tx",
        "kernel_rx",
    ]) {
        let mut tls = Map::new();
        if to_bool(&param(&["masque_insecure"]), false) {
            tls.insert("insecure".to_string(), Value::Bool(true));
        }
        let cs = split_list(&param(&["cipher_suites"]));
        if !cs.is_empty() {
            tls.insert("cipher_suites".to_string(), json!(cs));
        }
        let curves = split_list(&param(&["curve_preferences"]));
        if !curves.is_empty() {
            tls.insert("curve_preferences".to_string(), json!(curves));
        }
        if to_bool(&param(&["fragment"]), false) {
            tls.insert("fragment".to_string(), Value::Bool(true));
        }
        let ffd = warp_duration_ns(&param(&["fragment_fallback_delay"]));
        if ffd != 0 {
            tls.insert(
                "fragment_fallback_delay".to_string(),
                Value::String(format_go_duration_ns(ffd)),
            );
        }
        if to_bool(&param(&["record_fragment"]), false) {
            tls.insert("record_fragment".to_string(), Value::Bool(true));
        }
        if to_bool(&param(&["kernel_tx"]), false) {
            tls.insert("kernel_tx".to_string(), Value::Bool(true));
        }
        if to_bool(&param(&["kernel_rx"]), false) {
            tls.insert("kernel_rx".to_string(), Value::Bool(true));
        }

        let mut m = Map::new();
        m.insert("enabled".to_string(), Value::Bool(true));
        if !tls.is_empty() {
            m.insert("tls".to_string(), Value::Object(tls));
        }
        if to_bool(&param(&["masque_ipv6"]), false) {
            m.insert("use_ipv6".to_string(), Value::Bool(true));
        }
        let ka = warp_duration_ns(&param(&["udp_keepalive_period"]));
        if ka != 0 {
            m.insert(
                "udp_keepalive_period".to_string(),
                Value::String(format_go_duration_ns(ka)),
            );
        }
        let ips = get_int("udp_initial_packet_size") as u16;
        if ips != 0 {
            m.insert("udp_initial_packet_size".to_string(), json!(ips));
        }
        let rd = warp_duration_ns(&param(&["reconnect_delay"]));
        if rd != 0 {
            m.insert(
                "reconnect_delay".to_string(),
                Value::String(format_go_duration_ns(rd)),
            );
        }
        let vhttp = param(&["vhttp"]);
        if !vhttp.is_empty() {
            m.insert("vhttp".to_string(), Value::String(vhttp));
        }
        let sni = param(&["masque_sni"]);
        if !sni.is_empty() {
            m.insert("server_name".to_string(), Value::String(sni));
        }
        Some(Value::Object(m))
    } else {
        None
    };

    let mut scanner = Map::new();
    let scan_enabled = to_bool(&param(&["scanner", "scan"]), true);
    if scan_enabled {
        scanner.insert("enabled".to_string(), Value::Bool(true));
    }
    let search_noise = to_bool(&param(&["search_noise", "noise_scan"]), true);
    if search_noise {
        scanner.insert("search_noise".to_string(), Value::Bool(true));
    }
    let sc_count = get_int("scan_count");
    if sc_count != 0 {
        scanner.insert("count".to_string(), json!(sc_count));
    }
    let sc_conc = get_int("scan_concurrency");
    if sc_conc != 0 {
        scanner.insert("concurrency".to_string(), json!(sc_conc));
    }
    let max_rtt = warp_duration_ns(&param(&["max_rtt", "scan_max_rtt"]));
    if max_rtt != 0 {
        scanner.insert(
            "max_rtt".to_string(),
            Value::String(format_go_duration_ns(max_rtt)),
        );
    }
    let scan_to = warp_duration_ns(&param(&["scan_timeout"]));
    if scan_to != 0 {
        scanner.insert(
            "timeout".to_string(),
            Value::String(format_go_duration_ns(scan_to)),
        );
    }
    apply_edge_search_options(&u.params, &mut scanner);

    let scan_ports: Vec<u16> = split_list(&param(&["scan_ports"]))
        .into_iter()
        .filter_map(|p| {
            let v = to_int(&p);
            if v > 0 && v < 65536 {
                Some(v as u16)
            } else {
                None
            }
        })
        .collect();
    if !scan_ports.is_empty() {
        scanner.insert("ports".to_string(), json!(scan_ports));
    }
    let scan_cidrs: Vec<String> = split_list(&param(&["scan_cidrs"]))
        .into_iter()
        .filter(|c| is_valid_cidr(c))
        .collect();
    if !scan_cidrs.is_empty() {
        scanner.insert("cidrs".to_string(), json!(scan_cidrs));
    }
    let noise_presets: Vec<&str> = split_list(&param(&["noise_presets"]))
        .into_iter()
        .filter_map(|n| noise_preset_by_name(&n).map(|p| p.name))
        .collect();
    if !noise_presets.is_empty() {
        scanner.insert("noise_presets".to_string(), json!(noise_presets));
    }

    let mut out = Map::new();
    out.insert("type".to_string(), Value::String("warp".to_string()));
    let tag = if u.name.is_empty() {
        "WARP".to_string()
    } else {
        u.name
    };
    out.insert("tag".to_string(), Value::String(tag));
    if !server.is_empty() {
        out.insert("server".to_string(), Value::String(server));
    }
    if u.port != 0 {
        out.insert("server_port".to_string(), json!(u.port));
    }
    if !u.username.is_empty() {
        out.insert("unique_identifier".to_string(), Value::String(u.username));
    }
    if let Some(n) = noise.to_noise_json() {
        out.insert("noise".to_string(), n);
    }
    let mtu = to_int(&get_one_of_default(&u.params, "1280", &["mtu"])) as u32;
    if mtu != 0 {
        out.insert("mtu".to_string(), json!(mtu));
    }
    out.insert("mode".to_string(), Value::String(mode.to_string()));
    if let Some(awg_m) = awg_json {
        out.insert("awg".to_string(), Value::Object(awg_m));
    }
    if let Some(masque_v) = masque_json {
        out.insert("masque".to_string(), masque_v);
    }
    out.insert("scanner".to_string(), Value::Object(scanner));
    let workers = get_int("workers");
    if workers != 0 {
        out.insert("workers".to_string(), json!(workers));
    }
    let udp_to = warp_duration_ns(&param(&["udp_timeout"]));
    if udp_to != 0 {
        out.insert(
            "udp_timeout".to_string(),
            Value::String(format_go_duration_ns(udp_to)),
        );
    }
    let mut profile = Map::new();
    let license = param(&["license"]);
    if !license.is_empty() {
        profile.insert("license".to_string(), Value::String(license));
    }
    if to_bool(&param(&["recreate"]), false) {
        profile.insert("recreate".to_string(), Value::Bool(true));
    }
    if !profile.is_empty() {
        out.insert("profile".to_string(), Value::Object(profile));
    }

    Ok(out)
}

pub fn warp_behind_detour(endpoint: &mut Map<String, Value>) {
    if endpoint.get("type").and_then(Value::as_str) != Some("warp") {
        return;
    }
    if let Some(Value::Object(scanner)) = endpoint.get_mut("scanner") {
        scanner.remove("enabled");
        scanner.remove("search_noise");
    }
    endpoint.insert("rotate_ports".to_string(), Value::Bool(false));
}

pub fn disable_masque_scanner(outbound: &mut Map<String, Value>) {
    if outbound.get("type").and_then(Value::as_str) != Some("masque") {
        return;
    }
    if let Some(Value::Object(scanner)) = outbound.get_mut("scanner") {
        scanner.remove("enabled");
    }
}

// ============================================================================
// OpenVPN (.ovpn & ovpn://) (openvpn.go)
// ============================================================================

fn ovpn_directive_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?m)^[ \t]*(remote[ \t]+\S|<ca>|<tls-crypt|<tls-auth|dev[ \t]+tun|dev[ \t]+tap|auth-user-pass\b|remote-cert-tls\b)")
            .unwrap()
    })
}

pub fn is_openvpn_profile(text: &str) -> bool {
    if text.contains("://") && !text.contains("<ca>") {
        return false;
    }
    let matches: Vec<&str> = ovpn_directive_regex()
        .find_iter(text)
        .map(|m| m.as_str())
        .collect();
    let has_remote = matches.iter().any(|m| {
        let t = m.trim();
        t.starts_with("remote") && !t.starts_with("remote-cert-tls")
    });
    has_remote && matches.len() >= 2
}

pub fn openvpn_singbox(link: &str) -> Result<Map<String, Value>, String> {
    let mut rest = link.strip_prefix("ovpn://").unwrap_or(link);
    let mut name = String::new();
    if let Some((before, frag)) = rest.split_once('#') {
        name = percent_decode_lossy(frag, false);
        rest = before;
    }
    let mut query_pairs = Vec::new();
    if let Some((before, q)) = rest.split_once('?') {
        query_pairs = parse_query_pairs(q);
        rest = before;
    }
    let payload = percent_decode_lossy(rest, false);
    let profile = decode_base64_fault_tolerant(payload.trim())
        .map_err(|e| format!("ovpn link: the profile is not base64: {e}"))?;

    let qget = |k: &str| -> String {
        query_pairs
            .iter()
            .find(|(pk, _)| pk == k)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let mut username = qget("user");
    if username.is_empty() {
        username = qget("username");
    }
    let mut password = qget("pass");
    if password.is_empty() {
        password = qget("password");
    }
    parse_ovpn(&profile, &name, &username, &password)
}

fn ovpn_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut has = false;
    for ch in line.chars() {
        if ch == '"' {
            quoted = !quoted;
            has = true;
        } else if (ch == ' ' || ch == '\t') && !quoted {
            if has {
                fields.push(std::mem::take(&mut current));
                has = false;
            }
        } else {
            current.push(ch);
            has = true;
        }
    }
    if has {
        fields.push(current);
    }
    fields
}

fn ovpn_network(proto: &str) -> String {
    let p = proto.to_lowercase();
    let p = p.strip_suffix("-client").unwrap_or(&p);
    match p {
        "udp" | "udp4" | "udp6" | "tcp" | "tcp4" | "tcp6" => p.to_string(),
        _ => String::new(),
    }
}

fn ovpn_last_direction(args: &[String]) -> String {
    match args.last().map(String::as_str) {
        Some("0") => "0".to_string(),
        Some("1") => "1".to_string(),
        _ => String::new(),
    }
}

fn ovpn_direction(dir: &str) -> String {
    match dir {
        "0" => "server".to_string(),
        "1" => "client".to_string(),
        _ => String::new(),
    }
}

fn ovpn_seconds_str(val: &str) -> Option<String> {
    let secs = val.parse::<i64>().ok()?;
    if secs == 0 {
        return None;
    }
    Some(format_go_duration_ns(secs * 1_000_000_000))
}

fn first_non_empty<'a>(a: &'a str, b: &'a str) -> &'a str {
    if !a.is_empty() {
        a
    } else {
        b
    }
}

pub fn parse_ovpn(
    profile: &str,
    name_in: &str,
    username: &str,
    password: &str,
) -> Result<Map<String, Value>, String> {
    let mut opts = Map::new();
    let mut tls = Map::new();
    let mut blocks: HashMap<String, Vec<String>> = HashMap::new();

    #[derive(Clone)]
    struct Remote {
        server: String,
        port: u16,
        network: String,
    }
    let mut remotes: Vec<Remote> = Vec::new();
    let mut port: u16 = 1194;
    let mut proto = String::new();
    let mut tls_auth_dir = String::new();
    let mut secret_dir = String::new();
    let mut key_direction = String::new();
    let mut cipher = String::new();
    let mut data_ciphers: Vec<String> = Vec::new();
    let mut data_ciphers_fallback = String::new();
    let mut pull_filters: Vec<Value> = Vec::new();
    let mut redirect_gw_flags: Vec<String> = Vec::new();
    let mut auth_user_pass = false;
    let mut in_block = String::new();
    let mut block_lines: Vec<String> = Vec::new();
    let mut has_secret = false;
    let mut control_wrap = String::new();
    let mut has_data_cipher = false;

    let clean = profile.replace('\r', "");
    for raw_line in clean.split('\n') {
        let line = raw_line.trim_start_matches('\u{feff}').trim();
        if !in_block.is_empty() {
            let end_tag = format!("</{in_block}>");
            let lower = line.to_lowercase();
            let (content, closed) = if let Some(idx) = lower.find(&end_tag) {
                (line[..idx].trim(), true)
            } else {
                (line, false)
            };
            if !content.is_empty() {
                block_lines.push(content.to_string());
            }
            if closed {
                blocks.insert(std::mem::take(&mut in_block), std::mem::take(&mut block_lines));
            }
            continue;
        }
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('<') && !line.starts_with("</") {
            if let Some(end) = line.find('>') {
                if end > 1 {
                    in_block = line[1..end].trim().to_lowercase();
                    let rest = line[end + 1..].trim();
                    let end_tag = format!("</{in_block}>");
                    let lower = rest.to_lowercase();
                    let (content, closed) = if let Some(idx) = lower.find(&end_tag) {
                        (rest[..idx].trim(), true)
                    } else {
                        (rest, false)
                    };
                    if !content.is_empty() {
                        block_lines.push(content.to_string());
                    }
                    if closed {
                        blocks.insert(
                            std::mem::take(&mut in_block),
                            std::mem::take(&mut block_lines),
                        );
                    }
                    continue;
                }
            }
        }
        let fields = ovpn_fields(line);
        if fields.is_empty() {
            continue;
        }
        let directive = fields[0]
            .strip_prefix("--")
            .unwrap_or(&fields[0])
            .to_lowercase();
        let args = &fields[1..];
        let arg = |i: usize| args.get(i).map(String::as_str).unwrap_or("");

        match directive.as_str() {
            "remote" => {
                let rport = arg(1).parse::<i64>().map(|v| v as u16).unwrap_or(0);
                remotes.push(Remote {
                    server: arg(0).to_string(),
                    port: rport,
                    network: ovpn_network(arg(2)),
                });
            }
            "port" | "rport" => {
                if let Ok(p) = arg(0).parse::<i64>() {
                    port = p as u16;
                }
            }
            "proto" => proto = ovpn_network(arg(0)),
            "remote-random" => {
                opts.insert("remote_random".to_string(), Value::Bool(true));
            }
            "dev" => {
                if arg(0).starts_with("tap") {
                    return Err("ovpn: a tap device (layer 2) is not supported, only tun".to_string());
                }
            }
            "dev-type" => {
                if arg(0) == "tap" {
                    return Err("ovpn: a tap device (layer 2) is not supported, only tun".to_string());
                }
            }
            "topology" => {
                if !arg(0).is_empty() {
                    opts.insert("topology".to_string(), Value::String(arg(0).to_string()));
                }
            }
            "cipher" => cipher = arg(0).to_string(),
            "data-ciphers" | "ncp-ciphers" => {
                has_data_cipher = true;
                for c in arg(0).split(':') {
                    let c = c.trim();
                    if !c.is_empty() {
                        data_ciphers.push(c.to_string());
                    }
                }
            }
            "data-ciphers-fallback" => data_ciphers_fallback = arg(0).to_string(),
            "auth" => {
                if !arg(0).is_empty() {
                    opts.insert("auth".to_string(), Value::String(arg(0).to_string()));
                }
            }
            "tls-auth" => {
                control_wrap = "tls_auth".to_string();
                tls_auth_dir = ovpn_last_direction(args);
            }
            "tls-crypt" => control_wrap = "tls_crypt".to_string(),
            "tls-crypt-v2" => control_wrap = "tls_crypt_v2".to_string(),
            "key-direction" => key_direction = arg(0).to_string(),
            "secret" => {
                has_secret = true;
                secret_dir = ovpn_last_direction(args);
            }
            "remote-cert-tls" => {
                if !arg(0).is_empty() {
                    tls.insert(
                        "remote_certificate_tls".to_string(),
                        Value::String(arg(0).to_string()),
                    );
                }
            }
            "ns-cert-type" => {
                if !arg(0).is_empty() {
                    tls.insert(
                        "ns_certificate_type".to_string(),
                        Value::String(arg(0).to_string()),
                    );
                }
            }
            "verify-x509-name" => {
                if !arg(0).is_empty() {
                    tls.insert("server_name".to_string(), Value::String(arg(0).to_string()));
                }
                if matches!(arg(1), "name" | "name-prefix" | "subject") {
                    tls.insert(
                        "server_name_type".to_string(),
                        Value::String(arg(1).to_string()),
                    );
                }
            }
            "tls-version-min" => {
                if !arg(0).is_empty() {
                    tls.insert("version_min".to_string(), Value::String(arg(0).to_string()));
                }
            }
            "tls-version-max" => {
                if !arg(0).is_empty() {
                    tls.insert("version_max".to_string(), Value::String(arg(0).to_string()));
                }
            }
            "tls-cert-profile" => {
                if !arg(0).is_empty() {
                    tls.insert(
                        "certificate_profile".to_string(),
                        Value::String(arg(0).to_string()),
                    );
                }
            }
            "comp-lzo" => {
                let v = match arg(0) {
                    "" | "adaptive" => "adaptive",
                    other => other,
                };
                opts.insert("compression_lzo".to_string(), Value::String(v.to_string()));
            }
            "compress" => {
                let v = if arg(0).is_empty() { "stub" } else { arg(0) };
                opts.insert("compression".to_string(), Value::String(v.to_string()));
            }
            "allow-compression" => {
                if !arg(0).is_empty() {
                    opts.insert(
                        "allow_compression".to_string(),
                        Value::String(arg(0).to_string()),
                    );
                }
            }
            "tun-mtu" => {
                if let Ok(v) = arg(0).parse::<i64>() {
                    if v != 0 {
                        opts.insert("mtu".to_string(), json!(v as u32));
                    }
                }
            }
            "mssfix" => {
                if arg(0) == "0" {
                    opts.insert("mss_fix_disabled".to_string(), Value::Bool(true));
                } else if let Ok(v) = arg(0).parse::<i64>() {
                    if v != 0 {
                        opts.insert("mss_fix".to_string(), json!(v as u32));
                    }
                }
            }
            "fragment" => {
                if let Ok(v) = arg(0).parse::<i64>() {
                    if v != 0 {
                        opts.insert("fragment".to_string(), json!(v as u32));
                    }
                }
            }
            "ping" => {
                if let Some(d) = ovpn_seconds_str(arg(0)) {
                    opts.insert("ping_interval".to_string(), Value::String(d));
                }
            }
            "ping-restart" => {
                if let Some(d) = ovpn_seconds_str(arg(0)) {
                    opts.insert("ping_restart".to_string(), Value::String(d));
                }
            }
            "keepalive" => {
                if let Some(d) = ovpn_seconds_str(arg(0)) {
                    opts.insert("ping_interval".to_string(), Value::String(d));
                }
                if let Some(d) = ovpn_seconds_str(arg(1)) {
                    opts.insert("ping_restart".to_string(), Value::String(d));
                }
            }
            "reneg-sec" => {
                if arg(0) == "0" {
                    opts.insert("renegotiate_disabled".to_string(), Value::Bool(true));
                } else if let Some(d) = ovpn_seconds_str(arg(0)) {
                    opts.insert("renegotiate_interval".to_string(), Value::String(d));
                }
            }
            "hand-window" => {
                if let Some(d) = ovpn_seconds_str(arg(0)) {
                    opts.insert("handshake_window".to_string(), Value::String(d));
                }
            }
            "route-nopull" => {
                opts.insert("route_no_pull".to_string(), Value::Bool(true));
            }
            "redirect-gateway" => {
                opts.insert("redirect_gateway".to_string(), Value::Bool(true));
                redirect_gw_flags.extend(args.iter().cloned());
            }
            "block-ipv6" => {
                opts.insert("block_ipv6".to_string(), Value::Bool(true));
            }
            "pull-filter" => {
                if args.len() >= 2 {
                    pull_filters.push(json!({ "action": arg(0), "text": arg(1) }));
                }
            }
            "explicit-exit-notify" => {
                let n = arg(0).parse::<i64>().unwrap_or(1) as u32;
                if n != 0 {
                    opts.insert("explicit_exit_notify".to_string(), json!(n));
                }
            }
            "auth-user-pass" => auth_user_pass = true,
            "auth-retry" => {
                if !arg(0).is_empty() {
                    opts.insert("auth_retry".to_string(), Value::String(arg(0).to_string()));
                }
            }
            "static-challenge" => {
                if !arg(0).is_empty() {
                    opts.insert(
                        "static_challenge".to_string(),
                        Value::String(arg(0).to_string()),
                    );
                }
                if arg(1) == "1" {
                    opts.insert("static_challenge_echo".to_string(), Value::Bool(true));
                }
            }
            _ => {}
        }
    }

    if !in_block.is_empty() {
        blocks.insert(in_block, block_lines);
    }
    if remotes.is_empty() {
        return Err("ovpn: no remote server".to_string());
    }
    for r in &mut remotes {
        if r.port == 0 {
            r.port = port;
        }
        if r.network.is_empty() {
            r.network = proto.clone();
        }
    }
    let first_server = remotes[0].server.clone();
    if remotes.len() == 1 {
        let r = &remotes[0];
        if !r.server.is_empty() {
            opts.insert("server".to_string(), Value::String(r.server.clone()));
        }
        if r.port != 0 {
            opts.insert("server_port".to_string(), json!(r.port));
        }
        if !r.network.is_empty() {
            opts.insert("network".to_string(), Value::String(r.network.clone()));
        }
    } else {
        let srv_arr: Vec<Value> = remotes
            .into_iter()
            .map(|r| {
                let mut m = Map::new();
                if !r.server.is_empty() {
                    m.insert("server".to_string(), Value::String(r.server));
                }
                if r.port != 0 {
                    m.insert("server_port".to_string(), json!(r.port));
                }
                if !r.network.is_empty() {
                    m.insert("network".to_string(), Value::String(r.network));
                }
                Value::Object(m)
            })
            .collect();
        opts.insert("servers".to_string(), Value::Array(srv_arr));
        if !proto.is_empty() {
            opts.insert("network".to_string(), Value::String(proto));
        }
    }

    if !pull_filters.is_empty() {
        opts.insert("pull_filters".to_string(), Value::Array(pull_filters));
    }
    if !redirect_gw_flags.is_empty() {
        opts.insert("redirect_gateway_flags".to_string(), json!(redirect_gw_flags));
    }

    let mut final_user = String::new();
    let mut final_pass = String::new();
    if let Some(lines) = blocks.get("auth-user-pass") {
        if !lines.is_empty() {
            final_user = lines[0].clone();
            if lines.len() > 1 {
                final_pass = lines[1].clone();
            }
        }
    }
    if final_user.is_empty() && auth_user_pass {
        final_user = username.to_string();
        final_pass = password.to_string();
    }
    if !final_user.is_empty() {
        opts.insert("username".to_string(), Value::String(final_user));
    }
    if !final_pass.is_empty() {
        opts.insert("password".to_string(), Value::String(final_pass));
    }

    let has_secret_block = blocks.get("secret").is_some_and(|v| !v.is_empty());
    if has_secret || has_secret_block {
        opts.insert("mode".to_string(), Value::String("static_key".to_string()));
        if let Some(sk) = blocks.get("secret").filter(|v| !v.is_empty()) {
            opts.insert("static_key".to_string(), json!(sk));
        }
        let kd = ovpn_direction(first_non_empty(&secret_dir, &key_direction));
        if !kd.is_empty() {
            opts.insert("key_direction".to_string(), Value::String(kd));
        }
        if !cipher.is_empty() {
            opts.insert("cipher".to_string(), Value::String(cipher));
        }
    } else {
        opts.insert("mode".to_string(), Value::String("tls".to_string()));
        if !cipher.is_empty() && data_ciphers_fallback.is_empty() {
            data_ciphers_fallback = cipher.clone();
            if !has_data_cipher {
                data_ciphers.push(cipher);
            }
        }
        if !data_ciphers.is_empty() {
            opts.insert("data_ciphers".to_string(), json!(data_ciphers));
        }
        if !data_ciphers_fallback.is_empty() {
            opts.insert(
                "data_ciphers_fallback".to_string(),
                Value::String(data_ciphers_fallback),
            );
        }
        let ca = blocks.get("ca").cloned().unwrap_or_default();
        if ca.is_empty() {
            return Err("ovpn: no inline <ca> certificate".to_string());
        }
        tls.insert("certificate".to_string(), json!(ca));
        if let Some(cert) = blocks.get("cert").filter(|v| !v.is_empty()) {
            tls.insert("client_certificate".to_string(), json!(cert));
        }
        if let Some(key) = blocks.get("key").filter(|v| !v.is_empty()) {
            tls.insert("client_key".to_string(), json!(key));
        }
        for (kind, block) in [
            ("tls_crypt_v2", "tls-crypt-v2"),
            ("tls_crypt", "tls-crypt"),
            ("tls_auth", "tls-auth"),
        ] {
            if let Some(key) = blocks.get(block).filter(|v| !v.is_empty()) {
                if control_wrap.is_empty() || control_wrap == kind {
                    let mut cw = Map::new();
                    cw.insert("type".to_string(), Value::String(kind.to_string()));
                    cw.insert("key".to_string(), json!(key));
                    if kind == "tls_auth" {
                        let d = ovpn_direction(first_non_empty(&tls_auth_dir, &key_direction));
                        if !d.is_empty() {
                            cw.insert("direction".to_string(), Value::String(d));
                        }
                    }
                    tls.insert("control_wrap".to_string(), Value::Object(cw));
                    break;
                }
            }
        }
        opts.insert("tls".to_string(), Value::Object(tls));
    }

    let tag = if name_in.is_empty() {
        first_server
    } else {
        name_in.to_string()
    };
    let mut final_out = Map::new();
    final_out.insert(
        "type".to_string(),
        Value::String("openvpn-client".to_string()),
    );
    final_out.insert("tag".to_string(), Value::String(tag));
    for (k, v) in opts {
        final_out.insert(k, v);
    }
    Ok(final_out)
}
