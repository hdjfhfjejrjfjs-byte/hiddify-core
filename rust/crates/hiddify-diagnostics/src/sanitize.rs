//! Config JSON redaction (`v2/config/sanitize.go`) and log/text PII scrubbing
//! (`hiddify-sing-box/experimental/libbox/h_report_sanitize.go`).

use regex::Regex;
use serde_json::Value;
use std::net::Ipv6Addr;
use std::sync::OnceLock;

const REDACTED_VALUE: &str = "<redacted>";

fn sensitive_config_key_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(^|_)(server|host|hosts|sni|address|addresses|password|passwd|secret|token|auth|auth_str|user|users|username|uuid|key|keys|cert|certificate|path|short_id|obfs|reserved|cookie|license|dns_stamp|url)($|_)",
        )
        .expect("valid sensitiveConfigKey regex")
    })
}

pub fn is_sensitive_config_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    if lower.ends_with("_port")
        || lower == "listen"
        || lower == "listen_port"
        || lower == "key_share"
    {
        return false;
    }
    sensitive_config_key_regex().is_match(&lower)
}

fn sanitize_config_value(val: &mut Value) {
    match val {
        Value::Object(map) => {
            for (k, child) in map.iter_mut() {
                if is_sensitive_config_key(k) {
                    *child = Value::String(REDACTED_VALUE.to_string());
                } else {
                    sanitize_config_value(child);
                }
            }
        }
        Value::Array(arr) => {
            for child in arr.iter_mut() {
                sanitize_config_value(child);
            }
        }
        _ => {}
    }
}

/// Exact port of `SanitizeConfigJSON` in `v2/config/sanitize.go`:
/// 2-space indent, unescaped `<redacted>`, trailing `\n`, returns `None` on invalid JSON.
pub fn sanitize_config_json(content: &[u8]) -> Option<Vec<u8>> {
    let mut root: Value = serde_json::from_slice(content).ok()?;
    sanitize_config_value(&mut root);
    let mut out = serde_json::to_vec_pretty(&root).ok()?;
    out.push(b'\n');
    Some(out)
}

struct ReportScrubbers {
    rules: Vec<(Regex, &'static str)>,
    ipv6_candidate: Regex,
    domain_candidate: Regex,
}

fn scrubbers() -> &'static ReportScrubbers {
    static SCRUBBERS: OnceLock<ReportScrubbers> = OnceLock::new();
    SCRUBBERS.get_or_init(|| ReportScrubbers {
        rules: vec![
            (
                Regex::new(r#"(?i)\b(?:vless|vmess|trojan|ss|ssr|socks5?|hysteria2?|hy2|tuic|juicity|sq|shadowquic|wireguard|wg|awg|warp|mieru|naive|anytls|shadowtls|sdns|ssh|sudoku)://[^\s"'<>]+"#).unwrap(),
                "<link>",
            ),
            (
                Regex::new(r#"(?i)\b(https?|wss?)://([^/\s"'<>?#]+)[^\s"'<>]*"#).unwrap(),
                "$1://<host>",
            ),
            (
                Regex::new(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b").unwrap(),
                "<uuid>",
            ),
            (
                Regex::new(r"(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b").unwrap(),
                "<email>",
            ),
            (
                Regex::new(r#"(?i)\b(password|passwd|token|auth[_-]?token|secret|private[_-]?key|preshared[_-]?key|psk|key|cookie|license|uuid)(["']?\s*[:=]\s*["']?)[^\s"',;&]+"#).unwrap(),
                "$1$2<redacted>",
            ),
            (
                Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap(),
                "<ipv4>",
            ),
            (
                Regex::new(r"(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b").unwrap(),
                "<mac>",
            ),
        ],
        ipv6_candidate: Regex::new(r"(?i)[0-9a-f:]*:[0-9a-f:]*:[0-9a-f:]*(?:%[0-9a-z._-]+)?").unwrap(),
        domain_candidate: Regex::new(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24})\b\.?").unwrap(),
    })
}

fn is_word_byte(b: u8) -> bool {
    b == b'_' || b.is_ascii_alphanumeric()
}

fn trim_single_colons(mut s: &str) -> &str {
    if s.starts_with(':') && !s.starts_with("::") {
        s = &s[1..];
    }
    if s.ends_with(':') && !s.ends_with("::") {
        s = &s[..s.len() - 1];
    }
    s
}

fn is_valid_ipv6_with_optional_zone(s: &str) -> bool {
    let addr_part = match s.split_once('%') {
        Some((addr, zone)) => {
            if zone.is_empty() {
                return false;
            }
            addr
        }
        None => s,
    };
    addr_part.parse::<Ipv6Addr>().is_ok()
}

fn scrub_ipv6(text: &str) -> String {
    let re = &scrubbers().ipv6_candidate;
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    for m in re.find_iter(text) {
        let (start, end) = (m.start(), m.end());
        if (start > 0 && is_word_byte(bytes[start - 1]))
            || (end < bytes.len() && is_word_byte(bytes[end]))
        {
            continue;
        }
        let candidate = &text[start..end];
        for trimmed in [candidate, trim_single_colons(candidate)] {
            if is_valid_ipv6_with_optional_zone(trimmed) {
                out.push_str(&text[last..start]);
                out.push_str(&candidate.replacen(trimmed, "<ipv6>", 1));
                last = end;
                break;
            }
        }
    }
    out.push_str(&text[last..]);
    out
}

fn is_generic_tld(tld: &str) -> bool {
    matches!(
        tld,
        "ir" | "com"
            | "net"
            | "org"
            | "info"
            | "biz"
            | "edu"
            | "gov"
            | "mil"
            | "int"
            | "xyz"
            | "top"
            | "online"
            | "site"
            | "cloud"
            | "club"
            | "shop"
            | "store"
            | "tech"
            | "space"
            | "website"
            | "icu"
            | "vip"
            | "pro"
            | "live"
            | "link"
            | "click"
            | "fun"
            | "life"
            | "world"
            | "today"
            | "news"
            | "blog"
            | "host"
            | "network"
            | "digital"
            | "media"
            | "work"
            | "cyou"
            | "buzz"
            | "sbs"
            | "lol"
            | "monster"
            | "rest"
            | "best"
            | "asia"
            | "mobi"
            | "name"
            | "email"
            | "lat"
            | "uno"
            | "run"
            | "hair"
            | "beauty"
            | "quest"
            | "skin"
    )
}

fn is_file_extension_tld(tld: &str) -> bool {
    matches!(
        tld,
        "so" | "sh"
            | "py"
            | "rs"
            | "md"
            | "pl"
            | "cc"
            | "mm"
            | "js"
            | "ts"
            | "go"
            | "kt"
            | "gz"
            | "xz"
            | "db"
            | "rb"
            | "cs"
            | "hh"
    )
}

fn scrub_domains(text: &str) -> String {
    let re = &scrubbers().domain_candidate;
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    for caps in re.captures_iter(text) {
        let m = caps.get(0).unwrap();
        let tld_match = caps.get(1).unwrap();
        let (start, end) = (m.start(), m.end());
        let tld_raw = tld_match.as_str();
        let tld = tld_raw.to_ascii_lowercase();
        if !is_generic_tld(&tld) && (tld.len() != 2 || is_file_extension_tld(&tld)) {
            continue;
        }
        if (start > 0 && matches!(bytes[start - 1], b'/' | b'\\' | b'<' | b'@'))
            || (end < bytes.len() && bytes[end] == b'/')
        {
            continue;
        }
        out.push_str(&text[last..start]);
        out.push_str("<domain>.");
        out.push_str(tld_raw);
        if bytes[end - 1] == b'.' {
            out.push('.');
        }
        last = end;
    }
    out.push_str(&text[last..]);
    out
}

/// Exact port of `sanitizeReportText` in `libbox/h_report_sanitize.go`.
pub fn sanitize_report_text(content: &[u8]) -> Vec<u8> {
    let mut text = String::from_utf8_lossy(content).into_owned();
    for (re, rep) in &scrubbers().rules {
        text = re.replace_all(&text, *rep).into_owned();
    }
    let text = scrub_ipv6(&text);
    let text = scrub_domains(&text);
    text.into_bytes()
}

pub fn sensitive_report_file(name: &str) -> bool {
    name == "configuration.json" || name.ends_with(".connections.json")
}

pub fn text_report_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".log") || lower.ends_with(".txt") || lower.ends_with(".json")
}
