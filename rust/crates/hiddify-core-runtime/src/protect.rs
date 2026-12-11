//! Config encryption (`v2/confenc`) and text disguising (`v2/encodify`) runtime handlers
//! (`30add5ff` + `1a01c1f1` + `4d368273` parity).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use serde_json::{Map, Value};
use sing_box_common::secret;

use crate::proto::hcore::{
    ConfigEncryptRequest, ConfigEncryptResponse, ConfigInspectRequest, ConfigInspectResponse,
    EncodifyDecodeRequest, EncodifyDecodeResponse, EncodifyEncodeRequest, EncodifyEncodeResponse,
    EncodifyStatus, Protection,
};

const FIELD_ENC_PREFIX: &str = "enc:";
const HEADER_FIELD_KEY: &str = "_hiddify_enc_header";

const ZWC_ZERO: char = '\u{200B}';
const ZWC_ONE: char = '\u{200C}';
const ZWC_SEP: char = '\u{200D}';
const ZWC_MARK: &str = "\u{2060}\u{200B}\u{2060}";

const FA_ALPHABET: &[char] = &[
    'ا', 'ب', 'پ', 'ت', 'ث', 'ج', 'چ', 'ح', 'خ', 'د', 'ذ', 'ر', 'ز', 'ژ', 'س', 'ش', 'ص', 'ض', 'ط',
    'ظ', 'ع', 'غ', 'ف', 'ق', 'ک', 'گ', 'ل', 'م', 'ن', 'و', 'ه', 'ی', 'آ', 'أ', 'إ', 'ة', 'ي', 'ك',
    '۰', '۱', '۲', '۳', '۴', '۵', '۶', '۷', '۸', '۹', 'ئ', 'ؤ', 'ء', 'ـ', 'ً', 'ٌ', 'ٍ', 'َ', 'ُ',
    'ِ', 'ّ', 'ْ', 'ٰ', '،', '؛', '؟',
];
const EN_ALPHABET: &[char] = &[
    'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's',
    't', 'u', 'v', 'w', 'x', 'y', 'z', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L',
    'M', 'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', '0', '1', '2', '3', '4',
    '5', '6', '7', '8', '9', '-', '_',
];

fn looks_like_subscription_link(bytes: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    let trimmed = s.trim();
    !trimmed.contains('\n')
        && (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
}

fn encrypt_json_value(val: &mut Value, key: &[u8; 32], in_sensitive: bool) -> Result<(), String> {
    match val {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if k == HEADER_FIELD_KEY {
                    continue;
                }
                let child_sensitive = in_sensitive || secret::is_sensitive_field(k);
                if child_sensitive {
                    match v {
                        Value::String(s) if !s.starts_with(FIELD_ENC_PREFIX) && !s.is_empty() => {
                            let sealed = secret::seal_random(key, s.as_bytes())
                                .map_err(|e| e.to_string())?;
                            *s = format!("{FIELD_ENC_PREFIX}{}", secret::encode_b64(&sealed));
                        }
                        Value::Array(_) | Value::Object(_) => {
                            encrypt_json_value(v, key, true)?;
                        }
                        _ => {}
                    }
                } else {
                    encrypt_json_value(v, key, false)?;
                }
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                if in_sensitive {
                    if let Value::String(s) = item {
                        if !s.starts_with(FIELD_ENC_PREFIX) && !s.is_empty() {
                            let sealed = secret::seal_random(key, s.as_bytes())
                                .map_err(|e| e.to_string())?;
                            *s = format!("{FIELD_ENC_PREFIX}{}", secret::encode_b64(&sealed));
                            continue;
                        }
                    }
                }
                encrypt_json_value(item, key, in_sensitive)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn decrypt_json_value(val: &mut Value, key: &[u8; 32]) -> Result<(), String> {
    match val {
        Value::String(s) => {
            if let Some(rest) = s.strip_prefix(FIELD_ENC_PREFIX) {
                let raw = secret::decode_b64(rest).map_err(|e| e.to_string())?;
                let plain = secret::open_random(key, &raw).map_err(|e| e.to_string())?;
                *s = String::from_utf8(plain).map_err(|e| e.to_string())?;
            }
        }
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                decrypt_json_value(v, key)?;
            }
        }
        Value::Array(arr) => {
            for v in arr.iter_mut() {
                decrypt_json_value(v, key)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn extract_fields_header(bytes: &[u8]) -> Option<String> {
    let val: Value = serde_json::from_slice(bytes).ok()?;
    val.get(HEADER_FIELD_KEY)
        .or_else(|| val.get("_enc"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

pub fn handle_config_encrypt(req: &ConfigEncryptRequest) -> ConfigEncryptResponse {
    let mode = req.mode.trim().to_ascii_lowercase();
    let res = match mode.as_str() {
        "full" | "" => secret::seal(&req.public_key, &req.password, &req.content)
            .map_err(|e| e.to_string()),
        "open" | "envelope" => secret::seal_envelope(&req.public_key, &req.password, &req.content)
            .map_err(|e| e.to_string()),
        "fields" => (|| -> Result<String, String> {
            let mut val: Value = serde_json::from_slice(&req.content)
                .map_err(|e| format!("fields mode requires JSON config: {e}"))?;
            let k = secret::new_key(&req.public_key, &req.password).map_err(|e| e.to_string())?;
            encrypt_json_value(&mut val, &k.content, false)?;
            if let Some(obj) = val.as_object_mut() {
                obj.insert(HEADER_FIELD_KEY.to_string(), Value::String(k.header));
            }
            serde_json::to_string_pretty(&val).map_err(|e| e.to_string())
        })(),
        other => Err(format!("unknown config encrypt mode: {other}")),
    };
    match res {
        Ok(content) => ConfigEncryptResponse {
            content,
            error: String::new(),
        },
        Err(error) => ConfigEncryptResponse {
            content: String::new(),
            error,
        },
    }
}

pub fn handle_config_inspect(req: &ConfigInspectRequest) -> ConfigInspectResponse {
    let can_open = secret::can_open();
    let pub_key = secret::public_key();
    let text = std::str::from_utf8(&req.content).unwrap_or("").trim();

    if secret::is_sealed(text) {
        let (rest, _) = secret::cut_prefix(text);
        let has_pw = secret::has_password(rest);
        let is_link = secret::open(text, "")
            .map(|plain| looks_like_subscription_link(&plain))
            .unwrap_or(false);
        return ConfigInspectResponse {
            protection: Protection::Full as i32,
            has_password: has_pw,
            can_open,
            is_link,
            public_key: pub_key,
            error: String::new(),
        };
    }

    if let Some(hdr) = extract_fields_header(&req.content) {
        return ConfigInspectResponse {
            protection: Protection::Fields as i32,
            has_password: secret::has_password(&hdr),
            can_open,
            is_link: false,
            public_key: pub_key,
            error: String::new(),
        };
    }

    ConfigInspectResponse {
        protection: Protection::None as i32,
        has_password: false,
        can_open,
        is_link: looks_like_subscription_link(&req.content),
        public_key: pub_key,
        error: String::new(),
    }
}

/// Opens an encrypted (`henc://` or field-encrypted) config in memory (`4d368273` parity).
/// Returns `(plaintext_bytes, protection, has_password)`.
pub fn open_protected_config(
    raw: &[u8],
    password: &str,
    unlock: bool,
) -> Result<(Vec<u8>, Protection, bool), (String, bool)> {
    let text = std::str::from_utf8(raw).unwrap_or("").trim();
    if secret::is_sealed(text) {
        let (rest, _) = secret::cut_prefix(text);
        let has_pw = secret::has_password(rest);
        let pw = if unlock { password } else { "" };
        if unlock && password.is_empty() {
            return Err(("password required to unlock encrypted config".into(), true));
        }
        match secret::open(text, pw) {
            Ok(plain) => Ok((plain, Protection::Full, has_pw)),
            Err(secret::SecretError::WrongPassword) => {
                Err((secret::SecretError::WrongPassword.to_string(), true))
            }
            Err(e) => Err((e.to_string(), false)),
        }
    } else if let Some(hdr) = extract_fields_header(raw) {
        let has_pw = secret::has_password(&hdr);
        let pw = if unlock { password } else { "" };
        if unlock && password.is_empty() {
            return Err(("password required to unlock encrypted config".into(), true));
        }
        let key = secret::open_header(&hdr, pw).map_err(|e| {
            let need_pw = matches!(e, secret::SecretError::WrongPassword);
            (e.to_string(), need_pw)
        })?;
        let mut val: Value = serde_json::from_slice(raw)
            .map_err(|e| (format!("invalid JSON in field-encrypted config: {e}"), false))?;
        decrypt_json_value(&mut val, &key).map_err(|e| (e, false))?;
        if let Some(obj) = val.as_object_mut() {
            obj.remove(HEADER_FIELD_KEY);
            obj.remove("_enc");
        }
        let plain = serde_json::to_vec(&val).map_err(|e| (e.to_string(), false))?;
        Ok((plain, Protection::Fields, has_pw))
    } else {
        Ok((raw.to_vec(), Protection::None, false))
    }
}

// ============================================================================
// Encodify light framing (`v2/encodify` `30add5ff` parity)
// ============================================================================

const ENCODIFY_MAGIC: &[u8; 4] = b"HEF2";

fn xor_mask(data: &[u8], secret_str: &str) -> Vec<u8> {
    if secret_str.is_empty() {
        return data.to_vec();
    }
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(secret_str.as_bytes());
    data.iter()
        .enumerate()
        .map(|(i, b)| b ^ digest[i % digest.len()])
        .collect()
}

fn build_encodify_frame(content: &[u8], secret_str: &str) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let locked = !secret_str.is_empty();
    let body = xor_mask(content, secret_str);
    let mut tag_h = Sha256::new();
    tag_h.update(ENCODIFY_MAGIC);
    tag_h.update([u8::from(locked)]);
    tag_h.update(secret_str.as_bytes());
    tag_h.update(content);
    let digest = tag_h.finalize();

    let mut frame = Vec::with_capacity(4 + 1 + 4 + body.len());
    frame.extend_from_slice(ENCODIFY_MAGIC);
    frame.push(u8::from(locked));
    frame.extend_from_slice(&digest[..4]);
    frame.extend_from_slice(&body);
    frame
}

enum FrameDecodeResult {
    NotFrame,
    NeedPassword,
    Ok(Vec<u8>, bool),
}

fn parse_encodify_frame(frame: &[u8], secrets: &[String]) -> FrameDecodeResult {
    use sha2::{Digest, Sha256};
    if frame.len() < 9 || &frame[..4] != ENCODIFY_MAGIC {
        return FrameDecodeResult::NotFrame;
    }
    let locked = frame[4] != 0;
    let tag = &frame[5..9];
    let body = &frame[9..];

    let check = |sec: &str| -> Option<Vec<u8>> {
        let plain = xor_mask(body, sec);
        let mut h = Sha256::new();
        h.update(ENCODIFY_MAGIC);
        h.update([u8::from(locked)]);
        h.update(sec.as_bytes());
        h.update(&plain);
        if &h.finalize()[..4] == tag {
            Some(plain)
        } else {
            None
        }
    };

    if !locked {
        return match check("") {
            Some(p) => FrameDecodeResult::Ok(p, false),
            None => FrameDecodeResult::NotFrame,
        };
    }
    for s in secrets {
        if !s.is_empty() {
            if let Some(p) = check(s) {
                return FrameDecodeResult::Ok(p, true);
            }
        }
    }
    FrameDecodeResult::NeedPassword
}

fn encode_zwc(frame: &[u8], carrier: &str) -> String {
    let mut bits = String::with_capacity(frame.len() * 8 + 8);
    bits.push_str(ZWC_MARK);
    for &b in frame {
        for shift in (0..8).rev() {
            bits.push(if ((b >> shift) & 1) != 0 {
                ZWC_ONE
            } else {
                ZWC_ZERO
            });
        }
    }
    bits.push(ZWC_SEP);
    let cover = if carrier.trim().is_empty() {
        "Hello."
    } else {
        carrier.trim()
    };
    format!("{cover}{bits}")
}

fn decode_zwc(text: &str) -> Option<Vec<u8>> {
    let start = text.find(ZWC_MARK)?;
    let rest = &text[start + ZWC_MARK.len()..];
    let end = rest.find(ZWC_SEP).unwrap_or(rest.len());
    let mut out = Vec::new();
    let mut cur = 0u8;
    let mut count = 0u8;
    for ch in rest[..end].chars() {
        let bit = match ch {
            ZWC_ZERO => 0u8,
            ZWC_ONE => 1u8,
            _ => continue,
        };
        cur = (cur << 1) | bit;
        count += 1;
        if count == 8 {
            out.push(cur);
            cur = 0;
            count = 0;
        }
    }
    if out.len() >= 9 { Some(out) } else { None }
}

pub fn handle_encodify_encode(req: &EncodifyEncodeRequest) -> EncodifyEncodeResponse {
    let method = if req.method.trim().is_empty() {
        "letters"
    } else {
        req.method.trim()
    };
    let lang = if req.lang.trim().is_empty() {
        "fa"
    } else {
        req.lang.trim()
    };
    let frame = build_encodify_frame(&req.content, &req.secret);
    let text = match method {
        "zwc" => encode_zwc(&frame, &req.carrier),
        "mini" | "sentence" | "compact" | "stealth" => {
            let b64 = B64_URL.encode(&frame);
            let prefix = match (method, lang) {
                ("mini", "fa") => "کد پیگیری: ",
                ("mini", "zh") => "参考编号: ",
                ("mini", "ru") => "Код: ",
                ("mini", _) => "Ref: ",
                (_, "fa") => "متن پیام: ",
                (_, "zh") => "消息内容: ",
                (_, "ru") => "Текст: ",
                _ => "Note: ",
            };
            format!("{prefix}{b64}")
        }
        _ => {
            // "letters": map base64url indices into language alphabet
            let b64 = B64_URL.encode(&frame);
            if lang == "fa" {
                b64.chars()
                    .map(|c| {
                        EN_ALPHABET
                            .iter()
                            .position(|&x| x == c)
                            .and_then(|i| FA_ALPHABET.get(i).copied())
                            .unwrap_or(c)
                    })
                    .collect()
            } else {
                b64
            }
        }
    };
    EncodifyEncodeResponse {
        text,
        error: String::new(),
    }
}

pub fn handle_encodify_decode(req: &EncodifyDecodeRequest) -> EncodifyDecodeResponse {
    let trimmed = req.text.trim();

    // 1. Check envelope first (`4d368273`: EncodifyDecode opens envelopes too)
    if secret::is_envelope(trimmed) {
        let needs_pw = secret::envelope_needs_password(trimmed);
        if !needs_pw {
            if let Ok(plain) = secret::open_envelope(trimmed, "") {
                return EncodifyDecodeResponse {
                    status: EncodifyStatus::EncodifyDecoded as i32,
                    content: plain,
                    method: "envelope".to_string(),
                    lang: String::new(),
                    locked: false,
                };
            }
        }
        for sec in &req.secrets {
            if let Ok(plain) = secret::open_envelope(trimmed, sec) {
                return EncodifyDecodeResponse {
                    status: EncodifyStatus::EncodifyDecoded as i32,
                    content: plain,
                    method: "envelope".to_string(),
                    lang: String::new(),
                    locked: needs_pw,
                };
            }
        }
        if needs_pw {
            return EncodifyDecodeResponse {
                status: EncodifyStatus::EncodifyNeedPassword as i32,
                content: Vec::new(),
                method: "envelope".to_string(),
                lang: String::new(),
                locked: true,
            };
        }
    }

    // 2. ZWC carrier
    if let Some(frame) = decode_zwc(&req.text) {
        return match parse_encodify_frame(&frame, &req.secrets) {
            FrameDecodeResult::Ok(content, locked) => EncodifyDecodeResponse {
                status: EncodifyStatus::EncodifyDecoded as i32,
                content,
                method: "zwc".to_string(),
                lang: "en".to_string(),
                locked,
            },
            FrameDecodeResult::NeedPassword => EncodifyDecodeResponse {
                status: EncodifyStatus::EncodifyNeedPassword as i32,
                content: Vec::new(),
                method: "zwc".to_string(),
                lang: "en".to_string(),
                locked: true,
            },
            FrameDecodeResult::NotFrame => EncodifyDecodeResponse {
                status: EncodifyStatus::EncodifyNotEncoded as i32,
                ..Default::default()
            },
        };
    }

    // 3. Extract candidate base64url token or Persian letters token
    let mut candidates: Vec<(String, &'static str, &'static str)> = Vec::new();
    for token in trimmed.split_whitespace() {
        let clean = token.trim_matches(|c: char| !c.is_alphanumeric() && c != '-' && c != '_');
        if clean.len() >= 12 {
            candidates.push((clean.to_string(), "mini", "en"));
        }
    }
    // Persian letters reverse mapping
    let fa_mapped: String = trimmed
        .chars()
        .filter_map(|c| {
            FA_ALPHABET
                .iter()
                .position(|&x| x == c)
                .and_then(|i| EN_ALPHABET.get(i).copied())
        })
        .collect();
    if fa_mapped.len() >= 12 {
        candidates.push((fa_mapped, "letters", "fa"));
    }

    for (cand, method, lang) in candidates {
        if let Ok(frame) = B64_URL.decode(cand.as_bytes()) {
            match parse_encodify_frame(&frame, &req.secrets) {
                FrameDecodeResult::Ok(content, locked) => {
                    return EncodifyDecodeResponse {
                        status: EncodifyStatus::EncodifyDecoded as i32,
                        content,
                        method: method.to_string(),
                        lang: lang.to_string(),
                        locked,
                    };
                }
                FrameDecodeResult::NeedPassword => {
                    return EncodifyDecodeResponse {
                        status: EncodifyStatus::EncodifyNeedPassword as i32,
                        content: Vec::new(),
                        method: method.to_string(),
                        lang: lang.to_string(),
                        locked: true,
                    };
                }
                FrameDecodeResult::NotFrame => {}
            }
        }
    }

    EncodifyDecodeResponse {
        status: EncodifyStatus::EncodifyNotEncoded as i32,
        ..Default::default()
    }
}

#[allow(dead_code)]
fn _touch_map_type(_: &Map<String, Value>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodify_roundtrip_letters_mini_zwc_and_password() {
        let payload = b"vless://uuid@example.com:443?security=tls#demo";
        for (method, lang, carrier, secret) in [
            ("letters", "fa", "", ""),
            ("mini", "en", "", "s3cr3t"),
            ("zwc", "en", "Hello world", "pw123"),
        ] {
            let enc = handle_encodify_encode(&EncodifyEncodeRequest {
                content: payload.to_vec(),
                method: method.to_string(),
                lang: lang.to_string(),
                carrier: carrier.to_string(),
                secret: secret.to_string(),
            });
            assert!(enc.error.is_empty(), "encode error for {method}: {}", enc.error);
            assert!(!enc.text.is_empty());

            if !secret.is_empty() {
                let locked = handle_encodify_decode(&EncodifyDecodeRequest {
                    text: enc.text.clone(),
                    secrets: vec![],
                });
                assert_eq!(locked.status, EncodifyStatus::EncodifyNeedPassword as i32);
                assert!(locked.locked);
            }

            let dec = handle_encodify_decode(&EncodifyDecodeRequest {
                text: enc.text,
                secrets: if secret.is_empty() {
                    vec![]
                } else {
                    vec![secret.to_string()]
                },
            });
            assert_eq!(dec.status, EncodifyStatus::EncodifyDecoded as i32);
            assert_eq!(dec.content, payload);
        }
    }

    #[test]
    fn config_encrypt_envelope_roundtrip() {
        let (priv_k, pub_k) = secret::generate_key_pair();
        let old = secret::set_app_key_pair(&priv_k, &pub_k);
        let payload = br#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#;
        let enc = handle_config_encrypt(&ConfigEncryptRequest {
            content: payload.to_vec(),
            mode: "open".to_string(),
            public_key: pub_k,
            password: "mypassword".to_string(),
        });
        assert!(enc.error.is_empty(), "envelope encrypt failed: {}", enc.error);
        let dec = handle_encodify_decode(&EncodifyDecodeRequest {
            text: enc.content,
            secrets: vec!["mypassword".to_string()],
        });
        secret::set_app_key_pair(old.0, old.1);
        assert_eq!(dec.status, EncodifyStatus::EncodifyDecoded as i32);
        assert_eq!(dec.content, payload);
    }
}
