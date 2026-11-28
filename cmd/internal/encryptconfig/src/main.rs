//! Zero-external-dependency build-time Psiphon config encryptor for `hiddify-core` (`Makefile`).
//!
//! Wire-identical port of `cmd/internal/encryptconfig/main.go` + `sing-box/hiddify/secret/secret.go`:
//! - Reads `HIDDIFY_SECRET_KEY` (Base64-encoded 32-byte AES-256 key) and `PSIPHON_CONFIG` (JSON or Base64 JSON).
//! - Validates strict RFC 8259 JSON syntax.
//! - Seals `"henc:" || plaintext` with FIPS 197 AES-256 + NIST SP 800-38D GCM (12-byte OS CSPRNG nonce,
//!   16-byte authentication tag) and writes `base64(nonce || ciphertext || tag)` to stdout.

use std::env;
use std::io::{self, Write};
use std::process;

const MARKER: &[u8] = b"henc:";

fn main() {
    let key = env::var("HIDDIFY_SECRET_KEY").unwrap_or_default();
    let config = env::var("PSIPHON_CONFIG").unwrap_or_default();
    match encrypt_config(&key, &config) {
        Ok(out) => {
            let _ = io::stdout().write_all(out.as_bytes());
            let _ = io::stdout().flush();
        }
        Err(err) => {
            eprintln!("encryptconfig: {err}");
            process::exit(1);
        }
    }
}

fn encrypt_config(encoded_key: &str, config: &str) -> Result<String, String> {
    let trimmed = config.trim().as_bytes();
    let plaintext = if is_valid_json(trimmed) {
        trimmed.to_vec()
    } else {
        let decoded = base64_decode(trimmed)
            .map_err(|e| format!("PSIPHON_CONFIG is neither JSON nor base64: {e}"))?;
        if !is_valid_json(&decoded) {
            return Err("PSIPHON_CONFIG is not a valid JSON config".to_string());
        }
        decoded
    };

    let mut nonce = [0u8; 12];
    fill_os_random(&mut nonce)?;
    encrypt_with_nonce(encoded_key, &plaintext, &nonce)
}

fn encrypt_with_nonce(
    encoded_key: &str,
    plaintext: &[u8],
    nonce: &[u8; 12],
) -> Result<String, String> {
    let key_vec = base64_decode(encoded_key.trim().as_bytes())
        .map_err(|e| format!("decode key: {e}"))?;
    if key_vec.len() != 32 {
        return Err(format!(
            "key must be 32 bytes (AES-256), got {}",
            key_vec.len()
        ));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&key_vec);

    let mut msg = Vec::with_capacity(MARKER.len() + plaintext.len());
    msg.extend_from_slice(MARKER);
    msg.extend_from_slice(plaintext);

    let sealed = aes256_gcm_seal(&key, nonce, &msg);
    Ok(base64_encode(&sealed))
}

#[cfg(test)]
fn try_decrypt(encoded_key: &str, encoded_val: &str) -> Option<Vec<u8>> {
    if encoded_key.trim().is_empty() {
        return None;
    }
    let key_vec = base64_decode(encoded_key.trim().as_bytes()).ok()?;
    if key_vec.len() != 32 {
        return None;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&key_vec);
    let sealed = base64_decode(encoded_val.trim().as_bytes()).ok()?;
    if sealed.len() < 12 + 16 {
        return None;
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&sealed[..12]);
    let opened = aes256_gcm_open(&key, &nonce, &sealed[12..])?;
    opened.strip_prefix(MARKER).map(|b| b.to_vec())
}

// ============================================================================
// OS CSPRNG (`/dev/urandom` on Unix, `BCryptGenRandom` on Windows)
// ============================================================================

#[cfg(unix)]
fn fill_os_random(buf: &mut [u8]) -> Result<(), String> {
    use std::fs::File;
    use std::io::Read;
    let mut f = File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom: {e}"))?;
    f.read_exact(buf)
        .map_err(|e| format!("read /dev/urandom: {e}"))
}

#[cfg(target_os = "windows")]
fn fill_os_random(buf: &mut [u8]) -> Result<(), String> {
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut core::ffi::c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    let status = unsafe {
        BCryptGenRandom(
            core::ptr::null_mut(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(format!("BCryptGenRandom failed: 0x{status:08x}"))
    }
}

// ============================================================================
// FIPS 197 AES-256 + NIST SP 800-38D AES-256-GCM
// ============================================================================

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const RCON: [u8; 7] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];

fn aes256_expand_key(key: &[u8; 32]) -> [[u8; 16]; 15] {
    let mut w = [[0u8; 4]; 60];
    for i in 0..8 {
        w[i] = [key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]];
    }
    for i in 8..60 {
        let mut temp = w[i - 1];
        if i % 8 == 0 {
            temp = [
                SBOX[temp[1] as usize] ^ RCON[i / 8 - 1],
                SBOX[temp[2] as usize],
                SBOX[temp[3] as usize],
                SBOX[temp[0] as usize],
            ];
        } else if i % 8 == 4 {
            temp = [
                SBOX[temp[0] as usize],
                SBOX[temp[1] as usize],
                SBOX[temp[2] as usize],
                SBOX[temp[3] as usize],
            ];
        }
        let prev = w[i - 8];
        w[i] = [
            prev[0] ^ temp[0],
            prev[1] ^ temp[1],
            prev[2] ^ temp[2],
            prev[3] ^ temp[3],
        ];
    }
    let mut rk = [[0u8; 16]; 15];
    for r in 0..15 {
        for c in 0..4 {
            rk[r][4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
        }
    }
    rk
}

#[inline]
fn xtime(x: u8) -> u8 {
    (x << 1) ^ (((x >> 7) & 1).wrapping_neg() & 0x1b)
}

fn aes256_encrypt_block(rk: &[[u8; 16]; 15], block: &[u8; 16]) -> [u8; 16] {
    let mut s = *block;
    for i in 0..16 {
        s[i] ^= rk[0][i];
    }
    for round in 1..14 {
        for b in &mut s {
            *b = SBOX[*b as usize];
        }
        // ShiftRows
        s = [
            s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3], s[8], s[13], s[2], s[7], s[12],
            s[1], s[6], s[11],
        ];
        // MixColumns
        for c in 0..4 {
            let i = 4 * c;
            let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
            let t = a0 ^ a1 ^ a2 ^ a3;
            s[i] = a0 ^ t ^ xtime(a0 ^ a1);
            s[i + 1] = a1 ^ t ^ xtime(a1 ^ a2);
            s[i + 2] = a2 ^ t ^ xtime(a2 ^ a3);
            s[i + 3] = a3 ^ t ^ xtime(a3 ^ a0);
        }
        for i in 0..16 {
            s[i] ^= rk[round][i];
        }
    }
    for b in &mut s {
        *b = SBOX[*b as usize];
    }
    s = [
        s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3], s[8], s[13], s[2], s[7], s[12], s[1],
        s[6], s[11],
    ];
    for i in 0..16 {
        s[i] ^= rk[14][i];
    }
    s
}

/// GHASH multiplication in $GF(2^{128})$ with polynomial $x^{128} + x^7 + x^2 + x + 1$.
fn ghash_mul(x: u128, h: u128) -> u128 {
    let mut z: u128 = 0;
    let mut v: u128 = h;
    for i in 0..128 {
        let bit = (x >> (127 - i)) & 1;
        let mask = bit.wrapping_neg();
        z ^= v & mask;
        let lsb = v & 1;
        v = (v >> 1) ^ ((lsb.wrapping_neg()) & (0xe1u128 << 120));
    }
    z
}

fn ghash(h: u128, ciphertext: &[u8]) -> [u8; 16] {
    let mut y: u128 = 0;
    let mut offset = 0usize;
    while offset < ciphertext.len() {
        let mut block = [0u8; 16];
        let take = (ciphertext.len() - offset).min(16);
        block[..take].copy_from_slice(&ciphertext[offset..offset + take]);
        y = ghash_mul(y ^ u128::from_be_bytes(block), h);
        offset += take;
    }
    // len(AAD) = 0 bits, len(C) in bits (big-endian u64 || u64)
    let mut len_block = [0u8; 16];
    let bit_len = (ciphertext.len() as u64) * 8;
    len_block[8..].copy_from_slice(&bit_len.to_be_bytes());
    y = ghash_mul(y ^ u128::from_be_bytes(len_block), h);
    y.to_be_bytes()
}

fn aes256_gctr(rk: &[[u8; 16]; 15], nonce: &[u8; 12], start_ctr: u32, input: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; input.len()];
    let mut ctr = start_ctr;
    let mut offset = 0usize;
    while offset < input.len() {
        let mut cb = [0u8; 16];
        cb[..12].copy_from_slice(nonce);
        cb[12..].copy_from_slice(&ctr.to_be_bytes());
        let ks = aes256_encrypt_block(rk, &cb);
        let take = (input.len() - offset).min(16);
        for i in 0..take {
            out[offset + i] = input[offset + i] ^ ks[i];
        }
        ctr = ctr.wrapping_add(1);
        offset += take;
    }
    out
}

fn aes256_gcm_seal(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> Vec<u8> {
    let rk = aes256_expand_key(key);
    let h = u128::from_be_bytes(aes256_encrypt_block(&rk, &[0u8; 16]));
    let ciphertext = aes256_gctr(&rk, nonce, 2, plaintext);
    let s = ghash(h, &ciphertext);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let ej0 = aes256_encrypt_block(&rk, &j0);
    let mut sealed = Vec::with_capacity(12 + ciphertext.len() + 16);
    sealed.extend_from_slice(nonce);
    sealed.extend_from_slice(&ciphertext);
    for i in 0..16 {
        sealed.push(s[i] ^ ej0[i]);
    }
    sealed
}

#[cfg(test)]
fn aes256_gcm_open(key: &[u8; 32], nonce: &[u8; 12], ct_and_tag: &[u8]) -> Option<Vec<u8>> {
    if ct_and_tag.len() < 16 {
        return None;
    }
    let (ciphertext, tag) = ct_and_tag.split_at(ct_and_tag.len() - 16);
    let rk = aes256_expand_key(key);
    let h = u128::from_be_bytes(aes256_encrypt_block(&rk, &[0u8; 16]));
    let s = ghash(h, ciphertext);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let ej0 = aes256_encrypt_block(&rk, &j0);
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= (s[i] ^ ej0[i]) ^ tag[i];
    }
    if diff != 0 {
        return None;
    }
    Some(aes256_gctr(&rk, nonce, 2, ciphertext))
}

// ============================================================================
// Standard Base64 (RFC 4648)
// ============================================================================

const B64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ALPHABET[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn base64_decode(input: &[u8]) -> Result<Vec<u8>, &'static str> {
    let filtered: Vec<u8> = input
        .iter()
        .copied()
        .filter(|&b| b != b'\r' && b != b'\n')
        .collect();
    if filtered.is_empty() {
        return Ok(Vec::new());
    }
    if filtered.len() % 4 != 0 {
        return Err("illegal base64 data");
    }
    let mut out = Vec::with_capacity(filtered.len() / 4 * 3);
    for (idx, chunk) in filtered.chunks_exact(4).enumerate() {
        let last = idx + 1 == filtered.len() / 4;
        let pad = if chunk[3] == b'=' {
            if !last {
                return Err("illegal base64 padding");
            }
            if chunk[2] == b'=' { 2 } else { 1 }
        } else {
            if chunk[2] == b'=' {
                return Err("illegal base64 padding");
            }
            0
        };
        let v0 = b64_val(chunk[0]).ok_or("illegal base64 byte")? as u32;
        let v1 = b64_val(chunk[1]).ok_or("illegal base64 byte")? as u32;
        let v2 = if pad >= 2 {
            0
        } else {
            b64_val(chunk[2]).ok_or("illegal base64 byte")? as u32
        };
        let v3 = if pad >= 1 {
            0
        } else {
            b64_val(chunk[3]).ok_or("illegal base64 byte")? as u32
        };
        let n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((n >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if pad < 1 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

// ============================================================================
// RFC 8259 Strict JSON Validator (`encoding/json.Valid` parity)
// ============================================================================

fn is_valid_json(input: &[u8]) -> bool {
    if std::str::from_utf8(input).is_err() {
        return false;
    }
    let mut p = JsonValidator {
        b: input,
        pos: 0,
        depth: 0,
    };
    p.skip_ws();
    if !p.parse_value() {
        return false;
    }
    p.skip_ws();
    p.pos == p.b.len()
}

struct JsonValidator<'a> {
    b: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonValidator<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.b.len()
            && matches!(self.b[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self) -> bool {
        if self.pos >= self.b.len() || self.depth > 1000 {
            return false;
        }
        match self.b[self.pos] {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string(),
            b't' => self.consume_literal(b"true"),
            b'f' => self.consume_literal(b"false"),
            b'n' => self.consume_literal(b"null"),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => false,
        }
    }

    fn consume_literal(&mut self, lit: &[u8]) -> bool {
        if self.b[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            true
        } else {
            false
        }
    }

    fn parse_string(&mut self) -> bool {
        if self.pos >= self.b.len() || self.b[self.pos] != b'"' {
            return false;
        }
        self.pos += 1;
        while self.pos < self.b.len() {
            let c = self.b[self.pos];
            self.pos += 1;
            if c == b'"' {
                return true;
            }
            if c < 0x20 {
                return false;
            }
            if c == b'\\' {
                if self.pos >= self.b.len() {
                    return false;
                }
                let esc = self.b[self.pos];
                self.pos += 1;
                match esc {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                    b'u' => {
                        if self.pos + 4 > self.b.len() {
                            return false;
                        }
                        if !self.b[self.pos..self.pos + 4]
                            .iter()
                            .all(|h| h.is_ascii_hexdigit())
                        {
                            return false;
                        }
                        self.pos += 4;
                    }
                    _ => return false,
                }
            }
        }
        false
    }

    fn parse_number(&mut self) -> bool {
        if self.b[self.pos] == b'-' {
            self.pos += 1;
            if self.pos >= self.b.len() {
                return false;
            }
        }
        if self.b[self.pos] == b'0' {
            self.pos += 1;
        } else if self.b[self.pos].is_ascii_digit() {
            while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        } else {
            return false;
        }
        if self.pos < self.b.len() && self.b[self.pos] == b'.' {
            self.pos += 1;
            if self.pos >= self.b.len() || !self.b[self.pos].is_ascii_digit() {
                return false;
            }
            while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if self.pos < self.b.len() && matches!(self.b[self.pos], b'e' | b'E') {
            self.pos += 1;
            if self.pos < self.b.len() && matches!(self.b[self.pos], b'+' | b'-') {
                self.pos += 1;
            }
            if self.pos >= self.b.len() || !self.b[self.pos].is_ascii_digit() {
                return false;
            }
            while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        true
    }

    fn parse_object(&mut self) -> bool {
        self.depth += 1;
        self.pos += 1; // '{'
        self.skip_ws();
        if self.pos < self.b.len() && self.b[self.pos] == b'}' {
            self.pos += 1;
            self.depth -= 1;
            return true;
        }
        loop {
            self.skip_ws();
            if !self.parse_string() {
                return false;
            }
            self.skip_ws();
            if self.pos >= self.b.len() || self.b[self.pos] != b':' {
                return false;
            }
            self.pos += 1;
            self.skip_ws();
            if !self.parse_value() {
                return false;
            }
            self.skip_ws();
            if self.pos >= self.b.len() {
                return false;
            }
            match self.b[self.pos] {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    self.depth -= 1;
                    return true;
                }
                _ => return false,
            }
        }
    }

    fn parse_array(&mut self) -> bool {
        self.depth += 1;
        self.pos += 1; // '['
        self.skip_ws();
        if self.pos < self.b.len() && self.b[self.pos] == b']' {
            self.pos += 1;
            self.depth -= 1;
            return true;
        }
        loop {
            self.skip_ws();
            if !self.parse_value() {
                return false;
            }
            self.skip_ws();
            if self.pos >= self.b.len() {
                return false;
            }
            match self.b[self.pos] {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    self.depth -= 1;
                    return true;
                }
                _ => return false,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_aes256_gcm_test_case_15_and_henc_roundtrip() {
        // NIST SP 800-38D Test Case 15 (256-bit zero key, 96-bit zero IV, 16-byte zero plaintext, empty AAD)
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let pt = [0u8; 16];
        let sealed = aes256_gcm_seal(&key, &nonce, &pt);
        let expected_ct_and_tag: [u8; 32] = [
            0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e, 0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3,
            0x9d, 0x18, 0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0, 0x26, 0x5b, 0x98, 0xb5,
            0xd4, 0x8a, 0xb9, 0x19,
        ];
        assert_eq!(&sealed[12..], &expected_ct_and_tag);

        let key_b64 = base64_encode(&[0x42u8; 32]);
        let enc_json = encrypt_config(&key_b64, r#" {"SponsorId":"X","Port":443} "#).unwrap();
        let dec = try_decrypt(&key_b64, &enc_json).unwrap();
        assert_eq!(dec, br#"{"SponsorId":"X","Port":443}"#);

        let raw_b64 = base64_encode(br#"{"SponsorId":"B64"}"#);
        let enc_b64 = encrypt_config(&key_b64, &raw_b64).unwrap();
        assert_eq!(
            try_decrypt(&key_b64, &enc_b64).unwrap(),
            br#"{"SponsorId":"B64"}"#
        );

        assert!(encrypt_config(&key_b64, "not-json!").is_err());
        assert!(encrypt_config(&key_b64, &base64_encode(b"not-json")).is_err());
        assert!(encrypt_config(&base64_encode(b"short"), "{}").is_err());
    }
}
