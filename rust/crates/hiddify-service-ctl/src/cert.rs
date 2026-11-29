//! Local mTLS self-signed X.509 certificate generation and loopback SAN verification,
//! matching `v2/hutils/cert.go`.

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use chrono::{Datelike, Duration, Timelike, Utc};
use pkcs1::EncodeRsaPrivateKey;
use rand_core::{OsRng, RngCore};
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::EncodePublicKey;
use rsa::signature::{SignatureEncoding, Signer};
use rsa::RsaPrivateKey;
use sha2::Sha256;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

/// Self-signed PEM certificate and PKCS#1 RSA private key pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificatePair {
    pub certificate: Vec<u8>,
    pub private_key: Vec<u8>,
}

// ============================================================================
// Minimal DER encoder helpers (RFC 5280 / X.690)
// ============================================================================

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + content.len());
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else if len <= 0xFF_FFFF {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else {
        out.push(0x84);
        out.push((len >> 24) as u8);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(content);
    out
}

fn der_sequence(parts: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_set(parts: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x31, &body)
}

fn der_oid(encoded_body: &[u8]) -> Vec<u8> {
    der_tlv(0x06, encoded_body)
}

fn der_positive_integer(raw_be: &[u8]) -> Vec<u8> {
    let mut trimmed = raw_be;
    while trimmed.len() > 1 && trimmed[0] == 0 {
        trimmed = &trimmed[1..];
    }
    let mut body = Vec::with_capacity(trimmed.len() + 1);
    if trimmed.is_empty() {
        body.push(0);
    } else {
        if trimmed[0] & 0x80 != 0 {
            body.push(0);
        }
        body.extend_from_slice(trimmed);
    }
    der_tlv(0x02, &body)
}

fn der_bit_string(unused_bits: u8, bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(unused_bits);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_null() -> Vec<u8> {
    vec![0x05, 0x00]
}

fn der_bool(v: bool) -> Vec<u8> {
    der_tlv(0x01, &[if v { 0xFF } else { 0x00 }])
}

fn der_utf8_string(s: &str) -> Vec<u8> {
    der_tlv(0x0C, s.as_bytes())
}

fn der_time(dt: chrono::DateTime<Utc>) -> Vec<u8> {
    let year = dt.year();
    if (1950..=2049).contains(&year) {
        let s = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            year % 100,
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        );
        der_tlv(0x17, s.as_bytes())
    } else {
        let s = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            year,
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        );
        der_tlv(0x18, s.as_bytes())
    }
}

fn der_extension(oid_body: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let oid = der_oid(oid_body);
    let oct = der_octet_string(value_der);
    if critical {
        let crit = der_bool(true);
        der_sequence(&[&oid, &crit, &oct])
    } else {
        der_sequence(&[&oid, &oct])
    }
}

fn encode_pem(label: &str, der: &[u8]) -> Vec<u8> {
    let b64 = B64_STD.encode(der);
    let mut out = String::with_capacity(b64.len() + label.len() * 2 + 64);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out.into_bytes()
}

/// Generates a 2048-bit RSA self-signed certificate and PKCS#1 private key trusted for
/// local gRPC (`127.0.0.1` / `::1` / `localhost`), equivalent to `hutils.GenerateCertificatePair`.
pub fn generate_certificate_pair() -> Result<CertificatePair, String> {
    let private_key = RsaPrivateKey::new(&mut OsRng, 2048)
        .map_err(|e| format!("failed to generate private key: {e}"))?;

    // 128-bit positive non-zero serial (matches Go rand.Int(1 << 128) positive range).
    let mut serial_bytes = [0u8; 16];
    OsRng.fill_bytes(&mut serial_bytes);
    serial_bytes[0] &= 0x7F;
    if serial_bytes.iter().all(|&b| b == 0) {
        serial_bytes[15] = 1;
    }

    // OIDs:
    // sha256WithRSAEncryption: 1.2.840.113549.1.1.11
    const OID_SHA256_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
    // organizationName: 2.5.4.10
    const OID_ORG: &[u8] = &[0x55, 0x04, 0x0A];
    // commonName: 2.5.4.3
    const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
    // keyUsage: 2.5.29.15
    const OID_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
    // subjectAltName: 2.5.29.17
    const OID_SAN: &[u8] = &[0x55, 0x1D, 0x11];
    // basicConstraints: 2.5.29.19
    const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
    // extKeyUsage: 2.5.29.37
    const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x25];
    // serverAuth: 1.3.6.1.5.5.7.3.1
    const OID_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
    // clientAuth: 1.3.6.1.5.5.7.3.2
    const OID_CLIENT_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

    let version = der_tlv(0xA0, &der_positive_integer(&[2])); // v3
    let serial = der_positive_integer(&serial_bytes);
    let sig_alg = der_sequence(&[&der_oid(OID_SHA256_WITH_RSA), &der_null()]);

    let rdn_org = der_set(&[&der_sequence(&[
        &der_oid(OID_ORG),
        &der_utf8_string("Hiddify, Inc."),
    ])]);
    let rdn_cn = der_set(&[&der_sequence(&[
        &der_oid(OID_CN),
        &der_utf8_string("127.0.0.1"),
    ])]);
    let name = der_sequence(&[&rdn_org, &rdn_cn]);

    let now = Utc::now();
    let not_before = der_time(now - Duration::hours(1));
    let not_after = der_time(now + Duration::days(10 * 365));
    let validity = der_sequence(&[&not_before, &not_after]);

    let spki_doc = private_key
        .to_public_key()
        .to_public_key_der()
        .map_err(|e| format!("failed to encode public key: {e}"))?;

    // KeyUsage: DigitalSignature (bit 0 = 0x80) | KeyEncipherment (bit 2 = 0x20) | CertSign (bit 5 = 0x04)
    let key_usage_val = der_bit_string(2, &[0xA4]);
    let ext_key_usage_val = der_sequence(&[&der_oid(OID_SERVER_AUTH), &der_oid(OID_CLIENT_AUTH)]);
    let basic_constraints_val = der_sequence(&[&der_bool(true)]);

    let san_dns = der_tlv(0x82, b"localhost");
    let san_ip4 = der_tlv(0x87, &[127, 0, 0, 1]);
    let san_ip6 = der_tlv(0x87, &Ipv6Addr::LOCALHOST.octets());
    let san_val = der_sequence(&[&san_dns, &san_ip4, &san_ip6]);

    let ext_ku = der_extension(OID_KEY_USAGE, true, &key_usage_val);
    let ext_eku = der_extension(OID_EXT_KEY_USAGE, false, &ext_key_usage_val);
    let ext_bc = der_extension(OID_BASIC_CONSTRAINTS, true, &basic_constraints_val);
    let ext_san = der_extension(OID_SAN, false, &san_val);

    let extensions_seq = der_sequence(&[&ext_ku, &ext_eku, &ext_bc, &ext_san]);
    let extensions = der_tlv(0xA3, &extensions_seq);

    let tbs = der_sequence(&[
        &version,
        &serial,
        &sig_alg,
        &name,
        &validity,
        &name,
        spki_doc.as_bytes(),
        &extensions,
    ]);

    let signing_key = SigningKey::<Sha256>::new(private_key.clone());
    let sig_bytes = signing_key.sign(&tbs).to_bytes();
    let sig_bitstring = der_bit_string(0, &sig_bytes);

    let cert_der = der_sequence(&[&tbs, &sig_alg, &sig_bitstring]);
    let pkcs1_doc = private_key
        .to_pkcs1_der()
        .map_err(|e| format!("failed to marshal private key: {e}"))?;

    Ok(CertificatePair {
        certificate: encode_pem("CERTIFICATE", &cert_der),
        private_key: encode_pem("RSA PRIVATE KEY", pkcs1_doc.as_bytes()),
    })
}

// ============================================================================
// Minimal PEM + X.509 DER parser for CertificateHasLoopbackSAN
// ============================================================================

fn decode_first_pem(input: &[u8]) -> Option<(String, Vec<u8>)> {
    let text = std::str::from_utf8(input).ok()?;
    let begin_marker = "-----BEGIN ";
    let begin_pos = text.find(begin_marker)?;
    let after_begin = &text[begin_pos + begin_marker.len()..];
    let header_end = after_begin.find("-----")?;
    let label = after_begin[..header_end].trim().to_string();
    let body_start = &after_begin[header_end + 5..];
    let end_marker = format!("-----END {label}-----");
    let end_pos = body_start.find(&end_marker)?;
    let b64_clean: String = body_start[..end_pos]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let der = B64_STD.decode(b64_clean.as_bytes()).ok()?;
    Some((label, der))
}

struct DerNode<'a> {
    tag: u8,
    content: &'a [u8],
}

fn read_der_tlv(input: &[u8]) -> Option<(DerNode<'_>, &[u8])> {
    let &tag = input.first()?;
    let &len_byte = input.get(1)?;
    let (len, header_len) = if len_byte < 0x80 {
        (len_byte as usize, 2usize)
    } else {
        let num_octets = (len_byte & 0x7F) as usize;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + num_octets)
    };
    let end = header_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((
        DerNode {
            tag,
            content: &input[header_len..end],
        },
        &input[end..],
    ))
}

fn check_san_der(san_der: &[u8]) -> Option<bool> {
    let (seq, rest) = read_der_tlv(san_der)?;
    if seq.tag != 0x30 || !rest.is_empty() {
        return None;
    }
    let mut cur = seq.content;
    while !cur.is_empty() {
        let (gn, next) = read_der_tlv(cur)?;
        cur = next;
        match gn.tag {
            // [2] dNSName
            0x82 => {
                if std::str::from_utf8(gn.content) == Ok("localhost") {
                    return Some(true);
                }
            }
            // [7] iPAddress
            0x87 => {
                if gn.content.len() == 4 {
                    let ip = Ipv4Addr::new(
                        gn.content[0],
                        gn.content[1],
                        gn.content[2],
                        gn.content[3],
                    );
                    if ip.is_loopback() {
                        return Some(true);
                    }
                } else if gn.content.len() == 16 {
                    let octets: [u8; 16] = gn.content.try_into().ok()?;
                    let ip = Ipv6Addr::from(octets);
                    if ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()) {
                        return Some(true);
                    }
                }
            }
            _ => {}
        }
    }
    Some(false)
}

fn extract_subject_common_name(name_der: &[u8]) -> Option<String> {
    const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
    let mut cur = name_der;
    let mut cn: Option<String> = None;
    while !cur.is_empty() {
        let (rdn_set, next_rdn) = read_der_tlv(cur)?;
        if rdn_set.tag != 0x31 {
            return None;
        }
        cur = next_rdn;
        let mut rdn_cur = rdn_set.content;
        while !rdn_cur.is_empty() {
            let (atv, next_atv) = read_der_tlv(rdn_cur)?;
            if atv.tag != 0x30 {
                return None;
            }
            rdn_cur = next_atv;
            let (oid, after_oid) = read_der_tlv(atv.content)?;
            let (val, _) = read_der_tlv(after_oid)?;
            if oid.tag == 0x06 && oid.content == OID_CN {
                if let Ok(s) = std::str::from_utf8(val.content) {
                    cn = Some(s.to_string());
                }
            }
        }
    }
    cn
}

/// Reports whether the PEM certificate is valid for `127.0.0.1` / `::1` / `localhost`,
/// matching `hutils.CertificateHasLoopbackSAN`.
pub fn certificate_has_loopback_san(cert_pem: &[u8]) -> bool {
    const OID_SAN: &[u8] = &[0x55, 0x1D, 0x11];

    let Some((label, der)) = decode_first_pem(cert_pem) else {
        return false;
    };
    if label != "CERTIFICATE" {
        return false;
    }

    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let Some((cert_seq, rest)) = read_der_tlv(&der) else {
        return false;
    };
    if cert_seq.tag != 0x30 || !rest.is_empty() {
        return false;
    }
    let Some((tbs, after_tbs)) = read_der_tlv(cert_seq.content) else {
        return false;
    };
    if tbs.tag != 0x30 {
        return false;
    }
    // Validate signatureAlgorithm & signatureValue exist
    let Some((sig_alg, after_sig_alg)) = read_der_tlv(after_tbs) else {
        return false;
    };
    let Some((sig_val, trailing)) = read_der_tlv(after_sig_alg) else {
        return false;
    };
    if sig_alg.tag != 0x30 || sig_val.tag != 0x03 || !trailing.is_empty() {
        return false;
    }

    let mut cur = tbs.content;
    // Optional [0] version
    if cur.first() == Some(&0xA0) {
        let Some((_, next)) = read_der_tlv(cur) else {
            return false;
        };
        cur = next;
    }
    // serialNumber (INTEGER)
    let Some((serial, next)) = read_der_tlv(cur) else {
        return false;
    };
    if serial.tag != 0x02 {
        return false;
    }
    // signature (AlgorithmIdentifier SEQUENCE)
    let Some((tbs_sig, next)) = read_der_tlv(next) else {
        return false;
    };
    if tbs_sig.tag != 0x30 {
        return false;
    }
    // issuer (Name SEQUENCE)
    let Some((issuer, next)) = read_der_tlv(next) else {
        return false;
    };
    if issuer.tag != 0x30 {
        return false;
    }
    // validity (Validity SEQUENCE)
    let Some((validity, next)) = read_der_tlv(next) else {
        return false;
    };
    if validity.tag != 0x30 {
        return false;
    }
    // subject (Name SEQUENCE)
    let Some((subject, next)) = read_der_tlv(next) else {
        return false;
    };
    if subject.tag != 0x30 {
        return false;
    }
    // subjectPublicKeyInfo (SEQUENCE)
    let Some((spki, mut opt_cur)) = read_der_tlv(next) else {
        return false;
    };
    if spki.tag != 0x30 {
        return false;
    }

    // Optional [1] issuerUniqueID, [2] subjectUniqueID, [3] extensions
    while !opt_cur.is_empty() {
        let Some((node, next)) = read_der_tlv(opt_cur) else {
            return false;
        };
        opt_cur = next;
        if node.tag == 0xA3 {
            let Some((exts_seq, exts_rest)) = read_der_tlv(node.content) else {
                return false;
            };
            if exts_seq.tag != 0x30 || !exts_rest.is_empty() {
                return false;
            }
            let mut ext_cur = exts_seq.content;
            while !ext_cur.is_empty() {
                let Some((ext, next_ext)) = read_der_tlv(ext_cur) else {
                    return false;
                };
                if ext.tag != 0x30 {
                    return false;
                }
                ext_cur = next_ext;
                let Some((oid, after_oid)) = read_der_tlv(ext.content) else {
                    return false;
                };
                if oid.tag != 0x06 {
                    return false;
                }
                let (mut field, mut after_field) = match read_der_tlv(after_oid) {
                    Some(v) => v,
                    None => return false,
                };
                if field.tag == 0x01 {
                    // critical BOOLEAN
                    let Some(v) = read_der_tlv(after_field) else {
                        return false;
                    };
                    field = v.0;
                    after_field = v.1;
                }
                if field.tag != 0x04 || !after_field.is_empty() {
                    return false;
                }
                if oid.content == OID_SAN {
                    match check_san_der(field.content) {
                        Some(true) => return true,
                        Some(false) => {}
                        None => return false,
                    }
                }
            }
        }
    }

    matches!(
        extract_subject_common_name(subject.content).as_deref(),
        Some("127.0.0.1") | Some("localhost")
    )
}

fn resolve_path(base_dir: Option<&Path>, p: &Path) -> std::path::PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else if let Some(base) = base_dir {
        base.join(p)
    } else {
        p.to_path_buf()
    }
}

/// Generates and writes PEM certificate and private key files, matching
/// `hutils.GenerateCertificateFile`.
pub fn generate_certificate_file(
    base_dir: Option<&Path>,
    cert_path: &Path,
    key_path: &Path,
    skip_if_exist: bool,
) -> Result<(), String> {
    let resolved_cert = resolve_path(base_dir, cert_path);
    let resolved_key = resolve_path(base_dir, key_path);

    if skip_if_exist && resolved_cert.exists() && resolved_key.exists() {
        return Ok(());
    }

    let default_dir = resolve_path(base_dir, Path::new("data/cert"));
    fs::create_dir_all(&default_dir)
        .map_err(|e| format!("mkdir {}: {e}", default_dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&default_dir, fs::Permissions::from_mode(0o744));
    }

    let pair = generate_certificate_pair()?;
    fs::write(&resolved_cert, &pair.certificate)
        .map_err(|e| format!("write cert {}: {e}", resolved_cert.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&resolved_cert, fs::Permissions::from_mode(0o644));
    }

    fs::write(&resolved_key, &pair.private_key)
        .map_err(|e| format!("write key {}: {e}", resolved_key.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&resolved_key, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod key {}: {e}", resolved_key.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_pair_and_loopback_san() {
        let pair = generate_certificate_pair().expect("generate cert pair");
        assert!(String::from_utf8_lossy(&pair.certificate).starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(
            String::from_utf8_lossy(&pair.private_key).starts_with("-----BEGIN RSA PRIVATE KEY-----")
        );
        assert!(certificate_has_loopback_san(&pair.certificate));
        assert!(!certificate_has_loopback_san(b"not a pem"));
        assert!(!certificate_has_loopback_san(&pair.private_key));
    }

    #[test]
    fn test_certificate_has_loopback_san_negative_and_cn_fallback() {
        // Build a minimal valid-shaped cert DER with non-loopback CN and non-loopback SAN.
        const OID_ORG: &[u8] = &[0x55, 0x04, 0x0A];
        const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
        const OID_SAN: &[u8] = &[0x55, 0x1D, 0x11];
        const OID_ALG: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];

        let make_cert = |cn: &str, san_entries: &[Vec<u8>]| -> Vec<u8> {
            let alg = der_sequence(&[&der_oid(OID_ALG), &der_null()]);
            let name = der_sequence(&[
                &der_set(&[&der_sequence(&[&der_oid(OID_ORG), &der_utf8_string("Test")])]),
                &der_set(&[&der_sequence(&[&der_oid(OID_CN), &der_utf8_string(cn)])]),
            ]);
            let validity = der_sequence(&[&der_time(Utc::now()), &der_time(Utc::now())]);
            let spki = der_sequence(&[&alg, &der_bit_string(0, &[0x01])]);
            let mut tbs_parts: Vec<Vec<u8>> = vec![
                der_tlv(0xA0, &der_positive_integer(&[2])),
                der_positive_integer(&[1]),
                alg.clone(),
                name.clone(),
                validity,
                name,
                spki,
            ];
            if !san_entries.is_empty() {
                let refs: Vec<&[u8]> = san_entries.iter().map(|v| v.as_slice()).collect();
                let san_val = der_sequence(&refs);
                let ext = der_extension(OID_SAN, false, &san_val);
                tbs_parts.push(der_tlv(0xA3, &der_sequence(&[&ext])));
            }
            let tbs_refs: Vec<&[u8]> = tbs_parts.iter().map(|v| v.as_slice()).collect();
            let tbs = der_sequence(&tbs_refs);
            let cert = der_sequence(&[&tbs, &alg, &der_bit_string(0, &[0x00])]);
            encode_pem("CERTIFICATE", &cert)
        };

        let non_loopback = make_cert(
            "example.com",
            &[der_tlv(0x82, b"example.com"), der_tlv(0x87, &[8, 8, 8, 8])],
        );
        assert!(!certificate_has_loopback_san(&non_loopback));

        let cn_loopback = make_cert("127.0.0.1", &[]);
        assert!(certificate_has_loopback_san(&cn_loopback));

        let san_v6_loopback = make_cert(
            "example.com",
            &[der_tlv(0x87, &Ipv6Addr::LOCALHOST.octets())],
        );
        assert!(certificate_has_loopback_san(&san_v6_loopback));

        let san_dns_localhost = make_cert("example.com", &[der_tlv(0x82, b"localhost")]);
        assert!(certificate_has_loopback_san(&san_dns_localhost));
    }

    #[test]
    fn test_generate_certificate_file_and_skip() {
        let dir = std::env::temp_dir().join(format!("hiddify-cert-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let cert_rel = Path::new("data/cert/server.crt");
        let key_rel = Path::new("data/cert/server.key");
        generate_certificate_file(Some(&dir), cert_rel, key_rel, false).unwrap();

        let first_cert = fs::read(dir.join(cert_rel)).unwrap();
        assert!(certificate_has_loopback_san(&first_cert));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join(key_rel)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // skip_if_exist must preserve existing files
        generate_certificate_file(Some(&dir), cert_rel, key_rel, true).unwrap();
        assert_eq!(fs::read(dir.join(cert_rel)).unwrap(), first_cert);

        let _ = fs::remove_dir_all(&dir);
    }
}
