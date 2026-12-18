use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use rand::RngCore;
use tokio::net::UdpSocket;

pub const QTYPE_A: u16 = 1;
pub const QTYPE_AAAA: u16 = 28;
const QCLASS_IN: u16 = 1;

pub struct ParsedDnsResponse {
    pub id: u16,
    pub is_response: bool,
    pub rcode: u8,
    pub addresses: Vec<IpAddr>,
}

pub fn random_query_id() -> u16 {
    let mut b = [0u8; 2];
    rand::thread_rng().fill_bytes(&mut b);
    u16::from_be_bytes(b)
}

pub fn is_valid_domain_name(name: &str) -> bool {
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return false;
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return false;
        }
    }
    true
}

pub fn encode_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(format!("invalid domain name: {name}"));
    }
    let mut buf = Vec::with_capacity(12 + trimmed.len() + 2 + 4);
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err(format!("invalid domain label in: {name}"));
        }
        buf.push(bytes.len() as u8);
        buf.extend_from_slice(bytes);
    }
    buf.push(0);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&QCLASS_IN.to_be_bytes());
    Ok(buf)
}

fn skip_name(wire: &[u8], mut pos: usize) -> Option<usize> {
    let mut steps = 0usize;
    while pos < wire.len() {
        steps += 1;
        if steps > wire.len() {
            return None;
        }
        let len = wire[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 2 > wire.len() {
                return None;
            }
            return Some(pos + 2);
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        pos += 1 + (len as usize);
    }
    None
}

pub fn decode_response(wire: &[u8]) -> Option<ParsedDnsResponse> {
    if wire.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([wire[0], wire[1]]);
    let flags = u16::from_be_bytes([wire[2], wire[3]]);
    let is_response = (flags & 0x8000) != 0;
    let rcode = (flags & 0x000F) as u8;
    let qdcount = u16::from_be_bytes([wire[4], wire[5]]);
    let ancount = u16::from_be_bytes([wire[6], wire[7]]);

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_name(wire, pos)?;
        if pos + 4 > wire.len() {
            return None;
        }
        pos += 4;
    }

    let mut addresses = Vec::new();
    for _ in 0..ancount {
        pos = skip_name(wire, pos)?;
        if pos + 10 > wire.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([wire[pos], wire[pos + 1]]);
        let rclass = u16::from_be_bytes([wire[pos + 2], wire[pos + 3]]);
        let rdlength = u16::from_be_bytes([wire[pos + 8], wire[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlength > wire.len() {
            return None;
        }
        if rclass == QCLASS_IN {
            if rtype == QTYPE_A && rdlength == 4 {
                addresses.push(IpAddr::V4(Ipv4Addr::new(
                    wire[pos],
                    wire[pos + 1],
                    wire[pos + 2],
                    wire[pos + 3],
                )));
            } else if rtype == QTYPE_AAAA && rdlength == 16 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&wire[pos..pos + 16]);
                addresses.push(IpAddr::V6(Ipv6Addr::from(octets)));
            }
        }
        pos += rdlength;
    }

    Some(ParsedDnsResponse {
        id,
        is_response,
        rcode,
        addresses,
    })
}

pub fn rcode_name(rcode: u8) -> &'static str {
    match rcode {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "RCODE_ERR",
    }
}

pub async fn udp_exchange(
    server: SocketAddr,
    name: &str,
    qtype: u16,
    timeout: Duration,
) -> io::Result<ParsedDnsResponse> {
    let id = random_query_id();
    let query = encode_query(id, name, qtype)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let bind_addr: SocketAddr = if server.is_ipv6() {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    };

    tokio::time::timeout(timeout, async {
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.connect(server).await?;
        sock.send(&query).await?;
        let mut buf = [0u8; 1500];
        loop {
            let n = sock.recv(&mut buf).await?;
            if let Some(parsed) = decode_response(&buf[..n]) {
                if parsed.id == id && parsed.is_response {
                    return Ok(parsed);
                }
            }
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "no answer in time"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_and_decode_a_and_aaaa_with_pointer() {
        let q = encode_query(0x1234, "example.com", QTYPE_A).unwrap();
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80; // QR=1, RD=1, RA=1, NOERROR
        resp[7] = 2; // ANCOUNT=2
        // Answer 1: pointer to offset 12, A 93.184.216.34
        resp.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
        // Answer 2: pointer to offset 12, AAAA ::1
        resp.extend_from_slice(&[
            0xC0, 0x0C, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 1,
        ]);
        let parsed = decode_response(&resp).unwrap();
        assert_eq!(parsed.id, 0x1234);
        assert!(parsed.is_response);
        assert_eq!(parsed.rcode, 0);
        assert_eq!(
            parsed.addresses,
            vec![
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ]
        );
    }

    #[test]
    fn domain_name_validation() {
        assert!(is_valid_domain_name("www.google.com"));
        assert!(is_valid_domain_name("sub_1.example-test.io."));
        assert!(!is_valid_domain_name(""));
        assert!(!is_valid_domain_name("bad..example.com"));
        assert!(!is_valid_domain_name("bad host.com"));
    }
}
