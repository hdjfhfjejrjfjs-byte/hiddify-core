//! `NetworkCheck` streaming RPC (`v2/hcore/network_check.go`, `46a77bff`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::Request;
use http::header::{CONNECTION, HOST, LOCATION, USER_AGENT};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use rand::RngCore;
use sing::{BoxStream, CancelToken, TlsClientOptions, UtlsFingerprint};
use tokio::net::{TcpStream, lookup_host};
use tokio::sync::mpsc;
use tonic::Status;
use url::Url;

use crate::dns_wire::{QTYPE_A, rcode_name, udp_exchange};
use crate::proto::hcore::{
    NetworkCheckId, NetworkCheckReport, NetworkCheckResult, NetworkCheckStatus, NetworkCheckTarget,
    NetworkSuggestion,
};

const TARGET_TIMEOUT: Duration = Duration::from_secs(6);

const INJECTED_V6_PREFIX_15: [u8; 15] = [
    0x20, 0x01, 0x41, 0x88, 0x00, 0x02, 0x06, 0x00, 0x00, 0x10, 0x00, 0x10, 0x00, 0x34, 0x00,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProbeOutcome {
    Ok,
    WrongAnswer(String),
    Failed(String),
}

struct ProbeAnswer {
    probe_idx: usize,
    target_idx: usize,
    outcome: ProbeOutcome,
    duration_ms: i64,
}

fn random_label() -> String {
    let mut b = [0u8; 6];
    rand::thread_rng().fill_bytes(&mut b);
    format!(
        "hc{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5]
    )
}

fn unmap_ipv4(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.segments() {
            [0, 0, 0, 0, 0, 0xffff, hi, lo] => IpAddr::V4(Ipv4Addr::new(
                (hi >> 8) as u8,
                (hi & 0xff) as u8,
                (lo >> 8) as u8,
                (lo & 0xff) as u8,
            )),
            _ => IpAddr::V6(v6),
        },
    }
}

fn is_bad_address(ip: IpAddr) -> bool {
    match unmap_ipv4(ip) {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            let injected = oct[0] == 10 && oct[1] == 10 && oct[2] == 34;
            injected || v4.is_private() || v4.is_unspecified() || v4.is_loopback() || v4.is_link_local()
        }
        IpAddr::V6(v6) => {
            let oct = v6.octets();
            let seg = v6.segments();
            let injected = oct[..15] == INJECTED_V6_PREFIX_15;
            let unique_local = (seg[0] & 0xfe00) == 0xfc00;
            let link_local = (seg[0] & 0xffc0) == 0xfe80;
            injected || unique_local || link_local || v6.is_unspecified() || v6.is_loopback()
        }
    }
}

pub(crate) fn check_addresses(addresses: &[IpAddr]) -> ProbeOutcome {
    if addresses.is_empty() {
        return ProbeOutcome::WrongAnswer("no address in the answer".to_string());
    }
    if addresses.iter().any(|&ip| !is_bad_address(ip)) {
        return ProbeOutcome::Ok;
    }
    ProbeOutcome::WrongAnswer(format!(
        "answered {}, not the name's address",
        addresses[0]
    ))
}

pub(crate) fn combined_status(targets: &[NetworkCheckTarget]) -> NetworkCheckStatus {
    let mut ok = 0usize;
    let mut failed = 0usize;
    for t in targets {
        match NetworkCheckStatus::try_from(t.status) {
            Ok(NetworkCheckStatus::Checking) => return NetworkCheckStatus::Checking,
            Ok(NetworkCheckStatus::Ok) => ok += 1,
            Ok(NetworkCheckStatus::Failed) => failed += 1,
            _ => {}
        }
    }
    if ok == targets.len() {
        NetworkCheckStatus::Ok
    } else if failed == targets.len() {
        NetworkCheckStatus::Failed
    } else {
        NetworkCheckStatus::Partial
    }
}

pub(crate) fn network_suggestion(results: &[NetworkCheckResult]) -> NetworkSuggestion {
    let find = |id: NetworkCheckId| results.iter().find(|r| r.id == id as i32);
    let is_status = |id: NetworkCheckId, st: NetworkCheckStatus| {
        find(id).is_some_and(|r| r.status == st as i32)
    };
    let any_ok = |id: NetworkCheckId| {
        find(id).is_some_and(|r| {
            r.targets
                .iter()
                .any(|t| t.status == NetworkCheckStatus::Ok as i32)
        })
    };

    if is_status(NetworkCheckId::NetworkCheckTls, NetworkCheckStatus::Ok) {
        NetworkSuggestion::Open
    } else if any_ok(NetworkCheckId::NetworkCheckTls) {
        NetworkSuggestion::Tls
    } else if is_status(NetworkCheckId::NetworkCheckHttp, NetworkCheckStatus::Partial)
        && !any_ok(NetworkCheckId::NetworkCheckHttp)
    {
        NetworkSuggestion::Captive
    } else if any_ok(NetworkCheckId::NetworkCheckQuic) {
        NetworkSuggestion::Udp
    } else if any_ok(NetworkCheckId::NetworkCheckHttp) {
        NetworkSuggestion::Plain
    } else if any_ok(NetworkCheckId::NetworkCheckSystemDns)
        || any_ok(NetworkCheckId::NetworkCheckUdpDns)
    {
        NetworkSuggestion::DnsTunnel
    } else {
        NetworkSuggestion::Offline
    }
}

async fn try_http_204(link: &str) -> ProbeOutcome {
    let Ok(parsed) = Url::parse(link) else {
        return ProbeOutcome::Failed("invalid url".to_string());
    };
    let Some(host) = parsed.host_str().map(str::to_string) else {
        return ProbeOutcome::Failed("missing host".to_string());
    };
    let port = parsed.port().unwrap_or(80);
    let path_q = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => parsed.path().to_string(),
    };
    let tcp = match TcpStream::connect((host.as_str(), port)).await {
        Ok(s) => s,
        Err(e) => return ProbeOutcome::Failed(e.to_string()),
    };
    let req = match Request::builder()
        .method("GET")
        .uri(if path_q.is_empty() { "/" } else { &path_q })
        .header(HOST, &host)
        .header(USER_AGENT, "Mozilla/5.0")
        .header(CONNECTION, "close")
        .body(Empty::<Bytes>::new())
    {
        Ok(r) => r,
        Err(e) => return ProbeOutcome::Failed(e.to_string()),
    };
    let (mut sender, conn) = match hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await {
        Ok(pair) => pair,
        Err(e) => return ProbeOutcome::Failed(e.to_string()),
    };
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = match sender.send_request(req).await {
        Ok(r) => r,
        Err(e) => return ProbeOutcome::Failed(e.to_string()),
    };
    let code = resp.status().as_u16();
    let location = resp
        .headers()
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let mut body = resp.into_body();
    let mut drained = 0usize;
    while drained < 64 * 1024 {
        match body.frame().await {
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    drained += data.len();
                }
            }
            _ => break,
        }
    }
    if code != 204 {
        if !location.is_empty() {
            return ProbeOutcome::WrongAnswer(format!("answered {code}, to {location}"));
        }
        return ProbeOutcome::WrongAnswer(format!("answered {code} instead of 204"));
    }
    ProbeOutcome::Ok
}

async fn try_system_dns(name: &str) -> ProbeOutcome {
    match lookup_host((name, 80)).await {
        Ok(iter) => {
            let addrs: Vec<IpAddr> = iter.map(|sa| sa.ip()).collect();
            check_addresses(&addrs)
        }
        Err(e) => ProbeOutcome::Failed(e.to_string()),
    }
}

async fn try_udp_dns(server_ip: &str, name: &str) -> ProbeOutcome {
    let Ok(ip) = server_ip.parse::<IpAddr>() else {
        return ProbeOutcome::Failed("invalid resolver ip".to_string());
    };
    match udp_exchange(SocketAddr::new(ip, 53), name, QTYPE_A, TARGET_TIMEOUT).await {
        Ok(resp) => {
            if resp.rcode != 0 {
                ProbeOutcome::WrongAnswer(format!("answered {}", rcode_name(resp.rcode)))
            } else {
                check_addresses(&resp.addresses)
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
            ProbeOutcome::Failed("no answer in time".to_string())
        }
        Err(e) => ProbeOutcome::Failed(e.to_string()),
    }
}

async fn try_tls(server_name: &str, cancel: &CancelToken) -> ProbeOutcome {
    let tcp = match TcpStream::connect((server_name, 443)).await {
        Ok(s) => s,
        Err(e) => return ProbeOutcome::Failed(e.to_string()),
    };
    let connector = match (TlsClientOptions {
        server_name: server_name.to_string(),
        alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        utls_fingerprint: Some(UtlsFingerprint::Chrome),
        handshake_timeout: TARGET_TIMEOUT,
        ..Default::default()
    })
    .build()
    {
        Ok(c) => c,
        Err(e) => return ProbeOutcome::Failed(e.to_string()),
    };
    match connector.connect(cancel, Box::new(tcp) as BoxStream).await {
        Ok(_) => ProbeOutcome::Ok,
        Err(e) => {
            let msg = e.to_string();
            let lower = msg.to_ascii_lowercase();
            if lower.contains("certificate")
                || lower.contains("unknownissuer")
                || lower.contains("cert verify")
            {
                ProbeOutcome::WrongAnswer(format!("a certificate that is not the site's: {msg}"))
            } else if e.kind() == std::io::ErrorKind::UnexpectedEof || lower.contains("eof") {
                ProbeOutcome::Failed("the connection was cut during the handshake".to_string())
            } else {
                ProbeOutcome::Failed(msg)
            }
        }
    }
}

async fn try_quic() -> ProbeOutcome {
    // `quinn` is not linked in `hiddify-core-runtime`; avoid claiming QUIC/UDP reachability
    // without executing a real QUIC+TLS handshake.
    ProbeOutcome::Failed(
        "QUIC handshake probe unavailable: quinn is not linked in this build".to_string(),
    )
}

async fn try_tcp_ipv6(ip_str: &str) -> ProbeOutcome {
    let Ok(ip) = ip_str.parse::<Ipv6Addr>() else {
        return ProbeOutcome::Failed("invalid ipv6 address".to_string());
    };
    match TcpStream::connect(SocketAddr::from((ip, 443))).await {
        Ok(_) => ProbeOutcome::Ok,
        Err(e) => ProbeOutcome::Failed(e.to_string()),
    }
}

async fn run_single_probe(id: NetworkCheckId, target: &str, cancel: &CancelToken) -> ProbeOutcome {
    match id {
        NetworkCheckId::NetworkCheckHttp => try_http_204(target).await,
        NetworkCheckId::NetworkCheckSystemDns => try_system_dns(target).await,
        NetworkCheckId::NetworkCheckUdpDns => try_udp_dns(target, "www.google.com").await,
        NetworkCheckId::NetworkCheckTls => try_tls(target, cancel).await,
        NetworkCheckId::NetworkCheckQuic => try_quic().await,
        NetworkCheckId::NetworkCheckIpv6 => try_tcp_ipv6(target).await,
    }
}

pub fn spawn_network_check(tx: mpsc::Sender<Result<NetworkCheckReport, Status>>) {
    tokio::spawn(async move {
        let probes: Vec<(NetworkCheckId, Vec<String>)> = vec![
            (
                NetworkCheckId::NetworkCheckHttp,
                vec![
                    "http://cp.cloudflare.com/generate_204".to_string(),
                    "http://connectivitycheck.gstatic.com/generate_204".to_string(),
                ],
            ),
            (
                NetworkCheckId::NetworkCheckSystemDns,
                vec![
                    "www.google.com".to_string(),
                    format!("{}-8-8-4-4.sslip.io", random_label()),
                ],
            ),
            (
                NetworkCheckId::NetworkCheckUdpDns,
                vec![
                    "1.1.1.1".to_string(),
                    "8.8.8.8".to_string(),
                    "9.9.9.9".to_string(),
                ],
            ),
            (
                NetworkCheckId::NetworkCheckTls,
                vec![
                    "www.google.com".to_string(),
                    "www.cloudflare.com".to_string(),
                    "www.microsoft.com".to_string(),
                ],
            ),
            (
                NetworkCheckId::NetworkCheckQuic,
                vec!["www.google.com".to_string(), "cloudflare.com".to_string()],
            ),
            (
                NetworkCheckId::NetworkCheckIpv6,
                vec![
                    "2606:4700:4700::1111".to_string(),
                    "2001:4860:4860::8888".to_string(),
                ],
            ),
        ];

        let mut report = NetworkCheckReport {
            results: probes
                .iter()
                .map(|(id, targets)| NetworkCheckResult {
                    id: *id as i32,
                    status: NetworkCheckStatus::Checking as i32,
                    targets: targets
                        .iter()
                        .map(|name| NetworkCheckTarget {
                            name: name.clone(),
                            status: NetworkCheckStatus::Checking as i32,
                            duration_ms: 0,
                            detail: String::new(),
                        })
                        .collect(),
                })
                .collect(),
            done: false,
            suggestion: NetworkSuggestion::Unknown as i32,
        };

        if tx.send(Ok(report.clone())).await.is_err() {
            return;
        }

        let total: usize = probes.iter().map(|(_, t)| t.len()).sum();
        let (ans_tx, mut ans_rx) = mpsc::channel::<ProbeAnswer>(total.max(1));
        let cancel = CancelToken::new();

        for (probe_idx, (id, targets)) in probes.into_iter().enumerate() {
            for (target_idx, target) in targets.into_iter().enumerate() {
                let atx = ans_tx.clone();
                let child = cancel.child();
                tokio::spawn(async move {
                    let start = Instant::now();
                    let outcome = match tokio::time::timeout(
                        TARGET_TIMEOUT,
                        run_single_probe(id, &target, &child),
                    )
                    .await
                    {
                        Ok(o) => o,
                        Err(_) => {
                            child.cancel();
                            ProbeOutcome::Failed("no answer in time".to_string())
                        }
                    };
                    let _ = atx
                        .send(ProbeAnswer {
                            probe_idx,
                            target_idx,
                            outcome,
                            duration_ms: start.elapsed().as_millis() as i64,
                        })
                        .await;
                });
            }
        }
        drop(ans_tx);

        let mut remaining = total;
        while remaining > 0 {
            let ans = tokio::select! {
                _ = tx.closed() => {
                    cancel.cancel();
                    return;
                }
                item = ans_rx.recv() => match item {
                    Some(a) => a,
                    None => break,
                }
            };
            remaining -= 1;
            let result = &mut report.results[ans.probe_idx];
            let target = &mut result.targets[ans.target_idx];
            target.duration_ms = ans.duration_ms;
            let (st, detail) = match ans.outcome {
                ProbeOutcome::Ok => (NetworkCheckStatus::Ok, String::new()),
                ProbeOutcome::WrongAnswer(d) => (NetworkCheckStatus::Partial, d),
                ProbeOutcome::Failed(d) => (NetworkCheckStatus::Failed, d),
            };
            target.status = st as i32;
            target.detail = detail;
            result.status = combined_status(&result.targets) as i32;
            if remaining == 0 {
                report.done = true;
                report.suggestion = network_suggestion(&report.results) as i32;
            }
            if tx.send(Ok(report.clone())).await.is_err() {
                cancel.cancel();
                return;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_result(id: NetworkCheckId, statuses: &[NetworkCheckStatus]) -> NetworkCheckResult {
        let targets: Vec<NetworkCheckTarget> = statuses
            .iter()
            .enumerate()
            .map(|(i, &st)| NetworkCheckTarget {
                name: format!("t{i}"),
                status: st as i32,
                duration_ms: 10,
                detail: String::new(),
            })
            .collect();
        let status = combined_status(&targets) as i32;
        NetworkCheckResult {
            id: id as i32,
            status,
            targets,
        }
    }

    #[test]
    fn check_addresses_detects_injected_and_private_ips() {
        assert_eq!(
            check_addresses(&[IpAddr::V4(Ipv4Addr::new(142, 250, 190, 68))]),
            ProbeOutcome::Ok
        );
        assert!(matches!(
            check_addresses(&[IpAddr::V4(Ipv4Addr::new(10, 10, 34, 35))]),
            ProbeOutcome::WrongAnswer(_)
        ));
        assert!(matches!(
            check_addresses(&["2001:4188:2:600:10:10:34:35".parse().unwrap()]),
            ProbeOutcome::WrongAnswer(_)
        ));
        assert!(matches!(
            check_addresses(&[IpAddr::V4(Ipv4Addr::LOCALHOST)]),
            ProbeOutcome::WrongAnswer(_)
        ));
        assert!(matches!(check_addresses(&[]), ProbeOutcome::WrongAnswer(_)));
    }

    #[test]
    fn network_suggestion_covers_all_verdicts() {
        use NetworkCheckId::*;
        use NetworkCheckStatus::*;

        assert_eq!(
            network_suggestion(&[mk_result(NetworkCheckTls, &[Ok, Ok])]),
            NetworkSuggestion::Open
        );
        assert_eq!(
            network_suggestion(&[mk_result(NetworkCheckTls, &[Ok, Failed])]),
            NetworkSuggestion::Tls
        );
        assert_eq!(
            network_suggestion(&[
                mk_result(NetworkCheckTls, &[Failed]),
                mk_result(NetworkCheckHttp, &[Partial, Failed]),
            ]),
            NetworkSuggestion::Captive
        );
        assert_eq!(
            network_suggestion(&[
                mk_result(NetworkCheckTls, &[Failed]),
                mk_result(NetworkCheckQuic, &[Ok, Failed]),
            ]),
            NetworkSuggestion::Udp
        );
        assert_eq!(
            network_suggestion(&[
                mk_result(NetworkCheckTls, &[Failed]),
                mk_result(NetworkCheckHttp, &[Ok]),
            ]),
            NetworkSuggestion::Plain
        );
        assert_eq!(
            network_suggestion(&[
                mk_result(NetworkCheckTls, &[Failed]),
                mk_result(NetworkCheckHttp, &[Failed]),
                mk_result(NetworkCheckUdpDns, &[Ok]),
            ]),
            NetworkSuggestion::DnsTunnel
        );
        assert_eq!(
            network_suggestion(&[
                mk_result(NetworkCheckTls, &[Failed]),
                mk_result(NetworkCheckHttp, &[Failed]),
                mk_result(NetworkCheckUdpDns, &[Failed]),
            ]),
            NetworkSuggestion::Offline
        );
    }
}
