//! Live connections streaming, closing, and dry-run route probing
//! (`v2/hcore/connections.go`, `v2/hcore/route_probe.go`, `4bf263d2` + `064f0f5c` + `c3eaaaa7`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sing::{CancelToken, SocksHost, Socksaddr};
use sing_box::Box as SingBox;
use sing_box_common::adapter::{DnsTrace, InboundContext, ProcessInfo, Router, with_dns_trace};
use sing_box_option::constant::{TYPE_DNS, TYPE_HTTP, TYPE_MIXED, TYPE_SOCKS, TYPE_TUN};
use sing_box_route::ConnectionSnapshot;
use tokio::sync::{broadcast, mpsc};
use tonic::Status;
use url::Url;
use uuid::Uuid;

use crate::dns_wire::{
    QTYPE_A, QTYPE_AAAA, decode_response, encode_query, is_valid_domain_name, random_query_id,
    rcode_name,
};
use crate::proto::hcommon::{Response as HResponse, ResponseCode};
use crate::proto::hcore::{
    CloseConnectionRequest, Connection, ConnectionList, ConnectionsRequest, RouteTestDnsRule,
    RouteTestDnsServer, RouteTestRequest, RouteTestResponse,
};
use crate::state::CoreManager;

const CONNECTIONS_DEFAULT_INTERVAL_MS: u64 = 1000;
const CONNECTIONS_MIN_INTERVAL_MS: u64 = 500;
const CONNECTIONS_READY_WAIT: Duration = Duration::from_secs(5);
const ROUTE_TEST_TIMEOUT: Duration = Duration::from_secs(15);

fn format_host_port(host: &str, port: &str) -> String {
    if host.is_empty() {
        return String::new();
    }
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn map_connection(snap: ConnectionSnapshot) -> Connection {
    let (inbound_type, inbound) = match snap.metadata.inbound_type.split_once('/') {
        Some((ty, tag)) => (ty.to_string(), tag.to_string()),
        None => (snap.metadata.inbound_type.clone(), String::new()),
    };
    let source = format_host_port(&snap.metadata.source_ip, &snap.metadata.source_port);
    let destination = if !snap.metadata.destination_ip.is_empty() {
        format_host_port(
            &snap.metadata.destination_ip,
            &snap.metadata.destination_port,
        )
    } else {
        format_host_port(&snap.metadata.host, &snap.metadata.destination_port)
    };
    // `ConnectionManager` records the leaf outbound first and route-chosen outbound last.
    let chain: Vec<String> = snap.chains.into_iter().rev().collect();
    Connection {
        id: snap.id,
        network: snap.metadata.network,
        inbound,
        inbound_type,
        source,
        destination,
        host: snap.metadata.host,
        protocol: String::new(),
        process: snap.metadata.process_path,
        rule: snap.rule,
        chain,
        upload: snap.upload as i64,
        download: snap.download as i64,
        upload_speed: 0,
        download_speed: 0,
        started_at: snap.start_time_unix_ms as i64,
    }
}

fn snapshot_connection_list(
    box_inst: &SingBox,
    find_process: bool,
    previous: &mut HashMap<String, (i64, i64)>,
    prev_at: &mut Option<Instant>,
    now: Instant,
) -> ConnectionList {
    let conn_mgr = box_inst.router().connection_manager();
    let om = box_inst.outbound_manager();
    let elapsed = prev_at
        .map(|t| now.saturating_duration_since(t).as_secs_f64())
        .unwrap_or(0.0);
    let snaps = conn_mgr.snapshots();
    let mut current = HashMap::with_capacity(snaps.len());
    let mut connections = Vec::with_capacity(snaps.len());

    for snap in snaps {
        let is_dns = snap
            .chains
            .first()
            .and_then(|tag| om.outbound(tag))
            .is_some_and(|ob| ob.outbound_type() == TYPE_DNS);
        if is_dns {
            continue;
        }
        let mut conn = map_connection(snap);
        current.insert(conn.id.clone(), (conn.upload, conn.download));
        if elapsed > 0.0 {
            if let Some(&(prev_up, prev_dn)) = previous.get(&conn.id) {
                conn.upload_speed = ((conn.upload - prev_up).max(0) as f64 / elapsed) as i64;
                conn.download_speed = ((conn.download - prev_dn).max(0) as f64 / elapsed) as i64;
            }
        }
        connections.push(conn);
    }

    connections.sort_by(|a, b| {
        b.started_at
            .cmp(&a.started_at)
            .then_with(|| a.id.cmp(&b.id))
    });
    *previous = current;
    *prev_at = Some(now);

    ConnectionList {
        connections,
        upload_total: conn_mgr.total_upload() as i64,
        download_total: conn_mgr.total_download() as i64,
        find_process,
    }
}

pub fn spawn_connections_listener(
    mgr: Arc<CoreManager>,
    req: ConnectionsRequest,
    tx: mpsc::Sender<Result<ConnectionList, Status>>,
) {
    let interval_ms = if req.interval_ms > 0 {
        (req.interval_ms as u64).max(CONNECTIONS_MIN_INTERVAL_MS)
    } else {
        CONNECTIONS_DEFAULT_INTERVAL_MS
    };

    tokio::spawn(async move {
        let box_inst = match mgr.box_instance() {
            Some(b) => b,
            None => {
                let mut core_rx = mgr.core_info_tx.subscribe();
                let deadline = tokio::time::Instant::now() + CONNECTIONS_READY_WAIT;
                let mut found = None;
                loop {
                    if let Some(b) = mgr.box_instance() {
                        found = Some(b);
                        break;
                    }
                    tokio::select! {
                        _ = tx.closed() => return,
                        _ = tokio::time::sleep_until(deadline) => break,
                        res = core_rx.recv() => {
                            if matches!(res, Err(broadcast::error::RecvError::Closed)) {
                                break;
                            }
                        }
                    }
                }
                match found {
                    Some(b) => b,
                    None => {
                        let _ = tx.send(Err(Status::unavailable("service not ready"))).await;
                        return;
                    }
                }
            }
        };

        let find_process = box_inst
            .running_options()
            .route
            .as_ref()
            .is_some_and(|r| r.find_process);
        let run_cancel = mgr.run_cancel.lock().clone();
        let mut previous: HashMap<String, (i64, i64)> = HashMap::new();
        let mut prev_at: Option<Instant> = None;
        let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let mut first_tick = true;
        loop {
            if first_tick {
                first_tick = false;
                ticker.tick().await;
            } else {
                tokio::select! {
                    _ = tx.closed() => break,
                    _ = run_cancel.cancelled() => break,
                    _ = ticker.tick() => {}
                }
            }
            let same_box = mgr
                .box_instance()
                .is_some_and(|cur| Arc::ptr_eq(&cur, &box_inst));
            if !same_box || run_cancel.is_cancelled() {
                break;
            }
            let list = snapshot_connection_list(
                &box_inst,
                find_process,
                &mut previous,
                &mut prev_at,
                Instant::now(),
            );
            if tx.send(Ok(list)).await.is_err() {
                break;
            }
        }
    });
}

pub fn close_connection(
    mgr: &CoreManager,
    req: &CloseConnectionRequest,
) -> Result<HResponse, Status> {
    let Some(box_inst) = mgr.box_instance() else {
        return Err(Status::failed_precondition("service not started"));
    };
    let conn_mgr = box_inst.router().connection_manager();
    if req.all {
        conn_mgr.close_all_connections();
        return Ok(HResponse {
            code: ResponseCode::Ok as i32,
            message: String::new(),
        });
    }
    if Uuid::parse_str(req.id.trim()).is_err() {
        return Err(Status::invalid_argument("bad connection id"));
    }
    let _ = conn_mgr.close_connection(req.id.trim());
    Ok(HResponse {
        code: ResponseCode::Ok as i32,
        message: String::new(),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RouteTarget {
    pub domain: String,
    pub address: Option<IpAddr>,
    pub port: u16,
    pub network: String,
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

pub(crate) fn parse_route_target(req: &RouteTestRequest) -> Result<RouteTarget, String> {
    let network = match req.network.trim().to_ascii_lowercase().as_str() {
        "" | "tcp" => "tcp".to_string(),
        "udp" => "udp".to_string(),
        _ => return Err("network must be tcp or udp".to_string()),
    };
    let text = req.target.trim();
    let mut port: u16 = 0;
    if req.port > 0 {
        if req.port > 65535 {
            return Err("port out of range".to_string());
        }
        port = req.port as u16;
    }

    let host = if text.contains("://") {
        let parsed = Url::parse(text).map_err(|_| format!("not a URL: {text}"))?;
        let Some(h) = parsed.host_str().filter(|s| !s.is_empty()) else {
            return Err(format!("not a URL: {text}"));
        };
        if let Some(p) = parsed.port() {
            port = p;
        } else if port == 0 && matches!(parsed.scheme().to_ascii_lowercase().as_str(), "http" | "ws")
        {
            port = 80;
        }
        h.trim_start_matches('[').trim_end_matches(']').to_string()
    } else if text.starts_with('[') {
        if let Some(end) = text.find(']') {
            let inner = &text[1..end];
            let rest = &text[end + 1..];
            if let Some(port_str) = rest.strip_prefix(':') {
                port = port_str
                    .parse::<u16>()
                    .map_err(|_| format!("bad port in {text}"))?;
            } else if !rest.is_empty() {
                return Err(format!("not a domain or an IP address: {text}"));
            }
            inner.to_string()
        } else {
            return Err(format!("not a domain or an IP address: {text}"));
        }
    } else if text.matches(':').count() == 1 {
        let (h, port_str) = text.split_once(':').expect("single colon");
        port = port_str
            .parse::<u16>()
            .map_err(|_| format!("bad port in {text}"))?;
        h.to_string()
    } else {
        text.to_string()
    };

    if port == 0 {
        port = 443;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(RouteTarget {
            domain: String::new(),
            address: Some(unmap_ipv4(ip)),
            port,
            network,
        });
    }
    let domain = host.trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty()
        || domain.contains([' ', '/', '\\', '@'])
        || !is_valid_domain_name(&domain)
    {
        return Err(format!("not a domain or an IP address: {text}"));
    }
    Ok(RouteTarget {
        domain,
        address: None,
        port,
        network,
    })
}

fn probe_process(raw: &str) -> Option<ProcessInfo> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let name = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .to_string();
    Some(ProcessInfo {
        user_id: -1,
        process_name: name,
        process_path: trimmed.to_string(),
        package_names: vec![trimmed.to_string()],
        ..Default::default()
    })
}

fn probe_inbound(box_inst: &SingBox) -> Option<(String, String)> {
    let opts = box_inst.running_options();
    let mut proxy: Option<(String, String)> = None;
    for ib in &opts.inbounds {
        match ib.inbound_type.as_str() {
            TYPE_TUN => return Some((ib.tag.clone(), ib.inbound_type.clone())),
            TYPE_MIXED | TYPE_SOCKS | TYPE_HTTP if proxy.is_none() => {
                proxy = Some((ib.tag.clone(), ib.inbound_type.clone()));
            }
            _ => {}
        }
    }
    proxy.or_else(|| {
        opts.inbounds
            .first()
            .map(|ib| (ib.tag.clone(), ib.inbound_type.clone()))
    })
}

async fn probe_dns(
    box_inst: &SingBox,
    cancel: &CancelToken,
    base_ctx: &InboundContext,
    domain: &str,
) -> (Vec<IpAddr>, Option<String>) {
    let mut addresses = Vec::new();
    let mut errs = Vec::new();
    let base_dns_ctx = InboundContext {
        inbound: base_ctx.inbound.clone(),
        inbound_type: base_ctx.inbound_type.clone(),
        process_info: base_ctx.process_info.clone(),
        network: "udp".to_string(),
        destination: Socksaddr::from_ip(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53),
        protocol: "dns".to_string(),
        domain: domain.to_string(),
        ..Default::default()
    };

    for qtype in [QTYPE_A, QTYPE_AAAA] {
        let Ok(query) = encode_query(random_query_id(), domain, qtype) else {
            continue;
        };
        let mut q_ctx = base_dns_ctx.clone();
        q_ctx.query_type = qtype;
        match Router::hijack_dns_packet(box_inst.router().as_ref(), cancel, &query, &q_ctx).await {
            Ok(wire) => match decode_response(&wire) {
                Some(parsed) if parsed.rcode == 0 => {
                    addresses.extend(parsed.addresses);
                }
                Some(parsed) => errs.push(rcode_name(parsed.rcode).to_string()),
                None => errs.push("malformed DNS response".to_string()),
            },
            Err(e) => errs.push(e.to_string()),
        }
    }

    if !addresses.is_empty() {
        (addresses, None)
    } else if !errs.is_empty() {
        (addresses, Some(errs.join("; ")))
    } else {
        (addresses, Some(format!("no address for {domain}")))
    }
}

pub async fn test_route(mgr: &CoreManager, req: &RouteTestRequest) -> RouteTestResponse {
    let mut resp = RouteTestResponse {
        rule_index: -1,
        ..Default::default()
    };
    let target = match parse_route_target(req) {
        Ok(t) => t,
        Err(e) => {
            resp.error = e;
            return resp;
        }
    };
    resp.domain = target.domain.clone();

    let Some(box_inst) = mgr.box_instance() else {
        resp.error = "service not started".to_string();
        return resp;
    };

    let mut metadata = InboundContext {
        network: target.network.clone(),
        process_info: probe_process(&req.process),
        ..Default::default()
    };
    if let Some((tag, ty)) = probe_inbound(&box_inst) {
        metadata.inbound = tag.clone();
        metadata.inbound_type = ty;
        resp.inbound = tag;
    }

    let cancel = mgr.run_cancel.lock().child();
    let trace = Arc::new(DnsTrace::new());
    let fut = with_dns_trace(Arc::clone(&trace), async {
        let mut destination = match target.address {
            Some(ip) => Socksaddr::from_ip(ip, target.port),
            None => Socksaddr {
                host: SocksHost::Fqdn(target.domain.clone()),
                port: target.port,
            },
        };
        if !target.domain.is_empty() && metadata.inbound_type == TYPE_TUN {
            let (addrs, dns_err) = probe_dns(&box_inst, &cancel, &metadata, &target.domain).await;
            resp.addresses = addrs.iter().map(ToString::to_string).collect();
            if let Some(err) = dns_err {
                resp.dns_error = err;
            }
            if let Some(&first) = addrs.first() {
                destination = Socksaddr::from_ip(first, target.port);
            }
        }
        if !target.domain.is_empty() {
            metadata.domain = target.domain.clone();
        }
        metadata.destination = destination.clone();
        resp.destination = destination.to_string();

        let probe = box_inst.probe_route(&cancel, metadata).await;
        resp.rule_index = probe.rule_index;
        if let Some(rule) = probe.rule {
            resp.rule = rule;
        }
        resp.action = probe.action;
        resp.outbound = probe.outbound;
        resp.chain = probe.chain;
        if let Some(err) = probe.error {
            resp.error = err;
        }

        let mut rules = trace.rules();
        for r in probe.dns_rules {
            if !rules.contains(&r) {
                rules.push(r);
            }
        }
        let mut servers = trace.servers();
        for s in probe.dns_servers {
            if !servers.contains(&s) {
                servers.push(s);
            }
        }
        resp.dns_rules = rules
            .into_iter()
            .map(|r| RouteTestDnsRule {
                index: r.index,
                rule: r.rule,
                action: r.action,
            })
            .collect();
        resp.dns_servers = servers
            .into_iter()
            .map(|s| RouteTestDnsServer {
                tag: s.tag,
                r#type: s.server_type,
            })
            .collect();
        resp
    });

    let timed = tokio::time::timeout(ROUTE_TEST_TIMEOUT, fut).await;
    match timed {
        Ok(r) => r,
        Err(_) => {
            cancel.cancel();
            RouteTestResponse {
                domain: target.domain,
                rule_index: -1,
                error: "route test timed out".to_string(),
                ..Default::default()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_route_target_handles_domains_ips_urls_and_errors() {
        let req = |target: &str, port: u32, network: &str| RouteTestRequest {
            target: target.into(),
            port,
            network: network.into(),
            process: String::new(),
        };

        let d = parse_route_target(&req("Example.COM.", 0, "")).unwrap();
        assert_eq!(d.domain, "example.com");
        assert_eq!(d.port, 443);
        assert_eq!(d.network, "tcp");

        let u = parse_route_target(&req("http://example.org/path", 0, "udp")).unwrap();
        assert_eq!(u.domain, "example.org");
        assert_eq!(u.port, 80);
        assert_eq!(u.network, "udp");

        let hp = parse_route_target(&req("example.org:8443", 80, "tcp")).unwrap();
        assert_eq!(hp.port, 8443);

        let v6 = parse_route_target(&req("2001:4860:4860::8888", 53, "udp")).unwrap();
        assert_eq!(v6.address, Some("2001:4860:4860::8888".parse().unwrap()));
        assert_eq!(v6.port, 53);

        let v6p = parse_route_target(&req("[::1]:9000", 0, "tcp")).unwrap();
        assert_eq!(v6p.address, Some("::1".parse().unwrap()));
        assert_eq!(v6p.port, 9000);

        assert!(parse_route_target(&req("example.com", 70000, "tcp")).is_err());
        assert!(parse_route_target(&req("example.com", 443, "icmp")).is_err());
        assert!(parse_route_target(&req("not a domain", 443, "tcp")).is_err());
    }
}
