//! `FetchUrl` and `DownloadFile` handlers with running-connection-first and mirror/fragment
//! fallbacks (`v2/hcore/fetch_{url,download,vpn,ways}.go`, `5bd311b1` + `399b0079`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{ACCEPT, ACCEPT_LANGUAGE, CONNECTION, CONTENT_LENGTH, HOST, LOCATION, USER_AGENT};
use http::{HeaderName, HeaderValue, Request};
use http_body_util::{BodyExt, Empty};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use rand::RngCore;
use sing::socks::{SocksClient, SocksVersion};
use sing::{
    BoxStream, CancelToken, Dialer, SocksHost, Socksaddr, SystemDialer, TlsClientOptions,
    UtlsFingerprint,
};
use sing_box_common::dialer::FinalMaskChain;
use sing_box_common::secret;
use sing_box_option::tls::TLSFragmentOptions;
use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, lookup_host};
use tokio::sync::mpsc;
use tonic::Status;
use url::Url;

use crate::dns_wire::{QTYPE_A, QTYPE_AAAA, rcode_name, udp_exchange};
use crate::proto::hcore::{
    DownloadFileProgress, DownloadFileRequest, FetchUrlError, FetchUrlRequest, FetchUrlResponse,
    HttpHeader, LogLevel, LogType,
};
use crate::state::CoreManager;

pub const DEFAULT_FETCH_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_FETCH_BODY_BYTES: usize = 16 * 1024 * 1024;
const DOWNLOAD_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const DOWNLOAD_PROGRESS_EVERY: Duration = Duration::from_millis(200);
const MAX_REDIRECTS: usize = 10;
const TUN_DNS_SERVER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);

const GITHUB_HOSTS: &[&str] = &[
    "github.com",
    "api.github.com",
    "raw.githubusercontent.com",
    "gist.githubusercontent.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "codeload.github.com",
];

const JSDELIVR_BASE: &str = "https://cdn.jsdelivr.net/gh/";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FetchWay {
    pub name: &'static str,
    pub url: String,
    pub fragment: bool,
    pub proxy: Option<String>,
    pub vpn: bool,
    pub app_headers: bool,
}

enum AttemptControl {
    Response(FetchUrlResponse),
    Stop(Status),
}

struct TempFileGuard(Option<PathBuf>);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

pub(crate) fn is_github_url(u: &Url) -> bool {
    let Some(host) = u.host_str() else {
        return false;
    };
    GITHUB_HOSTS.iter().any(|h| h.eq_ignore_ascii_case(host))
}

pub(crate) fn jsdelivr_url(u: &Url) -> Option<String> {
    let host = u.host_str()?.to_ascii_lowercase();
    let trimmed = u.path().trim_matches('/');
    let parts: Vec<&str> = if trimmed.is_empty() {
        Vec::new()
    } else {
        trimmed.split('/').collect()
    };
    let (user, repo, mut rest): (&str, &str, &[&str]) = match host.as_str() {
        "raw.githubusercontent.com" => {
            if parts.len() < 4 {
                return None;
            }
            (parts[0], parts[1], &parts[2..])
        }
        "github.com" => {
            if parts.len() < 5 || (parts[2] != "raw" && parts[2] != "blob") {
                return None;
            }
            (parts[0], parts[1], &parts[3..])
        }
        _ => return None,
    };
    if rest.len() >= 3 && rest[0] == "refs" && (rest[1] == "heads" || rest[1] == "tags") {
        rest = &rest[2..];
    }
    if rest.len() < 2 || user.is_empty() || repo.is_empty() || rest[0].is_empty() {
        return None;
    }
    Some(format!(
        "{JSDELIVR_BASE}{user}/{repo}@{}/{}",
        rest[0],
        rest[1..].join("/")
    ))
}

pub(crate) fn github_proxy_url(proxy: &str, raw_url: &str) -> Result<Option<String>, String> {
    let trimmed = proxy.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let parsed = Url::parse(trimmed).ok();
    let valid = parsed.as_ref().is_some_and(|u| {
        (u.scheme() == "https" || u.scheme() == "http") && u.host_str().is_some_and(|h| !h.is_empty())
    });
    if !valid || trimmed.contains('?') || trimmed.contains('#') {
        return Err(
            "github proxy: give an http(s) address such as https://mirror.example/, without a query or fragment"
                .to_string(),
        );
    }
    if trimmed.ends_with('/') {
        Ok(Some(format!("{trimmed}{raw_url}")))
    } else {
        Ok(Some(format!("{trimmed}/{raw_url}")))
    }
}

pub(crate) fn github_fallback_needed(error: i32, status_code: i32) -> bool {
    if error != FetchUrlError::None as i32 {
        return true;
    }
    matches!(status_code, 403 | 429 | 451) || status_code >= 500
}

pub(crate) fn fragment_fallback_needed(error: i32) -> bool {
    matches!(
        FetchUrlError::try_from(error),
        Ok(FetchUrlError::Timeout
            | FetchUrlError::Reset
            | FetchUrlError::Tls
            | FetchUrlError::Other)
    )
}

pub(crate) fn fetch_ways(
    direct: &Url,
    encrypted: bool,
    github_proxy: &str,
    proxy: &str,
    vpn: bool,
) -> (Vec<FetchWay>, bool, Option<String>) {
    let mut ways = Vec::new();
    let direct_str = direct.as_str().to_string();
    let trimmed_proxy = proxy.trim();
    if vpn {
        ways.push(FetchWay {
            name: "vpn",
            url: direct_str.clone(),
            fragment: false,
            proxy: None,
            vpn: true,
            app_headers: true,
        });
    } else if !trimmed_proxy.is_empty() {
        ways.push(FetchWay {
            name: "proxy",
            url: direct_str.clone(),
            fragment: false,
            proxy: Some(trimmed_proxy.to_string()),
            vpn: false,
            app_headers: true,
        });
    }
    ways.push(FetchWay {
        name: "direct",
        url: direct_str.clone(),
        fragment: false,
        proxy: None,
        vpn: false,
        app_headers: true,
    });

    let has_user_info = !direct.username().is_empty() || direct.password().is_some();
    if is_github_url(direct) && !encrypted && direct.query().is_none() && !has_user_info {
        if let Some(mirror) = jsdelivr_url(direct) {
            ways.push(FetchWay {
                name: "jsdelivr",
                url: mirror,
                fragment: true,
                proxy: None,
                vpn: false,
                app_headers: false,
            });
        }
        let proxy_err = match github_proxy_url(github_proxy, &direct_str) {
            Ok(Some(proxied)) => {
                ways.push(FetchWay {
                    name: "github-proxy",
                    url: proxied,
                    fragment: false,
                    proxy: None,
                    vpn: false,
                    app_headers: false,
                });
                None
            }
            Ok(None) => None,
            Err(e) => Some(e),
        };
        return (ways, true, proxy_err);
    }

    if direct.scheme() == "https" {
        ways.push(FetchWay {
            name: "fragment",
            url: direct_str,
            fragment: true,
            proxy: None,
            vpn: false,
            app_headers: true,
        });
    }
    (ways, false, None)
}

fn share_of_time_left(left: Duration, ways: &[FetchWay], idx: usize) -> Duration {
    let remaining = (ways.len().saturating_sub(idx)).max(1) as u32;
    let share = if idx + 1 < ways.len() {
        match ways[idx].name {
            "vpn" | "proxy" => left / 2,
            "direct" => left.saturating_mul(2) / 3,
            _ => left / remaining,
        }
    } else {
        left / remaining
    };
    if !left.is_zero() && share.is_zero() {
        Duration::from_millis(1)
    } else {
        share
    }
}

fn subscription_target(raw: &str) -> Result<(String, bool), String> {
    let trimmed = raw.trim();
    if !secret::is_sealed(trimmed) {
        return Ok((trimmed.to_string(), false));
    }
    let plain = secret::open(trimmed, "").map_err(|e| e.to_string())?;
    let text = std::str::from_utf8(&plain)
        .map_err(|_| "the encrypted content is not a subscription link".to_string())?
        .trim()
        .to_string();
    if text.contains('\n') || (!text.starts_with("http://") && !text.starts_with("https://")) {
        return Err("the encrypted content is not a subscription link".to_string());
    }
    Ok((text, true))
}

fn validate_url(raw: &str, encrypted: bool) -> Result<Url, Status> {
    let parsed = Url::parse(raw).map_err(|e| {
        if encrypted {
            Status::invalid_argument("the encrypted subscription link is not valid")
        } else {
            Status::invalid_argument(format!("invalid url: {e}"))
        }
    })?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        if encrypted {
            return Err(Status::invalid_argument(
                "the encrypted subscription link is not valid",
            ));
        }
        return Err(Status::invalid_argument(format!(
            "unsupported scheme {:?}",
            parsed.scheme()
        )));
    }
    if parsed.host_str().is_none_or(|h| h.is_empty()) {
        if encrypted {
            return Err(Status::invalid_argument(
                "the encrypted subscription link is not valid",
            ));
        }
        return Err(Status::invalid_argument("missing host"));
    }
    Ok(parsed)
}

fn validate_headers(headers: &[HttpHeader]) -> Result<Vec<(HeaderName, HeaderValue)>, Status> {
    let mut out = Vec::with_capacity(headers.len());
    for h in headers {
        let name = HeaderName::from_bytes(h.name.as_bytes())
            .map_err(|_| Status::invalid_argument(format!("invalid header {:?}", h.name)))?;
        let val = HeaderValue::from_str(&h.value)
            .map_err(|_| Status::invalid_argument(format!("invalid header {:?}", h.name)))?;
        out.push((name, val));
    }
    Ok(out)
}

fn format_host_header(raw_host: &str, port: u16, is_https: bool) -> String {
    if (is_https && port == 443) || (!is_https && port == 80) {
        raw_host.to_string()
    } else {
        format!("{raw_host}:{port}")
    }
}

fn socksaddr_for(bare_host: &str, port: u16) -> Socksaddr {
    if let Ok(ip) = bare_host.parse::<IpAddr>() {
        Socksaddr::from_ip(ip, port)
    } else {
        Socksaddr {
            host: SocksHost::Fqdn(bare_host.to_string()),
            port,
        }
    }
}

fn error_name(code: i32) -> &'static str {
    match FetchUrlError::try_from(code) {
        Ok(FetchUrlError::None) => "none",
        Ok(FetchUrlError::Timeout) => "timeout",
        Ok(FetchUrlError::Dns) => "dns",
        Ok(FetchUrlError::Refused) => "refused",
        Ok(FetchUrlError::Reset) => "reset",
        Ok(FetchUrlError::Unreachable) => "unreachable",
        Ok(FetchUrlError::Tls) => "tls",
        Ok(FetchUrlError::Certificate) => "certificate",
        Ok(FetchUrlError::TooLarge) => "too_large",
        _ => "other",
    }
}

fn describe_failure(resp: &FetchUrlResponse) -> String {
    if resp.error == FetchUrlError::None as i32 {
        format!("HTTP {}", resp.status_code)
    } else {
        format!("{} {}", error_name(resp.error), resp.error_detail)
    }
}

fn make_error_response(kind: FetchUrlError, detail: impl Into<String>) -> FetchUrlResponse {
    FetchUrlResponse {
        status_code: 0,
        headers: Vec::new(),
        body: Vec::new(),
        error: kind as i32,
        error_detail: detail.into(),
        via: String::new(),
    }
}

fn classify_io_err(e: &std::io::Error) -> (FetchUrlError, String) {
    use std::io::ErrorKind;
    let msg = e.to_string();
    let lower = msg.to_ascii_lowercase();
    let kind = match e.kind() {
        ErrorKind::TimedOut => FetchUrlError::Timeout,
        ErrorKind::ConnectionRefused => FetchUrlError::Refused,
        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted => FetchUrlError::Reset,
        ErrorKind::HostUnreachable | ErrorKind::NetworkUnreachable => FetchUrlError::Unreachable,
        _ if lower.contains("dns")
            || lower.contains("lookup")
            || lower.contains("resolve")
            || lower.contains("failed to lookup address")
            || lower.contains("no such host") =>
        {
            FetchUrlError::Dns
        }
        _ => FetchUrlError::Other,
    };
    (kind, msg)
}

fn classify_tls_err(e: &std::io::Error) -> (FetchUrlError, String) {
    let msg = e.to_string();
    let lower = msg.to_ascii_lowercase();
    let kind = if lower.contains("certificate")
        || lower.contains("unknownissuer")
        || lower.contains("cert verify")
    {
        FetchUrlError::Certificate
    } else if e.kind() == std::io::ErrorKind::TimedOut {
        FetchUrlError::Timeout
    } else if matches!(
        e.kind(),
        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
    ) {
        FetchUrlError::Reset
    } else {
        FetchUrlError::Tls
    };
    (kind, msg)
}

async fn lookup_through_vpn(server: SocketAddr, bare_host: &str) -> Result<Vec<IpAddr>, String> {
    if let Ok(ip) = bare_host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let mut errs = Vec::new();
    for (qtype, label) in [(QTYPE_A, "A"), (QTYPE_AAAA, "AAAA")] {
        match udp_exchange(server, bare_host, qtype, Duration::from_secs(5)).await {
            Ok(resp) => {
                if resp.rcode != 0 {
                    errs.push(format!("{label}: {}", rcode_name(resp.rcode)));
                } else if !resp.addresses.is_empty() {
                    return Ok(resp.addresses);
                }
            }
            Err(e) => errs.push(e.to_string()),
        }
    }
    if errs.is_empty() {
        errs.push("no address".to_string());
    }
    Err(format!("through the VPN: {}", errs.join("; ")))
}

async fn dial_way_stream(
    mgr: &CoreManager,
    way: &FetchWay,
    cancel: &CancelToken,
    bare_host: &str,
    port: u16,
) -> Result<BoxStream, (FetchUrlError, String)> {
    if way.vpn {
        if let Some(box_inst) = mgr.box_instance() {
            let om = box_inst.outbound_manager();
            let Some(out) = om.default_outbound().or_else(|| om.outbound("select")) else {
                return Err((
                    FetchUrlError::Other,
                    "vpn: the connection has no default outbound".to_string(),
                ));
            };
            let dest = socksaddr_for(bare_host, port);
            return out
                .dial_stream(cancel, &dest)
                .await
                .map_err(|e| classify_io_err(&e));
        }
        let addrs = lookup_through_vpn(TUN_DNS_SERVER, bare_host)
            .await
            .map_err(|e| (FetchUrlError::Dns, e))?;
        let mut last_err = None;
        for ip in addrs {
            match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((ip, port)))
                .await
            {
                Ok(Ok(tcp)) => {
                    let _ = tcp.set_nodelay(true);
                    return Ok(Box::new(tcp) as BoxStream);
                }
                Ok(Err(e)) => last_err = Some(classify_io_err(&e)),
                Err(_) => {
                    last_err = Some((FetchUrlError::Timeout, "connect timed out".to_string()))
                }
            }
        }
        return Err(last_err.unwrap_or((FetchUrlError::Dns, "no address".to_string())));
    }

    if let Some(ref proxy_url) = way.proxy {
        let parsed = Url::parse(proxy_url).map_err(|_| {
            (
                FetchUrlError::Other,
                "proxy: give socks5://[user:password@]host:port".to_string(),
            )
        })?;
        let Some(p_host) = parsed.host_str().filter(|h| !h.is_empty()) else {
            return Err((
                FetchUrlError::Other,
                "proxy: give socks5://[user:password@]host:port".to_string(),
            ));
        };
        let Some(p_port) = parsed.port() else {
            return Err((
                FetchUrlError::Other,
                "proxy: give socks5://[user:password@]host:port".to_string(),
            ));
        };
        if parsed.scheme() != "socks5" {
            return Err((
                FetchUrlError::Other,
                "proxy: give socks5://[user:password@]host:port".to_string(),
            ));
        }
        let bare_proxy_host = p_host.trim_start_matches('[').trim_end_matches(']');
        let proxy_addr = socksaddr_for(bare_proxy_host, p_port);
        let client = SocksClient::new(
            SystemDialer::new(),
            proxy_addr,
            SocksVersion::V5,
            parsed.username().to_string(),
            parsed.password().unwrap_or("").to_string(),
        );
        let dest = socksaddr_for(bare_host, port);
        return client
            .dial_stream(cancel, &dest)
            .await
            .map_err(|e| classify_io_err(&e));
    }

    if way.fragment {
        let (size, sleep) = {
            let hopt = mgr.hiddify_options.read();
            let sz = if hopt.tls_tricks.fragment_size.is_empty() {
                "10-100".to_string()
            } else {
                hopt.tls_tricks.fragment_size.clone()
            };
            let sl = if hopt.tls_tricks.fragment_sleep.is_empty() {
                "50-200".to_string()
            } else {
                hopt.tls_tricks.fragment_sleep.clone()
            };
            (sz, sl)
        };
        let frag_opts = TLSFragmentOptions {
            enabled: true,
            size,
            sleep,
            ..Default::default()
        };
        let chain = FinalMaskChain::from_options(None, &frag_opts)
            .map_err(|e| (FetchUrlError::Other, e))?;
        let addrs: Vec<SocketAddr> = lookup_host((bare_host, port))
            .await
            .map_err(|e| (FetchUrlError::Dns, e.to_string()))?
            .collect();
        let mut last_err = None;
        for addr in addrs {
            match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(addr)).await {
                Ok(Ok(tcp)) => {
                    let _ = tcp.set_nodelay(true);
                    return Ok(chain.wrap_stream(Box::new(tcp) as BoxStream));
                }
                Ok(Err(e)) => last_err = Some(classify_io_err(&e)),
                Err(_) => {
                    last_err = Some((FetchUrlError::Timeout, "connect timed out".to_string()))
                }
            }
        }
        return Err(last_err.unwrap_or((FetchUrlError::Dns, "no address".to_string())));
    }

    let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((bare_host, port)))
        .await
        .map_err(|_| (FetchUrlError::Timeout, "connect timed out".to_string()))?
        .map_err(|e| classify_io_err(&e))?;
    let _ = tcp.set_nodelay(true);
    Ok(Box::new(tcp) as BoxStream)
}

async fn send_http1<S>(
    stream: S,
    req: Request<Empty<Bytes>>,
) -> Result<http::Response<Incoming>, (FetchUrlError, String)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| (FetchUrlError::Other, e.to_string()))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender.send_request(req).await.map_err(|e| {
        let msg = e.to_string();
        if e.is_timeout() {
            (FetchUrlError::Timeout, msg)
        } else if e.is_incomplete_message() || e.is_closed() {
            (FetchUrlError::Reset, msg)
        } else {
            (FetchUrlError::Other, msg)
        }
    })
}

async fn open_http_response(
    mgr: &CoreManager,
    way: &FetchWay,
    cancel: &CancelToken,
    user_agent: &str,
    extra_headers: &[(HeaderName, HeaderValue)],
) -> Result<http::Response<Incoming>, (FetchUrlError, String)> {
    let mut current = Url::parse(&way.url)
        .map_err(|_| (FetchUrlError::Other, "invalid url".to_string()))?;

    for _hop in 0..=MAX_REDIRECTS {
        let is_https = match current.scheme() {
            "https" => true,
            "http" => false,
            _ => return Err((FetchUrlError::Other, "unsupported scheme".to_string())),
        };
        let Some(raw_host) = current.host_str().map(str::to_string) else {
            return Err((FetchUrlError::Other, "missing host".to_string()));
        };
        let bare_host = raw_host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let port = current.port().unwrap_or(if is_https { 443 } else { 80 });

        let stream = dial_way_stream(mgr, way, cancel, &bare_host, port).await?;

        let path_q = match current.query() {
            Some(q) => format!("{}?{q}", current.path()),
            None => current.path().to_string(),
        };
        let mut builder = Request::builder()
            .method("GET")
            .uri(if path_q.is_empty() { "/" } else { &path_q })
            .header(HOST, format_host_header(&raw_host, port, is_https))
            .header(ACCEPT, "*/*")
            .header(ACCEPT_LANGUAGE, "en-US,en;q=0.9")
            .header(CONNECTION, "close");
        if !user_agent.is_empty() {
            builder = builder.header(USER_AGENT, user_agent);
        }
        if way.app_headers {
            for (name, val) in extra_headers {
                if name != &HOST && name != &CONNECTION {
                    builder = builder.header(name, val);
                }
            }
        }
        let http_req = builder
            .body(Empty::<Bytes>::new())
            .map_err(|e| (FetchUrlError::Other, e.to_string()))?;

        let resp = if is_https {
            let is_ip = bare_host.parse::<IpAddr>().is_ok();
            let connector = TlsClientOptions {
                server_name: bare_host,
                alpn: vec![b"http/1.1".to_vec()],
                utls_fingerprint: if is_ip {
                    None
                } else {
                    Some(UtlsFingerprint::Chrome)
                },
                handshake_timeout: Duration::from_secs(15),
                ..Default::default()
            }
            .build()
            .map_err(|e| (FetchUrlError::Tls, e.to_string()))?;
            let tls_stream = connector
                .connect(cancel, stream)
                .await
                .map_err(|e| classify_tls_err(&e))?;
            send_http1(tls_stream, http_req).await?
        } else {
            send_http1(stream, http_req).await?
        };

        let code = resp.status().as_u16();
        if matches!(code, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok()) {
                if let Ok(next) = current.join(loc) {
                    current = next;
                    continue;
                }
            }
        }
        return Ok(resp);
    }

    Err((FetchUrlError::Other, "too many redirects".to_string()))
}

async fn fetch_url_way(
    mgr: &CoreManager,
    way: &FetchWay,
    budget: Duration,
    user_agent: &str,
    extra_headers: &[(HeaderName, HeaderValue)],
) -> FetchUrlResponse {
    let cancel = CancelToken::new();
    let res = tokio::time::timeout(budget, async {
        let resp = open_http_response(mgr, way, &cancel, user_agent, extra_headers).await?;
        let status_code = resp.status().as_u16() as i32;
        let mut headers = Vec::with_capacity(resp.headers().len());
        for (k, v) in resp.headers().iter() {
            if let Ok(val) = v.to_str() {
                headers.push(HttpHeader {
                    name: k.as_str().to_ascii_lowercase(),
                    value: val.to_string(),
                });
            }
        }
        let mut body = Vec::new();
        let mut incoming = resp.into_body();
        while let Some(frame_res) = incoming.frame().await {
            let frame = frame_res.map_err(|e| (FetchUrlError::Other, e.to_string()))?;
            if let Ok(data) = frame.into_data() {
                if body.len() + data.len() > MAX_FETCH_BODY_BYTES {
                    return Err((
                        FetchUrlError::TooLarge,
                        format!("body over {MAX_FETCH_BODY_BYTES} bytes"),
                    ));
                }
                body.extend_from_slice(&data);
            }
        }
        Ok(FetchUrlResponse {
            status_code,
            headers,
            body,
            error: FetchUrlError::None as i32,
            error_detail: String::new(),
            via: String::new(),
        })
    })
    .await;

    match res {
        Ok(Ok(r)) => r,
        Ok(Err((kind, detail))) => make_error_response(kind, detail),
        Err(_) => {
            cancel.cancel();
            make_error_response(FetchUrlError::Timeout, "request timed out")
        }
    }
}

pub async fn fetch_url(
    mgr: &Arc<CoreManager>,
    req: &FetchUrlRequest,
) -> Result<FetchUrlResponse, Status> {
    let (target, encrypted) = subscription_target(&req.url).map_err(Status::invalid_argument)?;
    let direct_url = validate_url(&target, encrypted)?;
    let extra_headers = validate_headers(&req.headers)?;

    let total_timeout = if req.timeout_ms > 0 {
        Duration::from_millis(req.timeout_ms as u64)
    } else {
        DEFAULT_FETCH_TIMEOUT
    };
    let deadline = Instant::now() + total_timeout;

    let (ways, github, proxy_err) = fetch_ways(
        &direct_url,
        encrypted,
        &req.github_proxy,
        &req.proxy,
        req.vpn,
    );

    let mut first: Option<FetchUrlResponse> = None;
    let mut details: Vec<String> = Vec::new();
    for (idx, way) in ways.iter().enumerate() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        let budget = share_of_time_left(left, &ways, idx);
        let mut resp = fetch_url_way(mgr, way, budget, &req.user_agent, &extra_headers).await;
        let base_retry = if github {
            github_fallback_needed(resp.error, resp.status_code)
        } else {
            fragment_fallback_needed(resp.error)
        };
        let via_conn_failed =
            (way.vpn || way.proxy.is_some()) && resp.error != FetchUrlError::None as i32;
        if !base_retry && !via_conn_failed {
            resp.via = if resp.error == FetchUrlError::None as i32 {
                way.name.to_string()
            } else {
                String::new()
            };
            if idx > 0 {
                mgr.emit_log(
                    LogLevel::Info,
                    LogType::Core,
                    format!("download came {} after: {}", way.name, details.join("; ")),
                );
            }
            return Ok(resp);
        }
        details.push(format!("{}: {}", way.name, describe_failure(&resp)));
        if first.is_none() || way.name == "direct" {
            first = Some(resp);
        }
    }

    if let Some(err) = proxy_err {
        details.push(format!("github-proxy: {err}"));
    }
    let mut out = first
        .unwrap_or_else(|| make_error_response(FetchUrlError::Timeout, "request timed out"));
    out.via.clear();
    if details.len() > 1 {
        out.error_detail = details.join("; ");
    }
    Ok(out)
}

fn temp_download_path(dest: &Path) -> PathBuf {
    let mut suffix = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut suffix);
    let hex = format!(
        "{:02x}{:02x}{:02x}{:02x}",
        suffix[0], suffix[1], suffix[2], suffix[3]
    );
    PathBuf::from(format!("{}.{}.part", dest.display(), hex))
}

async fn download_way_to_file(
    mgr: &CoreManager,
    way: &FetchWay,
    user_agent: &str,
    dest_path: &Path,
    tx: &mpsc::Sender<Result<DownloadFileProgress, Status>>,
    last_sent: &mut Option<Instant>,
) -> (AttemptControl, i64, i64) {
    let cancel = CancelToken::new();
    let resp = match tokio::select! {
        _ = tx.closed() => {
            cancel.cancel();
            return (AttemptControl::Stop(Status::cancelled("cancelled")), 0, -1);
        }
        r = tokio::time::timeout(
            DOWNLOAD_IDLE_TIMEOUT,
            open_http_response(mgr, way, &cancel, user_agent, &[]),
        ) => r,
    } {
        Ok(Ok(r)) => r,
        Ok(Err((kind, detail))) => {
            return (
                AttemptControl::Response(make_error_response(kind, detail)),
                0,
                -1,
            );
        }
        Err(_) => {
            cancel.cancel();
            return (
                AttemptControl::Response(make_error_response(
                    FetchUrlError::Timeout,
                    format!("no data for {}s", DOWNLOAD_IDLE_TIMEOUT.as_secs()),
                )),
                0,
                -1,
            );
        }
    };

    let status_code = resp.status().as_u16() as i32;
    let total = resp
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<i64>().ok())
        .unwrap_or(-1);

    if !(200..=299).contains(&status_code) {
        return (
            AttemptControl::Response(FetchUrlResponse {
                status_code,
                headers: Vec::new(),
                body: Vec::new(),
                error: FetchUrlError::None as i32,
                error_detail: String::new(),
                via: String::new(),
            }),
            0,
            total,
        );
    }

    let tmp_path = temp_download_path(dest_path);
    let mut guard = TempFileGuard(Some(tmp_path.clone()));
    let mut file = match File::create(&tmp_path).await {
        Ok(f) => f,
        Err(e) => {
            return (
                AttemptControl::Stop(Status::failed_precondition(e.to_string())),
                0,
                -1,
            );
        }
    };

    let mut received: i64 = 0;
    let mut incoming = resp.into_body();
    loop {
        let next = tokio::select! {
            _ = tx.closed() => {
                cancel.cancel();
                return (AttemptControl::Stop(Status::cancelled("cancelled")), received, total);
            }
            r = tokio::time::timeout(DOWNLOAD_IDLE_TIMEOUT, incoming.frame()) => r,
        };
        let frame_opt = match next {
            Ok(opt) => opt,
            Err(_) => {
                cancel.cancel();
                return (
                    AttemptControl::Response(make_error_response(
                        FetchUrlError::Timeout,
                        format!("no data for {}s", DOWNLOAD_IDLE_TIMEOUT.as_secs()),
                    )),
                    received,
                    total,
                );
            }
        };
        let Some(frame_res) = frame_opt else {
            break;
        };
        let frame = match frame_res {
            Ok(f) => f,
            Err(e) => {
                return (
                    AttemptControl::Response(make_error_response(
                        FetchUrlError::Other,
                        e.to_string(),
                    )),
                    received,
                    total,
                );
            }
        };
        if let Ok(data) = frame.into_data() {
            if data.is_empty() {
                continue;
            }
            if let Err(e) = file.write_all(&data).await {
                return (
                    AttemptControl::Stop(Status::failed_precondition(e.to_string())),
                    received,
                    total,
                );
            }
            received += data.len() as i64;
            let should_send = last_sent
                .is_none_or(|prev| prev.elapsed() >= DOWNLOAD_PROGRESS_EVERY);
            if should_send {
                *last_sent = Some(Instant::now());
                let msg = DownloadFileProgress {
                    received,
                    total,
                    done: false,
                    error: FetchUrlError::None as i32,
                    error_detail: String::new(),
                    status_code: 0,
                    via: String::new(),
                };
                if tx.send(Ok(msg)).await.is_err() {
                    cancel.cancel();
                    return (
                        AttemptControl::Stop(Status::cancelled("cancelled")),
                        received,
                        total,
                    );
                }
            }
        }
    }

    if total >= 0 && received != total {
        return (
            AttemptControl::Response(make_error_response(
                FetchUrlError::Other,
                "the connection closed before the whole file came",
            )),
            received,
            total,
        );
    }

    if let Err(e) = file.flush().await {
        return (
            AttemptControl::Stop(Status::failed_precondition(e.to_string())),
            received,
            total,
        );
    }
    drop(file);
    if let Err(e) = tokio::fs::rename(&tmp_path, dest_path).await {
        return (
            AttemptControl::Stop(Status::failed_precondition(e.to_string())),
            received,
            total,
        );
    }
    guard.0 = None;

    (
        AttemptControl::Response(FetchUrlResponse {
            status_code,
            headers: Vec::new(),
            body: Vec::new(),
            error: FetchUrlError::None as i32,
            error_detail: String::new(),
            via: String::new(),
        }),
        received,
        total,
    )
}

pub fn spawn_download_file(
    mgr: Arc<CoreManager>,
    req: DownloadFileRequest,
    tx: mpsc::Sender<Result<DownloadFileProgress, Status>>,
) -> Result<(), Status> {
    if req.path.is_empty() {
        return Err(Status::invalid_argument("no path"));
    }
    let direct_url = validate_url(req.url.trim(), false)?;
    let dest_path = PathBuf::from(&req.path);
    if let Some(parent) = dest_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| Status::invalid_argument(e.to_string()))?;
        }
    }

    tokio::spawn(async move {
        let (ways, github, proxy_err) = fetch_ways(
            &direct_url,
            false,
            &req.github_proxy,
            &req.proxy,
            req.vpn,
        );
        let mut last_sent: Option<Instant> = None;
        let mut first: Option<(FetchUrlResponse, i64, i64)> = None;
        let mut details: Vec<String> = Vec::new();
        let mut chosen: Option<(FetchUrlResponse, i64, i64)> = None;

        for (idx, way) in ways.iter().enumerate() {
            let (ctrl, received, total) = download_way_to_file(
                &mgr,
                way,
                &req.user_agent,
                &dest_path,
                &tx,
                &mut last_sent,
            )
            .await;
            let mut resp = match ctrl {
                AttemptControl::Response(r) => r,
                AttemptControl::Stop(status) => {
                    let _ = tx.send(Err(status)).await;
                    return;
                }
            };
            let base_retry = if github {
                github_fallback_needed(resp.error, resp.status_code)
            } else {
                fragment_fallback_needed(resp.error)
            };
            let via_conn_failed =
                (way.vpn || way.proxy.is_some()) && resp.error != FetchUrlError::None as i32;
            if !base_retry && !via_conn_failed {
                resp.via = if resp.error == FetchUrlError::None as i32 {
                    way.name.to_string()
                } else {
                    String::new()
                };
                if idx > 0 {
                    mgr.emit_log(
                        LogLevel::Info,
                        LogType::Core,
                        format!("download came {} after: {}", way.name, details.join("; ")),
                    );
                }
                chosen = Some((resp, received, total));
                break;
            }
            details.push(format!("{}: {}", way.name, describe_failure(&resp)));
            if first.is_none() || way.name == "direct" {
                first = Some((resp, received, total));
            }
        }

        let (mut final_resp, received, total) = match chosen {
            Some(v) => v,
            None => {
                if let Some(err) = proxy_err {
                    details.push(format!("github-proxy: {err}"));
                }
                let (mut r, rec, tot) = first.unwrap_or_else(|| {
                    (
                        make_error_response(FetchUrlError::Other, "download failed"),
                        0,
                        -1,
                    )
                });
                r.via.clear();
                if details.len() > 1 {
                    r.error_detail = details.join("; ");
                }
                (r, rec, tot)
            }
        };

        let is_ok_2xx = final_resp.error == FetchUrlError::None as i32
            && (200..=299).contains(&final_resp.status_code);
        if !is_ok_2xx {
            let _ = tokio::fs::remove_file(&dest_path).await;
            if final_resp.error != FetchUrlError::None as i32 {
                final_resp.via.clear();
            }
        }

        let _ = tx
            .send(Ok(DownloadFileProgress {
                received,
                total,
                done: true,
                error: final_resp.error,
                error_detail: final_resp.error_detail,
                status_code: final_resp.status_code,
                via: final_resp.via,
            }))
            .await;
    });

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsdelivr_url_rewrites_supported_github_paths() {
        let u = Url::parse("https://raw.githubusercontent.com/hiddify/app/main/a/b.json").unwrap();
        assert_eq!(
            jsdelivr_url(&u).as_deref(),
            Some("https://cdn.jsdelivr.net/gh/hiddify/app@main/a/b.json")
        );

        let u_refs =
            Url::parse("https://raw.githubusercontent.com/hiddify/app/refs/tags/v1.0/x.yaml")
                .unwrap();
        assert_eq!(
            jsdelivr_url(&u_refs).as_deref(),
            Some("https://cdn.jsdelivr.net/gh/hiddify/app@v1.0/x.yaml")
        );

        let u_blob = Url::parse("https://github.com/hiddify/app/blob/dev/README.md").unwrap();
        assert_eq!(
            jsdelivr_url(&u_blob).as_deref(),
            Some("https://cdn.jsdelivr.net/gh/hiddify/app@dev/README.md")
        );

        let u_api = Url::parse("https://api.github.com/repos/hiddify/app/releases/latest").unwrap();
        assert_eq!(jsdelivr_url(&u_api), None);
    }

    #[test]
    fn github_proxy_url_validates_and_joins() {
        assert_eq!(
            github_proxy_url("", "https://github.com/a/b").unwrap(),
            None
        );
        assert_eq!(
            github_proxy_url("https://mirror.example", "https://github.com/a/b")
                .unwrap()
                .as_deref(),
            Some("https://mirror.example/https://github.com/a/b")
        );
        assert!(github_proxy_url("https://mirror.example/?", "https://github.com/a/b").is_err());
        assert!(github_proxy_url("https://mirror.example/#x", "https://github.com/a/b").is_err());
        assert!(github_proxy_url("socks5://127.0.0.1:1080", "https://github.com/a/b").is_err());
    }

    #[test]
    fn fetch_ways_orders_connection_direct_and_mirrors_safely() {
        let gh = Url::parse("https://raw.githubusercontent.com/hiddify/app/main/file").unwrap();
        let (ways, is_gh, err) = fetch_ways(&gh, false, "https://m.example", "", true);
        assert!(is_gh);
        assert!(err.is_none());
        let names: Vec<&str> = ways.iter().map(|w| w.name).collect();
        assert_eq!(names, vec!["vpn", "direct", "jsdelivr", "github-proxy"]);
        assert!(ways[2].fragment);
        assert!(!ways[2].app_headers);
        assert!(!ways[3].app_headers);

        let gh_token =
            Url::parse("https://raw.githubusercontent.com/hiddify/app/main/file?token=secret")
                .unwrap();
        let (ways_priv, is_gh_priv, _) = fetch_ways(
            &gh_token,
            false,
            "https://m.example",
            "socks5://127.0.0.1:12334",
            false,
        );
        assert!(!is_gh_priv);
        let priv_names: Vec<&str> = ways_priv.iter().map(|w| w.name).collect();
        assert_eq!(priv_names, vec!["proxy", "direct", "fragment"]);

        let plain_http = Url::parse("http://example.com/sub").unwrap();
        let (ways_http, _, _) = fetch_ways(&plain_http, false, "", "", false);
        assert_eq!(ways_http.len(), 1);
        assert_eq!(ways_http[0].name, "direct");
    }
}
