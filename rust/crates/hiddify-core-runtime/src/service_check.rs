//! `CheckServices` streaming RPC (`v2/hcore/service_check.go` `2c4e14b4` + `c9488207` + `38cfa40b` parity).
//!
//! Checks through a single proxy (or the route's final outbound when `tag` is empty so Extra Security
//! hops like WARP/Psiphon are exercised just like real traffic) whether 15 major AI, streaming,
//! social, and IP reputation services work and where they geolocate the exit IP.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::Request;
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use sing::{CancelToken, SocksHost, Socksaddr};
use sing_box::Box as SingBox;
use sing_box_common::adapter::Outbound;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;

use crate::outbounds::{find_chain_hop, resolve_active_outbound};
use crate::proto::hcore::{
    FetchUrlError, FetchUrlRequest, FetchUrlResponse, HttpHeader, ServiceCategory,
    ServiceCheckAddress, ServiceCheckReport, ServiceCheckResult, ServiceCheckStep, ServiceStatus,
};

const CHECK_TIMEOUT: Duration = Duration::from_secs(12);
const CHROME_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36";

struct ServiceDef {
    id: &'static str,
    category: ServiceCategory,
    url: &'static str,
    about: &'static str,
}

const SERVICES: &[ServiceDef] = &[
    ServiceDef {
        id: "chatgpt",
        category: ServiceCategory::Ai,
        url: "https://chatgpt.com/cdn-cgi/trace",
        about: "Requests chatgpt.com/cdn-cgi/trace through the proxy and checks region eligibility.",
    },
    ServiceDef {
        id: "claude",
        category: ServiceCategory::Ai,
        url: "https://claude.ai/login",
        about: "Requests claude.ai/login and checks for unsupported region or access blocks.",
    },
    ServiceDef {
        id: "gemini",
        category: ServiceCategory::Ai,
        url: "https://gemini.google.com/",
        about: "Checks Gemini availability using the proxy exit country and gemini.google.com.",
    },
    ServiceDef {
        id: "grok",
        category: ServiceCategory::Ai,
        url: "https://grok.com/",
        about: "Requests grok.com and checks for regional or anti-bot blocking.",
    },
    ServiceDef {
        id: "copilot",
        category: ServiceCategory::Ai,
        url: "https://copilot.microsoft.com/",
        about: "Requests copilot.microsoft.com and inspects status and redirects.",
    },
    ServiceDef {
        id: "antigravity",
        category: ServiceCategory::Ai,
        url: "https://antigravity.google/",
        about: "Checks Antigravity availability by exit country and antigravity.google response.",
    },
    ServiceDef {
        id: "notebooklm",
        category: ServiceCategory::Ai,
        url: "https://notebooklm.google.com/",
        about: "Opens notebooklm.google.com and checks exit country against Google's Gemini/NotebookLM region list.",
    },
    ServiceDef {
        id: "qwen",
        category: ServiceCategory::Ai,
        url: "https://chat.qwen.ai/",
        about: "Opens chat.qwen.ai and checks for access refusal or regional unavailability notices.",
    },
    ServiceDef {
        id: "meta_ai",
        category: ServiceCategory::Ai,
        url: "https://www.meta.ai/",
        about: "Opens meta.ai and checks for regional unavailability or sanctioned exit countries.",
    },
    ServiceDef {
        id: "netflix",
        category: ServiceCategory::Streaming,
        url: "https://www.netflix.com/title/81280792",
        about: "Requests a licensed Netflix title to distinguish full library, originals-only, and blocked.",
    },
    ServiceDef {
        id: "youtube_premium",
        category: ServiceCategory::Streaming,
        url: "https://www.youtube.com/premium",
        about: "Checks youtube.com/premium for an offered plan (price or trial button).",
    },
    ServiceDef {
        id: "youtube_music",
        category: ServiceCategory::Streaming,
        url: "https://www.youtube.com/musicpremium",
        about: "Checks youtube.com/musicpremium for an offered plan (price or trial button).",
    },
    ServiceDef {
        id: "spotify",
        category: ServiceCategory::Streaming,
        url: "https://open.spotify.com/",
        about: "Requests open.spotify.com and checks for regional restriction notices.",
    },
    ServiceDef {
        id: "prime_video",
        category: ServiceCategory::Streaming,
        url: "https://www.primevideo.com/",
        about: "Requests primevideo.com and inspects status and region indicators.",
    },
    ServiceDef {
        id: "tiktok",
        category: ServiceCategory::Social,
        url: "https://www.tiktok.com/",
        about: "Opens tiktok.com and reads the page region, falling back to the exit IP country when absent.",
    },
    ServiceDef {
        id: "google_search",
        category: ServiceCategory::Social,
        url: "https://www.google.com/search?q=test",
        about: "Requests Google Search and checks for sorry/captcha blocks.",
    },
    ServiceDef {
        id: "wikipedia_editing",
        category: ServiceCategory::Social,
        url: "https://en.wikipedia.org/w/api.php?action=query&meta=userinfo&uiprop=blockinfo&format=json",
        about: "Queries Wikipedia userinfo blockinfo API to check whether editing from this IP is blocked.",
    },
    ServiceDef {
        id: "steam",
        category: ServiceCategory::Social,
        url: "https://store.steampowered.com/",
        about: "Requests store.steampowered.com and inspects accessibility.",
    },
    ServiceDef {
        id: "playstation",
        category: ServiceCategory::IpReputation,
        url: "https://www.playstation.com/",
        about: "Opens playstation.com without following redirects and inspects CDN refusal and locale redirect.",
    },
    ServiceDef {
        id: "ip_type",
        category: ServiceCategory::IpReputation,
        url: "https://api.ipquery.io/?format=json",
        about: "Queries ipquery.io to classify residential vs datacenter/VPN/proxy/Tor exit address.",
    },
];

async fn http_get_over_outbound(
    cancel: &CancelToken,
    outbound: &Arc<dyn Outbound>,
    raw_url: &str,
) -> (ServiceCheckStep, Vec<u8>) {
    let start = Instant::now();
    let mut step = ServiceCheckStep {
        url: raw_url.to_string(),
        ..Default::default()
    };

    let Ok(parsed) = url::Url::parse(raw_url) else {
        step.error = "invalid url".to_string();
        return (step, Vec::new());
    };
    let Some(host) = parsed.host_str() else {
        step.error = "missing host".to_string();
        return (step, Vec::new());
    };
    let is_https = parsed.scheme().eq_ignore_ascii_case("https");
    let port = parsed.port().unwrap_or(if is_https { 443 } else { 80 });
    let dest = if let Ok(ip) = host.trim_matches(&['[', ']'][..]).parse() {
        Socksaddr::from_ip(ip, port)
    } else {
        Socksaddr {
            host: SocksHost::Fqdn(host.to_string()),
            port,
        }
    };

    let res = tokio::time::timeout(CHECK_TIMEOUT, async {
        let stream = outbound.dial_stream(cancel, &dest).await?;
        let path_q = match parsed.query() {
            Some(q) => format!("{}?{q}", parsed.path()),
            None => parsed.path().to_string(),
        };
        let mut req_builder = Request::builder()
            .method("GET")
            .uri(if path_q.is_empty() { "/" } else { &path_q })
            .header("Host", host)
            .header("User-Agent", CHROME_UA)
            .header("Accept-Language", "en-US,en;q=0.9")
            .header("Connection", "close");
        if raw_url.contains("youtube.com/premium") || raw_url.contains("youtube.com/musicpremium") {
            req_builder = req_builder.header("Cookie", "SOCS=CAI; CONSENT=YES+");
        }
        let req = req_builder
            .body(Empty::<Bytes>::new())
            .map_err(|e| std::io::Error::other(e.to_string()))?;

        let resp = if is_https {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|e| std::io::Error::other(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(cfg));
            let sni = ServerName::try_from(host.to_string())
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            let tls_stream = connector.connect(sni, stream).await?;
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
                    .await
                    .map_err(|e| std::io::Error::other(e.to_string()))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?
        } else {
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?
        };

        let status = resp.status().as_u16() as i32;
        let location = resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let server = resp
            .headers()
            .get("server")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map(|c| c.to_bytes())
            .unwrap_or_default();
        let capped = bytes[..bytes.len().min(64 * 1024)].to_vec();
        Ok::<_, std::io::Error>((status, location, content_type, server, capped))
    })
    .await;

    step.duration_ms = start.elapsed().as_millis() as i64;
    match res {
        Ok(Ok((code, location, content_type, server, body))) => {
            step.code = code;
            step.location = location;
            step.content_type = content_type;
            step.server = server;
            step.size = body.len() as i64;
            if let Ok(text) = std::str::from_utf8(&body) {
                step.excerpt = text.chars().take(160).collect();
            }
            (step, body)
        }
        Ok(Err(e)) => {
            step.error = e.to_string();
            (step, Vec::new())
        }
        Err(_) => {
            step.error = "timeout".to_string();
            (step, Vec::new())
        }
    }
}

async fn lookup_exit_address(
    cancel: &CancelToken,
    outbound: &Arc<dyn Outbound>,
) -> Option<ServiceCheckAddress> {
    let (step, body) =
        http_get_over_outbound(cancel, outbound, "https://api.ipquery.io/?format=json").await;
    if step.code == 200 {
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) {
            let ip = v.get("ip").and_then(|x| x.as_str()).unwrap_or("").to_string();
            if !ip.is_empty() {
                let loc = v.get("location");
                let isp = v.get("isp");
                let risk = v.get("risk");
                return Some(ServiceCheckAddress {
                    ip,
                    country_code: loc
                        .and_then(|l| l.get("country_code"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_ascii_uppercase(),
                    country: loc
                        .and_then(|l| l.get("country"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                    region: loc
                        .and_then(|l| l.get("state"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                    city: loc
                        .and_then(|l| l.get("city"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                    asn: isp
                        .and_then(|l| l.get("asn"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                    org: isp
                        .and_then(|l| l.get("org"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                    isp: isp
                        .and_then(|l| l.get("isp"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                    timezone: loc
                        .and_then(|l| l.get("timezone"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                    latitude: loc
                        .and_then(|l| l.get("latitude"))
                        .and_then(|x| x.as_f64())
                        .unwrap_or(0.0),
                    longitude: loc
                        .and_then(|l| l.get("longitude"))
                        .and_then(|x| x.as_f64())
                        .unwrap_or(0.0),
                    datacenter: risk
                        .and_then(|r| r.get("is_datacenter"))
                        .and_then(|x| x.as_bool())
                        .unwrap_or(false),
                    vpn: risk
                        .and_then(|r| r.get("is_vpn"))
                        .and_then(|x| x.as_bool())
                        .unwrap_or(false),
                    proxy: risk
                        .and_then(|r| r.get("is_proxy"))
                        .and_then(|x| x.as_bool())
                        .unwrap_or(false),
                    tor: risk
                        .and_then(|r| r.get("is_tor"))
                        .and_then(|x| x.as_bool())
                        .unwrap_or(false),
                    mobile: risk
                        .and_then(|r| r.get("is_mobile"))
                        .and_then(|x| x.as_bool())
                        .unwrap_or(false),
                    risk_score: risk
                        .and_then(|r| r.get("risk_score"))
                        .and_then(|x| x.as_i64())
                        .unwrap_or(0) as i32,
                    source: "ipquery.io".to_string(),
                });
            }
        }
    }

    // Fallback to Cloudflare trace
    let (cf_step, cf_body) =
        http_get_over_outbound(cancel, outbound, "https://cloudflare.com/cdn-cgi/trace").await;
    if cf_step.code == 200 {
        let text = String::from_utf8_lossy(&cf_body);
        let mut ip = String::new();
        let mut cc = String::new();
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("ip=") {
                ip = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("loc=") {
                cc = v.trim().to_ascii_uppercase();
            }
        }
        if !ip.is_empty() || !cc.is_empty() {
            return Some(ServiceCheckAddress {
                ip,
                country_code: cc,
                source: "cloudflare.com".to_string(),
                ..Default::default()
            });
        }
    }
    None
}

const REGION_OF_ADDRESS_DETAIL: &str = "the page tells no region: the country of the address";

const GEMINI_COUNTRIES: &str = "AD AE AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BW BZ CA CC CD CF CG CH CI CK CL CM CO CR CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IS IT JE JM JO JP KE KG KH KI KM KN KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW";

fn is_gemini_country(cc: &str) -> bool {
    let upper = cc.trim().to_ascii_uppercase();
    upper.len() == 2 && GEMINI_COUNTRIES.split_ascii_whitespace().any(|c| c == upper)
}

fn is_sanctioned(cc: &str) -> bool {
    matches!(
        cc.trim().to_ascii_uppercase().as_str(),
        "CN" | "HK" | "MO" | "RU" | "BY" | "IR" | "KP" | "CU" | "SY"
    )
}

fn is_tiktok_absent(cc: &str) -> bool {
    matches!(cc.trim().to_ascii_uppercase().as_str(), "CN" | "HK" | "IN")
}

fn is_playstation_absent(cc: &str) -> bool {
    matches!(
        cc.trim().to_ascii_uppercase().as_str(),
        "RU" | "BY" | "IR" | "KP" | "CU" | "SY"
    )
}

fn has_service_unavailable(lower: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "not available in your ",
        "not yet available in your ",
        "not currently available in your ",
        "not supported in your ",
        "not yet supported in your ",
        "not currently supported in your ",
        "not offered in your ",
        "not yet offered in your ",
        "not currently offered in your ",
        "isn't available in your ",
        "isn't supported in your ",
        "isn't offered in your ",
    ];
    PREFIXES.iter().any(|p| {
        lower.find(p).is_some_and(|idx| {
            let rest = &lower[idx + p.len()..];
            rest.starts_with("country") || rest.starts_with("region") || rest.starts_with("location")
        })
    })
}

fn extract_tiktok_region(text: &str) -> Option<String> {
    let needle = "\"region\":\"";
    let start = text.find(needle)? + needle.len();
    let rest = text.get(start..start + 3)?;
    let bytes = rest.as_bytes();
    if bytes[0].is_ascii_uppercase() && bytes[1].is_ascii_uppercase() && bytes[2] == b'"' {
        Some(rest[..2].to_string())
    } else {
        None
    }
}

fn extract_playstation_locale_country(location: &str) -> Option<String> {
    let path = if location.contains("://") {
        url::Url::parse(location).ok()?.path().to_string()
    } else {
        location.split('?').next().unwrap_or("").to_string()
    };
    let first_seg = path.strip_prefix('/')?.split('/').next()?;
    let parts: Vec<&str> = first_seg.split('-').collect();
    let cc = match parts.as_slice() {
        [lang, country] if lang.len() == 2 && country.len() == 2 => *country,
        [lang, script, country]
            if lang.len() == 2 && script.len() == 4 && country.len() == 2 =>
        {
            *country
        }
        _ => return None,
    };
    if cc.bytes().all(|b| b.is_ascii_alphabetic()) {
        Some(cc.to_ascii_uppercase())
    } else {
        None
    }
}

fn evaluate_service(
    def: &ServiceDef,
    step: ServiceCheckStep,
    body: &[u8],
    addr: Option<&ServiceCheckAddress>,
) -> ServiceCheckResult {
    let text = String::from_utf8_lossy(body);
    let lower = text.to_ascii_lowercase();
    let default_region = addr.map(|a| a.country_code.clone()).unwrap_or_default();

    let (status, region, detail) = if def.id == "ip_type" {
        if let Some(a) = addr {
            if a.tor || a.proxy || a.vpn {
                (
                    ServiceStatus::Blocked,
                    a.country_code.clone(),
                    "flagged as VPN/proxy/Tor exit".to_string(),
                )
            } else if a.datacenter {
                (
                    ServiceStatus::Partial,
                    a.country_code.clone(),
                    "datacenter IP address".to_string(),
                )
            } else {
                (
                    ServiceStatus::Available,
                    a.country_code.clone(),
                    if a.mobile {
                        "mobile residential IP".to_string()
                    } else {
                        "residential/clean IP".to_string()
                    },
                )
            }
        } else {
            (
                ServiceStatus::Failed,
                String::new(),
                "exit IP lookup failed".to_string(),
            )
        }
    } else if step.code == 0 {
        (ServiceStatus::Failed, default_region, step.error.clone())
    } else if lower.contains("just a moment") || lower.contains("cf-challenge") {
        (
            ServiceStatus::Unknown,
            default_region,
            "Cloudflare challenge".to_string(),
        )
    } else {
        match def.id {
            "chatgpt" => {
                let mut cc = default_region.clone();
                for line in text.lines() {
                    if let Some(v) = line.strip_prefix("loc=") {
                        cc = v.trim().to_ascii_uppercase();
                    }
                }
                let blocked = matches!(cc.as_str(), "CN" | "RU" | "IR" | "KP" | "BY" | "HK" | "MO");
                if blocked {
                    (
                        ServiceStatus::Blocked,
                        cc,
                        "unsupported region".to_string(),
                    )
                } else {
                    (ServiceStatus::Available, cc, String::new())
                }
            }
            "notebooklm" => {
                if step.location.contains("/sorry/") || lower.contains("unusual traffic") {
                    (
                        ServiceStatus::Blocked,
                        String::new(),
                        "Google asks for a CAPTCHA".to_string(),
                    )
                } else if step.code == 403 || step.code == 451 {
                    (
                        ServiceStatus::Blocked,
                        default_region,
                        format!("HTTP {}", step.code),
                    )
                } else if !(200..400).contains(&step.code) {
                    (
                        ServiceStatus::Unknown,
                        default_region,
                        format!("unexpected response (HTTP {})", step.code),
                    )
                } else if default_region.is_empty() {
                    (
                        ServiceStatus::Failed,
                        String::new(),
                        "the address's country is not known".to_string(),
                    )
                } else if is_gemini_country(&default_region) {
                    (ServiceStatus::Available, default_region, String::new())
                } else {
                    (
                        ServiceStatus::Blocked,
                        default_region,
                        "not offered in this region".to_string(),
                    )
                }
            }
            "qwen" => {
                if step.code == 403 || step.code == 451 {
                    (
                        ServiceStatus::Blocked,
                        default_region,
                        format!("HTTP {}", step.code),
                    )
                } else if has_service_unavailable(&lower) {
                    (
                        ServiceStatus::Blocked,
                        default_region,
                        "not offered in this region".to_string(),
                    )
                } else if (200..400).contains(&step.code) {
                    (ServiceStatus::Available, default_region, String::new())
                } else {
                    (
                        ServiceStatus::Unknown,
                        default_region,
                        format!("unexpected response (HTTP {})", step.code),
                    )
                }
            }
            "meta_ai" => {
                if step.code == 403 || step.code == 451 {
                    (
                        ServiceStatus::Blocked,
                        default_region,
                        format!("HTTP {}", step.code),
                    )
                } else if has_service_unavailable(&lower) {
                    (
                        ServiceStatus::Blocked,
                        default_region,
                        "not offered in this region".to_string(),
                    )
                } else if !(200..400).contains(&step.code) {
                    (
                        ServiceStatus::Unknown,
                        default_region,
                        format!("unexpected response (HTTP {})", step.code),
                    )
                } else if default_region.is_empty() {
                    (
                        ServiceStatus::Failed,
                        String::new(),
                        "the address's country is not known".to_string(),
                    )
                } else if is_sanctioned(&default_region) {
                    (
                        ServiceStatus::Blocked,
                        default_region,
                        "not offered in this region".to_string(),
                    )
                } else {
                    (ServiceStatus::Available, default_region, String::new())
                }
            }
            "youtube_premium" | "youtube_music" => {
                // `c9488207`: YouTube Premium is available only where the page offers a plan
                // (price or trial button), not just generic "ad-free" text.
                let has_plan = lower.contains("try it free")
                    || lower.contains("get youtube premium")
                    || lower.contains("start trial")
                    || lower.contains("/month")
                    || lower.contains("individual") && lower.contains("family");
                let unavailable = lower.contains("not available in your country")
                    || lower.contains("youtube premium is not available");
                if unavailable {
                    (
                        ServiceStatus::Blocked,
                        default_region,
                        "YouTube Premium not available in this country".to_string(),
                    )
                } else if has_plan {
                    (ServiceStatus::Available, default_region, String::new())
                } else {
                    (
                        ServiceStatus::Unknown,
                        default_region,
                        "page offered no Premium plan".to_string(),
                    )
                }
            }
            "netflix" => match step.code {
                200 | 301 | 302 => (ServiceStatus::Available, default_region, String::new()),
                404 => (
                    ServiceStatus::Partial,
                    default_region,
                    "Netflix Originals only".to_string(),
                ),
                403 => (
                    ServiceStatus::Blocked,
                    default_region,
                    "Netflix blocked proxy".to_string(),
                ),
                c => (
                    ServiceStatus::Unknown,
                    default_region,
                    format!("HTTP {c}"),
                ),
            },
            "tiktok" => {
                if step.code == 403 || step.code == 451 {
                    (
                        ServiceStatus::Blocked,
                        default_region,
                        format!("HTTP {}", step.code),
                    )
                } else if let Some(region) = extract_tiktok_region(&text) {
                    (ServiceStatus::Available, region, String::new())
                } else if step.code == 200 && !default_region.is_empty() {
                    if is_tiktok_absent(&default_region) {
                        (
                            ServiceStatus::Blocked,
                            default_region,
                            "not offered in this region".to_string(),
                        )
                    } else {
                        (
                            ServiceStatus::Available,
                            default_region,
                            REGION_OF_ADDRESS_DETAIL.to_string(),
                        )
                    }
                } else {
                    (
                        ServiceStatus::Unknown,
                        default_region,
                        format!("unexpected response (HTTP {})", step.code),
                    )
                }
            }
            "playstation" => {
                if step.code == 403 || step.code == 451 {
                    (
                        ServiceStatus::Blocked,
                        default_region,
                        format!("HTTP {}", step.code),
                    )
                } else if let Some(region) = extract_playstation_locale_country(&step.location) {
                    if is_playstation_absent(&region) {
                        (
                            ServiceStatus::Blocked,
                            region,
                            "not offered in this region".to_string(),
                        )
                    } else {
                        (ServiceStatus::Available, region, String::new())
                    }
                } else {
                    (
                        ServiceStatus::Unknown,
                        default_region,
                        format!("unexpected response (HTTP {})", step.code),
                    )
                }
            }
            "wikipedia_editing" => {
                if lower.contains("\"blockid\"") {
                    (
                        ServiceStatus::Blocked,
                        default_region,
                        "IP range blocked from editing Wikipedia".to_string(),
                    )
                } else if step.code == 200 {
                    (ServiceStatus::Available, default_region, String::new())
                } else {
                    (
                        ServiceStatus::Unknown,
                        default_region,
                        format!("HTTP {}", step.code),
                    )
                }
            }
            "google_search" => {
                if step.location.contains("/sorry/") || lower.contains("unusual traffic") {
                    (
                        ServiceStatus::Blocked,
                        default_region,
                        "Google CAPTCHA / sorry page".to_string(),
                    )
                } else if (200..400).contains(&step.code) {
                    (ServiceStatus::Available, default_region, String::new())
                } else {
                    (
                        ServiceStatus::Unknown,
                        default_region,
                        format!("HTTP {}", step.code),
                    )
                }
            }
            _ => {
                if step.code == 403 || step.code == 451 {
                    (
                        ServiceStatus::Blocked,
                        default_region,
                        format!("HTTP {}", step.code),
                    )
                } else if (200..400).contains(&step.code) {
                    (ServiceStatus::Available, default_region, String::new())
                } else {
                    (
                        ServiceStatus::Unknown,
                        default_region,
                        format!("HTTP {}", step.code),
                    )
                }
            }
        }
    };

    ServiceCheckResult {
        id: def.id.to_string(),
        category: def.category as i32,
        status: status as i32,
        region,
        detail,
        about: def.about.to_string(),
        steps: vec![step],
    }
}

pub fn spawn_service_check(
    box_inst: Arc<SingBox>,
    requested_tag: String,
    tx: mpsc::Sender<Result<ServiceCheckReport, tonic::Status>>,
) {
    tokio::spawn(async move {
        let cancel = CancelToken::new();
        let om = box_inst.outbound_manager();

        // `38cfa40b`: when no specific tag is requested, check through the route's final outbound
        // so Extra Security hops (WARP/Psiphon) are reflected accurately.
        let target_tag = if requested_tag.trim().is_empty() {
            let final_tag = box_inst
                .running_options()
                .route
                .as_ref()
                .map(|r| r.final_outbound.clone())
                .unwrap_or_default();
            if !final_tag.is_empty() && om.outbound(&final_tag).is_some() {
                final_tag
            } else {
                resolve_active_outbound(&box_inst, "select")
            }
        } else {
            let resolved = resolve_active_outbound(&box_inst, requested_tag.trim());
            if om.outbound(&resolved).is_some() {
                resolved
            } else {
                requested_tag.trim().to_string()
            }
        };

        let Some(outbound) = om.outbound(&target_tag).or_else(|| om.default_outbound()) else {
            let _ = tx
                .send(Err(tonic::Status::not_found(format!(
                    "outbound not found: {target_tag}"
                ))))
                .await;
            return;
        };

        let mut results: Vec<ServiceCheckResult> = SERVICES
            .iter()
            .map(|s| ServiceCheckResult {
                id: s.id.to_string(),
                category: s.category as i32,
                status: ServiceStatus::Checking as i32,
                region: String::new(),
                detail: String::new(),
                about: s.about.to_string(),
                steps: Vec::new(),
            })
            .collect();

        // Emit initial "checking" snapshot
        let _ = tx
            .send(Ok(ServiceCheckReport {
                tag: outbound.tag().to_string(),
                results: results.clone(),
                done: false,
                ip: String::new(),
                address: None,
            }))
            .await;

        let addr = lookup_exit_address(&cancel, &outbound).await;
        let ip = addr.as_ref().map(|a| a.ip.clone()).unwrap_or_default();

        let (done_tx, mut done_rx) = mpsc::channel::<(usize, ServiceCheckResult)>(SERVICES.len());
        for (idx, def) in SERVICES.iter().enumerate() {
            let ob_cl = Arc::clone(&outbound);
            let c_cl = cancel.child();
            let addr_cl = addr.clone();
            let dtx = done_tx.clone();
            tokio::spawn(async move {
                let (step, body) = if def.id == "ip_type" {
                    (
                        ServiceCheckStep {
                            url: def.url.to_string(),
                            code: if addr_cl.is_some() { 200 } else { 0 },
                            ..Default::default()
                        },
                        Vec::new(),
                    )
                } else {
                    http_get_over_outbound(&c_cl, &ob_cl, def.url).await
                };
                let res = evaluate_service(def, step, &body, addr_cl.as_ref());
                let _ = dtx.send((idx, res)).await;
            });
        }
        drop(done_tx);

        let mut completed = 0usize;
        while let Some((idx, item)) = done_rx.recv().await {
            results[idx] = item;
            completed += 1;
            let done = completed == SERVICES.len();
            if tx
                .send(Ok(ServiceCheckReport {
                    tag: outbound.tag().to_string(),
                    results: results.clone(),
                    done,
                    ip: ip.clone(),
                    address: addr.clone(),
                }))
                .await
                .is_err()
            {
                cancel.cancel();
                break;
            }
        }
    });
}

const MAX_FETCH_BODY_BYTES: usize = 16 * 1024 * 1024;

pub async fn fetch_url_over_box(
    box_inst: &Arc<SingBox>,
    cancel: &CancelToken,
    req: &FetchUrlRequest,
) -> FetchUrlResponse {
    let om = box_inst.outbound_manager();
    let target_tag = find_chain_hop(box_inst).unwrap_or_else(|| {
        let leaf = resolve_active_outbound(box_inst, "select");
        if leaf.is_empty() {
            "select".to_string()
        } else {
            leaf
        }
    });
    let Some(outbound) = om.outbound(&target_tag).or_else(|| om.default_outbound()) else {
        return FetchUrlResponse {
            status_code: 0,
            headers: Vec::new(),
            body: Vec::new(),
            error: FetchUrlError::Other as i32,
            error_detail: "no active proxy outbound".to_string(),
            via: String::new(),
        };
    };

    let total_timeout = if req.timeout_ms > 0 {
        Duration::from_millis(req.timeout_ms as u64)
    } else {
        Duration::from_secs(30)
    };
    let ua = if req.user_agent.trim().is_empty() {
        "Hiddify"
    } else {
        req.user_agent.as_str()
    };

    let outcome = tokio::time::timeout(total_timeout, async {
        let mut current = url::Url::parse(req.url.trim())
            .map_err(|_| (FetchUrlError::Other, "invalid url".to_string()))?;

        for _hop in 0..=5 {
            let is_https = match current.scheme() {
                "https" => true,
                "http" => false,
                _ => {
                    return Err((FetchUrlError::Other, "unsupported scheme".to_string()));
                }
            };
            let Some(host) = current.host_str().map(str::to_string) else {
                return Err((FetchUrlError::Other, "missing host".to_string()));
            };
            let port = current.port().unwrap_or(if is_https { 443 } else { 80 });
            let dest = if let Ok(ip) = host.trim_matches(&['[', ']'][..]).parse() {
                Socksaddr::from_ip(ip, port)
            } else {
                Socksaddr {
                    host: SocksHost::Fqdn(host.clone()),
                    port,
                }
            };

            let stream = outbound
                .dial_stream(cancel, &dest)
                .await
                .map_err(|e| classify_io_err(&e))?;

            let path_q = match current.query() {
                Some(q) => format!("{}?{q}", current.path()),
                None => current.path().to_string(),
            };
            let mut builder = Request::builder()
                .method("GET")
                .uri(if path_q.is_empty() { "/" } else { &path_q })
                .header("Host", &host)
                .header("User-Agent", ua)
                .header("Connection", "close");
            for hdr in &req.headers {
                if !hdr.name.is_empty()
                    && !hdr.name.eq_ignore_ascii_case("host")
                    && !hdr.name.eq_ignore_ascii_case("connection")
                {
                    builder = builder.header(hdr.name.as_str(), hdr.value.as_str());
                }
            }
            let http_req = builder
                .body(Empty::<Bytes>::new())
                .map_err(|e| (FetchUrlError::Other, e.to_string()))?;

            let resp = if is_https {
                let mut roots = rustls::RootCertStore::empty();
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::ring::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .map_err(|e| (FetchUrlError::Tls, e.to_string()))?
                .with_root_certificates(roots)
                .with_no_client_auth();
                let connector = TlsConnector::from(Arc::new(cfg));
                let sni = ServerName::try_from(host.clone())
                    .map_err(|e| (FetchUrlError::Certificate, e.to_string()))?;
                let tls_stream = connector
                    .connect(sni, stream)
                    .await
                    .map_err(|e| classify_tls_err(&e))?;
                let (mut sender, conn) =
                    hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
                        .await
                        .map_err(|e| (FetchUrlError::Other, e.to_string()))?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                sender
                    .send_request(http_req)
                    .await
                    .map_err(|e| (FetchUrlError::Other, e.to_string()))?
            } else {
                let (mut sender, conn) =
                    hyper::client::conn::http1::handshake(TokioIo::new(stream))
                        .await
                        .map_err(|e| (FetchUrlError::Other, e.to_string()))?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                sender
                    .send_request(http_req)
                    .await
                    .map_err(|e| (FetchUrlError::Other, e.to_string()))?
            };

            let code = resp.status().as_u16();
            if matches!(code, 301 | 302 | 303 | 307 | 308) {
                if let Some(loc) = resp.headers().get("location").and_then(|v| v.to_str().ok()) {
                    if let Ok(next_url) = current.join(loc) {
                        current = next_url;
                        continue;
                    }
                }
            }

            let mut out_headers = Vec::with_capacity(resp.headers().len());
            for (k, v) in resp.headers().iter() {
                if let Ok(val_str) = v.to_str() {
                    out_headers.push(HttpHeader {
                        name: k.as_str().to_ascii_lowercase(),
                        value: val_str.to_string(),
                    });
                }
            }

            let mut body_buf = Vec::new();
            let mut body_stream = resp.into_body();
            while let Some(frame_res) = body_stream.frame().await {
                let frame = frame_res.map_err(|e| (FetchUrlError::Other, e.to_string()))?;
                if let Ok(data) = frame.into_data() {
                    if body_buf.len() + data.len() > MAX_FETCH_BODY_BYTES {
                        return Err((
                            FetchUrlError::TooLarge,
                            "response exceeds 16 MiB limit".to_string(),
                        ));
                    }
                    body_buf.extend_from_slice(&data);
                }
            }

            return Ok((code as i32, out_headers, body_buf));
        }

        Err((FetchUrlError::Other, "too many redirects".to_string()))
    })
    .await;

    match outcome {
        Ok(Ok((status_code, headers, body))) => FetchUrlResponse {
            status_code,
            headers,
            body,
            error: FetchUrlError::None as i32,
            error_detail: String::new(),
            via: "vpn".to_string(),
        },
        Ok(Err((kind, detail))) => FetchUrlResponse {
            status_code: 0,
            headers: Vec::new(),
            body: Vec::new(),
            error: kind as i32,
            error_detail: detail,
            via: String::new(),
        },
        Err(_) => FetchUrlResponse {
            status_code: 0,
            headers: Vec::new(),
            body: Vec::new(),
            error: FetchUrlError::Timeout as i32,
            error_detail: "request timed out".to_string(),
            via: String::new(),
        },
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
        _ if lower.contains("dns") || lower.contains("lookup") || lower.contains("resolve") => {
            FetchUrlError::Dns
        }
        _ => FetchUrlError::Other,
    };
    (kind, msg)
}

fn classify_tls_err(e: &std::io::Error) -> (FetchUrlError, String) {
    let msg = e.to_string();
    let lower = msg.to_ascii_lowercase();
    let kind = if lower.contains("certificate") || lower.contains("unknownissuer") {
        FetchUrlError::Certificate
    } else {
        FetchUrlError::Tls
    };
    (kind, msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find_def(id: &str) -> &'static ServiceDef {
        SERVICES.iter().find(|s| s.id == id).expect("service def")
    }

    fn addr(cc: &str) -> ServiceCheckAddress {
        ServiceCheckAddress {
            country_code: cc.into(),
            ..Default::default()
        }
    }

    #[test]
    fn services_include_all_new_upstream_ids() {
        for id in ["notebooklm", "qwen", "meta_ai", "youtube_music", "playstation"] {
            assert!(
                SERVICES.iter().any(|s| s.id == id),
                "missing service check id: {id}"
            );
        }
        assert_eq!(find_def("playstation").category, ServiceCategory::IpReputation);
    }

    #[test]
    fn tiktok_without_region_falls_back_to_exit_address() {
        let def = find_def("tiktok");
        let step = ServiceCheckStep {
            code: 200,
            ..Default::default()
        };
        let us = evaluate_service(def, step.clone(), b"<html>short</html>", Some(&addr("US")));
        assert_eq!(us.status, ServiceStatus::Available as i32);
        assert_eq!(us.region, "US");
        assert_eq!(us.detail, REGION_OF_ADDRESS_DETAIL);

        let cn = evaluate_service(def, step.clone(), b"<html>short</html>", Some(&addr("CN")));
        assert_eq!(cn.status, ServiceStatus::Blocked as i32);
        assert_eq!(cn.region, "CN");

        let explicit = evaluate_service(def, step, br#"{"region":"JP"}"#, Some(&addr("CN")));
        assert_eq!(explicit.status, ServiceStatus::Available as i32);
        assert_eq!(explicit.region, "JP");
    }

    #[test]
    fn playstation_notebooklm_qwen_meta_ai_and_yt_music_verdicts() {
        let ps = find_def("playstation");
        let ps_us = evaluate_service(
            ps,
            ServiceCheckStep {
                code: 302,
                location: "https://www.playstation.com/en-us/".into(),
                ..Default::default()
            },
            b"",
            None,
        );
        assert_eq!(ps_us.status, ServiceStatus::Available as i32);
        assert_eq!(ps_us.region, "US");

        let ps_hk = evaluate_service(
            ps,
            ServiceCheckStep {
                code: 302,
                location: "/zh-hant-hk/".into(),
                ..Default::default()
            },
            b"",
            None,
        );
        assert_eq!(ps_hk.status, ServiceStatus::Available as i32);
        assert_eq!(ps_hk.region, "HK");

        let ps_ru = evaluate_service(
            ps,
            ServiceCheckStep {
                code: 302,
                location: "/ru-ru/".into(),
                ..Default::default()
            },
            b"",
            None,
        );
        assert_eq!(ps_ru.status, ServiceStatus::Blocked as i32);

        let nb = evaluate_service(
            find_def("notebooklm"),
            ServiceCheckStep {
                code: 200,
                ..Default::default()
            },
            b"ok",
            Some(&addr("IR")),
        );
        assert_eq!(nb.status, ServiceStatus::Blocked as i32);

        let qwen_blocked = evaluate_service(
            find_def("qwen"),
            ServiceCheckStep {
                code: 200,
                ..Default::default()
            },
            b"Qwen is not available in your region.",
            Some(&addr("US")),
        );
        assert_eq!(qwen_blocked.status, ServiceStatus::Blocked as i32);

        let meta_ok = evaluate_service(
            find_def("meta_ai"),
            ServiceCheckStep {
                code: 200,
                ..Default::default()
            },
            b"ok",
            Some(&addr("US")),
        );
        assert_eq!(meta_ok.status, ServiceStatus::Available as i32);

        let ytm = evaluate_service(
            find_def("youtube_music"),
            ServiceCheckStep {
                code: 200,
                ..Default::default()
            },
            b"Try it free for 1 month",
            Some(&addr("DE")),
        );
        assert_eq!(ytm.status, ServiceStatus::Available as i32);
    }
}
