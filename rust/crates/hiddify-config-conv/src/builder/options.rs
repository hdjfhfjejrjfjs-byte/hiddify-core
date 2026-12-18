//! `HiddifyOptions`, `BuildContext`, shared sing-box tags/constants, and platform/IPv6/router helpers.
//!
//! Mirrors `v2/config/hiddify_option.go`, `v2/config/types.go`, `v2/config/router_mode.go`,
//! `v2/config/tun_options.go`, `v2/config/ipv6_only.go`, and `v2/config/builder.go` constants.

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

pub const BALANCER_TOLERANCE: u16 = 30;
pub const BALANCER_TOLERANCE_RATIO: f64 = 0.2;

pub const DNS_REMOTE_TAG: &str = "dns-remote";
pub const DNS_REMOTE_TAG_FALLBACK: &str = "dns-remote-fallback";
pub const DNS_LOCAL_TAG: &str = "dns-local";
pub const DNS_STATIC_TAG: &str = "dns-static";
pub const DNS_DIRECT_TAG: &str = "dns-direct";
pub const DNS_REMOTE_NO_WARP_TAG: &str = "dns-remote-no-warp";
pub const DNS_FAKE_TAG: &str = "dns-fake";
pub const DNS_TRICKS_DIRECT_TAG: &str = "dns-trick-direct";
pub const DNS_MULTI_DIRECT_TAG: &str = "dns-direct-group";
pub const DNS_MULTI_REMOTE_TAG: &str = "dns-remote-group";
pub const DNS_REMOTE_VIA_PROFILE_TAG: &str = "dns-remote-via-profile";
pub const DNS_TAILNET_TAG: &str = "dns-tailnet";

pub const FAKE_IP_RANGES: &[&str] = &["198.18.0.0/15", "fc00::/18"];
pub const TUN_ADDRESSES: &[&str] = &["172.19.0.1/28", "fdfe:dcba:9876::1/126"];
pub const VIRTUAL_NETWORK_PREFIXES: &[&str] = &["100.64.0.0/10", "fd7a:115c:a1e0::/48"];
pub const TAILNET_DOMAIN_SUFFIX: &[&str] = &["ts.net"];

pub fn tun_dns_address() -> std::net::Ipv4Addr {
    std::net::Ipv4Addr::new(172, 19, 0, 2)
}

pub const OUTBOUND_DIRECT_TAG: &str = "direct §hide§";
pub const OUTBOUND_BYPASS_TAG: &str = "bypass §hide§";
pub const OUTBOUND_SELECT_TAG: &str = "select";
pub const OUTBOUND_URL_TEST_TAG: &str = "lowest";
pub const OUTBOUND_ROUND_ROBIN_TAG: &str = "balance";
pub const OUTBOUND_DIRECT_FRAGMENT_TAG: &str = "direct-fragment §hide§";

pub const INBOUND_TUN_TAG: &str = "tun-in";
pub const INBOUND_MIXED_TAG: &str = "mixed-in";
pub const INBOUND_LAN_SHARING_TAG: &str = "lan-sharing-in";
pub const INBOUND_TPROXY: &str = "tproxy-in";
pub const INBOUND_REDIRECT: &str = "redirect-in";
pub const INBOUND_DIRECT_TAG: &str = "dns-in";
pub const INBOUND_APP_TAG: &str = "app-in";

pub const OUTBOUND_WARP_CONFIG_DETOUR: &str = OUTBOUND_DIRECT_FRAGMENT_TAG;

pub const CHAIN_STATUS_OFF: &str = "off";
pub const CHAIN_STATUS_EXTRA_SECURITY: &str = "extra_security";
pub const CHAIN_STATUS_UNBLOCKER: &str = "unblocker";

pub const CHAIN_MODE_WARP: &str = "warp";
pub const CHAIN_MODE_WARP_MASQUE: &str = "warp_masque";
pub const CHAIN_MODE_WARP_AWG: &str = "warp_awg";
pub const CHAIN_MODE_WARP_AUTO: &str = "warp_auto";
pub const CHAIN_MODE_PSIPHON: &str = "psiphon";
pub const CHAIN_MODE_PROFILE: &str = "profile";
pub const CHAIN_MODE_SELECTABLE: &str = "selectable";
pub const CHAIN_MODE_LOWEST: &str = "lowest";

pub const CHAIN_EXTRA_SECURITY_PREFIX: &str = "🔒 Extra Security";
pub const CHAIN_UNBLOCKER_PREFIX: &str = "🔓 Unblocker";
pub const CHAIN_EXTRA_SECURITY_TAG: &str = "🔒 Extra Security §hide§";
pub const CHAIN_UNBLOCKER_TAG: &str = "🔓 Unblocker §hide§";

pub const DEFAULT_PROXY_LOWEST: &str = "lowest";
pub const DEFAULT_PROXY_FIRST: &str = "first";
pub const DEFAULT_PROXY_BALANCE: &str = "balance";
pub const DEFAULT_PROXY_STABLE: &str = "stable";
pub const DEFAULT_PROXY_SPREAD: &str = "spread";
pub const DEFAULT_PROXY_FIRST_ALIVE: &str = "first-alive";
pub const DEFAULT_PROXY_GAMING: &str = "gaming";
pub const DEFAULT_PROXY_STREAMING: &str = "streaming";

pub fn starts_on_balance(mode: &str) -> bool {
    matches!(
        mode,
        DEFAULT_PROXY_BALANCE
            | DEFAULT_PROXY_STABLE
            | DEFAULT_PROXY_SPREAD
            | DEFAULT_PROXY_FIRST_ALIVE
            | DEFAULT_PROXY_GAMING
            | DEFAULT_PROXY_STREAMING
    )
}

pub fn measures_jitter(mode: &str) -> bool {
    matches!(mode, DEFAULT_PROXY_GAMING | DEFAULT_PROXY_STREAMING)
}

pub const DEFAULT_TRANSFER_CHECK_ENDPOINT: &str = "https://speed.cloudflare.com";
const TRANSFER_CHECK_CANDIDATES: i32 = 4;
const TRANSFER_CHECK_TIMEOUT_SECS: i64 = 10;

/// Mirrors `transferCheck` in `v2/config/auto_mode.go`.
pub fn transfer_check_value(setting: &TransferCheckOptions) -> Option<Value> {
    if !setting.enable || (setting.upload_bytes <= 0 && setting.download_bytes <= 0) {
        return None;
    }
    let mut endpoints = Vec::with_capacity(setting.endpoints.len());
    for raw in &setting.endpoints {
        let ep = raw.trim();
        if let Ok(parsed) = url::Url::parse(ep) {
            if matches!(parsed.scheme(), "https" | "http")
                && parsed.host_str().is_some_and(|h| !h.is_empty())
            {
                endpoints.push(ep.to_string());
            }
        }
    }
    if endpoints.is_empty() {
        endpoints.push(DEFAULT_TRANSFER_CHECK_ENDPOINT.to_string());
    }
    let mut obj = Map::new();
    obj.insert("endpoints".to_string(), serde_json::json!(endpoints));
    insert_i64_nonzero(&mut obj, "upload_bytes", setting.upload_bytes.max(0) as i64);
    insert_i64_nonzero(
        &mut obj,
        "download_bytes",
        setting.download_bytes.max(0) as i64,
    );
    obj.insert(
        "candidates".to_string(),
        Value::from(TRANSFER_CHECK_CANDIDATES),
    );
    obj.insert(
        "timeout".to_string(),
        Value::String(format_go_duration_secs(TRANSFER_CHECK_TIMEOUT_SECS)),
    );
    Some(Value::Object(obj))
}

/// Normalizes a subscription's `balancer-strategy` (`v2/config/auto_mode.go:subscriptionStrategy`
/// `70036760` parity): maps known aliases and drops unknown names instead of failing `Start()`.
pub fn normalize_subscription_strategy(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "round-robin" | "roundrobin" | "round_robin" => "round-robin",
        "consistent-hashing" | "consistenthashing" | "consistent_hashing" => "consistent-hashing",
        "sticky-sessions" | "stickysessions" | "sticky_sessions" => "sticky-sessions",
        "random" => "random",
        "lowest-delay" | "lowestdelay" | "lowest_delay" | "least-ping" | "leastping" => {
            "lowest-delay"
        }
        "pool" => "pool",
        "first-alive" | "firstalive" | "first_alive" | "fallback" => DEFAULT_PROXY_FIRST_ALIVE,
        _ => "",
    }
}

pub const DEFAULT_DNS_TTL: u32 = 60 * 60 * 24;
pub const PROXY_USER: &str = "hiddify";
pub const KEEP_TOP_ANSWERING: i32 = -2;

pub const PREDEFINED_OUTBOUND_TAGS: &[&str] = &[
    OUTBOUND_DIRECT_TAG,
    OUTBOUND_BYPASS_TAG,
    OUTBOUND_SELECT_TAG,
    OUTBOUND_URL_TEST_TAG,
    OUTBOUND_DIRECT_FRAGMENT_TAG,
    CHAIN_EXTRA_SECURITY_TAG,
    CHAIN_UNBLOCKER_TAG,
];

pub const ERR_PREFIX_ROUTER_UNSUPPORTED: &str = "router_mode_unsupported:";
pub const ERR_PREFIX_ROUTER_NEEDS_ROOT: &str = "router_mode_needs_root:";

pub fn is_predefined_outbound_tag(tag: &str) -> bool {
    PREDEFINED_OUTBOUND_TAGS.contains(&tag)
}

/// Maps built-in empty direct outbounds to `""`, matching Go's `dialDetour`.
pub fn dial_detour(tag: &str) -> &str {
    if tag == OUTBOUND_DIRECT_TAG || tag == OUTBOUND_DIRECT_FRAGMENT_TAG {
        ""
    } else {
        tag
    }
}

/// Formats a duration in nanoseconds identically to Go's `time.Duration.String()`
/// (used by `badoption.Duration.MarshalJSON`).
pub fn format_go_duration_ns(ns: i64) -> String {
    if ns == 0 {
        return "0s".to_string();
    }
    let neg = ns < 0;
    let mut u = ns.unsigned_abs();
    let mut out = String::new();
    if neg {
        out.push('-');
    }
    if u < 1_000_000_000 {
        // Sub-second
        if u < 1_000 {
            out.push_str(&format!("{u}ns"));
        } else if u < 1_000_000 {
            format_frac(&mut out, u, 3, "µs");
        } else {
            format_frac(&mut out, u, 6, "ms");
        }
        return out;
    }
    let subsec = u % 1_000_000_000;
    u /= 1_000_000_000;
    let secs = u % 60;
    u /= 60;
    let mins = u % 60;
    let hours = u / 60;
    if hours > 0 {
        out.push_str(&format!("{hours}h{mins}m"));
    } else if mins > 0 {
        out.push_str(&format!("{mins}m"));
    }
    if subsec == 0 {
        out.push_str(&format!("{secs}s"));
    } else {
        let mut frac = format!("{subsec:09}");
        while frac.ends_with('0') {
            frac.pop();
        }
        out.push_str(&format!("{secs}.{frac}s"));
    }
    out
}

fn format_frac(out: &mut String, u: u64, prec: u32, unit: &str) {
    let div = 10u64.pow(prec);
    let whole = u / div;
    let rem = u % div;
    if rem == 0 {
        out.push_str(&format!("{whole}{unit}"));
    } else {
        let mut frac = format!("{rem:0width$}", width = prec as usize);
        while frac.ends_with('0') {
            frac.pop();
        }
        out.push_str(&format!("{whole}.{frac}{unit}"));
    }
}

pub fn format_go_duration_ms(ms: i64) -> String {
    format_go_duration_ns(ms.saturating_mul(1_000_000))
}

pub fn format_go_duration_secs(secs: i64) -> String {
    format_go_duration_ns(secs.saturating_mul(1_000_000_000))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DomainStrategy {
    #[default]
    AsIs,
    PreferIPv4,
    PreferIPv6,
    IPv4Only,
    IPv6Only,
}

impl DomainStrategy {
    pub fn as_singbox_str(self) -> &'static str {
        match self {
            DomainStrategy::AsIs => "",
            DomainStrategy::PreferIPv4 => "prefer_ipv4",
            DomainStrategy::PreferIPv6 => "prefer_ipv6",
            DomainStrategy::IPv4Only => "ipv4_only",
            DomainStrategy::IPv6Only => "ipv6_only",
        }
    }

    pub fn from_str_loose(s: &str) -> Result<Self, String> {
        match s {
            "" | "as_is" => Ok(DomainStrategy::AsIs),
            "prefer_ipv4" => Ok(DomainStrategy::PreferIPv4),
            "prefer_ipv6" => Ok(DomainStrategy::PreferIPv6),
            "ipv4_only" => Ok(DomainStrategy::IPv4Only),
            "ipv6_only" => Ok(DomainStrategy::IPv6Only),
            other => Err(format!("unknown domain strategy: {other}")),
        }
    }
}

impl Serialize for DomainStrategy {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_singbox_str())
    }
}

impl<'de> Deserialize<'de> for DomainStrategy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let opt = Option::<String>::deserialize(deserializer)?;
        let s = opt.unwrap_or_default();
        DomainStrategy::from_str_loose(&s).map_err(serde::de::Error::custom)
    }
}

pub fn dns_strategy(explicit: DomainStrategy, ipv6_mode: DomainStrategy) -> DomainStrategy {
    let strategy = if explicit == DomainStrategy::AsIs {
        ipv6_mode
    } else {
        explicit
    };
    match strategy {
        DomainStrategy::IPv4Only => DomainStrategy::PreferIPv4,
        DomainStrategy::IPv6Only => DomainStrategy::PreferIPv6,
        other => other,
    }
}

pub fn ipv6_for_clients(ipv6_mode: DomainStrategy) -> bool {
    matches!(
        ipv6_mode,
        DomainStrategy::PreferIPv4 | DomainStrategy::PreferIPv6 | DomainStrategy::IPv6Only
    )
}

pub fn ipv6_by_outbound(ipv6_mode: DomainStrategy, detour: &str) -> String {
    if !ipv6_for_clients(ipv6_mode) {
        return String::new();
    }
    detour.to_string()
}

pub fn client_dns_strategy(explicit: DomainStrategy, ipv6_mode: DomainStrategy) -> DomainStrategy {
    match explicit {
        DomainStrategy::PreferIPv6 | DomainStrategy::IPv6Only => return explicit,
        _ => {}
    }
    if !ipv6_for_clients(ipv6_mode) {
        return DomainStrategy::IPv4Only;
    }
    dns_strategy(explicit, ipv6_mode)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HiddifyOptions {
    #[serde(default, rename = "enable-full-config")]
    pub enable_full_config: bool,
    #[serde(default, rename = "log-level")]
    pub log_level: String,
    #[serde(default, rename = "log-level-until")]
    pub log_level_until: String,
    #[serde(default, rename = "log-level-after")]
    pub log_level_after: String,
    #[serde(default, rename = "log-file")]
    pub log_file: String,
    #[serde(default, rename = "enable-clash-api")]
    pub enable_clash_api: bool,
    #[serde(default, rename = "clash-api-port")]
    pub clash_api_port: u16,
    #[serde(default, rename = "web-secret")]
    pub clash_api_secret: String,
    #[serde(default, rename = "find-process")]
    pub find_process: bool,
    #[serde(default, rename = "region")]
    pub region: String,
    #[serde(default, rename = "block-ads")]
    pub block_ads: bool,
    #[serde(default, rename = "use-xray-core-when-possible")]
    pub use_xray_core_when_possible: bool,
    #[serde(default, rename = "balancer-strategy")]
    pub balancer_strategy: String,
    #[serde(default, rename = "default-proxy")]
    pub default_proxy: String,
    #[serde(default, rename = "keep-top")]
    pub keep_top: i32,
    #[serde(default, rename = "keep-top-quick")]
    pub keep_top_quick: bool,
    #[serde(default, rename = "keep-top-first-found")]
    pub keep_top_first_found: bool,
    #[serde(default, rename = "keep-top-batch")]
    pub keep_top_batch: i32,
    #[serde(default, rename = "keep-top-countries")]
    pub keep_top_countries: Vec<String>,
    #[serde(default, rename = "keep-top-protocols")]
    pub keep_top_protocols: Vec<String>,
    #[serde(default, rename = "keep-top-transports")]
    pub keep_top_transports: Vec<String>,
    #[serde(default, rename = "keep-top-pinned")]
    pub keep_top_pinned: Vec<String>,
    #[serde(default, rename = "keep-tags")]
    pub keep_tags: Vec<String>,
    #[serde(default, rename = "route-rule")]
    pub route_rule: Option<Value>,
    #[serde(default, rename = "mux")]
    pub mux: MuxOptions,
    #[serde(default, rename = "tls-tricks")]
    pub tls_tricks: TLSTricks,
    #[serde(default, rename = "enable-ntp")]
    pub enable_ntp: bool,
    #[serde(default, rename = "certificate-store")]
    pub certificate_store: String,
    #[serde(default, rename = "use-system-tls-engine")]
    pub use_system_tls_engine: Option<bool>,

    // Flattened DNSOptions
    #[serde(default, rename = "remote-dns-address")]
    pub remote_dns_address: String,
    #[serde(default, rename = "remote-dns-domain-strategy")]
    pub remote_dns_domain_strategy: DomainStrategy,
    #[serde(default, rename = "direct-dns-address")]
    pub direct_dns_address: String,
    #[serde(default, rename = "direct-dns-domain-strategy")]
    pub direct_dns_domain_strategy: DomainStrategy,
    #[serde(default, rename = "independent-dns-cache")]
    pub independent_dns_cache: bool,
    #[serde(default, rename = "persist-dns-cache")]
    pub persist_dns_cache: bool,
    #[serde(default, rename = "enable-fake-dns")]
    pub enable_fake_dns: bool,

    // Flattened InboundOptions
    #[serde(default, rename = "enable-tun")]
    pub enable_tun: bool,
    #[serde(default, rename = "enable-tun-service")]
    pub enable_tun_service: bool,
    #[serde(default, rename = "set-system-proxy")]
    pub set_system_proxy: bool,
    #[serde(default, rename = "delegate-system-proxy")]
    pub delegate_system_proxy: bool,
    #[serde(default, rename = "mixed-port")]
    pub mixed_port: u16,
    #[serde(default, rename = "tproxy-port")]
    pub tproxy_port: u16,
    #[serde(default, rename = "redirect-port")]
    pub redirect_port: u16,
    #[serde(default, rename = "direct-port")]
    pub direct_port: u16,
    #[serde(default, rename = "enable-mixed-port")]
    pub enable_mixed_port: Option<bool>,
    #[serde(default, rename = "enable-tproxy-port")]
    pub enable_tproxy_port: Option<bool>,
    #[serde(default, rename = "enable-redirect-port")]
    pub enable_redirect_port: Option<bool>,
    #[serde(default, rename = "enable-direct-port")]
    pub enable_direct_port: Option<bool>,
    #[serde(default, rename = "lan-sharing-port")]
    pub lan_sharing_port: u16,
    #[serde(default, rename = "lan-sharing-password")]
    pub proxy_secret: String,
    #[serde(default, rename = "local-proxy-auth")]
    pub local_proxy_auth: bool,
    #[serde(default, rename = "local-proxy-in-vpn")]
    pub local_proxy_in_vpn: bool,
    #[serde(default, rename = "app-proxy-port")]
    pub app_proxy_port: u16,
    #[serde(default, rename = "app-proxy-secret")]
    pub app_proxy_secret: String,
    #[serde(default, rename = "mtu")]
    pub mtu: u32,
    #[serde(default, rename = "strict-route")]
    pub strict_route: bool,
    #[serde(default, rename = "route-exclude-address")]
    pub route_exclude_address: Vec<String>,
    #[serde(default, rename = "tun-implementation")]
    pub tun_stack: String,
    #[serde(default, rename = "auto-redirect")]
    pub auto_redirect: bool,
    #[serde(default, rename = "tun-exclude-virtual-networks")]
    pub tun_exclude_virtual_networks: bool,
    #[serde(default, rename = "router-mode")]
    pub router_mode: bool,
    #[serde(default, rename = "kill-switch")]
    pub kill_switch: bool,

    // Flattened URLTestOptions
    #[serde(default, rename = "connection-test-url")]
    pub connection_test_url: String,
    #[serde(default, rename = "connection-test-urls")]
    pub connection_test_urls: Vec<String>,
    #[serde(default, rename = "url-test-interval")]
    pub url_test_interval: i64,
    #[serde(default, rename = "ipinfo-url")]
    pub ipinfo_url: String,
    #[serde(default, rename = "transfer-check")]
    pub transfer_check: TransferCheckOptions,

    // Flattened RouteOptions
    #[serde(default = "default_true", rename = "resolve-destination")]
    pub resolve_destination: bool,
    #[serde(default, rename = "ipv6-mode")]
    pub ipv6_mode: DomainStrategy,
    #[serde(default, rename = "bypass-lan")]
    pub bypass_lan: bool,
    #[serde(default, rename = "allow-connection-from-lan")]
    pub allow_connection_from_lan: bool,
    #[serde(default, rename = "lan-sharing-allowed-ips")]
    pub lan_sharing_allowed_ips: Vec<String>,
    #[serde(default, rename = "lan-sharing-trusted-wifi")]
    pub lan_sharing_trusted_wifi: Vec<String>,
    #[serde(default, rename = "lan-sharing-trust-wired")]
    pub lan_sharing_trust_wired: bool,
    #[serde(default, rename = "block-quic")]
    pub block_quic: bool,
    #[serde(default, rename = "unowned-tun")]
    pub unowned_tun: String,
    #[serde(default, rename = "blocklist")]
    pub blocklist: Option<Value>,

    // Flattened ChainOptions
    #[serde(default, rename = "chain-status")]
    pub chain_status: String,
    #[serde(default, rename = "extra-security")]
    pub extra_security: ChainHopOptions,
    #[serde(default, rename = "unblocker")]
    pub unblocker: ChainHopOptions,
}

impl HiddifyOptions {
    /// Mirrors Go's `config.DefaultHiddifyOptions()`.
    pub fn default_hiddify_options() -> Self {
        Self {
            enable_ntp: true,
            remote_dns_address: "1.1.1.1".to_string(),
            remote_dns_domain_strategy: DomainStrategy::AsIs,
            direct_dns_address: "1.1.1.1".to_string(),
            direct_dns_domain_strategy: DomainStrategy::AsIs,
            independent_dns_cache: false,
            persist_dns_cache: false,
            enable_fake_dns: false,
            enable_tun: false,
            set_system_proxy: false,
            mixed_port: 12334,
            tproxy_port: 12335,
            redirect_port: 12336,
            direct_port: 12337,
            lan_sharing_port: 12338,
            mtu: 9000,
            strict_route: true,
            tun_stack: "sing15".to_string(),
            auto_redirect: true,
            connection_test_url: "http://cp.cloudflare.com/".to_string(),
            url_test_interval: 600,
            resolve_destination: true,
            ipv6_mode: DomainStrategy::AsIs,
            bypass_lan: false,
            allow_connection_from_lan: false,
            log_level: "warn".to_string(),
            log_file: "data/box.log".to_string(),
            region: "other".to_string(),
            enable_clash_api: true,
            clash_api_port: 16756,
            clash_api_secret: String::new(),
            mux: MuxOptions {
                enable: false,
                padding: true,
                max_streams: 8,
                protocol: "h2mux".to_string(),
            },
            tls_tricks: TLSTricks {
                enable_fragment: false,
                fragment_size: "10-100".to_string(),
                fragment_sleep: "50-200".to_string(),
                mixed_sni_case: false,
                enable_padding: false,
                padding_size: "1200-1500".to_string(),
                spoof_method: "wrong-sequence".to_string(),
                ..TLSTricks::default()
            },
            use_xray_core_when_possible: false,
            ..Self::default()
        }
    }

    /// Parses a partial user settings JSON overlaid on top of `default_hiddify_options()`,
    /// matching Go's `json.Unmarshal(data, DefaultHiddifyOptions())`.
    pub fn from_json_with_defaults(raw: &str) -> Result<Self, String> {
        let mut base = serde_json::to_value(Self::default_hiddify_options())
            .map_err(|e| format!("serialize default options: {e}"))?;
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let patch: Value =
                serde_json::from_str(trimmed).map_err(|e| format!("parse hiddify options: {e}"))?;
            merge_json(&mut base, patch);
        }
        prune_null_fields(&mut base, true);
        serde_json::from_value(base).map_err(|e| format!("decode hiddify options: {e}"))
    }
}

fn merge_json(base: &mut Value, patch: Value) {
    match (base, patch) {
        (Value::Object(b), Value::Object(p)) => {
            for (k, v) in p {
                if v.is_null() {
                    // Preserve default values when caller emits explicit JSON `null`
                    // (e.g. Dart `SingboxConfigOption.toJson()` nullable fields).
                    continue;
                }
                match b.get_mut(&k) {
                    Some(existing) if existing.is_object() && v.is_object() => {
                        merge_json(existing, v);
                    }
                    _ => {
                        b.insert(k, v);
                    }
                }
            }
        }
        (_, Value::Null) => {}
        (b, p) => *b = p,
    }
}

fn prune_null_fields(val: &mut Value, is_root: bool) {
    match val {
        Value::Object(map) => {
            map.retain(|_, v| !v.is_null());
            for (k, v) in map.iter_mut() {
                if is_root && (k == "route-rule" || k == "blocklist") {
                    continue;
                }
                prune_null_fields(v, false);
            }
        }
        Value::Array(arr) => {
            arr.retain(|v| !v.is_null());
            for item in arr.iter_mut() {
                prune_null_fields(item, false);
            }
        }
        _ => {}
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TransferCheckOptions {
    #[serde(default, rename = "enable")]
    pub enable: bool,
    #[serde(default, rename = "upload-bytes")]
    pub upload_bytes: i32,
    #[serde(default, rename = "download-bytes")]
    pub download_bytes: i32,
    #[serde(default, rename = "endpoints")]
    pub endpoints: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TLSTricks {
    #[serde(default, rename = "enable-fragment")]
    pub enable_fragment: bool,
    #[serde(default, rename = "fragment-size")]
    pub fragment_size: String,
    #[serde(default, rename = "fragment-sleep")]
    pub fragment_sleep: String,
    #[serde(default, rename = "mixed-sni-case")]
    pub mixed_sni_case: bool,
    #[serde(default, rename = "enable-padding")]
    pub enable_padding: bool,
    #[serde(default, rename = "padding-size")]
    pub padding_size: String,
    #[serde(default, rename = "spoof-sni")]
    pub spoof_sni: String,
    #[serde(default, rename = "spoof-method")]
    pub spoof_method: String,
    #[serde(default, rename = "spoof-ttl")]
    pub spoof_ttl: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MuxOptions {
    #[serde(default, rename = "enable")]
    pub enable: bool,
    #[serde(default, rename = "padding")]
    pub padding: bool,
    #[serde(default, rename = "max-streams")]
    pub max_streams: i32,
    #[serde(default, rename = "protocol")]
    pub protocol: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChainHopOptions {
    #[serde(default, rename = "mode")]
    pub mode: String,
    #[serde(default, rename = "warp")]
    pub warp: ChainWarpOptions,
    #[serde(default, rename = "psiphon")]
    pub psiphon: ChainPsiphonOptions,
    #[serde(default, rename = "profile")]
    pub profile: ChainProfileOptions,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChainWarpOptions {
    #[serde(default, rename = "license-key")]
    pub license_key: String,
    #[serde(default, rename = "endpoint")]
    pub endpoint: String,
    #[serde(default, rename = "clean-ip")]
    pub clean_ip: String,
    #[serde(default, rename = "clean-port")]
    pub clean_port: u16,
    #[serde(default, rename = "scanner")]
    pub scanner: Option<ChainWarpScannerOptions>,
    #[serde(default, rename = "masque")]
    pub masque: Option<ChainWarpMasqueOptions>,
    #[serde(default, rename = "awg")]
    pub awg: Option<ChainWarpAwgOptions>,
    #[serde(default, rename = "mtu")]
    pub mtu: u32,
    #[serde(default, rename = "noise")]
    pub noise: String,
    #[serde(default, rename = "noise-size")]
    pub noise_size: String,
    #[serde(default, rename = "noise-delay")]
    pub noise_delay: String,
    #[serde(default, rename = "noise-mode")]
    pub noise_mode: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChainSearchOptions {
    #[serde(default, rename = "search-timeout")]
    pub search_timeout: i64,
    #[serde(default, rename = "deep-concurrency")]
    pub deep_concurrency: i32,
    #[serde(default, rename = "block-bits-ipv4")]
    pub block_bits_ipv4: i32,
    #[serde(default, rename = "block-bits-ipv6")]
    pub block_bits_ipv6: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChainWarpScannerOptions {
    #[serde(default, rename = "search-noise")]
    pub search_noise: Option<bool>,
    #[serde(default, rename = "max-rtt")]
    pub max_rtt: i64,
    #[serde(default, rename = "timeout")]
    pub timeout: i64,
    #[serde(default, rename = "count")]
    pub count: i32,
    #[serde(default, rename = "concurrency")]
    pub concurrency: i32,
    #[serde(default, rename = "ports")]
    pub ports: Vec<u16>,
    #[serde(default, rename = "cidrs")]
    pub cidrs: Vec<String>,
    #[serde(default, rename = "noise-presets")]
    pub noise_presets: Vec<String>,
    #[serde(flatten)]
    pub search: ChainSearchOptions,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChainWarpMasqueOptions {
    #[serde(default, rename = "vhttp")]
    pub vhttp: String,
    #[serde(default, rename = "server-name")]
    pub server_name: String,
    #[serde(default, rename = "use-ipv6")]
    pub use_ipv6: bool,
    #[serde(default, rename = "udp-timeout")]
    pub udp_timeout: i64,
    #[serde(default, rename = "udp-keepalive")]
    pub udp_keepalive_period: i64,
    #[serde(default, rename = "udp-initial-packet-size")]
    pub udp_initial_packet_size: u16,
    #[serde(default, rename = "reconnect-delay")]
    pub reconnect_delay: i64,
    #[serde(default, rename = "tls-insecure")]
    pub tls_insecure: bool,
    #[serde(default, rename = "tls-fragment")]
    pub tls_fragment: bool,
    #[serde(default, rename = "tls-fragment-fallback-delay")]
    pub tls_fragment_fallback_delay: i64,
    #[serde(default, rename = "tls-record-fragment")]
    pub tls_record_fragment: bool,
    #[serde(default, rename = "ech-enabled")]
    pub ech_enabled: bool,
    #[serde(default, rename = "ech-config")]
    pub ech_config: String,
    #[serde(default, rename = "ech-query-server-name")]
    pub ech_query_server_name: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainWarpAwgOptions {
    #[serde(default, rename = "jc")]
    pub jc: i32,
    #[serde(default, rename = "jmin")]
    pub jmin: i32,
    #[serde(default, rename = "jmax")]
    pub jmax: i32,
    #[serde(default, rename = "s1")]
    pub s1: i32,
    #[serde(default, rename = "s2")]
    pub s2: i32,
    #[serde(default, rename = "s3")]
    pub s3: i32,
    #[serde(default, rename = "s4")]
    pub s4: i32,
    #[serde(default, rename = "h1")]
    pub h1: String,
    #[serde(default, rename = "h2")]
    pub h2: String,
    #[serde(default, rename = "h3")]
    pub h3: String,
    #[serde(default, rename = "h4")]
    pub h4: String,
    #[serde(default, rename = "i1")]
    pub i1: String,
    #[serde(default, rename = "i2")]
    pub i2: String,
    #[serde(default, rename = "i3")]
    pub i3: String,
    #[serde(default, rename = "i4")]
    pub i4: String,
    #[serde(default, rename = "i5")]
    pub i5: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChainPsiphonOptions {
    #[serde(default, rename = "region")]
    pub region: String,
    #[serde(default, rename = "protocol-mode")]
    pub protocol_mode: String,
    #[serde(default, rename = "conduit-pairing-id")]
    pub conduit_pairing_id: String,
    #[serde(default, rename = "osl-root-url")]
    pub osl_root_url: String,
    #[serde(default, rename = "beast-mode")]
    pub beast_mode: bool,
    #[serde(default, rename = "scanner")]
    pub scanner: Option<ChainPsiphonScannerOptions>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChainPsiphonScannerOptions {
    #[serde(default, rename = "enabled")]
    pub enabled: Option<bool>,
    #[serde(default, rename = "sets")]
    pub sets: Vec<String>,
    #[serde(default, rename = "cidrs")]
    pub cidrs: Vec<String>,
    #[serde(default, rename = "server-names")]
    pub server_names: Vec<String>,
    #[serde(default, rename = "candidates")]
    pub candidates: i32,
    #[serde(default, rename = "count")]
    pub count: i32,
    #[serde(default, rename = "concurrency")]
    pub concurrency: i32,
    #[serde(default, rename = "timeout")]
    pub timeout: i64,
    #[serde(default, rename = "max-rtt")]
    pub max_rtt: i64,
    #[serde(flatten)]
    pub search: ChainSearchOptions,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChainProfileOptions {
    #[serde(default, rename = "id")]
    pub id: Option<String>,
    #[serde(default, rename = "content")]
    pub content: String,
    #[serde(default, rename = "path")]
    pub path: String,
}

/// Platform & runtime environment injected by caller (or detected on host).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildContext {
    /// Target GOOS name: `"darwin"`, `"ios"`, `"android"`, `"linux"`, `"windows"`.
    #[serde(default = "default_os_name")]
    pub os: String,
    #[serde(default)]
    pub is_admin: bool,
    #[serde(default = "default_true")]
    pub host_has_ipv4: bool,
    #[serde(default = "default_true")]
    pub ipv6_supported: bool,
    #[serde(default = "default_true")]
    pub host_has_ipv6: bool,
    #[serde(default)]
    pub auto_redirect_available: bool,
    #[serde(default)]
    pub system_tls_engine: String,
    #[serde(default)]
    pub clash_api_secret: Option<String>,
    #[serde(default)]
    pub skip_dns_block_check: bool,
}

fn default_true() -> bool {
    true
}

pub fn default_os_name() -> String {
    #[cfg(target_os = "ios")]
    {
        "ios".to_string()
    }
    #[cfg(target_os = "macos")]
    {
        "darwin".to_string()
    }
    #[cfg(target_os = "android")]
    {
        "android".to_string()
    }
    #[cfg(target_os = "linux")]
    {
        "linux".to_string()
    }
    #[cfg(target_os = "windows")]
    {
        "windows".to_string()
    }
    #[cfg(not(any(
        target_os = "ios",
        target_os = "macos",
        target_os = "android",
        target_os = "linux",
        target_os = "windows"
    )))]
    {
        std::env::consts::OS.to_string()
    }
}

impl Default for BuildContext {
    fn default() -> Self {
        Self {
            os: default_os_name(),
            is_admin: false,
            host_has_ipv4: true,
            ipv6_supported: true,
            host_has_ipv6: true,
            auto_redirect_available: false,
            system_tls_engine: String::new(),
            clash_api_secret: None,
            skip_dns_block_check: false,
        }
    }
}

impl BuildContext {
    pub fn is_ios(&self) -> bool {
        self.os == "ios"
    }
    pub fn is_darwin(&self) -> bool {
        self.os == "darwin"
    }
    pub fn is_android(&self) -> bool {
        self.os == "android"
    }
    pub fn is_linux(&self) -> bool {
        self.os == "linux"
    }
    pub fn is_windows(&self) -> bool {
        self.os == "windows"
    }
}

pub fn tun_stack(setting: &str) -> &str {
    match setting {
        "" | "sing15" | "auto" | "go" => "",
        other => other,
    }
}

pub fn tun_auto_redirect(hopt: &HiddifyOptions, ctx: &BuildContext) -> bool {
    if hopt.router_mode {
        return true;
    }
    hopt.auto_redirect && ctx.auto_redirect_available
}

/// Adapts options for an IPv6-only host (`ipv4_only` -> `prefer_ipv6`), returning an optional warning.
pub fn for_ipv6_only_host(hopt: &HiddifyOptions, ipv6_only: bool) -> (HiddifyOptions, Option<String>) {
    if !ipv6_only || hopt.ipv6_mode != DomainStrategy::IPv4Only {
        return (hopt.clone(), None);
    }
    let mut adapted = hopt.clone();
    adapted.ipv6_mode = DomainStrategy::PreferIPv6;
    (
        adapted,
        Some("this host has no IPv4 address: IPv6 mode ipv4_only runs as prefer_ipv6".to_string()),
    )
}

/// Adapts options for router mode on Linux root, matching Go's `forRouterMode`.
pub fn for_router_mode(hopt: &HiddifyOptions, ctx: &BuildContext) -> Result<HiddifyOptions, String> {
    if !hopt.router_mode {
        return Ok(hopt.clone());
    }
    if !ctx.is_linux() || ctx.is_android() {
        return Err(format!(
            "{ERR_PREFIX_ROUTER_UNSUPPORTED} router mode works only on Linux (a router, a gateway or a container on one)"
        ));
    }
    if !ctx.is_admin {
        return Err(format!(
            "{ERR_PREFIX_ROUTER_NEEDS_ROOT} router mode needs root: it changes the routing and the firewall of the system"
        ));
    }
    let mut adapted = hopt.clone();
    adapted.enable_tun = true;
    adapted.auto_redirect = true;
    Ok(adapted)
}

/// Helper to insert a non-empty string into a JSON map.
pub fn insert_str_nonempty(map: &mut Map<String, Value>, key: &str, val: &str) {
    if !val.is_empty() {
        map.insert(key.to_string(), Value::String(val.to_string()));
    }
}

/// Helper to insert a `bool` only when `true` (`omitempty`).
pub fn insert_bool_true(map: &mut Map<String, Value>, key: &str, val: bool) {
    if val {
        map.insert(key.to_string(), Value::Bool(true));
    }
}

/// Helper to insert a non-zero integer (`omitempty`).
pub fn insert_i64_nonzero(map: &mut Map<String, Value>, key: &str, val: i64) {
    if val != 0 {
        map.insert(key.to_string(), Value::from(val));
    }
}

pub fn insert_u64_nonzero(map: &mut Map<String, Value>, key: &str, val: u64) {
    if val != 0 {
        map.insert(key.to_string(), Value::from(val));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_go_duration() {
        assert_eq!(format_go_duration_ns(0), "0s");
        assert_eq!(format_go_duration_ms(500), "500ms");
        assert_eq!(format_go_duration_ms(1500), "1.5s");
        assert_eq!(format_go_duration_secs(5), "5s");
        assert_eq!(format_go_duration_secs(600), "10m0s");
        assert_eq!(format_go_duration_secs(1800), "30m0s");
        assert_eq!(format_go_duration_secs(3600), "1h0m0s");
        assert_eq!(format_go_duration_secs(5 * 24 * 3600), "120h0m0s");
        assert_eq!(format_go_duration_secs(-1), "-1s");
    }

    #[test]
    fn test_tun_stack_normalization() {
        assert_eq!(tun_stack(""), "");
        assert_eq!(tun_stack("sing15"), "");
        assert_eq!(tun_stack("auto"), "");
        assert_eq!(tun_stack("go"), "");
        assert_eq!(tun_stack("mixed"), "mixed");
        assert_eq!(tun_stack("gvisor"), "gvisor");
        assert_eq!(tun_stack("system"), "system");
    }

    #[test]
    fn test_dns_strategy_helpers() {
        assert_eq!(
            dns_strategy(DomainStrategy::AsIs, DomainStrategy::IPv4Only),
            DomainStrategy::PreferIPv4
        );
        assert_eq!(
            dns_strategy(DomainStrategy::AsIs, DomainStrategy::IPv6Only),
            DomainStrategy::PreferIPv6
        );
        assert!(!ipv6_for_clients(DomainStrategy::AsIs));
        assert!(!ipv6_for_clients(DomainStrategy::IPv4Only));
        assert!(ipv6_for_clients(DomainStrategy::PreferIPv4));
        assert!(ipv6_for_clients(DomainStrategy::PreferIPv6));
        assert!(ipv6_for_clients(DomainStrategy::IPv6Only));
        assert_eq!(
            client_dns_strategy(DomainStrategy::AsIs, DomainStrategy::AsIs),
            DomainStrategy::IPv4Only
        );
        assert_eq!(
            client_dns_strategy(DomainStrategy::PreferIPv6, DomainStrategy::IPv4Only),
            DomainStrategy::PreferIPv6
        );
    }

    #[test]
    fn test_dart_singbox_config_option_json_with_nulls() {
        let dart_json = r#"{
            "region": "other",
            "balancer-strategy": "round-robin",
            "default-proxy": "balance",
            "use-system-tls-engine": true,
            "execute-config-as-is": false,
            "log-level": "warn",
            "log-level-until": null,
            "log-level-after": null,
            "resolve-destination": false,
            "ipv6-mode": "ipv4_only",
            "remote-dns-address": "1.1.1.1",
            "remote-dns-domain-strategy": "",
            "direct-dns-address": "1.1.1.1",
            "direct-dns-domain-strategy": "",
            "mixed-port": 12334,
            "tproxy-port": 12335,
            "direct-port": 12337,
            "redirect-port": 12336,
            "enable-mixed-port": true,
            "enable-tproxy-port": false,
            "enable-direct-port": false,
            "enable-redirect-port": false,
            "tun-implementation": "sing15",
            "mtu": 9000,
            "strict-route": true,
            "connection-test-url": "http://cp.cloudflare.com/",
            "ipinfo-url": null,
            "keep-top": -1,
            "keep-top-quick": false,
            "keep-top-countries": [],
            "keep-top-pinned": [],
            "keep-tags": [],
            "url-test-interval": 600,
            "enable-clash-api": true,
            "clash-api-port": 16756,
            "enable-tun": false,
            "router-mode": false,
            "set-system-proxy": false,
            "allow-connection-from-lan": false,
            "lan-sharing-password": "",
            "lan-sharing-port": 12338,
            "local-proxy-auth": false,
            "local-proxy-in-vpn": false,
            "enable-fake-dns": false,
            "independent-dns-cache": false,
            "route-rule": {},
            "tls-tricks": {
                "enable-fragment": false,
                "fragment-size": "10-100",
                "fragment-sleep": "50-200",
                "mixed-sni-case": false,
                "enable-padding": false,
                "padding-size": "1200-1500"
            },
            "chain-status": "off",
            "extra-security": {
                "mode": "warp",
                "warp": {
                    "license-key": "",
                    "endpoint": "profile",
                    "clean-ip": "",
                    "clean-port": 0,
                    "mtu": 0,
                    "masque": null,
                    "awg": null
                },
                "psiphon": {
                    "region": "AUTO",
                    "conduit-pairing-id": ""
                },
                "profile": {
                    "id": null
                }
            },
            "unblocker": {
                "mode": "warp",
                "warp": {
                    "license-key": "",
                    "endpoint": "scan",
                    "clean-ip": "",
                    "clean-port": 0,
                    "mtu": 0,
                    "scanner": null,
                    "masque": null,
                    "awg": null,
                    "noise": "",
                    "noise-size": "",
                    "noise-delay": "",
                    "noise-mode": "none"
                },
                "psiphon": {
                    "region": "AUTO",
                    "conduit-pairing-id": ""
                },
                "profile": {
                    "id": null
                }
            }
        }"#;

        let parsed = HiddifyOptions::from_json_with_defaults(dart_json)
            .expect("Dart SingboxConfigOption JSON with nulls must parse cleanly");
        assert_eq!(parsed.log_level_until, "");
        assert_eq!(parsed.log_level_after, "");
        assert_eq!(parsed.ipinfo_url, "");
        assert_eq!(parsed.log_file, "data/box.log");
        assert!(parsed.extra_security.profile.id.is_none());
        assert!(parsed.unblocker.warp.scanner.is_none());
    }
}
