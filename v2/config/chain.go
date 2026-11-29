package config

import "strings"

// Chain hops ("extra security" / "unblocker") configured in the app settings.
// Traffic order: app -> extra security -> main profile -> unblocker -> internet.
// Full chain building logic lives in Rust (`hiddify-config-conv::builder::chain`).
const (
	ChainStatusOff           = "off"
	ChainStatusExtraSecurity = "extra_security"
	ChainStatusUnblocker     = "unblocker"

	ChainModeWarp       = "warp"        // Cloudflare WARP over WireGuard
	ChainModeWarpMasque = "warp_masque" // Cloudflare WARP over MASQUE (HTTP/2 when behind a detour)
	ChainModeWarpAwg    = "warp_awg"    // Cloudflare WARP over AmneziaWG
	ChainModeWarpAuto   = "warp_auto"   // race WireGuard / AmneziaWG / MASQUE; keep the fastest
	ChainModePsiphon    = "psiphon"
	ChainModeProfile    = "profile"
	ChainModeSelectable = "selectable"
	chainModeLowest     = "lowest"

	ChainExtraSecurityPrefix = "🔒 Extra Security"
	ChainUnblockerPrefix     = "🔓 Unblocker"

	ChainExtraSecurityTag = ChainExtraSecurityPrefix + " §hide§"
	ChainUnblockerTag     = ChainUnblockerPrefix + " §hide§"

	WarpEndpointProfile = "profile"
	WarpEndpointScan    = "scan"
	WarpEndpointCustom  = "custom"
)

type ChainOptions struct {
	ChainStatus   string          `json:"chain-status,omitempty"`
	ExtraSecurity ChainHopOptions `json:"extra-security,omitempty"`
	Unblocker     ChainHopOptions `json:"unblocker,omitempty"`
}

type ChainHopOptions struct {
	Mode    string              `json:"mode,omitempty"`
	Warp    ChainWarpOptions    `json:"warp,omitempty"`
	Psiphon ChainPsiphonOptions `json:"psiphon,omitempty"`
	Profile ChainProfileOptions `json:"profile,omitempty"`
}

type ChainWarpOptions struct {
	LicenseKey string                   `json:"license-key,omitempty"`
	Endpoint   string                   `json:"endpoint,omitempty"`
	CleanIP    string                   `json:"clean-ip,omitempty"`
	CleanPort  uint16                   `json:"clean-port,omitempty"`
	Scanner    *ChainWarpScannerOptions `json:"scanner,omitempty"`
	Masque     *ChainWarpMasqueOptions  `json:"masque,omitempty"`
	Awg        *ChainWarpAwgOptions     `json:"awg,omitempty"`
	MTU        uint32                   `json:"mtu,omitempty"`
	Noise      string                   `json:"noise,omitempty"`
	NoiseSize  string                   `json:"noise-size,omitempty"`
	NoiseDelay string                   `json:"noise-delay,omitempty"`
	NoiseMode  string                   `json:"noise-mode,omitempty"`
}

type ChainWarpScannerOptions struct {
	SearchNoise  *bool    `json:"search-noise,omitempty"`
	MaxRTT       int      `json:"max-rtt,omitempty"`
	Timeout      int      `json:"timeout,omitempty"`
	Count        int      `json:"count,omitempty"`
	Concurrency  int      `json:"concurrency,omitempty"`
	Ports        []uint16 `json:"ports,omitempty"`
	CIDRs        []string `json:"cidrs,omitempty"`
	NoisePresets []string `json:"noise-presets,omitempty"`
	ChainSearchOptions
}

type ChainSearchOptions struct {
	SearchTimeout   int `json:"search-timeout,omitempty"`
	DeepConcurrency int `json:"deep-concurrency,omitempty"`
	BlockBitsIPv4   int `json:"block-bits-ipv4,omitempty"`
	BlockBitsIPv6   int `json:"block-bits-ipv6,omitempty"`
}

type ChainWarpMasqueOptions struct {
	VHTTP                    string `json:"vhttp,omitempty"`
	ServerName               string `json:"server-name,omitempty"`
	UseIPv6                  bool   `json:"use-ipv6,omitempty"`
	UDPTimeout               int    `json:"udp-timeout,omitempty"`
	UDPKeepalivePeriod       int    `json:"udp-keepalive,omitempty"`
	UDPInitialPacketSize     uint16 `json:"udp-initial-packet-size,omitempty"`
	ReconnectDelay           int    `json:"reconnect-delay,omitempty"`
	TLSInsecure              bool   `json:"tls-insecure,omitempty"`
	TLSFragment              bool   `json:"tls-fragment,omitempty"`
	TLSFragmentFallbackDelay int    `json:"tls-fragment-fallback-delay,omitempty"`
	TLSRecordFragment        bool   `json:"tls-record-fragment,omitempty"`
	ECHEnabled               bool   `json:"ech-enabled,omitempty"`
	ECHConfig                string `json:"ech-config,omitempty"`
	ECHQueryServerName       string `json:"ech-query-server-name,omitempty"`
}

type ChainWarpAwgOptions struct {
	Jc   int    `json:"jc,omitempty"`
	Jmin int    `json:"jmin,omitempty"`
	Jmax int    `json:"jmax,omitempty"`
	S1   int    `json:"s1,omitempty"`
	S2   int    `json:"s2,omitempty"`
	S3   int    `json:"s3,omitempty"`
	S4   int    `json:"s4,omitempty"`
	H1   string `json:"h1,omitempty"`
	H2   string `json:"h2,omitempty"`
	H3   string `json:"h3,omitempty"`
	H4   string `json:"h4,omitempty"`
	I1   string `json:"i1,omitempty"`
	I2   string `json:"i2,omitempty"`
	I3   string `json:"i3,omitempty"`
	I4   string `json:"i4,omitempty"`
	I5   string `json:"i5,omitempty"`
}

type ChainPsiphonOptions struct {
	Region           string                      `json:"region,omitempty"`
	ConduitPairingID string                      `json:"conduit-pairing-id,omitempty"`
	Scanner          *ChainPsiphonScannerOptions `json:"scanner,omitempty"`
}

type ChainPsiphonScannerOptions struct {
	Enabled     *bool    `json:"enabled,omitempty"`
	Sets        []string `json:"sets,omitempty"`
	CIDRs       []string `json:"cidrs,omitempty"`
	ServerNames []string `json:"server-names,omitempty"`
	Candidates  int      `json:"candidates,omitempty"`
	Count       int      `json:"count,omitempty"`
	Concurrency int      `json:"concurrency,omitempty"`
	Timeout     int      `json:"timeout,omitempty"`
	MaxRTT      int      `json:"max-rtt,omitempty"`
	ChainSearchOptions
}

type ChainProfileOptions struct {
	ID *string `json:"id,omitempty"`
}

// ChainModeDisplayName is the user-facing WARP/Psiphon label for a chain mode.
func ChainModeDisplayName(mode string) string {
	switch mode {
	case ChainModeWarp:
		return "WARP · WireGuard"
	case ChainModeWarpMasque:
		return "WARP · MASQUE"
	case ChainModeWarpAwg:
		return "WARP · AmneziaWG"
	case ChainModeWarpAuto:
		return "WARP · Auto"
	case ChainModePsiphon:
		return "Psiphon"
	case ChainModeProfile:
		return "Profile"
	case ChainModeSelectable:
		return "Selectable"
	case chainModeLowest:
		return "Lowest"
	default:
		return mode
	}
}

// ChainHopTag names the hop with its mode, e.g. "🔒 Extra Security · WARP · WireGuard §hide§".
func ChainHopTag(status, mode string) string {
	name := ChainModeDisplayName(mode)
	switch status {
	case ChainStatusExtraSecurity:
		return ChainExtraSecurityPrefix + " · " + name + " §hide§"
	case ChainStatusUnblocker:
		return ChainUnblockerPrefix + " · " + name + " §hide§"
	default:
		return name + " §hide§"
	}
}

// ChainTagDisplay is the tag without §hide§ (for UI lists).
func ChainTagDisplay(tag string) string {
	return strings.TrimSpace(strings.Split(tag, "§")[0])
}

func IsChainExtraSecurityTag(tag string) bool {
	return strings.HasPrefix(ChainTagDisplay(tag), ChainExtraSecurityPrefix)
}

func IsChainUnblockerTag(tag string) bool {
	return strings.HasPrefix(ChainTagDisplay(tag), ChainUnblockerPrefix)
}
