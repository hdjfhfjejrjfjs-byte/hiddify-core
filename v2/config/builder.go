package config

import (
	context "context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"runtime"
	"strings"
	sync "sync"

	"github.com/hiddify/hiddify-core/internal/rustbridge"
	"github.com/hiddify/hiddify-core/v2/hutils"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

// A balancer's member takes the selection when faster by more than the larger of the two: a
// share of the selected member's delay (100 ms is left for 60 ms, not for 90 ms), with a floor
// against the jitter of close pings (25 ms is not left for 22 ms).
const (
	BalancerTolerance      uint16 = 30
	BalancerToleranceRatio        = 0.2
)

const (
	DNSRemoteTag           = "dns-remote"
	DNSRemoteTagFallback   = "dns-remote-fallback"
	DNSLocalTag            = "dns-local"
	DNSStaticTag           = "dns-static"
	DNSDirectTag           = "dns-direct"
	DNSRemoteNoWarpTag     = "dns-remote-no-warp"
	DNSFakeTag             = "dns-fake"
	DNSTricksDirectTag     = "dns-trick-direct"
	DNSMultiDirectTag      = "dns-direct-group"
	DNSMultiRemoteTag      = "dns-remote-group"
	DNSRemoteViaProfileTag = "dns-remote-via-profile"

	OutboundDirectTag         = "direct §hide§"
	OutboundBypassTag         = "bypass §hide§"
	OutboundSelectTag         = "select"
	OutboundURLTestTag        = "lowest"
	OutboundRoundRobinTag     = "balance"
	OutboundDirectFragmentTag = "direct-fragment §hide§"

	InboundTUNTag        = "tun-in"
	InboundMixedTag      = "mixed-in"
	InboundLanSharingTag = "lan-sharing-in"
	InboundTProxy        = "tproxy-in"
	InboundRedirect      = "redirect-in"
	InboundDirectTag     = "dns-in"

	ProxyUser = "hiddify"
)

const (
	OutboundMainDetour       = OutboundSelectTag
	OutboundWARPConfigDetour = OutboundDirectFragmentTag
)

var (
	PredefinedOutboundTags = []string{
		OutboundDirectTag,
		OutboundBypassTag,
		OutboundSelectTag,
		OutboundURLTestTag,
		OutboundDirectFragmentTag,
		ChainExtraSecurityTag,
		ChainUnblockerTag,
	}
	DnsDirectTags = []string{DNSStaticTag, DNSDirectTag, DNSLocalTag}
	DnsRemoteTags = []string{DNSRemoteTag, DNSRemoteTagFallback, DNSTricksDirectTag}
	DEFAULT_DNS_TTL = uint32(60 * 60 * 24)
)

// defaultClashApiSecret is generated once per process so identical settings build identical
// configs across hot reloads.
var defaultClashApiSecret = sync.OnceValue(func() string {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "hiddify"
	}
	return base64.URLEncoding.EncodeToString(buf)[:16]
})

func isIPv6Supported() bool {
	if C.IsIos || C.IsDarwin {
		return true
	}
	_, err := net.ResolveIPAddr("ip6", "::1")
	return err == nil
}

func isDNSOutbound(out option.Outbound) bool {
	if out.Type == C.TypeDNS {
		return true
	}
	invalid, ok := out.Options.(*option.HInvalidOptions)
	return ok && invalid.OriginalType == C.TypeDNS
}

// BuildConfig builds the full sing-box configuration from `inputOpt` and `hopts`,
// delegating the entire JSON-to-JSON policy pipeline to Rust (`hiddify-config-conv::builder`).
func BuildConfig(ctx context.Context, hopts *HiddifyOptions, inputOpt *ReadOptions) (*option.Options, error) {
	ctx = ensureSingboxContext(ctx)
	if hopts == nil {
		hopts = DefaultHiddifyOptions()
	}

	input, err := ReadSingOptions(ctx, inputOpt)
	if err != nil {
		return nil, err
	}
	inputJSON, err := input.MarshalJSONContext(ctx)
	if err != nil {
		return nil, err
	}

	// Copy hopts to avoid mutating caller state while filling process-stable clash secret.
	effective := *hopts
	if effective.EnableClashApi && effective.ClashApiSecret == "" {
		effective.ClashApiSecret = defaultClashApiSecret()
	}
	optionsJSON, err := json.Marshal(&effective)
	if err != nil {
		return nil, err
	}

	systemEngine := ""
	if effective.UseSystemTLSEngine == nil || *effective.UseSystemTLSEngine {
		systemEngine = usableTLSEngine()
	}

	bctx := rustbridge.BuildConfigContext{
		OS:                    runtime.GOOS,
		IsAdmin:               hutils.IsAdmin(),
		HostHasIPv4:           hostHasIPv4(),
		IPv6Supported:         isIPv6Supported(),
		AutoRedirectAvailable: AutoRedirectAvailable(),
		SystemTLSEngine:       systemEngine,
		ClashAPISecret:        effective.ClashApiSecret,
	}

	builtJSON, warnings, err := rustbridge.BuildConfig(inputJSON, optionsJSON, bctx)
	if err != nil {
		return nil, mapBuildError(err)
	}
	for _, w := range warnings {
		log.Warn(w)
	}

	var options option.Options
	if err := options.UnmarshalJSONContext(ctx, builtJSON); err != nil {
		return nil, fmt.Errorf("decode built sing-box config: %w", err)
	}
	return &options, nil
}

func mapBuildError(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if strings.HasPrefix(msg, "router_mode_unsupported:") {
		return ErrRouterModeUnsupported
	}
	if strings.HasPrefix(msg, "router_mode_needs_root:") {
		return ErrRouterModeNeedsRoot
	}
	return err
}
