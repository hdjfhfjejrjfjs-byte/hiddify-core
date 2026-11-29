package config

import (
	"context"

	"github.com/hiddify/hiddify-core/internal/rustbridge"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

// ProxyDetail formats transport and security detail for a single outbound options value.
// Batch extraction for an entire config runs in Rust (`hiddify-config-conv::builder::outbounds::proxy_details_from_doc`).
func ProxyDetail(options any) string {
	var typ string
	switch options.(type) {
	case *option.VLESSOutboundOptions:
		typ = C.TypeVLESS
	case *option.VMessOutboundOptions:
		typ = C.TypeVMess
	case *option.TrojanOutboundOptions:
		typ = C.TypeTrojan
	default:
		return ""
	}
	details := ProxyDetails(&option.Options{
		Outbounds: []option.Outbound{{Type: typ, Tag: "_", Options: options}},
	})
	return details["_"]
}

// ProxyDetails returns transport/security detail strings by tag via Rust.
func ProxyDetails(options *option.Options) map[string]string {
	if options == nil {
		return map[string]string{}
	}
	ctx := ensureSingboxContext(context.Background())
	raw, err := options.MarshalJSONContext(ctx)
	if err != nil {
		return map[string]string{}
	}
	details, err := rustbridge.ProxyDetails(raw)
	if err != nil || details == nil {
		return map[string]string{}
	}
	return details
}
