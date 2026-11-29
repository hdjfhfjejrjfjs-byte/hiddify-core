package config

import (
	"context"

	"github.com/hiddify/hiddify-core/internal/rustbridge"
	"github.com/sagernet/sing-box/option"
)

// SystemProxyTarget is where an inbound asked the system proxy to point.
type SystemProxyTarget struct {
	Address      string
	SupportSOCKS bool
}

// TakeSystemProxy turns off set_system_proxy on every inbound and returns where the first one
// pointed, backed by Rust (`hiddify-config-conv::builder::inbounds::system_proxy_op`).
func TakeSystemProxy(options *option.Options) *SystemProxyTarget {
	return systemProxy(options, true)
}

// SystemProxyOf is where the config's first set_system_proxy inbound points, nil when none has it.
func SystemProxyOf(options *option.Options) *SystemProxyTarget {
	return systemProxy(options, false)
}

func systemProxy(options *option.Options, take bool) *SystemProxyTarget {
	if options == nil {
		return nil
	}
	ctx := ensureSingboxContext(context.Background())
	raw, err := options.MarshalJSONContext(ctx)
	if err != nil {
		return nil
	}
	info, err := rustbridge.SystemProxyOp(raw, take)
	if err != nil || info == nil {
		return nil
	}
	if take && len(info.UpdatedJSON) > 0 {
		var parsed option.Options
		if err := parsed.UnmarshalJSONContext(ctx, info.UpdatedJSON); err == nil {
			*options = parsed
		}
	}
	if !info.Found {
		return nil
	}
	return &SystemProxyTarget{
		Address:      info.Address,
		SupportSOCKS: info.SupportSOCKS,
	}
}
