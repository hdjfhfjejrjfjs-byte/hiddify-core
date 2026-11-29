package config

import (
	"context"
	"errors"
	"fmt"

	"github.com/hiddify/hiddify-core/internal/rustbridge"
	"github.com/sagernet/sing-box/option"
)

// ErrRouterModeUnsupported is the error of router mode on a system other than Linux.
var ErrRouterModeUnsupported = errors.New("router mode works only on Linux (a router, a gateway or a container on one)")

// ErrRouterModeNeedsRoot is the error of router mode without root: it changes the routing and the
// firewall of the whole system.
var ErrRouterModeNeedsRoot = errors.New("router mode needs root: it changes the routing and the firewall of the system")

// RouterModeError is the error of a router mode start that failed because of auto_redirect, with
// what the system lacks.
func RouterModeError(err error) error {
	return fmt.Errorf("router mode needs nftables and the nfqueue kernel module "+
		"(OpenWrt: kmod-nft-queue; Debian, Ubuntu: nftables and the nfnetlink_queue module): %w", err)
}

// DropAutoRedirect turns auto_redirect off in the TUN inbounds of options via Rust.
func DropAutoRedirect(options *option.Options) {
	if options == nil {
		return
	}
	ctx := ensureSingboxContext(context.Background())
	raw, err := options.MarshalJSONContext(ctx)
	if err != nil {
		return
	}
	updated, err := rustbridge.DropAutoRedirect(raw)
	if err != nil {
		return
	}
	var parsed option.Options
	if err := parsed.UnmarshalJSONContext(ctx, updated); err == nil {
		*options = parsed
	}
}
