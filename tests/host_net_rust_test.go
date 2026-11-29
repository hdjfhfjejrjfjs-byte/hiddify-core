package tests

import (
	"context"
	"net/netip"
	"testing"

	"github.com/hiddify/hiddify-core/internal/rustbridge"
	hcommon "github.com/hiddify/hiddify-core/v2/hcommon"
	"github.com/hiddify/hiddify-core/v2/hcore"
)

func TestHostNetRustBridgeEquivalence(t *testing.T) {
	// Invalid address must fail with split host/port error matching net.SplitHostPort / M.ParseSocksaddr.
	if err := rustbridge.RestoreSystemProxyDarwin("127.0.0.1"); err == nil {
		t.Fatalf("expected error for address without port")
	}
	if err := rustbridge.RestoreSystemProxyDarwin("::1:12334"); err == nil {
		t.Fatalf("expected error for unbracketed IPv6 address")
	}
	for _, bad := range []string{"127.0.0.1", "127.0.0.1:0", ":12334", "::1:12334", ""} {
		if err := rustbridge.RestoreSystemProxy(bad); err == nil {
			t.Fatalf("RestoreSystemProxy(%q) expected error", bad)
		}
	}
	// Router host calls are safe no-ops on non-Linux hosts.
	_, saved := rustbridge.PrepareRouterHost()
	rustbridge.RestoreRouterHost(saved)

	// Host interface probing via Rust host_net.
	svc := &hcore.CoreService{}
	resp, err := svc.GetLANIP(context.Background(), &hcommon.Empty{})
	if err != nil {
		t.Fatalf("GetLANIP returned error: %v", err)
	}
	addr, err := netip.ParseAddr(resp.GetIp())
	if err != nil || !addr.Is4() {
		t.Fatalf("GetLANIP returned invalid IPv4 %q: %v", resp.GetIp(), err)
	}
	_ = rustbridge.HostHasIPv4()
	if summary := rustbridge.HostInterfacesSummary(); len(summary) > 0 {
		for _, item := range summary {
			if item.Name == "" {
				t.Fatalf("expected non-empty interface name in summary")
			}
		}
	}
}
