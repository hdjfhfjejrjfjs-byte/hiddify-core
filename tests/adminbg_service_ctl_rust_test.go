package tests

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hiddify/hiddify-core/internal/rustbridge"
)

func TestAdminBgServiceCtlRustEquivalence(t *testing.T) {
	// 1. ControlDataDir matches Go's env-override precedence and platform defaults.
	t.Run("control_data_dir", func(t *testing.T) {
		t.Setenv("HIDDIFY_ADMIN_BG_DATA", "/tmp/custom-admin-bg")
		t.Setenv("HIDDIFY_TUNNEL_DATA", "/tmp/custom-tunnel")
		if got := rustbridge.ControlDataDir(); got != "/tmp/custom-admin-bg" {
			t.Fatalf("ControlDataDir with HIDDIFY_ADMIN_BG_DATA = %q, want /tmp/custom-admin-bg", got)
		}

		t.Setenv("HIDDIFY_ADMIN_BG_DATA", "")
		if got := rustbridge.ControlDataDir(); got != "/tmp/custom-tunnel" {
			t.Fatalf("ControlDataDir with HIDDIFY_TUNNEL_DATA = %q, want /tmp/custom-tunnel", got)
		}

		t.Setenv("HIDDIFY_TUNNEL_DATA", "")
		got := rustbridge.ControlDataDir()
		if got == "" {
			t.Fatalf("ControlDataDir default must not be empty")
		}
		if runtime.GOOS == "darwin" && got != "/Library/Application Support/Hiddify/AdminBgService/data" {
			t.Fatalf("ControlDataDir darwin default = %q", got)
		}
	})

	// 2. RoutedVPNInterface returns either empty or a utun* interface name.
	t.Run("routed_vpn_interface", func(t *testing.T) {
		iface := rustbridge.RoutedVPNInterface()
		if iface != "" && !strings.HasPrefix(iface, "utun") {
			t.Fatalf("RoutedVPNInterface returned unexpected non-utun interface %q", iface)
		}
	})

	// 3. WriteResources replaces directory, enforces name regex, permissions, and 32 MB limit.
	t.Run("write_resources", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "resources")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "stale.bin"), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}

		err := rustbridge.WriteResources(dir, map[string][]byte{
			"Rule_1-a.srs": []byte("payload"),
		})
		if err != nil {
			t.Fatalf("WriteResources valid failed: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dir, "stale.bin")); !os.IsNotExist(err) {
			t.Fatalf("expected stale.bin to be removed")
		}
		got, err := os.ReadFile(filepath.Join(dir, "Rule_1-a.srs"))
		if err != nil || string(got) != "payload" {
			t.Fatalf("unexpected written content: %q err=%v", string(got), err)
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(filepath.Join(dir, "Rule_1-a.srs"))
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("expected 0600 file perms, got %o", info.Mode().Perm())
			}
		}

		// Empty resources clears directory without error.
		if err := rustbridge.WriteResources(dir, nil); err != nil {
			t.Fatalf("WriteResources empty failed: %v", err)
		}
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 0 {
			t.Fatalf("expected empty dir after nil write, len=%d err=%v", len(entries), err)
		}

		// Invalid resource name must fail with exact error message.
		err = rustbridge.WriteResources(dir, map[string][]byte{"../escape": []byte("x")})
		if err == nil || err.Error() != "invalid saved VPN resource name" {
			t.Fatalf("expected invalid resource name error, got %v", err)
		}
	})
}
