package hcore

import "github.com/hiddify/hiddify-core/internal/rustbridge"

// restoreSystemProxy turns off leftover system proxy settings via unified cross-platform
// Rust implementation (`hiddify-service-ctl::host_net::restore_system_proxy`):
// macOS networksetup, Windows WinINet, Linux gsettings/kwriteconfig, and mobile no-op.
func restoreSystemProxy(address string) error {
	return rustbridge.RestoreSystemProxy(address)
}
