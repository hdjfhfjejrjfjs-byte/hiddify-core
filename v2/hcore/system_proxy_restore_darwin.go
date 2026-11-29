//go:build darwin && !ios

package hcore

import "github.com/hiddify/hiddify-core/internal/rustbridge"

// restoreSystemProxy turns off each proxy of a network service that still points at address
// via `hiddify-service-ctl::host_net::restore_system_proxy_darwin`.
func restoreSystemProxy(address string) error {
	return rustbridge.RestoreSystemProxyDarwin(address)
}
