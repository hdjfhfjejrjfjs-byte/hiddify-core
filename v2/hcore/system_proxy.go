package hcore

import (
	"runtime"
	"sync"

	"github.com/hiddify/hiddify-core/v2/config"
	"github.com/sagernet/sing-box/option"
)

// A core running as root for a user (the admin_bgservice on Windows and Linux) cannot set that
// user's system proxy: the user's desktop session (D-Bus, Wayland) and registry are out of its
// reach. It runs its config without set_system_proxy and reports the address; the app then sets
// the user's system proxy via libhiddify_rust (hiddify-net::system_proxy).
var systemProxyState struct {
	access sync.Mutex
	// reported by the root core: where the config's system proxy pointed
	delegated *config.SystemProxyTarget
}

// takeDelegatedSystemProxy takes the system proxy out of options when this core delegates it, and
// returns where it pointed.
func takeDelegatedSystemProxy(options *option.Options) *config.SystemProxyTarget {
	if hopts := static.HiddifyOptions; hopts != nil && hopts.DelegateSystemProxy {
		return config.TakeSystemProxy(options)
	}
	return nil
}

// recordDelegatedSystemProxy records where the running config's system proxy points, once the
// engine runs it; a refused hot reload keeps the running config's.
func recordDelegatedSystemProxy(target *config.SystemProxyTarget) {
	systemProxyState.access.Lock()
	systemProxyState.delegated = target
	systemProxyState.access.Unlock()
}

// DelegatedSystemProxy is where the running config's system proxy points, for the user's app to
// set; nil when it has none, or when this core sets its own.
func DelegatedSystemProxy() *config.SystemProxyTarget {
	systemProxyState.access.Lock()
	defer systemProxyState.access.Unlock()
	if static.CoreState != CoreStates_STARTED {
		return nil
	}
	return systemProxyState.delegated
}

// SystemProxyDelegationSupported reports whether a root core here hands the system proxy to the
// user's app. On macOS the root daemon sets it itself: networksetup applies to every user.
func SystemProxyDelegationSupported() bool {
	return runtime.GOOS == "windows" || runtime.GOOS == "linux"
}
