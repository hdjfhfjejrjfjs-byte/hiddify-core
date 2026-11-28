//go:build ignore

package hcore

import (
	"context"
	"runtime"

	hcommon "github.com/hiddify/hiddify-core/v2/hcommon"
	"github.com/sagernet/sing-box/common/settings"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

// Archived legacy user-space system proxy delegation (moved to Rust: hiddify-net::system_proxy).

func (s *CoreService) SetSystemProxyEnabled(ctx context.Context, in *SetSystemProxyEnabledRequest) (*hcommon.Response, error) {
	var err error
	if in.IsEnabled {
		err = EnableUserSystemProxy(in.Address, in.SupportSocks)
	} else {
		cleanupStoppedEngine()
		err = DisableUserSystemProxy()
	}
	if err != nil {
		return &hcommon.Response{Code: hcommon.ResponseCode_FAILED, Message: err.Error()}, nil
	}
	return &hcommon.Response{Code: hcommon.ResponseCode_OK}, nil
}

func (s *CoreService) GetSystemProxyStatus(ctx context.Context, empty *hcommon.Empty) (*SystemProxyStatus, error) {
	systemProxyState.access.Lock()
	defer systemProxyState.access.Unlock()
	proxy := systemProxyState.proxy
	return &SystemProxyStatus{
		Available: SystemProxyDelegationSupported(),
		Enabled:   proxy != nil && proxy.IsEnabled(),
	}, nil
}

func cleanupStoppedEngine() {
	if static.startedService.Load() != nil || currentCoreState() != CoreStates_STOPPED {
		return
	}
	cleanupLeftovers()
}

func EnableUserSystemProxy(address string, supportSOCKS bool) error {
	if !SystemProxyDelegationSupported() {
		return E.New("set system proxy: not delegated on ", runtime.GOOS)
	}
	server := M.ParseSocksaddr(address)
	if !server.IsValid() {
		return E.New("set system proxy: invalid address ", address)
	}
	systemProxyState.access.Lock()
	defer systemProxyState.access.Unlock()
	disableUserSystemProxyLocked()
	proxy, err := settings.NewSystemProxy(context.Background(), server, supportSOCKS, nil)
	if err != nil {
		return E.Cause(err, "set system proxy")
	}
	if err := proxy.Enable(); err != nil {
		_ = proxy.Close()
		return E.Cause(err, "set system proxy")
	}
	systemProxyState.proxy = proxy
	markUserSystemProxy(server.String())
	return nil
}

func DisableUserSystemProxy() error {
	systemProxyState.access.Lock()
	defer systemProxyState.access.Unlock()
	return disableUserSystemProxyLocked()
}

func disableUserSystemProxyLocked() error {
	proxy := systemProxyState.proxy
	if proxy == nil {
		return nil
	}
	systemProxyState.proxy = nil
	err := proxy.Disable()
	markUserSystemProxy("")
	_ = proxy.Close()
	return err
}
