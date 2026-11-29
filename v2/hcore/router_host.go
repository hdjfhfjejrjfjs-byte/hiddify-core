package hcore

import (
	"sync"

	"github.com/hiddify/hiddify-core/internal/rustbridge"
)

// routerHostState mirrors the saved sysctl map returned by Rust so both in-process
// CGo and out-of-process `!cgo` builds restore the exact original values.
var routerHostState struct {
	sync.Mutex
	saved map[string]string
}

func prepareRouterHost() {
	routerHostState.Lock()
	defer routerHostState.Unlock()
	logs, saved := rustbridge.PrepareRouterHost()
	if len(saved) > 0 {
		if routerHostState.saved == nil {
			routerHostState.saved = make(map[string]string, len(saved))
		}
		for k, v := range saved {
			if _, exists := routerHostState.saved[k]; !exists {
				routerHostState.saved[k] = v
			}
		}
	}
	for _, entry := range logs {
		level := LogLevel_INFO
		if entry.Level == "warning" {
			level = LogLevel_WARNING
		}
		Log(level, LogType_CORE, entry.Message)
	}
}

func restoreRouterHost() {
	routerHostState.Lock()
	saved := routerHostState.saved
	routerHostState.saved = nil
	routerHostState.Unlock()
	rustbridge.RestoreRouterHost(saved)
}
