package adminbgservice

import (
	"github.com/hiddify/hiddify-core/internal/rustbridge"
)

// ConnectRequest is the JSON file the macOS app writes before `Hiddify --tunnel connect`.
type ConnectRequest struct {
	ConfigContent      string            `json:"configContent"`
	ConfigName         string            `json:"configName"`
	SettingsJSON       string            `json:"settingsJSON"`
	Resources          map[string][]byte `json:"resources"`
	DisableMemoryLimit bool              `json:"disableMemoryLimit"`
	OwnerPID           int32             `json:"ownerPid"`
	ProxyOnly          bool              `json:"proxyOnly"`
}

func ConnectFromFile(path string) error {
	return rustbridge.ConnectFromFile(path)
}

func DisconnectAdminBg() error {
	return rustbridge.DisconnectAdminBg()
}
