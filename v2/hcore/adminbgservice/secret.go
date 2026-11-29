package adminbgservice

import (
	"os"
	"path/filepath"
	"runtime"

	"github.com/hiddify/hiddify-core/internal/rustbridge"
)

func controlDataDir() string {
	if dir := os.Getenv("HIDDIFY_ADMIN_BG_DATA"); dir != "" {
		return dir
	}
	if dir := os.Getenv("HIDDIFY_TUNNEL_DATA"); dir != "" {
		return dir
	}
	switch runtime.GOOS {
	case "darwin":
		return "/Library/Application Support/Hiddify/AdminBgService/data"
	case "windows":
		base := os.Getenv("PROGRAMDATA")
		if base == "" {
			base = `C:\ProgramData`
		}
		return filepath.Join(base, "Hiddify", "AdminBgService")
	default:
		return "/var/lib/hiddify-admin-bgservice"
	}
}

func EnsureControlSecret(owner string) (string, error) {
	return rustbridge.EnsureControlSecret(owner)
}

func LoadControlSecret() (string, error) {
	if foregroundSecret != "" {
		return foregroundSecret, nil
	}
	return rustbridge.LoadControlSecret()
}
