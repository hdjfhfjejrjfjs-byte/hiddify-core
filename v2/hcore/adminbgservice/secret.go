package adminbgservice

import (
	"github.com/hiddify/hiddify-core/internal/rustbridge"
)

func controlDataDir() string {
	return rustbridge.ControlDataDir()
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
