//go:build (!linux && !windows) || android

package hutils

import (
	"os"

	"github.com/hiddify/hiddify-core/internal/rustbridge"
)

func TunAllowed() bool {
	return rustbridge.TunAllowed()
}

func ExecuteCmd(executablePath string, background bool, args ...string) (string, error) {
	return rustbridge.ExecuteCmd(executablePath, background, args...)
}

func IsAdmin() bool {
	return rustbridge.IsAdmin()
}

func Chmod(path string, mode os.FileMode) error {
	return os.Chmod(path, mode)
}
