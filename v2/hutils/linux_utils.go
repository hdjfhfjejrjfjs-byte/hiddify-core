//go:build linux && !android

package hutils

import (
	"os"

	"github.com/hiddify/hiddify-core/internal/rustbridge"
	"github.com/sagernet/sing-box/experimental/libbox"
)

func RedirectStderr(path string) error {
	return libbox.RedirectStderr(path)
}

func IsAdmin() bool {
	return rustbridge.IsAdmin()
}

func TunAllowed() bool {
	return rustbridge.TunAllowed()
}

func ExecuteCmd(executablePath string, background bool, args ...string) (string, error) {
	return rustbridge.ExecuteCmd(executablePath, background, args...)
}

func Chmod(path string, mode os.FileMode) error {
	return os.Chmod(path, mode)
}
