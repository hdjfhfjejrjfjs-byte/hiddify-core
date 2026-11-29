//go:build windows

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

var TunAllowed = IsAdmin

func ExecuteCmd(exe string, background bool, args ...string) (string, error) {
	return rustbridge.ExecuteCmd(exe, background, args...)
}

func Chmod(path string, mode os.FileMode) error {
	return os.Chmod(path, mode)
}
