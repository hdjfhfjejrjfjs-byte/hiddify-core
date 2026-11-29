package adminbgservice

import (
	"fmt"

	"github.com/hiddify/hiddify-core/internal/rustbridge"
	"github.com/hiddify/hiddify-core/v2/hcore/buildid"
)

func WriteRunningBinaryStamp() error {
	if !buildid.IsSet() {
		return fmt.Errorf("tunnel service was built without a build id; rebuild hiddify-core so its Makefile embeds one")
	}
	return rustbridge.WriteRunningBinaryStamp(buildid.Get())
}

func ReadBinaryStamp() (string, error) {
	return rustbridge.ReadBinaryStamp()
}

func SameBuild(expected string) (bool, error) {
	return rustbridge.SameBuild(expected)
}
