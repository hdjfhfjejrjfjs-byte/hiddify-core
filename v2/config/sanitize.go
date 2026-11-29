package config

import (
	"github.com/hiddify/hiddify-core/internal/rustbridge"
)

// SanitizeConfigJSON returns content with the values of sensitive keys replaced, at any depth,
// by "<redacted>". Invalid JSON comes back as nothing: it is safer to leave the configuration
// out than to share it as it is.
func SanitizeConfigJSON(content []byte) []byte {
	return rustbridge.SanitizeConfigJSON(content)
}
