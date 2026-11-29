//go:build cgo && darwin && !ios && arm64

package rustbridge

// #cgo LDFLAGS: ${SRCDIR}/../../rust/lib/darwin_arm64/libhiddify_core_rs.a -framework CoreFoundation
import "C"
