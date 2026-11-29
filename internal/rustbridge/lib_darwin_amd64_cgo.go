//go:build cgo && darwin && !ios && amd64

package rustbridge

// #cgo LDFLAGS: ${SRCDIR}/../../rust/lib/darwin_amd64/libhiddify_core_rs.a -framework CoreFoundation
import "C"
