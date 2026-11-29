//go:build cgo && ios && amd64 && !tvos && iossimulator

package rustbridge

// #cgo LDFLAGS: ${SRCDIR}/../../rust/lib/ios_amd64_simulator/libhiddify_core_rs.a -framework CoreFoundation
import "C"
