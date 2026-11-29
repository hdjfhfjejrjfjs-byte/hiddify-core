//go:build cgo && ios && amd64 && tvos && tvossimulator

package rustbridge

// #cgo LDFLAGS: ${SRCDIR}/../../rust/lib/tvos_amd64_simulator/libhiddify_core_rs.a -framework CoreFoundation
import "C"
