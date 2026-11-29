//go:build cgo && ios && arm64 && tvos && tvossimulator

package rustbridge

// #cgo LDFLAGS: ${SRCDIR}/../../rust/lib/tvos_arm64_simulator/libhiddify_core_rs.a -framework CoreFoundation
import "C"
