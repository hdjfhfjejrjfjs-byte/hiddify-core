//go:build cgo && ios && arm64 && !tvos && iossimulator

package rustbridge

// #cgo LDFLAGS: ${SRCDIR}/../../rust/lib/ios_arm64_simulator/libhiddify_core_rs.a -framework CoreFoundation
import "C"
