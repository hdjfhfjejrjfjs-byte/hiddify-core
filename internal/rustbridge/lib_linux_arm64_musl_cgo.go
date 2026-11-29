//go:build cgo && linux && !android && arm64 && with_musl

package rustbridge

// #cgo LDFLAGS: -L${SRCDIR}/../../rust/lib/linux_arm64_musl -l:libhiddify_core_rs.a -static
import "C"
