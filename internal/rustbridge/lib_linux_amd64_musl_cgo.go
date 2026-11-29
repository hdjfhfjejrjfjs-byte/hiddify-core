//go:build cgo && linux && !android && amd64 && with_musl

package rustbridge

// #cgo LDFLAGS: -L${SRCDIR}/../../rust/lib/linux_amd64_musl -l:libhiddify_core_rs.a -static
import "C"
