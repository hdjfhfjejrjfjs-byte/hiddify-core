//go:build cgo && linux && !android && arm64 && !with_musl

package rustbridge

// #cgo LDFLAGS: -L${SRCDIR}/../../rust/lib/linux_arm64 -l:libhiddify_core_rs.a -ldl -lm -lpthread
import "C"
