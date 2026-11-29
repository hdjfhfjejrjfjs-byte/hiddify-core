//go:build cgo && android && arm64

package rustbridge

// #cgo LDFLAGS: -L${SRCDIR}/../../rust/lib/android_arm64 -l:libhiddify_core_rs.a -ldl -lm -lc
import "C"
