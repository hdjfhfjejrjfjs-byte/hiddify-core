//go:build cgo && android && arm

package rustbridge

// #cgo LDFLAGS: -L${SRCDIR}/../../rust/lib/android_arm -l:libhiddify_core_rs.a -ldl -lm -lc
import "C"
