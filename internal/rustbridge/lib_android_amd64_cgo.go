//go:build cgo && android && amd64

package rustbridge

// #cgo LDFLAGS: -L${SRCDIR}/../../rust/lib/android_amd64 -l:libhiddify_core_rs.a -ldl -lm -lc
import "C"
