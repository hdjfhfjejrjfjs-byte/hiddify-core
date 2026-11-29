//go:build cgo && android && 386

package rustbridge

// #cgo LDFLAGS: -L${SRCDIR}/../../rust/lib/android_386 -l:libhiddify_core_rs.a -ldl -lm -lc
import "C"
