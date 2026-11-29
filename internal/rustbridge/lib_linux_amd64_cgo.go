//go:build cgo && linux && !android && amd64 && !with_musl

package rustbridge

// #cgo LDFLAGS: -L${SRCDIR}/../../rust/lib/linux_amd64 -l:libhiddify_core_rs.a -ldl -lm -lpthread
import "C"
