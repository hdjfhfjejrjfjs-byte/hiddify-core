//go:build cgo && windows && amd64

package rustbridge

// #cgo LDFLAGS: -L${SRCDIR}/../../rust/lib/windows_amd64 -l:libhiddify_core_rs.a -lws2_32 -luserenv -lbcrypt -lntdll -ladvapi32 -lshell32 -liphlpapi
import "C"
