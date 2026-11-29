//go:build cgo && ((darwin && (amd64 || arm64)) || (ios && (amd64 || arm64)) || (android && (arm64 || arm || amd64 || 386)) || (windows && amd64) || (linux && (amd64 || arm64)))

package rustbridge

/*
#include <stdlib.h>
#include <stdint.h>

extern char* hiddify_rs_call(const uint8_t* op_ptr, size_t op_len, const uint8_t* req_ptr, size_t req_len);
extern void hiddify_rs_free_string(char* ptr);
*/
import "C"

import (
	"fmt"
	"unsafe"
)

func rawCall(op string, req []byte) ([]byte, error) {
	opBytes := []byte(op)
	var opPtr *C.uint8_t
	if len(opBytes) > 0 {
		opPtr = (*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(opBytes)))
	}
	var reqPtr *C.uint8_t
	if len(req) > 0 {
		reqPtr = (*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(req)))
	}
	resPtr := C.hiddify_rs_call(opPtr, C.size_t(len(opBytes)), reqPtr, C.size_t(len(req)))
	if resPtr == nil {
		return nil, fmt.Errorf("rustbridge: null response for op %q", op)
	}
	defer C.hiddify_rs_free_string(resPtr)
	return []byte(C.GoString(resPtr)), nil
}
