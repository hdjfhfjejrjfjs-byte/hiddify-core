package tests

import (
	"os"
	"testing"

	"github.com/hiddify/hiddify-core/v2/hcore/hprocess"
)

func TestAliveAndRaisePriorityViaRust(t *testing.T) {
	if !hprocess.Alive(int32(os.Getpid())) {
		t.Fatalf("expected current process %d to be alive", os.Getpid())
	}
	if hprocess.Alive(0) || hprocess.Alive(-1) || hprocess.Alive(2147483647) {
		t.Fatalf("expected invalid/non-existent pids not to be alive")
	}
	hprocess.RaisePriority()
}
