package tests

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/hiddify/hiddify-core/internal/rustbridge"
	"github.com/hiddify/hiddify-core/v2/db"
	"github.com/hiddify/hiddify-core/v2/hcommon"
)

func chdirTempDB(t *testing.T) string {
	t.Helper()
	prev, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	dir := t.TempDir()
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("Chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(prev) })
	return dir
}

func TestDBAppSettingsRoundTripPreservesTypes(t *testing.T) {
	chdirTempDB(t)
	tbl := db.GetTable[hcommon.AppSettings]()

	if _, err := tbl.Get("missing"); !errors.Is(err, db.ErrNotFound) {
		t.Fatalf("expected db.ErrNotFound, got %v", err)
	}

	certBytes := []byte("-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----\n")
	if err := tbl.UpdateInsert(
		&hcommon.AppSettings{Id: "bytes_key", Value: certBytes},
		&hcommon.AppSettings{Id: "str_key", Value: `{"enable-tun":true}`},
		&hcommon.AppSettings{Id: "bool_key", Value: true},
		&hcommon.AppSettings{Id: "int_key", Value: int64(42)},
	); err != nil {
		t.Fatalf("UpdateInsert: %v", err)
	}

	gotBytes, err := tbl.Get("bytes_key")
	if err != nil || string(gotBytes.Value.([]byte)) != string(certBytes) {
		t.Fatalf("bytes_key mismatch: got=%v err=%v", gotBytes, err)
	}
	gotStr, err := tbl.Get("str_key")
	if err != nil || gotStr.Value.(string) != `{"enable-tun":true}` {
		t.Fatalf("str_key mismatch: got=%v err=%v", gotStr, err)
	}
	gotBool, err := tbl.Get("bool_key")
	if err != nil || gotBool.Value.(bool) != true {
		t.Fatalf("bool_key mismatch: got=%v err=%v", gotBool, err)
	}
	gotInt, err := tbl.Get("int_key")
	if err != nil || gotInt.Value.(int64) != 42 {
		t.Fatalf("int_key mismatch: got=%v err=%v", gotInt, err)
	}

	all, err := tbl.All()
	if err != nil || len(all) != 4 {
		t.Fatalf("All mismatch: len=%d err=%v", len(all), err)
	}

	if err := tbl.Delete("bool_key", "nonexistent"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := tbl.Get("bool_key"); !errors.Is(err, db.ErrNotFound) {
		t.Fatalf("expected db.ErrNotFound after delete, got %v", err)
	}
}

func TestDBCorruptAndUnreadableStoreErrorsMatchContract(t *testing.T) {
	dir := chdirTempDB(t)
	tbl := db.GetTable[hcommon.AppSettings]()
	if err := tbl.UpdateInsert(&hcommon.AppSettings{Id: "k", Value: "v"}); err != nil {
		t.Fatalf("UpdateInsert: %v", err)
	}

	// Corrupt JSON must report db.ErrInvalidValue.
	keyFile := hex.EncodeToString([]byte("k")) + ".json"
	if err := os.WriteFile(filepath.Join(dir, "data", "AppSettings.db", keyFile), []byte("{not-json"), 0o600); err != nil {
		t.Fatalf("write corrupt file: %v", err)
	}
	if _, err := tbl.Get("k"); !errors.Is(err, db.ErrInvalidValue) {
		t.Fatalf("expected db.ErrInvalidValue, got %v", err)
	}

	// Store path blocked by regular file must report a store error (neither ErrNotFound nor ErrInvalidValue).
	if err := os.RemoveAll(filepath.Join(dir, "data", "AppSettings.db")); err != nil {
		t.Fatalf("RemoveAll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "data", "AppSettings.db"), nil, 0o644); err != nil {
		t.Fatalf("WriteFile blocker: %v", err)
	}
	_, err := tbl.Get("k")
	if err == nil || errors.Is(err, db.ErrNotFound) || errors.Is(err, db.ErrInvalidValue) {
		t.Fatalf("expected raw store error, got %v", err)
	}
}

func TestDBConcurrentAtomicReadWriteNoLockStalls(t *testing.T) {
	dir := chdirTempDB(t)
	tbl := db.GetTable[hcommon.AppSettings]()

	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			key := fmt.Sprintf("key-%d", idx%4)
			val := fmt.Sprintf("val-%d", idx)
			if err := tbl.UpdateInsert(&hcommon.AppSettings{Id: key, Value: val}); err != nil {
				t.Errorf("UpdateInsert: %v", err)
				return
			}
			got, err := tbl.Get(key)
			if err != nil || got.Value.(string) == "" {
				t.Errorf("Get(%s): got=%v err=%v", key, got, err)
				return
			}
			if _, err := tbl.All(); err != nil {
				t.Errorf("All: %v", err)
			}
		}(i)
	}
	wg.Wait()

	// Direct rustbridge KV check against the same directory.
	entries, err := rustbridge.KVAll(dir, "AppSettings")
	if err != nil || len(entries) != 4 {
		t.Fatalf("rustbridge.KVAll expected 4 entries, got len=%d err=%v", len(entries), err)
	}
}
