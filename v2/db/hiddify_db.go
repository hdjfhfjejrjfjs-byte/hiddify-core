package db

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
)

// ErrNotFound is the error of Get when no item has the id, and ErrInvalidValue when the stored
// item cannot be read back. Any other error of Get is the store's (it could not be opened or
// read): the item may well be there.
var (
	ErrNotFound     = errors.New("not found")
	ErrInvalidValue = errors.New("invalid stored value")
)

var storeMu sync.RWMutex

// Table represents an atomic per-key JSON file store under data/<TypeName>.db/.
// Using atomic temp-file + fsync + rename avoids single-process LevelDB file locks and Go-only
// gob encoding across foreground/extension processes.
type Table[T any] struct {
	name string
}

// GetTable returns a Table instance for generic struct type T, ensuring T has an "Id" field.
func GetTable[T any]() *Table[T] {
	var t T
	typ := reflect.TypeOf(t)
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	if typ.Kind() != reflect.Struct {
		panic(fmt.Sprintf("Table %v must be a struct", typ))
	}
	if _, ok := typ.FieldByName("Id"); !ok {
		panic(fmt.Sprintf("Table %s must have a field named 'Id'", typ.Name()))
	}
	return &Table[T]{name: typ.Name()}
}

func (tbl *Table[T]) dirPath() string {
	return filepath.Join("data", tbl.name+".db")
}

func keyFileName(id any) string {
	raw := fmt.Sprint(id)
	if raw == "" {
		return "_.json"
	}
	return hex.EncodeToString([]byte(raw)) + ".json"
}

func extractID[T any](item *T) (any, error) {
	if item == nil {
		return nil, errors.New("nil item")
	}
	val := reflect.Indirect(reflect.ValueOf(item))
	if val.Kind() != reflect.Struct {
		return nil, errors.New("item is not a struct")
	}
	field := val.FieldByName("Id")
	if !field.IsValid() {
		return nil, errors.New("missing Id field")
	}
	return field.Interface(), nil
}

func ensureStoreDir(dir string, create bool) error {
	info, err := os.Stat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if !create {
				return ErrNotFound
			}
			return os.MkdirAll(dir, 0o700)
		}
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("store path %s is not a directory", dir)
	}
	return nil
}

func atomicWriteFile(dir, fileName string, data []byte) error {
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	_ = os.Chmod(tmpName, 0o600)

	if err := os.Rename(tmpName, filepath.Join(dir, fileName)); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func Serialize(data any) ([]byte, error) {
	return json.Marshal(data)
}

func Deserialize[T any](data []byte) (*T, error) {
	var obj T
	if err := json.Unmarshal(data, &obj); err != nil {
		return nil, err
	}
	return &obj, nil
}

// All retrieves all JSON entries in deterministic key-file order.
func (tbl *Table[T]) All() ([]*T, error) {
	storeMu.RLock()
	defer storeMu.RUnlock()

	dir := tbl.dirPath()
	if err := ensureStoreDir(dir, false); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to open database %s, error: %w", tbl.name, err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("failed to open database %s, error: %w", tbl.name, err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".json") && !strings.HasPrefix(entry.Name(), ".") {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)

	items := make([]*T, 0, len(names))
	for _, name := range names {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		item, err := Deserialize[T](raw)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w: %w", tbl.name, name, ErrInvalidValue, err)
		}
		items = append(items, item)
	}
	return items, nil
}

// UpdateInsert atomically writes each item under its Id.
func (tbl *Table[T]) UpdateInsert(items ...*T) error {
	storeMu.Lock()
	defer storeMu.Unlock()

	dir := tbl.dirPath()
	if err := ensureStoreDir(dir, true); err != nil {
		return fmt.Errorf("failed to open database %s, error: %w", tbl.name, err)
	}

	for _, item := range items {
		id, err := extractID(item)
		if err != nil {
			return err
		}
		raw, err := Serialize(item)
		if err != nil {
			return err
		}
		if err := atomicWriteFile(dir, keyFileName(id), raw); err != nil {
			return err
		}
	}
	return nil
}

// Delete removes entries by their IDs; deleting a missing key succeeds.
func (tbl *Table[T]) Delete(ids ...any) error {
	storeMu.Lock()
	defer storeMu.Unlock()

	dir := tbl.dirPath()
	if err := ensureStoreDir(dir, false); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		return fmt.Errorf("failed to open database %s, error: %w", tbl.name, err)
	}

	for _, id := range ids {
		err := os.Remove(filepath.Join(dir, keyFileName(id)))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Get retrieves a single item by its ID.
func (tbl *Table[T]) Get(id any) (*T, error) {
	storeMu.RLock()
	defer storeMu.RUnlock()

	dir := tbl.dirPath()
	if err := ensureStoreDir(dir, false); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, fmt.Errorf("%s %v: %w", tbl.name, id, ErrNotFound)
		}
		return nil, fmt.Errorf("failed to open database %s, error: %w", tbl.name, err)
	}

	raw, err := os.ReadFile(filepath.Join(dir, keyFileName(id)))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%s %v: %w", tbl.name, id, ErrNotFound)
		}
		return nil, err
	}
	item, err := Deserialize[T](raw)
	if err != nil {
		return nil, fmt.Errorf("%s %v: %w: %w", tbl.name, id, ErrInvalidValue, err)
	}
	return item, nil
}
