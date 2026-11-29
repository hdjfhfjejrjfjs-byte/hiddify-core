package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"

	"github.com/hiddify/hiddify-core/internal/rustbridge"
)

// ErrNotFound is the error of Get when no item has the id, and ErrInvalidValue when the stored
// item cannot be read back. Any other error of Get is the store's (it could not be opened or
// read): the item may well be there.
var (
	ErrNotFound     = errors.New("not found")
	ErrInvalidValue = errors.New("invalid stored value")
)

// Table represents an atomic per-key JSON file store under data/<TypeName>.db/,
// backed by Rust (`hiddify-service-ctl::kv_store`).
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

func baseDir() string {
	wd, err := os.Getwd()
	if err != nil {
		return "."
	}
	return wd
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
	entries, err := rustbridge.KVAll(baseDir(), tbl.name)
	if err != nil {
		return nil, err
	}
	items := make([]*T, 0, len(entries))
	for _, entry := range entries {
		item, err := Deserialize[T](entry.Data)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w: %w", tbl.name, entry.Name, ErrInvalidValue, err)
		}
		items = append(items, item)
	}
	return items, nil
}

// UpdateInsert atomically writes each item under its Id.
func (tbl *Table[T]) UpdateInsert(items ...*T) error {
	batch := make([]rustbridge.KVPutItem, 0, len(items))
	for _, item := range items {
		id, err := extractID(item)
		if err != nil {
			return err
		}
		raw, err := Serialize(item)
		if err != nil {
			return err
		}
		batch = append(batch, rustbridge.KVPutItem{
			ID:   fmt.Sprint(id),
			Data: raw,
		})
	}
	return rustbridge.KVPutBatch(baseDir(), tbl.name, batch)
}

// Delete removes entries by their IDs; deleting a missing key succeeds.
func (tbl *Table[T]) Delete(ids ...any) error {
	strIDs := make([]string, 0, len(ids))
	for _, id := range ids {
		strIDs = append(strIDs, fmt.Sprint(id))
	}
	return rustbridge.KVDeleteBatch(baseDir(), tbl.name, strIDs)
}

// Get retrieves a single item by its ID.
func (tbl *Table[T]) Get(id any) (*T, error) {
	raw, err := rustbridge.KVGet(baseDir(), tbl.name, fmt.Sprint(id))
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
