package report

import (
	"bytes"
	"crypto/sha256"
	"encoding"
	"encoding/binary"
	"hash"
	"math"
	"reflect"
	"sort"
)

// contentKey identifies a value by everything it holds.
type contentKey [sha256.Size]byte

// contentHash returns the key of a value: two values have the same key when they hold the same content,
// wherever in memory it lies. It is how findings of the decision are matched to the findings of the results
// and how an order is settled between entries that agree in everything a reader would sort by.
//
// The value is walked and fed to a hash as it is; nothing is built in memory, so a text of any size costs
// its length in time and no room. (Writing the value as JSON first, the obvious way, needs room for all of
// it at once: a finding with twenty-five texts of 50 MB each would need more than a gigabyte.)
//
// Every part is written with its kind and its length before its content, so that different values cannot
// run together into the same bytes. An empty list and a missing one are the same content, as they are in
// the result files. A value that can write itself as text (a time) is taken as that text.
func contentHash(v any) contentKey {
	w := walker{h: sha256.New()}
	w.value(reflect.ValueOf(v))
	var key contentKey
	w.h.Sum(key[:0])
	return key
}

// walker feeds a value to a hash. buf is the one piece of room it uses, for whatever it writes.
type walker struct {
	h   hash.Hash
	buf [4096]byte
}

// mark writes the kind of a part and a number that belongs to it: its length, or its value.
func (w *walker) mark(kind byte, n uint64) {
	w.buf[0] = kind
	binary.BigEndian.PutUint64(w.buf[1:9], n)
	w.h.Write(w.buf[:9])
}

func (w *walker) value(v reflect.Value) {
	if !v.IsValid() {
		w.mark('z', 0)
		return
	}
	if v.Kind() == reflect.Struct && v.CanInterface() {
		if m, ok := v.Interface().(encoding.TextMarshaler); ok {
			if text, err := m.MarshalText(); err == nil {
				w.mark('m', uint64(len(text)))
				w.h.Write(text)
				return
			}
		}
	}
	switch v.Kind() {
	case reflect.String:
		// Through the buffer: handing the hash a string as bytes would copy all of it first.
		w.mark('s', uint64(v.Len()))
		for s := v.String(); len(s) > 0; {
			n := copy(w.buf[:], s)
			w.h.Write(w.buf[:n])
			s = s[n:]
		}
	case reflect.Bool:
		if v.Bool() {
			w.mark('b', 1)
		} else {
			w.mark('b', 0)
		}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		w.mark('i', uint64(v.Int()))
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		w.mark('u', v.Uint())
	case reflect.Float32, reflect.Float64:
		w.mark('f', math.Float64bits(v.Float()))
	case reflect.Slice, reflect.Array:
		w.mark('l', uint64(v.Len()))
		for i := 0; i < v.Len(); i++ {
			w.value(v.Index(i))
		}
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			w.mark('n', 0)
			return
		}
		w.mark('p', 1)
		w.value(v.Elem())
	case reflect.Struct:
		w.mark('t', uint64(v.NumField()))
		for i := 0; i < v.NumField(); i++ {
			w.value(v.Field(i))
		}
	case reflect.Map:
		// The entries of a map have no order: each is hashed on its own and the hashes are written in order.
		entries := make([][]byte, 0, v.Len())
		for iter := v.MapRange(); iter.Next(); {
			entry := walker{h: sha256.New()}
			entry.value(iter.Key())
			entry.value(iter.Value())
			entries = append(entries, entry.h.Sum(nil))
		}
		sort.Slice(entries, func(i, j int) bool { return bytes.Compare(entries[i], entries[j]) < 0 })
		w.mark('a', uint64(len(entries)))
		for _, e := range entries {
			w.h.Write(e)
		}
	default:
		// A channel or a function is not content.
		w.mark('?', uint64(v.Kind()))
	}
}

// before orders two keys.
func (k contentKey) before(other contentKey) bool { return bytes.Compare(k[:], other[:]) < 0 }
