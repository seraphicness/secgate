package plugin

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"unicode/utf8"
)

// ProtocolVersion is the version of the plugin protocol this host speaks. A plugin that announces another
// version is refused: the host does not guess what a message of another version means.
const ProtocolVersion = 1

// frameHeader is the size of the length prefix of a frame: an unsigned 32-bit big-endian byte count.
const frameHeader = 4

// maxJSONDepth bounds the nesting of a message. No message of the protocol nests deeper than two levels; the
// bound only has to stop a hostile document before it costs anything.
const maxJSONDepth = 8

var (
	errFrameEmpty    = errors.New("길이가 0인 메시지가 있어요")
	errFrameTooLarge = errors.New("메시지가 허용 크기를 넘어요")
	errFrameCut      = errors.New("메시지가 중간에 끊겼어요")
)

// splitFrames cuts a plugin's whole output into frames. Each frame is a 4-byte big-endian length followed by
// that many bytes. A zero length, a length above maxFrame, a header or a body cut short and more than
// maxFrames frames are errors: the output is then not the complete answer of a working plugin.
func splitFrames(data []byte, maxFrame, maxFrames int) ([][]byte, error) {
	var frames [][]byte
	for len(data) > 0 {
		if len(frames) == maxFrames {
			return nil, fmt.Errorf("메시지가 %d개를 넘어요", maxFrames)
		}
		if len(data) < frameHeader {
			return nil, errFrameCut
		}
		n := binary.BigEndian.Uint32(data[:frameHeader])
		data = data[frameHeader:]
		switch {
		case n == 0:
			return nil, errFrameEmpty
		case uint64(n) > uint64(maxFrame):
			return nil, fmt.Errorf("%w (%d바이트, 한도 %d바이트)", errFrameTooLarge, n, maxFrame)
		case uint64(n) > uint64(len(data)):
			return nil, errFrameCut
		}
		frames = append(frames, data[:n])
		data = data[n:]
	}
	return frames, nil
}

// appendFrame appends one frame holding payload to buf.
func appendFrame(buf *bytes.Buffer, payload []byte) {
	var head [frameHeader]byte
	binary.BigEndian.PutUint32(head[:], uint32(len(payload)))
	buf.Write(head[:])
	buf.Write(payload)
}

// decodeStrict reads one JSON object into out. It refuses what encoding/json would let through: invalid UTF-8
// (which it would silently replace), duplicate keys (of which it would keep the last), a key out does not
// have, nesting deeper than maxJSONDepth, anything but an object at the top, and anything after the object.
func decodeStrict(payload []byte, out any) error {
	if !utf8.Valid(payload) {
		return errors.New("메시지가 올바른 UTF-8 이 아니에요")
	}
	keys, err := checkShape(payload)
	if err != nil {
		return err
	}
	// encoding/json matches keys without regard to letter case; the protocol does not.
	known := jsonKeys(out)
	for _, k := range keys {
		if !known[k] {
			return fmt.Errorf("메시지에 모르는 키 %q 가 있어요", clipRunes(safeLine(k), 40))
		}
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("메시지를 읽지 못했어요: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("메시지 뒤에 다른 내용이 있어요")
	}
	return nil
}

// checkShape walks the tokens of a JSON document and refuses duplicate keys, deep nesting, a top level that is
// not an object, and a second top-level value. It returns the keys of the top-level object.
func checkShape(payload []byte) ([]string, error) {
	type level struct {
		object  bool
		keys    map[string]bool
		wantKey bool
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	var stack []*level
	var topKeys []string
	top := 0
	// valueDone marks the end of a value inside the innermost container: an object then expects a key again.
	valueDone := func() {
		if n := len(stack); n > 0 && stack[n-1].object {
			stack[n-1].wantKey = true
		}
	}
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("메시지가 올바른 JSON 이 아니에요: %w", err)
		}
		if len(stack) == 0 {
			top++
			if top > 1 {
				return nil, errors.New("메시지 뒤에 다른 내용이 있어요")
			}
			if d, ok := tok.(json.Delim); !ok || d != '{' {
				return nil, errors.New("메시지는 JSON 객체여야 해요")
			}
		}
		if n := len(stack); n > 0 && stack[n-1].object && stack[n-1].wantKey {
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:n-1]
				valueDone()
				continue
			}
			key, ok := tok.(string)
			if !ok {
				return nil, errors.New("메시지의 키가 문자열이 아니에요")
			}
			if stack[n-1].keys[key] {
				return nil, fmt.Errorf("메시지에 같은 키 %q 가 두 번 있어요", clipRunes(key, 40))
			}
			stack[n-1].keys[key] = true
			if n == 1 {
				topKeys = append(topKeys, key)
			}
			stack[n-1].wantKey = false
			continue
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				if len(stack) >= maxJSONDepth {
					return nil, errors.New("메시지가 너무 깊게 중첩돼 있어요")
				}
				stack = append(stack, &level{object: d == '{', keys: map[string]bool{}, wantKey: d == '{'})
				continue
			default: // '}' after a value cannot happen (handled above); ']' closes an array
				stack = stack[:len(stack)-1]
			}
		}
		valueDone()
	}
	if top == 0 {
		return nil, errors.New("메시지가 비어 있어요")
	}
	return topKeys, nil
}

// jsonKeys lists the exact JSON names of the fields of the struct out points to.
func jsonKeys(out any) map[string]bool {
	keys := map[string]bool{}
	t := reflect.TypeOf(out)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return keys
	}
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if name != "" && name != "-" {
			keys[name] = true
		}
	}
	return keys
}
