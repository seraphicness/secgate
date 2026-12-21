package gcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

// Bounds of what is read. Every one of them, when reached, is reported; none is a silent cut.
const (
	// maxLineBytes bounds one line of an export: one asset. An IAM policy is at most 64 KiB and the largest
	// resource representations (a VM with long metadata) stay far below this.
	maxLineBytes = 4 << 20
	// maxDepth bounds the nesting of a JSON document. Resource representations nest a handful of levels.
	maxDepth = 64
	// maxFiles bounds the number of inventory files in the settings.
	maxFiles = 256
	// maxSearchElementBytes bounds one element of a search result array.
	maxSearchElementBytes = maxLineBytes
)

// Bounds that tests lower to reach them cheaply.
var (
	// maxFileBytes bounds what is read from one inventory file.
	maxFileBytes int64 = 1 << 30
	// maxAssets bounds the assets read from all inputs together.
	maxAssets = 500_000
)

var (
	errDuplicateKey = errors.New("같은 키가 두 번 있어요")
	errTooDeep      = errors.New("중첩이 너무 깊어요")
	errNotUTF8      = errors.New("UTF-8 이 아닌 바이트가 있어요")
	errTrailing     = errors.New("JSON 값 뒤에 다른 내용이 있어요")
	errEmptyValue   = errors.New("내용이 없어요")
)

// parseStrict decodes one JSON document, refusing what encoding/json lets through: invalid UTF-8 (which it
// would replace without a word), a key repeated in one object (where it would keep the last), nesting deeper
// than maxDepth, and anything after the value. Numbers are kept as json.Number so that nothing is rounded.
//
// Keys are compared after decoding, so "a" and "a" are the same key. Keys that differ only in case are
// different keys here; the rest of the package looks keys up exactly, never case-insensitively.
func parseStrict(data []byte) (any, error) {
	if !utf8.Valid(data) {
		return nil, errNotUTF8
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errEmptyValue
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := decodeValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errTrailing
	}
	return v, nil
}

// decodeValue reads one value from the token stream. Depth is bounded before any recursion, so a hostile
// document cannot exhaust the stack.
func decodeValue(dec *json.Decoder, depth int) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		if depth >= maxDepth {
			return nil, errTooDeep
		}
		switch t {
		case '{':
			obj := map[string]any{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := kt.(string)
				if !ok {
					return nil, fmt.Errorf("객체의 키가 문자열이 아니에요")
				}
				if _, dup := obj[key]; dup {
					return nil, fmt.Errorf("%w: %s", errDuplicateKey, shown(key, 64))
				}
				v, err := decodeValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				obj[key] = v
			}
			if _, err := dec.Token(); err != nil { // the closing brace
				return nil, err
			}
			return obj, nil
		case '[':
			arr := []any{}
			for dec.More() {
				v, err := decodeValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, v)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return arr, nil
		default:
			return nil, fmt.Errorf("예상하지 못한 구분 기호 %q", t)
		}
	default:
		return t, nil
	}
}

// lineReader reads newline-delimited records with a bound on the length of one record. A record above the
// bound is skipped up to its end and reported as too long; reading goes on with the next line.
type lineReader struct {
	r     *bufio.Reader
	line  int   // number of the line last returned, counted from 1
	read  int64 // bytes consumed so far
	limit int64 // bytes that may be consumed in all
}

func newLineReader(r io.Reader, limit int64) *lineReader {
	return &lineReader{r: bufio.NewReaderSize(r, 64<<10), limit: limit}
}

var (
	errLineTooLong = errors.New("줄이 너무 길어요")
	errFileTooBig  = errors.New("파일이 읽기 한도를 넘었어요")
)

// next returns the next line without its line end ("\n" or "\r\n"). At the end of the input it returns
// io.EOF. errLineTooLong comes with the number of the line, which has been skipped; errFileTooBig ends the
// reading. finalNewline is false when the last line of the input had no line end.
func (l *lineReader) next() (line []byte, finalNewline bool, err error) {
	var buf []byte
	tooLong := false
	for {
		chunk, err := l.r.ReadSlice('\n')
		l.read += int64(len(chunk))
		if l.read > l.limit {
			return nil, false, errFileTooBig
		}
		if !tooLong {
			if len(buf)+len(chunk) > maxLineBytes+2 { // room for "\r\n"
				tooLong, buf = true, nil
			} else {
				buf = append(buf, chunk...)
			}
		}
		switch {
		case err == nil:
			l.line++
			if tooLong {
				return nil, true, errLineTooLong
			}
			buf = bytes.TrimSuffix(buf[:len(buf)-1], []byte("\r"))
			if len(buf) > maxLineBytes {
				return nil, true, errLineTooLong
			}
			return buf, true, nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			if len(chunk) == 0 && len(buf) == 0 && !tooLong {
				return nil, false, io.EOF
			}
			l.line++
			if tooLong || len(buf) > maxLineBytes {
				return nil, false, errLineTooLong
			}
			return buf, false, nil
		default:
			return nil, false, err
		}
	}
}
