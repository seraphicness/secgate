// Package textenc recognises text that is stored as UTF-16 or UTF-32 and turns it into UTF-8.
//
// Scanners that look for credentials read bytes. Text stored in a wide encoding — what Windows tools write by
// default (the ">" of Windows PowerShell, Notepad's "Unicode", an export of the registry) — has a zero byte next
// to nearly every character. A scanner takes such a file for binary data and leaves it out, or reads it and
// matches nothing, and says nothing either way. A provider that finds such a file gives its scanner a UTF-8 copy.
//
// The copy has the same lines as the original, so a line number reported for the copy is the line of the
// original.
package textenc

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"unicode/utf16"
	"unicode/utf8"
)

// Encoding names a wide encoding of text.
type Encoding string

const (
	UTF16LE Encoding = "UTF-16LE"
	UTF16BE Encoding = "UTF-16BE"
	UTF32LE Encoding = "UTF-32LE"
	UTF32BE Encoding = "UTF-32BE"
)

// HeadSize is how many bytes from the start of a file Detect makes use of.
const HeadSize = 512

// minGuess is the least amount of text Detect needs to recognise UTF-16 that has no byte-order mark.
const minGuess = 16

// Detect looks at the first bytes of a file and reports the wide encoding its text is stored in, if it is one.
//
// A byte-order mark decides. Without one, UTF-16 is recognised when it holds mostly characters of the ASCII
// range: then one byte of most pairs is zero and the other hardly ever is. Text that is mostly in another
// script and carries no byte-order mark cannot be told from binary data and is not recognised; neither is
// UTF-32 without a mark.
func Detect(head []byte) (Encoding, bool) {
	switch {
	// The marks of UTF-32 first: the little-endian one begins with the mark of UTF-16.
	case len(head) >= 4 && head[0] == 0xFF && head[1] == 0xFE && head[2] == 0 && head[3] == 0:
		return UTF32LE, true
	case len(head) >= 4 && head[0] == 0 && head[1] == 0 && head[2] == 0xFE && head[3] == 0xFF:
		return UTF32BE, true
	case len(head) >= 2 && head[0] == 0xFF && head[1] == 0xFE:
		return UTF16LE, true
	case len(head) >= 2 && head[0] == 0xFE && head[1] == 0xFF:
		return UTF16BE, true
	}
	if len(head) > HeadSize {
		head = head[:HeadSize]
	}
	n := len(head) &^ 1
	if n < minGuess {
		return "", false
	}
	var zeroFirst, zeroSecond int
	for i := 0; i < n; i += 2 {
		if head[i] == 0 {
			zeroFirst++
		}
		if head[i+1] == 0 {
			zeroSecond++
		}
	}
	// At least six pairs in ten have the zero on one side, at most one in twenty on the other (a character such
	// as U+AC00, whose low byte happens to be zero).
	pairs := n / 2
	switch {
	case zeroFirst*20 <= pairs && zeroSecond*10 >= pairs*6:
		return UTF16LE, true
	case zeroSecond*20 <= pairs && zeroFirst*10 >= pairs*6:
		return UTF16BE, true
	}
	return "", false
}

// ErrUnknown is returned by Transcode for an encoding it does not know.
var ErrUnknown = errors.New("textenc: unknown encoding")

// Transcode copies the text of r, stored in enc, to w as UTF-8, and returns how many bytes it wrote. A
// byte-order mark at the start is dropped. What is not valid in the encoding — half of a surrogate pair, a value
// that is no character, bytes left over at the end — becomes U+FFFD, the replacement character: the copy is for
// a scanner to read, and one damaged character must not hide the rest of the file.
//
// The caller bounds how much is read by bounding r.
func Transcode(w io.Writer, r io.Reader, enc Encoding) (int64, error) {
	var width int
	var order binary.ByteOrder
	switch enc {
	case UTF16LE:
		width, order = 2, binary.LittleEndian
	case UTF16BE:
		width, order = 2, binary.BigEndian
	case UTF32LE:
		width, order = 4, binary.LittleEndian
	case UTF32BE:
		width, order = 4, binary.BigEndian
	default:
		return 0, ErrUnknown
	}
	in := bufio.NewReaderSize(r, 64<<10)
	out := bufio.NewWriterSize(w, 64<<10)
	var written int64
	put := func(c rune) error {
		var buf [utf8.UTFMax]byte
		n, err := out.Write(buf[:utf8.EncodeRune(buf[:], c)])
		written += int64(n)
		return err
	}
	// next reads one unit of the encoding. ok is false at the end of the input; a unit cut short by the end
	// counts as damaged.
	unit := make([]byte, width)
	next := func() (value uint32, ok bool, err error) {
		n, err := io.ReadFull(in, unit)
		switch {
		case err == nil:
			if width == 2 {
				return uint32(order.Uint16(unit)), true, nil
			}
			return order.Uint32(unit), true, nil
		case errors.Is(err, io.EOF):
			return 0, false, nil
		case errors.Is(err, io.ErrUnexpectedEOF) && n > 0:
			return utf8.RuneError, true, nil
		}
		return 0, false, err
	}

	first := true
	var pending *uint32 // a unit read ahead while looking for the second half of a surrogate pair
	for {
		var v uint32
		if pending != nil {
			v, pending = *pending, nil
		} else {
			value, ok, err := next()
			if err != nil {
				return written, err
			}
			if !ok {
				break
			}
			v = value
		}
		c := rune(utf8.RuneError)
		switch {
		case width == 4:
			if v <= utf8.MaxRune && !utf16.IsSurrogate(rune(v)) {
				c = rune(v)
			}
		case !utf16.IsSurrogate(rune(v)):
			c = rune(v)
		default:
			// The first half of a pair must be followed by the second.
			value, ok, err := next()
			if err != nil {
				return written, err
			}
			if ok {
				if pair := utf16.DecodeRune(rune(v), rune(value)); pair != utf8.RuneError {
					c = pair
				} else {
					// Not a pair: the unit just read starts over as a character of its own.
					pending = &value
				}
			}
		}
		if first {
			first = false
			if c == 0xFEFF {
				continue
			}
		}
		if err := put(c); err != nil {
			return written, err
		}
	}
	return written, out.Flush()
}
