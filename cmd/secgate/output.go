package main

import (
	"bytes"
	"io"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// safeWriter passes text to the terminal or the log of a CI job one line at a time, made harmless first.
//
// The progress lines of the engine are masked (engine.Logger) but otherwise written as they are, and they carry
// text from the examined tree and from tools: a file name, a tool's error message. In the log of a GitHub
// Actions job such text could be read as a workflow command, and in a terminal as an escape sequence. Every
// line therefore goes through neutralise before it is written:
//
//   - a line that starts with "::" once white space is taken away (the form of a workflow command, also
//     "::stop-commands::") gets "| " in front of it;
//   - "##[" (the older form, recognised anywhere in a line) becomes "## [";
//   - control characters other than the tab, bidirectional and other invisible format characters, and invalid
//     UTF-8 become U+FFFD.
//
// The annotations secgate means to print do not go through here; they are written by report.Annotations.
type safeWriter struct {
	mu  sync.Mutex
	w   io.Writer
	buf []byte
}

// maxLine bounds a line that has not ended yet: what comes beyond it is written as a line of its own.
const maxLine = 64 << 10

func newSafeWriter(w io.Writer) *safeWriter { return &safeWriter{w: w} }

func (s *safeWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.buf = append(s.buf, p...)
	for {
		i := bytes.IndexByte(s.buf, '\n')
		if i < 0 {
			if len(s.buf) < maxLine {
				break
			}
			i = maxLine
			if err := s.emit(s.buf[:i]); err != nil {
				return len(p), err
			}
			s.buf = append(s.buf[:0], s.buf[i:]...)
			continue
		}
		if err := s.emit(s.buf[:i]); err != nil {
			return len(p), err
		}
		s.buf = append(s.buf[:0], s.buf[i+1:]...)
	}
	return len(p), nil
}

// Flush writes what is left of an unfinished line.
func (s *safeWriter) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.buf) == 0 {
		return nil
	}
	err := s.emit(s.buf)
	s.buf = s.buf[:0]
	return err
}

func (s *safeWriter) emit(line []byte) error {
	_, err := io.WriteString(s.w, neutralise(string(line))+"\n")
	return err
}

// neutralise makes one line of text harmless for a terminal and for the log of a GitHub Actions job. The input
// holds no line feed; a carriage return in it is replaced like any other control character.
func neutralise(line string) string {
	var b strings.Builder
	b.Grow(len(line))
	for i := 0; i < len(line); {
		r, size := utf8.DecodeRuneInString(line[i:])
		i += size
		switch {
		case r == utf8.RuneError && size <= 1:
			b.WriteRune(unicode.ReplacementChar)
		case r == '\t':
			b.WriteRune(r)
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), unicode.Is(unicode.Zl, r), unicode.Is(unicode.Zp, r):
			b.WriteRune(unicode.ReplacementChar)
		default:
			b.WriteRune(r)
		}
	}
	out := strings.ReplaceAll(b.String(), "##[", "## [")
	if strings.HasPrefix(strings.TrimLeftFunc(out, unicode.IsSpace), "::") {
		out = "| " + out
	}
	return out
}
