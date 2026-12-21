package engine

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/seraphicness/secgate/internal/redact"
)

// Logger writes progress lines. Every line is masked before it is written: a log is the easiest place for a
// credential to end up by accident.
type Logger struct {
	shared  *logSink
	prefix  string
	Verbose bool
}

type logSink struct {
	mu  sync.Mutex
	w   io.Writer
	red *redact.Redactor
}

// NewLogger writes to w, masking with red.
func NewLogger(w io.Writer, red *redact.Redactor, verbose bool) *Logger {
	return &Logger{shared: &logSink{w: w, red: red}, Verbose: verbose}
}

// With returns a logger whose lines start with "[name] ".
func (l *Logger) With(name string) *Logger {
	if l == nil {
		return nil
	}
	return &Logger{shared: l.shared, prefix: "[" + name + "] ", Verbose: l.Verbose}
}

// Infof writes a line.
func (l *Logger) Infof(format string, args ...any) { l.write("", format, args...) }

// Warnf writes a line marked as a warning.
func (l *Logger) Warnf(format string, args ...any) { l.write("경고: ", format, args...) }

// Debugf writes a line only in verbose mode.
func (l *Logger) Debugf(format string, args ...any) {
	if l != nil && l.Verbose {
		l.write("", format, args...)
	}
}

func (l *Logger) write(mark, format string, args ...any) {
	if l == nil || l.shared == nil || l.shared.w == nil {
		return
	}
	// Masked first, then neutralised: the mask has to see the text as the provider gave it.
	text := l.shared.red.String(fmt.Sprintf(format, args...))
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.TrimRight(text, "\n")
	prefix := Neutralize(l.prefix)
	l.shared.mu.Lock()
	defer l.shared.mu.Unlock()
	// Every line of a message becomes a line of its own with the prefix, so a provider cannot write a line
	// that looks like another provider's or the engine's.
	for _, line := range strings.Split(text, "\n") {
		fmt.Fprintf(l.shared.w, "%s%s%s\n", prefix, mark, Neutralize(line))
	}
}

// Neutralize makes one line of text safe to write to a terminal or a log file. Text from providers and the
// tools they run is not trusted to be; what it could do raw:
//
//   - control characters (C0, DEL, C1): ESC starts ANSI sequences that recolour, move the cursor, rewrite the
//     window title or clear the screen; CSI (U+009B) does the same in one character; CR and BS overwrite what
//     is already on the line; a line feed would start a line without the prefix;
//   - format characters (Unicode Cf): the bidirectional controls (U+202A–U+202E, U+2066–U+2069, U+200E,
//     U+200F, U+061C) reorder what is shown, zero-width characters and the byte order mark hide text;
//   - the line and paragraph separators U+2028 and U+2029, which some viewers break lines at;
//   - bytes that are not UTF-8, which a terminal may take for the start of a sequence.
//
// Each of these is written as an escape a reader can see: \n and \r, other ASCII control characters and
// stray bytes as \xNN, everything else as \u{XXXX}. A tab is kept: it neither moves back nor hides text. A backslash in the text is left as it is (paths on
// Windows), so an escape cannot be told from the same characters written out; it can never do what the
// character would have done.
func Neutralize(s string) string {
	clean := true
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if needsEscape(r, size) {
			clean = false
			break
		}
		i += size
	}
	if clean {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 16)
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case !needsEscape(r, size):
			b.WriteString(s[i : i+size])
		case r == utf8.RuneError && size <= 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r < 0x80:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			fmt.Fprintf(&b, `\u{%04X}`, r)
		}
		i += size
	}
	return b.String()
}

func needsEscape(r rune, size int) bool {
	switch {
	case r == utf8.RuneError && size <= 1:
		return true
	case r == '\t':
		return false
	case unicode.IsControl(r), unicode.Is(unicode.Cf, r), r == '\u2028', r == '\u2029':
		return true
	}
	return false
}
