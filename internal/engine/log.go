package engine

import (
	"fmt"
	"io"
	"strings"
	"sync"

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
	text := l.shared.red.String(fmt.Sprintf(format, args...))
	text = strings.TrimRight(text, "\r\n")
	l.shared.mu.Lock()
	defer l.shared.mu.Unlock()
	for _, line := range strings.Split(text, "\n") {
		fmt.Fprintf(l.shared.w, "%s%s%s\n", l.prefix, mark, line)
	}
}
