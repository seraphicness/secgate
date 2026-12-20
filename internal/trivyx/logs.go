package trivyx

import (
	"strconv"
	"strings"
)

// Log levels Trivy prints.
const (
	LevelDebug = "DEBUG"
	LevelInfo  = "INFO"
	LevelWarn  = "WARN"
	LevelError = "ERROR"
	LevelFatal = "FATAL"
)

var levels = map[string]bool{LevelDebug: true, LevelInfo: true, LevelWarn: true, LevelError: true, LevelFatal: true}

// LogLine is one line of Trivy's log:
//
//	2026-01-02T03:04:05+09:00<TAB>ERROR<TAB>[dockerfile scanner] Failed to parse file<TAB>file_path="a/Dockerfile" err="…"
type LogLine struct {
	Level string
	// Source is the part of Trivy that wrote the line ("dockerfile scanner"), when it says.
	Source string
	// Text is the message without the source.
	Text string
	// Attrs are the key="value" pairs after the message.
	Attrs map[string]string
}

// ParseLog splits Trivy's log into its lines. Lines that are not in Trivy's log format — a crash report, the
// output of something else — are returned separately: nobody knows what they mean, and the caller must not
// treat a run that printed them as understood.
func ParseLog(output []byte) (lines []LogLine, other []string) {
	for _, raw := range strings.Split(string(output), "\n") {
		raw = strings.TrimRight(raw, "\r")
		if strings.TrimSpace(raw) == "" {
			continue
		}
		fields := strings.SplitN(raw, "\t", 4)
		if len(fields) < 3 || !levels[fields[1]] || !looksLikeTime(fields[0]) {
			other = append(other, raw)
			continue
		}
		line := LogLine{Level: fields[1], Text: fields[2]}
		if rest, ok := strings.CutPrefix(line.Text, "["); ok {
			if source, text, found := strings.Cut(rest, "] "); found {
				line.Source, line.Text = source, text
			}
		}
		if len(fields) == 4 {
			line.Attrs = parseAttrs(fields[3])
		}
		lines = append(lines, line)
	}
	return lines, other
}

// looksLikeTime accepts the timestamp Trivy starts a line with: 2026-01-02T03:04:05 and a zone.
func looksLikeTime(s string) bool {
	if len(s) < 20 || s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':' {
		return false
	}
	for _, i := range []int{0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18} {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// parseAttrs reads `key="quoted value" other=bare` pairs. It stops at the first thing that is not one: the
// text after a fatal error is free-form.
func parseAttrs(s string) map[string]string {
	attrs := make(map[string]string)
	for {
		s = strings.TrimLeft(s, " ")
		eq := strings.IndexByte(s, '=')
		if eq <= 0 || strings.ContainsAny(s[:eq], " \t\"") {
			return attrs
		}
		key, rest := s[:eq], s[eq+1:]
		if strings.HasPrefix(rest, `"`) {
			quoted, err := strconv.QuotedPrefix(rest)
			if err != nil {
				return attrs
			}
			value, err := strconv.Unquote(quoted)
			if err != nil {
				return attrs
			}
			attrs[key] = value
			s = rest[len(quoted):]
			continue
		}
		end := strings.IndexByte(rest, ' ')
		if end < 0 {
			end = len(rest)
		}
		attrs[key] = rest[:end]
		s = rest[end:]
	}
}
