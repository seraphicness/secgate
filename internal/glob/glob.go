// Package glob matches forward-slash paths against patterns:
//
//	**   any number of path segments (including none)
//	*    any run of characters inside one segment
//	?    one character inside one segment
//
// Everything else is literal. The same syntax is used everywhere a path pattern appears in the configuration
// (excludes, ignore rules, components, routes), so users learn it once.
package glob

import (
	"regexp"
	"strings"
	"sync"
)

var cache sync.Map // pattern → *regexp.Regexp

func compile(pattern string) *regexp.Regexp {
	if re, ok := cache.Load(pattern); ok {
		return re.(*regexp.Regexp)
	}
	var b strings.Builder
	b.WriteByte('^')
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		switch c {
		case '*':
			if i+1 < len(pattern) && pattern[i+1] == '*' {
				i++
				if i+1 < len(pattern) && pattern[i+1] == '/' {
					i++
					b.WriteString(`(?:.*/)?`) // "**/" also matches no directory at all
				} else {
					b.WriteString(`.*`)
				}
			} else {
				b.WriteString(`[^/]*`)
			}
		case '?':
			b.WriteString(`[^/]`)
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteByte('$')
	re := regexp.MustCompile(b.String())
	cache.Store(pattern, re)
	return re
}

// Clean turns a path into the form patterns are written against: forward slashes, no leading "./".
func Clean(path string) string {
	path = strings.ReplaceAll(path, `\`, "/")
	for strings.HasPrefix(path, "./") {
		path = path[2:]
	}
	return path
}

// Match reports whether path matches pattern.
func Match(pattern, path string) bool {
	return compile(Clean(pattern)).MatchString(Clean(path))
}

// Any reports whether path matches at least one of patterns.
func Any(patterns []string, path string) bool {
	for _, p := range patterns {
		if Match(p, path) {
			return true
		}
	}
	return false
}

// Text matches a plain string (an id, a name) where "*" may span anything, including "/" and ":".
// Rule ids such as "CVE-2024-*" or "javascript.express.*" are matched with this.
func Text(pattern, value string) bool {
	if !strings.ContainsAny(pattern, "*?") {
		return pattern == value
	}
	key := "\x00text\x00" + pattern
	re, ok := cache.Load(key)
	if !ok {
		var b strings.Builder
		b.WriteByte('^')
		for _, c := range pattern {
			switch c {
			case '*':
				b.WriteString(`.*`)
			case '?':
				b.WriteString(`.`)
			default:
				b.WriteString(regexp.QuoteMeta(string(c)))
			}
		}
		b.WriteByte('$')
		re = regexp.MustCompile(b.String())
		cache.Store(key, re)
	}
	return re.(*regexp.Regexp).MatchString(value)
}
