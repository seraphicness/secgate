package dependabot

import (
	"path"
	"strings"
	"unicode/utf8"
)

// The two ways a pattern of exclude-paths can be read.
//
// The documentation (options reference, "exclude-paths", read on 2026-12-21) says: "Glob patterns are supported,
// such as ** for recursive matching and * for single-segment wildcards. Patterns are relative to the directory
// specified for the update configuration", and gives examples — among them that "src/*" does not match
// "src/utils/helper.rb", that "*.lock" matches "foo.lock (in any directory)", and that a plain folder name
// leaves out the folder.
//
// The updater (dependabot-core v0.409.0, common/lib/dependabot/file_filtering.rb:10-67) does this: a pattern
// leaves a path out when the path is the pattern, lies below it, lies below what stands before a final "/**",
// or matches it under File.fnmatch? with any of four sets of flags — one of them without FNM_PATHNAME, under
// which "*" also matches "/". By that reading "src/*" does match "src/utils/helper.rb". And it compares
// patterns with paths relative to the named folder in some places and with paths relative to the top of the
// repository in others (opentofu/file_fetcher.rb:41-44 says so in a comment).
//
// The two do not agree, and nothing here can be tried against GitHub. So both are implemented, each as its
// source describes it, and a manifest counts as left out — or as not left out — only when both say the same
// for both kinds of path (see excluded). Everything in between is reported as undecided.

// patternUnsupported reports whether a pattern uses something neither reading is implemented for: a character
// class, alternatives in braces, an escape. Such a pattern is never evaluated.
func patternUnsupported(pattern string) bool {
	return strings.ContainsAny(pattern, `[]{}\`)
}

// rubyClean is what file_filtering.rb calls normalize_path: Pathname#cleanpath, then leading slashes removed.
// An empty path stays empty.
func rubyClean(p string) string {
	if p == "" {
		return p
	}
	return strings.TrimLeft(path.Clean(p), "/")
}

// sourceExcludes is exclude_path? of file_filtering.rb for one pattern (which must be supported).
func sourceExcludes(pattern, rel string) bool {
	rel = rubyClean(rel)
	normalized := rubyClean(strings.TrimSuffix(pattern, "/"))
	// exact_or_directory_match?
	if rel == pattern || rel == normalized || strings.HasPrefix(rel, pattern+"/") || strings.HasPrefix(rel, normalized+"/") {
		return true
	}
	// recursive_match?
	if base, ok := strings.CutSuffix(pattern, "/**"); ok && base != "" {
		if base = rubyClean(base); base != "" && (rel == base || strings.HasPrefix(rel, base+"/")) {
			return true
		}
	}
	// glob_match?: FNM_EXTGLOB; FNM_EXTGLOB|FNM_PATHNAME; FNM_EXTGLOB|FNM_PATHNAME|FNM_DOTMATCH; FNM_PATHNAME.
	// Without braces in the pattern FNM_EXTGLOB changes nothing.
	for _, p := range []string{pattern, normalized} {
		if fnmatch(p, rel, false, false) || fnmatch(p, rel, true, false) || fnmatch(p, rel, true, true) {
			return true
		}
	}
	return false
}

// chars splits text into its characters: the encoded form of each one, and every byte that is not part of a
// valid encoding by itself. Compared that way, two names that differ only in bytes that are not valid UTF-8 —
// which a file name on Linux may hold — stay two names.
func chars(text string) []string {
	out := make([]string, 0, len(text))
	for len(text) > 0 {
		_, size := utf8.DecodeRuneInString(text)
		out = append(out, text[:size])
		text = text[size:]
	}
	return out
}

// fnmatch is Ruby's File.fnmatch? for patterns made of plain characters, "*", "**" and "?" — a port of
// fnmatch and fnmatch_helper in Ruby's dir.c, without character classes, escapes and case folding. pathname is
// FNM_PATHNAME: wildcards stop at "/", and "**/" stands for any number of folders. dotmatch is FNM_DOTMATCH:
// without it a leading period has to be written out.
//
// TestFnmatchAgreesWithRuby compares it with what Ruby 4.0.3 answered for every pair in testdata.
func fnmatch(pattern, text string, pathname, dotmatch bool) bool {
	pat, s := chars(pattern), chars(text)
	period := !dotmatch
	if !pathname {
		ok, _, _ := fnmatchPart(pat, s, 0, 0, false, period)
		return ok
	}
	p, i := 0, 0
	again, from := -1, -1
	recursive := func(at int) bool {
		return at+2 < len(pat) && pat[at] == "*" && pat[at+1] == "*" && pat[at+2] == "/"
	}
	for {
		if recursive(p) {
			for recursive(p) {
				p += 3
			}
			again, from = p, i
		}
		ok, np, ni := fnmatchPart(pat, s, p, i, true, period)
		p, i = np, ni
		if ok {
			for i < len(s) && s[i] != "/" {
				i++
			}
			if p < len(pat) && i < len(s) {
				p++
				i++
				continue
			}
			if p == len(pat) && i == len(s) {
				return true
			}
		}
		// Failed: let the last "**/" take one more folder.
		if again >= 0 && !(period && from < len(s) && s[from] == ".") {
			for from < len(s) && s[from] != "/" {
				from++
			}
			if from < len(s) {
				from++
				p, i = again, from
				continue
			}
		}
		return false
	}
}

// fnmatchPart matches one part: the whole text, or with pathname what lies before the next "/". It returns
// where it stopped in the pattern and in the text.
func fnmatchPart(pat, s []string, p, i int, pathname, period bool) (bool, int, int) {
	endP := func(at int) bool { return at >= len(pat) || (pathname && pat[at] == "/") }
	endS := func(at int) bool { return at >= len(s) || (pathname && s[at] == "/") }
	if period && i < len(s) && s[i] == "." && !(p < len(pat) && pat[p] == ".") {
		return false, p, i
	}
	again, from := -1, -1
	for {
		if p < len(pat) && pat[p] == "*" {
			for p < len(pat) && pat[p] == "*" {
				p++
			}
			if endP(p) {
				return true, p, i
			}
			if endS(i) {
				return false, p, i
			}
			again, from = p, i
			continue
		}
		if p < len(pat) && pat[p] == "?" {
			if endS(i) {
				return false, p, i
			}
			p++
			i++
			continue
		}
		if endS(i) {
			return endP(p), p, i
		}
		if !endP(p) && pat[p] == s[i] {
			p++
			i++
			continue
		}
		// Failed: let the last "*" take one more character.
		if again < 0 {
			return false, p, i
		}
		from++
		p, i = again, from
	}
}

// documentedExcludes is the documentation's reading of one pattern (which must be supported), built from its
// sentence and its examples:
//
//	config/settings.yml  the path itself
//	src/test/assets      everything below a folder that is named
//	*.lock               a pattern without "/" is compared with the name of the file, in any folder
//	docs/*.json, src/*   "*" stays inside one part of the path
//	test/**, **/*.md     "**" stands for any number of parts, none included
func documentedExcludes(pattern, rel string) bool {
	pattern = strings.Trim(strings.TrimPrefix(pattern, "./"), "/")
	if pattern == "" {
		return false
	}
	if rel == pattern || strings.HasPrefix(rel, pattern+"/") {
		return true
	}
	if !strings.Contains(pattern, "/") {
		if wildcard(pattern, path.Base(rel)) {
			return true
		}
	}
	return documentedParts(strings.Split(pattern, "/"), strings.Split(rel, "/"))
}

// documentedParts matches the parts of a pattern against the parts of a path: "**" stands for any number of
// parts, every other part for one.
func documentedParts(pattern, parts []string) bool {
	// reach[j] says that the pattern so far can match the first j parts.
	reach := make([]bool, len(parts)+1)
	reach[0] = true
	for _, part := range pattern {
		next := make([]bool, len(parts)+1)
		if part == "**" {
			open := false
			for j := range reach {
				open = open || reach[j]
				next[j] = open
			}
		} else {
			for j := range parts {
				next[j+1] = reach[j] && wildcard(part, parts[j])
			}
		}
		reach = next
	}
	return reach[len(parts)]
}

// wildcard matches one name against a pattern in which "*" stands for any run of characters and "?" for one.
func wildcard(pattern, name string) bool {
	pat, s := chars(pattern), chars(name)
	p, i := 0, 0
	again, from := -1, -1
	for i < len(s) {
		switch {
		case p < len(pat) && pat[p] == "*":
			p++
			again, from = p, i
		case p < len(pat) && (pat[p] == "?" || pat[p] == s[i]):
			p++
			i++
		case again >= 0:
			from++
			p, i = again, from
		default:
			return false
		}
	}
	for p < len(pat) && pat[p] == "*" {
		p++
	}
	return p == len(pat)
}
