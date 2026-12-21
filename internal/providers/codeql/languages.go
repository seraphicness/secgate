package codeql

import (
	"path"
	"sort"
	"strings"
)

// language is one CodeQL language as this provider handles it.
type language struct {
	// Name is the extractor name ("javascript"), as CodeQL and the settings spell it.
	Name string
	// Display is the name shown to the reader.
	Display string
	// Extensions are the file name endings (lower case, with the dot) that make the language present. They are
	// also the files that are expected to be extracted.
	Extensions []string
	// Buildless says whether the pinned extractor supports build mode "none" (codeql-extractor.yml,
	// build_modes, of 2.27.7).
	Buildless bool
	// Needs names host programs the extractor starts in build mode "none" and cannot do without (verified by
	// running it with an empty PATH).
	Needs []string
	// Workflows marks the GitHub Actions extractor: it reads only workflow files, not every ".yml".
	Workflows bool
}

// languages lists every language the pinned bundle has an extractor and a query pack for, in a stable order.
var languages = []language{
	{Name: "actions", Display: "GitHub Actions", Extensions: []string{".yml", ".yaml"}, Buildless: true, Needs: []string{"powershell"}, Workflows: true},
	{Name: "cpp", Display: "C/C++", Extensions: []string{".c", ".cc", ".cpp", ".cxx", ".c++", ".h", ".hh", ".hpp", ".hxx", ".h++"}, Buildless: true},
	{Name: "csharp", Display: "C#", Extensions: []string{".cs"}, Buildless: true, Needs: []string{"dotnet"}},
	{Name: "go", Display: "Go", Extensions: []string{".go"}},
	{Name: "java", Display: "Java/Kotlin", Extensions: []string{".java", ".kt"}, Buildless: true},
	{Name: "javascript", Display: "JavaScript/TypeScript", Extensions: []string{".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue"}, Buildless: true, Needs: []string{"node"}},
	{Name: "python", Display: "Python", Extensions: []string{".py"}, Buildless: true, Needs: []string{"python", "py"}},
	{Name: "ruby", Display: "Ruby", Extensions: []string{".rb", ".erb"}, Buildless: true},
	{Name: "rust", Display: "Rust", Extensions: []string{".rs"}, Buildless: true},
	{Name: "swift", Display: "Swift", Extensions: []string{".swift"}},
}

// unsupported lists source languages CodeQL has no extractor for. Code in them is present and not examined:
// that is reported, unless the configuration outside the tree says it is to be left out.
var unsupported = []language{
	{Name: "php", Display: "PHP", Extensions: []string{".php", ".phtml"}},
	{Name: "scala", Display: "Scala", Extensions: []string{".scala", ".sc"}},
	{Name: "dart", Display: "Dart", Extensions: []string{".dart"}},
	{Name: "lua", Display: "Lua", Extensions: []string{".lua"}},
	{Name: "perl", Display: "Perl", Extensions: []string{".pl", ".pm"}},
	{Name: "elixir", Display: "Elixir", Extensions: []string{".ex", ".exs"}},
	{Name: "erlang", Display: "Erlang", Extensions: []string{".erl"}},
	{Name: "haskell", Display: "Haskell", Extensions: []string{".hs"}},
	{Name: "clojure", Display: "Clojure", Extensions: []string{".clj", ".cljs"}},
	{Name: "groovy", Display: "Groovy", Extensions: []string{".groovy", ".gradle"}},
	{Name: "objective-c", Display: "Objective-C", Extensions: []string{".m", ".mm"}},
	{Name: "r", Display: "R", Extensions: []string{".r"}},
	{Name: "shell", Display: "셸 스크립트", Extensions: []string{".sh", ".bash", ".zsh"}},
	{Name: "powershell", Display: "PowerShell", Extensions: []string{".ps1", ".psm1"}},
	{Name: "solidity", Display: "Solidity", Extensions: []string{".sol"}},
	{Name: "zig", Display: "Zig", Extensions: []string{".zig"}},
}

// lookup returns a supported language by name.
func lookup(name string) (language, bool) {
	for _, l := range languages {
		if l.Name == name {
			return l, true
		}
	}
	return language{}, false
}

// lookupAny returns a supported or an unsupported language by name.
func lookupAny(name string) (language, bool) {
	if l, ok := lookup(name); ok {
		return l, true
	}
	for _, l := range unsupported {
		if l.Name == name {
			return l, true
		}
	}
	return language{}, false
}

// isWorkflow reports whether a repository-relative path is a GitHub Actions workflow or action definition.
func isWorkflow(rel string) bool {
	ext := strings.ToLower(path.Ext(rel))
	if ext != ".yml" && ext != ".yaml" {
		return false
	}
	lower := strings.ToLower(rel)
	base := path.Base(lower)
	return strings.HasPrefix(lower, ".github/workflows/") || base == "action.yml" || base == "action.yaml"
}

// languageOf returns the name of the language a file belongs to ("" for none). A file belongs to one language
// at most: the tables do not share an ending, except the YAML endings, which count only for workflows.
func languageOf(rel string) string {
	ext := strings.ToLower(path.Ext(rel))
	if ext == "" {
		return ""
	}
	for _, list := range [][]language{languages, unsupported} {
		for _, l := range list {
			if l.Workflows {
				if isWorkflow(rel) {
					return l.Name
				}
				continue
			}
			for _, e := range l.Extensions {
				if e == ext {
					return l.Name
				}
			}
		}
	}
	return ""
}

// inventory is what the tree holds, per language: the repository-relative paths of its files.
type inventory map[string][]string

// add files one path.
func (inv inventory) add(rel string) {
	if name := languageOf(rel); name != "" {
		inv[name] = append(inv[name], rel)
	}
}

// names lists the languages present, sorted.
func (inv inventory) names() []string {
	out := make([]string, 0, len(inv))
	for name := range inv {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}
