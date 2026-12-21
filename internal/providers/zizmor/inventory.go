package zizmor

import (
	"io/fs"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/seraphicness/secgate/internal/engine"
)

// inputKind is what zizmor takes a file for. The values are the words zizmor's own log uses.
type inputKind string

const (
	kindWorkflow        inputKind = "workflow"
	kindAction          inputKind = "action"
	kindDependabot      inputKind = "dependabot config"
	kindPreCommitConfig inputKind = "pre-commit config"
	kindPreCommitHooks  inputKind = "pre-commit hooks definition"
)

// inputKinds lists every kind, for reading zizmor's messages.
var inputKinds = []inputKind{kindWorkflow, kindAction, kindDependabot, kindPreCommitConfig, kindPreCommitHooks}

// korean names the kind for the reader of a report.
func (k inputKind) korean() string {
	switch k {
	case kindWorkflow:
		return "GitHub Actions 워크플로"
	case kindAction:
		return "GitHub Actions 액션 정의"
	case kindDependabot:
		return "Dependabot 설정"
	case kindPreCommitConfig:
		return "pre-commit 설정"
	case kindPreCommitHooks:
		return "pre-commit 훅 정의"
	}
	return "설정"
}

const workflowDir = ".github/workflows"

// kindOf says what zizmor takes a file for when it collects from the top of a repository, by the file's path
// relative to that top; "" for a file it does not collect. It mirrors InputKind::from_path of the pinned
// version for the "repository root" context: the comparison is exact, case included.
func kindOf(rel string) inputKind {
	dir, name := path.Split(rel)
	dir = strings.TrimSuffix(dir, "/")
	if ext := extension(name); ext != "yml" && ext != "yaml" {
		return ""
	}
	if dir == workflowDir {
		return kindWorkflow
	}
	switch name {
	case "action.yml", "action.yaml":
		return kindAction
	case "dependabot.yml", "dependabot.yaml":
		if dir == ".github" {
			return kindDependabot
		}
	case ".pre-commit-config.yaml":
		if dir == "" {
			return kindPreCommitConfig
		}
	case ".pre-commit-hooks.yaml":
		if dir == "" {
			return kindPreCommitHooks
		}
	}
	return ""
}

// extension is the extension of a file name as Rust's Path::extension defines it, which is what zizmor asks:
// the part after the last dot, and none for a name whose only dot is its first character (".yml").
func extension(name string) string {
	i := strings.LastIndexByte(name, '.')
	if i <= 0 {
		return ""
	}
	return name[i+1:]
}

// lookalike says what a file that zizmor does not collect would be if names were compared without regard to
// case, or if a bare ".yml" in the workflow folder counted. zizmor says nothing about such a file. Whether it
// is used all the same depends on who reads it: a runner on a file system that ignores case finds "Action.yml"
// when it opens "action.yml".
func lookalike(rel string) inputKind {
	if kindOf(rel) != "" {
		return ""
	}
	low := strings.ToLower(rel)
	if kind := kindOf(low); kind != "" {
		return kind
	}
	dir, name := path.Split(low)
	if strings.TrimSuffix(dir, "/") == workflowDir && (name == ".yml" || name == ".yaml") {
		return kindWorkflow
	}
	return ""
}

// Why a file that zizmor would collect is not handed to it.
const (
	nameNotUTF8   = "not-utf8"
	nameControl   = "control"
	nameBackslash = "backslash"
	nameAmbiguous = "ambiguous"
	nameGit       = "git"
	nameNotLocal  = "not-local"
	nameLookalike = "lookalike"
)

// unusable says why a path cannot be handed to zizmor ("" when it can).
//
// zizmor stops the whole run at a path that is not UTF-8. A control character in a name would put a line break
// into its log, which is read line by line; a backslash cannot be told from a separator in what it prints on
// Windows; and the characters that close a file's name in a warning (auditSpanEnd) would let a name pass for the
// name of another file followed by a message. Such names do not occur in practice, and a file that has one is
// reported as not examined.
func unusable(rel string) string {
	if !utf8.ValidString(rel) {
		return nameNotUTF8
	}
	for _, r := range rel {
		switch {
		case r < 0x20 || r == 0x7f:
			return nameControl
		case r == '\\':
			return nameBackslash
		}
	}
	if strings.Contains(rel, auditSpanEnd) {
		return nameAmbiguous
	}
	for _, seg := range strings.Split(rel, "/") {
		// The copy has a ".git" folder of its own; on a file system that ignores case this would be the same one.
		if strings.EqualFold(seg, ".git") {
			return nameGit
		}
	}
	if !filepath.IsLocal(filepath.FromSlash(rel)) {
		return nameNotLocal
	}
	return ""
}

// input is a file of the tree that zizmor collects and that can be handed to it.
type input struct {
	rel  string // path in the tree, forward slashes
	kind inputKind
}

// unhandled is a file that this check has to account for and that zizmor will not see.
type unhandled struct {
	input
	why string // one of the name… constants
}

// inventory is what the examined tree holds for zizmor.
type inventory struct {
	inputs    []input
	unhandled []unhandled
}

// empty reports whether the tree has nothing this check has to account for.
func (inv *inventory) empty() bool { return len(inv.inputs) == 0 && len(inv.unhandled) == 0 }

// takeInventory walks the tree — the engine decides what belongs to it — and sorts every file by zizmor's own
// collection rules.
func takeInventory(env *engine.Env) (*inventory, error) {
	inv := &inventory{}
	err := env.Walk(func(rel string, _ fs.DirEntry) error {
		if kind := kindOf(rel); kind != "" {
			in := input{rel: rel, kind: kind}
			if why := unusable(rel); why != "" {
				inv.unhandled = append(inv.unhandled, unhandled{input: in, why: why})
			} else {
				inv.inputs = append(inv.inputs, in)
			}
			return nil
		}
		if kind := lookalike(rel); kind != "" {
			inv.unhandled = append(inv.unhandled, unhandled{input: input{rel: rel, kind: kind}, why: nameLookalike})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return inv, nil
}
