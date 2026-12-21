package semgrep

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/textenc"
)

// maxStageBytes bounds what one run copies for Semgrep.
const maxStageBytes = 4 << 30

// ignoreFileName is Semgrep's own ignore file. In every folder of the scanned tree it is obeyed (verified by
// experiment with the pinned version, see the package documentation).
const ignoreFileName = ".semgrepignore"

// utf8BOM is the byte-order mark some editors put in front of UTF-8 text.
var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// sourceExtensions are the extensions of files this provider counts as source code: a file of one of these
// kinds that Semgrep did not examine is reported (gapUncovered, gapTooLarge, gapUnreadable). The list is a
// choice made for secgate, not taken from Semgrep: languages that commonly hold application code. It includes
// Apex (.cls) and Elixir (.ex, .exs), which Semgrep's help text names as needing its commercial engine, so that
// their files are reported instead of passed over. (C# is listed there too, but the pinned open-source engine
// ran a csharp rule on a .cs file in an experiment.)
var sourceExtensions = map[string]bool{
	".py": true, ".pyi": true,
	".js": true, ".jsx": true, ".mjs": true, ".cjs": true,
	".ts": true, ".tsx": true, ".mts": true, ".cts": true,
	".go": true, ".java": true, ".kt": true, ".kts": true, ".scala": true,
	".rb": true, ".php": true, ".rs": true, ".swift": true,
	".c": true, ".h": true, ".cc": true, ".cpp": true, ".cxx": true, ".hpp": true, ".hh": true,
	".cs": true, ".cls": true, ".ex": true, ".exs": true,
	".sh": true, ".bash": true, ".lua": true, ".dart": true, ".sol": true, ".vue": true, ".svelte": true,
}

// extOf is the lower-case extension of a path, "" when it has none.
func extOf(rel string) string { return strings.ToLower(path.Ext(rel)) }

func isSource(rel string) bool { return sourceExtensions[extOf(rel)] }

// stage is what Semgrep reads instead of the tree: a folder in secgate's private work directory holding
//
//   - an ignore file of secgate's own at its top, which only has a comment: its presence keeps Semgrep from
//     applying its built-in list of ignored paths (tests, node_modules, vendor, …);
//   - the copy: the tree's files, as the engine's walk lists them, at their own paths below a folder with a
//     random name, without the tree's own ignore files unless suppressions are honoured;
//   - the canary folder (canary.go), also under a random name.
type stage struct {
	dir    string // mounted as the scan root
	copy   string // name of the copy's folder
	canary string // name of the canary folder
	token  string

	files      map[string]int64 // the tree's files in the copy, by repository-relative path → staged size
	transcoded map[string]textenc.Encoding
	bomless    map[string]bool
	ignores    []string // the tree's ignore files (copied only when honoured)
	skippedNon int      // files that are not source code and could not be copied (too large, unreadable)
	bytes      int64
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// newToken names the folders of a stage. Tests that replay a recorded run fix it.
var newToken = func() (string, error) { return randomHex(12) }

func newStage(workDir string) (*stage, error) {
	token, err := newToken()
	if err != nil {
		return nil, err
	}
	st := &stage{
		dir: filepath.Join(workDir, "stage"), copy: "t" + token, canary: "c" + token, token: token,
		files: make(map[string]int64), transcoded: make(map[string]textenc.Encoding), bomless: make(map[string]bool),
	}
	for _, d := range []string{st.copy, st.canary} {
		if err := os.MkdirAll(filepath.Join(st.dir, d), 0o755); err != nil {
			return nil, err
		}
	}
	if err := os.WriteFile(filepath.Join(st.dir, ignoreFileName), []byte("# secgate: nothing is ignored here\n"), 0o644); err != nil {
		return nil, err
	}
	return st, nil
}

// fill copies the tree into the stage and returns the gaps it found on the way: files that cannot be handed
// over and the links the walk does not follow.
func (st *stage) fill(env *engine.Env, honor bool) ([]core.Finding, error) {
	var gaps []core.Finding
	var names, large, unreadable []core.Finding
	err := env.Walk(func(rel string, _ fs.DirEntry) error {
		if !usableName(rel) {
			names = append(names, nameGap(rel))
			return nil
		}
		if path.Base(rel) == ignoreFileName {
			st.ignores = append(st.ignores, rel)
			if !honor {
				return nil
			}
		}
		data, err := env.ReadFile(rel)
		if err != nil {
			size := int64(-1)
			if info, serr := os.Lstat(filepath.Join(env.Root, filepath.FromSlash(rel))); serr == nil {
				size = info.Size()
			}
			if g, ok := st.readFailure(rel, err, size); ok && g.ID == gapTooLarge {
				large = append(large, g)
			} else if ok {
				unreadable = append(unreadable, g)
			}
			return nil
		}
		return st.add(rel, data)
	})
	if err != nil {
		return nil, fmt.Errorf("검사할 파일을 모으지 못했어요: %w", err)
	}
	links, err := findLinks(env)
	if err != nil {
		return nil, err
	}
	for _, list := range [][]core.Finding{names, large, unreadable, links} {
		gaps = append(gaps, bounded(list)...)
	}
	return gaps, nil
}

// readFailure decides what a file that could not be read becomes: a gap for source code, a count otherwise.
func (st *stage) readFailure(rel string, err error, size int64) (core.Finding, bool) {
	if !isSource(rel) {
		st.skippedNon++
		return core.Finding{}, false
	}
	if errors.Is(err, engine.ErrTooLarge) {
		return tooLargeGap(rel, size, engine.MaxFileBytes), true
	}
	return unreadableGap(rel, err), true
}

// add writes one file of the tree into the copy. Text stored as UTF-16 or UTF-32 is turned into UTF-8 and a
// UTF-8 byte-order mark is dropped: the pinned Semgrep reads neither (it lists such a file as scanned and
// finds nothing in it, verified by experiment). Both keep every line where it was.
func (st *stage) add(rel string, data []byte) error {
	if enc, ok := textenc.Detect(data); ok {
		var buf bytes.Buffer
		if _, err := textenc.Transcode(&buf, bytes.NewReader(data), enc); err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
		data = buf.Bytes()
		st.transcoded[rel] = enc
	} else if trimmed, ok := bytes.CutPrefix(data, utf8BOM); ok {
		data = trimmed
		st.bomless[rel] = true
	}
	st.bytes += int64(len(data))
	if st.bytes > maxStageBytes {
		return fmt.Errorf("검사할 파일이 모두 %d 바이트를 넘어요", int64(maxStageBytes))
	}
	if err := writeNew(filepath.Join(st.dir, st.copy), rel, data); err != nil {
		return err
	}
	st.files[rel] = int64(len(data))
	return nil
}

// writeNew creates a file below root at a slash-separated relative path, refusing to replace anything.
func writeNew(root, rel string, data []byte) error {
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// findLinks lists the entries of the tree that are neither folders nor regular files — symbolic links above
// all — which a walk would otherwise pass over in silence: the engine's walk neither follows nor reports them. Folders nothing of which is the project's are not entered.
func findLinks(env *engine.Env) ([]core.Finding, error) {
	var out []core.Finding
	err := filepath.WalkDir(env.Root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == env.Root {
			return nil
		}
		rel, err := filepath.Rel(env.Root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if env.ForeignDir(rel) {
				return filepath.SkipDir
			}
			return nil
		}
		// Anything that is not a regular file: a symbolic link, a Windows junction (which Go reports as
		// irregular), a device, a pipe, a socket. The walk passes over all of them without a word.
		if !d.Type().IsRegular() && !env.Excluded(rel) {
			if usableName(rel) {
				out = append(out, linkGap(rel))
			} else {
				out = append(out, nameGap(rel))
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("링크를 찾지 못했어요: %w", err)
	}
	return out, nil
}

// bounded keeps the first maxListed gaps of one kind and sums up the rest in one more of the same id.
func bounded(list []core.Finding) []core.Finding {
	if len(list) <= maxListed {
		return list
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].Location.String() < list[j].Location.String() })
	rest := list[maxListed:]
	sum := list[0]
	sum.Location = core.Location{Resource: "semgrep"}
	sum.Anchor = "more"
	sum.Title = fmt.Sprintf("같은 종류의 문제가 %d개 더 있어요 (%s)", len(rest), sum.ID)
	sum.Description = fmt.Sprintf("목록이 길어서 %d개까지만 하나씩 적었어요. 나머지 %d개도 같은 이유로 검사되지 않았어요.", maxListed, len(rest))
	return append(list[:maxListed:maxListed], sum)
}

// copyPath is the path Semgrep reports for a file of the copy.
func (st *stage) copyPath(rel string) string { return mountPoint + "/" + st.copy + "/" + rel }

// relOf maps a path Semgrep reported back to the tree. ok is false for a path that is neither in the copy nor
// in the canary folder; canary is true for one in the canary folder.
func (st *stage) relOf(reported string) (rel string, canary, ok bool) {
	if r, found := strings.CutPrefix(reported, mountPoint+"/"+st.copy+"/"); found {
		if _, known := st.files[r]; known {
			return r, false, true
		}
		return "", false, false
	}
	if r, found := strings.CutPrefix(reported, mountPoint+"/"+st.canary+"/"); found {
		return r, true, true
	}
	return "", false, false
}
