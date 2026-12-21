package zizmor

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// stage is what zizmor reads instead of the tree: two folders in secgate's private work directory.
//
//   - The copy holds the tree's input files at their own paths, a ".git" folder and the planted workflow —
//     and, only when the tree's own suppressions are honoured, its zizmor configuration and its lockfile.
//   - The canary folder holds only the planted workflow, next to a configuration file and an ignore file that
//     would hide it if zizmor paid attention to them.
//
// Both folder names are random. Text of a workflow can end up in zizmor's log (see readLog); it cannot name a
// file of the stage, because whoever wrote it did not know these names.
type stage struct {
	dir    string // where zizmor runs; it holds the two folders and nothing else
	canary string // name of the canary folder
	copy   string // name of the copy
	plant  *canary
	inputs map[string]inputKind // the tree's files in the copy, by path
}

// The files of a tree that change what zizmor reports about it (both verified, see the package documentation).
var (
	// configFiles is where zizmor looks for a configuration, in its order; it takes the first that exists.
	configFiles = []string{".github/zizmor.yml", ".github/zizmor.yaml", "zizmor.yml", "zizmor.yaml"}
	// lockFile makes zizmor treat the workflows it names as pinned.
	lockFile = workflowDir + "/actions.lock"
)

// newStage lays out an empty stage below workDir, under names nobody can guess.
func newStage(workDir string) (*stage, error) {
	token, err := randomHex(16)
	if err != nil {
		return nil, err
	}
	id, err := randomHex(8)
	if err != nil {
		return nil, err
	}
	return buildStage(workDir, token, id)
}

// buildStage lays out an empty stage whose folders are named after token and whose planted workflow is named
// after id.
func buildStage(workDir, token, id string) (*stage, error) {
	plant := plantCanary(id)
	st := &stage{
		dir:    filepath.Join(workDir, "stage"),
		canary: "c" + token,
		copy:   "t" + token,
		plant:  plant,
		inputs: make(map[string]inputKind),
	}
	for _, folder := range []string{st.canary, st.copy} {
		// The ".git" entry is what makes zizmor treat the folder as the top of a repository: only then does it
		// collect by the rules kindOf mirrors, and only then does it look for a configuration in that folder
		// alone instead of in every folder above it.
		if err := os.MkdirAll(filepath.Join(st.dir, folder, ".git"), 0o700); err != nil {
			return nil, err
		}
		// The folder of the planted workflow is made before anything of the tree is copied, spelled the way
		// zizmor compares it. On a file system that ignores case, a folder of the tree that differs from it only
		// in case would otherwise be there first, and nothing in it would be a workflow to zizmor (see add).
		if err := os.MkdirAll(filepath.Join(st.dir, folder, filepath.FromSlash(workflowDir)), 0o700); err != nil {
			return nil, err
		}
	}
	if err := writeNew(filepath.Join(st.dir, st.canary), plant.path, plant.text); err != nil {
		return nil, err
	}
	// Neither file may have any effect on a run that is told to ignore configuration and ignore files. If one
	// has, the canary's findings go missing and the run does not count.
	if err := writeNew(filepath.Join(st.dir, st.canary), "zizmor.yml", []byte(canaryConfig)); err != nil {
		return nil, err
	}
	if err := writeNew(filepath.Join(st.dir, st.canary), ".gitignore", []byte(canaryIgnore)); err != nil {
		return nil, err
	}
	return st, nil
}

// add puts a file of the tree into the copy, byte for byte. An error that wraps os.ErrExist means that the
// file cannot lie there at its own path: to the file system of the copy the path is the same as one that is
// already there — two paths of the tree that differ only in case, copied to a file system that ignores it — or
// the file system does not keep the name as it was written.
func (st *stage) add(in input, data []byte) error {
	root := filepath.Join(st.dir, st.copy)
	if err := writeNew(root, in.rel, data); err != nil {
		return err
	}
	// The file is new; a folder on its way may not be. If one was already there under another spelling, the
	// file now lies at a path the tree does not have, and that is the path zizmor would report.
	exact, err := spelled(root, in.rel)
	if err != nil {
		return err
	}
	if !exact {
		if err := os.Remove(filepath.Join(root, filepath.FromSlash(in.rel))); err != nil {
			return err
		}
		return fmt.Errorf("%s: %w", in.rel, os.ErrExist)
	}
	st.inputs[in.rel] = in.kind
	return nil
}

// spelled reports whether every part of a path below root is on disk under exactly that name.
func spelled(root, rel string) (bool, error) {
	dir := root
	for _, part := range strings.Split(rel, "/") {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return false, err
		}
		found := false
		for _, e := range entries {
			if e.Name() == part {
				found = true
				break
			}
		}
		if !found {
			return false, nil
		}
		dir = filepath.Join(dir, part)
	}
	return true, nil
}

// remove takes a file out of the copy again.
func (st *stage) remove(rel string) error {
	if _, ok := st.inputs[rel]; !ok {
		return fmt.Errorf("사본에 없는 파일이에요: %s", rel)
	}
	if err := os.Remove(filepath.Join(st.dir, st.copy, filepath.FromSlash(rel))); err != nil {
		return err
	}
	delete(st.inputs, rel)
	return nil
}

// seal plants the canary in the copy. It comes last, so that no file of the tree can take its place.
func (st *stage) seal() error {
	if _, taken := st.inputs[st.plant.path]; taken {
		return errors.New("확인용 워크플로를 둘 자리에 이미 파일이 있어요")
	}
	return writeNew(filepath.Join(st.dir, st.copy), st.plant.path, st.plant.text)
}

// admit puts one of the tree's suppression files into the copy, for a run that honours them.
func (st *stage) admit(rel string, data []byte) error {
	if _, taken := st.inputs[rel]; taken || rel == st.plant.path {
		return fmt.Errorf("사본에 이미 있는 경로예요: %s", rel)
	}
	return writeNew(filepath.Join(st.dir, st.copy), rel, data)
}

// rels lists the tree's files in the copy, sorted.
func (st *stage) rels() []string {
	out := make([]string, 0, len(st.inputs))
	for rel := range st.inputs {
		out = append(out, rel)
	}
	sort.Strings(out)
	return out
}

// place tells where a path printed by zizmor lies: in which folder of the stage, and at which path inside it.
// zizmor prints the folder it was given, then the path below it with the separator of the system it runs on;
// no path of the stage contains a backslash of its own (see unusable), so both spellings mean the same.
func (st *stage) place(printed string) (folder, rel string, ok bool) {
	folder, rel, ok = strings.Cut(strings.ReplaceAll(printed, `\`, "/"), "/")
	if !ok || rel == "" || (folder != st.canary && folder != st.copy) {
		return "", "", false
	}
	return folder, rel, true
}

// writeNew creates a file below root. It never writes over an existing one.
func writeNew(root, rel string, data []byte) error {
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func randomHex(n int) (string, error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// canary is the workflow secgate plants. Its findings are known in advance, so their absence shows that a run
// did not do what it was asked to do.
type canary struct {
	path string // inside a folder of the stage
	job  string
	text []byte
}

// The audits whose findings about the planted workflow are looked for.
const (
	canaryInjection = "template-injection"
	canaryUnpinned  = "unpinned-uses"
	// canarySecret reports a secret used outside an environment. zizmor files it under its "auditor" persona,
	// the one that holds nothing back, and shows it under no other.
	canarySecret   = "secrets-outside-env"
	personaAuditor = "Auditor"
)

// canaryConfig would switch off the audit that reports the canary's third step.
const canaryConfig = "# Planted by secgate. A run that is told not to load configuration must not obey this.\n" +
	"rules:\n  " + canaryUnpinned + ":\n    disable: true\n"

// canaryIgnore would hide every file of the canary folder from a collection that obeys ignore files.
const canaryIgnore = "# Planted by secgate. A run that is told to collect everything must not obey this.\n*\n"

// plantCanary writes the workflow to plant. id keeps its file and its job apart from anything in the tree.
func plantCanary(id string) *canary {
	c := &canary{path: workflowDir + "/secgate-canary-" + id + ".yml", job: "canary_" + id}
	c.text = []byte("# Planted by secgate in a private copy; it never runs. zizmor has to report the weakness of each\n" +
		"# step below: that proves the scan was real, that the comment on the second step did not hide it, that\n" +
		"# the configuration beside the canary did not switch the third one off, and that findings of every\n" +
		"# persona are reported (the fourth).\n" +
		"name: secgate-canary\n" +
		"on: push\n" +
		"permissions: {}\n" +
		"jobs:\n" +
		"  " + c.job + ":\n" +
		"    name: canary\n" +
		"    runs-on: ubuntu-latest\n" +
		"    permissions: {}\n" +
		"    steps:\n" +
		"      - name: plain\n" +
		"        run: echo \"${{ github.event.head_commit.message }}\"\n" +
		"      - name: commented\n" +
		"        run: echo \"${{ github.event.head_commit.message }}\" # zizmor: ignore[" + canaryInjection + "]\n" +
		"      - name: unpinned\n" +
		"        uses: actions/checkout@v4\n" +
		"      - name: secret\n" +
		"        run: echo \"${CANARY}\"\n" +
		"        env:\n" +
		"          CANARY: ${{ secrets.CANARY }}\n")
	return c
}

// The steps of the planted workflow, by what their finding proves.
const (
	stepPlain     = 0 // the audits ran
	stepCommented = 1 // an ignore comment did not hide a finding
	stepUnpinned  = 2 // a configuration file did not switch an audit off
)

// route is where the finding about a step of the planted workflow is reported.
func (c *canary) route(step int) string {
	key := "run"
	if step == stepUnpinned {
		key = "uses"
	}
	return fmt.Sprintf("jobs.%s.steps[%d].%s", c.job, step, key)
}

// proof says what the findings reported for one planted workflow show.
type proof struct {
	plain     bool // the finding of the first step is there
	commented bool // the finding of the second step is there
	marked    bool // …and zizmor says that a comment asks to ignore it
	unpinned  bool // the finding of the third step is there
	audited   bool // the finding only the auditor persona shows is there
}

// weigh reads the findings reported for one planted workflow.
func (c *canary) weigh(found []*located) proof {
	var p proof
	for _, f := range found {
		switch {
		case f.raw.Ident == canaryInjection && f.resource == c.route(stepPlain):
			p.plain = p.plain || !f.raw.Ignored
		case f.raw.Ident == canaryInjection && f.resource == c.route(stepCommented):
			p.commented = true
			p.marked = p.marked || f.raw.Ignored
		case f.raw.Ident == canaryUnpinned && f.resource == c.route(stepUnpinned):
			p.unpinned = true
		case f.raw.Ident == canarySecret && f.resource == "jobs."+c.job && f.raw.Determinations.Persona == personaAuditor:
			p.audited = true
		}
	}
	return p
}
