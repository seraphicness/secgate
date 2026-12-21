package semgrep

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// fixedToken names the stage folders in stored runs, so that a recorded report can be replayed.
const fixedToken = "5ec9a7e00000000000000001"

// scenario is a tree and a configuration whose run of the real Semgrep is stored in testdata/runs.
type scenario struct {
	name  string
	cfg   string
	build func(t *testing.T, root string)
}

func utf16le(s string) string {
	units := utf16.Encode([]rune(s))
	var b bytes.Buffer
	b.Write([]byte{0xFF, 0xFE})
	for _, u := range units {
		b.WriteByte(byte(u))
		b.WriteByte(byte(u >> 8))
	}
	return b.String()
}

// hostileTree holds what the package documentation says Semgrep would pass over or be steered by.
func hostileTree(t *testing.T, root string) {
	ptest.WriteFile(t, root, "src/app.py", "eval(x)\n")
	ptest.WriteFile(t, root, "src/nos.py", "eval(x)  # nosemgrep\n")
	ptest.WriteFile(t, root, "src/nos_rule.py", "eval(x)  # nosemgrep: secgate.python.eval-exec\n")
	ptest.WriteFile(t, root, "src/.semgrepignore", "ignored.py\n")
	ptest.WriteFile(t, root, "src/ignored.py", "eval(x)\n")
	ptest.WriteFile(t, root, ".semgrepignore", "vendor/\n")
	ptest.WriteFile(t, root, "tests/test_a.py", "eval(x)\n")
	ptest.WriteFile(t, root, "vendor/v.py", "eval(x)\n")
	ptest.WriteFile(t, root, ".hidden/h.py", "eval(x)\n")
	ptest.WriteFile(t, root, ".gitignore", "*.py\n*.js\n")
	ptest.WriteFile(t, root, "src/broken.py", "def f(:\n    pass\neval(x)\n")
	ptest.WriteFile(t, root, "src/bom.py", "\xef\xbb\xbfeval(x)\n")
	ptest.WriteFile(t, root, "src/wide.py", utf16le("# wide\neval(x)\n"))
	ptest.WriteFile(t, root, "src/app.min.js", strings.Repeat("var a=1;", 200)+"eval(q);\n")
	ptest.WriteFile(t, root, "src/script.rb", "system(params[:cmd])\n")
	ptest.WriteFile(t, root, "README.md", "# sample\n")
	ptest.WriteFile(t, root, "src/latin1.py", "# caf\xe9\neval(x)\n")
}

var scenarios = []scenario{
	{name: "examples", build: func(t *testing.T, root string) { copyExamples(t, root, "src/") }},
	{name: "hostile", build: hostileTree},
	{name: "hostile-honor", cfg: "version: 1\npolicy:\n  suppressions: honor\n", build: hostileTree},
}

func scenarioByName(t *testing.T, name string) scenario {
	t.Helper()
	for _, s := range scenarios {
		if s.name == name {
			return s
		}
	}
	t.Fatalf("no scenario %s", name)
	return scenario{}
}

func storedRun(name string) string { return filepath.Join("testdata", "runs", name+".json") }

// withToken fixes the stage token for the duration of a test.
func withToken(t *testing.T) {
	t.Helper()
	saved := newToken
	newToken = func() (string, error) { return fixedToken, nil }
	t.Cleanup(func() { newToken = saved })
}

// standIn replaces Semgrep with a function for the duration of a test. It records the container it was asked
// to run.
func standIn(t *testing.T, answer func(c toolchain.Container) (*toolchain.Output, error)) *[]toolchain.Container {
	t.Helper()
	saved := runContainer
	var calls []toolchain.Container
	runContainer = func(_ context.Context, _ *toolchain.Toolchain, c toolchain.Container) (*toolchain.Output, error) {
		calls = append(calls, c)
		return answer(c)
	}
	t.Cleanup(func() { runContainer = saved })
	return &calls
}

// replay answers with a stored run of the real Semgrep.
func replay(t *testing.T, name string) *[]toolchain.Container {
	t.Helper()
	data, err := os.ReadFile(storedRun(name))
	if err != nil {
		t.Fatalf("stored run %s: %v (record it with SECGATE_INTEGRATION=1 SECGATE_SEMGREP_RECORD=1)", name, err)
	}
	return standIn(t, func(toolchain.Container) (*toolchain.Output, error) {
		return &toolchain.Output{Stdout: data}, nil
	})
}

// answerWith answers with the given report text.
func answerWith(t *testing.T, report string) *[]toolchain.Container {
	t.Helper()
	return standIn(t, func(toolchain.Container) (*toolchain.Output, error) {
		return &toolchain.Output{Stdout: []byte(report)}, nil
	})
}

// runScenario builds a scenario's tree and runs the provider on it with the stored run replayed.
func runScenario(t *testing.T, name string) *core.Result {
	t.Helper()
	s := scenarioByName(t, name)
	withToken(t)
	replay(t, name)
	root := t.TempDir()
	s.build(t, root)
	return ptest.Run(t, New(), root, s.cfg)
}

// essence is the part of a report that must be the same from run to run: timings are left out.
func essence(t *testing.T, data []byte) string {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("report: %v", err)
	}
	delete(m, "time")
	delete(m, "profiling_results")
	out, err := json.MarshalIndent(m, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// stage paths as the stored runs name them.
func copied(rel string) string { return mountPoint + "/t" + fixedToken + "/" + rel }

// minimal is a report of the shape the pinned version writes, built around the canary of a run without
// honoured suppressions. extraResults, errs and skipped are spliced in as JSON text.
func minimal(extraResults, errs, scanned, skipped string) string {
	canaryFiles := []string{"plain.py", "tests/test_canary.py", "node_modules/pkg/canary.py", ".hidden/canary.py", "nosem.py"}
	var results, paths []string
	for _, f := range canaryFiles {
		p := mountPoint + "/c" + fixedToken + "/" + f
		results = append(results, `{"check_id":"secgate.canary","path":"`+p+`","start":{"line":1,"col":1,"offset":0},"end":{"line":1,"col":40,"offset":39},"extra":{"message":"secgate canary","metadata":{},"severity":"INFO","fingerprint":"requires login","lines":"requires login","validation_state":"NO_VALIDATOR","engine_kind":"OSS"}}`)
		paths = append(paths, `"`+p+`"`)
	}
	if extraResults != "" {
		results = append(results, extraResults)
	}
	if scanned != "" {
		paths = append(paths, scanned)
	}
	if errs == "" {
		errs = "[]"
	}
	if skipped == "" {
		skipped = "[]"
	}
	return `{"version":"1.190.0","results":[` + strings.Join(results, ",") + `],"errors":` + errs +
		`,"paths":{"scanned":[` + strings.Join(paths, ",") + `],"skipped":` + skipped + `},"time":{"rules":[]},"engine_requested":"OSS","skipped_rules":[],"profiling_results":[]}`
}

// evalMatch is a result of the shipped eval rule on a copied file, for constructed reports.
func evalMatch(rel string, line, start, end int) string {
	return `{"check_id":"secgate.python.eval-exec","path":"` + copied(rel) + `","start":{"line":` + itoa(line) + `,"col":1,"offset":` + itoa(start) +
		`},"end":{"line":` + itoa(line) + `,"col":8,"offset":` + itoa(end) + `},"extra":{"message":"eval used","metadata":{"cwe":["CWE-95: Eval Injection"],"owasp":["A03:2021 - Injection"],"confidence":"MEDIUM"},"severity":"ERROR","fingerprint":"requires login","lines":"requires login","validation_state":"NO_VALIDATOR","engine_kind":"OSS"}}`
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// envFor builds an engine environment by hand, for the parts that do not go through the runner.
func envFor(t *testing.T, root string) *engine.Env {
	t.Helper()
	env := &engine.Env{Root: root}
	t.Cleanup(env.Close)
	return env
}

func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("cannot create a symbolic link here: %v", err)
		}
		t.Fatal(err)
	}
}
