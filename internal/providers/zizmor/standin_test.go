package zizmor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/pins"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/redact"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// TestMain lets this test binary stand in for zizmor. Installed as the "zizmor" of a toolchain, beside a
// "fake-zizmor.json", it runs the real zizmor with what it was given and then gets one thing wrong — what a
// zizmor would do that ignores an argument, dies half-way, or writes a log that does not add up. Every such run
// has to end as an error: that is what the tests in this file check.
func TestMain(m *testing.M) {
	if code, fake := standIn(); fake {
		os.Exit(code)
	}
	os.Exit(m.Run())
}

const standInFile = "fake-zizmor.json"

// fault says what the stand-in gets wrong. The zero value passes everything through.
type fault struct {
	Real string `json:"real"` // the real zizmor

	// DropArgs are not passed on: the real zizmor runs as if it had not been told.
	DropArgs []string `json:"dropArgs,omitempty"`
	// HonorArgs are added to a run that is not told to leave configuration alone, HonorDropArgs not passed on
	// to such a run.
	HonorArgs     []string `json:"honorArgs,omitempty"`
	HonorDropArgs []string `json:"honorDropArgs,omitempty"`
	// Exit replaces the exit code.
	Exit *int `json:"exit,omitempty"`
	// Report says what becomes of the report: "none", "empty", "null", "half", "no-canary" (nothing about the
	// planted workflow of the canary folder) or "no-copy-canary" (nothing about the one in the copy).
	Report string `json:"report,omitempty"`
	// PadReport appends this many bytes of white space to the report.
	PadReport int `json:"padReport,omitempty"`
	// DropLines leaves out the lines of the log that contain every piece of one of these lists. "{canary}" and
	// "{copy}" stand for the names of the two folders.
	DropLines [][]string `json:"dropLines,omitempty"`
	// Replace changes the first occurrence of [0] in the log into [1].
	Replace [][2]string `json:"replace,omitempty"`
	// AddLines are appended to the log.
	AddLines []string `json:"addLines,omitempty"`
	// Flood appends this many bytes to the log.
	Flood int `json:"flood,omitempty"`
	// FatalAt names a file of the tree: as long as the copy holds it, the stand-in does not run zizmor at all
	// and fails the way zizmor fails at a file it cannot handle — at an audit when FatalAudit names one,
	// otherwise while loading. With FatalAlways it fails that way even when the file is gone.
	FatalAt     string `json:"fatalAt,omitempty"`
	FatalAudit  string `json:"fatalAudit,omitempty"`
	FatalAlways bool   `json:"fatalAlways,omitempty"`
	// Hide names files of the copy that zizmor is not to see in a run that is told to leave configuration alone,
	// HonorHide in a run that is not: they are out of the way while zizmor runs. What zizmor writes is then all
	// of a piece — it just examined less than it was given.
	Hide      []string `json:"hide,omitempty"`
	HonorHide []string `json:"honorHide,omitempty"`
	// Record is a file to which every call is appended: its arguments, what its environment looks like, and the
	// files it was given.
	Record string `json:"record,omitempty"`
}

// call is what the stand-in records about one run. Of the environment only names are kept, and whether a value
// is what a sealed run has to have: a value itself could be a credential.
type call struct {
	Args []string `json:"args"`
	Env  []string `json:"env"`
	// Programs counts what the folders on PATH hold.
	Programs int `json:"programs"`
	// DeadProxies counts the proxy variables that point at the port nothing listens on.
	DeadProxies int `json:"deadProxies"`
	// RustLog is the value of RUST_LOG, which secgate itself sets.
	RustLog string `json:"rustLog"`
	// Dir is the name of the working directory, Home a hash of where the user's files are said to be.
	Dir  string `json:"dir"`
	Home string `json:"home"`
	// Canary and Copy list what the two folders hold: files by their path, folders with a "/" at the end.
	Canary []string `json:"canary"`
	Copy   []string `json:"copy"`
	// Around lists what lies next to the two folders.
	Around []string `json:"around"`
}

func hashOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func standIn() (code int, fake bool) {
	exe, err := os.Executable()
	if err != nil {
		return 0, false
	}
	data, err := os.ReadFile(filepath.Join(filepath.Dir(exe), standInFile))
	if err != nil {
		return 0, false
	}
	var f fault
	if err := json.Unmarshal(data, &f); err != nil || f.Real == "" {
		fmt.Fprintln(os.Stderr, "stand-in: unusable setup")
		return 2, true
	}
	args := os.Args[1:]
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "stand-in: no folders given")
		return 2, true
	}
	canary, copied := args[len(args)-2], args[len(args)-1]
	fill := strings.NewReplacer("{canary}", canary, "{copy}", copied)
	if f.Record != "" {
		recordCall(f.Record, args)
	}

	if f.FatalAt != "" {
		_, err := os.Stat(filepath.Join(copied, filepath.FromSlash(f.FatalAt)))
		if err == nil || f.FatalAlways {
			printed := copied + string(filepath.Separator) + filepath.FromSlash(f.FatalAt)
			fmt.Fprintln(os.Stderr, " INFO zizmor: 🌈 zizmor v0.0.0")
			fmt.Fprintln(os.Stderr, "fatal: no audit was performed")
			if f.FatalAudit != "" {
				fmt.Fprintf(os.Stderr, "'%s' audit failed on file://%s\n\nCaused by:\n    something broke\n", f.FatalAudit, printed)
			} else {
				fmt.Fprintf(os.Stderr, "error: failed to load file://%s as workflow\n\nCaused by:\n    0: failed to load\n    1: the stand-in does not like it\n", printed)
			}
			return 1, true
		}
	}

	honoring := !slices.Contains(args, "--no-config")
	hide := f.Hide
	if honoring {
		hide = f.HonorHide
	}
	for _, rel := range hide {
		// A name zizmor does not collect.
		p := filepath.Join(copied, filepath.FromSlash(rel))
		if err := os.Rename(p, p+".hidden"); err != nil {
			fmt.Fprintln(os.Stderr, "stand-in:", err)
			return 127, true
		}
		defer os.Rename(p+".hidden", p)
	}
	var passed []string
	for _, a := range args[:len(args)-2] {
		if !slices.Contains(f.DropArgs, a) && !(honoring && slices.Contains(f.HonorDropArgs, a)) {
			passed = append(passed, a)
		}
	}
	if honoring {
		passed = append(passed, f.HonorArgs...)
	}
	cmd := exec.Command(f.Real, append(passed, canary, copied)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			fmt.Fprintln(os.Stderr, "stand-in:", err)
			return 127, true
		}
		code = exit.ExitCode()
	}

	out := stdout.Bytes()
	switch f.Report {
	case "none":
		out = nil
	case "empty":
		out = []byte("[]\n")
	case "null":
		out = []byte("null\n")
	case "half":
		out = out[:len(out)/2]
	case "no-canary":
		out = withoutPlanted(out, canary)
	case "no-copy-canary":
		out = withoutPlanted(out, copied)
	}
	out = append(out, bytes.Repeat([]byte(" "), f.PadReport)...)

	lines := strings.Split(strings.TrimSuffix(stderr.String(), "\n"), "\n")
	var kept []string
next:
	for _, line := range lines {
	lists:
		for _, pieces := range f.DropLines {
			for _, piece := range pieces {
				if !strings.Contains(line, fill.Replace(piece)) {
					continue lists
				}
			}
			continue next
		}
		kept = append(kept, line)
	}
	for _, line := range f.AddLines {
		kept = append(kept, fill.Replace(line))
	}
	log := strings.Join(kept, "\n") + "\n"
	for _, r := range f.Replace {
		log = strings.Replace(log, fill.Replace(r[0]), fill.Replace(r[1]), 1)
	}
	if f.Flood > 0 {
		log += strings.Repeat("DEBUG zizmor::flood: "+strings.Repeat("x", 100)+"\n", f.Flood/122+1)
	}
	os.Stdout.Write(out)
	os.Stderr.WriteString(log)
	if f.Exit != nil {
		code = *f.Exit
	}
	return code, true
}

// withoutPlanted drops the entries of a report that are about the planted workflow of the given folder.
func withoutPlanted(report []byte, folder string) []byte {
	var entries []json.RawMessage
	if err := json.Unmarshal(report, &entries); err != nil {
		return report
	}
	kept := make([]json.RawMessage, 0, len(entries))
	for _, raw := range entries {
		var e struct {
			Locations []struct {
				Symbolic struct {
					Key struct {
						Local struct {
							Path string `json:"verbatim_path"`
						} `json:"Local"`
					} `json:"key"`
				} `json:"symbolic"`
			} `json:"locations"`
		}
		planted := false
		if json.Unmarshal(raw, &e) == nil {
			for _, l := range e.Locations {
				p := strings.ReplaceAll(l.Symbolic.Key.Local.Path, `\`, "/")
				if strings.HasPrefix(p, folder+"/") && strings.Contains(p, "/secgate-canary-") {
					planted = true
				}
			}
		}
		if !planted {
			kept = append(kept, raw)
		}
	}
	out, err := json.Marshal(kept)
	if err != nil {
		return report
	}
	return out
}

// recordCall appends what one call looks like to a file.
func recordCall(path string, args []string) {
	c := call{Args: args, RustLog: os.Getenv("RUST_LOG")}
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if name != "" {
			c.Env = append(c.Env, name)
		}
	}
	sort.Strings(c.Env)
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if entries, err := os.ReadDir(dir); err == nil {
			c.Programs += len(entries)
		} else {
			c.Programs++ // a folder that cannot be listed is not known to be empty
		}
	}
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		if os.Getenv(name) == "http://127.0.0.1:1" {
			c.DeadProxies++
		}
	}
	if dir, err := os.Getwd(); err == nil {
		c.Dir = filepath.Base(dir)
	}
	if len(args) >= 2 {
		c.Canary, c.Copy = holds(args[len(args)-2]), holds(args[len(args)-1])
		if entries, err := os.ReadDir("."); err == nil {
			for _, e := range entries {
				if e.Name() != args[len(args)-2] && e.Name() != args[len(args)-1] {
					c.Around = append(c.Around, e.Name())
				}
			}
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		c.Home = hashOf(home)
	}
	line, err := json.Marshal(c)
	if err != nil {
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	f.Write(append(line, '\n'))
}

// holds lists what a folder holds: files by their path below it, folders with a "/" at the end.
func holds(folder string) []string {
	var out []string
	filepath.WalkDir(folder, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			out = append(out, "unreadable: "+filepath.ToSlash(p))
			return nil
		}
		rel, _ := filepath.Rel(folder, p)
		switch {
		case rel == ".":
		case d.IsDir():
			out = append(out, filepath.ToSlash(rel)+"/")
		default:
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(out)
	return out
}

// calls reads what the stand-in recorded.
func calls(t *testing.T, path string) []call {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []call
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var c call
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

// release serves this test binary as the one release file of the stand-in's pin.
type release struct{ path string }

func (r release) RoundTrip(req *http.Request) (*http.Response, error) {
	f, err := os.Open(r.path)
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Body: f, Header: make(http.Header), Request: req, ContentLength: -1}, nil
}

// impostor is a toolchain whose "zizmor" is the stand-in.
type impostor struct {
	tools *toolchain.Toolchain
	setup string // the stand-in's setup file
	real  string // the real zizmor
}

// newImpostor builds a toolchain that takes this test binary for the pinned zizmor: the pin names its hash, and
// the "download" is served from disk. Everything else about the toolchain is the real thing.
func newImpostor(t *testing.T) *impostor {
	t.Helper()
	ptest.Integration(t)
	real, err := ptest.Tools(t).Binary(context.Background(), "zizmor")
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	const file = "zizmor-stand-in"
	set := &pins.Set{Binaries: map[string]pins.Binary{"zizmor": {
		Repo: "example/zizmor-stand-in", Tag: "v0", Version: real.Version, Bin: "zizmor", Raw: true,
		Assets: map[string]pins.Asset{pins.Platform(): {File: file, SHA256: hex.EncodeToString(sum[:])}},
	}}}
	tools, err := toolchain.New(toolchain.Options{
		Pins: set, CacheDir: t.TempDir(), Transport: release{exe}, Logf: func(string, ...any) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tools.Close() })
	tool, err := tools.Binary(context.Background(), "zizmor")
	if err != nil {
		t.Fatal(err)
	}
	im := &impostor{tools: tools, setup: filepath.Join(filepath.Dir(tool.Path), standInFile), real: real.Path}
	im.set(t, fault{})
	return im
}

// set tells the stand-in what to get wrong from now on.
func (im *impostor) set(t *testing.T, f fault) {
	t.Helper()
	f.Real = im.real
	data, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(im.setup, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// run executes the provider on root through the real engine, the way ptest.Run does, with the impostor's
// toolchain in place of the real one.
func (im *impostor) run(t *testing.T, root, cfg string) *core.Result {
	t.Helper()
	if cfg == "" {
		cfg = "version: 1\n"
	}
	parsed, err := config.Parse([]byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	reg := engine.NewRegistry()
	reg.Register(New())
	red := redact.New()
	var logs bytes.Buffer
	runner := &engine.Runner{
		Registry: reg, Config: parsed, Root: root, OutDir: t.TempDir(),
		Tools: im.tools, Redactor: red, Resolver: config.NewResolver(red), Log: engine.NewLogger(&logs, red, true),
	}
	results, err := runner.Run(context.Background(), engine.Selection{Stage: core.StageSource})
	if err != nil {
		t.Fatalf("engine: %v\n%s", err, logs.String())
	}
	if len(results) != 1 {
		t.Fatalf("expected one result, got %d", len(results))
	}
	return results[0]
}
