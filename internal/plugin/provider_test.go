package plugin

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/providers/ptest"
)

func TestInfoIsValid(t *testing.T) {
	reg := engine.NewRegistry()
	reg.Register(NewProtoScan()) // panics on an invalid description
	if got := NewProtoScan().Info().Checks; len(got) != 1 || got[0].ID != CheckBinaryKeys.ID {
		t.Fatalf("checks = %v", got)
	}
}

func TestFakePluginFindsAndPasses(t *testing.T) {
	res := runFake(t, "ok", map[string]string{"lib/a.bin": "KEY\x00rest", "lib/b.bin": "fine\x00"}, "")
	ptest.MustBeOK(t, res)
	f := ptest.MustFind(t, res, "fake.key", "lib/a.bin")
	if f.Kind != core.KindSecret || f.Severity != core.SeverityCritical || f.Check != CheckBinaryKeys.ID || f.Provider != ProtoScanID {
		t.Fatalf("finding not stamped as expected: %+v", f)
	}
	if f.Anchor == "" || !strings.Contains(f.Location.Resource, "0x0") {
		t.Fatalf("anchor or position missing: %+v", f.Location)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("findings: %v", ptest.Listing(res))
	}
	if res.Tool == nil || res.Tool.Version != "0.0.1" || !strings.HasPrefix(res.Tool.Digest, "sha256:") {
		t.Fatalf("tool info: %+v", res.Tool)
	}
	if ptest.CheckStatus(res, CheckBinaryKeys.ID) != core.CheckFail {
		t.Fatalf("check status %s", ptest.CheckStatus(res, CheckBinaryKeys.ID))
	}

	clean := runFake(t, "ok", map[string]string{"lib/b.bin": "fine\x00"}, "")
	ptest.MustBeClean(t, clean)
	if ptest.CheckStatus(clean, CheckBinaryKeys.ID) != core.CheckPass {
		t.Fatalf("check status %s", ptest.CheckStatus(clean, CheckBinaryKeys.ID))
	}
}

// Every way a plugin process can fail is an error, never a pass.
func TestProcessFailures(t *testing.T) {
	cases := []struct {
		mode, want, extra string
	}{
		{"crash", "종료 코드", ""},
		{"empty", "아무것도 출력하지 않았어요", ""},
		{"garbage", "규약에 맞지 않아요", ""},
		{"oversize", "허용 크기를 넘어요", ""},
		{"bigout", "출력이 한도", "    maxFindings: 1\n"},
		{"flood", "오류 출력에 한도", ""},
		{"version", "규약 버전 2", ""},
		{"name", "\"other\"", ""},
		{"error", "망가졌어요", ""},
		{"exit1", "종료 코드 1", ""},
		{"nodone", "done 으로 끝맺지 않았어요", ""},
		{"extra", "done 뒤에", ""},
		{"toomany", "한도 2개를 넘어요", "    maxFindings: 2\n"},
		{"badfinding", "쓸 수 없는 문자", ""},
		{"hang", "시간", "    timeout: 3s\n"},
	}
	for _, c := range cases {
		t.Run(c.mode, func(t *testing.T) {
			files := map[string]string{"a.bin": "KEY\x00"}
			if c.mode == "toomany" {
				files = nil // so that the count, not the number of messages, is what goes over
			}
			res := runFake(t, c.mode, files, c.extra)
			ptest.MustFail(t, res, c.want)
			if len(res.Findings) != 0 {
				t.Fatalf("findings of a broken answer were kept: %v", ptest.Listing(res))
			}
		})
	}
}

func TestStderrBecomesANote(t *testing.T) {
	res := runFake(t, "chatty", nil, "")
	ptest.MustBeClean(t, res)
	joined := strings.Join(res.Notes, "\n")
	if !strings.Contains(joined, "second line") || strings.Contains(joined, "\x1b") {
		t.Fatalf("notes: %q", res.Notes)
	}
}

func TestPluginGapIsAFinding(t *testing.T) {
	res := runFake(t, "gap", nil, "")
	ptest.MustBeOK(t, res)
	g := ptest.MustFind(t, res, "gap.fake", "mode.bin")
	if g.Kind != core.KindGap || g.Severity != core.SeverityHigh {
		t.Fatalf("gap: %+v", g)
	}
	if ptest.CheckStatus(res, CheckBinaryKeys.ID) == core.CheckPass {
		t.Fatal("a check with a gap passed")
	}
}

// The plugin runs with a cleared environment, outside the tree.
func TestIsolation(t *testing.T) {
	t.Setenv(sentinelVar, "visible")
	ptest.MustBeClean(t, runFake(t, "env", nil, ""))
	ptest.MustBeClean(t, runFake(t, "cwd", nil, ""))
	// Controls: the fake does report what it sees, as the same check on a tree file shows.
	ptest.MustFind(t, runFake(t, "ok", map[string]string{"k.bin": "KEY\x00"}, ""), "fake.key", "k.bin")
}

func TestPinning(t *testing.T) {
	path, hash := fake(t)
	dir := tree(t, "ok", nil)

	wrong := strings.Repeat("0", 64)
	ptest.MustFail(t, ptest.Run(t, NewProtoScan(), dir, config(path, wrong, "")), "SHA-256")

	// A changed executable (one byte appended) is refused although its path is the configured one.
	changed := filepath.Join(t.TempDir(), "changed.exe")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(changed, append(data, 0), 0o700); err != nil {
		t.Fatal(err)
	}
	ptest.MustFail(t, ptest.Run(t, NewProtoScan(), dir, config(changed, hash, "")), "SHA-256")

	for _, bad := range []string{"", "ABC", strings.ToUpper(hash), hash + "0", "sha256:" + hash} {
		cfg := "version: 1\nproviders:\n  proto-scan:\n    path: '" + path + "'\n    sha256: '" + bad + "'\n"
		if bad == "" {
			cfg = "version: 1\nproviders:\n  proto-scan:\n    path: '" + path + "'\n"
		}
		ptest.MustFail(t, ptest.Run(t, NewProtoScan(), dir, cfg), "sha256")
	}
	ptest.MustFail(t, ptest.Run(t, NewProtoScan(), dir, "version: 1\nproviders:\n  proto-scan:\n    sha256: '"+hash+"'\n"), "path")
	ptest.MustFail(t, ptest.Run(t, NewProtoScan(), dir, config(filepath.Join(t.TempDir(), "missing.exe"), hash, "")), "열지 못했어요")
	ptest.MustFail(t, ptest.Run(t, NewProtoScan(), dir, config(t.TempDir(), hash, "")), "")
}

func TestSettings(t *testing.T) {
	path, hash := fake(t)
	dir := tree(t, "ok", nil)
	for _, c := range []struct{ extra, want string }{
		{"    unknown: 1\n", "unknown"},
		{"    maxFindings: -1\n", "maxFindings"},
		{"    maxFindings: 100001\n", "maxFindings"},
		{"    batchBytes: 1048575\n", "batchBytes"},
		{"    batchBytes: 268435457\n", "batchBytes"},
	} {
		ptest.MustFail(t, ptest.Run(t, NewProtoScan(), dir, config(path, hash, c.extra)), c.want)
	}
	for _, extra := range []string{"    maxFindings: 1\n", "    maxFindings: 100000\n", "    batchBytes: 1048576\n", "    batchBytes: 268435456\n"} {
		ptest.MustBeClean(t, ptest.Run(t, NewProtoScan(), dir, config(path, hash, extra)))
	}
	// A relative path is taken from the policy folder, never from the tree; here that is the tree itself
	// (ptest sets no policy folder), so the plugin is found only when it lies there.
	rel := "plugin.exe"
	data, _ := os.ReadFile(path)
	if err := os.WriteFile(filepath.Join(dir, rel), data, 0o700); err != nil {
		t.Fatal(err)
	}
	ptest.MustBeOK(t, ptest.Run(t, NewProtoScan(), dir, config(rel, hash, "")))
}

func TestNotConfiguredOrNothingToExamine(t *testing.T) {
	dir := tree(t, "ok", nil)
	res := ptest.Run(t, NewProtoScan(), dir, "")
	if res.Status != core.StatusSkipped || res.Skip != core.SkipNotApplicable || !strings.Contains(res.Reason, "설정돼 있지 않아요") {
		t.Fatalf("unconfigured: %s %s %s", res.Status, res.Skip, res.Reason)
	}
	// enabled: true without configuration is an error, not a skip.
	ptest.MustFail(t, ptest.Run(t, NewProtoScan(), dir, "version: 1\nproviders:\n  proto-scan:\n    enabled: true\n"), "설정돼 있지 않아요")

	path, hash := fake(t)
	text := t.TempDir()
	ptest.WriteFile(t, text, "README.md", "just text")
	res = ptest.Run(t, NewProtoScan(), text, config(path, hash, ""))
	if res.Status != core.StatusSkipped || res.Skip != core.SkipNotApplicable {
		t.Fatalf("no binary files: %s %s", res.Status, res.Reason)
	}
}

func TestHostGaps(t *testing.T) {
	path, hash := fake(t)
	dir := tree(t, "ok", nil)
	big := make([]byte, engine.MaxFileBytes+1)
	if err := os.WriteFile(filepath.Join(dir, "big.bin"), big, 0o644); err != nil {
		t.Fatal(err)
	}
	exact := make([]byte, engine.MaxFileBytes)
	copy(exact, "KEY")
	if err := os.WriteFile(filepath.Join(dir, "exact.bin"), exact, 0o644); err != nil {
		t.Fatal(err)
	}
	res := ptest.Run(t, NewProtoScan(), dir, config(path, hash, ""))
	ptest.MustBeOK(t, res)
	g := ptest.MustFind(t, res, gapTooLarge, "big.bin")
	if g.Kind != core.KindGap {
		t.Fatalf("gap: %+v", g)
	}
	ptest.MustFind(t, res, "fake.key", "exact.bin")
	if len(res.Findings) != 2 {
		t.Fatalf("findings: %v", ptest.Listing(res))
	}
}

// Files beyond one batch go to further runs; every file is examined once.
func TestBatches(t *testing.T) {
	path, hash := fake(t)
	files := map[string]string{}
	chunk := strings.Repeat("x", 300<<10)
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		files[name+".bin"] = "KEY\x00" + chunk
	}
	dir := tree(t, "ok", files)
	res := ptest.Run(t, NewProtoScan(), dir, config(path, hash, "    batchBytes: 1048576\n"))
	ptest.MustBeOK(t, res)
	if len(res.Findings) != 5 {
		t.Fatalf("findings: %v", ptest.Listing(res))
	}
	if runs, _ := res.Stats["runs"].(int); runs < 2 {
		t.Fatalf("stats: %v", res.Stats)
	}
	if n, _ := res.Stats["files"].(int); n != 6 {
		t.Fatalf("stats: %v", res.Stats)
	}
}

func TestSelection(t *testing.T) {
	cases := []struct {
		rel  string
		head string
		want bool
	}{
		{"a.txt", "text only", false},
		{"a.txt", "text\x00", true},
		{"lib/x.SO", "ELF-like header without nul", true},
		{"k.der", "0", true},
		{"k.pem", "-----BEGIN", false},
		{"noext", "", false},
	}
	for _, c := range cases {
		if got := isBinary(c.rel, []byte(c.head)); got != c.want {
			t.Errorf("isBinary(%q, %q) = %v", c.rel, c.head, got)
		}
	}
	// Only the first headBytes bytes decide: a NUL after them does not make a file binary.
	path, hash := fake(t)
	dir := t.TempDir()
	ptest.WriteFile(t, dir, "late.txt", strings.Repeat("a", headBytes)+"\x00KEY")
	ptest.WriteFile(t, dir, "early.txt", strings.Repeat("a", headBytes-1)+"\x00")
	res := ptest.Run(t, NewProtoScan(), dir, config(path, hash, ""))
	ptest.MustBeOK(t, res)
	if n, _ := res.Stats["files"].(int); n != 1 {
		t.Fatalf("files sent: %v", res.Stats)
	}
}

// The exclude list does not apply to a check for credentials.
func TestExcludeDoesNotApply(t *testing.T) {
	path, hash := fake(t)
	dir := tree(t, "ok", map[string]string{"vendor/k.bin": "KEY\x00"})
	res := ptest.Run(t, NewProtoScan(), dir, config(path, hash, "")+"exclude:\n  - 'vendor/**'\n")
	ptest.MustFind(t, res, "fake.key", "vendor/k.bin")
}

// Folders that tools fill are not the project's own: their files are not sent.
func TestToolFoldersAreLeftOut(t *testing.T) {
	path, hash := fake(t)
	dir := tree(t, "ok", map[string]string{"node_modules/pkg/k.bin": "KEY\x00", "src/k.bin": "KEY\x00"})
	res := ptest.Run(t, NewProtoScan(), dir, config(path, hash, ""))
	ptest.MustFind(t, res, "fake.key", "src/k.bin")
	if len(res.Findings) != 1 {
		t.Fatalf("findings: %v", ptest.Listing(res))
	}
}

// A file that cannot be read is a gap, whatever it holds: it is not known whether it would have been selected.
func TestUnreadableFileIsAGap(t *testing.T) {
	path, hash := fake(t)
	dir := tree(t, "ok", map[string]string{"locked.txt": "anything"})
	lockFile(t, filepath.Join(dir, "locked.txt"))
	res := ptest.Run(t, NewProtoScan(), dir, config(path, hash, ""))
	ptest.MustBeOK(t, res)
	g := ptest.MustFind(t, res, gapUnreadable, "locked.txt")
	if g.Kind != core.KindGap {
		t.Fatalf("gap: %+v", g)
	}
	if ptest.CheckStatus(res, CheckBinaryKeys.ID) == core.CheckPass {
		t.Fatal("a check with an unread file passed")
	}
}

// An executable above the size bound is refused before anything is compared or run.
func TestPluginSizeBound(t *testing.T) {
	big := filepath.Join(t.TempDir(), "big.exe")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxPluginBytes + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	_, err = pinPlugin("p", big, strings.Repeat("0", 64), t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "허용 크기") {
		t.Fatalf("err = %v", err)
	}
}

// The executable that runs is the private copy made while hashing, not the configured file, so that changing
// the configured file after the check has no effect.
func TestRunsThePrivateCopy(t *testing.T) {
	path, hash := fake(t)
	dir := t.TempDir()
	p, err := pinPlugin("p", path, hash, dir)
	if err != nil {
		t.Fatal(err)
	}
	if p.tool.Path == path || filepath.Dir(p.tool.Path) != dir {
		t.Fatalf("runs %s, want a copy in %s", p.tool.Path, dir)
	}
	if _, err := pinPlugin("p", path, hash, dir); err == nil {
		t.Fatal("an existing file in the private directory was overwritten")
	}
}

// One run gets at most maxBatchFiles files; the rest go to a further run.
func TestBatchFileCount(t *testing.T) {
	path, hash := fake(t)
	dir := tree(t, "ok", nil)
	for i := range maxBatchFiles {
		ptest.WriteFile(t, dir, fmt.Sprintf("f/%05d.bin", i), "\x00")
	}
	res := ptest.Run(t, NewProtoScan(), dir, config(path, hash, ""))
	ptest.MustBeClean(t, res)
	if n, _ := res.Stats["files"].(int); n != maxBatchFiles+1 {
		t.Fatalf("stats: %v", res.Stats)
	}
	if runs, _ := res.Stats["runs"].(int); runs != 2 {
		t.Fatalf("stats: %v", res.Stats)
	}
}
