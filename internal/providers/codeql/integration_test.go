package codeql

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// Integration tests run the real CodeQL through the engine. They need SECGATE_INTEGRATION=1 and, until the
// toolchain can pin the bundle, SECGATE_CODEQL_BUNDLE: the "codeql" directory of an unpacked
// codeql-bundle-v2.27.7, verified by hand against the checksum the release publishes. They take minutes each.
// The JavaScript parts need node on PATH.

func useBundle(t *testing.T) {
	t.Helper()
	ptest.Integration(t)
	dir := os.Getenv("SECGATE_CODEQL_BUNDLE")
	if dir == "" {
		t.Skip("set SECGATE_CODEQL_BUNDLE to the codeql directory of a verified bundle")
	}
	exe := filepath.Join(dir, "codeql")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	f, err := os.Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	_, err = io.Copy(h, f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	tool := &toolchain.Tool{Name: toolName, Version: "2.27.7", Path: exe, SHA256: hex.EncodeToString(h.Sum(nil)), Source: "codeql-bundle-v2.27.7"}
	old := locateTool
	t.Cleanup(func() { locateTool = old })
	locateTool = func(context.Context, *engine.Env) (*toolchain.Tool, error) { return tool, nil }
	if _, err := toolchain.LookHost("node"); err != nil {
		t.Skip("node is not on PATH")
	}
}

const (
	vulnJS = `const express = require('express');
const cp = require('child_process');
const app = express();
app.get('/run', (req, res) => {
  cp.exec('ls ' + req.query.dir, (err, out) => res.send(String(out)));
});
`
	cleanJS = `const express = require('express');
const app = express();
app.get('/hello', (req, res) => {
  res.json({ greeting: 'hello' });
});
`
)

// A tree in several languages: what CodeQL finds is reported, and what it cannot examine is a gap.
func TestIntegrationVulnerableTree(t *testing.T) {
	useBundle(t)
	root := t.TempDir()
	for rel, body := range map[string]string{
		"web/app.js":  vulnJS,
		"web/util.ts": "export function twice(n: number): number { return n * 2; }\n",
		"java/src/App.java": `public class App {
  public static void run(String dir) throws java.io.IOException {
    Runtime.getRuntime().exec("ls " + dir);
  }
}
`,
		"rb/app.rb": "class UsersController < ActionController::Base\n  def run\n    system(\"ls \" + params[:dir])\n  end\nend\n",
		"c/main.c":  "#include <string.h>\nint main(int argc, char **argv) { char b[8]; strcpy(b, argv[1]); return b[0]; }\n",
		"py/app.py": "import os\nos.system('ls ' + input())\n",
		"main.go":   "package main\nfunc main() {}\n",
		"x.php":     "<?php echo $_GET['a'];\n",
		// The tree's own CodeQL configuration, which must not be used.
		"qlpack.yml": "name: codeql/javascript-queries\nversion: 0.0.1\n",
	} {
		ptest.WriteFile(t, root, rel, body)
	}
	res := ptest.Run(t, New(), root, cfg("    license: research\n    hostPrograms: [node]\n"))
	ptest.MustBeOK(t, res)
	for _, want := range []struct{ id, where string }{
		{"js/command-line-injection", "web/app.js"},
		{"java/concatenated-command-line", "java/src/App.java"},
		{"rb/command-line-injection", "rb/app.rb"},
		{"cpp/unbounded-write", "c/main.c"},
		{gapNeedsProgram, "codeql:python"},
		{gapNeedsBuild, "codeql:go"},
		{gapUnsupported, "codeql:php"},
	} {
		ptest.MustFind(t, res, want.id, want.where)
	}
	f := ptest.MustFind(t, res, "js/command-line-injection", "web/app.js")
	if f.Severity != core.SeverityCritical || f.Anchor == "" || f.Evidence == "" || len(f.CWE) == 0 {
		t.Errorf("finding: %+v", f)
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Location.Path, "secgate-canary") {
			t.Errorf("canary reported: %s @ %s", f.ID, f.Location.String())
		}
		if f.ID == gapNotExtracted {
			t.Errorf("file not extracted: %s", f.Location.String())
		}
	}
	held := false
	for _, n := range res.Notes {
		held = held || strings.Contains(n, "qlpack.yml")
	}
	if !held || res.Tool == nil || res.Tool.Name != toolName {
		t.Errorf("notes %v tool %+v", res.Notes, res.Tool)
	}
}

// A harmless JavaScript tree gives no weakness.
func TestIntegrationCleanTree(t *testing.T) {
	useBundle(t)
	root := t.TempDir()
	ptest.WriteFile(t, root, "web/app.js", cleanJS)
	res := ptest.Run(t, New(), root, cfg("    license: research\n    hostPrograms: [node]\n"))
	ptest.MustBeOK(t, res)
	for _, f := range res.Findings {
		if f.Kind == core.KindSAST {
			t.Errorf("finding in a clean tree: %s @ %s", f.ID, f.Location.String())
		}
	}
}

// TestKnownGaps pins down what the package documentation lists as not examined. Each case has a control that
// shows the test would notice if the limit went away.
func TestKnownGaps(t *testing.T) {
	useBundle(t)
	root := t.TempDir()
	outside := t.TempDir()
	ptest.WriteFile(t, root, "control.js", vulnJS)   // control: found
	ptest.WriteFile(t, root, "script.txt", vulnJS)   // code under an ending of no language
	ptest.WriteFile(t, outside, "linked.js", vulnJS) // reached only through a link
	linked := os.Symlink(filepath.Join(outside, "linked.js"), filepath.Join(root, "link.js")) == nil
	res := ptest.Run(t, New(), root, cfg("    license: research\n    hostPrograms: [node]\n"))
	ptest.MustBeOK(t, res)
	ptest.MustFind(t, res, "js/command-line-injection", "control.js")
	for _, f := range res.Findings {
		if strings.Contains(f.Location.Path, "script.txt") || strings.Contains(f.Location.Path, "link.js") {
			t.Errorf("a known gap went away: %s @ %s — update the package documentation", f.ID, f.Location.String())
		}
	}
	if !linked {
		t.Log("symbolic links cannot be made here; the link case was not exercised")
	}
}
