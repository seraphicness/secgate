package codeql

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
)

// A canary is a small file with a weakness the pinned query suite is known to report, planted in the copy of
// the tree before CodeQL reads it. When the report for a language does not name the canary's rule at the
// canary's file, the analysis of that language did not work — extraction, the query pack or the suite — and
// the run is an error rather than a clean pass. Results inside the canary folder are never findings.
//
// Each canary below was verified with CodeQL 2.27.7 in build mode "none" and the security-extended suite; the
// integration tests repeat that. Languages without a canary here are analysed without that proof, and the
// result says so.
//
// C/C++ has none on purpose. Measured with 2.27.7 (build mode none): a tree holding two files that each define
// main gets no result in either — a canary with a main of its own hid the weakness of the tree's main, and a
// canary without main (input from fgets) was not reported at all.
type canary struct {
	file string // name inside the canary folder
	rule string // rule that must report it
	body string
}

var canaries = map[string]canary{
	"javascript": {
		file: "canary.js",
		rule: "js/command-line-injection",
		body: `const express = require('express');
const cp = require('child_process');
const app = express();
app.get('/secgate-canary', (req, res) => {
  cp.exec('ls ' + req.query.dir, (err, out) => res.send(String(out)));
});
`,
	},
	"java": {
		file: "SecgateCanary.java",
		rule: "java/concatenated-command-line",
		body: `public class SecgateCanary {
  public static void run(String dir) throws java.io.IOException {
    Runtime.getRuntime().exec("ls " + dir);
  }
}
`,
	},
	"ruby": {
		file: "canary.rb",
		rule: "rb/command-line-injection",
		body: `class SecgateCanaryController < ActionController::Base
  def run
    system("ls " + params[:dir])
  end
end
`,
	},
}

// canaryFolder returns a new folder name that no tree can have chosen in advance.
func canaryFolder() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "secgate-canary-" + hex.EncodeToString(b[:]), nil
}

// plant writes the canaries of the given languages into the folder below the copy of the tree.
func plant(mirrorDir, folder string, langs []string) error {
	dir := filepath.Join(mirrorDir, folder)
	if err := os.Mkdir(dir, 0o700); err != nil {
		// The folder name is random; an existing folder means something is wrong with the copy.
		return err
	}
	for _, name := range langs {
		c, ok := canaries[name]
		if !ok {
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, c.file), []byte(c.body), 0o600); err != nil {
			return err
		}
	}
	return nil
}
