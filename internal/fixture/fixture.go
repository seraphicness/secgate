// Package fixture builds the repositories secgate tests itself against: one that is vulnerable in ways every
// check must catch, and one that is harmless and must pass.
package fixture

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/seraphicness/secgate/fixtures"
)

// place maps template files to their path in the built repository.
var place = map[string]string{
	"server.js.fixture":         "app/server.js",
	"package.json.fixture":      "app/package.json",
	"package-lock.json.fixture": "app/package-lock.json",
	"Cargo.toml.fixture":        "svc/Cargo.toml",
	"Cargo.lock.fixture":        "svc/Cargo.lock",
	"main.rs.fixture":           "svc/src/main.rs",
	"Dockerfile.fixture":        "Dockerfile",
	"main.tf.fixture":           "infra/main.tf",
	"workflow.yml.fixture":      ".github/workflows/ci.yml",
}

// Options select which repository to build.
type Options struct {
	// Clean builds the harmless repository instead of the vulnerable one.
	Clean bool
}

// Build creates the repository in dest, which must be empty or absent. It needs git on PATH.
//
// The fake credentials of the vulnerable repository are generated here, at build time, and are valid nowhere:
// this way no credential-shaped string has to live in secgate's own history.
func Build(dest string, opts Options) error {
	if entries, err := os.ReadDir(dest); err == nil && len(entries) > 0 {
		return fmt.Errorf("%s is not empty", dest)
	}
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	write := func(rel string, data []byte) error {
		p := filepath.Join(dest, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		return os.WriteFile(p, data, 0o644)
	}

	if opts.Clean {
		files := map[string]string{
			"README.md":     "# clean fixture\n\nNothing to report here.\n",
			"src/index.mjs": "export const add = (a, b) => a + b\n",
			"package.json":  "{\n  \"name\": \"clean-fixture\",\n  \"version\": \"1.0.0\",\n  \"private\": true\n}\n",
		}
		for rel, content := range files {
			if err := write(rel, []byte(content)); err != nil {
				return err
			}
		}
	} else {
		for from, to := range place {
			data, err := fixtures.VulnRepo.ReadFile("vulnrepo/" + from)
			if err != nil {
				return err
			}
			if err := write(to, data); err != nil {
				return err
			}
		}
		// The image build context: every file, with the ".fixture" suffix removed.
		err := fs.WalkDir(fixtures.VulnRepo, "vulnrepo/image", func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			data, err := fixtures.VulnRepo.ReadFile(p)
			if err != nil {
				return err
			}
			rel := strings.TrimSuffix(strings.TrimPrefix(p, "vulnrepo/"), ".fixture")
			return write(path.Clean(rel), data)
		})
		if err != nil {
			return err
		}
		token, err := fakeToken()
		if err != nil {
			return err
		}
		key, err := fakeKey()
		if err != nil {
			return err
		}
		if err := write("config/settings.env", []byte("# fixture\nGITHUB_TOKEN="+token+"\n")); err != nil {
			return err
		}
		if err := write("config/deploy_key.pem", key); err != nil {
			return err
		}
	}

	steps := [][]string{{"init", "-q", "-b", "main"}, {"add", "-A"}, {"commit", "-q", "-m", "fixture"}}
	for _, args := range steps {
		if err := git(dest, args...); err != nil {
			return err
		}
	}
	if !opts.Clean {
		// A secret "removed" by a later commit is still in the history: the history scan has to find it.
		if err := os.Remove(filepath.Join(dest, "config", "deploy_key.pem")); err != nil {
			return err
		}
		for _, args := range [][]string{{"add", "-A"}, {"commit", "-q", "-m", "remove key"}} {
			if err := git(dest, args...); err != nil {
				return err
			}
		}
	}
	return nil
}

// git runs a command with an identity and configuration of its own, independent of the machine it runs on.
func git(dir string, args ...string) error {
	null := "/dev/null"
	if runtime.GOOS == "windows" {
		null = "NUL"
	}
	cmd := exec.Command("git", append([]string{"-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=fixture", "GIT_AUTHOR_EMAIL=fixture@example.invalid",
		"GIT_COMMITTER_NAME=fixture", "GIT_COMMITTER_EMAIL=fixture@example.invalid",
		"GIT_CONFIG_GLOBAL="+null, "GIT_CONFIG_NOSYSTEM=1",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(string(out)))
	}
	return nil
}

// fakeToken has the shape of a GitHub personal access token and random contents.
func fakeToken() (string, error) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	raw := make([]byte, 36)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	for i, b := range raw {
		raw[i] = alphabet[int(b)%len(alphabet)]
	}
	return "ghp_" + string(raw), nil
}

// fakeKey is a brand-new private key nobody uses.
func fakeKey() ([]byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), nil
}
