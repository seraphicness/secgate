package lockfiles_test

import (
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/lockfiles"
)

// fixtureSuffix keeps the files of testdata from being taken for the lock files of this repository.
const fixtureSuffix = ".fixture"

// fixture is one lock file of testdata, with the files that stand next to it.
type fixture struct {
	// group is "listed" (Trivy lists at least one package) or "empty" (no package at all).
	group  string
	format lockfiles.Format
	name   string
	// lock is the file name of the lock file, and files holds it and its neighbours by file name.
	lock  string
	files map[string][]byte
}

// id names the fixture in a test and is its directory in a tree built for Trivy.
func (f fixture) id() string { return path.Join(f.group, string(f.format), f.name) }

// content is the lock file itself.
func (f fixture) content() []byte { return f.files[f.lock] }

// fixtures reads testdata/<group>/<format>/<name>/*.fixture. Every directory holds exactly one file that
// Recognise takes for a lock file, and it has to be of the format the directory is filed under.
func fixtures(t testing.TB, group string) []fixture {
	t.Helper()
	var all []fixture
	for _, format := range lockfiles.Formats() {
		dir := filepath.Join("testdata", group, string(format))
		cases, err := os.ReadDir(dir)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cases {
			f := fixture{group: group, format: format, name: c.Name(), files: map[string][]byte{}}
			entries, err := os.ReadDir(filepath.Join(dir, c.Name()))
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				name, ok := strings.CutSuffix(e.Name(), fixtureSuffix)
				if !ok {
					t.Fatalf("%s: %s lacks the suffix %s", f.id(), e.Name(), fixtureSuffix)
				}
				data, err := os.ReadFile(filepath.Join(dir, c.Name(), e.Name()))
				if err != nil {
					t.Fatal(err)
				}
				f.files[name] = data
				if got, ok := lockfiles.Recognise(path.Join(f.id(), name)); ok {
					if got != format || f.lock != "" {
						t.Fatalf("%s: %s is recognised as %q; the directory wants one lock file of format %q", f.id(), name, got, format)
					}
					f.lock = name
				}
			}
			if f.lock == "" {
				t.Fatalf("%s holds no lock file", f.id())
			}
			all = append(all, f)
		}
	}
	// Nothing may be filed under a name that is not a format.
	dirs, err := os.ReadDir(filepath.Join("testdata", group))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range dirs {
		if !slices.Contains(lockfiles.Formats(), lockfiles.Format(d.Name())) {
			t.Fatalf("testdata/%s/%s is not the name of a format", group, d.Name())
		}
	}
	return all
}

// write puts the files of the fixture into dir under their real names.
func (f fixture) write(t testing.TB, dir string) {
	t.Helper()
	names := make([]string, 0, len(f.files))
	for name := range f.files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		writeFile(t, filepath.Join(dir, name), f.files[name])
	}
}

// writeFile writes a file and the directories above it.
func writeFile(t testing.TB, file string, content []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, content, 0o644); err != nil {
		t.Fatal(err)
	}
}

// proofFormats are the formats ProvablyEmpty has a proof for.
var proofFormats = []lockfiles.Format{
	lockfiles.NPM, lockfiles.Yarn, lockfiles.PNPM, lockfiles.Pip, lockfiles.Pipenv, lockfiles.Poetry, lockfiles.UV,
	lockfiles.Pylock, lockfiles.Bundler, lockfiles.Composer, lockfiles.Gradle, lockfiles.SBT, lockfiles.NuGetLock,
	lockfiles.Conan, lockfiles.CocoaPods, lockfiles.Swift, lockfiles.Pub, lockfiles.Mix, lockfiles.Conda, lockfiles.Julia,
}

// unprovenFormats are the formats without a proof: ProvablyEmpty is false for them whatever the content.
var unprovenFormats = []lockfiles.Format{
	lockfiles.Bun, lockfiles.Cargo, lockfiles.GoMod, lockfiles.Pom, lockfiles.NuGetConfig, lockfiles.DotNetDeps,
	lockfiles.PackagesProps,
}

// canonicalName is the usual file name of each format.
var canonicalName = map[lockfiles.Format]string{
	lockfiles.NPM:           "package-lock.json",
	lockfiles.Yarn:          "yarn.lock",
	lockfiles.PNPM:          "pnpm-lock.yaml",
	lockfiles.Bun:           "bun.lock",
	lockfiles.Pip:           "requirements.txt",
	lockfiles.Pipenv:        "Pipfile.lock",
	lockfiles.Poetry:        "poetry.lock",
	lockfiles.UV:            "uv.lock",
	lockfiles.Pylock:        "pylock.toml",
	lockfiles.Bundler:       "Gemfile.lock",
	lockfiles.Cargo:         "Cargo.lock",
	lockfiles.Composer:      "composer.lock",
	lockfiles.GoMod:         "go.mod",
	lockfiles.Pom:           "pom.xml",
	lockfiles.Gradle:        "gradle.lockfile",
	lockfiles.SBT:           "build.sbt.lock",
	lockfiles.NuGetLock:     "packages.lock.json",
	lockfiles.NuGetConfig:   "packages.config",
	lockfiles.DotNetDeps:    "app.deps.json",
	lockfiles.PackagesProps: "Directory.Packages.props",
	lockfiles.Conan:         "conan.lock",
	lockfiles.CocoaPods:     "Podfile.lock",
	lockfiles.Swift:         "Package.resolved",
	lockfiles.Pub:           "pubspec.lock",
	lockfiles.Mix:           "mix.lock",
	lockfiles.Conda:         "environment.yml",
	lockfiles.Julia:         "Manifest.toml",
}
