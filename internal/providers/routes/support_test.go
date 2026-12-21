package routes

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// extract runs every extractor over in-memory files and returns the flattened routes and the gaps.
func extract(t testing.TB, files map[string]string) ([]Route, []gapNote) {
	t.Helper()
	p := &project{}
	by := map[string][]source{}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		for _, x := range extractors {
			if x.wants(n) && !testFile(n) && x.relevant([]byte(files[n])) {
				by[x.id] = append(by[x.id], source{rel: n, data: []byte(files[n])})
				break
			}
		}
	}
	for _, x := range extractors {
		if err := x.run(context.Background(), by[x.id], p); err != nil {
			t.Fatal(err)
		}
	}
	return p.flatten(), p.gaps
}

// keys lists "METHOD /path" of routes, sorted, with the guards when withGuards is set.
func keys(list []Route) []string {
	var out []string
	for _, r := range list {
		out = append(out, r.Key())
	}
	sort.Strings(out)
	return out
}

func findRoute(list []Route, key string) (Route, bool) {
	for _, r := range list {
		if r.Key() == key {
			return r, true
		}
	}
	return Route{}, false
}

func hasGuard(r Route, name string) bool {
	for _, g := range r.Guards {
		if g == name {
			return true
		}
	}
	return false
}

// mustRoutes checks that exactly the wanted routes were found.
func mustRoutes(t *testing.T, got []Route, want ...string) {
	t.Helper()
	sort.Strings(want)
	if g := keys(got); strings.Join(g, "\n") != strings.Join(want, "\n") {
		t.Errorf("routes:\n got  %q\n want %q", g, want)
	}
}

func gapIDs(gaps []gapNote) []string {
	var out []string
	for _, g := range gaps {
		out = append(out, g.id+"@"+g.file)
	}
	return out
}

func mustNoGaps(t *testing.T, gaps []gapNote) {
	t.Helper()
	if len(gaps) > 0 {
		var lines []string
		for _, g := range gaps {
			lines = append(lines, g.id+" "+g.file+": "+g.title)
		}
		t.Errorf("unexpected gaps:\n  %s", strings.Join(lines, "\n  "))
	}
}

func mustGap(t *testing.T, gaps []gapNote, id, file string) {
	t.Helper()
	for _, g := range gaps {
		if g.id == id && (file == "" || g.file == file) {
			return
		}
	}
	t.Errorf("no gap %s in %s; gaps: %v", id, file, gapIDs(gaps))
}

// readTestdata loads a folder of testdata into a map of tree-relative paths.
func readTestdata(t testing.TB, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	root := filepath.Join("testdata", dir)
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		out[filepath.ToSlash(rel)] = string(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}
