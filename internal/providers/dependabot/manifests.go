package dependabot

import (
	"context"
	"io/fs"
	"slices"
	"sort"
	"strings"

	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/lockfiles"
)

// maxManifests is how many manifests of one tree are examined, and how many lock files are kept. A tree with
// more manifests is reported (gap.manifest-limit). A variable only so that a test can lower it.
var maxManifests = 100_000

// lock is a lock file that is not itself a manifest of the catalogue.
type lock struct {
	rel    string
	format lockfiles.Format
	// ecosystems are the ecosystems that keep this format; empty when the catalogue has none for it.
	ecosystems []string
}

// governsBelow are the formats of a file that holds for the projects in the folders below it as well: MSBuild
// applies a Directory.Packages.props to every project beneath it (central package management). A manifest
// below such a file counts as lying beside it.
var governsBelow = map[lockfiles.Format]bool{lockfiles.PackagesProps: true}

// buildOutput are the formats of files a build writes. No updater edits them, so nothing is said about them:
// a ".deps.json" is made anew from the project file whenever the project is built.
var buildOutput = map[lockfiles.Format]bool{lockfiles.DotNetDeps: true}

// tree is what one walk over the examined tree found.
type tree struct {
	// manifests are the files an ecosystem of the catalogue reads, in the order of the walk.
	manifests []manifest
	// dropped counts the manifests beyond maxManifests; firstDropped is the first of them.
	dropped      int
	firstDropped string
	// alone are the lock files that no entry can be matched with by name: of a format no ecosystem of the
	// catalogue keeps, or without a manifest of their ecosystem beside them.
	alone []lock
	// renovate are the configuration files of Renovate.
	renovate []string
	// configs are the configuration files of Dependabot that are there, in the order of configNames. outside
	// marks one that exists and is not a regular file of the examined scope: a symbolic link, or a file the
	// configuration of secgate excludes.
	configs []string
	outside map[string]bool
}

// scan walks the tree once.
func scan(ctx context.Context, env *engine.Env) (*tree, error) {
	t := &tree{outside: map[string]bool{}}
	// walked: the configuration files the walk reported under their exact name; spelled: those it reported
	// under that name in any letter case.
	walked, spelled := map[string]bool{}, map[string]bool{}
	var locks []lock
	// beside says which ecosystems have a manifest in a folder ("<folder>\x00<ecosystem>"); folders lists,
	// by ecosystem, the folders that have one.
	beside := map[string]bool{}
	folders := map[string][]string{}
	visited := 0
	err := env.Walk(func(rel string, _ fs.DirEntry) error {
		if visited++; visited%1024 == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		for _, name := range configNames {
			if strings.EqualFold(rel, name) {
				// A name that differs in letter case is not the configuration: a Git tree tells the two
				// apart. It is remembered because the file system of the machine may not.
				walked[name], spelled[name] = walked[name] || rel == name, true
				return nil
			}
		}
		if slices.Contains(renovateNames, rel) {
			t.renovate = append(t.renovate, rel)
			return nil
		}
		if found := claims(rel); len(found) > 0 {
			m := manifest{rel: rel, claims: found}
			if len(t.manifests) >= maxManifests {
				if t.dropped++; t.dropped == 1 {
					t.firstDropped = rel
				}
				return nil
			}
			for _, c := range found {
				if key := m.folder() + "\x00" + c.eco.value; !beside[key] {
					beside[key] = true
					folders[c.eco.value] = append(folders[c.eco.value], m.folder())
				}
			}
			t.manifests = append(t.manifests, m)
			return nil
		}
		if format, ok := lockfiles.Recognise(rel); ok && !buildOutput[format] {
			if len(locks) >= maxManifests {
				// Not examined, and reported with the manifests beyond the bound (limitGap).
				if t.dropped++; t.dropped == 1 {
					t.firstDropped = rel
				}
				return nil
			}
			locks = append(locks, lock{rel: rel, format: format, ecosystems: lockEcosystems[format]})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, list := range folders {
		sort.Strings(list)
	}
	for _, l := range locks {
		if !governed(l, beside, folders) {
			t.alone = append(t.alone, l)
		}
	}
	for _, name := range configNames {
		switch {
		case walked[name]:
			t.configs = append(t.configs, name)
		case !spelled[name] && env.Exists(name):
			t.configs = append(t.configs, name)
			t.outside[name] = true
		}
	}
	return t, nil
}

// governed reports whether a manifest of one of the lock file's ecosystems lies beside it, so that the entry
// which covers the manifest is the one that keeps the lock file up to date.
func governed(l lock, beside map[string]bool, folders map[string][]string) bool {
	dir := manifest{rel: l.rel}.folder()
	for _, eco := range l.ecosystems {
		if beside[dir+"\x00"+eco] {
			return true
		}
		if !governsBelow[l.format] {
			continue
		}
		prefix := strings.TrimSuffix(dir, "/") + "/"
		list := folders[eco]
		if i := sort.SearchStrings(list, prefix); i < len(list) && strings.HasPrefix(list[i], prefix) {
			return true
		}
	}
	return false
}
