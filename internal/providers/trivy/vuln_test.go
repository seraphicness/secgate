package trivy

import (
	"reflect"
	"testing"

	"github.com/seraphicness/secgate/internal/trivyx"
)

// What is left of a result when dependencies for development are not examined: the packages without the mark,
// and the advisories that are not about a marked package alone.
func TestWithoutDevelopment(t *testing.T) {
	pkg := func(id, name, version string, dev bool) trivyx.Package {
		return trivyx.Package{ID: id, Name: name, Version: version, Dev: dev}
	}
	about := func(advisory, id, name, version string) trivyx.Vulnerability {
		return trivyx.Vulnerability{VulnerabilityID: advisory, PkgID: id, PkgName: name, InstalledVersion: version}
	}
	for _, c := range []struct {
		name             string
		in               trivyx.Result
		packages         []trivyx.Package
		advisories       []trivyx.Vulnerability
		leftOut, dropped int
	}{
		{name: "nothing listed", in: trivyx.Result{Target: "a/package-lock.json"}},
		{
			name: "no dependency for development",
			in: trivyx.Result{
				Packages:        []trivyx.Package{pkg("a@1", "a", "1", false), pkg("b@2", "b", "2", false)},
				Vulnerabilities: []trivyx.Vulnerability{about("CVE-1", "a@1", "a", "1"), about("CVE-2", "b@2", "b", "2")},
			},
			packages:   []trivyx.Package{pkg("a@1", "a", "1", false), pkg("b@2", "b", "2", false)},
			advisories: []trivyx.Vulnerability{about("CVE-1", "a@1", "a", "1"), about("CVE-2", "b@2", "b", "2")},
		},
		{
			name: "both kinds",
			in: trivyx.Result{
				Packages: []trivyx.Package{pkg("a@1", "a", "1", false), pkg("d@1", "d", "1", true), pkg("e@3", "e", "3", true)},
				Vulnerabilities: []trivyx.Vulnerability{
					about("CVE-1", "a@1", "a", "1"), about("CVE-2", "d@1", "d", "1"), about("CVE-3", "d@1", "d", "1"), about("CVE-4", "e@3", "e", "3"),
				},
			},
			packages:   []trivyx.Package{pkg("a@1", "a", "1", false)},
			advisories: []trivyx.Vulnerability{about("CVE-1", "a@1", "a", "1")},
			leftOut:    2, dropped: 3,
		},
		{
			name: "nothing but dependencies for development",
			in: trivyx.Result{
				Packages:        []trivyx.Package{pkg("d@1", "d", "1", true)},
				Vulnerabilities: []trivyx.Vulnerability{about("CVE-2", "d@1", "d", "1")},
			},
			leftOut: 1, dropped: 1,
		},
		{
			// Another version of a package for development is a dependency of the program.
			name: "the same package in two versions",
			in: trivyx.Result{
				Packages: []trivyx.Package{pkg("d@1", "d", "1", true), pkg("d@2", "d", "2", false)},
				Vulnerabilities: []trivyx.Vulnerability{
					about("CVE-2", "d@1", "d", "1"), about("CVE-2", "d@2", "d", "2"),
				},
			},
			packages:   []trivyx.Package{pkg("d@2", "d", "2", false)},
			advisories: []trivyx.Vulnerability{about("CVE-2", "d@2", "d", "2")},
			leftOut:    1, dropped: 1,
		},
		{
			// One name for a marked and an unmarked package: what is said about it is said about both.
			name: "one id listed with and without the mark",
			in: trivyx.Result{
				Packages:        []trivyx.Package{pkg("d@1", "d", "1", true), pkg("d@1", "d", "1", false)},
				Vulnerabilities: []trivyx.Vulnerability{about("CVE-2", "d@1", "d", "1")},
			},
			packages:   []trivyx.Package{pkg("d@1", "d", "1", false)},
			advisories: []trivyx.Vulnerability{about("CVE-2", "d@1", "d", "1")},
			leftOut:    1,
		},
		{
			name: "an advisory about a package that is not listed stays",
			in: trivyx.Result{
				Packages:        []trivyx.Package{pkg("d@1", "d", "1", true)},
				Vulnerabilities: []trivyx.Vulnerability{about("CVE-9", "x@1", "x", "1"), about("CVE-8", "d@2", "d", "2")},
			},
			advisories: []trivyx.Vulnerability{about("CVE-9", "x@1", "x", "1"), about("CVE-8", "d@2", "d", "2")},
			leftOut:    1,
		},
		{
			// Without an id the package is known by its name and version.
			name: "advisories that name no package id",
			in: trivyx.Result{
				Packages: []trivyx.Package{pkg("", "d", "1", true), pkg("", "a", "1", false), pkg("", "b", "1", true), pkg("", "b", "1", false)},
				Vulnerabilities: []trivyx.Vulnerability{
					about("CVE-2", "", "d", "1"), about("CVE-1", "", "a", "1"), about("CVE-3", "", "b", "1"),
					about("CVE-4", "", "d", "2"), about("CVE-5", "", "x", "1"),
				},
			},
			packages: []trivyx.Package{pkg("", "a", "1", false), pkg("", "b", "1", false)},
			advisories: []trivyx.Vulnerability{
				about("CVE-1", "", "a", "1"), about("CVE-3", "", "b", "1"), about("CVE-4", "", "d", "2"), about("CVE-5", "", "x", "1"),
			},
			leftOut: 2, dropped: 1,
		},
		{
			// An id is not looked up by name: the package with that name and version may be another.
			name: "an id that is not listed, with the name of a marked package",
			in: trivyx.Result{
				Packages:        []trivyx.Package{pkg("d@1", "d", "1", true)},
				Vulnerabilities: []trivyx.Vulnerability{about("CVE-2", "other", "d", "1")},
			},
			advisories: []trivyx.Vulnerability{about("CVE-2", "other", "d", "1")},
			leftOut:    1,
		},
		{
			// A marked package without an id does not stand for the advisories that have one.
			name: "a marked package without an id",
			in: trivyx.Result{
				Packages:        []trivyx.Package{pkg("", "d", "1", true)},
				Vulnerabilities: []trivyx.Vulnerability{about("CVE-2", "d@1", "d", "1"), about("CVE-3", "", "d", "1")},
			},
			advisories: []trivyx.Vulnerability{about("CVE-2", "d@1", "d", "1")},
			leftOut:    1, dropped: 1,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.in.Target, c.in.Class, c.in.Type = "a/package-lock.json", trivyx.ClassLangPkgs, "npm"
			before := reflect.ValueOf(c.in).Interface().(trivyx.Result)
			beforePackages := append([]trivyx.Package(nil), c.in.Packages...)
			beforeAdvisories := append([]trivyx.Vulnerability(nil), c.in.Vulnerabilities...)

			got, leftOut, dropped := withoutDevelopment(c.in)
			if !reflect.DeepEqual(got.Packages, c.packages) {
				t.Errorf("packages kept: %+v, want %+v", got.Packages, c.packages)
			}
			if !reflect.DeepEqual(got.Vulnerabilities, c.advisories) {
				t.Errorf("advisories kept: %+v, want %+v", got.Vulnerabilities, c.advisories)
			}
			if leftOut != c.leftOut || dropped != c.dropped {
				t.Errorf("%d packages and %d advisories left out, want %d and %d", leftOut, dropped, c.leftOut, c.dropped)
			}
			if got.Target != before.Target || got.Class != before.Class || got.Type != before.Type {
				t.Errorf("the result is another one: %s %s %s", got.Target, got.Class, got.Type)
			}
			// The report itself is as it was: other code reads it too.
			if !reflect.DeepEqual(c.in.Packages, beforePackages) || !reflect.DeepEqual(c.in.Vulnerabilities, beforeAdvisories) {
				t.Error("the result given was changed")
			}
			// Nothing appears that was not there, and what was left out and what was kept is all there was.
			if len(got.Packages)+leftOut != len(c.in.Packages) || len(got.Vulnerabilities)+dropped != len(c.in.Vulnerabilities) {
				t.Errorf("kept %d+%d of %d packages and %d+%d of %d advisories", len(got.Packages), leftOut, len(c.in.Packages),
					len(got.Vulnerabilities), dropped, len(c.in.Vulnerabilities))
			}
		})
	}
}
