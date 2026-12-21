package cargoaudit

import (
	"fmt"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
)

func gapList(list []core.Finding) string {
	var out []string
	for _, f := range list {
		out = append(out, fmt.Sprintf("%s %s %s %s [%s]", f.Check, f.ID, f.Location.Package, f.Location.Version, f.Anchor))
	}
	return strings.Join(out, "\n")
}

// Which packages of a lock file are reported as not examined.
func TestPackageGaps(t *testing.T) {
	const (
		git    = "git+https://example.invalid/fork/smallvec?rev=1#0123456789abcdef0123456789abcdef01234567"
		mirror = "registry+https://example.invalid/mirror-index"
		odd    = "registry+https://GITHUB.com/rust-lang/crates.io-index"
		// What a gap shows of the fork's address: where it points, without the revision it names.
		gitShown = "git+https://example.invalid/fork/smallvec" + sourceCut
	)
	index := &advisoryIndex{crates: map[string][]advisoryMeta{
		"smallvec": {{id: "RUSTSEC-2019-0009"}, {id: "RUSTSEC-2018-0018", kind: "unsound"}},
		"retired":  {{id: "RUSTSEC-2099-0001", withdrawn: true}},
		"newkind":  {{id: "RUSTSEC-2099-0002", kind: "something-new"}, {id: "RUSTSEC-2099-0003"}},
		"unclear":  {{unclear: true}},
		"time":     {{id: "RUSTSEC-2020-0071"}},
	}}
	cases := []struct {
		name     string
		packages []lockPackage
		want     string
		// text must appear in the description of the first gap.
		text []string
	}{
		{name: "from crates.io: examined, nothing to add",
			packages: []lockPackage{{"smallvec", "0.6.9", cratesIO}, {"time", "0.1.43", cratesIO}}},
		{name: "passed over, but the database knows no package of that name",
			packages: []lockPackage{{"app", "0.1.0", ""}, {"helper", "1.0.0", git}, {"private", "2.0.0", mirror}}},
		{name: "passed over, and only a withdrawn advisory for the name",
			packages: []lockPackage{{"retired", "1.0.0", ""}}},

		{name: "a copy in the tree",
			packages: []lockPackage{{"smallvec", "0.6.9", ""}},
			want:     "sca.vuln gap.package-skipped smallvec 0.6.9 []",
			text:     []string{"출처 없이", "권고가 2개", "RUSTSEC-2019-0009, RUSTSEC-2018-0018", "확인되지 않았어요"}},
		{name: "a fork",
			packages: []lockPackage{{"smallvec", "0.6.9", git}},
			want:     "sca.vuln gap.package-skipped smallvec 0.6.9 []",
			text:     []string{"출처 " + gitShown + " 들어", "확인되지 않았어요"}},
		{name: "the sparse address of crates.io",
			packages: []lockPackage{{"smallvec", "0.6.9", "sparse+https://index.crates.io/"}},
			want:     "sca.vuln gap.package-skipped smallvec 0.6.9 []",
			text:     []string{"sparse+https://index.crates.io/", "확인되지 않았어요"}},
		{name: "several entries of one name make one gap",
			packages: []lockPackage{{"smallvec", "0.6.9", git}, {"smallvec", "1.0.0", ""}, {"smallvec", "0.6.9", ""}, {"time", "0.1.43", git}},
			want:     "sca.vuln gap.package-skipped smallvec 0.6.9, 1.0.0 []\nsca.vuln gap.package-skipped time 0.1.43 []",
			text:     []string{"출처 없이", "그리고 출처 " + gitShown + " 들어"}},
		{name: "one entry examined, another passed over",
			packages: []lockPackage{{"smallvec", "0.6.9", cratesIO}, {"smallvec", "1.0.0", git}},
			want:     "sca.vuln gap.package-skipped smallvec 1.0.0 []"},

		// A registry address in another spelling: cargo-audit may or may not have taken it for crates.io.
		{name: "another registry",
			packages: []lockPackage{{"smallvec", "0.6.9", mirror}},
			want:     "sca.vuln gap.package-skipped smallvec 0.6.9 []",
			text:     []string{mirror, "알 수 없어요", cratesIO}},
		{name: "crates.io in another spelling",
			packages: []lockPackage{{"smallvec", "0.6.9", odd}},
			want:     "sca.vuln gap.package-skipped smallvec 0.6.9 []",
			text:     []string{odd, "알 수 없어요"}},
		{name: "another spelling and a fork: at least one entry was certainly passed over",
			packages: []lockPackage{{"smallvec", "0.6.9", odd}, {"smallvec", "1.0.0", git}},
			want:     "sca.vuln gap.package-skipped smallvec 0.6.9, 1.0.0 []",
			text:     []string{"확인되지 않았어요", "출처 " + odd + ", " + gitShown + " 들어"}},

		// Advisories of a kind the pinned cargo-audit keeps to itself.
		{name: "an examined package with an advisory of an unknown kind",
			packages: []lockPackage{{"newkind", "1.0.0", cratesIO}, {"newkind", "2.0.0", cratesIO}, {"newkind", "3.0.0", git}},
			want:     "sca.vuln gap.package-skipped newkind 3.0.0 []\nsca.health gap.advisory-kind newkind 1.0.0, 2.0.0 []"},
		{name: "an examined package with an advisory nobody could read the kind of",
			packages: []lockPackage{{"unclear", "1.0.0", cratesIO}},
			want:     "sca.health gap.advisory-kind unclear 1.0.0 []",
			text:     []string{"번호를 읽지 못한 권고"}},
	}
	for _, c := range cases {
		got := packageGaps("svc/Cargo.lock", c.packages, index)
		if list := gapList(got); list != c.want {
			t.Errorf("%s:\n%s\nwant:\n%s", c.name, list, c.want)
			continue
		}
		for _, f := range got {
			if f.Kind != core.KindGap || f.Severity != core.SeverityHigh || f.Location.Path != "svc/Cargo.lock" || f.Title == "" || f.Remediation == "" {
				t.Errorf("%s: %+v", c.name, f)
			}
			f.Provider = ID
			if err := f.Normalize(); err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
		}
		for _, text := range c.text {
			if !strings.Contains(got[0].Description, text) {
				t.Errorf("%s: description %q lacks %q", c.name, got[0].Description, text)
			}
		}
	}
}

// The source of a package is the lock file's own text, and its address can carry a user and a password. What a
// finding says about a source is where the package comes from, and no more.
func TestShownSource(t *testing.T) {
	const secret = "not-a-real-credential"
	cases := []struct{ source, want string }{
		// What says where a package comes from is shown the way the lock file writes it.
		{"registry+https://example.invalid/mirror-index", "registry+https://example.invalid/mirror-index"},
		{"sparse+https://index.crates.io/", "sparse+https://index.crates.io/"},
		{"registry+https://GITHUB.com:443/rust-lang/./crates.io-index/", "registry+https://GITHUB.com:443/rust-lang/./crates.io-index/"},
		{"registry+https://example.invalid/a%2Eb", "registry+https://example.invalid/a%2Eb"},
		{"registry+http://my_registry.internal:8080/index", "registry+http://my_registry.internal:8080/index"},
		{"git+ssh://example.invalid/org/repo.git", "git+ssh://example.invalid/org/repo.git"},
		{"git+https://[2001:db8::1]:8443/org/repo", "git+https://[2001:db8::1]:8443/org/repo"},
		{"git+https://example.invalid", "git+https://example.invalid"},

		// What may carry a credential is left out, and the text says that something is.
		{"git+https://user:" + secret + "@example.invalid/org/repo", "git+https://example.invalid/org/repo" + sourceCut},
		{"git+https://" + secret + "@example.invalid/org/repo", "git+https://example.invalid/org/repo" + sourceCut},
		{"git+https://" + secret + ":@example.invalid/org/repo", "git+https://example.invalid/org/repo" + sourceCut},
		{"git+https://:" + secret + "@example.invalid/org/repo", "git+https://example.invalid/org/repo" + sourceCut},
		{"git+https://@example.invalid/org/repo", "git+https://example.invalid/org/repo" + sourceCut},
		{"git+https://example.invalid/org/repo?token=" + secret, "git+https://example.invalid/org/repo" + sourceCut},
		{"git+https://example.invalid/org/repo?rev=1#" + secret, "git+https://example.invalid/org/repo" + sourceCut},
		{"git+https://example.invalid/org/repo#" + secret, "git+https://example.invalid/org/repo" + sourceCut},
		{"git+https://example.invalid/org/repo?", "git+https://example.invalid/org/repo" + sourceCut},
		{"git+https://example.invalid/org/repo#", "git+https://example.invalid/org/repo" + sourceCut},
		{"git+ssh://git:" + secret + "@example.invalid/org/repo", "git+ssh://example.invalid/org/repo" + sourceCut},
		{"registry+https://user:" + secret + "@github.com/rust-lang/crates.io-index", "registry+https://github.com/rust-lang/crates.io-index" + sourceCut},
		// Everything before the last "@" of the authority is user and password, and none of it is shown.
		{"git+https://a:" + secret + "@b:c@example.invalid/x", "git+https://example.invalid/x" + sourceCut},

		// An address that cannot be taken apart with certainty is not shown.
		{"git+https://user:" + secret + "@exa mple.invalid/x", "git+" + sourceHidden},
		{"git+https://user:" + secret + "@example.invalid:port/x", "git+" + sourceHidden},
		{"git+https://example.invalid\t/" + secret, "git+" + sourceHidden},
		{"git+https://example.invalid/x\x1b[31m" + secret, "git+" + sourceHidden},
		{"git+https://exämple.invalid/x", "git+" + sourceHidden},
		{"git+https://example.invalid‮/x", "git+" + sourceHidden},
		{"git+https://[fe80::1%25" + secret + "]/x", "git+" + sourceHidden},
		{"git+https://exa%25mple.invalid/x", "git+" + sourceHidden},
		{"git+https://ex%C3%A4mple.invalid/x", "git+" + sourceHidden},
		{"git+https://example.invalid:123456/x", "git+" + sourceHidden},
		{"git+mailto:" + secret + "@example.invalid", "git+" + sourceHidden},
		{"git+file:///home/" + secret + "/repo", "git+" + sourceHidden},
		{"git+//" + secret + "@example.invalid/x", "git+" + sourceHidden},
		{"git+" + secret, "git+" + sourceHidden},
		{"git+ https://example.invalid/" + secret, "git+" + sourceHidden},
		{"git+", "git+" + sourceHidden},

		// Neither is a source whose kind is not a plain word.
		{secret, sourceHidden},
		{"", sourceHidden},
		{"+https://example.invalid/" + secret, sourceHidden},
		{"GIT+https://example.invalid/" + secret, sourceHidden},
		{"gіt+https://example.invalid/" + secret, sourceHidden},
		{"git " + secret + "+https://example.invalid/x", sourceHidden},
		{strings.Repeat("a", 17) + "+https://example.invalid/" + secret, sourceHidden},
	}
	for _, c := range cases {
		got := shownSource(c.source)
		if got != c.want {
			t.Errorf("shownSource(%q) = %q, want %q", c.source, got, c.want)
		}
		if strings.Contains(got, secret) {
			t.Errorf("shownSource(%q) = %q: shows the credential", c.source, got)
		}
	}

	// What is shown is bounded, and it is plain text whatever the source holds.
	long := shownSource("git+https://example.invalid/" + strings.Repeat("a", 5000) + "?token=" + secret)
	if want := "git+https://example.invalid/" + strings.Repeat("a", maxSourceShown-len("git+https://example.invalid/")-1) + "…" + sourceCut; long != want {
		t.Errorf("a long source is shown as %q", long)
	}
	for _, source := range []string{
		"git+https://example.invalid/‮\u0000\u001b[2Jä", "git+https://example.invalid/%00%1b%E2%80%AE",
		"git+https://example.invalid/a b", "registry+https://example.invalid/äö",
	} {
		shown := strings.TrimSuffix(strings.TrimSuffix(shownSource(source), sourceCut), sourceHidden)
		for _, r := range shown {
			if r < 0x21 || r > 0x7e {
				t.Errorf("shownSource(%q) = %q: not plain text", source, shown)
				break
			}
		}
	}
}

// TestPackageGapsKeepCredentialsOut: no part of a gap repeats what an address carries besides the place it
// points to — whichever of the two wordings the gap has, and however many sources a name has.
func TestPackageGapsKeepCredentialsOut(t *testing.T) {
	const (
		account = "some-account-name"
		secret  = "not-a-real-credential"
	)
	index := &advisoryIndex{crates: map[string][]advisoryMeta{"smallvec": {{id: "RUSTSEC-2019-0009"}}}}
	fork := "git+https://" + account + ":" + secret + "@example.invalid/fork/smallvec?token=" + secret + "#" + secret
	mirror := "registry+https://" + account + ":" + secret + "@example.invalid/index"
	cases := []struct {
		name     string
		packages []lockPackage
		shown    []string
	}{
		{"passed over", []lockPackage{{"smallvec", "0.6.9", fork}}, []string{"출처 git+https://example.invalid/fork/smallvec" + sourceCut}},
		{"perhaps passed over", []lockPackage{{"smallvec", "0.6.9", mirror}}, []string{"출처 registry+https://example.invalid/index" + sourceCut}},
		{"both", []lockPackage{{"smallvec", "0.6.9", mirror}, {"smallvec", "1.0.0", fork}, {"smallvec", "1.1.0", ""}},
			[]string{"출처 없이", "그리고 출처 registry+https://example.invalid/index" + sourceCut + ", git+https://example.invalid/fork/smallvec" + sourceCut}},
		// Two sources that differ only in what is left out are one place to the reader.
		{"the same place twice", []lockPackage{{"smallvec", "0.6.9", fork}, {"smallvec", "1.0.0", "git+https://other:" + secret + "@example.invalid/fork/smallvec#0123"}},
			[]string{"출처 git+https://example.invalid/fork/smallvec" + sourceCut + " 들어"}},
	}
	for _, c := range cases {
		got := packageGaps("Cargo.lock", c.packages, index)
		if len(got) != 1 {
			t.Errorf("%s: %d gaps, want 1", c.name, len(got))
			continue
		}
		f := got[0]
		for _, text := range c.shown {
			if !strings.Contains(f.Description, text) {
				t.Errorf("%s: description %q lacks %q", c.name, f.Description, text)
			}
		}
		if all := fmt.Sprintf("%+v", f); strings.Contains(all, secret) || strings.Contains(all, account) {
			t.Errorf("%s: the gap repeats a credential of the address: %s", c.name, all)
		}
	}

	// A name with more sources than a gap names: the first few, and how many more.
	for _, n := range []int{1, maxSources, maxSources + 1, maxSources + 3} {
		var packages []lockPackage
		for i := 0; i < n; i++ {
			packages = append(packages, lockPackage{"smallvec", fmt.Sprintf("1.0.%d", i), fmt.Sprintf("git+https://example.invalid/fork-%d/smallvec", i)})
		}
		got := packageGaps("Cargo.lock", packages, index)
		if len(got) != 1 {
			t.Fatalf("%d sources: %d gaps, want 1", n, len(got))
		}
		for i := 0; i < n; i++ {
			if listed := strings.Contains(got[0].Description, fmt.Sprintf("fork-%d/", i)); listed != (i < maxSources) {
				t.Errorf("%d sources: source %d listed in the gap: %v (description %q)", n, i, listed, got[0].Description)
			}
		}
		rest := fmt.Sprintf("fork-%d/smallvec 외 %d곳 들어", maxSources-1, n-maxSources)
		if counted := strings.Contains(got[0].Description, " 외 "); counted != (n > maxSources) || (counted && !strings.Contains(got[0].Description, rest)) {
			t.Errorf("%d sources: the gap does not count the sources it leaves out as %q: %q", n, rest, got[0].Description)
		}
	}
}

// More gaps than can be listed one by one end in an entry that counts the rest; none disappears.
func TestPackageGapsOverflow(t *testing.T) {
	index := &advisoryIndex{crates: map[string][]advisoryMeta{}}
	var packages []lockPackage
	for i := 0; i < maxListed+7; i++ {
		name := fmt.Sprintf("crate-%03d", i)
		index.crates[name] = []advisoryMeta{{id: "RUSTSEC-2099-0001"}, {id: "RUSTSEC-2099-0002", kind: "something-new"}}
		packages = append(packages, lockPackage{name, "1.0.0", ""}, lockPackage{name, "2.0.0", cratesIO})
	}
	got := packageGaps("Cargo.lock", packages, index)
	count := map[string]int{}
	seen := map[string]bool{}
	for _, f := range got {
		count[f.Check+" "+f.ID+" "+f.Anchor]++
		f.Provider = ID
		if err := f.Normalize(); err != nil {
			t.Fatal(err)
		}
		if seen[f.Fingerprint] {
			t.Errorf("two gaps share a fingerprint: %s %s %s", f.ID, f.Location.Package, f.Anchor)
		}
		seen[f.Fingerprint] = true
	}
	for key, want := range map[string]int{
		checks.SCAVuln.ID + " " + gapPackageSkipped + " ":           maxListed,
		checks.SCAVuln.ID + " " + gapPackageSkipped + " overflow":   1,
		checks.SCAHealth.ID + " " + gapAdvisoryKind + " ":           maxListed,
		checks.SCAHealth.ID + " " + gapAdvisoryKind + " overflow":   1,
		checks.SCAHealth.ID + " " + gapPackageSkipped + " overflow": 0,
	} {
		if count[key] != want {
			t.Errorf("%q: %d gaps, want %d", key, count[key], want)
		}
	}
	for _, f := range got {
		if f.Anchor == "overflow" && !strings.Contains(f.Title, "7개 더") {
			t.Errorf("overflow entry does not count the rest: %q", f.Title)
		}
	}
}

func TestNamed(t *testing.T) {
	ids := []string{"1", "2", "3", "4", "5", "6", "7", "8", "9", "10"}
	if got := named(ids[:8]); got != "1, 2, 3, 4, 5, 6, 7, 8" {
		t.Errorf("named(8 ids) = %q", got)
	}
	if got := named(ids); got != "1, 2, 3, 4, 5, 6, 7, 8 외 2개" {
		t.Errorf("named(10 ids) = %q", got)
	}
}

// The gaps about a whole lock file.
func TestLockGaps(t *testing.T) {
	for _, f := range []core.Finding{
		unreadableGap("a/Cargo.lock", fmt.Errorf("파일이 너무 커요")),
		unloadableGap("a/Cargo.lock", "parse error"),
		emptyGap("a/Cargo.lock"),
		unverifiedGap("a/Cargo.lock", "Cargo 가 쓰는 형식과 달라서"),
	} {
		if f.Check != checks.SCAVuln.ID || f.Kind != core.KindGap || f.Severity != core.SeverityHigh || f.Location.Path != "a/Cargo.lock" {
			t.Errorf("%s: %+v", f.ID, f)
		}
		if !strings.Contains(f.Title, "a/Cargo.lock") || f.Description == "" || f.Remediation == "" {
			t.Errorf("%s: title %q", f.ID, f.Title)
		}
		f.Provider = ID
		if err := f.Normalize(); err != nil {
			t.Errorf("%s: %v", f.ID, err)
		}
	}
}
