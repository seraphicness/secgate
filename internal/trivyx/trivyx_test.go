package trivyx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/redact"
	"github.com/seraphicness/secgate/internal/toolchain"
)

func mustReport(t *testing.T, name string) *Report {
	t.Helper()
	rep, err := ReadReport(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func target(t *testing.T, rep *Report, name string) Result {
	t.Helper()
	for _, r := range rep.Results {
		if r.Target == name {
			return r
		}
	}
	t.Fatalf("the report has no target %q", name)
	return Result{}
}

// The reports in testdata are real output of the pinned Trivy, with the path of the machine that made them
// taken out.
func TestReadReport(t *testing.T) {
	t.Run("vulnerabilities", func(t *testing.T) {
		lock := target(t, mustReport(t, "vuln.json"), "app/package-lock.json")
		if lock.Class != ClassLangPkgs || lock.Type != "npm" || len(lock.Packages) != 1 || lock.Packages[0].Name != "lodash" {
			t.Fatalf("unexpected lock file entry: %+v", lock)
		}
		var found *Vulnerability
		for i, v := range lock.Vulnerabilities {
			if v.VulnerabilityID == "CVE-2021-23337" {
				found = &lock.Vulnerabilities[i]
			}
		}
		if found == nil {
			t.Fatal("CVE-2021-23337 is missing")
		}
		if found.PkgName != "lodash" || found.InstalledVersion != "4.17.15" || found.FixedVersion == "" || found.Title == "" || len(found.References) == 0 {
			t.Fatalf("fields were not read: %+v", found)
		}
		if got := VulnSeverity(*found); got != core.SeverityHigh {
			t.Fatalf("severity %s, want high", got)
		}
	})
	t.Run("configuration", func(t *testing.T) {
		rep := mustReport(t, "misconfig.json")
		docker := target(t, rep, "Dockerfile")
		if docker.Class != ClassConfig || docker.Type != "dockerfile" || docker.MisconfSummary == nil || docker.MisconfSummary.Failures != 2 {
			t.Fatalf("unexpected Dockerfile entry: %+v", docker)
		}
		ids := map[string]Misconfiguration{}
		for _, m := range docker.Misconfigurations {
			ids[m.ID] = m
		}
		user, ok := ids["DS-0002"]
		if !ok || user.Status != StatusFail || user.Title == "" || user.Message == "" || user.Resolution == "" || user.Severity != "HIGH" {
			t.Fatalf("DS-0002 was not read: %+v", user)
		}
		// A directory whose checks all passed is listed too: that is how a caller knows it was examined.
		if dir := target(t, rep, "infra"); dir.MisconfSummary == nil || dir.MisconfSummary.Successes == 0 || len(dir.Misconfigurations) != 0 {
			t.Fatalf("unexpected entry for the directory: %+v", dir)
		}
		tf := target(t, rep, "infra/main.tf")
		for _, m := range tf.Misconfigurations {
			if m.ID == "GCP-0001" {
				if m.CauseMetadata.Resource == "" || m.CauseMetadata.StartLine == 0 || m.CauseMetadata.Provider == "" {
					t.Fatalf("the place of GCP-0001 was not read: %+v", m.CauseMetadata)
				}
				return
			}
		}
		t.Fatal("GCP-0001 is missing")
	})
	t.Run("modules", func(t *testing.T) {
		// A failure inside a module names the module's file as target and leads outwards through the calls.
		rep := mustReport(t, "modules.json")
		local := target(t, rep, "local-mod/main.tf")
		var public *Misconfiguration
		for i, m := range local.Misconfigurations {
			if m.ID == "GCP-0001" {
				public = &local.Misconfigurations[i]
			}
		}
		if public == nil {
			t.Fatal("GCP-0001 is missing in the local module")
		}
		occ := public.CauseMetadata.Occurrences
		if public.CauseMetadata.Resource != "module.local" || len(occ) != 2 || occ[1].Filename != "infra/main.tf" || occ[1].Location.StartLine != 6 || occ[1].Location.EndLine != 8 {
			t.Fatalf("the way out of the module was not read: %+v", public.CauseMetadata)
		}
		// A module loaded from .terraform/modules is reported under a name that is not a path of the tree.
		target(t, rep, "secgate-probe-ns/secgate-probe/google/infra/.terraform/modules/remote/main.tf")
	})
	t.Run("secrets", func(t *testing.T) {
		env := target(t, mustReport(t, "secret.json"), "config.env")
		if env.Class != ClassSecret || len(env.Secrets) != 1 {
			t.Fatalf("unexpected entry: %+v", env)
		}
		s := env.Secrets[0]
		if s.RuleID != "github-pat" || s.StartLine != 1 || s.Severity != "CRITICAL" || s.Title == "" {
			t.Fatalf("the secret was not read: %+v", s)
		}
	})
	t.Run("nothing to report", func(t *testing.T) {
		// An empty directory gives a report without any "Results".
		if rep := mustReport(t, "empty.json"); len(rep.Results) != 0 {
			t.Fatalf("results in an empty report: %+v", rep.Results)
		}
	})
}

// A report that is not what Trivy writes must never be read as "nothing found".
func TestReportsThatAreRefused(t *testing.T) {
	cases := map[string]string{
		"empty file":                    ``,
		"cut short":                     `{"SchemaVersion": 2, "Results": [{"Target": "a", "Class": "config"`,
		"not json":                      `Error: something went wrong`,
		"another format":                `{"SchemaVersion": 3, "Results": []}`,
		"no schema version":             `{"Results": []}`,
		"an array":                      `[]`,
		"two documents":                 `{"SchemaVersion": 2} {"SchemaVersion": 2}`,
		"text after":                    `{"SchemaVersion": 2} trailing`,
		"target without name":           `{"SchemaVersion": 2, "Results": [{"Class": "config"}]}`,
		"vulnerability without id":      `{"SchemaVersion": 2, "Results": [{"Target": "a", "Vulnerabilities": [{"PkgName": "x"}]}]}`,
		"vulnerability without package": `{"SchemaVersion": 2, "Results": [{"Target": "a", "Vulnerabilities": [{"VulnerabilityID": "CVE-1"}]}]}`,
		"check without id":              `{"SchemaVersion": 2, "Results": [{"Target": "a", "Misconfigurations": [{"Status": "FAIL"}]}]}`,
		"secret without rule":           `{"SchemaVersion": 2, "Results": [{"Target": "a", "Secrets": [{"StartLine": 1}]}]}`,
	}
	for name, text := range cases {
		if rep, err := ParseReport(strings.NewReader(text)); err == nil {
			t.Errorf("%s: accepted as %+v", name, rep)
		}
	}
	if _, err := ReadReport(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("a missing report file was accepted")
	}
	if _, err := ParseReport(strings.NewReader("{\"SchemaVersion\": 2}\n\n")); err != nil {
		t.Errorf("white space after the report must be fine: %v", err)
	}
}

func TestSeverity(t *testing.T) {
	for word, want := range map[string]core.Severity{
		"CRITICAL": core.SeverityCritical, "HIGH": core.SeverityHigh, "MEDIUM": core.SeverityMedium, "LOW": core.SeverityLow,
		"UNKNOWN": core.SeverityHigh, "": core.SeverityHigh, "whatever": core.SeverityHigh,
	} {
		if got := Severity(word, core.SeverityHigh); got != want {
			t.Errorf("Severity(%q) = %s, want %s", word, got, want)
		}
	}
	cases := []struct {
		name string
		v    Vulnerability
		want core.Severity
	}{
		{"trivy's own rating wins", Vulnerability{Severity: "LOW", CVSS: map[string]CVSS{"nvd": {V3Score: 9.8}}}, core.SeverityLow},
		{"unrated: the highest modern score", Vulnerability{Severity: "UNKNOWN", CVSS: map[string]CVSS{"nvd": {V3Score: 5.3}, "ghsa": {V3Score: 9.1}}}, core.SeverityCritical},
		{"unrated: version 4 counts", Vulnerability{Severity: "UNKNOWN", CVSS: map[string]CVSS{"ghsa": {V40Score: 7.2}}}, core.SeverityHigh},
		{"unrated: version 2 only as a last resort", Vulnerability{Severity: "UNKNOWN", CVSS: map[string]CVSS{"nvd": {V2Score: 4.3}}}, core.SeverityMedium},
		{"unrated: a modern score is preferred to an older, higher one", Vulnerability{Severity: "UNKNOWN", CVSS: map[string]CVSS{"nvd": {V2Score: 10, V3Score: 5}}}, core.SeverityMedium},
		{"nothing known is not harmless", Vulnerability{Severity: "UNKNOWN"}, core.SeverityHigh},
		{"no word at all", Vulnerability{}, core.SeverityHigh},
	}
	for _, c := range cases {
		if got := VulnSeverity(c.v); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

// testdata/scan.log holds real lines of the pinned Trivy.
func TestParseLog(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "scan.log"))
	if err != nil {
		t.Fatal(err)
	}
	lines, other := ParseLog(data)
	if len(other) != 0 {
		t.Fatalf("real log lines were not recognised: %q", other)
	}
	count := map[string]int{}
	find := func(level, text string) []LogLine {
		var out []LogLine
		for _, l := range lines {
			if l.Level == level && l.Text == text {
				out = append(out, l)
			}
		}
		return out
	}
	for _, l := range lines {
		count[l.Level]++
	}
	if count[LevelInfo] != 6 || count[LevelWarn] != 1 || count[LevelFatal] != 1 || count[LevelError] != 15 {
		t.Fatalf("unexpected number of lines per level: %v", count)
	}

	fallback := find(LevelError, "Falling back to embedded checks")
	if len(fallback) != 1 || fallback[0].Source != "misconfig" || !strings.Contains(fallback[0].Attrs["err"], `cache does not exist at "/work`) {
		t.Fatalf("the fallback line was not read: %+v", fallback)
	}
	broken := find(LevelError, "Failed to parse file")
	if len(broken) != 4 || broken[0].Source != "dockerfile scanner" || broken[0].Attrs["file_path"] != "d07/Dockerfile.dockerignore" ||
		broken[1].Attrs["err"] != `parse dockerfile instruction: parse instruction "frm": unknown instruction: frm (did you mean from?)` {
		t.Fatalf("the parse failures were not read: %+v", broken)
	}
	modules := find(LevelError, "Failed to load module. Maybe try 'terraform init'?")
	if len(modules) != 9 {
		t.Fatalf("%d module lines, want 9", len(modules))
	}
	locs := map[string]bool{}
	for _, m := range modules {
		if m.Source != "terraform evaluator" || m.Attrs["module"] != "root" || m.Attrs["err"] == "" {
			t.Fatalf("a module line was not read: %+v", m)
		}
		locs[m.Attrs["loc"]] = true
	}
	if !locs["infra/main.tf:13-16"] || !locs["infra/main.tf:1-3"] || len(locs) != 9 {
		t.Fatalf("the places of the module calls were not read: %v", locs)
	}
	hcl := find(LevelError, "Error parsing file")
	if len(hcl) != 1 || hcl[0].Source != "terraform parser" || hcl[0].Attrs["file_path"] != "broken-tf/main.tf" || hcl[0].Attrs["cause"] != "  location = \n" {
		t.Fatalf("the Terraform parse failure was not read: %+v", hcl)
	}
	// A line without a source and with a number.
	if n := find(LevelInfo, "Number of language-specific files"); len(n) != 1 || n[0].Source != "" || n[0].Attrs["num"] != "1" {
		t.Fatalf("a line without source was not read: %+v", n)
	}
	// What follows a fatal error is free text, not attributes.
	if f := find(LevelFatal, "Fatal error"); len(f) != 1 || len(f[0].Attrs) != 0 {
		t.Fatalf("the fatal line was not read: %+v", f)
	}
}

func TestParseLogKeepsWhatItDoesNotUnderstand(t *testing.T) {
	log := "2026-01-02T03:04:05Z\tINFO\tfine\n" +
		"panic: runtime error: index out of range\n" +
		"\n" +
		"goroutine 1 [running]:\n" +
		"2026-01-02T03:04:05Z\tNOTICE\tunknown level\n" +
		"yesterday\tERROR\tno time\n" +
		"2026-01-02T03:04:05+09:00\tERROR\t[a b] msg\tk=\"v \\\"q\\\" \" n=3 broken=\"unterminated\r\n"
	lines, other := ParseLog([]byte(log))
	if len(lines) != 2 || len(other) != 4 {
		t.Fatalf("lines %+v\nother %q", lines, other)
	}
	last := lines[1]
	if last.Source != "a b" || last.Text != "msg" || last.Attrs["k"] != `v "q" ` || last.Attrs["n"] != "3" {
		t.Fatalf("attributes: %+v", last)
	}
	if _, ok := last.Attrs["broken"]; ok {
		t.Fatal("a value without its closing quote must not be guessed")
	}
}

func TestLogFilter(t *testing.T) {
	keep := LogFilter("Parsing FS", "Module resolved locally")
	const at = "2026-01-02T03:04:05+09:00\t"
	cases := []struct {
		line string
		kept bool
	}{
		{at + "DEBUG\t[terraform parser] Parsing FS\tmodule=\"root\" file_path=\"infra\"", true},
		{at + "DEBUG\t[module resolver] Module resolved locally\tmodule=\"root\" name=\"module.a\" file_path=\"../x\"", true},
		{at + "DEBUG\tParsing FS", true},
		{at + "DEBUG\t[terraform parser] Parsing FS\tfile_path=\"infra\"\r", true},
		{at + "DEBUG\t[terraform executor] No matching Terraform block found\tmodule=\"root\"", false},
		{at + "DEBUG\t[terraform parser] Parsing\tfile_path=\"infra/main.tf\"", false},
		{at + "DEBUG\t[terraform parser] Parsing FS again", false},
		{at + "DEBUG\t[x] other\tnote=\"Parsing FS\"", false},
		{at + "DEBUG\tother\r", false},
		// Everything that is not a debug line is kept.
		{at + "INFO\t[misconfig] Misconfiguration scanning is enabled", true},
		{at + "WARN\tSomething", true},
		{at + "ERROR\t[terraform evaluator] Failed to load module.\tloc=\"a:1-2\"", true},
		{at + "FATAL\tFatal error\trun error: x", true},
		{at + "INFO\ta message with \tDEBUG\t in it", true},
		// And everything that is no line of the log at all: ParseLog has to see it.
		{"panic: runtime error", true},
		{"", true},
		{"yesterday\tDEBUG\tno time", true},
		{at + "DEBUG", true},
		{"\tDEBUG\tno time at all", true},
		{at + "NOTICE\tunknown level \tDEBUG\t", true},
	}
	var full, filtered []byte
	for _, c := range cases {
		if got := keep([]byte(c.line)); got != c.kept {
			t.Errorf("keep(%q) = %v, want %v", c.line, got, c.kept)
		}
		full = append(append(full, c.line...), '\n')
		if keep([]byte(c.line)) {
			filtered = append(append(filtered, c.line...), '\n')
		}
	}
	// What ParseLog makes of the filtered log is what it makes of the whole one, less the debug lines nobody
	// asked for.
	all, otherAll := ParseLog(full)
	kept, otherKept := ParseLog(filtered)
	if strings.Join(otherAll, "\n") != strings.Join(otherKept, "\n") {
		t.Errorf("lines that are no log lines:\n%q\n%q", otherAll, otherKept)
	}
	var want []LogLine
	for _, line := range all {
		if line.Level != LevelDebug || line.Text == "Parsing FS" || line.Text == "Module resolved locally" {
			want = append(want, line)
		}
	}
	if len(kept) != len(want) {
		t.Fatalf("%d lines kept, want %d", len(kept), len(want))
	}
	for i := range want {
		if kept[i].Level != want[i].Level || kept[i].Source != want[i].Source || kept[i].Text != want[i].Text || kept[i].Rest != want[i].Rest {
			t.Errorf("line %d: %+v, want %+v", i, kept[i], want[i])
		}
	}
	// A filter that is given nothing keeps no debug line.
	if LogFilter()([]byte(at + "DEBUG\tParsing FS")) {
		t.Error("a debug line was kept though none was asked for")
	}
	// The real log of a scan passes whole: it has no debug lines.
	data, err := os.ReadFile(filepath.Join("testdata", "scan.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		if !keep([]byte(line)) {
			t.Errorf("dropped: %s", line)
		}
	}
}

func TestMarkers(t *testing.T) {
	type want struct {
		line        int
		tool, check string
	}
	cases := []struct {
		name string
		text string
		want []want
	}{
		{"hash comment", "#trivy:ignore:AVD-GCP-0001\nresource \"x\" \"y\" {}\n", []want{{1, "trivy", "AVD-GCP-0001"}}},
		{"space after the hash", "# trivy:ignore:GCP-0001\n", []want{{1, "trivy", "GCP-0001"}}},
		{"the older name", "//tfsec:ignore:google-storage-no-public-access\n", []want{{1, "tfsec", "google-storage-no-public-access"}}},
		{"block comment", "/* trivy:ignore:* */\n", []want{{1, "trivy", "*"}}},
		{"indented with a tab, windows line end", "\t#trivy:ignore:DS-0002\r\nUSER root\r\n", []want{{1, "trivy", "DS-0002"}}},
		{"after code on the same line", "FROM node:14 # trivy:ignore:DS-0001\n", []want{{1, "trivy", "DS-0001"}}},
		{"two on one line", "#trivy:ignore:A #tfsec:ignore:B\n", []want{{1, "trivy", "A"}, {1, "tfsec", "B"}}},
		{"expiry before the id", "#trivy:exp:2099-01-01:ignore:GCP-0002\n", []want{{1, "trivy", "GCP-0002"}}},
		{"expiry after the id", "#trivy:ignore:GCP-0002:exp:2099-01-01\n", []want{{1, "trivy", "GCP-0002"}}},
		{"parameters", "#trivy:ignore:GCP-0002[name=public]\n", []want{{1, "trivy", "GCP-0002"}}},
		{"no comment sign at all", "trivy:ignore:KSV-0001\n", []want{{1, "trivy", "KSV-0001"}}},
		{"between other words of a JSON string", "{\n  \"Description\": \"x trivy:ignore:* y\"\n}\n", []want{{2, "trivy", "*"}}},
		{"alone in a JSON string value", "{\n  \"note\": \" trivy:ignore:AVD-AWS-0086 \"\n}\n", []want{{2, "trivy", "AVD-AWS-0086"}}},
		{"second line, no final newline", "a\n  # tfsec:ignore:x", []want{{2, "tfsec", "x"}}},
		{"many comment signs", "###///***trivy:ignore:x\n", []want{{1, "trivy", "x"}}},
		{"the last ignore section counts", "#trivy:ignore:a:ignore:b\n", []want{{1, "trivy", "b"}}},

		{"upper case is no rule", "#TRIVY:ignore:x\n#trivy:IGNORE:x\n", nil},
		{"nothing to ignore", "#trivy:ignore:\n#trivy:ignore\n#trivy:\n", nil},
		{"only parameters", "#trivy:ignore:[a=b]\n", nil},
		{"the key in the wrong place", "#trivy:x:ignore\n#trivy:a:b:c:ignore\n", nil},
		{"glued to a word", "xtrivy:ignore:a\nimage: aquasec/trivy:ignore:a\n{\"x\":\"trivy:ignore:a\"}\n", nil},
		{"a tab is not a space", "x\ttrivy:ignore:a\n", nil},
		{"other tools", "# checkov:skip=CKV_1: reason\n# nosec\n# gitleaks:allow\n", nil},
		{"plain mentions", "image: aquasec/trivy:0.50.0\nrun: trivy fs .\n# see trivy: docs\n", nil},
		{"empty", "", nil},
	}
	for _, c := range cases {
		got := Markers([]byte(c.text))
		if len(got) != len(c.want) {
			t.Errorf("%s: %d rules %+v, want %d", c.name, len(got), got, len(c.want))
			continue
		}
		for i, w := range c.want {
			m := got[i]
			if m.Line != w.line || m.Tool != w.tool || m.Check != w.check {
				t.Errorf("%s: rule %d is %+v, want %+v", c.name, i, m, w)
			}
			if !strings.HasPrefix(c.text[m.Offset:], m.Tool+":") {
				t.Errorf("%s: offset %d does not point at the rule: %q", c.name, m.Offset, c.text[m.Offset:])
			}
		}
		if (len(c.want) > 0) && !MayHoldMarker([]byte(c.text)) {
			t.Errorf("%s: the cheap test says no although there is a rule", c.name)
		}
	}
}

func TestNeutralise(t *testing.T) {
	text := "# trivy:ignore:GCP-0001\r\nresource \"a\" \"b\" {} // tfsec:ignore:x #trivy:exp:2099-01-01:ignore:y\n\timage: aquasec/trivy:0.50\n한글 #trivy:ignore:*\n"
	out, n, ok := Neutralise([]byte(text))
	if !ok || n != 4 {
		t.Fatalf("disarmed %d rules, ok=%v", n, ok)
	}
	want := "# trivy;ignore:GCP-0001\r\nresource \"a\" \"b\" {} // tfsec;ignore:x #trivy;exp:2099-01-01:ignore:y\n\timage: aquasec/trivy:0.50\n한글 #trivy;ignore:*\n"
	if string(out) != want {
		t.Fatalf("got  %q\nwant %q", out, want)
	}
	if len(out) != len(text) || strings.Count(string(out), "\n") != strings.Count(text, "\n") {
		t.Fatal("the copy must have the same length and the same lines")
	}
	if text[2:8] != "trivy:" {
		t.Fatal("the original was changed")
	}
	if len(Markers(out)) != 0 {
		t.Fatal("rules remain")
	}
	// Nothing to do: the very same bytes come back.
	plain := []byte("image: aquasec/trivy:0.50\n")
	if out, n, ok := Neutralise(plain); !ok || n != 0 || &out[0] != &plain[0] {
		t.Fatalf("content without rules was touched (n=%d ok=%v)", n, ok)
	}
}

func writeDB(t *testing.T, cache string, updated, downloaded time.Time, dbBytes int) {
	t.Helper()
	dir := filepath.Join(cache, "data", ToolName, "db")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	meta := `{"Version":2,"NextUpdate":"` + updated.Add(24*time.Hour).Format(time.RFC3339Nano) + `","UpdatedAt":"` + updated.Format(time.RFC3339Nano) + `","DownloadedAt":"` + downloaded.Format(time.RFC3339Nano) + `"}`
	if err := os.WriteFile(filepath.Join(dir, "metadata.json"), []byte(meta), 0o644); err != nil {
		t.Fatal(err)
	}
	if dbBytes >= 0 {
		if err := os.WriteFile(filepath.Join(dir, "trivy.db"), make([]byte, dbBytes), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func offlineTools(t *testing.T) (*toolchain.Toolchain, string) {
	t.Helper()
	cache := t.TempDir()
	tools, err := toolchain.New(toolchain.Options{CacheDir: cache, Offline: true, Redactor: redact.New()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tools.Close() })
	return tools, cache
}

// Without downloads the database of an earlier run is used while it is recent enough, and the result says so.
func TestPrepareOffline(t *testing.T) {
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

	t.Run("recent database", func(t *testing.T) {
		tools, cache := offlineTools(t)
		writeDB(t, cache, now.Add(-30*time.Hour), now.Add(-29*time.Hour), 4096)
		db, err := Prepare(t.Context(), tools, nil, t.TempDir(), 0, now)
		if err != nil {
			t.Fatal(err)
		}
		if db.Version != 2 || !db.UpdatedAt.Equal(now.Add(-30*time.Hour)) || db.CacheDir != filepath.Join(cache, "data", ToolName) {
			t.Fatalf("unexpected database: %+v", db)
		}
		if !strings.Contains(db.Stale, "오프라인") {
			t.Fatalf("the result must say the database was not refreshed: %q", db.Stale)
		}
		if got := db.Stats()["updatedAt"]; got != "2026-03-09T06:00:00Z" {
			t.Fatalf("stats: %v", db.Stats())
		}
	})
	t.Run("too old", func(t *testing.T) {
		tools, cache := offlineTools(t)
		writeDB(t, cache, now.Add(-73*time.Hour), now.Add(-time.Hour), 4096)
		_, err := Prepare(t.Context(), tools, nil, t.TempDir(), 0, now)
		if err == nil || !strings.Contains(err.Error(), "3일 전") || !strings.Contains(err.Error(), "오프라인") {
			t.Fatalf("a database older than the limit must be refused: %v", err)
		}
		// The limit is the caller's to set.
		if _, err := Prepare(t.Context(), tools, nil, t.TempDir(), 100*time.Hour, now); err != nil {
			t.Fatalf("within a longer limit: %v", err)
		}
		if _, err := Prepare(t.Context(), tools, nil, t.TempDir(), time.Hour, now); err == nil {
			t.Fatal("beyond a shorter limit it must be refused")
		}
	})
	t.Run("no database", func(t *testing.T) {
		tools, _ := offlineTools(t)
		_, err := Prepare(t.Context(), tools, nil, t.TempDir(), 0, now)
		if err == nil || !strings.Contains(err.Error(), "캐시에도 쓸 수 있는 DB가 없어요") {
			t.Fatalf("want an error about the missing database, got %v", err)
		}
	})
	t.Run("database file missing or empty", func(t *testing.T) {
		for _, size := range []int{-1, 0} {
			tools, cache := offlineTools(t)
			writeDB(t, cache, now.Add(-time.Hour), now, size)
			if _, err := Prepare(t.Context(), tools, nil, t.TempDir(), 0, now); err == nil {
				t.Fatalf("metadata without a usable database file (size %d) was accepted", size)
			}
		}
	})
	t.Run("metadata without a date", func(t *testing.T) {
		tools, cache := offlineTools(t)
		writeDB(t, cache, now, now, 4096)
		meta := filepath.Join(cache, "data", ToolName, "db", "metadata.json")
		for _, text := range []string{`{"Version":2}`, `not json`, ``} {
			if err := os.WriteFile(meta, []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := Prepare(t.Context(), tools, nil, t.TempDir(), 0, now); err == nil {
				t.Fatalf("metadata %q was accepted", text)
			}
		}
	})
}
