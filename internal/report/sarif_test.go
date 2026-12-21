package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/policy"
)

// The tests read a SARIF file the way a consumer does that knows nothing of this package's structures: as
// plain JSON.

type object = map[string]any

func at(t testing.TB, v any, path ...any) any {
	t.Helper()
	for _, step := range path {
		switch key := step.(type) {
		case string:
			o, ok := v.(object)
			if !ok {
				t.Fatalf("at %v: %q is asked of something that is not an object (%T)", path, key, v)
			}
			v = o[key]
		case int:
			a, ok := v.([]any)
			if !ok || key >= len(a) {
				t.Fatalf("at %v: element %d is asked of %T", path, key, v)
			}
			v = a[key]
		}
	}
	return v
}

func text(t testing.TB, v any, path ...any) string {
	t.Helper()
	s, ok := at(t, v, path...).(string)
	if !ok {
		t.Fatalf("at %v: not a string: %v", path, at(t, v, path...))
	}
	return s
}

func list(t testing.TB, v any, path ...any) []any {
	t.Helper()
	a, ok := at(t, v, path...).([]any)
	if !ok {
		t.Fatalf("at %v: not an array: %v", path, at(t, v, path...))
	}
	return a
}

func whole(t testing.TB, v any, path ...any) int {
	t.Helper()
	n, ok := at(t, v, path...).(json.Number)
	if !ok {
		t.Fatalf("at %v: not a number: %v", path, at(t, v, path...))
	}
	i, err := strconv.Atoi(n.String())
	if err != nil {
		t.Fatalf("at %v: not a whole number: %v", path, n)
	}
	return i
}

func decodeSARIF(t testing.TB, data []byte) object {
	t.Helper()
	if !utf8.Valid(data) || !json.Valid(data) {
		t.Fatalf("the file is not valid JSON in UTF-8")
	}
	if !bytes.HasSuffix(data, []byte("}\n")) || bytes.Count(data, []byte("\n")) != 1 {
		t.Fatalf("the file is not one line of JSON with a line end")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var doc object
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return doc
}

// sarifKeys are the names of all properties the renderer writes. A name that is not among them would be text
// of somebody else in the place of a property name.
var sarifKeys = map[string]bool{
	"$schema": true, "version": true, "runs": true, "tool": true, "driver": true, "name": true, "fullName": true, "rules": true,
	"id": true, "shortDescription": true, "fullDescription": true, "help": true, "text": true, "markdown": true,
	"properties": true, "tags": true, "security-severity": true, "automationDetails": true, "invocations": true,
	"executionSuccessful": true, "toolExecutionNotifications": true, "level": true, "message": true, "results": true,
	"ruleId": true, "ruleIndex": true, "locations": true, "physicalLocation": true, "artifactLocation": true, "uri": true,
	"uriBaseId": true, "region": true, "startLine": true, "endLine": true, "partialFingerprints": true,
	"primaryLocationLineHash": true, "secgateFingerprint/v1": true, "suppressions": true, "kind": true, "status": true,
	"justification": true, "secgate/outcome": true, "secgate/severity": true, "secgate/check": true, "secgate/kind": true,
	"secgate/anchored": true,
}

var (
	sarifURIForm = regexp.MustCompile(`^([A-Za-z0-9._~-]|%[0-9A-F]{2})+(/([A-Za-z0-9._~-]|%[0-9A-F]{2})+)*$`)
	scoreForm    = regexp.MustCompile(`^[0-9]\.[0-9]$`)
	slugForm     = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
)

// checkSARIF holds the files of one rendering to the SARIF 2.1.0 specification where this package uses it
// and to what GitHub code scanning asks of an upload ("SARIF support for code scanning"). It is the
// structural validation of the package; TestSARIFAgainstTheSchema adds the official schema when a
// validator is at hand.
func checkSARIF(t testing.TB, files []SARIFFile, report SARIFReport, opt SARIFOptions) {
	t.Helper()
	limit, perRun := opt.MaxUploadBytes, opt.MaxResultsPerRun
	if limit == 0 {
		limit = MaxSARIFUploadBytes
	}
	if perRun == 0 {
		perRun = sarifShownResults
	}
	identities := map[string]bool{}
	runs, results := 0, 0
	for i, f := range files {
		if want := fmt.Sprintf("secgate-%03d.sarif", i+1); f.Name != want {
			t.Errorf("file %d is named %q, want %q", i+1, f.Name, want)
		}
		if size := uploadSize(f.Data); size > limit {
			t.Errorf("%s weighs %d bytes when uploaded, the limit is %d", f.Name, size, limit)
		}
		doc := decodeSARIF(t, f.Data)
		if text(t, doc, "$schema") != "https://json.schemastore.org/sarif-2.1.0.json" || text(t, doc, "version") != "2.1.0" {
			t.Errorf("%s: schema or version", f.Name)
		}
		checkStrings(t, f.Name, doc, "")
		fileRuns := list(t, doc, "runs")
		if len(fileRuns) < 1 || len(fileRuns) > 20 || len(fileRuns) != f.Runs {
			t.Errorf("%s holds %d runs (the file says %d); GitHub takes 1 to 20", f.Name, len(fileRuns), f.Runs)
		}
		fileResults := 0
		for _, run := range fileRuns {
			name, category := text(t, run, "tool", "driver", "name"), text(t, run, "automationDetails", "id")
			if identities[name+"\x00"+category] {
				t.Errorf("two runs for tool %q and category %q", name, category)
			}
			identities[name+"\x00"+category] = true
			n := checkRun(t, f.Name, run)
			if n > perRun {
				t.Errorf("%s: a run of %d results, the limit is %d", f.Name, n, perRun)
			}
			fileResults += n
		}
		if fileResults != f.Results {
			t.Errorf("%s holds %d results, the file says %d", f.Name, fileResults, f.Results)
		}
		runs, results = runs+f.Runs, results+f.Results
	}
	if runs != report.Runs || results != report.Results {
		t.Errorf("the files hold %d runs and %d results, the report says %d and %d", runs, results, report.Runs, report.Results)
	}
	for _, row := range report.Lines() {
		if !visible(row) || strings.Contains(row, "##[") || strings.HasPrefix(row, "::") {
			t.Errorf("a line of the report is not plain visible text: %q", clip(row))
		}
	}
	if len(report.Lines()) != len(report.Left) {
		t.Errorf("%d lines for %d things left out", len(report.Lines()), len(report.Left))
	}
}

// checkStrings walks a document: every property name is one the renderer writes, and every string is
// visible text on one line that cannot be read as a link. The help of a rule has several lines; its Markdown
// is held to what a summary is held to.
func checkStrings(t testing.TB, file string, v any, path string) {
	t.Helper()
	switch x := v.(type) {
	case object:
		for key, value := range x {
			if !sarifKeys[key] {
				t.Errorf("%s: a property named %q at %s", file, clip(key), path)
			}
			checkStrings(t, file, value, path+"."+key)
		}
	case []any:
		for _, value := range x {
			checkStrings(t, file, value, path+"[]")
		}
	case string:
		switch {
		case strings.HasSuffix(path, ".help.markdown"):
			checkMarkdown(t, []byte(x))
		case strings.HasSuffix(path, ".help.text"):
			for _, row := range strings.Split(x, "\n") {
				if !visible(row) || row == "" || strings.Contains(row, "](") {
					t.Errorf("%s: a line of the help is not visible text: %q", file, clip(row))
				}
			}
		default:
			if !visible(x) || strings.Contains(x, "](") || strings.Contains(x, "##[") {
				t.Errorf("%s: %s is not visible one-line text, or can be read as a link: %q", file, path, clip(x))
			}
		}
		if strings.HasSuffix(path, ".message.text") {
			if rest := strings.NewReplacer("{{", "", "}}", "").Replace(x); strings.ContainsAny(rest, "{}") || x == "" {
				t.Errorf("%s: a message is empty or holds a brace that could be read as a placeholder: %q", file, clip(x))
			}
		}
	}
}

// checkRun checks one run and returns how many results it holds.
func checkRun(t testing.TB, file string, run any) int {
	t.Helper()
	name, category := text(t, run, "tool", "driver", "name"), text(t, run, "automationDetails", "id")
	if !strings.HasPrefix(name, "secgate-") || !slugForm.MatchString(name) {
		t.Errorf("%s: tool name %q", file, name)
	}
	parts := strings.Split(category, "/")
	if len(parts) < 4 || len(parts) > 5 || parts[0] != "secgate" || parts[len(parts)-1] != "" || parts[1] != strings.TrimPrefix(name, "secgate-") {
		t.Errorf("%s: category %q of tool %q", file, category, name)
	}
	for _, part := range parts[1 : len(parts)-1] {
		if !slugForm.MatchString(part) {
			t.Errorf("%s: category %q has a part that is not a slug", file, category)
		}
	}
	invocations := list(t, run, "invocations")
	if len(invocations) != 1 || at(t, invocations[0], "executionSuccessful") != true {
		t.Errorf("%s: invocations of %s: %v", file, name, invocations)
	}
	if notes, ok := at(t, invocations[0], "toolExecutionNotifications").([]any); ok {
		for _, note := range notes {
			if level := text(t, note, "level"); level != "note" && level != "warning" && level != "error" {
				t.Errorf("%s: level %q of a notification", file, level)
			}
		}
	}

	rules := list(t, run, "tool", "driver", "rules")
	seen := map[string]bool{}
	for i, rule := range rules {
		id := text(t, rule, "id")
		if id == "" || seen[id] {
			t.Errorf("%s: rule %d has no id or an id that was used before: %q", file, i, clip(id))
		}
		seen[id] = true
		if i > 0 && text(t, rules[i-1], "id") >= id {
			t.Errorf("%s: the rules are not in the order of their ids", file)
		}
		for _, property := range []string{"shortDescription", "fullDescription"} {
			if s := text(t, rule, property, "text"); s == "" || utf8.RuneCountInString(s) > 1024 {
				t.Errorf("%s: %s of rule %q is empty or longer than the 1024 characters GitHub shows", file, property, clip(id))
			}
		}
		if text(t, rule, "help", "text") == "" || text(t, rule, "help", "markdown") == "" {
			t.Errorf("%s: rule %q has no help", file, clip(id))
		}
		tags := list(t, rule, "properties", "tags")
		if len(tags) < 1 || len(tags) > 10 || tags[0] != "security" {
			t.Errorf("%s: tags of rule %q: %v", file, clip(id), tags)
		}
		unique := map[any]bool{}
		for _, tag := range tags {
			if unique[tag] || tag == "" {
				t.Errorf("%s: an empty or repeated tag %q", file, tag)
			}
			unique[tag] = true
		}
		if score, ok := at(t, rule, "properties", "security-severity").(string); ok {
			if n, err := strconv.ParseFloat(score, 64); err != nil || !scoreForm.MatchString(score) || n < 0.1 || n > 10 {
				t.Errorf("%s: security-severity %q", file, score)
			}
		}
	}

	results := list(t, run, "results")
	used := map[string]bool{}
	for i, res := range results {
		id := text(t, res, "ruleId")
		index := whole(t, res, "ruleIndex")
		if index < 0 || index >= len(rules) || text(t, rules[index], "id") != id {
			t.Fatalf("%s: result %d names rule %q, ruleIndex %d is another rule", file, i, clip(id), index)
		}
		used[id] = true
		if level := text(t, res, "level"); level != "error" && level != "warning" && level != "note" {
			t.Errorf("%s: level %q", file, level)
		}
		if text(t, res, "message", "text") == "" {
			t.Errorf("%s: result %d has no message", file, i)
		}
		locations := list(t, res, "locations")
		if len(locations) != 1 {
			t.Fatalf("%s: result %d has %d locations; GitHub shows a result only with one", file, i, len(locations))
		}
		uri := text(t, locations[0], "physicalLocation", "artifactLocation", "uri")
		decoded, err := url.PathUnescape(uri)
		path, ok := repoPath(decoded)
		if err != nil || !ok || !sarifURIForm.MatchString(uri) || string(artifactURI(path)) != uri {
			t.Errorf("%s: %q is not the relative URI of a file in the repository", file, clip(uri))
		}
		if text(t, locations[0], "physicalLocation", "artifactLocation", "uriBaseId") != "%SRCROOT%" {
			t.Errorf("%s: uriBaseId", file)
		}
		start := whole(t, locations[0], "physicalLocation", "region", "startLine")
		if start < 1 {
			t.Errorf("%s: startLine %d", file, start)
		}
		if at(t, locations[0], "physicalLocation", "region", "endLine") != nil {
			if end := whole(t, locations[0], "physicalLocation", "region", "endLine"); end < start {
				t.Errorf("%s: endLine %d before startLine %d", file, end, start)
			}
		}
		if prints, ok := at(t, res, "partialFingerprints").(object); ok {
			for key, value := range prints {
				if value == "" || value != prints["secgateFingerprint/v1"] {
					t.Errorf("%s: partial fingerprint %s is %q", file, key, value)
				}
			}
		}
		// "either all null or all non-null" within a run (§3.27.23): the property is always written.
		suppressions, ok := at(t, res, "suppressions").([]any)
		if !ok {
			t.Fatalf("%s: result %d has no suppressions property", file, i)
		}
		outcome := text(t, res, "properties", "secgate/outcome")
		if excepted := outcome == "ignored" || outcome == "baselined"; excepted != (len(suppressions) == 1) {
			t.Errorf("%s: outcome %q with %d suppressions", file, outcome, len(suppressions))
		}
		for _, s := range suppressions {
			if text(t, s, "kind") != "external" || text(t, s, "status") != "accepted" || text(t, s, "justification") == "" {
				t.Errorf("%s: suppression %v", file, s)
			}
		}
	}
	if len(used) != len(rules) {
		t.Errorf("%s: %d rules for %d ids among the results", file, len(rules), len(used))
	}
	return len(results)
}

func renderSARIF(t testing.TB, in Input, opt SARIFOptions) ([]SARIFFile, SARIFReport) {
	t.Helper()
	files, report, err := SARIF(in, opt)
	if err != nil {
		t.Fatalf("SARIF: %v", err)
	}
	checkSARIF(t, files, report, opt)
	return files, report
}

// allRuns returns the runs of all files by the name of their tool.
func allRuns(t testing.TB, files []SARIFFile) map[string]any {
	t.Helper()
	runs := map[string]any{}
	for _, f := range files {
		for _, run := range list(t, decodeSARIF(t, f.Data), "runs") {
			runs[text(t, run, "tool", "driver", "name")+" "+text(t, run, "automationDetails", "id")] = run
		}
	}
	return runs
}

func TestSARIFOfTheSample(t *testing.T) {
	in := sample(t)
	files, report := renderSARIF(t, in, SARIFOptions{})
	if len(files) != 1 || report.Runs != 5 || report.Results != 6 {
		t.Fatalf("%d files, report %+v", len(files), report)
	}
	want := []SARIFLeft{
		{Kind: LeftIncomplete, Provider: "osv"},
		{Kind: LeftNoLocation, Provider: "trivy-image", Target: "registry.example/app:1.0", Findings: 1},
	}
	if fmt.Sprint(report.Left) != fmt.Sprint(want) {
		t.Errorf("left out: %+v, want %+v", report.Left, want)
	}
	if lines := report.Lines(); len(lines) != 2 ||
		lines[0] != "제공자 osv: 검사가 끝까지 되지 않아서 SARIF 에 넣지 않았어요 (문제 0건). 끝나지 않은 실행을 올리면 GitHub 가 이번에 못 본 알림을 고쳐진 것으로 닫아요." ||
		lines[1] != "제공자 trivy-image (대상 registry.example/app:1.0): 저장소의 파일에 있지 않은 문제 1건은 SARIF 에 넣지 않았어요. GitHub 는 파일 위치가 없는 결과를 보여 주지 않아요." {
		t.Errorf("lines of the report: %q", lines)
	}
	runs := allRuns(t, files)
	for _, identity := range []string{
		"secgate-gitleaks secgate/gitleaks/source/", "secgate-semgrep secgate/semgrep/source/", "secgate-trivy secgate/trivy/source/", "secgate-zap secgate/zap/runtime/",
	} {
		if runs[identity] == nil {
			t.Errorf("no run %q among %d", identity, len(runs))
		}
	}
	if runs["secgate-osv secgate/osv/source/"] != nil {
		t.Error("the run that ended in an error was written; GitHub would close the alerts it did not get to")
	}
	if run := runs["secgate-zap secgate/zap/runtime/"]; run != nil {
		// Nothing to examine: an empty run, which closes what earlier runs reported.
		if len(list(t, run, "results")) != 0 || len(list(t, run, "tool", "driver", "rules")) != 0 {
			t.Error("the run of a provider that had nothing to examine is not empty")
		}
		if got := text(t, run, "invocations", 0, "toolExecutionNotifications", 0, "message", "text"); got != "검사할 대상이 없어서 실행되지 않았어요: 설정에 실행 대상이 없어요." {
			t.Errorf("notification of the idle run: %q", got)
		}
	}

	trivy := runs["secgate-trivy secgate/trivy/source/"]
	if text(t, trivy, "tool", "driver", "version") != "0.58.1" || text(t, trivy, "tool", "driver", "fullName") != "secgate-trivy (trivy)" {
		t.Errorf("tool of the trivy run: %v", at(t, trivy, "tool", "driver", "version"))
	}
	byID := map[string]any{}
	var order []string
	for _, res := range list(t, trivy, "results") {
		byID[text(t, res, "ruleId")] = res
		order = append(order, text(t, res, "ruleId"))
	}
	// What blocks first (most severe first), then the warning, what is recorded, and what an exception covers.
	if got := strings.Join(order, " "); got != "CVE-2024-0001 lockfile.unreadable CVE-2024-0002 CVE-2024-0004 CVE-2024-0003" {
		t.Errorf("order of the results: %s", got)
	}
	fingerprints := map[string]string{}
	for _, fd := range in.Decision.Findings {
		fingerprints[fd.Finding.ID] = fd.Finding.Fingerprint
	}
	cases := []struct {
		id, level, uri    string
		startLine         int
		outcome, severity string
	}{
		{"CVE-2024-0001", "error", "web/package-lock.json", 12, "block", "high"},
		{"lockfile.unreadable", "error", "api/Cargo.lock", 1, "block", "high"},
		{"CVE-2024-0002", "warning", "web/package-lock.json", 40, "warn", "medium"},
		{"CVE-2024-0004", "note", "web/package-lock.json", 77, "record", "low"},
		{"CVE-2024-0003", "error", "web/package-lock.json", 90, "ignored", "high"},
	}
	for _, c := range cases {
		res := byID[c.id]
		if res == nil {
			t.Errorf("no result for %s", c.id)
			continue
		}
		if text(t, res, "level") != c.level || text(t, res, "locations", 0, "physicalLocation", "artifactLocation", "uri") != c.uri ||
			whole(t, res, "locations", 0, "physicalLocation", "region", "startLine") != c.startLine ||
			text(t, res, "properties", "secgate/outcome") != c.outcome || text(t, res, "properties", "secgate/severity") != c.severity {
			t.Errorf("result %s: %v", c.id, res)
		}
		for _, key := range []string{"primaryLocationLineHash", "secgateFingerprint/v1"} {
			if got := text(t, res, "partialFingerprints", key); got != fingerprints[c.id] || got == "" {
				t.Errorf("result %s: partial fingerprint %s is %q, the finding's fingerprint is %q", c.id, key, got, fingerprints[c.id])
			}
		}
	}
	if res := byID["CVE-2024-0003"]; res != nil {
		if got := text(t, res, "suppressions", 0, "justification"); got != "예외 규칙 policy.ignore[0] (만료일 2027-03-01): 서버에서 쓰지 않는 경로예요. 다음 배포 때 올려요." {
			t.Errorf("justification of the exception: %q", got)
		}
	}
	if res := byID["CVE-2024-0001"]; res != nil {
		got := text(t, res, "message", "text")
		for _, part := range []string{"lodash: 프로토타입 오염 — 위치: lodash@4.17.20 — web/package-lock.json — 판정: ", " — 조치: lodash 를 4.17.21 이상으로 올려 주세요."} {
			if !strings.Contains(got, part) {
				t.Errorf("the message %q does not hold %q", got, part)
			}
		}
		if at(t, res, "locations", 0, "physicalLocation", "region", "endLine") != nil {
			t.Error("an end line is written for a finding that has none")
		}
	}
	secret := list(t, runs["secgate-gitleaks secgate/gitleaks/source/"], "results")[0]
	if whole(t, secret, "locations", 0, "physicalLocation", "region", "endLine") != 4 {
		t.Error("the end line of a finding is not written")
	}
	rule := list(t, trivy, "tool", "driver", "rules")[0]
	if text(t, rule, "id") != "CVE-2024-0001" || text(t, rule, "shortDescription", "text") != "CVE-2024-0001: lodash: 프로토타입 오염" ||
		text(t, rule, "properties", "security-severity") != "8.0" ||
		fmt.Sprint(list(t, rule, "properties", "tags")) != "[security vuln sca.vuln external/cwe/cwe-1321]" ||
		text(t, rule, "help", "text") != "조치: lodash 를 4.17.21 이상으로 올려 주세요.\n다른 이름: GHSA-aaaa-bbbb-cccc\n참고: https://advisories.example/CVE-2024-0001" ||
		text(t, rule, "help", "markdown") != "조치: `lodash 를 4.17.21 이상으로 올려 주세요.`\n\n다른 이름: `GHSA-aaaa-bbbb-cccc`\n\n참고 (주소는 글자로만 적어요): `https://advisories.example/CVE-2024-0001`" {
		t.Errorf("rule of the first finding: %v", rule)
	}

	// With a file to attach them to, findings without a file of their own are in.
	files, report = renderSARIF(t, in, SARIFOptions{AnchorPath: ".github/workflows/security.yml"})
	if report.Results != 7 || len(report.Left) != 1 {
		t.Fatalf("with an anchor: %+v", report)
	}
	image := allRuns(t, files)["secgate-trivy-image secgate/trivy-image/artifact/registry-example-app-1-0-d2267b36/"]
	if image == nil {
		t.Fatalf("no run for the image among %v", len(allRuns(t, files)))
	}
	res := list(t, image, "results")[0]
	if text(t, res, "locations", 0, "physicalLocation", "artifactLocation", "uri") != ".github/workflows/security.yml" ||
		whole(t, res, "locations", 0, "physicalLocation", "region", "startLine") != 1 || at(t, res, "properties", "secgate/anchored") != true ||
		!strings.Contains(text(t, res, "message", "text"), "위치: openssl@3.0.1 — registry.example/app:1.0") {
		t.Errorf("the anchored result: %v", res)
	}
	// The control: a finding in a file of its own is not marked as anchored.
	if at(t, list(t, allRuns(t, files)["secgate-trivy secgate/trivy/source/"], "results")[0], "properties", "secgate/anchored") != nil {
		t.Error("a finding with a file of its own is marked as anchored")
	}

	// Without the line hash the fingerprint is under secgate's own name only.
	files, _ = renderSARIF(t, in, SARIFOptions{NoLineHash: true})
	prints := at(t, list(t, allRuns(t, files)["secgate-trivy secgate/trivy/source/"], "results")[0], "partialFingerprints").(object)
	if len(prints) != 1 || prints["secgateFingerprint/v1"] != fingerprints["CVE-2024-0001"] {
		t.Errorf("with NoLineHash: %v", prints)
	}
}

func TestSARIFLevels(t *testing.T) {
	cases := []struct {
		outcome policy.Outcome
		levels  [6]string // critical, high, medium, low, info, a severity nobody knows
	}{
		{policy.OutcomeBlock, [6]string{"error", "error", "error", "error", "error", "error"}},
		{policy.OutcomeWarn, [6]string{"warning", "warning", "warning", "warning", "warning", "warning"}},
		{policy.OutcomeRecord, [6]string{"note", "note", "note", "note", "note", "note"}},
		{policy.OutcomeIgnored, [6]string{"error", "error", "warning", "note", "note", "error"}},
		{policy.OutcomeBaselined, [6]string{"error", "error", "warning", "note", "note", "error"}},
		{"defer", [6]string{"error", "error", "error", "error", "error", "error"}},
		{"", [6]string{"error", "error", "error", "error", "error", "error"}},
	}
	severities := append(append([]core.Severity(nil), core.Severities...), "urgent")
	for _, c := range cases {
		for i, s := range severities {
			if got := sarifLevel(c.outcome, s); got != c.levels[i] {
				t.Errorf("sarifLevel(%q, %q) = %q, want %q", c.outcome, s, got, c.levels[i])
			}
		}
	}
}

// The scores lie inside the bands GitHub's documentation gives for the four severities it shows.
func TestSecuritySeverity(t *testing.T) {
	bands := map[core.Severity][2]float64{
		core.SeverityCritical: {9.0, 10.0}, core.SeverityHigh: {7.0, 8.9}, core.SeverityMedium: {4.0, 6.9}, core.SeverityLow: {0.1, 3.9},
	}
	for s, band := range bands {
		score, err := strconv.ParseFloat(securitySeverity(s), 64)
		if err != nil || score < band[0] || score > band[1] || (s == core.SeverityCritical && score <= 9.0) {
			t.Errorf("securitySeverity(%q) = %q is outside %v", s, securitySeverity(s), band)
		}
	}
	if securitySeverity(core.SeverityInfo) != "" {
		t.Error("info has no security severity")
	}
	if securitySeverity("urgent") != securitySeverity(core.SeverityCritical) {
		t.Error("a severity nobody knows has to be shown as the worst")
	}
}

func okResult(provider, target string, findings ...core.Finding) *core.Result {
	r := &core.Result{
		Schema: core.ResultSchema, Provider: provider, Stage: core.StageSource, Status: core.StatusOK, Target: target,
		Checks: []core.CheckRun{{ID: "sca.vuln", Status: core.CheckPass}},
	}
	for _, f := range findings {
		f.Provider = provider
		r.Findings = append(r.Findings, f)
	}
	return r
}

// decideAll puts every finding of the results into a decision by hand, as blocking.
func decideAll(results ...*core.Result) *policy.Decision {
	d := &policy.Decision{Verdict: policy.VerdictBlocked, JudgedAt: judgedAt}
	for _, r := range results {
		for _, f := range r.Findings {
			d.Findings = append(d.Findings, policy.FindingDecision{Finding: f, Outcome: policy.OutcomeBlock, Severity: f.Severity, Reason: "막아요"})
		}
	}
	return d
}

func numbered(i int, change ...func(*core.Finding)) core.Finding {
	return finding(append([]func(*core.Finding){func(f *core.Finding) {
		f.ID = fmt.Sprintf("RULE-%05d", i)
		f.Location = core.Location{Path: fmt.Sprintf("src/file%05d.go", i), Line: i + 1}
		f.Fingerprint = fmt.Sprintf("%024x", i+1)
	}}, change...)...)
}

// A run is written only for a result that finished; what is not written is reported.
func TestSARIFRunsOnlyForFinishedResults(t *testing.T) {
	failed := okResult("failed", "", numbered(1), numbered(2))
	failed.Status, failed.Reason = core.StatusError, "도구가 죽었어요"
	half := okResult("half", "", numbered(3))
	half.Checks = append(half.Checks, core.CheckRun{ID: "sca.license", Status: core.CheckError, Detail: "읽지 못했어요"})
	off := okResult("off", "")
	off.Status, off.Skip = core.StatusSkipped, core.SkipDisabled
	trial := okResult("trial", "")
	trial.Status, trial.Skip = core.StatusSkipped, core.SkipExperimental
	idle := okResult("idle", "")
	idle.Status, idle.Skip = core.StatusSkipped, core.SkipNotApplicable
	odd := okResult("odd", "", numbered(4))
	odd.Status, odd.Skip = core.StatusSkipped, core.SkipNotApplicable
	strange := okResult("strange", "")
	strange.Status = "finished"
	good := okResult("good", "", numbered(5))
	results := []*core.Result{failed, half, off, trial, idle, odd, strange, good, nil}

	files, report := renderSARIF(t, Input{Decision: decideAll(failed, half, odd, good), Results: results}, SARIFOptions{})
	runs := allRuns(t, files)
	if len(runs) != 2 || runs["secgate-good secgate/good/source/"] == nil || runs["secgate-idle secgate/idle/source/"] == nil {
		t.Errorf("runs written: %d, want the finished one and the one with nothing to examine", len(runs))
	}
	want := []SARIFLeft{
		{Kind: LeftInvalid, Findings: 1},
		{Kind: LeftIncomplete, Provider: "failed", Findings: 2},
		{Kind: LeftIncomplete, Provider: "half", Findings: 1},
		{Kind: LeftIncomplete, Provider: "odd", Findings: 1},
		{Kind: LeftSkipped, Provider: "off"},
		{Kind: LeftIncomplete, Provider: "strange"},
		{Kind: LeftSkipped, Provider: "trial"},
	}
	if fmt.Sprint(report.Left) != fmt.Sprint(want) {
		t.Errorf("left out:\n got %+v\nwant %+v", report.Left, want)
	}
	if report.Results != 1 {
		t.Errorf("%d results, want the one of the finished run", report.Results)
	}
}

// Two results that would be the same run for GitHub are both left out; results that differ in their target
// are different runs.
func TestSARIFDuplicateRuns(t *testing.T) {
	first, second := okResult("trivy", "", numbered(1)), okResult("trivy", "", numbered(2), numbered(3))
	other := okResult("grype", "", numbered(4))
	files, report := renderSARIF(t, Input{Decision: decideAll(first, second, other), Results: []*core.Result{first, second, other}}, SARIFOptions{})
	if runs := allRuns(t, files); len(runs) != 1 || runs["secgate-grype secgate/grype/source/"] == nil {
		t.Errorf("%d runs, want the one that is not doubled", len(runs))
	}
	// Both are reported; which comes first is settled by their content, not by the order they came in.
	one, two := SARIFLeft{Kind: LeftDuplicate, Provider: "trivy", Findings: 1}, SARIFLeft{Kind: LeftDuplicate, Provider: "trivy", Findings: 2}
	if len(report.Left) != 2 || !(report.Left[0] == one && report.Left[1] == two || report.Left[0] == two && report.Left[1] == one) {
		t.Errorf("left out: %+v, want %+v and %+v", report.Left, one, two)
	}
	swapped, _ := renderSARIF(t, Input{Decision: decideAll(first, second, other), Results: []*core.Result{other, second, first}}, SARIFOptions{})
	if len(swapped) != len(files) || !bytes.Equal(swapped[0].Data, files[0].Data) {
		t.Error("the order of two doubled results changes the file")
	}

	a, b := okResult("trivy", "registry.example/app:1", numbered(1)), okResult("trivy", "registry.example/app:2", numbered(2))
	c, d := okResult("trivy", "Registry.example/app:1", numbered(3)), okResult("trivy", "registry.example/app-1", numbered(4))
	results := []*core.Result{a, b, c, d}
	files, report = renderSARIF(t, Input{Decision: decideAll(results...), Results: results}, SARIFOptions{})
	if len(allRuns(t, files)) != 4 || len(report.Left) != 0 {
		t.Errorf("targets that differ are different runs: %d runs, left out %+v", len(allRuns(t, files)), report.Left)
	}
}

func TestSlug(t *testing.T) {
	plain := []string{"trivy", "cargo-audit", "a", "0", "trivy-image-2", strings.Repeat("a", 64)}
	for _, name := range plain {
		if got := slug(name); got != name {
			t.Errorf("slug(%q) = %q, want it unchanged", name, got)
		}
	}
	seen := map[string]string{}
	for _, name := range []string{
		"Trivy", "trivy ", "trivy--image", "-trivy", "trivy-", "registry.example/app:1.0", "registry.example/app:1-0", "registry-example-app-1.0",
		"", " ", "..", "../..", "한글", "\uff41\uff42\uff43", strings.Repeat("a", 65), strings.Repeat("a", 66), "a/b", "a\\b", "a\nb", "a b",
		"secgate/../x", "%SRCROOT%", "a\x00b", "a\x00c",
	} {
		got := slug(name)
		if !slugForm.MatchString(got) || len(got) > 64+9 {
			t.Errorf("slug(%q) = %q is not a slug", name, got)
		}
		if got == name {
			t.Errorf("slug(%q) is unchanged", name)
		}
		if other, dup := seen[got]; dup {
			t.Errorf("slug(%q) and slug(%q) are both %q", name, other, got)
		}
		seen[got] = name
	}
}

func TestRepoPath(t *testing.T) {
	good := []string{
		"a.go", "src/app/main.go", "web/package-lock.json", ".github/workflows/ci.yml", "dir with space/file name.txt", "한글/파일.go",
		"ab:cd/e", "~/x", "a%2Fb", "-rf", "...", "a/.../b", strings.Repeat("a", 1024), "a?b#c", "a=b,c", "@scope/pkg/index.js",
	}
	for _, p := range good {
		if got, ok := repoPath(p); !ok || string(got) != p {
			t.Errorf("repoPath(%q) = %q, %v; want it accepted as it is", clip(p), clip(string(got)), ok)
		}
	}
	bad := []string{
		"", "/etc/passwd", "/", "a/", "a//b", ".", "..", "../a", "a/../b", "a/./b", "a/..", `a\b`, `C:\a`, "C:/a", "c:a", " a", "a ", "a  b",
		"a\nb", "a\tb", "a\x00b", "a\x1b[0m", strings.Repeat("a", 1025), "a/b\r", "a\xffb", "a/##[x]/b",
	}
	bad = append(bad, "a"+string(rune(0x202e))+"b", "a"+string(rune(0x200b))+"b", "a"+string(rune(0xa0))+"b", string(rune(0xfeff))+"a")
	for _, p := range bad {
		if got, ok := repoPath(p); ok {
			t.Errorf("repoPath(%q) was accepted as %q", clip(p), clip(string(got)))
		}
	}
	for _, c := range []struct{ in, want string }{
		{"src/app/main.go", "src/app/main.go"}, {"dir with space/file name.txt", "dir%20with%20space/file%20name.txt"},
		{"한글/a.go", "%ED%95%9C%EA%B8%80/a.go"}, {"a:b/c", "a%3Ab/c"}, {"a?b#c", "a%3Fb%23c"}, {"a%2Fb", "a%252Fb"},
		{"~/x_y-z.go", "~/x_y-z.go"}, {"@scope/pkg", "%40scope/pkg"}, {"a=b,c&d+e", "a%3Db%2Cc%26d%2Be"}, {"a[1](2)", "a%5B1%5D%282%29"},
	} {
		if got := string(artifactURI(line(c.in))); got != c.want {
			t.Errorf("artifactURI(%q) = %q, want %q", c.in, got, c.want)
		}
		if back, err := url.PathUnescape(c.want); err != nil || back != c.in {
			t.Errorf("%q does not decode to %q", c.want, c.in)
		}
	}
}

// A finding without a file of the repository is attached to the anchor, or left out and counted.
func TestSARIFWithoutLocation(t *testing.T) {
	places := []core.Location{
		{Image: "registry.example/app:1", Path: "usr/lib/libssl.so"},
		{URL: "https://app.example/login", Method: "POST", Param: "next"},
		{Resource: "bucket/public-assets"},
		{Package: "left-pad", Version: "1.0.0"},
		{},
		{Path: "/abs/path.go", Line: 3},
		{Path: `src\win.go`, Line: 3},
		{Path: "../outside.go", Line: 3},
		{Path: "src/a\nb.go", Line: 3},
		{Path: strings.Repeat("d/", 600) + "f.go", Line: 3},
	}
	var findings []core.Finding
	for i, place := range places {
		findings = append(findings, numbered(i, func(f *core.Finding) { f.Location = place }))
	}
	findings = append(findings, numbered(90), numbered(91, func(f *core.Finding) { f.Location.Line, f.Location.EndLine = 0, 9 }),
		numbered(92, func(f *core.Finding) { f.Location.Line, f.Location.EndLine = 7, 3 }),
		numbered(93, func(f *core.Finding) { f.Location.Line, f.Location.EndLine = -4, -2 }))
	run := okResult("mixed", "", findings...)
	in := Input{Decision: decideAll(run), Results: []*core.Result{run}}

	files, report := renderSARIF(t, in, SARIFOptions{})
	if report.Results != 4 || fmt.Sprint(report.Left) != fmt.Sprint([]SARIFLeft{{Kind: LeftNoLocation, Provider: "mixed", Findings: len(places)}}) {
		t.Errorf("without an anchor: %+v", report)
	}
	mixed := allRuns(t, files)["secgate-mixed secgate/mixed/source/"]
	if got := text(t, mixed, "invocations", 0, "toolExecutionNotifications", 0, "message", "text"); got != "저장소의 파일에 있지 않은 문제 10건은 이 파일에 넣지 않았어요. 요약과 결과 파일에는 있어요." {
		t.Errorf("the run does not say what it left out: %q", got)
	}
	// Line numbers: a finding without a line points at line 1, and an end before the start is not written.
	for _, res := range list(t, mixed, "results") {
		region := at(t, res, "locations", 0, "physicalLocation", "region").(object)
		switch text(t, res, "ruleId") {
		case "RULE-00090":
			if fmt.Sprint(region) != "map[startLine:91]" {
				t.Errorf("region of an ordinary finding: %v", region)
			}
		case "RULE-00091", "RULE-00093":
			if fmt.Sprint(region) != "map[startLine:1]" {
				t.Errorf("region of a finding without a usable line: %v", region)
			}
		case "RULE-00092":
			if fmt.Sprint(region) != "map[startLine:7]" {
				t.Errorf("region of a finding whose end is before its start: %v", region)
			}
		}
	}

	files, report = renderSARIF(t, in, SARIFOptions{AnchorPath: "secgate.yml"})
	if report.Results != 14 || len(report.Left) != 0 {
		t.Errorf("with an anchor: %+v", report)
	}
	anchored := 0
	for _, res := range list(t, allRuns(t, files)["secgate-mixed secgate/mixed/source/"], "results") {
		if at(t, res, "properties", "secgate/anchored") == true {
			anchored++
			if text(t, res, "locations", 0, "physicalLocation", "artifactLocation", "uri") != "secgate.yml" ||
				fmt.Sprint(at(t, res, "locations", 0, "physicalLocation", "region")) != "map[startLine:1]" {
				t.Errorf("an anchored result points elsewhere: %v", at(t, res, "locations"))
			}
		}
	}
	if anchored != len(places) {
		t.Errorf("%d anchored results, want %d", anchored, len(places))
	}

	for _, anchor := range []string{"/etc/passwd", "../x", `a\b`, "a\nb", "C:/x", "a/"} {
		if _, _, err := SARIF(in, SARIFOptions{AnchorPath: anchor}); err == nil {
			t.Errorf("the anchor %q was accepted", anchor)
		}
	}
}

// A rule says of its findings only what all of them share.
func TestSARIFRules(t *testing.T) {
	same := func(i int, change ...func(*core.Finding)) core.Finding {
		return numbered(i, append([]func(*core.Finding){func(f *core.Finding) {
			f.ID, f.Title, f.Description, f.Remediation = "RULE-A", "같은 제목", "같은 설명", "같은 조치"
		}}, change...)...)
	}
	cwes := []string{"CWE-79", "cwe-89", "CWE-079", "CWE-1321", "CWE-abc", "CWE-", "79", "CWE-123456", "CWE-22 ", "NVD-CWE-noinfo"}
	run := okResult("rules", "",
		same(1, func(f *core.Finding) { f.Severity = core.SeverityLow }),
		same(2, func(f *core.Finding) { f.Severity, f.CWE, f.Check = core.SeverityMedium, cwes, "sca.other" }),
		numbered(3, func(f *core.Finding) {
			f.ID, f.Title, f.Description, f.Remediation = "RULE-B", "제목 하나", "설명 하나", "조치 하나"
		}),
		numbered(4, func(f *core.Finding) {
			f.ID, f.Title, f.Description, f.Remediation = "RULE-B", "제목 둘", "설명 둘", "조치 둘"
		}),
		numbered(5, func(f *core.Finding) {
			f.ID, f.Title, f.Description, f.Remediation, f.Severity = "RULE-C", "", "", "", core.SeverityInfo
		}),
		numbered(6, func(f *core.Finding) { f.ID, f.Severity = "", "urgent" }),
	)
	d := decideAll(run)
	d.Findings[1].Severity = core.SeverityCritical // raised by the policy: the rule shows the judged severity
	files, _ := renderSARIF(t, Input{Decision: d, Results: []*core.Result{run}}, SARIFOptions{})
	rules := map[string]any{}
	for _, rule := range list(t, allRuns(t, files)["secgate-rules secgate/rules/source/"], "tool", "driver", "rules") {
		rules[text(t, rule, "id")] = rule
	}
	if len(rules) != 4 {
		t.Fatalf("%d rules, want 4", len(rules))
	}
	a := rules["RULE-A"]
	if text(t, a, "shortDescription", "text") != "RULE-A: 같은 제목" || text(t, a, "fullDescription", "text") != "같은 설명" ||
		text(t, a, "help", "text") != "조치: 같은 조치" || text(t, a, "properties", "security-severity") != "9.5" {
		t.Errorf("rule of findings that agree: %v", a)
	}
	if got := fmt.Sprint(list(t, a, "properties", "tags")); got != "[security vuln sca.other sca.vuln external/cwe/cwe-079 external/cwe/cwe-089 external/cwe/cwe-1321]" {
		t.Errorf("tags: %s", got)
	}
	b := rules["RULE-B"]
	if text(t, b, "shortDescription", "text") != "RULE-B" || text(t, b, "fullDescription", "text") != "RULE-B" ||
		text(t, b, "help", "text") != "조치 방법은 문제마다 달라요. 각 결과의 메시지를 봐 주세요." {
		t.Errorf("rule of findings that differ: %v", b)
	}
	c := rules["RULE-C"]
	if text(t, c, "shortDescription", "text") != "RULE-C" || text(t, c, "help", "text") != "조치 방법이 적혀 있지 않아요. 각 결과의 메시지를 봐 주세요." ||
		at(t, c, "properties", "security-severity") != nil {
		t.Errorf("rule of a finding without texts: %v", c)
	}
	unnamed := rules["secgate.unnamed"]
	if unnamed == nil || text(t, unnamed, "properties", "security-severity") != "9.5" {
		t.Errorf("a finding without an id has to get a rule of its own, shown as the worst: %v", unnamed)
	}

	// Never more than ten tags, and always the same ten.
	many := numbered(1, func(f *core.Finding) {
		for i := 0; i < 40; i++ {
			f.CWE = append(f.CWE, fmt.Sprintf("CWE-%d", 900-i))
		}
	})
	run = okResult("tags", "", many)
	files, _ = renderSARIF(t, Input{Decision: decideAll(run), Results: []*core.Result{run}}, SARIFOptions{})
	tags := list(t, allRuns(t, files)["secgate-tags secgate/tags/source/"], "tool", "driver", "rules", 0, "properties", "tags")
	if got := fmt.Sprint(tags); got != "[security vuln sca.vuln external/cwe/cwe-896 external/cwe/cwe-897 external/cwe/cwe-898 external/cwe/cwe-899 external/cwe/cwe-900]" {
		t.Errorf("tags of a finding with many weaknesses: %s", got)
	}
}

// The decision and the results are matched by the content of the findings.
func TestSARIFMatchesDecisionAndResults(t *testing.T) {
	twin := numbered(1)
	a, b := okResult("one", "", twin, numbered(2)), okResult("two", "", numbered(3), numbered(4))
	d := decideAll(a)
	d.Findings = d.Findings[:1]                    // the second finding of "one" is not in the decision
	d.Findings = append(d.Findings, d.Findings[0]) // the first one twice: only one of them is in a result
	gone := numbered(9)
	gone.Provider = "three"
	d.Findings = append(d.Findings, policy.FindingDecision{Finding: gone, Outcome: policy.OutcomeBlock, Severity: gone.Severity})
	files, report := renderSARIF(t, Input{Decision: d, Results: []*core.Result{a, b}}, SARIFOptions{})
	want := []SARIFLeft{
		{Kind: LeftNoDecision, Provider: "one", Findings: 1},
		{Kind: LeftNoDecision, Provider: "two", Findings: 2},
		{Kind: LeftNoResult, Provider: "one", Findings: 1},
		{Kind: LeftNoResult, Provider: "three", Findings: 1},
	}
	if fmt.Sprint(report.Left) != fmt.Sprint(want) || report.Results != 1 || len(files) != 1 {
		t.Errorf("left out:\n got %+v\nwant %+v (results %d)", report.Left, want, report.Results)
	}

	if _, _, err := SARIF(Input{Results: []*core.Result{a}}, SARIFOptions{}); err == nil {
		t.Error("SARIF was rendered without a decision")
	}
}

func TestSARIFIsDeterministic(t *testing.T) {
	in := bulk(900, "같은 입력")
	first, _ := renderSARIF(t, in, SARIFOptions{AnchorPath: "secgate.yml"})
	rng := rand.New(rand.NewSource(11))
	for round := 0; round < 4; round++ {
		d := *in.Decision
		d.Findings = append([]policy.FindingDecision(nil), d.Findings...)
		rng.Shuffle(len(d.Findings), func(i, j int) { d.Findings[i], d.Findings[j] = d.Findings[j], d.Findings[i] })
		var results []*core.Result
		for _, r := range in.Results {
			c := *r
			c.Findings = append([]core.Finding(nil), r.Findings...)
			rng.Shuffle(len(c.Findings), func(i, j int) { c.Findings[i], c.Findings[j] = c.Findings[j], c.Findings[i] })
			results = append(results, &c)
		}
		rng.Shuffle(len(results), func(i, j int) { results[i], results[j] = results[j], results[i] })
		again, _ := renderSARIF(t, Input{Decision: &d, Results: results}, SARIFOptions{AnchorPath: "secgate.yml"})
		if len(again) != len(first) {
			t.Fatalf("round %d: %d files, then %d", round, len(first), len(again))
		}
		for i := range first {
			if !bytes.Equal(first[i].Data, again[i].Data) {
				t.Fatalf("round %d: %s depends on the order of the input", round, first[i].Name)
			}
		}
	}
}

// GitHub takes 20 runs in one file; more runs go into more files, in the same order.
func TestSARIFMoreRunsThanAFileHolds(t *testing.T) {
	for _, n := range []int{1, 19, 20, 21, 40, 41, 65} {
		var results []*core.Result
		for i := 0; i < n; i++ {
			results = append(results, okResult(fmt.Sprintf("provider-%03d", i), "", numbered(i)))
		}
		files, report := renderSARIF(t, Input{Decision: decideAll(results...), Results: results}, SARIFOptions{})
		if len(files) != (n+19)/20 || report.Runs != n || report.Results != n || len(report.Left) != 0 {
			t.Errorf("%d runs: %d files, report %+v", n, len(files), report)
		}
		next := 0
		for i, f := range files {
			if want := min(20, n-20*i); f.Runs != want {
				t.Errorf("%d runs: file %d holds %d, want %d", n, i+1, f.Runs, want)
			}
			for _, run := range list(t, decodeSARIF(t, f.Data), "runs") {
				if want := fmt.Sprintf("secgate-provider-%03d", next); text(t, run, "tool", "driver", "name") != want {
					t.Fatalf("%d runs: run %d is %q, want %q", n, next, text(t, run, "tool", "driver", "name"), want)
				}
				next++
			}
		}
	}
}

// The most important results stay when a run holds more than the limit, and the run says how many went.
func TestSARIFMoreResultsThanARunHolds(t *testing.T) {
	var findings []core.Finding
	for i := 0; i < 5003; i++ {
		findings = append(findings, numbered(i, func(f *core.Finding) { f.Severity = core.Severities[i%5] }))
	}
	run := okResult("big", "", findings...)
	d := decideAll(run)
	for i := range d.Findings {
		d.Findings[i].Outcome = policy.Outcomes[i%3] // block, warn, record
	}
	in := Input{Decision: d, Results: []*core.Result{run}}

	for _, c := range []struct{ max, kept int }{{0, 5000}, {5002, 5002}, {5003, 5003}, {25000, 5003}, {1, 1}, {100, 100}} {
		files, report := renderSARIF(t, in, SARIFOptions{MaxResultsPerRun: c.max})
		if report.Results != c.kept {
			t.Errorf("limit %d: %d results, want %d", c.max, report.Results, c.kept)
			continue
		}
		big := allRuns(t, files)["secgate-big secgate/big/source/"]
		notes, _ := at(t, big, "invocations", 0, "toolExecutionNotifications").([]any)
		if cut := 5003 - c.kept; cut > 0 {
			if fmt.Sprint(report.Left) != fmt.Sprint([]SARIFLeft{{Kind: LeftLimit, Provider: "big", Findings: cut}}) {
				t.Errorf("limit %d: left out %+v", c.max, report.Left)
			}
			want := "한 실행에 넣는 수(" + grouped(c.kept) + "건)를 넘어서 덜 심각한 문제 " + grouped(cut) + "건은 이 파일에 넣지 않았어요."
			if len(notes) != 1 || text(t, notes[0], "message", "text") != want {
				t.Errorf("limit %d: the run does not say what it left out: %v", c.max, notes)
			}
		} else if len(report.Left) != 0 || len(notes) != 0 {
			t.Errorf("limit %d: nothing is left out, but the report says %+v and the run %v", c.max, report.Left, notes)
		}
		// What is kept is the first of the complete order: what blocks before warnings before what is recorded,
		// each most severe first.
		kept := list(t, big, "results")
		rank := func(res any) int {
			o := map[string]int{"block": 0, "warn": 1, "record": 2}[text(t, res, "properties", "secgate/outcome")]
			s := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}[text(t, res, "properties", "secgate/severity")]
			return o*10 + s
		}
		for i := 1; i < len(kept); i++ {
			if rank(kept[i-1]) > rank(kept[i]) {
				t.Fatalf("limit %d: result %d is more important than the one before it", c.max, i)
			}
		}
		if c.kept == 100 && rank(kept[99]) != 0 {
			t.Errorf("limit 100: the hundredth result is not a critical one that blocks (rank %d)", rank(kept[99]))
		}
	}
	for _, max := range []int{-1, 25001} {
		if _, _, err := SARIF(in, SARIFOptions{MaxResultsPerRun: max}); err == nil {
			t.Errorf("MaxResultsPerRun %d was accepted", max)
		}
	}
}

// noise is text that does not compress: what a file weighs when uploaded then grows with every result.
func noise(rng *rand.Rand, n int) string {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = letters[rng.Intn(len(letters))]
	}
	return string(b)
}

func noisyInput(runs, perRun, size int) Input {
	rng := rand.New(rand.NewSource(3))
	var results []*core.Result
	for r := 0; r < runs; r++ {
		var findings []core.Finding
		for i := 0; i < perRun; i++ {
			findings = append(findings, numbered(r*perRun+i, func(f *core.Finding) {
				f.Title, f.Remediation, f.Severity = noise(rng, size), noise(rng, size), core.Severities[i%5]
			}))
		}
		results = append(results, okResult(fmt.Sprintf("provider-%02d", r), "", findings...))
	}
	return Input{Decision: decideAll(results...), Results: results}
}

// A file never weighs more than the limit when uploaded: runs are spread over more files first, and a run
// that is too large alone loses its least important results, which is reported.
func TestSARIFSizeLimit(t *testing.T) {
	in := noisyInput(6, 40, 200)
	whole, full := renderSARIF(t, in, SARIFOptions{})
	if len(whole) != 1 || full.Results != 240 {
		t.Fatalf("the fixture: %d files, %+v", len(whole), full)
	}
	size := uploadSize(whole[0].Data)

	// At the size of the file nothing changes; one byte below, the runs are spread over more files and no
	// result is lost.
	same, report := renderSARIF(t, in, SARIFOptions{MaxUploadBytes: size})
	if len(same) != 1 || !bytes.Equal(same[0].Data, whole[0].Data) || len(report.Left) != 0 {
		t.Errorf("at exactly the size of the file: %d files, %+v", len(same), report)
	}
	two, report := renderSARIF(t, in, SARIFOptions{MaxUploadBytes: size - 1})
	if len(two) < 2 || report.Results != 240 || len(report.Left) != 0 || report.Runs != 6 {
		t.Errorf("one byte below the size of the file: %d files, %+v", len(two), report)
	}

	// Small enough that a run does not fit a file of its own: results go, the least important first.
	alone, _ := renderSARIF(t, Input{Decision: in.Decision, Results: in.Results[:1]}, SARIFOptions{})
	one := uploadSize(alone[0].Data)
	tight, report := renderSARIF(t, in, SARIFOptions{MaxUploadBytes: one / 2})
	lost := 0
	for _, l := range report.Left {
		if l.Kind != LeftSize || l.Findings < 1 {
			t.Errorf("left out for another reason than size: %+v", l)
		}
		lost += l.Findings
	}
	if len(tight) != 6 || len(report.Left) != 6 || report.Results+lost != 240 || report.Results < 60 {
		t.Errorf("half the room of a run: %d files, %d results kept, %d lost, %+v", len(tight), report.Results, lost, report.Left)
	}
	for _, f := range tight {
		run := list(t, decodeSARIF(t, f.Data), "runs")[0]
		results := list(t, run, "results")
		notes := list(t, run, "invocations", 0, "toolExecutionNotifications")
		want := "덜 심각한 문제 " + grouped(40-len(results)) + "건은 이 파일에 넣지 않았어요. 요약과 결과 파일에는 있어요."
		if len(notes) != 1 || text(t, notes[0], "message", "text") != want {
			t.Errorf("%s does not say what it left out: %v", f.Name, notes)
		}
		for i, res := range results {
			if i > 0 && severityRank(core.Severity(text(t, results[i-1], "properties", "secgate/severity"))) > severityRank(core.Severity(text(t, res, "properties", "secgate/severity"))) {
				t.Fatalf("%s: a kept result is more severe than one before it", f.Name)
			}
		}
		// The run uses its room: one more result of this size would not have fitted twice over.
		if uploadSize(f.Data) < one/2/2 {
			t.Errorf("%s weighs %d bytes for a limit of %d: too much was left out", f.Name, uploadSize(f.Data), one/2)
		}
	}

	// A limit below what an empty file weighs: no file, an error.
	if _, _, err := SARIF(in, SARIFOptions{MaxUploadBytes: 60}); err == nil {
		t.Error("a limit no file fits was accepted")
	}
	for _, limit := range []int{-1, MaxSARIFUploadBytes + 1} {
		if _, _, err := SARIF(in, SARIFOptions{MaxUploadBytes: limit}); err == nil {
			t.Errorf("MaxUploadBytes %d was accepted", limit)
		}
	}
}

// With GitHub's own limits: a run of 5,000 results whose texts are as long as the renderer lets them be and
// do not compress weighs more than 10 MB when uploaded, and is cut to fit.
func TestSARIFAtGitHubsSizeLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("renders a file of about 15 MB several times")
	}
	rng := rand.New(rand.NewSource(5))
	var findings []core.Finding
	for i := 0; i < 5000; i++ {
		findings = append(findings, numbered(i, func(f *core.Finding) {
			f.ID = noise(rng, 100)
			f.Title, f.Description, f.Remediation = noise(rng, 300), noise(rng, 1000), noise(rng, 600)
			f.Location.Path = "src/" + noise(rng, 250) + ".go"
			f.Aliases = []string{noise(rng, 80), noise(rng, 80), noise(rng, 80), noise(rng, 80), noise(rng, 80)}
			f.Refs = []string{noise(rng, 300), noise(rng, 300), noise(rng, 300), noise(rng, 300), noise(rng, 300)}
		}))
	}
	run := okResult("noisy", "", findings...)
	d := decideAll(run)
	for i := range d.Findings {
		d.Findings[i].Reason = noise(rng, 500)
	}
	files, report := renderSARIF(t, Input{Decision: d, Results: []*core.Result{run}}, SARIFOptions{})
	if len(files) != 1 || len(report.Left) != 1 || report.Left[0].Kind != LeftSize || report.Results+report.Left[0].Findings != 5000 {
		t.Fatalf("%d files, %+v", len(files), report)
	}
	size := uploadSize(files[0].Data)
	t.Logf("%d of 5,000 results kept; the file is %d bytes and weighs %d bytes when uploaded", report.Results, len(files[0].Data), size)
	if size > MaxSARIFUploadBytes || size < MaxSARIFUploadBytes*7/10 {
		t.Errorf("the file weighs %d bytes when uploaded; the limit is %d and at least seven tenths of it should be used", size, MaxSARIFUploadBytes)
	}
}

func TestSARIFHostile(t *testing.T) {
	for _, a := range attacks {
		t.Run(a.name, func(t *testing.T) {
			in := hostileInput(a.text)
			for _, opt := range []SARIFOptions{{}, {AnchorPath: "secgate.yml"}, {AnchorPath: "secgate.yml", NoLineHash: true, MaxResultsPerRun: 2}} {
				files, report := renderSARIF(t, in, opt)
				if len(files) != 1 || report.Runs != 1 {
					t.Fatalf("%d files, %+v", len(files), report)
				}
			}
		})
	}
}

func FuzzSARIF(f *testing.F) {
	for _, a := range attacks {
		if len(a.text) < 2000 {
			f.Add(a.text, a.text)
		}
	}
	f.Add("ordinary", "src/app.go")
	f.Fuzz(func(t *testing.T, s, path string) {
		in := hostileInput(s)
		in.Decision.Findings[1].Finding.Location.Path = path
		in.Results[0].Findings[1].Location.Path = path
		for _, opt := range []SARIFOptions{{}, {AnchorPath: "secgate.yml"}} {
			files, report := renderSARIF(t, in, opt)
			if len(files) != 1 || report.Runs != 1 {
				t.Fatalf("%d files, %+v", len(files), report)
			}
		}
	})
}

// TestSARIFAgainstTheSchema validates the files against the official SARIF 2.1.0 JSON Schema when a validator
// is at hand. SECGATE_SARIF_VALIDATOR names the command: its words, separated by spaces, are the program and
// its first arguments, and the path of one SARIF file is added as the last argument. The command has to end
// with status 0 for a valid file and with another status for an invalid one. For example, with the schema
// saved next to the validator:
//
//	SECGATE_SARIF_VALIDATOR="check-jsonschema --schemafile sarif-schema-2.1.0.json"
//
// Without the variable the test is skipped; the structural checks of checkSARIF run in every case.
func TestSARIFAgainstTheSchema(t *testing.T) {
	command := strings.Fields(os.Getenv("SECGATE_SARIF_VALIDATOR"))
	if len(command) == 0 {
		t.Skip("SECGATE_SARIF_VALIDATOR is not set")
	}
	dir := t.TempDir()
	inputs := map[string]Input{"sample": sample(t), "bulk": bulk(600, "스키마 검사"), "empty": {Decision: decideAll()}}
	for _, a := range attacks {
		if len(a.text) < 2000 {
			inputs["attack "+a.name] = hostileInput(a.text)
		}
	}
	validated := 0
	for name, in := range inputs {
		files, _, err := SARIF(in, SARIFOptions{AnchorPath: "secgate.yml"})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, f := range files {
			path := filepath.Join(dir, fmt.Sprintf("%03d-%s", validated, f.Name))
			if err := os.WriteFile(path, f.Data, 0o600); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command(command[0], append(command[1:len(command):len(command)], path)...).CombinedOutput(); err != nil {
				t.Errorf("%s: the validator refuses %s: %v\n%s", name, f.Name, err, clip(string(out)))
			}
			validated++
		}
	}
	// The control: the validator does refuse a file that breaks the schema.
	broken := filepath.Join(dir, "broken.sarif")
	if err := os.WriteFile(broken, []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{}},"results":[{"level":"fatal"}]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command(command[0], append(command[1:len(command):len(command)], broken)...).Run(); err == nil {
		t.Error("the validator accepts a file without a tool name and with a level that does not exist; it validates nothing")
	}
	t.Logf("%d files validated", validated)
}
