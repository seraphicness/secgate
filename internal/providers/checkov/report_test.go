package checkov

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// A record with every field the pinned version writes, as it writes them without an API key (from
// testdata/insecure.stdout.json.gz).
const recordJSON = `{"check_id": "CKV_AWS_24", "bc_check_id": null, "check_name": "Ensure no security groups allow ingress from 0.0.0.0:0 to port 22",
 "check_result": {"result": "FAILED", "evaluated_keys": ["ingress/[0]/from_port"]}, "code_block": null,
 "file_path": "/tree/main.tf", "file_abs_path": "/scan/tree/main.tf", "repo_file_path": "/scan/tree/main.tf",
 "file_line_range": [1, 8], "resource": "aws_security_group.open", "evaluations": null,
 "check_class": "checkov.terraform.checks.resource.aws.SecurityGroupUnrestrictedIngress22", "fixed_definition": null,
 "entity_tags": null, "caller_file_path": null, "caller_file_line_range": null, "resource_address": null,
 "severity": null, "bc_category": null, "benchmarks": null, "description": null, "short_description": null,
 "vulnerability_details": null, "connected_node": null, "guideline": null, "details": [], "check_len": null,
 "definition_context_file_path": "/scan/tree/main.tf", "breadcrumbs": {}}`

func frameworkJSON(checkType, failed string, nFailed int) string {
	return `{"check_type": "` + checkType + `", "results": {"passed_checks": [], "failed_checks": [` + failed +
		`], "skipped_checks": [], "parsing_errors": []}, "summary": {"passed": 0, "failed": ` + itoa(nFailed) +
		`, "skipped": 0, "parsing_errors": 0, "resource_count": 1, "checkov_version": "3.4.15"}, "url": "Add an api key"}`
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func TestParseReport(t *testing.T) {
	one := frameworkJSON("terraform", recordJSON, 1)
	two := "[" + one + "," + frameworkJSON("dockerfile", "", 0) + "]"
	bare := `{"passed": 0, "failed": 0, "skipped": 0, "parsing_errors": 0, "resource_count": 0, "checkov_version": "3.4.15"}`
	for _, tc := range []struct {
		name, in string
		reports  int
		err      string
	}{
		{"single object", one, 1, ""},
		{"list", two, 2, ""},
		{"surrounding space", "\n " + two + "\n", 2, ""},
		{"bare summary", bare, 0, "결과가 하나도 없어요"},
		{"bare summary with counts", strings.Replace(bare, `"failed": 0`, `"failed": 1`, 1), 0, "요약에는 결과가 있다고"},
		{"bare summary missing a count", `{"passed": 0, "failed": 0, "skipped": 0, "parsing_errors": 0, "checkov_version": "3.4.15"}`, 0, "빠진 항목"},
		{"empty", "", 0, "표준 출력이 비어"},
		{"spaces only", "  \n", 0, "표준 출력이 비어"},
		{"not json", "Traceback (most recent call last):", 0, "읽을 수 없어요"},
		{"a string", `"text"`, 0, "JSON 배열이나 객체가 아니에요"},
		{"list of one", "[" + one + "]", 0, "예상과 다른 모양"},
		{"empty list", "[]", 0, "예상과 다른 모양"},
		{"trailing data", one + " {}", 0, "뒤에 다른 내용"},
		{"trailing garbage", one + "x", 0, ""},
		{"truncated", one[:len(one)-5], 0, ""},
		{"duplicate key", strings.Replace(one, `"check_type": "terraform"`, `"check_type": "terraform", "check_type": "dockerfile"`, 1), 0, "두 번 나와요"},
		{"duplicate key in record", strings.Replace(one, `"resource": "aws_security_group.open"`, `"resource": "a", "resource": "b"`, 1), 0, "두 번 나와요"},
		{"unknown field in record", strings.Replace(one, `"check_len": null`, `"check_len": null, "new_field": 1`, 1), 0, "unknown field"},
		{"unknown field in report", strings.Replace(one, `"url":`, `"extra": 1, "url":`, 1), 0, "unknown field"},
		{"unknown field in results", strings.Replace(one, `"parsing_errors": []}`, `"parsing_errors": [], "x": []}`, 1), 0, "unknown field"},
		{"other version", strings.Replace(one, `"3.4.15"`, `"3.4.16"`, 1), 0, "버전"},
		{"count mismatch", strings.Replace(one, `"failed": 1`, `"failed": 2`, 1), 0, "개수"},
		{"summary without passed", strings.Replace(one, `"passed": 0, `, ``, 1), 0, "빠진 항목"},
		{"summary without failed", strings.Replace(one, `"failed": 1, `, ``, 1), 0, "빠진 항목"},
		{"skipped count mismatch", strings.Replace(one, `"skipped": 0`, `"skipped": 1`, 1), 0, "개수"},
		{"parse error count mismatch", strings.Replace(one, `"parsing_errors": 0`, `"parsing_errors": 1`, 1), 0, "개수"},
		{"passed count mismatch", strings.Replace(one, `"passed": 0`, `"passed": 1`, 1), 0, "개수"},
		{"negative count", strings.Replace(one, `"resource_count": 1`, `"resource_count": -1`, 1), 0, "음수"},
		{"no results", strings.Replace(one, `"results": {`, `"result": {`, 1), 0, "unknown field"},
		{"result in wrong list", strings.Replace(one, `"result": "FAILED"`, `"result": "PASSED"`, 1), 0, "맞지 않아요"},
		{"no check id", strings.Replace(one, `"check_id": "CKV_AWS_24"`, `"check_id": ""`, 1), 0, "검사 id"},
		{"no file path", strings.Replace(one, `"file_path": "/tree/main.tf"`, `"file_path": ""`, 1), 0, "파일 경로"},
		{"bad line range", strings.Replace(one, `"file_line_range": [1, 8]`, `"file_line_range": [8, 1]`, 1), 0, "줄 범위"},
		{"short line range", strings.Replace(one, `"file_line_range": [1, 8]`, `"file_line_range": [1]`, 1), 0, "줄 범위"},
		{"negative line", strings.Replace(one, `"file_line_range": [1, 8]`, `"file_line_range": [-1, 8]`, 1), 0, "줄 범위"},
		{"bad caller range", strings.Replace(one, `"caller_file_line_range": null`, `"caller_file_line_range": [3]`, 1), 0, "호출 위치"},
		{"line as text", strings.Replace(one, `"file_line_range": [1, 8]`, `"file_line_range": ["1", "8"]`, 1), 0, "cannot unmarshal"},
		{"framework twice", "[" + one + "," + one + "]", 0, "두 번 나와요"},
		{"no framework name", strings.Replace(one, `"check_type": "terraform"`, `"check_type": ""`, 1), 0, "프레임워크 이름"},
		{"empty parse error path", strings.Replace(strings.Replace(one, `"parsing_errors": []`, `"parsing_errors": [""]`, 1), `"parsing_errors": 0`, `"parsing_errors": 1`, 1), 0, "빈 경로"},
		{"invalid utf-8", strings.Replace(one, "Ensure", "Ens\xffure", 1), 0, "UTF-8"},
		{"too deep", strings.Repeat("[", maxNesting+1) + strings.Repeat("]", maxNesting+1), 0, "중첩"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reports, err := parseReport([]byte(tc.in), version)
			if tc.err == "" && tc.reports > 0 {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if len(reports) != tc.reports {
					t.Fatalf("%d reports, want %d", len(reports), tc.reports)
				}
				return
			}
			if err == nil {
				t.Fatalf("accepted; want an error")
			}
			if tc.err != "" && !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("error %q, want it to mention %q", err, tc.err)
			}
		})
	}
}

func TestParseReportBareSummaryIsErrNoResults(t *testing.T) {
	_, err := parseReport([]byte(`{"passed": 0, "failed": 0, "skipped": 0, "parsing_errors": 0, "resource_count": 0, "checkov_version": "3.4.15"}`), version)
	if !errors.Is(err, errNoResults) {
		t.Fatalf("err = %v", err)
	}
}

func TestParseReportRecordings(t *testing.T) {
	for _, name := range []string{"insecure", "suppressed", "suppressed-honor", "gaps"} {
		reports, err := parseReport(readGzip(t, "testdata/"+name+".stdout.json.gz"), version)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(reports) != len(canaryFrameworks()) {
			t.Errorf("%s: %d framework reports, want one per canary framework (%d)", name, len(reports), len(canaryFrameworks()))
		}
	}
}

func TestCheckStructureNesting(t *testing.T) {
	ok := strings.Repeat(`{"a":`, maxNesting-1) + "1" + strings.Repeat("}", maxNesting-1)
	if err := checkStructure([]byte(ok)); err != nil {
		t.Fatalf("nesting below the bound refused: %v", err)
	}
	deep := strings.Repeat(`{"a":`, maxNesting+1) + "1" + strings.Repeat("}", maxNesting+1)
	if err := checkStructure([]byte(deep)); err == nil {
		t.Fatal("nesting above the bound accepted")
	}
	at := strings.Repeat("[", maxNesting) + strings.Repeat("]", maxNesting)
	if err := checkStructure([]byte(at)); err != nil {
		t.Fatalf("nesting at the bound refused: %v", err)
	}
	// Keys of sibling objects do not collide; keys of nested objects neither.
	if err := checkStructure([]byte(`[{"a":1},{"a":2},{"b":{"a":1,"b":[{"a":1}]},"a":3}]`)); err != nil {
		t.Fatal(err)
	}
	if err := checkStructure([]byte(`{"a":{"x":1},"a":2}`)); err == nil {
		t.Fatal("a key repeated after a nested object was accepted")
	}
	if err := checkStructure([]byte(`{"a":[1,{"a":1}],"a":2}`)); err == nil {
		t.Fatal("a key repeated after a nested array was accepted")
	}
	if err := checkStructure([]byte(`{"a":1`)); err == nil {
		t.Fatal("an unfinished document was accepted")
	}
}

func TestClip(t *testing.T) {
	if got := clip("abc", 3); got != "abc" {
		t.Errorf("clip at the bound: %q", got)
	}
	if got := clip("abcd", 3); got != "abc…" {
		t.Errorf("clip over the bound: %q", got)
	}
	if got := clip("가나", 4); got != "가…" {
		t.Errorf("clip inside a character: %q", got)
	}
}

// FuzzParseReport: no input makes the reader panic, and what it accepts satisfies the invariants it checks.
func FuzzParseReport(f *testing.F) {
	one := frameworkJSON("terraform", recordJSON, 1)
	for _, seed := range []string{one, "[" + one + "," + frameworkJSON("dockerfile", "", 0) + "]", "{}", "[]", "", "null",
		`{"passed": 0, "failed": 0, "skipped": 0, "parsing_errors": 0, "resource_count": 0, "checkov_version": "3.4.15"}`} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		reports, err := parseReport(data, version)
		if err != nil {
			return
		}
		seen := map[string]bool{}
		for _, r := range reports {
			if seen[r.CheckType] || r.Results == nil || r.Summary == nil || r.Summary.CheckovVersion != version {
				t.Fatalf("accepted an inconsistent report: %+v", r)
			}
			seen[r.CheckType] = true
			for _, rec := range r.Results.FailedChecks {
				if rec.CheckResult == nil || rec.CheckResult.Result != resultFailed || len(rec.FileLineRange) != 2 {
					t.Fatalf("accepted a malformed record: %+v", rec)
				}
			}
		}
	})
}
