package checkov

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

// The JSON report of the pinned Checkov (-o json). Its shape depends on how many frameworks produced results
// (run): a list of framework reports when two or more did, one framework report as a bare object when exactly
// one did, and a bare summary object when none did. Every field the pinned version writes is named below; a
// field it does not write is an error, so that a new version with a different report is noticed rather than
// half read.

// frameworkReport is the report of one framework ("check_type").
type frameworkReport struct {
	CheckType string   `json:"check_type"`
	Results   *results `json:"results"`
	Summary   *summary `json:"summary"`
	// URL is a sentence that advertises the commercial platform. It is not used.
	URL json.RawMessage `json:"url"`
}

type results struct {
	PassedChecks  []record `json:"passed_checks"`
	FailedChecks  []record `json:"failed_checks"`
	SkippedChecks []record `json:"skipped_checks"`
	// ParsingErrors are the paths of files the framework could not parse, as Checkov saw them.
	ParsingErrors []string `json:"parsing_errors"`
}

type summary struct {
	Passed         *int   `json:"passed"`
	Failed         *int   `json:"failed"`
	Skipped        *int   `json:"skipped"`
	ParsingErrors  *int   `json:"parsing_errors"`
	ResourceCount  *int   `json:"resource_count"`
	CheckovVersion string `json:"checkov_version"`
}

// record is one check applied to one resource.
type record struct {
	CheckID     string       `json:"check_id"`
	BCCheckID   *string      `json:"bc_check_id"`
	CheckName   string       `json:"check_name"`
	CheckResult *checkResult `json:"check_result"`
	// FilePath is relative to the scanned directory with a leading slash — except for some graph checks, which
	// give it absolute (run: CKV2_K8S_6 of the kustomize framework).
	FilePath      string  `json:"file_path"`
	FileAbsPath   string  `json:"file_abs_path"`
	RepoFilePath  string  `json:"repo_file_path"`
	FileLineRange []int   `json:"file_line_range"`
	Resource      string  `json:"resource"`
	CallerPath    *string `json:"caller_file_path"`
	CallerLines   []int   `json:"caller_file_line_range"`
	Severity      *string `json:"severity"`
	Guideline     *string `json:"guideline"`

	// Fields the pinned version writes that this provider does not use. code_block is null with --compact;
	// entity_tags, evaluations and details can carry text of the examined files and are never repeated.
	CodeBlock                 json.RawMessage `json:"code_block"`
	Evaluations               json.RawMessage `json:"evaluations"`
	CheckClass                json.RawMessage `json:"check_class"`
	FixedDefinition           json.RawMessage `json:"fixed_definition"`
	EntityTags                json.RawMessage `json:"entity_tags"`
	ResourceAddress           json.RawMessage `json:"resource_address"`
	BCCategory                json.RawMessage `json:"bc_category"`
	Benchmarks                json.RawMessage `json:"benchmarks"`
	Description               json.RawMessage `json:"description"`
	ShortDescription          json.RawMessage `json:"short_description"`
	VulnerabilityDetails      json.RawMessage `json:"vulnerability_details"`
	ConnectedNode             json.RawMessage `json:"connected_node"`
	Details                   json.RawMessage `json:"details"`
	CheckLen                  json.RawMessage `json:"check_len"`
	DefinitionContextFilePath json.RawMessage `json:"definition_context_file_path"`
	Breadcrumbs               json.RawMessage `json:"breadcrumbs"`
	Job                       json.RawMessage `json:"job"`
	Triggers                  json.RawMessage `json:"triggers"`
	WorkflowName              json.RawMessage `json:"workflow_name"`
}

type checkResult struct {
	Result string `json:"result"`
	// SuppressComment is the reason written beside a suppression: a string, or false when there is none.
	SuppressComment      json.RawMessage `json:"suppress_comment"`
	EvaluatedKeys        json.RawMessage `json:"evaluated_keys"`
	Entity               json.RawMessage `json:"entity"`
	ResultsConfiguration json.RawMessage `json:"results_configuration"`
}

// The values of check_result.result, by the list a record stands in.
const (
	resultPassed  = "PASSED"
	resultFailed  = "FAILED"
	resultSkipped = "SKIPPED"
)

// Bounds of the report reader.
const (
	// maxNesting bounds how deep the report may nest. A check result carries the configuration of the resource
	// it judged, which nests as deep as the examined file does; Checkov's own parsers stop far below this.
	maxNesting = 200
	// maxReports bounds the number of framework reports: there are fewer frameworks than that.
	maxReports = 64
)

// errNoResults is returned for a report that is a bare summary: no framework produced any result.
var errNoResults = errors.New("Checkov 의 보고서에 검사 결과가 하나도 없어요")

// parseReport reads Checkov's report strictly: valid UTF-8, no duplicate key, no unknown field, no trailing
// data, bounded nesting, every framework at most once, counts that agree with the lists, and the version that
// is pinned.
func parseReport(data []byte, version string) ([]frameworkReport, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("Checkov 의 보고서가 올바른 UTF-8 이 아니에요")
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("Checkov 가 보고서를 내지 않았어요 (표준 출력이 비어 있어요)")
	}
	if err := checkStructure(trimmed); err != nil {
		return nil, fmt.Errorf("Checkov 의 보고서를 읽을 수 없어요: %w", err)
	}
	var reports []frameworkReport
	switch trimmed[0] {
	case '[':
		if err := decodeStrict(trimmed, &reports); err != nil {
			return nil, err
		}
		if len(reports) < 2 {
			// The pinned version writes a single report as a bare object, never as a list of one.
			return nil, fmt.Errorf("Checkov 의 보고서가 예상과 다른 모양이에요 (프레임워크 %d개짜리 목록)", len(reports))
		}
	case '{':
		var probe map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &probe); err != nil {
			return nil, fmt.Errorf("Checkov 의 보고서를 읽을 수 없어요: %w", err)
		}
		if _, ok := probe["check_type"]; !ok {
			var bare summary
			if err := decodeStrict(trimmed, &bare); err != nil {
				return nil, err
			}
			if err := bare.complete(version); err != nil {
				return nil, err
			}
			if *bare.Passed+*bare.Failed+*bare.Skipped+*bare.ParsingErrors != 0 {
				return nil, errors.New("Checkov 의 보고서가 결과 없이 요약만 있는데, 요약에는 결과가 있다고 적혀 있어요")
			}
			return nil, errNoResults
		}
		var one frameworkReport
		if err := decodeStrict(trimmed, &one); err != nil {
			return nil, err
		}
		reports = []frameworkReport{one}
	default:
		return nil, errors.New("Checkov 의 보고서가 JSON 배열이나 객체가 아니에요")
	}
	if len(reports) > maxReports {
		return nil, fmt.Errorf("Checkov 의 보고서에 프레임워크가 너무 많아요 (%d개)", len(reports))
	}
	seen := make(map[string]bool, len(reports))
	for i := range reports {
		r := &reports[i]
		if err := r.validate(version); err != nil {
			return nil, err
		}
		if seen[r.CheckType] {
			return nil, fmt.Errorf("Checkov 의 보고서에 프레임워크 %q 가 두 번 나와요", r.CheckType)
		}
		seen[r.CheckType] = true
	}
	return reports, nil
}

func decodeStrict(data []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("Checkov 의 보고서를 읽을 수 없어요: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("Checkov 의 보고서 뒤에 다른 내용이 더 있어요")
	}
	return nil
}

func (s *summary) complete(version string) error {
	if s.Passed == nil || s.Failed == nil || s.Skipped == nil || s.ParsingErrors == nil || s.ResourceCount == nil {
		return errors.New("Checkov 의 보고서 요약에 빠진 항목이 있어요")
	}
	if *s.Passed < 0 || *s.Failed < 0 || *s.Skipped < 0 || *s.ParsingErrors < 0 || *s.ResourceCount < 0 {
		return errors.New("Checkov 의 보고서 요약에 음수가 있어요")
	}
	if s.CheckovVersion != version {
		return fmt.Errorf("보고서를 쓴 Checkov 의 버전(%q)이 고정한 버전(%s)과 달라요", clip(s.CheckovVersion, 40), version)
	}
	return nil
}

func (r *frameworkReport) validate(version string) error {
	if r.CheckType == "" || len(r.CheckType) > 64 {
		return errors.New("Checkov 의 보고서에 프레임워크 이름이 없거나 너무 길어요")
	}
	if r.Results == nil || r.Summary == nil {
		return fmt.Errorf("Checkov 의 %s 보고서에 결과나 요약이 없어요", r.CheckType)
	}
	if err := r.Summary.complete(version); err != nil {
		return err
	}
	res := r.Results
	if len(res.PassedChecks) != *r.Summary.Passed || len(res.FailedChecks) != *r.Summary.Failed ||
		len(res.SkippedChecks) != *r.Summary.Skipped || len(res.ParsingErrors) != *r.Summary.ParsingErrors {
		return fmt.Errorf("Checkov 의 %s 보고서에서 요약의 개수와 실제 결과의 개수가 달라요", r.CheckType)
	}
	for _, list := range []struct {
		records []record
		want    string
	}{{res.PassedChecks, resultPassed}, {res.FailedChecks, resultFailed}, {res.SkippedChecks, resultSkipped}} {
		for i := range list.records {
			if err := list.records[i].validate(list.want); err != nil {
				return fmt.Errorf("Checkov 의 %s 보고서: %w", r.CheckType, err)
			}
		}
	}
	for _, p := range res.ParsingErrors {
		if p == "" {
			return fmt.Errorf("Checkov 의 %s 보고서에 빈 경로의 구문 오류가 있어요", r.CheckType)
		}
	}
	return nil
}

func (rec *record) validate(want string) error {
	if rec.CheckID == "" || len(rec.CheckID) > 100 {
		return errors.New("검사 id 가 없거나 너무 긴 결과가 있어요")
	}
	if rec.CheckResult == nil || rec.CheckResult.Result != want {
		return fmt.Errorf("검사 %s 의 결과가 그 결과가 들어 있는 목록(%s)과 맞지 않아요", clip(rec.CheckID, 100), want)
	}
	if rec.FilePath == "" {
		return fmt.Errorf("검사 %s 의 결과에 파일 경로가 없어요", rec.CheckID)
	}
	if len(rec.FileLineRange) != 2 || rec.FileLineRange[0] < 0 || rec.FileLineRange[1] < rec.FileLineRange[0] {
		return fmt.Errorf("검사 %s 의 결과에 있는 줄 범위가 올바르지 않아요", rec.CheckID)
	}
	if rec.CallerLines != nil && (len(rec.CallerLines) != 2 || rec.CallerLines[0] < 0 || rec.CallerLines[1] < rec.CallerLines[0]) {
		return fmt.Errorf("검사 %s 의 결과에 있는 호출 위치의 줄 범위가 올바르지 않아요", rec.CheckID)
	}
	return nil
}

// checkStructure walks the document once, before it is decoded, to refuse what encoding/json lets through:
// a key repeated in one object (the decoder keeps the last one) and nesting without bound.
func checkStructure(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	type frame struct {
		object bool
		keys   map[string]bool
		// wantKey is true in an object when the next token is a key.
		wantKey bool
	}
	var stack []frame
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if n := len(stack); n > 0 && stack[n-1].object && stack[n-1].wantKey {
			if key, ok := tok.(string); ok {
				if stack[n-1].keys[key] {
					return fmt.Errorf("키 %q 가 한 객체 안에 두 번 나와요", clip(key, 60))
				}
				stack[n-1].keys[key] = true
				stack[n-1].wantKey = false
				continue
			}
		}
		switch tok {
		case json.Delim('{'), json.Delim('['):
			if len(stack) >= maxNesting {
				return fmt.Errorf("%d단계보다 깊게 중첩돼 있어요", maxNesting)
			}
			if n := len(stack); n > 0 && stack[n-1].object {
				stack[n-1].wantKey = true
			}
			if tok == json.Delim('{') {
				stack = append(stack, frame{object: true, keys: make(map[string]bool), wantKey: true})
			} else {
				stack = append(stack, frame{})
			}
		case json.Delim('}'), json.Delim(']'):
			stack = stack[:len(stack)-1]
		default:
			if n := len(stack); n > 0 && stack[n-1].object {
				stack[n-1].wantKey = true
			}
		}
		if len(stack) == 0 && dec.More() {
			return errors.New("보고서 뒤에 다른 내용이 더 있어요")
		}
	}
	if len(stack) != 0 {
		return errors.New("보고서가 중간에 끝났어요")
	}
	return nil
}

// clip bounds text taken from the report to n bytes, on a character boundary.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}
