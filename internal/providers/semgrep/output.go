package semgrep

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

// The shape of Semgrep's JSON report ("semgrep scan --json"), as far as this provider accepts it. It follows
// cli_output in semgrep_output_v1 of the pinned version (the generated module
// semgrep/semgrep_interfaces/semgrep_output_v1.py inside the pinned image: classes CliOutput, CliMatch,
// CliMatchExtra, CliError, ErrorSpan, Position, ScannedAndSkipped, SkippedTarget, SkippedRule, SkipReason,
// ErrorType, MatchSeverity, ErrorSeverity). Fields the provider does not use but that a normal run carries are
// accepted as raw JSON; fields the open-source engine has no business writing (supply-chain, secrets,
// historical scans, MCP scans, subprojects) make the report unacceptable, as does any field not named here.

type output struct {
	Version                string          `json:"version"`
	Results                []match         `json:"results"`
	Errors                 []cliError      `json:"errors"`
	Paths                  *paths          `json:"paths"`
	Time                   json.RawMessage `json:"time"`
	Explanations           json.RawMessage `json:"explanations"`
	RulesByEngine          json.RawMessage `json:"rules_by_engine"`
	EngineRequested        *string         `json:"engine_requested"`
	InterfileLanguagesUsed json.RawMessage `json:"interfile_languages_used"`
	SkippedRules           []skippedRule   `json:"skipped_rules"`
	Subprojects            json.RawMessage `json:"subprojects"`
	MCPScanResults         json.RawMessage `json:"mcp_scan_results"`
	ProfilingResults       json.RawMessage `json:"profiling_results"`
}

type position struct {
	Line   *int `json:"line"`
	Col    *int `json:"col"`
	Offset *int `json:"offset"`
}

type match struct {
	CheckID *string   `json:"check_id"`
	Path    *string   `json:"path"`
	Start   *position `json:"start"`
	End     *position `json:"end"`
	Extra   *extra    `json:"extra"`
}

type extra struct {
	Message         *string         `json:"message"`
	Metadata        json.RawMessage `json:"metadata"`
	Severity        *string         `json:"severity"`
	Fingerprint     *string         `json:"fingerprint"`
	Lines           *string         `json:"lines"`
	Metavars        json.RawMessage `json:"metavars"`
	Fix             *string         `json:"fix"`
	FixedLines      json.RawMessage `json:"fixed_lines"`
	IsIgnored       *bool           `json:"is_ignored"`
	ScaInfo         json.RawMessage `json:"sca_info"`
	ValidationState *string         `json:"validation_state"`
	HistoricalInfo  json.RawMessage `json:"historical_info"`
	SecretHash      json.RawMessage `json:"secret_hash"`
	DataflowTrace   json.RawMessage `json:"dataflow_trace"`
	EngineKind      *string         `json:"engine_kind"`
	ExtraExtra      json.RawMessage `json:"extra_extra"`
}

type cliError struct {
	Code     *int            `json:"code"`
	Level    *string         `json:"level"`
	Type     json.RawMessage `json:"type"`
	RuleID   *string         `json:"rule_id"`
	Message  *string         `json:"message"`
	Path     *string         `json:"path"`
	LongMsg  *string         `json:"long_msg"`
	ShortMsg *string         `json:"short_msg"`
	Spans    []errorSpan     `json:"spans"`
	Help     *string         `json:"help"`
}

type errorSpan struct {
	File         *string         `json:"file"`
	Start        *position       `json:"start"`
	End          *position       `json:"end"`
	SourceHash   json.RawMessage `json:"source_hash"`
	ConfigStart  json.RawMessage `json:"config_start"`
	ConfigEnd    json.RawMessage `json:"config_end"`
	ConfigPath   json.RawMessage `json:"config_path"`
	ContextStart json.RawMessage `json:"context_start"`
	ContextEnd   json.RawMessage `json:"context_end"`
}

type paths struct {
	Scanned []string        `json:"scanned"`
	Skipped []skippedTarget `json:"skipped"`
}

type skippedTarget struct {
	Path    *string `json:"path"`
	Reason  *string `json:"reason"`
	Details *string `json:"details"`
	RuleID  *string `json:"rule_id"`
}

type skippedRule struct {
	RuleID   *string   `json:"rule_id"`
	Details  *string   `json:"details"`
	Position *position `json:"position"`
}

// Words of the pinned version's enumerations (see the classes named above).
var (
	matchSeverities = map[string]bool{
		"ERROR": true, "WARNING": true, "EXPERIMENT": true, "INVENTORY": true,
		"CRITICAL": true, "HIGH": true, "MEDIUM": true, "LOW": true, "INFO": true,
	}
	errorLevels = map[string]bool{"error": true, "warn": true, "info": true}
	skipReasons = map[string]bool{
		"always_skipped": true, "semgrepignore_patterns_match": true, "cli_include_flags_do_not_match": true,
		"cli_exclude_flags_match": true, "exceeded_size_limit": true, "analysis_failed_parser_or_internal_error": true,
		"excluded_by_config": true, "wrong_language": true, "too_big": true, "minified": true, "binary": true,
		"irrelevant_rule": true, "too_many_matches": true, "Gitignore_patterns_match": true, "Dotfile": true,
		"Nonexistent_file": true, "insufficient_permissions": true,
	}
	// errorTypes are the plain (string) error types. fileErrors are those that concern one file: the file
	// was examined in part. The others concern the run or a rule: a run with one of them does not count.
	errorTypes = map[string]bool{
		"Lexical error": true, "Syntax error": true, "Other syntax error": true, "AST builder error": true,
		"Rule parse error": true, "SemgrepWarning": true, "SemgrepError": true, "InvalidRuleSchemaError": true,
		"UnknownLanguageError": true, "Invalid YAML": true, "Internal matching error": true,
		"Semgrep match found": true, "Too many matches": true, "Fatal error": true, "Timeout": true,
		"Out of memory": true, "Fixpoint timeout": true, "Stack overflow": true,
		"Timeout during interfile analysis": true, "OOM during interfile analysis": true, "Missing plugin": true,
		"Pattern parse error": true, "Incompatible rule": true,
	}
	// errorConstructors are the error types written as ["<name>", <payload>].
	errorConstructors = map[string]bool{
		"PatternParseError": true, "PartialParsing": true, "IncompatibleRule": true, "DependencyResolutionError": true,
	}
	fileErrors = map[string]bool{
		"Lexical error": true, "Syntax error": true, "Other syntax error": true, "AST builder error": true,
		"PartialParsing": true, "Internal matching error": true, "Too many matches": true, "Timeout": true,
		"Out of memory": true, "Fixpoint timeout": true, "Stack overflow": true,
	}
)

// Bounds on the report.
const (
	maxReportBytes = 256 << 20
	maxJSONDepth   = 64
)

// parseOutput reads a report strictly: valid UTF-8, one JSON value, no duplicate key at any depth, no nesting
// deeper than maxJSONDepth, no field this provider does not know, every field it needs present and of its
// kind, every enumerated word one of the pinned version's.
func parseOutput(data []byte) (*output, error) {
	if len(data) > maxReportBytes {
		return nil, fmt.Errorf("보고서가 %d 바이트를 넘어요", maxReportBytes)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("보고서가 UTF-8 이 아니에요")
	}
	if err := checkJSON(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var out output
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("보고서 형식이 예상과 달라요: %w", err)
	}
	if err := out.validate(); err != nil {
		return nil, fmt.Errorf("보고서 형식이 예상과 달라요: %w", err)
	}
	return &out, nil
}

// checkJSON walks the token stream once: one value, nothing after it, no key twice in one object, bounded
// nesting.
func checkJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	type frame struct {
		object bool
		keys   map[string]bool
		key    bool // the next token of an object is a key
	}
	var stack []*frame
	values := 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("보고서가 올바른 JSON 이 아니에요: %w", err)
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if top != nil && top.object && top.key {
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:len(stack)-1]
				continue
			}
			k, ok := tok.(string)
			if !ok {
				return errors.New("보고서가 올바른 JSON 이 아니에요")
			}
			if top.keys[k] {
				return fmt.Errorf("보고서에 같은 키 %q 가 한 객체에 두 번 나와요", clean(k, 60))
			}
			top.keys[k] = true
			top.key = false
			continue
		}
		if top == nil {
			values++
		}
		if top != nil && top.object {
			top.key = true
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				if len(stack) >= maxJSONDepth {
					return errors.New("보고서가 너무 깊게 중첩돼 있어요")
				}
				stack = append(stack, &frame{object: d == '{', keys: map[string]bool{}, key: d == '{'})
			case ']':
				stack = stack[:len(stack)-1]
				if len(stack) > 0 && stack[len(stack)-1].object {
					stack[len(stack)-1].key = true
				}
			}
		}
	}
	if values != 1 || len(stack) != 0 {
		return errors.New("보고서가 비었거나, 끝나지 않았거나, 뒤에 다른 내용이 더 있어요")
	}
	return nil
}

func (p *position) valid() bool {
	return p != nil && p.Line != nil && p.Col != nil && *p.Line >= 1 && *p.Col >= 1 && (p.Offset == nil || *p.Offset >= 0)
}

func (p *position) offset() int {
	if p.Offset == nil {
		return 0
	}
	return *p.Offset
}

func (o *output) validate() error {
	if o.Results == nil || o.Errors == nil || o.Paths == nil || o.Paths.Scanned == nil {
		return errors.New("results, errors, paths.scanned 가 모두 있어야 해요")
	}
	for name, raw := range map[string]json.RawMessage{
		"explanations": o.Explanations, "subprojects": o.Subprojects, "mcp_scan_results": o.MCPScanResults,
	} {
		if len(raw) > 0 && string(raw) != "null" {
			return fmt.Errorf("이 실행에서 나올 수 없는 %s 가 있어요", name)
		}
	}
	if o.EngineRequested != nil && *o.EngineRequested != "OSS" {
		return fmt.Errorf("엔진이 %q 예요 (OSS 여야 해요)", clean(*o.EngineRequested, 40))
	}
	for i, m := range o.Results {
		if m.CheckID == nil || m.Path == nil || !m.Start.valid() || !m.End.valid() || m.Extra == nil {
			return fmt.Errorf("results[%d] 에 필요한 값이 없어요", i)
		}
		e := m.Extra
		if e.Message == nil || e.Severity == nil || e.Fingerprint == nil || e.Lines == nil || len(e.Metadata) == 0 {
			return fmt.Errorf("results[%d].extra 에 필요한 값이 없어요", i)
		}
		if !matchSeverities[*e.Severity] {
			return fmt.Errorf("results[%d] 의 심각도 %q 를 몰라요", i, clean(*e.Severity, 40))
		}
		for name, raw := range map[string]json.RawMessage{"sca_info": e.ScaInfo, "historical_info": e.HistoricalInfo, "secret_hash": e.SecretHash} {
			if len(raw) > 0 && string(raw) != "null" {
				return fmt.Errorf("results[%d] 에 이 실행에서 나올 수 없는 %s 가 있어요", i, name)
			}
		}
		if e.EngineKind != nil && *e.EngineKind != "OSS" {
			return fmt.Errorf("results[%d] 의 엔진이 %q 예요 (OSS 여야 해요)", i, clean(*e.EngineKind, 40))
		}
		if *m.End.Line < *m.Start.Line || m.End.offset() < m.Start.offset() {
			return fmt.Errorf("results[%d] 의 끝이 시작보다 앞이에요", i)
		}
		if err := checkMetadata(e.Metadata); err != nil {
			return fmt.Errorf("results[%d].extra.metadata: %w", i, err)
		}
	}
	for i, e := range o.Errors {
		if e.Code == nil || e.Level == nil || len(e.Type) == 0 {
			return fmt.Errorf("errors[%d] 에 필요한 값이 없어요", i)
		}
		if !errorLevels[*e.Level] {
			return fmt.Errorf("errors[%d] 의 수준 %q 를 몰라요", i, clean(*e.Level, 40))
		}
		if _, err := errorKind(e.Type); err != nil {
			return fmt.Errorf("errors[%d]: %w", i, err)
		}
		for j, s := range e.Spans {
			if s.File == nil || !s.Start.valid() || !s.End.valid() {
				return fmt.Errorf("errors[%d].spans[%d] 에 필요한 값이 없어요", i, j)
			}
		}
	}
	for i, s := range o.Paths.Skipped {
		if s.Path == nil || s.Reason == nil {
			return fmt.Errorf("paths.skipped[%d] 에 필요한 값이 없어요", i)
		}
		if !skipReasons[*s.Reason] {
			return fmt.Errorf("paths.skipped[%d] 의 이유 %q 를 몰라요", i, clean(*s.Reason, 40))
		}
	}
	for i, r := range o.SkippedRules {
		if r.RuleID == nil || r.Details == nil || !r.Position.valid() {
			return fmt.Errorf("skipped_rules[%d] 에 필요한 값이 없어요", i)
		}
	}
	return nil
}

// errorKind names an error type: the string itself, or the constructor of a ["<name>", <payload>] pair.
func errorKind(raw json.RawMessage) (string, error) {
	var word string
	if err := json.Unmarshal(raw, &word); err == nil {
		if !errorTypes[word] {
			return "", fmt.Errorf("오류 종류 %q 를 몰라요", clean(word, 60))
		}
		return word, nil
	}
	var pair []json.RawMessage
	if err := json.Unmarshal(raw, &pair); err != nil || len(pair) != 2 {
		return "", errors.New("오류 종류가 글자도 [이름, 내용] 쌍도 아니에요")
	}
	if err := json.Unmarshal(pair[0], &word); err != nil || !errorConstructors[word] {
		return "", fmt.Errorf("오류 종류 %q 를 몰라요", clean(string(pair[0]), 60))
	}
	return word, nil
}

// meta is what the provider takes from a rule's metadata. The metadata is the rule author's; its keys are
// free, but the ones read here must have the kinds Semgrep's own rules give them.
type meta struct {
	cwe        []string
	owasp      []string
	refs       []string
	confidence string
}

func checkMetadata(raw json.RawMessage) error {
	_, err := readMetadata(raw)
	return err
}

func readMetadata(raw json.RawMessage) (meta, error) {
	var m meta
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return m, errors.New("객체가 아니에요")
	}
	var err error
	if m.cwe, err = stringOrList(fields["cwe"]); err != nil {
		return m, fmt.Errorf("cwe: %w", err)
	}
	if m.owasp, err = stringOrList(fields["owasp"]); err != nil {
		return m, fmt.Errorf("owasp: %w", err)
	}
	if m.refs, err = stringOrList(fields["references"]); err != nil {
		return m, fmt.Errorf("references: %w", err)
	}
	if c := fields["confidence"]; len(c) > 0 && string(c) != "null" {
		var s string
		if err := json.Unmarshal(c, &s); err != nil {
			return m, errors.New("confidence 가 글자가 아니에요")
		}
		switch s {
		case "HIGH", "MEDIUM", "LOW":
			m.confidence = map[string]string{"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}[s]
		default:
			return m, fmt.Errorf("confidence %q 를 몰라요 (HIGH, MEDIUM, LOW)", clean(s, 40))
		}
	}
	return m, nil
}

// stringOrList reads a value that rule authors write either as one string or as a list of strings.
func stringOrList(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		return []string{one}, nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, errors.New("글자나 글자 목록이 아니에요")
	}
	return list, nil
}
