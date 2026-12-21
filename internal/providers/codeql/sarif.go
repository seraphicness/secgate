package codeql

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

// The SARIF reader. CodeQL's report is read strictly: valid UTF-8, one JSON document and nothing after it, no
// object with the same key twice, nesting no deeper than maxDepth, and no field that this reader does not know.
// The shapes below declare what CodeQL 2.27.7 writes with --format=sarif-latest (seen in its output); parts
// that are not interpreted are kept as raw JSON, so that their presence is still allowed and checked for
// duplicates. A field nobody declared makes the report unreadable: a newer CodeQL that writes something new
// is noticed instead of misread.

// maxDepth bounds the nesting of the report. CodeQL's deepest objects (a step of a code flow) sit at about 12.
const maxDepth = 64

// maxSARIFBytes bounds the report read into memory.
const maxSARIFBytes = 512 << 20

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool              sarifTool         `json:"tool"`
	Invocations       []invocation      `json:"invocations"`
	Artifacts         []json.RawMessage `json:"artifacts"`
	Results           []result          `json:"results"`
	ColumnKind        string            `json:"columnKind"`
	Properties        json.RawMessage   `json:"properties"`
	AutomationDetails json.RawMessage   `json:"automationDetails"`
	OriginalURIBases  json.RawMessage   `json:"originalUriBaseIds"`
	NewlineSequences  json.RawMessage   `json:"newlineSequences"`
}

type sarifTool struct {
	Driver     component   `json:"driver"`
	Extensions []component `json:"extensions"`
}

type component struct {
	Name            string            `json:"name"`
	Organization    string            `json:"organization"`
	SemanticVersion string            `json:"semanticVersion"`
	Notifications   []descriptor      `json:"notifications"`
	Rules           []descriptor      `json:"rules"`
	Locations       []json.RawMessage `json:"locations"`
}

type descriptor struct {
	ID                   string          `json:"id"`
	Name                 string          `json:"name"`
	ShortDescription     *text           `json:"shortDescription"`
	FullDescription      *text           `json:"fullDescription"`
	DefaultConfiguration *configuration  `json:"defaultConfiguration"`
	Help                 json.RawMessage `json:"help"`
	HelpURI              string          `json:"helpUri"`
	// Properties is an open property bag (SARIF 3.8): its keys are read one by one, others are allowed.
	Properties map[string]json.RawMessage `json:"properties"`
}

type configuration struct {
	Enabled *bool  `json:"enabled"`
	Level   string `json:"level"`
}

type text struct {
	Text     string          `json:"text"`
	Markdown string          `json:"markdown"`
	ID       string          `json:"id"`
	Args     json.RawMessage `json:"arguments"`
}

type invocation struct {
	ToolExecutionNotifications     []notification  `json:"toolExecutionNotifications"`
	ToolConfigurationNotifications []notification  `json:"toolConfigurationNotifications"`
	ExecutionSuccessful            *bool           `json:"executionSuccessful"`
	Properties                     json.RawMessage `json:"properties"`
}

type notification struct {
	Message    text            `json:"message"`
	Level      string          `json:"level"`
	Descriptor *reference      `json:"descriptor"`
	Locations  []location      `json:"locations"`
	Properties json.RawMessage `json:"properties"`
	TimeUTC    string          `json:"timeUtc"`
	Exception  json.RawMessage `json:"exception"`
}

type reference struct {
	ID            string          `json:"id"`
	Index         *int            `json:"index"`
	ToolComponent json.RawMessage `json:"toolComponent"`
}

type result struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           *int              `json:"ruleIndex"`
	Rule                *reference        `json:"rule"`
	Message             text              `json:"message"`
	Level               string            `json:"level"`
	Kind                string            `json:"kind"`
	Locations           []location        `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	CodeFlows           []codeFlow        `json:"codeFlows"`
	RelatedLocations    []location        `json:"relatedLocations"`
	Suppressions        json.RawMessage   `json:"suppressions"`
	BaselineState       string            `json:"baselineState"`
	Properties          json.RawMessage   `json:"properties"`
}

type location struct {
	ID               *int              `json:"id"`
	PhysicalLocation *physicalLocation `json:"physicalLocation"`
	Message          *text             `json:"message"`
	LogicalLocations json.RawMessage   `json:"logicalLocations"`
}

type physicalLocation struct {
	ArtifactLocation *artifactLocation `json:"artifactLocation"`
	Region           *region           `json:"region"`
	ContextRegion    json.RawMessage   `json:"contextRegion"`
}

type artifactLocation struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId"`
	Index     *int   `json:"index"`
}

type region struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn"`
	EndLine     int `json:"endLine"`
	EndColumn   int `json:"endColumn"`
}

type codeFlow struct {
	ThreadFlows []threadFlow    `json:"threadFlows"`
	Message     *text           `json:"message"`
	Properties  json.RawMessage `json:"properties"`
}

type threadFlow struct {
	Locations []threadFlowLocation `json:"locations"`
}

type threadFlowLocation struct {
	Location *location `json:"location"`
}

// parseSARIF reads a report.
func parseSARIF(data []byte) (*sarifLog, error) {
	if len(data) > maxSARIFBytes {
		return nil, fmt.Errorf("SARIF 보고서가 허용 크기(%d MB)를 넘어요", maxSARIFBytes>>20)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("SARIF 보고서가 올바른 UTF-8 이 아니에요")
	}
	if err := checkShape(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var log sarifLog
	if err := dec.Decode(&log); err != nil {
		return nil, fmt.Errorf("SARIF 보고서를 읽지 못했어요: %w", err)
	}
	if log.Version != "2.1.0" {
		return nil, fmt.Errorf("SARIF 버전 %q 는 읽을 수 없어요 (2.1.0 만 읽어요)", clipped(log.Version, 40))
	}
	if len(log.Runs) != 1 {
		return nil, fmt.Errorf("SARIF 보고서에 실행(run)이 %d개 있어요. 언어 하나를 분석한 보고서에는 하나만 있어야 해요", len(log.Runs))
	}
	run := &log.Runs[0]
	if run.Tool.Driver.Name != "CodeQL" {
		return nil, fmt.Errorf("SARIF 보고서를 쓴 도구가 CodeQL 이 아니에요 (%q)", clipped(run.Tool.Driver.Name, 40))
	}
	if len(run.Invocations) != 1 || run.Invocations[0].ExecutionSuccessful == nil {
		return nil, errors.New("SARIF 보고서에 실행 기록(invocation)이 없거나 하나가 아니에요")
	}
	if run.Results == nil {
		return nil, errors.New("SARIF 보고서에 결과 목록(results)이 없어요. 빈 목록과 없는 목록은 달라요")
	}
	return &log, nil
}

// checkShape walks the document token by token: one value, nothing after it, no duplicate key in an object,
// nesting bounded. encoding/json accepts duplicate keys (the last one wins) — a report that says two things
// at once is refused instead.
func checkShape(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	type frame struct {
		object bool
		keys   map[string]bool
		key    bool // the next token of an object is a key
	}
	var stack []*frame
	started := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("SARIF 보고서가 올바른 JSON 이 아니에요: %w", err)
		}
		if len(stack) == 0 {
			if started {
				return errors.New("SARIF 보고서 뒤에 다른 내용이 더 있어요")
			}
			started = true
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
				return errors.New("SARIF 보고서의 객체 키가 문자열이 아니에요")
			}
			if top.keys[k] {
				return fmt.Errorf("SARIF 보고서의 한 객체에 키 %q 가 두 번 있어요", clipped(k, 40))
			}
			top.keys[k] = true
			top.key = false
			continue
		}
		if top != nil && top.object {
			top.key = true
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				if len(stack) >= maxDepth {
					return fmt.Errorf("SARIF 보고서가 %d단계보다 깊게 중첩돼 있어요", maxDepth)
				}
				stack = append(stack, &frame{object: d == '{', keys: map[string]bool{}, key: d == '{'})
			case ']':
				stack = stack[:len(stack)-1]
			}
		}
	}
	if !started {
		return errors.New("SARIF 보고서가 비어 있어요")
	}
	return nil
}

// clipped bounds text quoted in an error message.
func clipped(s string, max int) string {
	return shown(s, max)
}
