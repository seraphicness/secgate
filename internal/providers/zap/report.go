package zap

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"unicode/utf8"
)

// ZAP's "traditional-json" report, read strictly: every field of the pinned version's report is known, an
// unknown field, a duplicated key, a value of the wrong type, invalid UTF-8, trailing data or a nesting deeper
// than the report ever has is an error. A report secgate cannot read completely is not a clean report.

// maxReportBytes bounds the report read into memory.
const maxReportBytes = 64 << 20

// maxDepth bounds the nesting of the report (the real report nests 5 deep).
const maxDepth = 12

type zapReport struct {
	ProgramName string       `json:"@programName"`
	Version     string       `json:"@version"`
	Generated   string       `json:"@generated"`
	Created     string       `json:"created"`
	Insights    []zapInsight `json:"insights"`
	Site        []zapSite    `json:"site"`
	Sequences   []struct{}   `json:"sequences"`
}

type zapInsight struct {
	Level       string `json:"level"`
	Reason      string `json:"reason"`
	Site        string `json:"site"`
	Key         string `json:"key"`
	Description string `json:"description"`
	Statistic   string `json:"statistic"`
}

type zapSite struct {
	Name   string     `json:"@name"`
	Host   string     `json:"@host"`
	Port   string     `json:"@port"`
	SSL    string     `json:"@ssl"`
	Alerts []zapAlert `json:"alerts"`
}

type zapAlert struct {
	PluginID   string        `json:"pluginid"`
	AlertRef   string        `json:"alertRef"`
	Alert      string        `json:"alert"`
	Name       string        `json:"name"`
	RiskCode   string        `json:"riskcode"`
	Confidence string        `json:"confidence"`
	RiskDesc   string        `json:"riskdesc"`
	Desc       string        `json:"desc"`
	Instances  []zapInstance `json:"instances"`
	Count      string        `json:"count"`
	Systemic   bool          `json:"systemic"`
	Solution   string        `json:"solution"`
	OtherInfo  string        `json:"otherinfo"`
	Reference  string        `json:"reference"`
	CWEID      string        `json:"cweid"`
	WASCID     string        `json:"wascid"`
	SourceID   string        `json:"sourceid"`
}

type zapInstance struct {
	ID        string `json:"id"`
	URI       string `json:"uri"`
	NodeName  string `json:"nodeName"`
	Method    string `json:"method"`
	Param     string `json:"param"`
	Attack    string `json:"attack"`
	Evidence  string `json:"evidence"`
	OtherInfo string `json:"otherinfo"`
}

var (
	digits    = regexp.MustCompile(`^[0-9]{1,7}$`)
	signedNum = regexp.MustCompile(`^-?[0-9]{1,7}$`)
	alertRef  = regexp.MustCompile(`^[0-9]{1,7}(-[0-9]{1,4})?$`)
	methodTok = regexp.MustCompile(`^[A-Z]{1,16}$`)
)

// parseReport reads a report. version is the ZAP version the report must name.
func parseReport(r io.Reader, version string) (*zapReport, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxReportBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxReportBytes {
		return nil, fmt.Errorf("ZAP 보고서가 %d 바이트보다 커요", maxReportBytes)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("ZAP 보고서가 올바른 UTF-8 이 아니에요")
	}
	if err := checkShape(data); err != nil {
		return nil, fmt.Errorf("ZAP 보고서를 읽지 못했어요: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var rep zapReport
	if err := dec.Decode(&rep); err != nil {
		return nil, fmt.Errorf("ZAP 보고서를 읽지 못했어요: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("ZAP 보고서 뒤에 다른 내용이 붙어 있어요")
	}
	if err := rep.validate(version); err != nil {
		return nil, fmt.Errorf("ZAP 보고서가 예상과 달라요: %w", err)
	}
	return &rep, nil
}

func (rep *zapReport) validate(version string) error {
	if rep.ProgramName != "ZAP" {
		return fmt.Errorf("@programName 이 %q 예요", clipText(rep.ProgramName, 40))
	}
	if rep.Version != version {
		return fmt.Errorf("@version 이 고정한 %s 가 아니라 %q 예요", version, clipText(rep.Version, 40))
	}
	if rep.Site == nil || rep.Insights == nil {
		return errors.New("site 나 insights 가 없어요")
	}
	for i, s := range rep.Site {
		if s.Name == "" || s.Alerts == nil {
			return fmt.Errorf("site[%d] 에 이름이나 alerts 가 없어요", i)
		}
		if s.SSL != "true" && s.SSL != "false" {
			return fmt.Errorf("site[%d] 의 @ssl 이 %q 예요", i, clipText(s.SSL, 20))
		}
		if !digits.MatchString(s.Port) {
			return fmt.Errorf("site[%d] 의 @port 가 숫자가 아니에요", i)
		}
		for j, a := range s.Alerts {
			at := fmt.Sprintf("site[%d].alerts[%d]", i, j)
			switch {
			case !digits.MatchString(a.PluginID):
				return fmt.Errorf("%s: pluginid 가 숫자가 아니에요", at)
			case !alertRef.MatchString(a.AlertRef):
				return fmt.Errorf("%s: alertRef 가 올바르지 않아요", at)
			case a.RiskCode < "0" || a.RiskCode > "3" || len(a.RiskCode) != 1:
				return fmt.Errorf("%s: riskcode %q 는 0–3 이 아니에요", at, clipText(a.RiskCode, 10))
			case a.Confidence < "0" || a.Confidence > "4" || len(a.Confidence) != 1:
				return fmt.Errorf("%s: confidence %q 는 0–4 가 아니에요", at, clipText(a.Confidence, 10))
			case !signedNum.MatchString(a.CWEID) || !signedNum.MatchString(a.WASCID):
				return fmt.Errorf("%s: cweid 나 wascid 가 숫자가 아니에요", at)
			case !digits.MatchString(a.Count):
				return fmt.Errorf("%s: count 가 숫자가 아니에요", at)
			case a.Name == "" || a.Instances == nil:
				return fmt.Errorf("%s: name 이나 instances 가 없어요", at)
			}
			if a.AlertRef != a.PluginID && !hasPrefixDash(a.AlertRef, a.PluginID) {
				return fmt.Errorf("%s: alertRef 가 pluginid 와 맞지 않아요", at)
			}
			if n, _ := strconv.Atoi(a.Count); n < len(a.Instances) {
				return fmt.Errorf("%s: count 가 나열된 instances 보다 작아요", at)
			}
			for k, in := range a.Instances {
				if !methodTok.MatchString(in.Method) || in.URI == "" {
					return fmt.Errorf("%s.instances[%d]: method 나 uri 가 올바르지 않아요", at, k)
				}
			}
		}
	}
	return nil
}

func hasPrefixDash(ref, plugin string) bool {
	return len(ref) > len(plugin) && ref[:len(plugin)] == plugin && ref[len(plugin)] == '-'
}

// checkShape walks the document token by token: duplicate keys and excessive nesting are refused, which the
// standard decoder would let pass (it keeps the last of two equal keys).
func checkShape(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	type frame struct {
		object bool
		keys   map[string]bool
		expect bool // in an object: the next string is a key
	}
	var stack []*frame
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if top != nil && top.object && top.expect {
			if key, ok := tok.(string); ok {
				if top.keys[key] {
					return fmt.Errorf("키 %q 가 두 번 있어요", clipText(key, 40))
				}
				top.keys[key] = true
				top.expect = false
				continue
			}
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{', '[':
				if len(stack) >= maxDepth {
					return errors.New("중첩이 너무 깊어요")
				}
				if top != nil && top.object {
					top.expect = true
				}
				stack = append(stack, &frame{object: t == '{', keys: map[string]bool{}, expect: t == '{'})
			case '}', ']':
				stack = stack[:len(stack)-1]
			}
		default:
			if top != nil && top.object {
				top.expect = true
			}
		}
		if len(stack) == 0 && tok != nil {
			if d, ok := tok.(json.Delim); ok && (d == '}' || d == ']') {
				if dec.More() {
					return errors.New("문서 뒤에 다른 내용이 있어요")
				}
			}
		}
	}
	return nil
}
