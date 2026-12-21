package codeql

import (
	"strings"
	"testing"
)

const minimalRun = `{"tool":{"driver":{"name":"CodeQL","rules":[]}},"invocations":[{"executionSuccessful":true}],"results":[]}`

func minimal(run string) string { return `{"version":"2.1.0","runs":[` + run + `]}` }

func TestParseSARIFAcceptsMinimal(t *testing.T) {
	if _, err := parseSARIF([]byte(minimal(minimalRun))); err != nil {
		t.Fatal(err)
	}
}

func TestParseSARIFRefuses(t *testing.T) {
	for name, doc := range map[string]string{
		"empty":             ``,
		"not json":          `{`,
		"trailing data":     minimal(minimalRun) + ` {}`,
		"trailing garbage":  minimal(minimalRun) + `x`,
		"two documents":     minimal(minimalRun) + minimal(minimalRun),
		"invalid utf-8":     strings.Replace(minimal(minimalRun), "CodeQL", "Code\xffQL", 1),
		"duplicate key":     `{"version":"2.1.0","version":"2.1.0","runs":[` + minimalRun + `]}`,
		"duplicate nested":  minimal(`{"tool":{"driver":{"name":"CodeQL","name":"CodeQL"}},"invocations":[{"executionSuccessful":true}],"results":[]}`),
		"unknown field":     minimal(`{"tool":{"driver":{"name":"CodeQL"}},"invocations":[{"executionSuccessful":true}],"results":[],"surprise":1}`),
		"unknown in result": minimal(`{"tool":{"driver":{"name":"CodeQL"}},"invocations":[{"executionSuccessful":true}],"results":[{"ruleId":"a","hidden":true}]}`),
		"wrong version":     `{"version":"2.0.0","runs":[` + minimalRun + `]}`,
		"no runs":           `{"version":"2.1.0","runs":[]}`,
		"two runs":          `{"version":"2.1.0","runs":[` + minimalRun + `,` + minimalRun + `]}`,
		"other tool":        minimal(`{"tool":{"driver":{"name":"Other"}},"invocations":[{"executionSuccessful":true}],"results":[]}`),
		"no invocation":     minimal(`{"tool":{"driver":{"name":"CodeQL"}},"invocations":[],"results":[]}`),
		"no success flag":   minimal(`{"tool":{"driver":{"name":"CodeQL"}},"invocations":[{}],"results":[]}`),
		"no results":        minimal(`{"tool":{"driver":{"name":"CodeQL"}},"invocations":[{"executionSuccessful":true}]}`),
		"null results":      minimal(`{"tool":{"driver":{"name":"CodeQL"}},"invocations":[{"executionSuccessful":true}],"results":null}`),
		"wrong type":        minimal(`{"tool":{"driver":{"name":"CodeQL"}},"invocations":[{"executionSuccessful":"yes"}],"results":[]}`),
		"too deep":          minimal(`{"tool":{"driver":{"name":"CodeQL"}},"invocations":[{"executionSuccessful":true}],"results":[],"properties":` + strings.Repeat(`[`, maxDepth) + strings.Repeat(`]`, maxDepth) + `}`),
		"top level array":   `[]`,
	} {
		if _, err := parseSARIF([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Nesting just below the bound is accepted: the bound is not set lower than it says.
func TestParseSARIFDepthBound(t *testing.T) {
	inner := maxDepth - 3 // the run object is the third level
	doc := minimal(`{"tool":{"driver":{"name":"CodeQL"}},"invocations":[{"executionSuccessful":true}],"results":[],"properties":` + strings.Repeat(`[`, inner) + strings.Repeat(`]`, inner) + `}`)
	if _, err := parseSARIF([]byte(doc)); err != nil {
		t.Fatal(err)
	}
	doc = minimal(`{"tool":{"driver":{"name":"CodeQL"}},"invocations":[{"executionSuccessful":true}],"results":[],"properties":` + strings.Repeat(`[`, inner+1) + strings.Repeat(`]`, inner+1) + `}`)
	if _, err := parseSARIF([]byte(doc)); err == nil {
		t.Fatal("one level deeper was accepted")
	}
}

func TestParseSARIFSizeBound(t *testing.T) {
	if _, err := parseSARIF(make([]byte, maxSARIFBytes+1)); err == nil || !strings.Contains(err.Error(), "허용 크기") {
		t.Fatalf("%v", err)
	}
}

// Keys of different objects may repeat; only a key twice in one object is refused.
func TestCheckShapeDuplicatesArePerObject(t *testing.T) {
	if err := checkShape([]byte(`{"a":{"x":1},"b":{"x":2},"c":[{"x":1},{"x":2}]}`)); err != nil {
		t.Fatal(err)
	}
	if err := checkShape([]byte(`{"a":{"x":1},"c":[{"x":1,"x":2}]}`)); err == nil {
		t.Fatal("duplicate inside an array element accepted")
	}
}

// executionSuccessful false is an error, not a clean report.
func TestUnsuccessfulExecution(t *testing.T) {
	log, err := parseSARIF([]byte(minimal(`{"tool":{"driver":{"name":"CodeQL"}},"invocations":[{"executionSuccessful":false}],"results":[]}`)))
	if err != nil {
		t.Fatal(err)
	}
	js, _ := lookup("javascript")
	if _, err := convert(log, js, "", "", 10, ""); err == nil {
		t.Fatal("accepted")
	}
}

// A result naming a rule the report does not describe, or without a location, makes the report unusable.
func TestResultWithoutRuleOrLocation(t *testing.T) {
	js, _ := lookup("javascript")
	for name, results := range map[string]string{
		"unknown rule": `[{"ruleId":"js/x","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.js","uriBaseId":"%SRCROOT%"}}}]}]`,
		"no location":  `[{"ruleId":"js/a","message":{"text":"m"},"locations":[]}]`,
		"bad rule id":  `[{"ruleId":"js a\n","message":{"text":"m"},"locations":[]}]`,
		"no rule id":   `[{"message":{"text":"m"},"locations":[]}]`,
	} {
		log, err := parseSARIF([]byte(minimal(`{"tool":{"driver":{"name":"CodeQL","rules":[{"id":"js/a"}]}},"invocations":[{"executionSuccessful":true}],"results":` + results + `}`)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := convert(log, js, "", "", 10, ""); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The rule may also be named by index alone.
	log, _ := parseSARIF([]byte(minimal(`{"tool":{"driver":{"name":"CodeQL","rules":[{"id":"js/a","properties":{"security-severity":"7.5","tags":["external/cwe/cwe-079"]}}]}},"invocations":[{"executionSuccessful":true}],"results":[{"ruleIndex":0,"message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.js","uriBaseId":"%SRCROOT%"},"region":{"startLine":2}}}]}]}`)))
	c, err := convert(log, js, "", "", 10, "")
	if err != nil || len(c.findings) != 1 || c.findings[0].ID != "js/a" || c.findings[0].Severity != "high" || c.findings[0].CWE[0] != "CWE-79" {
		t.Fatalf("%v %+v", err, c)
	}
	// A rule property of the wrong type is refused rather than ignored.
	log, _ = parseSARIF([]byte(minimal(`{"tool":{"driver":{"name":"CodeQL","rules":[{"id":"js/a","properties":{"security-severity":7.5}}]}},"invocations":[{"executionSuccessful":true}],"results":[]}`)))
	if _, err := convert(log, js, "", "", 10, ""); err == nil {
		t.Fatal("numeric security-severity accepted")
	}
}

// A result outside the source root is still a finding, without a path.
func TestResultOutsideTheTree(t *testing.T) {
	js, _ := lookup("javascript")
	log, _ := parseSARIF([]byte(minimal(`{"tool":{"driver":{"name":"CodeQL","rules":[{"id":"js/a"}]}},"invocations":[{"executionSuccessful":true}],"results":[{"ruleId":"js/a","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"file:///etc/x.js"}}}]}]}`)))
	c, err := convert(log, js, "", "", 10, "")
	if err != nil || len(c.findings) != 1 || c.findings[0].Location.Path != "" || c.findings[0].Location.Resource == "" {
		t.Fatalf("%v %+v", err, c)
	}
}

// Notifications: level absent counts as warning; note and none are informational; errors are high.
func TestNotificationLevels(t *testing.T) {
	js, _ := lookup("javascript")
	log, err := parseSARIF([]byte(minimal(`{"tool":{"driver":{"name":"CodeQL"}},"invocations":[{"executionSuccessful":true,"toolExecutionNotifications":[
		{"message":{"text":"absent level"},"descriptor":{"id":"js/x/one"}},
		{"message":{"text":"an error at C:/work/src/a.js"},"level":"error","descriptor":{"id":"js/x/two"}},
		{"message":{"text":"just a note"},"level":"note","descriptor":{"id":"js/x/three"}},
		{"message":{"text":""},"level":"none","descriptor":{"id":"cli/platform"}},
		{"message":{"text":"bad"},"level":"error","descriptor":{"id":"js/diagnostics/extraction-errors"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.js","uriBaseId":"%SRCROOT%"}}}]},
		{"message":{"text":"meh"},"level":"note","descriptor":{"id":"js/diagnostics/extraction-warnings"}},
		{"message":{"text":""},"level":"none","descriptor":{"id":"js/diagnostics/successfully-extracted-files"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"b.js","uriBaseId":"%SRCROOT%"}}}]}
	]}],"results":[]}`)))
	if err != nil {
		t.Fatal(err)
	}
	c, err := convert(log, js, "", "", 10, "C:/work/src")
	if err != nil {
		t.Fatal(err)
	}
	notices := findingsWith(c.findings, gapToolNotice)
	if len(notices) != 2 || notices[0].Severity != "medium" || notices[1].Severity != "high" {
		t.Fatalf("notices: %+v", notices)
	}
	if !strings.Contains(notices[1].Description, "an error at a.js") || strings.Contains(notices[1].Description, "C:/work") {
		t.Errorf("source directory not taken out: %s", notices[1].Description)
	}
	errs := findingsWith(c.findings, gapExtractionErrors)
	if len(errs) != 1 || errs[0].Severity != "high" || !strings.Contains(errs[0].Description, "a.js") {
		t.Errorf("extraction errors: %+v", errs)
	}
	if c.informational != 3 || !c.extracted["b.js"] || len(c.extracted) != 1 {
		t.Errorf("informational %d extracted %v", c.informational, c.extracted)
	}
}

// The reader never panics, and whatever it accepts can be converted without panicking.
func FuzzParseSARIF(f *testing.F) {
	// The captured reports are too large to be useful seeds (a run explores few inputs a minute); a small
	// report with every part the converter reads stands in for them.
	f.Add([]byte(minimal(`{"tool":{"driver":{"name":"CodeQL","rules":[{"id":"js/a","shortDescription":{"text":"A"},"properties":{"security-severity":"7.5","tags":["external/cwe/cwe-079"],"precision":"high"}}]}},"invocations":[{"executionSuccessful":true,"toolExecutionNotifications":[{"message":{"text":"x"},"level":"error","descriptor":{"id":"js/diagnostics/extraction-errors"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.js","uriBaseId":"%SRCROOT%"}}}]},{"message":{"text":""},"level":"none","descriptor":{"id":"js/diagnostics/successfully-extracted-files"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"b.js","uriBaseId":"%SRCROOT%"}}}]}]}],"results":[{"ruleId":"js/a","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"canary/a.js","uriBaseId":"%SRCROOT%"},"region":{"startLine":2}}}],"partialFingerprints":{"primaryLocationLineHash":"ab:1"},"codeFlows":[{"threadFlows":[{"locations":[{"location":{"physicalLocation":{"artifactLocation":{"uri":"a.js","uriBaseId":"%SRCROOT%"},"region":{"startLine":1}}}}]}]}]}]}`)))
	f.Add([]byte(minimal(minimalRun)))
	f.Add([]byte(`{"a":[{"b":{}}]}`))
	js, _ := lookup("javascript")
	f.Fuzz(func(t *testing.T, data []byte) {
		log, err := parseSARIF(data)
		if err != nil {
			return
		}
		c, err := convert(log, js, "canary", "js/a", 50, "C:/work/src")
		if err != nil {
			return
		}
		for _, fd := range c.findings {
			if strings.ContainsAny(fd.Title+fd.Description+fd.Evidence, "\n\r\x1b") {
				t.Fatalf("control characters in %+v", fd)
			}
			if fd.Location.Path != "" && !safeRel(fd.Location.Path) {
				t.Fatalf("unsafe path %q", fd.Location.Path)
			}
		}
	})
}
