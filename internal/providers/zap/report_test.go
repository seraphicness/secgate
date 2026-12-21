package zap

import (
	"bytes"
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/redact"
)

func recordedReport(t testing.TB) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "reports", "active-2.17.1.json"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// The report recorded from the pinned ZAP (active scan of the test application) is read in full.
func TestParseRecordedReport(t *testing.T) {
	rep, err := parseReport(bytes.NewReader(recordedReport(t)), "2.17.1")
	if err != nil {
		t.Fatal(err)
	}
	var all []core.Finding
	for _, s := range rep.Site {
		for _, a := range s.Alerts {
			fs, _ := alertFindings("stage", a, redact.New())
			all = append(all, fs...)
		}
	}
	want := map[string]struct {
		check string
		sev   core.Severity
		cwe   string
	}{
		"zap.40012":   {DASTActive.ID, core.SeverityHigh, "CWE-79"},
		"zap.40018":   {DASTActive.ID, core.SeverityMedium, "CWE-89"}, // High risk, Low confidence
		"zap.10202":   {DASTPassive.ID, core.SeverityLow, "CWE-352"},
		"zap.10038-1": {DASTPassive.ID, core.SeverityMedium, "CWE-693"},
		"zap.10021":   {DASTPassive.ID, core.SeverityLow, "CWE-693"},
	}
	found := map[string]bool{}
	for _, f := range all {
		f.Provider = ID
		if err := f.Normalize(); err != nil {
			t.Fatalf("%s: %v", f.ID, err)
		}
		if w, ok := want[f.ID]; ok {
			found[f.ID] = true
			if f.Check != w.check || f.Severity != w.sev || len(f.CWE) == 0 || f.CWE[0] != w.cwe {
				t.Errorf("%s: check %s severity %s cwe %v", f.ID, f.Check, f.Severity, f.CWE)
			}
		}
		if strings.Contains(f.Location.URL, "scrIpt") || strings.Contains(f.Location.URL, "%3C") {
			t.Errorf("%s: query value repeated in the location %q", f.ID, f.Location.URL)
		}
		if !strings.Contains(f.Description, "WASC-") {
			t.Errorf("%s: no WASC id", f.ID)
		}
	}
	for id := range want {
		if !found[id] {
			t.Errorf("%s not read from the recorded report", id)
		}
	}
}

func TestParseReportRejects(t *testing.T) {
	good := string(recordedReport(t))
	cases := map[string]string{
		"duplicate key":   strings.Replace(good, `"@programName": "ZAP",`, `"@programName": "ZAP", "@programName": "ZAP",`, 1),
		"unknown field":   strings.Replace(good, `"@programName": "ZAP",`, `"@programName": "ZAP", "extra": 1,`, 1),
		"other version":   strings.Replace(good, `"@version": "2.17.1"`, `"@version": "2.16.0"`, 1),
		"other program":   strings.Replace(good, `"@programName": "ZAP"`, `"@programName": "ZAPX"`, 1),
		"trailing data":   good + "{}",
		"risk out of set": strings.Replace(good, `"riskcode": "3"`, `"riskcode": "4"`, 1),
		"confidence":      strings.Replace(good, `"confidence": "2"`, `"confidence": "x"`, 1),
		"plugin id":       strings.Replace(good, `"pluginid": "40012"`, `"pluginid": "abc"`, 1),
		"alertRef":        strings.Replace(good, `"alertRef": "40012"`, `"alertRef": "40018"`, 1),
		"wrong type":      strings.Replace(good, `"systemic": false`, `"systemic": "no"`, 1),
		"count too small": strings.Replace(good, `"count": "2"`, `"count": "1"`, 1),
		"no site":         `{"@programName":"ZAP","@version":"2.17.1","@generated":"","created":"","insights":[],"sequences":[]}`,
		"not json":        "ZAP failed",
		"empty":           "",
		"invalid utf-8":   strings.Replace(good, "Cross Site", "Cross\xffSite", 1),
		"deep":            strings.Repeat("[", 50) + strings.Repeat("]", 50),
	}
	for name, doc := range cases {
		if doc == good {
			t.Fatalf("%s: the case did not change the document", name)
		}
		if _, err := parseReport(strings.NewReader(doc), "2.17.1"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	big := append(recordedReport(t), bytes.Repeat([]byte(" "), maxReportBytes)...) // valid JSON, too large
	if _, err := parseReport(bytes.NewReader(big), "2.17.1"); err == nil {
		t.Error("a report above the bound was accepted")
	}
}

func TestSeverityOf(t *testing.T) {
	cases := []struct {
		risk, conf string
		sev        core.Severity
		c          string
	}{
		{"3", "4", core.SeverityHigh, "high"}, {"3", "3", core.SeverityHigh, "high"}, {"3", "2", core.SeverityHigh, "medium"},
		{"3", "1", core.SeverityMedium, "low"}, {"3", "0", core.SeverityMedium, "low"},
		{"2", "2", core.SeverityMedium, "medium"}, {"2", "1", core.SeverityLow, "low"},
		{"1", "3", core.SeverityLow, "high"}, {"1", "1", core.SeverityInfo, "low"},
		{"0", "3", core.SeverityInfo, "high"}, {"0", "1", core.SeverityInfo, "low"},
	}
	for _, tc := range cases {
		if s, c := severityOf(tc.risk, tc.conf); s != tc.sev || c != tc.c {
			t.Errorf("risk %s confidence %s: %s %s, want %s %s", tc.risk, tc.conf, s, c, tc.sev, tc.c)
		}
	}
}

// What a finding repeats of a response is bounded, one line, without control characters, and masked.
func TestEvidenceIsCleaned(t *testing.T) {
	red := redact.New()
	red.Add(fakeToken)
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJlLWZvci10ZXN0cw"
	a := zapAlert{PluginID: "10027", AlertRef: "10027", Name: "Info\x1b[31m Disclosure‮", RiskCode: "1", Confidence: "2",
		Count: "1", CWEID: "200", WASCID: "13", Desc: "<p>desc</p>", Solution: "<p>fix &amp; go</p>",
		Reference: "<p>https://example.test/ref</p><p>javascript:alert(1)</p>",
		Instances: []zapInstance{{URI: "http://app.example.test/app/x?token=" + fakeToken + "&b=2", Method: "GET", Param: "p\nq",
			Evidence: "key: " + fakeToken + " jwt " + jwt + "\r\nnext line " + strings.Repeat("x", 1000), Attack: "‮<script>"}}}
	fs, rest := alertFindings("stage", a, red)
	if len(fs) != 1 || rest != 0 {
		t.Fatalf("%d findings, %d rest", len(fs), rest)
	}
	f := fs[0]
	all := f.Title + f.Evidence + f.Location.URL + f.Location.Param + f.Description + f.Remediation
	for _, bad := range []string{fakeToken, jwt, "\x1b", "‮", "\n", "\r", "token=" + fakeToken[:8]} {
		if strings.Contains(all, bad) {
			t.Errorf("finding repeats %q", bad)
		}
	}
	if !strings.Contains(f.Location.URL, "token=…") || len([]rune(f.Evidence)) > 3*maxEvidencePart+40 {
		t.Errorf("url %q evidence length %d", f.Location.URL, len([]rune(f.Evidence)))
	}
	if f.Remediation != "fix & go" || len(f.Refs) != 1 || f.Refs[0] != "https://example.test/ref" {
		t.Errorf("remediation %q refs %v", f.Remediation, f.Refs)
	}
}

func TestInstancesBounded(t *testing.T) {
	a := zapAlert{PluginID: "10021", AlertRef: "10021", Name: "x", RiskCode: "1", Confidence: "2", Count: "500", CWEID: "-1", WASCID: "0"}
	for i := 0; i < 30; i++ {
		a.Instances = append(a.Instances, zapInstance{URI: "http://h.test/p" + strings.Repeat("a", i), Method: "GET"})
	}
	a.Instances = append(a.Instances, a.Instances[0]) // a repeat
	fs, rest := alertFindings("t", a, nil)
	if len(fs) != maxInstancesPerAlert || rest != 500-maxInstancesPerAlert {
		t.Fatalf("%d findings, %d rest", len(fs), rest)
	}
	if fs[0].CWE != nil || strings.Contains(fs[0].Description, "WASC") {
		t.Fatal("a missing CWE or WASC is shown")
	}
}

func FuzzParseReport(f *testing.F) {
	f.Add(recordedReport(f))
	f.Add([]byte(`{"@programName":"ZAP","@version":"2.17.1","@generated":"","created":"","insights":[],"site":[],"sequences":[]}`))
	f.Add([]byte(`{"a":{"a":1,"a":2}}`))
	f.Add([]byte(`[[[[{}]]]]`))
	f.Fuzz(func(t *testing.T, data []byte) {
		rep, err := parseReport(bytes.NewReader(data), "2.17.1")
		if err != nil {
			return
		}
		// Accepted: the lenient reader must agree it is JSON, and every finding must be well-formed and bounded.
		if !json.Valid(data) {
			t.Fatal("accepted invalid JSON")
		}
		for _, s := range rep.Site {
			for _, a := range s.Alerts {
				fs, _ := alertFindings("t", a, nil)
				for _, fd := range fs {
					fd.Provider = ID
					if err := fd.Normalize(); err != nil {
						t.Fatal(err)
					}
					if strings.ContainsAny(fd.Evidence+fd.Location.URL+fd.Title, "\n\r\x1b") {
						t.Fatal("control character in finding")
					}
				}
			}
		}
	})
}

func FuzzScopeAgreement(f *testing.F) {
	for _, s := range []string{"/app/x", "/app/../admin", "/app", "/application", "//app/", "/app/./x/../../y"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "?#") {
			return
		}
		// A path the gate accepts under /app/ must, once dot segments are resolved, still begin with /app.
		if underPrefix([]string{"/app/"}, p) {
			clean := path.Clean(p)
			if clean != "/app" && !strings.HasPrefix(clean, "/app/") {
				t.Fatalf("%q accepted, resolves to %q", p, clean)
			}
		}
	})
}
