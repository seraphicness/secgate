package checkov

import (
	"strings"
	"testing"
)

// Log lines as the pinned image writes them (testdata/gaps.stderr.txt.gz and the experiments in the report).
const (
	logDownload = "2026-12-21 00:53:14,855 [MainThread  ] [WARNI]  Failed to download module terraform-aws-modules/s3-bucket/aws:4.0.0 (for external modules, the --download-external-modules flag is required)"
	logLoadVia  = "2026-12-21 00:53:17,556 [MainThread  ] [WARNI]  Module /scan/tree/tf/does-not-exist:latest failed to load via <class 'checkov.terraform.module_loading.loaders.local_path_loader.LocalPathLoader'> due to: /scan/tree/tf/does-not-exist"
	logUnable   = "2026-12-21 00:53:17,556 [MainThread  ] [WARNI]  Unable to load module - source: /scan/tree/tf/does-not-exist, version: latest, error: /scan/tree/tf/does-not-exist"
	logGuides   = "2026-12-21 00:36:24,948 [MainThread  ] [WARNI]  Failed to get the checkov mappings and guidelines from https://api0.prismacloud.io/bridgecrew/api/v2/guidelines. Skips using BC_* IDs will not work."
	logMissing  = "2026-12-21 00:40:45,211 [MainThread  ] [ERROR]  Directory /nope does not exist; skipping it"
)

func TestParseLog(t *testing.T) {
	in := strings.Join([]string{
		logDownload,
		"Traceback (most recent call last):",
		"  File \"x.py\", line 1, in <module>",
		"",
		logMissing,
		"\r",
		"2026-12-21 00:40:45,211 [ThreadPoolEx] [DEBUG]  quiet",
	}, "\r\n")
	records, overflow := parseLog([]byte(in))
	if overflow != 0 || len(records) != 3 {
		t.Fatalf("records %+v overflow %d", records, overflow)
	}
	if records[0].level != "WARNI" || !strings.HasPrefix(records[0].text, "Failed to download module") {
		t.Errorf("record 0 %+v", records[0])
	}
	if records[1].level != "ERROR" || records[1].text != "Directory /nope does not exist; skipping it" {
		t.Errorf("record 1 %+v", records[1])
	}
	if records[2].level != "DEBUG" {
		t.Errorf("record 2 %+v", records[2])
	}
	// Text before any record is kept, with no level.
	records, _ = parseLog([]byte("something printed\n" + logDownload))
	if len(records) != 2 || records[0].level != "" || records[0].text != "something printed" {
		t.Errorf("leading text: %+v", records)
	}
}

func TestParseLogBound(t *testing.T) {
	var b strings.Builder
	for i := 0; i < maxLogRecords+3; i++ {
		b.WriteString(logGuides + "\n")
	}
	records, overflow := parseLog([]byte(b.String()))
	if len(records) != maxLogRecords || overflow != 3 {
		t.Fatalf("%d records, overflow %d", len(records), overflow)
	}
	records, overflow = parseLog([]byte(strings.Repeat("loose text\n", maxLogRecords+1)))
	if len(records) != maxLogRecords || overflow != 1 {
		t.Fatalf("loose text: %d records, overflow %d", len(records), overflow)
	}
}

func TestClassify(t *testing.T) {
	for _, tc := range []struct {
		line    string
		meaning logMeaning
		named   string
	}{
		{logDownload, logModuleDownload, "terraform-aws-modules/s3-bucket/aws:4.0.0"},
		{logLoadVia, logModuleLoad, "/scan/tree/tf/does-not-exist:latest"},
		{logUnable, logModuleLoad, "/scan/tree/tf/does-not-exist"},
		{logGuides, logUnknown, ""},
		{"2026-12-21 01:35:28,049 [MainThread  ] [WARNI]  Unable to load module (terraform-aws-modules/security-group/aws): list index out of range", logModuleLoad, "terraform-aws-modules/security-group/aws"},
		{logMissing, logUnknown, ""},
		{"2026-12-21 00:40:45,211 [MainThread  ] [CRITI]  Failed to download module x:1 (for external modules, the --download-external-modules flag is required)", logModuleDownload, "x:1"},
		{"2026-12-21 00:40:45,211 [MainThread  ] [INFO]  Failed to download anything", logQuiet, ""},
		{"2026-12-21 00:40:45,211 [MainThread  ] [DEBUG]  anything", logQuiet, ""},
		{"2026-12-21 00:40:45,211 [MainThread  ] [NOTSET]  anything", logUnknown, ""},
		// The module messages must match whole, not as a prefix of something else.
		{"2026-12-21 00:40:45,211 [MainThread  ] [WARNI]  Failed to download module x:1", logUnknown, ""},
		{"2026-12-21 00:40:45,211 [MainThread  ] [WARNI]  Failed to download module x:1 (for external modules, the --download-external-modules flag is required) and more", logUnknown, ""},
	} {
		records, _ := parseLog([]byte(tc.line))
		if len(records) != 1 {
			t.Fatalf("%q: %d records", tc.line, len(records))
		}
		meaning, named := classify(records[0])
		if meaning != tc.meaning || named != tc.named {
			t.Errorf("%q: %v %q, want %v %q", tc.line, meaning, named, tc.meaning, tc.named)
		}
	}
	if m, _ := classify(logRecord{text: "Failed to download module y:2 (for external modules, the --download-external-modules flag is required)"}); m != logModuleDownload {
		t.Errorf("a record without a level is not classified by its text")
	}
}

func FuzzParseLog(f *testing.F) {
	for _, seed := range []string{logDownload, logLoadVia, logUnable, logGuides + "\nTraceback\n  x", "", "\r\n\r\n", "loose"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		records, overflow := parseLog(data)
		if len(records) > maxLogRecords || overflow < 0 {
			t.Fatalf("%d records, overflow %d", len(records), overflow)
		}
		for _, r := range records {
			if strings.ContainsAny(r.text, "\n") {
				t.Fatalf("a record spans lines: %q", r.text)
			}
			classify(r)
		}
	})
}
