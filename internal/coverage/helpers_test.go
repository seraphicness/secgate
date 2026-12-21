package coverage

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
)

// testNow is the moment the tests judge at: noon UTC on 2026-12-21.
var testNow = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

// levelDoc is a small valid standard with levels and nested groups, as a document that tests can break in one
// place at a time.
func levelDoc() map[string]any {
	return map[string]any{
		"schema": StandardSchema, "id": "lv-1.0", "title": "Levelled Test Standard", "version": "1.0.0",
		"source": map[string]any{
			"url": "https://example.invalid/lv.json", "release": "v1.0.0",
			"commit": strings.Repeat("a", 40), "sha256": strings.Repeat("b", 64), "retrieved": "2026-12-21",
		},
		"license": map[string]any{
			"spdx": "CC-BY-SA-4.0", "url": "https://example.invalid/license",
			"attribution": "Test Standard, the test authors.", "changes": "Nothing was changed.",
		},
		"levels": []any{"L1", "L2", "L3"},
		"groups": []any{
			map[string]any{"id": "G1", "title": "First chapter"},
			map[string]any{"id": "G1.1", "parent": "G1", "title": "First section"},
			map[string]any{"id": "G2", "title": "Second chapter"},
		},
		"controls": []any{
			map[string]any{"id": "1.1.1", "group": "G1.1", "level": "L1", "text": "Verify the first thing."},
			map[string]any{"id": "1.1.2", "group": "G1.1", "level": "L2", "text": "Verify the second thing."},
			map[string]any{"id": "1.1.3", "group": "G1.1", "level": "L3", "text": "Verify the third thing."},
			map[string]any{"id": "2.1", "group": "G2", "level": "L1", "text": "Verify the fourth thing."},
			map[string]any{"id": "2.2", "group": "G2", "level": "L2", "title": "Fifth", "text": "Verify the fifth thing.", "details": []any{"More about it."}},
		},
	}
}

// flatDoc is a small valid standard without levels and groups, whose control ids hold a colon.
func flatDoc() map[string]any {
	doc := levelDoc()
	doc["id"], doc["title"] = "flat-2024", "Flat Test List"
	delete(doc, "levels")
	delete(doc, "groups")
	doc["controls"] = []any{
		map[string]any{"id": "T1:2024", "title": "First risk", "text": "The first risk."},
		map[string]any{"id": "T2:2024", "title": "Second risk"},
		map[string]any{"id": "T3:2024", "title": "Third risk"},
	}
	return doc
}

// bigDoc is a standard with n controls B001…, for the tests of volume.
func bigDoc(n int) map[string]any {
	doc := flatDoc()
	doc["id"], doc["title"] = "big-1", "Big Test List"
	controls := make([]any, n)
	for i := range controls {
		controls[i] = map[string]any{"id": fmt.Sprintf("B%03d", i+1), "title": fmt.Sprintf("Requirement %d", i+1)}
	}
	doc["controls"] = controls
	return doc
}

func encode(t testing.TB, doc any) []byte {
	t.Helper()
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func mustStandard(t testing.TB, doc map[string]any) *Standard {
	t.Helper()
	s, err := ParseStandard(encode(t, doc))
	if err != nil {
		t.Fatalf("test standard does not parse: %v", err)
	}
	return s
}

// testCatalogue holds lv-1.0, flat-2024 and big-1 (120 controls).
func testCatalogue(t testing.TB) *Catalogue {
	t.Helper()
	cat, err := NewCatalogue(mustStandard(t, levelDoc()), mustStandard(t, flatDoc()), mustStandard(t, bigDoc(120)))
	if err != nil {
		t.Fatal(err)
	}
	return cat
}

func embeddedCatalogue(t testing.TB) *Catalogue {
	t.Helper()
	cat, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	return cat
}

// check describes a check that declares the given controls.
func check(id string, controls ...string) engine.CheckSpec {
	return engine.CheckSpec{ID: id, Title: "test check " + id, Kind: core.KindSAST, Controls: controls}
}

func experimental(spec engine.CheckSpec) engine.CheckSpec {
	spec.Experimental = true
	return spec
}

func described(id string, checks ...engine.CheckSpec) engine.ProviderInfo {
	return engine.ProviderInfo{ID: id, Title: "test provider " + id, Stage: core.StageSource, Checks: checks}
}

// ran is a result of a provider that ended well, with the given check outcomes.
func ran(provider string, runs ...core.CheckRun) *core.Result {
	return &core.Result{Schema: core.ResultSchema, Provider: provider, Stage: core.StageSource, Status: core.StatusOK, Checks: runs}
}

func outcomeRun(id string, status core.CheckStatus) core.CheckRun {
	return core.CheckRun{ID: id, Status: status}
}

// attestation is one entry of an attestations file, in the YAML of the file.
func attestation(control, status, date, expires string) string {
	statement := `evidence: "reviewed by hand, record 42"`
	if status == "not_applicable" {
		statement = `reason: "the system has no such function"`
	}
	return fmt.Sprintf("  - control: %s\n    status: %s\n    %s\n    by: \"reviewer\"\n    date: %s\n    expires: %s\n", control, status, statement, date, expires)
}

func attestationsFile(entries ...string) string {
	if len(entries) == 0 {
		return "version: 1\nattestations: []\n"
	}
	return "version: 1\nattestations:\n" + strings.Join(entries, "")
}

func mustAttest(t testing.TB, cat *Catalogue, now time.Time, entries ...string) *Attestations {
	t.Helper()
	a, err := ParseAttestations([]byte(attestationsFile(entries...)), cat, now)
	if err != nil {
		t.Fatalf("test attestations do not parse: %v", err)
	}
	return a
}

// cell returns the judgement of one control of a matrix.
func cell(t testing.TB, m *Matrix, ref string) ControlStatus {
	t.Helper()
	for _, s := range m.Standards {
		for _, c := range s.Controls {
			if c.Ref == ref {
				return c
			}
		}
	}
	t.Fatalf("the matrix has no control %s", ref)
	return ControlStatus{}
}

func mustEvaluate(t testing.TB, in Input) *Matrix {
	t.Helper()
	if in.Now.IsZero() {
		in.Now = testNow
	}
	m, err := Evaluate(in)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	return m
}

// wantError fails unless err is an error whose text contains every one of the given parts.
func wantError(t testing.TB, err error, parts ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("no error; want one mentioning %q", parts)
	}
	for _, part := range parts {
		if !strings.Contains(err.Error(), part) {
			t.Fatalf("error %q does not mention %q", err, part)
		}
	}
}
