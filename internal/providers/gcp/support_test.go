package gcp

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/core"
)

// Synthetic names only: numbers and names here belong to nothing real.
const (
	proj     = "projects/1001"
	otherPrj = "projects/2002"
	org      = "organizations/9001"
	folder   = "folders/5005"
	projName = "//cloudresourcemanager.googleapis.com/projects/1001"
)

var testNow = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

func mustJSON(t testing.TB, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// resLine is one export line with resource content, in proj.
func resLine(t testing.TB, typ, name string, data map[string]any) string {
	return resLineIn(t, typ, name, data, proj)
}

func resLineIn(t testing.TB, typ, name string, data map[string]any, project string) string {
	t.Helper()
	return mustJSON(t, map[string]any{
		"name": name, "assetType": typ, "ancestors": []string{project, org},
		"resource": map[string]any{"version": "v1", "discoveryName": "X", "parent": "//cloudresourcemanager.googleapis.com/" + project, "data": data},
	})
}

type grant struct {
	role    string
	members []string
}

// polLine is one export line with IAM policy content, in proj.
func polLine(t testing.TB, typ, name string, grants ...grant) string {
	t.Helper()
	var bs []any
	for _, g := range grants {
		bs = append(bs, map[string]any{"role": g.role, "members": g.members})
	}
	return mustJSON(t, map[string]any{
		"name": name, "assetType": typ, "ancestors": []string{proj, org},
		"iamPolicy": map[string]any{"version": 1, "bindings": bs, "etag": "BwX="},
	})
}

func baseSettings() *settings {
	s := &settings{Inventory: []inputSpec{{Path: "x.ndjson", Format: formatExport}}, Scope: scopeSpec{Projects: []string{proj}}}
	if err := s.validate(); err != nil {
		panic(err)
	}
	return s
}

// evaluate reads lines as one export and runs every rule.
func evaluate(t testing.TB, s *settings, lines ...string) (*inventory, *evaluation) {
	t.Helper()
	if s == nil {
		s = baseSettings()
	}
	inv := newInventory(s)
	if err := inv.readExport(strings.NewReader(strings.Join(lines, "\n")+"\n"), "x.ndjson"); err != nil && !errors.Is(err, errStop) {
		t.Fatal(err)
	}
	ev := newEvaluation(s, inv, testNow)
	ev.run()
	return inv, ev
}

func findingsOf(ev *evaluation, id, resource string) []core.Finding {
	var out []core.Finding
	for _, f := range ev.findings {
		if f.ID == id && (resource == "" || f.Location.Resource == resource) {
			out = append(out, f)
		}
	}
	return out
}

func listing(fs []core.Finding) string {
	var b strings.Builder
	for _, f := range fs {
		b.WriteString("\n  " + string(f.Severity) + " " + f.Check + " " + f.ID + " @ " + f.Location.Resource)
	}
	return b.String()
}

func gapsOf(inv *inventory, id string) []core.Finding {
	var out []core.Finding
	for _, f := range inv.gaps() {
		if f.ID == id {
			out = append(out, f)
		}
	}
	return out
}
