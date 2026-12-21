package gcp

import (
	"fmt"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/core"
)

func auditLine(t testing.TB, name string, ancestors []string, configs ...map[string]any) string {
	t.Helper()
	var cs []any
	for _, c := range configs {
		cs = append(cs, c)
	}
	typ := typeProject
	if strings.Contains(name, "/organizations/") {
		typ = typeOrganization
	} else if strings.Contains(name, "/folders/") {
		typ = typeFolder
	}
	return mustJSON(t, map[string]any{"name": name, "assetType": typ, "ancestors": ancestors,
		"iamPolicy": map[string]any{"auditConfigs": cs, "bindings": []any{}}})
}

func allServices(types ...string) map[string]any {
	var logs []any
	for _, ty := range types {
		logs = append(logs, map[string]any{"logType": ty})
	}
	return map[string]any{"service": "allServices", "auditLogConfigs": logs}
}

func TestAuditLogging(t *testing.T) {
	orgName := "//cloudresourcemanager.googleapis.com/" + org
	folderName := "//cloudresourcemanager.googleapis.com/" + folder
	all := []string{"ADMIN_READ", "DATA_READ", "DATA_WRITE"}
	cases := []struct {
		name  string
		lines func(t testing.TB) []string
		id    string // "" for no finding and no gap
	}{
		{"complete on the project", func(t testing.TB) []string {
			return []string{auditLine(t, projName, []string{proj, org}, allServices(all...))}
		}, ""},
		{"missing data read", func(t testing.TB) []string {
			return []string{auditLine(t, projName, []string{proj, org}, allServices("ADMIN_READ", "DATA_WRITE")), auditLine(t, orgName, []string{org})}
		}, "gcp.logging.audit-incomplete"},
		{"single service only", func(t testing.TB) []string {
			return []string{auditLine(t, projName, []string{proj, org}, map[string]any{"service": "storage.googleapis.com", "auditLogConfigs": []any{map[string]any{"logType": "DATA_READ"}, map[string]any{"logType": "DATA_WRITE"}, map[string]any{"logType": "ADMIN_READ"}}}), auditLine(t, orgName, []string{org})}
		}, "gcp.logging.audit-incomplete"},
		{"inherited from the organization", func(t testing.TB) []string {
			return []string{auditLine(t, projName, []string{proj, folder, org}), auditLine(t, folderName, []string{folder, org}), auditLine(t, orgName, []string{org}, allServices(all...))}
		}, ""},
		{"split between folder and project", func(t testing.TB) []string {
			return []string{auditLine(t, projName, []string{proj, folder, org}, allServices("DATA_READ")), auditLine(t, folderName, []string{folder, org}, allServices("ADMIN_READ", "DATA_WRITE")), auditLine(t, orgName, []string{org})}
		}, ""},
		{"organization policy not exported", func(t testing.TB) []string {
			return []string{auditLine(t, projName, []string{proj, org})}
		}, gapAuditUnknown},
		{"exempted principal", func(t testing.TB) []string {
			c := allServices(all...)
			c["auditLogConfigs"].([]any)[1].(map[string]any)["exemptedMembers"] = []any{"user:someone@example.com"}
			return []string{auditLine(t, projName, []string{proj, org}, c)}
		}, "gcp.logging.audit-incomplete"},
		{"project policy not exported", func(t testing.TB) []string {
			return []string{polLine(t, typeBucket, bucket)}
		}, gapAuditUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, ev := evaluate(t, nil, tc.lines(t)...)
			var got []core.Finding
			for _, f := range ev.findings {
				if f.Check == CheckLogging.ID && f.ID != gapTypeMissing {
					got = append(got, f)
				}
			}
			switch {
			case tc.id == "" && len(got) > 0:
				t.Fatalf("expected nothing under cloud.logging:%s", listing(got))
			case tc.id != "" && (len(got) != 1 || got[0].ID != tc.id):
				t.Fatalf("want exactly %s under cloud.logging, got:%s", tc.id, listing(got))
			}
		})
	}
}

func TestScopeAndOwnership(t *testing.T) {
	other := resLineIn(t, typeBucket, "//storage.googleapis.com/their-bucket", map[string]any{}, otherPrj)
	mine := resLine(t, typeBucket, bucket, map[string]any{})
	foreign := resLine(t, typeBucket, "//storage.googleapis.com/neighbour-bucket", map[string]any{})
	s := baseSettings()
	s.NotOwned = []string{"//storage.googleapis.com/neighbour-bucket", "//storage.googleapis.com/never-there"}
	inv, ev := evaluate(t, s, other, mine, foreign)
	if inv.outOfScope != 1 || inv.excludedCount != 1 || len(inv.assets) != 1 {
		t.Fatalf("out of scope %d, excluded %d, in scope %d", inv.outOfScope, inv.excludedCount, len(inv.assets))
	}
	if len(findingsOf(ev, "gcp.storage.uniform-access-off", "//storage.googleapis.com/neighbour-bucket")) > 0 ||
		len(findingsOf(ev, "gcp.storage.uniform-access-off", "//storage.googleapis.com/their-bucket")) > 0 {
		t.Fatal("an excluded or out-of-scope bucket was judged")
	}
	if len(findingsOf(ev, "gcp.storage.uniform-access-off", bucket)) != 1 {
		t.Fatal("the owned bucket was not judged")
	}
	// A "/**" pattern takes the name and what lies below it, not a name that merely begins the same way.
	s2 := baseSettings()
	s2.NotOwned = []string{"//storage.googleapis.com/neighbour/**"}
	inv2, _ := evaluate(t, s2, resLine(t, typeBucket, "//storage.googleapis.com/neighbour-bucket", map[string]any{}), resLine(t, typeBucket, "//storage.googleapis.com/neighbour", map[string]any{}))
	if inv2.excludedCount != 1 || inv2.excluded[0] != "//storage.googleapis.com/neighbour" {
		t.Fatalf("excluded: %v", inv2.excluded)
	}
	if !inv.notOwnedUsed["//storage.googleapis.com/neighbour-bucket"] || inv.notOwnedUsed["//storage.googleapis.com/never-there"] {
		t.Fatalf("used patterns: %v", inv.notOwnedUsed)
	}
	// A folder in scope takes the projects below it.
	s = baseSettings()
	s.Scope = scopeSpec{Folders: []string{folder}}
	line := mustJSON(t, map[string]any{"name": bucket, "assetType": typeBucket, "ancestors": []string{otherPrj, folder, org}, "resource": map[string]any{"data": map[string]any{}}})
	inv, _ = evaluate(t, s, line)
	if len(inv.assets) != 1 {
		t.Fatal("an asset below a folder in scope was not taken")
	}
}

func TestInventoryGaps(t *testing.T) {
	good := resLine(t, typeBucket, bucket, map[string]any{})
	cases := []struct {
		name   string
		input  string
		gap    string
		sev    core.Severity
		broken bool // the input is incomplete: rule checks must not pass
	}{
		{"bad json", good + "\n{\"name\":", gapLine, core.SeverityHigh, true},
		{"duplicate key", good + "\n" + `{"name":"//storage.googleapis.com/b","name":"//storage.googleapis.com/c","assetType":"storage.googleapis.com/Bucket"}`, gapLine, core.SeverityHigh, true},
		{"duplicate key by escape", `{"assetType":"storage.googleapis.com/Bucket","name":"//storage.googleapis.com/b","name":"//storage.googleapis.com/c"}`, gapLine, core.SeverityHigh, true},
		{"not an object", good + "\n[1,2]", gapLine, core.SeverityHigh, true},
		{"blank line inside", good + "\n\n" + good, gapLine, core.SeverityHigh, true},
		{"bad asset type", `{"name":"//storage.googleapis.com/b","assetType":"Bucket"}`, gapLine, core.SeverityHigh, true},
		{"binding without role", `{"name":"//storage.googleapis.com/b","assetType":"storage.googleapis.com/Bucket","ancestors":["projects/1001"],"iamPolicy":{"bindings":[{"members":["allUsers"]}]}}`, gapLine, core.SeverityHigh, true},
		{"members not a list", `{"name":"//storage.googleapis.com/b","assetType":"storage.googleapis.com/Bucket","ancestors":["projects/1001"],"iamPolicy":{"bindings":[{"role":"roles/x","members":"allUsers"}]}}`, gapLine, core.SeverityHigh, true},
		{"member not a string", `{"name":"//storage.googleapis.com/b","assetType":"storage.googleapis.com/Bucket","ancestors":["projects/1001"],"iamPolicy":{"bindings":[{"role":"roles/x","members":["user:a@example.com",1]}]}}`, gapLine, core.SeverityHigh, true},
		{"empty", "", gapEmpty, core.SeverityHigh, true},
		{"unknown envelope field", strings.Replace(good, `"name"`, `"extra":1,"name"`, 1), gapUnknownField, core.SeverityMedium, false},
		{"unknown policy field", `{"name":"//storage.googleapis.com/b","assetType":"storage.googleapis.com/Bucket","ancestors":["projects/1001"],"iamPolicy":{"bindings":[],"denyRules":[]}}`, gapUnknownField, core.SeverityHigh, false},
		{"case variant is unknown", strings.Replace(good, `"name"`, `"Name":"x","name"`, 1), gapUnknownField, core.SeverityMedium, false},
		{"name only", `{"name":"//storage.googleapis.com/b","assetType":"storage.googleapis.com/Bucket","ancestors":["projects/1001"]}`, gapNoContent, core.SeverityMedium, false},
		{"org policy only", `{"name":"//storage.googleapis.com/b","assetType":"storage.googleapis.com/Bucket","ancestors":["projects/1001"],"orgPolicy":[]}`, gapUnexamined, core.SeverityInfo, false},
		{"unruled type", resLine(t, "pubsub.googleapis.com/Topic", topic, map[string]any{}), gapUnexamined, core.SeverityInfo, false},
		{"twice", good + "\n" + good, gapDuplicate, core.SeverityMedium, false},
		{"no ancestors", `{"name":"//storage.googleapis.com/b","assetType":"storage.googleapis.com/Bucket","resource":{"data":{}}}`, gapNoAncestors, core.SeverityHigh, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inv, _ := evaluate(t, nil, tc.input)
			got := gapsOf(inv, tc.gap)
			if len(got) == 0 {
				t.Fatalf("no %s; gaps:%s", tc.gap, listing(inv.gaps()))
			}
			if got[0].Severity != tc.sev || got[0].Kind != core.KindGap || got[0].Check != CheckInventory.ID {
				t.Errorf("%s %s %s", got[0].Severity, got[0].Kind, got[0].Check)
			}
			if inv.complete() == tc.broken {
				t.Errorf("complete() = %v", inv.complete())
			}
		})
	}
	// The control: a clean input has none of these.
	inv, _ := evaluate(t, nil, good)
	if g := inv.gaps(); len(g) != 0 || !inv.complete() {
		t.Fatalf("clean input has gaps:%s", listing(g))
	}
}

func TestMissingTypes(t *testing.T) {
	_, ev := evaluate(t, nil, polLine(t, typeBucket, bucket))
	got := findingsOf(ev, gapTypeMissing, typeSQL)
	if len(got) != 1 || got[0].Check != CheckExposure.ID {
		t.Fatalf("missing sql type:%s", listing(got))
	}
	// Two checks need instances.
	if n := len(findingsOf(ev, gapTypeMissing, typeInstance)); n != 2 {
		t.Fatalf("instances missing reported %d times", n)
	}
	if len(findingsOf(ev, gapTypeMissing, typeFunctionV1)) != 0 {
		t.Fatal("first-generation functions are not required")
	}
	// Declared absent: no gap, a note.
	s := baseSettings()
	s.ExpectNone = []string{typeSQL}
	_, ev = evaluate(t, s, polLine(t, typeBucket, bucket))
	if len(findingsOf(ev, gapTypeMissing, typeSQL)) != 0 || !strings.Contains(strings.Join(ev.notes, "\n"), typeSQL) {
		t.Fatal("expect_none did not take effect")
	}
	// Declared absent but present: examined anyway, and said.
	_, ev = evaluate(t, s, resLine(t, typeSQL, sqlInst, map[string]any{"settings": map[string]any{"ipConfiguration": map[string]any{"ipv4Enabled": true, "authorizedNetworks": []any{map[string]any{"value": "0.0.0.0/0"}}}}}))
	if len(findingsOf(ev, "gcp.sql.open-authorized-network", sqlInst)) != 1 || !strings.Contains(strings.Join(ev.notes, "\n"), "있어요") {
		t.Fatal("an asset of a type declared absent was not examined")
	}
	// A type seen only out of scope was exported: no gap.
	_, ev = evaluate(t, nil, resLineIn(t, typeSQL, sqlInst, map[string]any{}, otherPrj))
	if len(findingsOf(ev, gapTypeMissing, typeSQL)) != 0 {
		t.Fatal("a type exported for another project was taken for missing")
	}
	// No IAM policy anywhere.
	_, ev = evaluate(t, nil, resLine(t, typeBucket, bucket, map[string]any{}))
	if n := len(findingsOf(ev, gapPolicyMissing, "")); n != len(policyChecks) {
		t.Fatalf("policy-missing gaps: %d", n)
	}
	_, ev = evaluate(t, nil, polLine(t, typeBucket, bucket))
	if n := len(findingsOf(ev, gapPolicyMissing, "")); n != 0 {
		t.Fatalf("policy-missing gaps with a policy present: %d", n)
	}
}

func TestMaxAssets(t *testing.T) {
	old := maxAssets
	maxAssets = 3
	defer func() { maxAssets = old }()
	var lines []string
	for i := range 3 {
		lines = append(lines, resLine(t, typeBucket, fmt.Sprintf("%s-%d", bucket, i), map[string]any{}))
	}
	inv, _ := evaluate(t, nil, lines...)
	if !inv.complete() {
		t.Fatal("exactly at the bound must be complete")
	}
	inv, _ = evaluate(t, nil, append(lines, resLine(t, typeBucket, bucket+"-x", map[string]any{}))...)
	if inv.complete() || len(gapsOf(inv, gapTruncated)) != 1 {
		t.Fatalf("over the bound: %v", inv.truncated)
	}
}

func TestSearchFormat(t *testing.T) {
	el := func(policy string) string {
		return `{"resource":"//storage.googleapis.com/b","assetType":"storage.googleapis.com/Bucket","project":"projects/1001","folders":["folders/5005"],"organization":"organizations/9001","policy":` + policy + `}`
	}
	public := el(`{"bindings":[{"role":"roles/storage.objectViewer","members":["allUsers"]}]}`)
	cases := []struct {
		name, input string
		ok          bool
		gap         string
	}{
		{"array", "[" + public + "]", true, ""},
		{"empty array", "[]", false, gapEmpty},
		{"empty file", "", false, gapEmpty},
		{"not an array", public, false, gapLine},
		{"unclosed", "[" + public, true, gapLine},
		{"trailing", "[" + public + "] x", true, gapLine},
		{"bad project", "[" + strings.Replace(public, `"projects/1001"`, `"sample"`, 1) + "]", false, gapLine},
		{"duplicate key", "[" + strings.Replace(public, `"policy":`, `"policy":{},"policy":`, 1) + "]", false, gapLine},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inv := newInventory(baseSettings())
			if err := inv.readSearch(strings.NewReader(tc.input), "s.json"); err != nil {
				t.Fatal(err)
			}
			ev := newEvaluation(inv.s, inv, testNow)
			ev.run()
			found := len(findingsOf(ev, "gcp.storage.public-bucket", "//storage.googleapis.com/b")) == 1
			if found != tc.ok {
				t.Fatalf("public bucket found = %v", found)
			}
			if tc.gap != "" && (len(gapsOf(inv, tc.gap)) == 0 || inv.complete()) {
				t.Fatalf("no %s:%s", tc.gap, listing(inv.gaps()))
			}
			if tc.gap == "" && !inv.complete() {
				t.Fatal("incomplete")
			}
		})
	}
}

func TestCoversEverything(t *testing.T) {
	cases := []struct {
		in     []string
		v4, v6 bool
		bad    int
	}{
		{[]string{"0.0.0.0/0"}, true, false, 0},
		{[]string{"::/0"}, false, true, 0},
		{[]string{"0.0.0.0/1", "128.0.0.0/1"}, true, false, 0},
		{[]string{"128.0.0.0/1", "0.0.0.0/2", "64.0.0.0/2"}, true, false, 0},
		{[]string{"0.0.0.0/1", "128.0.0.0/2"}, false, false, 0},
		{[]string{"0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/3", "224.0.0.0/3"}, true, false, 0},
		{[]string{"10.0.0.0/8"}, false, false, 0},
		{[]string{"255.255.255.255"}, false, false, 0},
		{[]string{"0.0.0.1/0"}, true, false, 0}, // host bits are masked
		{[]string{"nonsense", "0.0.0.0/0"}, true, false, 1},
		{[]string{"0.0.0.0/33"}, false, false, 1},
		{[]string{"fe80::1%eth0/64"}, false, false, 1},
		{nil, false, false, 0},
	}
	// Everything but the last address: 0.0.0.0/1, 128.0.0.0/2, …, 255.255.255.254/32.
	var allButLast []string
	for k := 1; k <= 32; k++ {
		n := ^uint32(0) << (33 - k) // the first k-1 bits set
		allButLast = append(allButLast, fmt.Sprintf("%d.%d.%d.%d/%d", byte(n>>24), byte(n>>16), byte(n>>8), byte(n), k))
	}
	cases = append(cases, struct {
		in     []string
		v4, v6 bool
		bad    int
	}{allButLast, false, false, 0}, struct {
		in     []string
		v4, v6 bool
		bad    int
	}{append(allButLast, "255.255.255.255"), true, false, 0})
	for _, tc := range cases {
		v4, v6, bad := coversEverything(tc.in)
		if v4 != tc.v4 || v6 != tc.v6 || len(bad) != tc.bad {
			t.Errorf("%v: %v %v %v", tc.in, v4, v6, bad)
		}
	}
}

func TestShown(t *testing.T) {
	in := "a\x1b[31mb‮c\nd​e\x00f"
	got := shown(in, 100)
	if strings.ContainsAny(got, "\x1b‮\n​\x00") {
		t.Fatalf("%q", got)
	}
	if got := shown(strings.Repeat("가", 50), 10); len([]rune(got)) != 11 || !strings.HasSuffix(got, "…") {
		t.Fatalf("%q", got)
	}
	if got := listed([]string{"c", "a", "b"}); got != "a, b, c" {
		t.Fatalf("%q", got)
	}
	many := make([]string, 15)
	for i := range many {
		many[i] = fmt.Sprintf("n%02d", i)
	}
	if got := listed(many); !strings.HasSuffix(got, "외 5개") {
		t.Fatalf("%q", got)
	}
}
