package script

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The example scripts in testdata/scripts, each with trees it must report and trees it must leave alone.
type exampleCase struct {
	name  string
	files map[string]string
	// want lists "id path:line" for each finding, sorted; empty for a tree that must pass.
	want []string
	// gaps lists the ids of the host's gap findings.
	gaps []string
}

func runExample(t *testing.T, script string, c exampleCase) {
	t.Helper()
	src, err := os.ReadFile(filepath.Join("testdata", "scripts", script))
	if err != nil {
		t.Fatal(err)
	}
	name, err := nameOf(script)
	if err != nil {
		t.Fatal(err)
	}
	out := Exec(context.Background(), name, src, nil, &memTree{files: c.files}, testLimits())
	mustFinish(t, out)
	var got []string
	for _, f := range out.Findings {
		if err := f.Normalize(); err == nil {
			t.Fatal("a finding without provider was accepted by core") // provider is stamped by the engine
		}
		where := f.Location.Path
		if f.Location.Line > 0 {
			where += ":" + itoa(f.Location.Line)
		}
		got = append(got, f.ID+" "+where)
	}
	sort.Strings(got)
	if strings.Join(got, "\n") != strings.Join(c.want, "\n") {
		t.Fatalf("%s / %s:\n got %q\nwant %q", script, c.name, got, c.want)
	}
	var gaps []string
	for _, g := range out.Gaps {
		gaps = append(gaps, g.ID)
	}
	if strings.Join(gaps, ",") != strings.Join(c.gaps, ",") {
		t.Fatalf("%s / %s: gaps %v, want %v", script, c.name, gaps, c.gaps)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

func TestExampleDockerfileDigest(t *testing.T) {
	const id = "dockerfile-digest.unpinned-base"
	digest := "@sha256:" + strings.Repeat("ab", 32)
	for _, c := range []exampleCase{
		{name: "tag", files: map[string]string{"Dockerfile": "FROM alpine:3.20\nRUN true\n"}, want: []string{id + " Dockerfile:1"}},
		{name: "no tag, lower case, platform flag, nested file", files: map[string]string{
			"svc/api/Dockerfile": "# base\nfrom --platform=linux/amd64 debian\n",
		}, want: []string{id + " svc/api/Dockerfile:2"}},
		{name: "every stage", files: map[string]string{
			"build.Dockerfile": "FROM golang:1.26 AS build\nRUN go build\nFROM gcr.io/distroless/static AS run\nCOPY --from=build /x /x\n",
		}, want: []string{id + " build.Dockerfile:1", id + " build.Dockerfile:3"}},
		{name: "build argument", files: map[string]string{"Dockerfile.prod": "ARG BASE=alpine\nFROM $BASE\n"}, want: []string{id + " Dockerfile.prod:2"}},
		{name: "tag and digest pass; stage reuse; scratch", files: map[string]string{
			"Dockerfile": "FROM alpine:3.20" + digest + " AS base\nFROM base\nFROM scratch\nCOPY --from=base / /\n",
		}},
		{name: "digest only", files: map[string]string{"Dockerfile": "FROM alpine" + digest + "\n"}},
		{name: "not a Dockerfile", files: map[string]string{"docs/Dockerfile.md": "FROM alpine\n", "Dockerfile.txt": "FROM alpine\n", "notes.txt": "FROM alpine\n"}},
		{name: "FROM inside a RUN line is not an instruction", files: map[string]string{
			"Dockerfile": "FROM alpine" + digest + "\nRUN echo FROM alpine\n",
		}},
	} {
		t.Run(c.name, func(t *testing.T) { runExample(t, "dockerfile_digest.star", c) })
	}
}

func TestExampleTodoSecurity(t *testing.T) {
	const id = "todo-security.todo-security"
	for _, c := range []exampleCase{
		{name: "go and python", files: map[string]string{
			"a/main.go": "package a\n\n// TODO-SECURITY: validate input\n",
			"b/x.py":    "x = 1  # TODO-SECURITY\r\n",
		}, want: []string{id + " a/main.go:3", id + " b/x.py:1"}},
		{name: "two in one file", files: map[string]string{"x.ts": "// TODO-SECURITY a\n// TODO-SECURITY b\n"},
			want: []string{id + " x.ts:1", id + " x.ts:2"}},
		{name: "control characters in the line do not stop the rule", files: map[string]string{
			"x.js": "// TODO-SECURITY \x1b[31mred\u202e\n",
		}, want: []string{id + " x.js:1"}},
		{name: "plain TODO, other marker spellings, other files", files: map[string]string{
			"a.go":      "// TODO: later\n// TODO-SECURITYX\n// todo-security\n",
			"README.md": "TODO-SECURITY in documentation is not source\n",
		}},
	} {
		t.Run(c.name, func(t *testing.T) { runExample(t, "todo_security.star", c) })
	}
}

func TestExampleDebugConfig(t *testing.T) {
	const id = "debug-config.debug-enabled"
	for _, c := range []exampleCase{
		{name: "json yaml toml", files: map[string]string{
			"app.json":       `{"server": {"debug": true}}`,
			"conf/app.yaml":  "Debug: true\n",
			"conf/other.yml": "list:\n  - debug: true\n",
			"Cargo.toml":     "[profile.dev]\ndebug = true\n",
		}, want: []string{id + " Cargo.toml", id + " app.json", id + " conf/app.yaml", id + " conf/other.yml"}},
		{name: "false, strings, other keys", files: map[string]string{
			"a.json": `{"debug": false, "debugger": true, "mode": "debug"}`,
			"b.yaml": "debug: \"true\"\nverbose: true\n",
			"c.toml": "debug = 0\n",
		}},
		{name: "broken file is a gap, not a pass", files: map[string]string{
			"a.json": `{"debug": true,}`,
		}, gaps: []string{gapFileUndecodable}},
		{name: "deep document", files: map[string]string{
			"a.json": strings.Repeat(`{"x":`, 60) + `{"debug": true}` + strings.Repeat("}", 60),
		}, want: []string{id + " a.json"}},
	} {
		t.Run(c.name, func(t *testing.T) { runExample(t, "debug_config.star", c) })
	}
	// More values than the script walks: the script itself reports the gap.
	var b strings.Builder
	b.WriteString("[")
	for i := 0; i < 60_000; i++ {
		b.WriteString("1,")
	}
	b.WriteString("1]")
	runExample(t, "debug_config.star", exampleCase{name: "too many", files: map[string]string{"a.json": `{"a": ` + b.String() + `, "b": [[1]]}`},
		want: []string{"gap.debug-config.too-many-values a.json"}})
}
