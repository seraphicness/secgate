package report

import (
	"bytes"
	"errors"
	"strconv"
	"strings"
	"testing"
	"unicode"

	"github.com/seraphicness/secgate/internal/policy"
)

// runnerParse reads a line the way the runner of GitHub Actions reads it (actions/runner,
// src/Runner.Common/ActionCommand.cs, TryParseV2): after white space at the start the line has to begin with
// "::"; the next "::" ends the command and its properties; the command is what stands before the first
// space; the properties are separated by "," and each is split at its first "="; values and the data are
// unescaped. The runner only accepts the commands it knows; this port accepts any name, which is stricter
// for the tests that use it.
func runnerParse(message string) (name string, props map[string]string, data string, ok bool) {
	message = strings.TrimLeftFunc(message, unicode.IsSpace)
	if !strings.HasPrefix(message, "::") {
		return "", nil, "", false
	}
	end := strings.Index(message[2:], "::")
	if end < 0 {
		return "", nil, "", false
	}
	end += 2
	info := message[2:end]
	name = info
	space := strings.IndexByte(info, ' ')
	if space >= 0 {
		name = info[:space]
	}
	props = map[string]string{}
	if space > 0 {
		for _, property := range strings.Split(strings.TrimSpace(info[space+1:]), ",") {
			key, value, found := strings.Cut(property, "=")
			// Split with a count of 2 that removes empty entries: empty entries before the last one are skipped.
			value = strings.TrimLeft(value, "=")
			if !found || key == "" || value == "" {
				continue
			}
			for _, m := range [][2]string{{"%0D", "\r"}, {"%0A", "\n"}, {"%3A", ":"}, {"%2C", ","}, {"%25", "%"}} {
				value = strings.ReplaceAll(value, m[0], m[1])
			}
			props[key] = value
		}
	}
	data = message[end+2:]
	for _, m := range [][2]string{{"%0D", "\r"}, {"%0A", "\n"}, {"%25", "%"}} {
		data = strings.ReplaceAll(data, m[0], m[1])
	}
	return name, props, data, true
}

// toolkitEscapeData and toolkitEscapeProperty are GitHub's own escaping, written as it stands in
// actions/toolkit, packages/core/src/command.ts (escapeData, escapeProperty): one replacement after another.
func toolkitEscapeData(s string) string {
	s = strings.ReplaceAll(s, "%", "%25")
	s = strings.ReplaceAll(s, "\r", "%0D")
	return strings.ReplaceAll(s, "\n", "%0A")
}

func toolkitEscapeProperty(s string) string {
	s = strings.ReplaceAll(s, "%", "%25")
	s = strings.ReplaceAll(s, "\r", "%0D")
	s = strings.ReplaceAll(s, "\n", "%0A")
	s = strings.ReplaceAll(s, ":", "%3A")
	return strings.ReplaceAll(s, ",", "%2C")
}

func TestCommandEscaping(t *testing.T) {
	cases := []struct{ in, data, property string }{
		{"plain text", "plain text", "plain text"},
		{"100%", "100%25", "100%25"},
		{"a\r\nb", "a%0D%0Ab", "a%0D%0Ab"},
		{"%0A", "%250A", "%250A"},
		{"%25", "%2525", "%2525"},
		{"a:b,c", "a:b,c", "a%3Ab%2Cc"},
		{"::error::x", "::error::x", "%3A%3Aerror%3A%3Ax"},
		{"file=a.go,line=1", "file=a.go,line=1", "file=a.go%2Cline=1"},
		{"%3A%2C", "%253A%252C", "%253A%252C"},
		{"", "", ""},
		{"한글 — ✅", "한글 — ✅", "한글 — ✅"},
	}
	for _, c := range cases {
		if got := string(commandData(line(c.in))); got != c.data {
			t.Errorf("commandData(%q) = %q, want %q", c.in, got, c.data)
		}
		if got := string(commandProperty(line(c.in))); got != c.property {
			t.Errorf("commandProperty(%q) = %q, want %q", c.in, got, c.property)
		}
	}
}

// The escaping is the toolkit's for every text, and the runner reads back exactly what was written.
func FuzzCommandEscaping(f *testing.F) {
	for _, a := range attacks {
		if len(a.text) < 2000 {
			f.Add(a.text)
		}
	}
	f.Add("%0A%0D%25%3A%2C\r\n:,%")
	f.Fuzz(func(t *testing.T, s string) {
		if got, want := string(commandData(line(s))), toolkitEscapeData(s); got != want {
			t.Fatalf("data: %q, the toolkit writes %q", got, want)
		}
		if got, want := string(commandProperty(line(s))), toolkitEscapeProperty(s); got != want {
			t.Fatalf("property: %q, the toolkit writes %q", got, want)
		}

		title, message := clean(s, showTitle, 0), clean(s, showReason, 0)
		written := annotation{kind: kindWarning, file: "src/a b.go", line: 3, endLine: 5, title: title, message: message}.String()
		if strings.Count(written, "\n") != 1 || !strings.HasSuffix(written, "\n") || strings.Contains(written, "\r") {
			t.Fatalf("not exactly one line: %q", written)
		}
		name, props, data, ok := runnerParse(strings.TrimSuffix(written, "\n"))
		if !ok || name != "warning" {
			t.Fatalf("the runner reads %q as command %q (%v)", written, name, ok)
		}
		wantProps := map[string]string{"file": "src/a b.go", "line": "3", "endLine": "5"}
		if shown := strings.TrimLeft(string(title), "="); shown != "" {
			wantProps["title"] = shown
		}
		if len(props) != len(wantProps) {
			t.Fatalf("properties %q, want %q", props, wantProps)
		}
		for key, want := range wantProps {
			if props[key] != want {
				t.Fatalf("property %s is read as %q, written was %q", key, props[key], want)
			}
		}
		if data != string(message) {
			t.Fatalf("the message is read as %q, written was %q", data, message)
		}
	})
}

func TestAnnotationKinds(t *testing.T) {
	cases := []struct {
		outcome policy.Outcome
		kind    annotationKind
		shown   bool
	}{
		{policy.OutcomeBlock, kindError, true},
		{policy.OutcomeWarn, kindWarning, true},
		{policy.OutcomeRecord, kindNotice, true},
		{policy.OutcomeIgnored, "", false},
		{policy.OutcomeBaselined, "", false},
		{"", kindError, true},
		{"defer", kindError, true},
		{"BLOCK", kindError, true},
	}
	for _, c := range cases {
		kind, shown := annotationKindOf(c.outcome)
		if kind != c.kind || shown != c.shown {
			t.Errorf("annotationKindOf(%q) = %q, %v; want %q, %v", c.outcome, kind, shown, c.kind, c.shown)
		}
	}
}

func annotate(t testing.TB, in Input, max int) ([]string, AnnotationReport) {
	t.Helper()
	var buf bytes.Buffer
	report, err := Annotations(&buf, in, max)
	if err != nil {
		t.Fatalf("Annotations: %v", err)
	}
	out := buf.String()
	if out == "" {
		return nil, report
	}
	if !strings.HasSuffix(out, "\n") {
		t.Fatalf("the output does not end with a line end: %q", clip(out))
	}
	return strings.Split(strings.TrimSuffix(out, "\n"), "\n"), report
}

func TestAnnotationsOfTheSample(t *testing.T) {
	lines, report := annotate(t, sample(t), 50)
	want := []string{
		"::error title=secgate%3A 검사가 되지 않았어요 (osv)::검사를 끝까지 하지 못했어요. 하기로 한 검사가 되지 않은 것이라 배포를 막아요. — 취약점 DB 를 내려받지 못했어요.",
		"::error file=deploy/app.env,line=4,endLine=4,title=secgate%3A critical generic-api-key::저장소에 자격 증명이 들어 있어요 — 비밀 값 유출은 심각도와 상관없이 배포를 막아요. 이 값을 지금 폐기하고 새로 발급해 주세요.",
		"::error title=secgate%3A critical CVE-2024-0005::openssl: 버퍼 넘침 — 위치: openssl@3.0.1 — registry.example/app:1.0 — 심각도(critical)가 차단 등급이라 배포를 막아요 (policy.block).",
		"::error file=web/package-lock.json,line=12,title=secgate%3A high CVE-2024-0001::lodash: 프로토타입 오염 — 심각도(high)가 차단 등급이라 배포를 막아요 (policy.block).",
		"::error file=api/Cargo.lock,title=secgate%3A high lockfile.unreadable::잠금 파일을 읽지 못했어요 — 심각도(high)가 차단 등급이라 배포를 막아요 (policy.block).",
		"::warning file=web/package-lock.json,line=40,title=secgate%3A medium CVE-2024-0002::minimist: 인자 주입 — 심각도(medium)가 경고 등급이라 경고만 해요 (policy.warn).",
		"::notice file=web/package-lock.json,line=77,title=secgate%3A low CVE-2024-0004::debug: 느린 정규식 — 심각도(low)가 차단 등급도 경고 등급도 아니라서 기록만 해요.",
	}
	if len(lines) != len(want) {
		t.Fatalf("%d lines, want %d:\n%s", len(lines), len(want), strings.Join(lines, "\n"))
	}
	for i := range want {
		// The reason is the gate's wording; this test is about the renderer's part of the line.
		gotHead, _, _ := strings.Cut(lines[i], " — 심각도(")
		wantHead, _, _ := strings.Cut(want[i], " — 심각도(")
		if gotHead != wantHead {
			t.Errorf("line %d\n got %s\nwant %s", i+1, lines[i], want[i])
		}
	}
	if report != (AnnotationReport{Written: 7, Total: 7}) {
		t.Errorf("report %+v", report)
	}
	// The finding an exception covers gets no annotation.
	for _, row := range lines {
		if strings.Contains(row, "CVE-2024-0003") {
			t.Errorf("an excepted finding is annotated: %s", row)
		}
	}
}

func TestAnnotationsTopN(t *testing.T) {
	in := sample(t)
	all, _ := annotate(t, in, 100)
	for max := -1; max <= 9; max++ {
		lines, report := annotate(t, in, max)
		switch {
		case max < 1:
			if len(lines) != 0 || report != (AnnotationReport{Total: 7, Omitted: 7}) {
				t.Errorf("max %d: %d lines, report %+v", max, len(lines), report)
			}
		case max >= 7:
			if strings.Join(lines, "\n") != strings.Join(all, "\n") || report != (AnnotationReport{Written: 7, Total: 7}) {
				t.Errorf("max %d: not the complete list (report %+v)", max, report)
			}
		default:
			if len(lines) != max || report != (AnnotationReport{Written: max, Total: 7, Omitted: 7 - (max - 1)}) {
				t.Fatalf("max %d: %d lines, report %+v", max, len(lines), report)
			}
			if strings.Join(lines[:max-1], "\n") != strings.Join(all[:max-1], "\n") {
				t.Errorf("max %d: the lines that are written are not the first of the complete list", max)
			}
			// The line about the rest has the kind of the most important annotation that was left out.
			kind, _, _, _ := runnerParse(all[max-1])
			want := "::" + kind + " title=secgate%3A 주석을 다 달지 못했어요::주석 7건 가운데 " + strconv.Itoa(7-(max-1)) +
				"건은 달지 않았어요. 중요한 것부터 달았어요. 전체 목록은 작업 요약(job summary)과 결과 파일에 있어요."
			if lines[max-1] != want {
				t.Errorf("max %d: the last line\n got %s\nwant %s", max, lines[max-1], want)
			}
		}
	}
}

// Errors come before warnings and those before notices, whatever order the decision lists them in.
func TestAnnotationsOrder(t *testing.T) {
	in := bulk(200, "순서")
	lines, report := annotate(t, in, 1000)
	if report.Omitted != 0 || report.Written != len(lines) || report.Total != len(lines) {
		t.Fatalf("report %+v for %d lines", report, len(lines))
	}
	rank := map[string]int{"error": 0, "warning": 1, "notice": 2}
	last, counts := 0, map[string]int{}
	for i, row := range lines {
		name, _, _, ok := runnerParse(row)
		if !ok || rank[name] < last {
			t.Fatalf("line %d is a %q after a later kind", i+1, name)
		}
		last = rank[name]
		counts[name]++
	}
	// 10 reasons the gate could not judge, 5 problems that block and 5 that warn, 40 findings of each outcome.
	if counts["error"] != 10+5+40 || counts["warning"] != 5+40 || counts["notice"] != 40 {
		t.Errorf("kinds: %v", counts)
	}
	// Within what blocks: the most severe finding first.
	first := -1
	for i, row := range lines {
		if strings.Contains(row, "title=secgate%3A critical ") {
			first = i
			break
		}
	}
	if first != 15 {
		t.Errorf("the first critical finding is line %d, want it right after the 15 lines about the run", first+1)
	}

	without, _ := annotate(t, Input{}, 10)
	if len(without) != 1 || without[0] != "::error title=secgate%3A 판정이 없어요::판정 결과가 전달되지 않았어요. 판정하지 못한 것은 통과가 아니에요." {
		t.Errorf("without a decision: %q", without)
	}
}

// checkAnnotations fails the test when a line of annotations is anything but one complete command of the
// three kinds, with the properties the renderer writes and visible one-line text in each of them.
func checkAnnotations(t testing.TB, lines []string) {
	t.Helper()
	for i, row := range lines {
		if strings.ContainsAny(row, "\r\n") || row == "" {
			t.Fatalf("line %d is empty or holds a line end: %q", i+1, clip(row))
		}
		if !strings.HasPrefix(row, "::error ") && !strings.HasPrefix(row, "::warning ") && !strings.HasPrefix(row, "::notice ") {
			t.Fatalf("line %d does not begin with a command of the renderer: %q", i+1, clip(row))
		}
		if strings.Contains(row, "##[") {
			t.Errorf("line %d holds the prefix of a legacy command: %q", i+1, clip(row))
		}
		name, props, data, ok := runnerParse(row)
		if !ok || (name != "error" && name != "warning" && name != "notice") {
			t.Fatalf("line %d is read as command %q (%v): %q", i+1, name, ok, clip(row))
		}
		for key, value := range props {
			switch key {
			case "file":
				if path, ok := repoPath(value); !ok || string(path) != value {
					t.Errorf("line %d: file %q is not a path in the repository", i+1, value)
				}
			case "line", "endLine":
				if n, err := strconv.Atoi(value); err != nil || n < 1 {
					t.Errorf("line %d: %s=%q", i+1, key, value)
				}
			case "title":
				if !visible(value) || !strings.HasPrefix(value, "secgate: ") {
					t.Errorf("line %d: title %q", i+1, clip(value))
				}
			default:
				t.Errorf("line %d: a property the renderer does not write: %s=%q", i+1, key, clip(value))
			}
		}
		if props["title"] == "" {
			t.Errorf("line %d has no title: %q", i+1, clip(row))
		}
		if (props["line"] != "" || props["endLine"] != "") && props["file"] == "" {
			t.Errorf("line %d has a line number without a file", i+1)
		}
		if start, _ := strconv.Atoi(props["line"]); props["endLine"] != "" {
			if end, _ := strconv.Atoi(props["endLine"]); start < 1 || end < start {
				t.Errorf("line %d ends at line %q before it starts at %q", i+1, props["endLine"], props["line"])
			}
		}
		if !visible(data) || data == "" {
			t.Errorf("line %d: the message is empty or not visible one-line text: %q", i+1, clip(data))
		}
	}
}

func TestAnnotationsHostile(t *testing.T) {
	for _, a := range attacks {
		t.Run(a.name, func(t *testing.T) {
			in := hostileInput(a.text)
			for _, max := range []int{1, 3, 100} {
				lines, report := annotate(t, in, max)
				checkAnnotations(t, lines)
				if len(lines) != report.Written || report.Written > max || report.Total != 9 {
					t.Errorf("max %d: %d lines, report %+v", max, len(lines), report)
				}
			}
		})
	}
	checkAnnotations(t, func() []string { l, _ := annotate(t, sample(t), 100); return l }())
}

func FuzzAnnotations(f *testing.F) {
	for _, a := range attacks {
		if len(a.text) < 2000 {
			f.Add(a.text, 5)
		}
	}
	f.Fuzz(func(t *testing.T, text string, max int) {
		lines, report := annotate(t, hostileInput(text), max)
		checkAnnotations(t, lines)
		if report.Written != len(lines) || (max >= 1 && len(lines) > max) || (max < 1 && len(lines) != 0) {
			t.Fatalf("max %d: %d lines, report %+v", max, len(lines), report)
		}
		if report.Total != report.Written+report.Omitted && report.Total != report.Written+report.Omitted-1 {
			t.Fatalf("the report does not add up: %+v", report)
		}
	})
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("the output is closed") }

func TestAnnotationsReportsAWriteError(t *testing.T) {
	if _, err := Annotations(brokenWriter{}, sample(t), 10); err == nil {
		t.Error("an error of the writer was swallowed")
	}
}
