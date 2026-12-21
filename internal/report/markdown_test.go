package report

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCode(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"plain", "CVE-2024-0001", "`CVE-2024-0001`"},
		{"markdown is inert", "**bold** [x](y) <b>", "`**bold** [x](y) <b>`"},
		{"mention and issue", "@someone #1", "`@someone #1`"},
		{"one backtick inside", "a`b", "``a`b``"},
		{"two backticks inside", "a``b", "```a``b```"},
		{"mixed runs take the longest", "a`b```c``d", "````a`b```c``d````"},
		{"starts with a backtick", "`a", "`` `a ``"},
		{"ends with a backtick", "a`", "`` a` ``"},
		{"only a backtick", "`", "`` ` ``"},
		{"capped run", strings.Repeat("`", 30), "``````` ``````\ufffd ```````"},
		{"line ends", "a\nb", "`a b`"},
		{"nothing to show", " \n ", emptyText},
		{"empty", "", emptyText},
		{"backslash at the end", `a\`, "`a\\`"},
		{"pipe", "a|b", "`a|b`"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Code(c.in).s
			if got != c.want {
				t.Errorf("Code(%q)\n got %q\nwant %q", c.in, got, c.want)
			}
		})
	}
}

// The delimiter never gets near the length at which GitHub's parser stops pairing backtick strings (80).
func TestCodeDelimiterStaysShort(t *testing.T) {
	for n := 1; n <= 300; n++ {
		got := Code("x" + strings.Repeat("`", n) + "y").s
		run := 0
		for run < len(got) && got[run] == '`' {
			run++
		}
		want := min(n, maxTickRun) + 1
		if run != want {
			t.Fatalf("%d backticks in the text: a delimiter of %d, want %d", n, run, want)
		}
	}
	if maxTickRun+1 >= 80 {
		t.Fatalf("maxTickRun %d leaves no room below the parser's limit", maxTickRun)
	}
}

func TestCodeN(t *testing.T) {
	if got := CodeN("abcdefgh", 4).s; got != "`abc…`" {
		t.Errorf("CodeN cut: got %q", got)
	}
	long := strings.Repeat("가", 5000)
	if got := CodeN(long, 1<<30).s; len([]rune(got)) != maxCodeRunes+2 {
		t.Errorf("CodeN has to stop at maxCodeRunes: %d runes", len([]rune(got)))
	}
	if got := CodeN("abc", 0).s; got != emptyText {
		t.Errorf("CodeN with no room: got %q", got)
	}
}

func TestNumber(t *testing.T) {
	for n, want := range map[int]string{
		0: "0", 7: "7", 999: "999", 1000: "1,000", 65536: "65,536", 1048576: "1,048,576", 1234567890: "1,234,567,890",
		-1: "-1", -1000: "-1,000", -123456: "-123,456",
	} {
		if got := Number(n).s; got != want {
			t.Errorf("Number(%d) = %q, want %q", n, got, want)
		}
		if hexRun.MatchString(Number(n).s) {
			t.Errorf("Number(%d) = %q can be read as the start of a commit hash", n, Number(n).s)
		}
	}
}

func TestLink(t *testing.T) {
	good := []string{
		"https://github.com/org/repo/actions/runs/123456",
		"https://ci.example.com:8443/job/secgate/12",
		"https://example.com",
		"https://example.com/a_b/c-d/e.f~g/",
	}
	for _, u := range good {
		m, ok := Link("전체 보고서", u)
		if !ok || m.s != "[전체 보고서]("+u+")" {
			t.Errorf("Link(%q) = %q, %v", u, m.s, ok)
		}
	}
	bad := []string{
		"", "http://example.com/x", "javascript:alert(1)", "https://", "https://example.com/a b",
		"https://example.com/a)b", "https://example.com/a?b=c", "https://example.com/a#b", "https://user@example.com/",
		"https://example.com/%2e%2e", "https://EXAMPLE.com/", "https://example.com/\n", "https://-example.com/",
		"https://example.com/<b>", "https://example.com/a](b", "//example.com/a", "https://example.com:123456/",
		"https://example.com/" + strings.Repeat("a", 501), "data:text/html,x", " https://example.com/",
	}
	for _, u := range bad {
		m, ok := Link("전체 보고서", u)
		if ok {
			t.Errorf("Link(%q) was accepted: %q", u, m.s)
			continue
		}
		outside, _, balanced := splitCodeSpans(m.s)
		if !balanced || outside != "전체 보고서: \x00" && outside != "전체 보고서: "+emptyText {
			t.Errorf("Link(%q): the refused address is not in a code span: %q", u, m.s)
		}
	}
	if m, ok := Link("나쁜 [이름]", "https://example.com/"); ok {
		t.Errorf("a label with brackets was accepted: %q", m.s)
	}
}

func TestTable(t *testing.T) {
	tb := NewTable("처리", "high", "합계")
	tb.Row("막아요", 1200, 3)
	tb.Row("경고", 5)
	tb.Row("기록", 1, 2, 3, 4)
	want := "| 처리 | high | 합계 |\n| --- | ---: | ---: |\n| 막아요 | 1,200 | 3 |\n| 경고 | 5 |  |\n| 기록 | 1 | 2 |\n"
	if got := tb.render(); got != want {
		t.Errorf("table\n got %q\nwant %q", got, want)
	}
	var none *Table
	if none.render() != "" || NewTable().render() != "" {
		t.Error("a table without columns renders nothing")
	}
	broken := NewTable("a|b", "c\nd")
	broken.Row("e|f")
	if got := broken.render(); strings.Count(got, "\n") != 3 || strings.Contains(got, "a|b") || strings.Contains(got, "e|f") {
		t.Errorf("a heading must not be able to break the table: %q", got)
	}

	pieces := NewTable("이름", "상태", "수")
	pieces.Cells(Code("a|b"), Static("좋아요|나빠요"), Number(1200))
	pieces.Cells(Code("only one"))
	pieces.Cells(Static("1"), Static("2\n3"), Static("4"), Static("5"))
	want = "| 이름 | 상태 | 수 |\n| --- | ---: | ---: |\n| `a/b` | 좋아요/나빠요 | 1,200 |\n| `only one` |  |  |\n| 1 | 2 3 | 4 |\n"
	if got := pieces.render(); got != want {
		t.Errorf("table of pieces\n got %q\nwant %q", got, want)
	}
}

// No text ends a table cell or leaves its code span: a row holds the pipes the renderer wrote and no others.
func TestTableCellsHostile(t *testing.T) {
	for _, a := range attacks {
		for _, text := range []string{a.text, a.text + `\`, `\` + a.text + `|`, "`" + a.text + "`"} {
			tb := NewTable("이름", "상태")
			tb.Cells(Code(text), Static("끝"))
			rows := strings.Split(tb.render(), "\n")
			if len(rows) != 4 || rows[3] != "" {
				t.Fatalf("%s: the table has %d lines: %q", a.name, len(rows), rows)
			}
			row := rows[2]
			if strings.Count(row, "|") != 3 || !strings.HasPrefix(row, "| ") || !strings.HasSuffix(row, " | 끝 |") {
				t.Errorf("%s: the row is not two cells: %q", a.name, row)
				continue
			}
			inside := strings.TrimSuffix(strings.TrimPrefix(row, "| "), " | 끝 |")
			if inside == emptyText {
				continue
			}
			if outside, spans, balanced := splitCodeSpans(inside); outside != "\x00" || len(spans) != 1 || !balanced {
				t.Errorf("%s: the cell is not one code span: %q", a.name, inside)
			}
		}
	}
}

func FuzzCode(f *testing.F) {
	for _, a := range attacks {
		f.Add(a.text)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := Code(s).s
		if strings.ContainsAny(got, "\r\n") {
			t.Fatalf("a line end in %q", got)
		}
		tb := NewTable("a", "b")
		tb.Cells(Code(s), Static("z"))
		if rows := strings.Split(tb.render(), "\n"); len(rows) != 4 || strings.Count(rows[2], "|") != 3 || !strings.HasSuffix(rows[2], " | z |") {
			t.Fatalf("the text changes the cells of a table row: %q", rows)
		}
		if got == emptyText {
			if clean(s, codeRunes, capTicks) != "" {
				t.Fatalf("text with something to show became the empty mark: %q", s)
			}
			return
		}
		outside, spans, balanced := splitCodeSpans(got)
		if !balanced || len(spans) != 1 || outside != "\x00" {
			t.Fatalf("not exactly one code span: %q (outside %q, %d spans)", got, outside, len(spans))
		}
		// What the parser hands on is the cleaned text itself: one space is taken off each side when both are there.
		content := spans[0]
		if strings.HasPrefix(content, " ") && strings.HasSuffix(content, " ") && strings.TrimSpace(content) != "" {
			content = content[1 : len(content)-1]
		}
		if want := string(clean(s, codeRunes, capTicks)); content != want {
			t.Fatalf("the span holds %q, the cleaned text is %q", content, want)
		}
		// Next to the renderer's own text the span still stands alone.
		outside, spans, balanced = splitCodeSpans("위치: " + got + " · 다음: " + got + " 끝")
		if !balanced || len(spans) != 2 || outside != "위치: \x00 · 다음: \x00 끝" {
			t.Fatalf("two spans in one line run together: %q", got)
		}
	})
}

// TestTrustBoundary holds the source of the package to the rule its safety rests on: text that is not
// written in the source code becomes a Markdown, a line, a sarifText, a sarifURI or a cmdValue only inside
// the file that neutralises it for that form. A conversion anywhere else — the way a finding's text could be
// passed off as the renderer's own — fails this test.
func TestTrustBoundary(t *testing.T) {
	home := map[string]string{
		"constant": "markdown.go", "Markdown": "markdown.go", "line": "text.go",
		"sarifText": "sarif_text.go", "sarifURI": "sarif_text.go", "cmdValue": "annotations.go",
	}
	// In annotations.go the conversion to cmdValue is allowed in the two escaping functions only.
	escapers := map[string]bool{"commandData": true, "commandProperty": true}

	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, _ := decl.(*ast.FuncDecl)
			inside := ""
			if fn != nil {
				inside = fn.Name.Name
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CallExpr:
					id, ok := x.Fun.(*ast.Ident)
					if !ok || home[id.Name] == "" || len(x.Args) != 1 {
						return true
					}
					checked++
					if isConstantText(x.Args[0]) {
						return true
					}
					if name != home[id.Name] || (id.Name == "cmdValue" && !escapers[inside]) {
						t.Errorf("%s: %s(…) turns a value into trusted text outside %s", fset.Position(x.Pos()), id.Name, home[id.Name])
					}
				case *ast.CompositeLit:
					if id, ok := x.Type.(*ast.Ident); ok && id.Name == "Markdown" {
						checked++
						if name != home["Markdown"] {
							t.Errorf("%s: a Markdown value is put together outside markdown.go", fset.Position(x.Pos()))
						}
					}
				}
				return true
			})
		}
		// No structure of a SARIF document has a field of type string, apart from the fields that hold one of
		// a fixed set of words.
		words := map[string]bool{
			"Schema": true, "Version": true, "Level": true, "Kind": true, "Status": true, "URIBaseID": true,
			"SecuritySeverity": true,
		}
		ast.Inspect(file, func(n ast.Node) bool {
			spec, ok := n.(*ast.TypeSpec)
			if !ok || !strings.HasPrefix(spec.Name.Name, "sarif") {
				return true
			}
			st, ok := spec.Type.(*ast.StructType)
			if !ok {
				return true
			}
			for _, field := range st.Fields.List {
				id, ok := field.Type.(*ast.Ident)
				if !ok || id.Name != "string" {
					continue
				}
				for _, fieldName := range field.Names {
					if !words[fieldName.Name] {
						t.Errorf("%s: %s.%s is a string; text of a SARIF document is a sarifText", fset.Position(field.Pos()), spec.Name.Name, fieldName.Name)
					}
				}
			}
			return true
		})
	}
	if checked < 10 {
		t.Fatalf("only %d conversions were looked at; the test no longer sees the code", checked)
	}

	// The control: the same check finds a conversion that breaks the rule.
	src := "package report\nfunc bad(s string) Markdown { return Static(constant(s)) }\n"
	path := filepath.Join(t.TempDir(), "bad.go")
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	ast.Inspect(file, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "constant" && !isConstantText(call.Args[0]) {
				found = true
			}
		}
		return true
	})
	if !found {
		t.Fatal("the check does not see a conversion of a variable")
	}
}

// isConstantText reports whether an expression is text written in the source code: a string literal, or
// literals joined with "+".
func isConstantText(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		return x.Kind == token.STRING
	case *ast.ParenExpr:
		return isConstantText(x.X)
	case *ast.BinaryExpr:
		return x.Op == token.ADD && isConstantText(x.X) && isConstantText(x.Y)
	}
	return false
}
