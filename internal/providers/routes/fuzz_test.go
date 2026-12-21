package routes

import (
	"context"
	"testing"
	"unicode/utf8"
)

// The fuzz tests feed arbitrary bytes to every lexer and to the extractors behind them. The properties: no
// panic, no hang, bounded output; every token line is within the file; a token list the lexer accepts has
// balanced brackets or is refused by newToks with an error.

var lexSeeds = []string{
	"", "\"", "'", "`", "/*", "/* /* */", "r#\"x\"#", "b'a'", "'a", "'\\u{1F600}'", "`${`${a}`}`", "/[/]/g",
	"a / b / c", "x = /re/\n.y", "f\"{x}\"", "'''a\n'''", "\\\n", "\uFEFFfn main() {}", "\xff\xfe\x00",
	".route(\"/a\", get(h))", "app.get('/a', h)", "@app.get('/a')\ndef f(): pass", "(((((", ")))))", "{[}]",
}

func lexProperty(t *testing.T, lex func([]byte) ([]tok, error), data []byte) {
	list, err := lex(data)
	if err != nil {
		return
	}
	if len(list) > maxTokens {
		t.Fatalf("%d tokens", len(list))
	}
	lines := 1
	for _, b := range data {
		if b == '\n' {
			lines++
		}
	}
	for _, tk := range list {
		if tk.line < 1 || tk.line > lines {
			t.Fatalf("token %q on line %d of %d", tk.s, tk.line, lines)
		}
	}
	if x, err := newToks(list); err == nil {
		for i, p := range x.pair {
			if p >= 0 && x.pair[p] != i {
				t.Fatalf("pairs are not symmetric at %d", i)
			}
		}
	}
}

func FuzzLexRust(f *testing.F) {
	for _, s := range lexSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) { lexProperty(t, lexRust, data) })
}

func FuzzLexJS(f *testing.F) {
	for _, s := range lexSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) { lexProperty(t, lexJS, data) })
}

func FuzzLexPython(f *testing.F) {
	for _, s := range lexSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) { lexProperty(t, lexPython, data) })
}

// FuzzExtract runs every extractor on one file under each language's name; it must not panic, and every route
// must have a path that starts with a slash.
func FuzzExtract(f *testing.F) {
	for _, s := range lexSeeds {
		f.Add([]byte(s))
	}
	f.Add([]byte("let a = Router::new().nest(\"/x\", a).merge(a);"))
	f.Add([]byte("const r = express.Router(); r.use('/a', r); app.use(r)"))
	f.Add([]byte("package main\nimport \"net/http\"\nfunc main(){ m := http.NewServeMux(); m.Handle(\"/a/\", m) }"))
	f.Add([]byte("from fastapi import APIRouter\nr = APIRouter()\nr.include_router(r)\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, name := range []string{"src/main.rs", "app.js", "main.go", "app.py"} {
			p := &project{}
			for _, x := range extractors {
				if x.wants(name) {
					if err := x.run(context.Background(), []source{{rel: name, data: data}}, p); err != nil {
						t.Fatal(err)
					}
				}
			}
			for _, r := range p.flatten() {
				if r.Path == "" || r.Path[0] != '/' {
					t.Fatalf("route path %q", r.Path)
				}
			}
		}
	})
}

// FuzzClean: the cleaned text is one line, valid UTF-8, bounded, and free of control and format characters.
func FuzzClean(f *testing.F) {
	for _, s := range []string{"", "a\nb", "‮\x1b[31m", "\xff", "가나다"} {
		f.Add(s, 10)
	}
	f.Fuzz(func(t *testing.T, s string, max int) {
		if max < 2 || max > 1000 {
			return
		}
		out := clean(s, max)
		if !utf8.ValidString(out) || utf8.RuneCountInString(out) > max {
			t.Fatalf("%q", out)
		}
		for _, r := range out {
			if r < 0x20 || r == 0x7f || r == 0x202e || r == 0x2028 {
				t.Fatalf("control character in %q", out)
			}
		}
	})
}
