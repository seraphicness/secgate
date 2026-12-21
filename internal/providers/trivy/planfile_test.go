package trivy

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"strings"
	"testing"
	"testing/iotest"
)

// trivyTakesForPlan is the test the pinned Trivy applies to the content of a ".json" file, line for line
// (detectJSON and detectTerraformPlanJSON in pkg/iac/detection): the content is valid JSON as a whole, its
// first value decodes into a map, and the map has both names.
func trivyTakesForPlan(content []byte) bool {
	if !json.Valid(content) {
		return false
	}
	contents := make(map[string]any)
	if err := json.NewDecoder(bytes.NewReader(content)).Decode(&contents); err != nil {
		return false
	}
	for _, k := range []string{"terraform_version", "format_version"} {
		if _, ok := contents[k]; !ok {
			return false
		}
	}
	return true
}

// decodes reports whether Trivy's two further questions are answered with yes: valid as a whole, and decoded
// without an error. For such a document looksLikePlan has to give Trivy's answer exactly.
func decodes(content []byte) bool {
	var any any
	return json.Valid(content) && json.NewDecoder(bytes.NewReader(content)).Decode(&any) == nil
}

func mustLookLikePlan(t *testing.T, content string) bool {
	t.Helper()
	got, err := looksLikePlan(strings.NewReader(content))
	if err != nil {
		t.Fatalf("%.80q: %v", content, err)
	}
	return got
}

func TestLooksLikePlan(t *testing.T) {
	long := strings.Repeat("k", 10000)
	for _, c := range []struct {
		name, content string
		want          bool
	}{
		{"both names", `{"format_version":"1.2","terraform_version":"1.9.0"}`, true},
		{"the other way round, spread out", "\n\t {\r\n  \"terraform_version\" :\t\"1.9.0\" ,\n  \"format_version\"\n:\n\"1.2\"\n}\n", true},
		{"among other members", `{"a":1,"terraform_version":"1","b":[1,2],"format_version":"1","c":null}`, true},
		{"a character of each name escaped", `{"terraform\u005fversion":1,"format\u005Fversion":2}`, true},
		{"every character escaped", `{"\u0074\u0065\u0072\u0072\u0061\u0066\u006f\u0072\u006d\u005f\u0076\u0065\u0072\u0073\u0069\u006f\u006e":1,"\u0066\u006f\u0072\u006d\u0061\u0074\u005f\u0076\u0065\u0072\u0073\u0069\u006f\u006e":1}`, true},
		{"a name given twice", `{"terraform_version":1,"terraform_version":2,"format_version":3}`, true},
		{"after values that look like the end", `{"x":"}\"{[,","y":[{"a":"]"},"}"],"z":{"q":{"r":"\\"}},"terraform_version":1,"format_version":2}`, true},
		{"after a name too long to keep", `{"` + long + `":1,"terraform_version":1,"format_version":2}`, true},
		{"after words and numbers", `{"a":true,"b":false,"c":null,"d":-1.5e+3,"terraform_version":1,"format_version":2}`, true},
		{"a number no float holds", `{"big":1e999,"terraform_version":1,"format_version":2}`, true},
		{"cut short after both names", `{"terraform_version":"1","format_version":`, true},
		{"something after the object", `{"terraform_version":"1","format_version":"2"} trailing`, true},

		{"one name", `{"terraform_version":"1.9.0"}`, false},
		{"the other name", `{"format_version":"1.2"}`, false},
		{"one level down", `{"a":{"terraform_version":1,"format_version":2}}`, false},
		{"in a list", `[{"terraform_version":1,"format_version":2}]`, false},
		{"as values", `{"a":"terraform_version","b":"format_version"}`, false},
		{"one as a value, one as a name", `{"terraform_version":"format_version"}`, false},
		{"a longer name", `{"terraform_versions":1,"format_version":2}`, false},
		{"a shorter name", `{"terraform_versio":1,"format_version":2}`, false},
		{"another case", `{"Terraform_Version":1,"format_version":2}`, false},
		{"a name with a space", `{"terraform_version ":1,"format_version":2}`, false},
		{"an escape that is none", `{"terraform\u005gversion":1,"format_version":2}`, false},
		{"a name that only ends like one", `{"` + long + `terraform_version":1,"format_version":2}`, false},
		{"an empty object", `{}`, false},
		{"nothing", ``, false},
		{"white space", " \n\t", false},
		{"null", `null`, false},
		{"a string", `"terraform_version format_version"`, false},
		{"a number", `12`, false},
		{"a byte order mark first", "\xef\xbb\xbf" + `{"terraform_version":1,"format_version":2}`, false},
		{"cut short before the second name", `{"terraform_version":"1","format_ver`, false},
		{"cut short in a value", `{"terraform_version":"1","x":"abc`, false},
		{"cut short in a list", `{"terraform_version":"1","x":[1,2`, false},
		{"cut short in a word", `{"terraform_version":"1","x":tru`, false},
		{"no comma between the members", `{"terraform_version":1 "format_version":2}`, false},
		{"no colon", `{"terraform_version" 1,"format_version":2}`, false},
		{"a name without quotes", `{terraform_version:1,"format_version":2}`, false},
		{"the object ends before the second name", `{"terraform_version":1},"format_version":2}`, false},
		{"a zip archive", "PK\x03\x04\x14\x00\x00\x00", false},
	} {
		if got := mustLookLikePlan(t, c.content); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
		// Whatever Trivy takes for a plan is taken for one; and for a document Trivy can decode, the answers
		// are the same.
		content := []byte(c.content)
		if trivyTakesForPlan(content) && !c.want {
			t.Errorf("%s: Trivy takes this for a plan, and the table says it is none", c.name)
		}
		if decodes(content) && trivyTakesForPlan(content) != c.want {
			t.Errorf("%s: Trivy's answer for a document it can decode is %v, the table says %v", c.name, !c.want, c.want)
		}
	}
}

// A value of any size is passed over without being kept, and an error of the file is passed on.
func TestLooksLikePlanReadsOnce(t *testing.T) {
	huge := `{"x":"` + strings.Repeat("a", 3<<20) + `","y":[` + strings.Repeat(`{"k":"v"},`, 100000) + `1],"terraform_version":1,"format_version":2}`
	// One byte at a time: nothing may depend on how the content arrives.
	got, err := looksLikePlan(iotest.OneByteReader(strings.NewReader(huge[:200] + huge[len(huge)-200:])))
	if err != nil || got {
		t.Errorf("two halves that do not belong together: %v, %v", got, err)
	}
	if got, err := looksLikePlan(strings.NewReader(huge)); err != nil || !got {
		t.Errorf("the names after large values: %v, %v", got, err)
	}
	if got, err := looksLikePlan(iotest.OneByteReader(strings.NewReader(`{"terraform\u005fversion":1,"format_version":2}`))); err != nil || !got {
		t.Errorf("one byte at a time: %v, %v", got, err)
	}
	allocated := testing.AllocsPerRun(3, func() {
		if got, err := looksLikePlan(strings.NewReader(huge)); err != nil || !got {
			t.Fatalf("%v, %v", got, err)
		}
	})
	// The buffer, and a few names: not something for every one of the hundred thousand values.
	if allocated > 50 {
		t.Errorf("%v allocations for a document with 100000 values", allocated)
	}

	broken := errors.New("the disk is gone")
	for _, content := range []string{``, `{`, `{"terraform_version"`, `{"terraform_version":`, `{"terraform_version":"1`, `{"terraform_version":1,`, `{"a":[1,`, `{"a":tr`} {
		_, err := looksLikePlan(io.MultiReader(strings.NewReader(content), iotest.ErrReader(broken)))
		if !errors.Is(err, broken) {
			t.Errorf("after %q the error of the file is %v", content, err)
		}
	}
}

// jsonValue makes a random JSON value. Names are drawn from a few that matter and a few that do not.
func jsonValue(r *rand.Rand, depth int) any {
	names := []string{"terraform_version", "format_version", "terraform_versions", "version", "a", "b", "format", "x\"y", "back\\slash", "한글", "{", "}", "[", "]", ","}
	texts := []string{"", "1.9.0", "terraform_version", "}", "\"", "\\", "]}", "a,b", "line\nline", "tab\t", "\u2028", "é", "{\"terraform_version\":1}"}
	kind := r.IntN(8)
	if depth > 3 && kind < 2 {
		kind = 2
	}
	switch kind {
	case 0:
		object := map[string]any{}
		for n := r.IntN(5); n > 0; n-- {
			object[names[r.IntN(len(names))]] = jsonValue(r, depth+1)
		}
		return object
	case 1:
		list := []any{}
		for n := r.IntN(4); n > 0; n-- {
			list = append(list, jsonValue(r, depth+1))
		}
		return list
	case 2, 3:
		return texts[r.IntN(len(texts))]
	case 4:
		return r.Float64()*2000 - 1000
	case 5:
		return r.IntN(2) == 0
	case 6:
		return nil
	}
	return r.IntN(100000)
}

// respell writes a JSON document another way without changing what it says: white space between the tokens,
// and characters of strings as "\u" escapes.
func respell(r *rand.Rand, doc []byte) []byte {
	var out bytes.Buffer
	space := func() {
		for r.IntN(4) == 0 {
			out.WriteByte(" \t\n\r"[r.IntN(4)])
		}
	}
	inString := false
	for i := 0; i < len(doc); i++ {
		c := doc[i]
		switch {
		case inString && c == '\\':
			out.WriteByte(c)
			i++
			out.WriteByte(doc[i])
		case inString && c == '"':
			inString = false
			out.WriteByte(c)
			space()
		case inString && c < 0x80 && r.IntN(5) == 0:
			fmt.Fprintf(&out, `\u%04x`, c)
		case inString:
			out.WriteByte(c)
		case c == '"':
			space()
			inString = true
			out.WriteByte(c)
		case strings.IndexByte("{}[],:", c) >= 0:
			space()
			out.WriteByte(c)
			space()
		default:
			out.WriteByte(c)
		}
	}
	return out.Bytes()
}

// Whatever the pinned Trivy takes for a plan, looksLikePlan takes for one — or a plan Trivy reads would be
// missing from secgate's list, and nothing would notice when Trivy fails on it. And a document that Trivy can
// decode gets the same answer from both: a file is not reported as a plan that was not examined when it is no
// plan.
func TestLooksLikePlanCoversTrivy(t *testing.T) {
	r := rand.New(rand.NewPCG(20261221, 7))
	plans, others, damaged := 0, 0, 0
	check := func(doc []byte) {
		t.Helper()
		ours, err := looksLikePlan(bytes.NewReader(doc))
		if err != nil {
			t.Fatalf("%q: %v", doc, err)
		}
		theirs := trivyTakesForPlan(doc)
		switch {
		case theirs && !ours:
			t.Fatalf("Trivy takes this for a plan, looksLikePlan does not:\n%s", doc)
		case decodes(doc) && theirs != ours:
			t.Fatalf("Trivy can decode this and says %v, looksLikePlan says %v:\n%s", theirs, ours, doc)
		case theirs:
			plans++
		case decodes(doc):
			others++
		default:
			damaged++
		}
	}
	for i := 0; i < 20000; i++ {
		value := jsonValue(r, 0)
		if object, ok := value.(map[string]any); ok && r.IntN(2) == 0 {
			// Half of the objects get the names, so that both answers are well represented.
			object["terraform_version"] = jsonValue(r, 1)
			object["format_version"] = jsonValue(r, 1)
		}
		doc, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		check(doc)
		respelled := respell(r, doc)
		check(respelled)
		// The same with damage: a byte dropped, doubled or replaced, and the document cut short.
		for n := 0; n < 4 && len(respelled) > 0; n++ {
			at := r.IntN(len(respelled))
			broken := append([]byte{}, respelled...)
			switch r.IntN(4) {
			case 0:
				broken = append(broken[:at], broken[at+1:]...)
			case 1:
				broken = append(broken[:at+1], broken[at:]...)
			case 2:
				broken[at] = `{}[]",:\ 1e`[r.IntN(11)]
			case 3:
				broken = broken[:at]
			}
			check(broken)
		}
	}
	// The run means something only when all three kinds of document came up often.
	if plans < 2000 || others < 2000 || damaged < 2000 {
		t.Errorf("%d plans, %d other documents, %d damaged ones", plans, others, damaged)
	}
}

// archiveOf makes a zip archive. A value that starts with "size:" stands for an entry that says it unpacks to
// so many bytes and holds none.
func archiveOf(t *testing.T, names []string, content func(name string) string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, name := range names {
		text := content(name)
		var declared uint64
		if _, err := fmt.Sscanf(text, "size:%d", &declared); err == nil {
			if _, err := w.CreateRaw(&zip.FileHeader{Name: name, Method: zip.Store, UncompressedSize64: declared}); err != nil {
				t.Fatal(err)
			}
			continue
		}
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(f, text); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func archiveWith(t *testing.T, files map[string]string) []byte {
	t.Helper()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	// In the order of the names, so that an archive is the same every time.
	for i := range names {
		for j := i + 1; j < len(names); j++ {
			if names[j] < names[i] {
				names[i], names[j] = names[j], names[i]
			}
		}
	}
	return archiveOf(t, names, func(name string) string { return files[name] })
}

func TestSniffSnapshot(t *testing.T) {
	code := map[string]string{
		"tfplan":                "",
		"tfconfig/modules.json": `[{"Key":"","Source":"","Dir":"."}]`,
		"tfconfig/m-/main.tf":   "resource \"aws_s3_bucket\" \"b\" {}\n",
	}
	with := func(more map[string]string) map[string]string {
		files := map[string]string{}
		for name, text := range code {
			files[name] = text
		}
		for name, text := range more {
			if text == "(none)" {
				delete(files, name)
				continue
			}
			files[name] = text
		}
		return files
	}
	plain := archiveWith(t, code)
	many := func(n int, name func(i int) string) []byte {
		names := []string{"tfplan"}
		for i := 0; i < n; i++ {
			names = append(names, name(i))
		}
		return archiveOf(t, names, func(string) string { return "size:0" })
	}
	for _, c := range []struct {
		name    string
		archive []byte
		isPlan  bool
		unfit   planUnfit
	}{
		{"a saved plan", plain, true, planFit},
		{"nothing but the plan", archiveWith(t, map[string]string{"tfplan": ""}), true, planFit},
		{"no plan in it", archiveWith(t, with(map[string]string{"tfplan": "(none)"})), false, planFit},
		{"the plan under another name", archiveWith(t, with(map[string]string{"tfplan": "(none)", "TFPLAN": "", "x/tfplan": "", "tfplan/": "", "tfplan.bak": ""})), false, planFit},
		{"something before the archive", append([]byte("#!/bin/sh\nexit 0\n"), plain...), true, planFit},
		{"an empty archive", archiveWith(t, nil), false, planFit},
		{"no archive", []byte("terraform plan"), false, planFit},
		{"nothing", nil, false, planFit},
		{"an archive cut short", plain[:len(plain)-30], false, planFit},
		// What an archive holds is listed at its end, and the list is all the test asks about. (Trivy then
		// fails on the files it cannot unpack, and the plan is reported as not examined.)
		{"an archive without its start", plain[40:], true, planFit},

		{"the largest code Trivy is given", archiveWith(t, with(map[string]string{"tfconfig/m-/big.tf": fmt.Sprintf("size:%d", maxPlanCode-len(code["tfconfig/modules.json"])-len(code["tfconfig/m-/main.tf"]))})), true, planFit},
		{"one byte more", archiveWith(t, with(map[string]string{"tfconfig/m-/big.tf": fmt.Sprintf("size:%d", maxPlanCode-len(code["tfconfig/modules.json"])-len(code["tfconfig/m-/main.tf"])+1)})), true, planTooLarge},
		{"a plan that says it is too large", archiveWith(t, map[string]string{"tfplan": fmt.Sprintf("size:%d", maxPlanCode+1)}), true, planTooLarge},
		{"a list of modules that says it is too large", archiveWith(t, with(map[string]string{"tfconfig/modules.json": fmt.Sprintf("size:%d", maxPlanCode+1)})), true, planTooLarge},
		{"sizes that would run over", archiveWith(t, with(map[string]string{"tfconfig/m-/a.tf": "size:18446744073709551615", "tfconfig/m-/b.tf": "size:18446744073709551615", "tfconfig/m-x/c.tf": "size:18446744073709551615"})), true, planTooLarge},
		// What Trivy does not unpack does not count: the state Terraform keeps with the plan.
		{"a large file Trivy does not read", archiveWith(t, with(map[string]string{"tfstate": "size:18446744073709551615", "tfstate-prev": fmt.Sprintf("size:%d", maxPlanCode+1), "tfconfig/other": fmt.Sprintf("size:%d", maxPlanCode+1)})), true, planFit},

		{"as many files as Trivy is given", many(maxPlanEntries-1, func(i int) string { return fmt.Sprintf("tfconfig/m-/%d.tf", i) }), true, planFit},
		{"one file more", many(maxPlanEntries, func(i int) string { return fmt.Sprintf("tfconfig/m-/%d.tf", i) }), true, planTooLarge},
		{"a list longer than is read", many(70000, func(i int) string { return fmt.Sprintf("tfconfig/m-/%0120d.tf", i) }), true, planTooLarge},
	} {
		isPlan, unfit := sniffSnapshot(bytes.NewReader(c.archive), int64(len(c.archive)))
		if isPlan != c.isPlan || unfit != c.unfit {
			t.Errorf("%s: plan %v, unfit %d — want %v, %d", c.name, isPlan, unfit, c.isPlan, c.unfit)
		}
	}
	// The last of them is what the meter is for: the reader of the library alone would have listed it all.
	long := many(70000, func(i int) string { return fmt.Sprintf("tfconfig/m-/%0120d.tf", i) })
	if listed, err := zip.NewReader(bytes.NewReader(long), int64(len(long))); err != nil || len(listed.File) != 70001 {
		t.Errorf("the archive with the long list is not what it is meant to be: %v", err)
	}
}

func TestMetered(t *testing.T) {
	m := &metered{r: strings.NewReader("0123456789"), left: 7}
	buf := make([]byte, 4)
	if n, err := m.ReadAt(buf, 2); n != 4 || err != nil || string(buf) != "2345" {
		t.Errorf("%d, %v, %q", n, err, buf)
	}
	if _, err := m.ReadAt(buf, 0); !errors.Is(err, errPlanDirectory) {
		t.Errorf("four more of the three that are left: %v", err)
	}
	if n, err := m.ReadAt(buf[:3], 7); n != 3 || err != nil || string(buf[:3]) != "789" {
		t.Errorf("the last three: %d, %v, %q", n, err, buf[:3])
	}
	if _, err := m.ReadAt(buf[:1], 0); !errors.Is(err, errPlanDirectory) {
		t.Errorf("one more than there is: %v", err)
	}
}

func TestSniffPlan(t *testing.T) {
	saved := string(archiveWith(t, map[string]string{"tfplan": "", "tfconfig/modules.json": "[]", "tfconfig/m-/main.tf": ""}))
	written := `{"format_version":"1.2","terraform_version":"1.9.0","planned_values":{}}`
	other := `{"Resources":{}}`
	for _, c := range []struct {
		base, content string
		isPlan        bool
		kind          planKind
		unfit         planUnfit
	}{
		{"prod.tfplan", saved, true, planSnapshot, planFit},
		{"tfplan", saved, true, planSnapshot, planFit},
		{".tfplan", saved, true, planSnapshot, planFit},
		{"PROD.TFPLAN", saved, true, planSnapshot, planFit},
		{"TfPlan", saved, true, planSnapshot, planFit},
		// A plan written as JSON under the name of a saved one: Trivy would not read it, secgate hands it over.
		{"prod.tfplan", written, true, planJSON, planFit},
		{"tfplan", written, true, planJSON, planFit},
		// Named like a saved plan and neither form: a plan that cannot be examined.
		{"prod.tfplan", "encrypted, or damaged", true, 0, planUnreadable},
		{"tfplan", "", true, 0, planUnreadable},
		{"prod.tfplan", other, true, 0, planUnreadable},
		{"prod.tfplan", string(archiveWith(t, map[string]string{"notes.txt": "no plan here"})), true, 0, planUnreadable},

		{"plan.json", written, true, planJSON, planFit},
		{"PLAN.JSON", written, true, planJSON, planFit},
		{"tfplan.json", written, true, planJSON, planFit},
		{"prod.tfplan.json", written, true, planJSON, planFit},
		{"plan.json", other, false, 0, planFit},
		{"plan.json", "", false, 0, planFit},
		// Trivy looks for a saved plan by the name, and so does secgate.
		{"plan.json", saved, false, 0, planFit},
		{"plan.zip", saved, false, 0, planFit},
		{"plan", saved, false, 0, planFit},
		{"tfplan.txt", saved, false, 0, planFit},
		{"main.tf", written, false, 0, planFit},
		{"plan.json5", written, false, 0, planFit},
		{"json", written, false, 0, planFit},
		{"xtfplan", saved, false, 0, planFit},
	} {
		p, isPlan, err := sniffPlan(c.base, strings.NewReader(c.content), int64(len(c.content)))
		if err != nil {
			t.Errorf("%s: %v", c.base, err)
			continue
		}
		if isPlan != c.isPlan || p.kind != c.kind || p.unfit != c.unfit || p.path != "" {
			t.Errorf("%s with %.30q: plan %v, %+v — want %v, kind %d, unfit %d", c.base, c.content, isPlan, p, c.isPlan, c.kind, c.unfit)
		}
	}

	// A plan written as JSON has a largest size, whatever the name.
	for _, base := range []string{"plan.json", "prod.tfplan"} {
		for size, want := range map[int64]planUnfit{maxPlanJSON: planFit, maxPlanJSON + 1: planTooLarge} {
			p, isPlan, err := sniffPlan(base, strings.NewReader(written), size)
			if err != nil || !isPlan || p.kind != planJSON || p.unfit != want {
				t.Errorf("%s of %d bytes: %+v, %v, %v — want unfit %d", base, size, p, isPlan, err, want)
			}
		}
	}
	// A file that is no plan is none at any size.
	if _, isPlan, err := sniffPlan("data.json", strings.NewReader(other), maxPlanJSON+1); err != nil || isPlan {
		t.Errorf("a large file that is no plan: %v, %v", isPlan, err)
	}

	// An error of the file is passed on, not taken for an answer.
	broken := errors.New("the disk is gone")
	if _, _, err := sniffPlan("plan.json", failingSource{broken}, 10); !errors.Is(err, broken) {
		t.Errorf("a file that cannot be read: %v", err)
	}
	if _, _, err := sniffPlan("prod.tfplan", failingSource{broken}, 10); !errors.Is(err, broken) {
		t.Errorf("a file named like a saved plan that cannot be read: %v", err)
	}
}

// failingSource is a file every reading of which fails.
type failingSource struct{ err error }

func (f failingSource) Read([]byte) (int, error)          { return 0, f.err }
func (f failingSource) ReadAt([]byte, int64) (int, error) { return 0, f.err }
func (f failingSource) Seek(int64, int) (int64, error)    { return 0, nil }
