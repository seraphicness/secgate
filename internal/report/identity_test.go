package report

import (
	"bytes"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/policy"
)

// Every field of a finding is part of its key: a change to any one of them gives a key of its own. The test
// walks the type, so a field that is added to core.Finding later is covered, and a field of a kind the walk
// does not know fails the test instead of being left out.
func TestContentHashCoversEveryField(t *testing.T) {
	seen := map[contentKey]string{contentHash(&core.Finding{}): "the empty finding"}
	fields := 0
	var walk func(root *core.Finding, v reflect.Value, path string)
	walk = func(root *core.Finding, v reflect.Value, path string) {
		for i := 0; i < v.NumField(); i++ {
			field, name := v.Field(i), path+v.Type().Field(i).Name
			if field.Kind() == reflect.Struct {
				walk(root, field, name+".")
				continue
			}
			zero := reflect.New(field.Type()).Elem()
			zero.Set(field)
			var changes []reflect.Value
			switch field.Kind() {
			case reflect.String:
				changes = []reflect.Value{reflect.ValueOf("x").Convert(field.Type()), reflect.ValueOf("y").Convert(field.Type())}
			case reflect.Int:
				changes = []reflect.Value{reflect.ValueOf(7), reflect.ValueOf(-7)}
			case reflect.Slice:
				changes = []reflect.Value{reflect.ValueOf([]string{"x"}), reflect.ValueOf([]string{"x", ""}), reflect.ValueOf([]string{"", "x"})}
			case reflect.Pointer:
				yes, no := true, false
				changes = []reflect.Value{reflect.ValueOf(&yes), reflect.ValueOf(&no)}
			default:
				t.Fatalf("field %s is a %s; the test does not know how to change it", name, field.Kind())
			}
			for n, change := range changes {
				field.Set(change)
				key := contentHash(root)
				if other, dup := seen[key]; dup {
					t.Errorf("change %d of %s gives the key of %s", n, name, other)
				}
				seen[key] = name
			}
			field.Set(zero)
			fields++
		}
	}
	var f core.Finding
	walk(&f, reflect.ValueOf(&f).Elem(), "")
	if fields < 25 {
		t.Fatalf("only %d fields were changed; the walk no longer sees the finding", fields)
	}
}

func TestContentHash(t *testing.T) {
	a := finding(func(f *core.Finding) { f.Aliases, f.Refs = []string{"ab", "c"}, []string{"r"} })
	b := a
	b.Aliases, b.Refs = []string{"ab", "c"}, []string{"r"} // the same content in other memory
	if contentHash(&a) != contentHash(&b) || contentHash(a) != contentHash(b) {
		t.Error("the same content has two keys")
	}
	differs := map[string]func(*core.Finding){
		"texts that run together":       func(f *core.Finding) { f.Aliases = []string{"a", "bc"} },
		"a text moved to its neighbour": func(f *core.Finding) { f.Aliases, f.Refs = []string{"ab", "c", "r"}, nil },
		"order of a list":               func(f *core.Finding) { f.Aliases = []string{"c", "ab"} },
		"a pointer that is set":         func(f *core.Finding) { f.FixAvailable = core.Bool(false) },
		"a line":                        func(f *core.Finding) { f.Location.Line++ },
	}
	for name, change := range differs {
		c := a
		change(&c)
		if contentHash(&c) == contentHash(&a) {
			t.Errorf("%s: the key does not change", name)
		}
	}
	// The length of a text is part of the key. Without it, a text that holds the bytes with which a text
	// begins in the key would run into its neighbour: these two lists would then have one key.
	inner := "s" + strings.Repeat("\x00", 8)
	x, y := a, a
	x.Aliases, y.Aliases = []string{"", inner}, []string{inner, ""}
	if contentHash(&x) == contentHash(&y) {
		t.Error("two lists that differ only in where a text ends have one key")
	}
	// An empty list and a missing one are one content, as in a result file.
	c := a
	c.Controls = []string{}
	if contentHash(&c) != contentHash(&a) {
		t.Error("an empty list has another key than a missing one")
	}
	// A missing exception has a key, and it is not the key of an empty one.
	var none *policy.Exception
	if contentHash(none) == contentHash(&policy.Exception{}) || contentHash(none) != contentHash((*policy.Exception)(nil)) {
		t.Error("the key of a missing exception")
	}

	// A time is taken as the instant it names; a map has no order.
	first, second := result(t, "trivy", core.StageSource), result(t, "trivy", core.StageSource)
	if contentHash(first) != contentHash(second) {
		t.Error("two results of the same content have two keys")
	}
	second.StartedAt = second.StartedAt.Add(time.Nanosecond)
	if contentHash(first) == contentHash(second) {
		t.Error("the time of a result is not part of its key")
	}
	m1, m2 := map[string]int{}, map[string]int{}
	for i := 0; i < 200; i++ {
		m1[strings.Repeat("k", i)] = i
		m2[strings.Repeat("k", 199-i)] = 199 - i
	}
	if contentHash(m1) != contentHash(m2) {
		t.Error("the key of a map depends on the order it was filled in")
	}
	m2[""] = 1
	if contentHash(m1) == contentHash(m2) {
		t.Error("the key of a map does not depend on its content")
	}
}

// A text of several megabytes in every field is hashed where it lies: the room the hash needs does not grow
// with the text.
func TestContentHashNeedsNoRoom(t *testing.T) {
	huge := strings.Repeat("0123456789abcdef", 1<<18) // 4 MB
	in := hostileInput(huge)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	for i := range in.Decision.Findings {
		contentHash(&in.Decision.Findings[i])
	}
	runtime.ReadMemStats(&after)
	t.Logf("nine findings of 25 texts of 4 MB each: %s, %d bytes allocated", time.Since(start).Round(time.Millisecond), after.TotalAlloc-before.TotalAlloc)
	if room := after.TotalAlloc - before.TotalAlloc; room > 1<<20 {
		t.Errorf("%d bytes were allocated to hash findings; a copy of one text alone is %d", room, len(huge))
	}
}

// Rendering reads its input and leaves it as it was, also when findings are not in the form the core
// leaves them in.
func TestRenderingChangesNothing(t *testing.T) {
	raw := finding(func(f *core.Finding) {
		f.Title, f.ID = "  제목에\n줄바꿈  ", " CVE-2024-0001 "
		f.Aliases, f.Controls, f.CWE = []string{"b", "a", "b", " "}, []string{"z", "a"}, []string{"CWE-79", "CWE-79"}
		f.Fingerprint = ""
	})
	run := okResult("trivy", "", raw, numbered(2))
	in := sample(t)
	in.Results = append(in.Results, run)
	in.Decision.Findings = append(in.Decision.Findings, policy.FindingDecision{Finding: raw, Outcome: policy.OutcomeBlock, Severity: raw.Severity})
	before := [2]contentKey{contentHash(in.Decision), contentHash(in.Results)}
	aliases := append([]string(nil), in.Results[len(in.Results)-1].Findings[0].Aliases...)

	if _, _, err := Comment(in, "gate", Markdown{}); err != nil {
		t.Fatal(err)
	}
	if _, err := Annotations(&bytes.Buffer{}, in, 10); err != nil {
		t.Fatal(err)
	}
	if _, _, err := SARIF(in, SARIFOptions{AnchorPath: "secgate.yml"}); err != nil {
		t.Fatal(err)
	}
	if after := [2]contentKey{contentHash(in.Decision), contentHash(in.Results)}; after != before {
		t.Error("rendering changed the decision or the results")
	}
	if got := in.Results[len(in.Results)-1].Findings[0].Aliases; strings.Join(got, ",") != strings.Join(aliases, ",") {
		t.Errorf("a list of a finding was put in order in place: %q", got)
	}
	if in.view != nil {
		t.Error("rendering left its working data in the caller's input")
	}
}

// One input can be rendered by several goroutines at once (run with -race).
func TestConcurrentRendering(t *testing.T) {
	in := sample(t)
	want, _, err := Comment(in, "gate", Markdown{})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, _, err := Comment(in, "gate", Markdown{})
			if err != nil || !bytes.Equal(got, want) {
				t.Errorf("a concurrent summary differs: %v", err)
			}
			if _, err := Annotations(&bytes.Buffer{}, in, 10); err != nil {
				t.Error(err)
			}
			if _, _, err := SARIF(in, SARIFOptions{AnchorPath: "secgate.yml"}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
}
