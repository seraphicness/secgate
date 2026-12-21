package script

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/providers/ptest"
)

// TestKnownGaps pins every limit listed under "What this package does not examine or bound" in the package
// documentation. Each case has a control that shows the test would notice if the limit went away (or if the
// test stopped exercising the limit at all).
func TestKnownGaps(t *testing.T) {
	t.Run("memory is not bounded", func(t *testing.T) {
		lim := testLimits()
		lim.MaxSteps = 1000
		// 50 MB in a few steps: nothing in the host or the library refuses it.
		out := run(t, "def check():\n    x = 'a' * 50000000\n    if len(x) != 50000000:\n        fail('len')\n", nil, lim)
		mustFinish(t, out)
		if out.Steps > 100 {
			t.Fatalf("%d steps", out.Steps)
		}
		// Control: one single allocation of 2^30 elements is refused by the library's own guard.
		mustFail(t, run(t, "def check():\n    x = 'a' * (1 << 30)\n", nil, lim), FailError, "excessive repeat")
	})

	t.Run("time inside one built-in operation overruns the bound", func(t *testing.T) {
		lim := testLimits()
		lim.MaxSteps = 1 << 62
		lim.Timeout = 20 * time.Millisecond
		start := time.Now()
		out := run(t, "def check():\n    max(range(15000000))\n", nil, lim)
		overrun := time.Since(start)
		if out.Failure == nil || out.Failure.Kind != FailLimit {
			t.Fatalf("failure %v", out.Failure)
		}
		// Control: a loop of the script itself is stopped close to the bound.
		start = time.Now()
		mustFail(t, run(t, "def check():\n    for i in range(1 << 50):\n        pass\n", nil, lim), FailLimit, "시간 한도")
		stopped := time.Since(start)
		if overrun < 300*time.Millisecond || stopped > overrun/2 {
			t.Fatalf("one built-in call took %s, a loop %s: the limit seems to be gone, or the machine is too fast for this case", overrun, stopped)
		}
	})

	t.Run("go fatal errors are kept away only by the source bound", func(t *testing.T) {
		// A long chain of operators within the bound compiles; the cases that ended the process in the
		// research were 4 MB and more, which the bound refuses before the compiler sees them.
		lim := testLimits()
		chain := "def check():\n    x = 1" + strings.Repeat(" + 1", (lim.MaxSourceBytes-40)/4) + "\n"
		mustFinish(t, run(t, chain, nil, lim))
		// Control: a little more than the bound is refused before compiling.
		mustFail(t, run(t, chain+strings.Repeat("#", lim.MaxSourceBytes), nil, lim), FailLimit, "바이트를 넘어요")
	})

	t.Run("hash flooding inside a script", func(t *testing.T) {
		// Integers whose low 32 bits are equal share one hash (the library hashes ints by their low bits).
		src := "def check():\n    d = {}\n    for i in range(3000):\n        d[i * %s] = 1\n"
		timeOf := func(mult string) time.Duration {
			start := time.Now()
			mustFinish(t, run(t, strings.Replace(src, "%s", mult, 1), nil, testLimits()))
			return time.Since(start)
		}
		colliding := timeOf("4294967296")
		plain := timeOf("1") // control: the same number of keys without collisions
		if colliding < 5*plain {
			t.Fatalf("colliding keys %s, plain keys %s: dictionaries seem to resist collisions now", colliding, plain)
		}
	})

	t.Run("json unpaired surrogate becomes U+FFFD", func(t *testing.T) {
		out := run(t, "def check():\n    if decode('json', '\"\\\\ud800\"') != '\\ufffd':\n        fail(repr(decode('json', '\"\\\\ud800\"')))\n", nil, testLimits())
		mustFinish(t, out)
		// Control: raw bytes that are not UTF-8 are refused.
		mustFail(t, run(t, "def check():\n    decode('json', read('a'))\n", tree("a", "\"\xff\""), testLimits()), FailError, "UTF-8")
	})

	t.Run("content is handed over as bytes", func(t *testing.T) {
		tr := tree("latin1.txt", "caf\xe9", "utf16.txt", "\xff\xfea\x00", "utf8.txt", "café")
		out := run(t, `
def check():
    if len(read("latin1.txt")) != 4 or len(read("utf16.txt")) != 4:
        fail("transcoded")
    if read("utf8.txt") != "café":
        fail("utf-8")  # control: UTF-8 arrives as text
`, tr, testLimits())
		mustFinish(t, out)
	})

	t.Run("scripts are not proven by examples", func(t *testing.T) {
		if CheckCustom.Experimental {
			t.Fatal("the check is experimental: findings of scripts would not count")
		}
		root := t.TempDir()
		ptest.WriteFile(t, root, "a.txt", "x\n")
		pol := policy(t, map[string]string{"r.star": "def check():\n    report(id = 'x', severity = 'low', title = 't')\n"})
		res := runProvider(t, root, pol, config1("r.star"))
		ptest.MustBeOK(t, res)
		// A script that brings no examples runs, and its findings count.
		if ptest.CheckStatus(res, "script.custom") != core.CheckFail {
			t.Fatalf("check %s", ptest.CheckStatus(res, "script.custom"))
		}
	})
}

// TestExecNeverPanics: a host function that fails in an unforeseen way (here: no tree at all) ends the script
// as a failure of the host, not as a crash of the engine.
func TestExecNeverPanics(t *testing.T) {
	out := Exec(context.Background(), "rule", []byte("def check():\n    files()\n"), nil, nil, testLimits())
	if out.Failure == nil || out.Failure.Kind != FailHost {
		t.Fatalf("failure %v", out.Failure)
	}
}
