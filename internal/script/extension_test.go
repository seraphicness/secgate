package script

import (
	"context"
	"strings"
	"testing"

	"go.starlark.net/starlark"
)

func noModules(string) ([]byte, error) { return nil, errTooLarge }

type emptyTree struct{}

func (emptyTree) Files() ([]string, error)             { return nil, nil }
func (emptyTree) ReadFile(string, int) ([]byte, error) { return nil, errTooLarge }

func double(_ context.Context, _ *starlark.Thread, args starlark.Tuple, _ []starlark.Tuple) (starlark.Value, error) {
	n, _ := starlark.AsInt32(args[0])
	return starlark.MakeInt(2 * n), nil
}

func TestExtensionIsCalled(t *testing.T) {
	src := []byte("def check():\n    if double(21) != 42:\n        fail(\"wrong\")\n")
	out := ExecWith(context.Background(), "ext", src, noModules, emptyTree{}, DefaultLimits(), Extension{"double": double})
	if out.Failure != nil {
		t.Fatal(out.Failure)
	}
	// Without the extension the name is unknown.
	out = Exec(context.Background(), "ext", src, noModules, emptyTree{}, DefaultLimits())
	if out.Failure == nil || out.Failure.Kind != FailError {
		t.Errorf("without the extension: %+v", out.Failure)
	}
}

func TestExtensionCannotReplaceTheHost(t *testing.T) {
	src := []byte("def check():\n    pass\n")
	for name, ext := range map[string]Extension{
		"a host name": {"read": double},
		"report":      {"report": double},
		"nil":         {"double": nil},
		"upper case":  {"Double": double},
		"empty":       {"": double},
		"dotted":      {"a.b": double},
	} {
		out := ExecWith(context.Background(), "ext", src, noModules, emptyTree{}, DefaultLimits(), ext)
		if out.Failure == nil || out.Failure.Kind != FailHost {
			t.Errorf("%s: %+v", name, out.Failure)
		}
	}
}

func TestExtensionIsGuarded(t *testing.T) {
	src := []byte("def check():\n    boom()\n")
	boom := func(context.Context, *starlark.Thread, starlark.Tuple, []starlark.Tuple) (starlark.Value, error) {
		panic("broken")
	}
	out := ExecWith(context.Background(), "ext", src, noModules, emptyTree{}, DefaultLimits(), Extension{"boom": boom})
	if out.Failure == nil || out.Failure.Kind != FailHost {
		t.Errorf("a panic: %+v", out.Failure)
	}
	none := func(context.Context, *starlark.Thread, starlark.Tuple, []starlark.Tuple) (starlark.Value, error) {
		return nil, nil
	}
	out = ExecWith(context.Background(), "ext", src, noModules, emptyTree{}, DefaultLimits(), Extension{"boom": none})
	if out.Failure == nil || out.Failure.Kind != FailHost {
		t.Errorf("no result: %+v", out.Failure)
	}
}

// The context an extension gets ends with the script's time bound.
func TestExtensionSeesTheRunsContext(t *testing.T) {
	src := []byte("def check():\n    wait()\n")
	wait := func(ctx context.Context, _ *starlark.Thread, _ starlark.Tuple, _ []starlark.Tuple) (starlark.Value, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	lim := DefaultLimits()
	lim.Timeout = 50 * 1e6
	out := ExecWith(context.Background(), "ext", src, noModules, emptyTree{}, lim, Extension{"wait": wait})
	if out.Failure == nil || out.Failure.Kind != FailLimit {
		t.Errorf("%+v", out.Failure)
	}
	if out.Failure != nil && !strings.Contains(out.Failure.Msg+string(out.Failure.Kind), "limit") && out.Failure.Kind != FailLimit {
		t.Errorf("%+v", out.Failure)
	}
}
