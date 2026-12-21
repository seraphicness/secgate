package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// usageError is a mistake on the command line: an unknown option, a missing or malformed value, an argument
// too many. It ends the program with exitUsage.
type usageError struct{ msg string }

func (e *usageError) Error() string { return e.msg }

func usagef(format string, args ...any) error { return &usageError{msg: fmt.Sprintf(format, args...)} }

// errHelp asks for the help text; the program then ends with exitPass.
var errHelp = errors.New("help")

// onceString is a string option that may be given once. The standard library keeps the last of several
// values without a word, so "--out a --out b" would silently write to b.
type onceString struct {
	value string
	set   bool
}

func (o *onceString) String() string { return o.value }

func (o *onceString) Set(v string) error {
	if o.set {
		return errors.New("두 번 줬어요")
	}
	if v == "" {
		return errors.New("값이 비어 있어요")
	}
	o.value, o.set = v, true
	return nil
}

// onceInt is a whole number option that may be given once, within [min, max].
type onceInt struct {
	value    int
	set      bool
	min, max int
}

func (o *onceInt) String() string { return strconv.Itoa(o.value) }

func (o *onceInt) Set(v string) error {
	if o.set {
		return errors.New("두 번 줬어요")
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return errors.New("정수가 아니에요")
	}
	if n < o.min || n > o.max {
		return fmt.Errorf("%d 부터 %d 까지만 쓸 수 있어요", o.min, o.max)
	}
	o.value, o.set = n, true
	return nil
}

// listFlag gathers comma-separated words; the option may be repeated. An empty word ("a,,b", a trailing comma)
// and a word given twice are errors: both are more likely a typo than an intention.
type listFlag struct {
	values []string
	set    bool
}

func (l *listFlag) String() string { return strings.Join(l.values, ",") }

func (l *listFlag) Set(v string) error {
	for _, w := range strings.Split(v, ",") {
		w = strings.TrimSpace(w)
		if w == "" {
			return errors.New("빈 이름이 있어요")
		}
		for _, have := range l.values {
			if have == w {
				return fmt.Errorf("%q 를 두 번 줬어요", w)
			}
		}
		l.values = append(l.values, w)
	}
	l.set = true
	return nil
}

// newFlagSet makes a flag set that reports nothing itself: parse turns its errors into Korean usage errors.
func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	return fs
}

// parse reads the options of args and returns the arguments after them. An option written after the first
// argument is not read by the flag package; it is refused here rather than taken for an argument.
func parse(fs *flag.FlagSet, args []string, maxArgs int) ([]string, error) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, errHelp
		}
		return nil, usagef("%s", translateFlagError(err))
	}
	rest := fs.Args()
	for _, a := range rest {
		if strings.HasPrefix(a, "-") && a != "-" {
			return nil, usagef("옵션 %s 은 인자 앞에 써 주세요 (인자 뒤의 옵션은 읽지 않아요)", a)
		}
	}
	if maxArgs >= 0 && len(rest) > maxArgs {
		return nil, usagef("인자가 너무 많아요: %s", strings.Join(rest, " "))
	}
	return rest, nil
}

// translateFlagError says in Korean what the flag package reported in English. The forms are those of
// flag.FlagSet.failf in Go 1.26 (src/flag/flag.go); a form it does not know is passed on as it is.
func translateFlagError(err error) string {
	msg := err.Error()
	switch {
	case strings.HasPrefix(msg, "flag provided but not defined: "):
		return "모르는 옵션이에요: " + strings.TrimPrefix(msg, "flag provided but not defined: ")
	case strings.HasPrefix(msg, "flag needs an argument: "):
		return "옵션에 값이 없어요: " + strings.TrimPrefix(msg, "flag needs an argument: ")
	case strings.HasPrefix(msg, "invalid value "), strings.HasPrefix(msg, "invalid boolean value "):
		// invalid value %q for flag -%s: %v
		rest := strings.TrimPrefix(strings.TrimPrefix(msg, "invalid boolean value "), "invalid value ")
		if value, after, ok := strings.Cut(rest, " for flag "); ok {
			if name, why, ok := strings.Cut(after, ": "); ok {
				return fmt.Sprintf("옵션 %s 의 값 %s 을 쓸 수 없어요: %s", name, value, why)
			}
		}
		return "옵션 값이 올바르지 않아요: " + msg
	case strings.HasPrefix(msg, "bad flag syntax: "):
		return "옵션을 쓰는 형식이 올바르지 않아요: " + strings.TrimPrefix(msg, "bad flag syntax: ")
	}
	return msg
}
