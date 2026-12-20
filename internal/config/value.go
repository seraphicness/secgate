package config

import (
	"fmt"
	"os"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/seraphicness/secgate/internal/redact"
)

// Text is a configuration string that may refer to environment variables:
//
//	${NAME}            the variable; an error when it is not set
//	${NAME:-fallback}  the variable, or the fallback when it is not set or empty
//	$$                 a literal dollar sign
//
// Values are expanded only when something actually needs them, so a job that runs the source stage does not
// need the staging credentials of the runtime stage.
type Text string

// Secret is a Text whose value is a credential. It must come from the environment (never a literal in the
// file), it is registered for masking the moment it is resolved, and it cannot be printed by accident.
type Secret string

func (Secret) String() string               { return redact.Mask }
func (Secret) GoString() string             { return redact.Mask }
func (Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + redact.Mask + `"`), nil }
func (Secret) MarshalYAML() (any, error)    { return redact.Mask, nil }

// IsSet reports whether the configuration gave this secret at all.
func (s Secret) IsSet() bool { return s != "" }

// IsSet reports whether the configuration gave this value at all.
func (t Text) IsSet() bool { return t != "" }

// Resolver expands Text and Secret values.
type Resolver struct {
	// Lookup returns an environment variable. Defaults to os.LookupEnv.
	Lookup func(name string) (string, bool)
	// Redactor receives every resolved secret. May be nil in tests.
	Redactor *redact.Redactor
}

// NewResolver reads from the process environment and masks secrets with r.
func NewResolver(r *redact.Redactor) *Resolver {
	return &Resolver{Lookup: os.LookupEnv, Redactor: r}
}

// Text expands a value.
func (r *Resolver) Text(t Text) (string, error) {
	return expand(string(t), r.lookup())
}

// Secret expands a credential and registers it for masking.
func (r *Resolver) Secret(s Secret) (string, error) {
	v, err := expand(string(s), r.lookup())
	if err != nil {
		return "", err
	}
	if r.Redactor != nil {
		r.Redactor.Add(v)
	}
	return v, nil
}

func (r *Resolver) lookup() func(string) (string, bool) {
	if r == nil || r.Lookup == nil {
		return os.LookupEnv
	}
	return r.Lookup
}

// MissingVarError names the environment variable a value needs.
type MissingVarError struct{ Name string }

func (e *MissingVarError) Error() string {
	return fmt.Sprintf("환경 변수 %s 가 설정되지 않았어요", e.Name)
}

func expand(raw string, lookup func(string) (string, bool)) (string, error) {
	if !strings.Contains(raw, "$") {
		return raw, nil
	}
	var out strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c != '$' || i+1 >= len(raw) {
			out.WriteByte(c)
			continue
		}
		switch raw[i+1] {
		case '$':
			out.WriteByte('$')
			i++
		case '{':
			end := strings.IndexByte(raw[i+2:], '}')
			if end < 0 {
				return "", fmt.Errorf("닫히지 않은 ${ 가 있어요: %q", raw)
			}
			expr := raw[i+2 : i+2+end]
			name, fallback, hasFallback := strings.Cut(expr, ":-")
			if !validVarName(name) {
				return "", fmt.Errorf("환경 변수 이름이 올바르지 않아요: ${%s}", expr)
			}
			value, ok := lookup(name)
			switch {
			case ok && value != "":
				out.WriteString(value)
			case hasFallback:
				out.WriteString(fallback)
			case ok:
				// set but empty, no fallback: an empty credential or URL is never what was meant
				return "", &MissingVarError{Name: name}
			default:
				return "", &MissingVarError{Name: name}
			}
			i += 2 + end
		default:
			out.WriteByte(c) // a lone "$" (as in "costs $5") is literal
		}
	}
	return out.String(), nil
}

func validVarName(name string) bool {
	if name == "" {
		return false
	}
	for i, c := range name {
		switch {
		case c == '_', c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// refersToEnv reports whether a raw value takes its content from the environment.
func refersToEnv(raw string) bool {
	for i := 0; i+1 < len(raw); i++ {
		if raw[i] == '$' {
			if raw[i+1] == '{' {
				return true
			}
			i++ // "$$" or "$x": skip the pair
		}
	}
	return false
}

// Duration reads values like "90s", "20m", "1h30m".
type Duration time.Duration

func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: 시간은 \"30s\" · \"20m\" 처럼 써 주세요", node.Line)
	}
	v, err := time.ParseDuration(strings.TrimSpace(node.Value))
	if err != nil || v < 0 {
		return fmt.Errorf("line %d: %q 는 올바른 시간이 아니에요 (예: 30s, 20m, 1h)", node.Line, node.Value)
	}
	*d = Duration(v)
	return nil
}

// Std returns the duration as a time.Duration.
func (d Duration) Std() time.Duration { return time.Duration(d) }

// Date reads a calendar day written as 2027-01-31.
type Date struct{ time.Time }

func (d *Date) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: 날짜는 2027-01-31 처럼 써 주세요", node.Line)
	}
	t, err := time.Parse("2006-01-02", strings.TrimSpace(node.Value))
	if err != nil {
		return fmt.Errorf("line %d: %q 는 올바른 날짜가 아니에요 (예: 2027-01-31)", node.Line, node.Value)
	}
	d.Time = t
	return nil
}

// ExpiredAt reports whether the day is over at instant now: a rule that expires on the 31st still applies
// during the whole of the 31st (UTC).
func (d Date) ExpiredAt(now time.Time) bool {
	return !d.IsZero() && !now.UTC().Before(d.Time.AddDate(0, 0, 1))
}

func (d Date) String() string {
	if d.IsZero() {
		return ""
	}
	return d.Format("2006-01-02")
}

// MarshalJSON writes the day as "2027-01-31" (the embedded time.Time would otherwise write a full timestamp).
func (d Date) MarshalJSON() ([]byte, error) {
	return []byte(`"` + d.String() + `"`), nil
}

// Toggle is the common "enabled" switch of a provider.
type Toggle string

const (
	ToggleAuto Toggle = "auto" // run when there is something to examine (the default)
	ToggleOn   Toggle = "true" // must run; having nothing to examine is reported
	ToggleOff  Toggle = "false"
)

func (t *Toggle) UnmarshalYAML(node *yaml.Node) error {
	switch strings.ToLower(strings.TrimSpace(node.Value)) {
	case "auto":
		*t = ToggleAuto
	case "true":
		*t = ToggleOn
	case "false":
		*t = ToggleOff
	default:
		return fmt.Errorf("line %d: enabled 는 auto · true · false 중 하나여야 해요 (%q)", node.Line, node.Value)
	}
	return nil
}
