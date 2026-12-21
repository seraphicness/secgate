package routes

import (
	"fmt"
	"regexp"
	"strings"
)

// settings are the keys under providers.routes besides the common ones. They live in the configuration
// outside the examined tree: nothing in the tree can declare its own routes public.
type settings struct {
	// Guards names the guards a rule can ask to be proven, each with the names whose presence on a route's
	// chain proves it (a middleware function, a layer, an extractor type, a FastAPI dependency).
	Guards map[string][]string `yaml:"guards"`
	// Rules decide, in order, who may call a route. The first rule that matches a route decides it.
	Rules []ruleConfig `yaml:"rules"`
}

// ruleConfig is one access rule as written in the configuration.
type ruleConfig struct {
	// Methods the rule applies to; empty or "*" for every method.
	Methods []string `yaml:"methods"`
	// Path is a glob (internal/glob) over the route's full path, path parameters written as in the inventory
	// ("/v1/users/{id}"); "*" matches one segment and "**" any number.
	Path string `yaml:"path"`
	// Access is "public", "authenticated", "role:<name>" or "guard:<name>".
	Access string `yaml:"access"`
	// Guard names a guard (in guards) that must be found on the chain of every route the rule decides.
	Guard string `yaml:"guard"`
	// Justification is required when a public rule decides a route whose path looks administrative.
	Justification string `yaml:"justification"`
}

// rule is a validated rule.
type rule struct {
	index         int
	methods       []string // "*" alone for any
	path          string
	access        string
	guard         string // "" when no proof is asked for
	justification string
}

// String is the rule as shown in findings.
func (r rule) String() string {
	return fmt.Sprintf("rules[%d] (%s %s → %s)", r.index, strings.Join(r.methods, ","), r.path, r.access)
}

const maxRules = 10_000

var (
	guardIdent = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
	guardName  = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
	roleName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$`)
	methodName = regexp.MustCompile(`^[A-Z]{1,20}$`)
)

// compile validates the settings. Every mistake is an error: a rule that silently means something else than
// its author thought would decide who may call an API.
func (s settings) compile() ([]rule, map[string]map[string]bool, error) {
	guards := make(map[string]map[string]bool, len(s.Guards))
	for name, idents := range s.Guards {
		if !guardName.MatchString(name) {
			return nil, nil, fmt.Errorf("providers.routes.guards: 이름 %q 는 소문자·숫자·-·_ 로만 써 주세요", name)
		}
		if len(idents) == 0 {
			return nil, nil, fmt.Errorf("providers.routes.guards.%s: 이 가드를 증명할 이름을 하나 이상 적어 주세요", name)
		}
		set := map[string]bool{}
		for _, id := range idents {
			if !guardIdent.MatchString(id) {
				return nil, nil, fmt.Errorf("providers.routes.guards.%s: %q 는 코드의 식별자 하나여야 해요 (경로나 점 없이)", name, id)
			}
			if set[id] {
				return nil, nil, fmt.Errorf("providers.routes.guards.%s: %q 를 두 번 적었어요", name, id)
			}
			set[id] = true
		}
		guards[name] = set
	}
	if len(s.Rules) > maxRules {
		return nil, nil, fmt.Errorf("providers.routes.rules: 규칙이 %d개를 넘어요", maxRules)
	}
	var out []rule
	seen := map[string]int{}
	for i, rc := range s.Rules {
		at := fmt.Sprintf("providers.routes.rules[%d]", i)
		r := rule{index: i, path: strings.TrimSpace(rc.Path), access: strings.TrimSpace(rc.Access),
			guard: strings.TrimSpace(rc.Guard), justification: strings.TrimSpace(rc.Justification)}
		if r.path == "" || (!strings.HasPrefix(r.path, "/") && !strings.HasPrefix(r.path, "**")) {
			return nil, nil, fmt.Errorf("%s.path: 경로는 / 로 시작해야 해요 (지금 %q)", at, rc.Path)
		}
		if strings.ContainsAny(r.path, " \t\r\n") {
			return nil, nil, fmt.Errorf("%s.path: 경로에 공백을 넣을 수 없어요", at)
		}
		if len(rc.Methods) == 0 {
			r.methods = []string{"*"}
		}
		for _, m := range rc.Methods {
			m = strings.TrimSpace(m)
			if m != "*" && !methodName.MatchString(m) {
				return nil, nil, fmt.Errorf("%s.methods: %q 는 대문자 HTTP 메서드나 * 여야 해요", at, m)
			}
			for _, prev := range r.methods {
				if prev == m {
					return nil, nil, fmt.Errorf("%s.methods: %s 를 두 번 적었어요", at, m)
				}
			}
			r.methods = append(r.methods, m)
		}
		if len(r.methods) > 1 {
			for _, m := range r.methods {
				if m == "*" {
					return nil, nil, fmt.Errorf("%s.methods: * 는 다른 메서드와 함께 쓸 수 없어요", at)
				}
			}
		}
		kind, arg, _ := strings.Cut(r.access, ":")
		switch {
		case r.access == "public", r.access == "authenticated":
		case kind == "role" && roleName.MatchString(arg):
		case kind == "guard" && guards[arg] != nil:
			if r.guard != "" && r.guard != arg {
				return nil, nil, fmt.Errorf("%s: access 가 guard:%s 인데 guard 에 다른 가드(%s)를 적었어요", at, arg, r.guard)
			}
			r.guard = arg
		case kind == "guard":
			return nil, nil, fmt.Errorf("%s.access: 가드 %q 가 providers.routes.guards 에 없어요", at, arg)
		default:
			return nil, nil, fmt.Errorf("%s.access: %q 는 public, authenticated, role:<이름>, guard:<이름> 중 하나여야 해요", at, rc.Access)
		}
		if r.guard != "" && guards[r.guard] == nil {
			return nil, nil, fmt.Errorf("%s.guard: 가드 %q 가 providers.routes.guards 에 없어요", at, r.guard)
		}
		if r.access == "public" && r.guard != "" {
			return nil, nil, fmt.Errorf("%s: public 규칙에는 guard 를 적을 수 없어요", at)
		}
		if r.justification != "" && r.access != "public" {
			return nil, nil, fmt.Errorf("%s.justification: 사유는 public 규칙에만 적어요", at)
		}
		key := strings.Join(r.methods, ",") + " " + r.path
		if prev, dup := seen[key]; dup {
			return nil, nil, fmt.Errorf("%s: rules[%d] 와 같은 메서드·경로예요. 뒤의 규칙은 아무 경로도 정하지 못해요", at, prev)
		}
		seen[key] = i
		out = append(out, r)
	}
	return out, guards, nil
}
