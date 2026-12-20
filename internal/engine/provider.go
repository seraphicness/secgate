// Package engine runs providers and turns whatever happens — findings, nothing, a crash, a timeout — into a
// result file the gate can judge. It knows no provider by name: providers register themselves.
package engine

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"time"

	"github.com/seraphicness/secgate/internal/core"
)

// CheckSpec describes one check: the smallest unit that can be evidence for a requirement of a standard.
// Its id names what is verified, not the tool that verifies it ("secret.history", "rt.authz.idor").
type CheckSpec struct {
	ID    string
	Title string // one line, shown in reports
	Kind  core.Kind
	// Mode says how intrusive the check is. Passive unless stated.
	Mode core.Mode
	// Controls lists requirements of standards this check is evidence for, as "<standard>:<id>"
	// (for example "asvs-5.0:13.3.1"). Partial evidence is marked with a trailing "~".
	Controls []string
	// Experimental checks are not proven by a must-catch and a must-not-catch test yet. They run only when
	// asked for, and never count as evidence.
	Experimental bool
}

// ProviderInfo describes a provider.
type ProviderInfo struct {
	ID     string
	Title  string
	Stage  core.Stage
	Checks []CheckSpec
	// Timeout is the default time limit of one run.
	Timeout time.Duration
	// Experimental providers run only when asked for.
	Experimental bool
}

// Provider performs checks: it wraps one scanner, or implements a family of checks itself.
type Provider interface {
	Info() ProviderInfo
	// Applicable reports whether there is anything here for the provider to examine. reason explains a "no".
	// An error means the question could not be answered, which the engine treats as a failed run.
	Applicable(ctx context.Context, env *Env) (ok bool, reason string, err error)
	// Run performs the checks. It records findings and exceptional check outcomes on the result it returns;
	// the engine settles everything else (pass/fail per check, timing, masking, the result file).
	// Returning an error marks the run as failed; findings gathered before the error are kept.
	Run(ctx context.Context, env *Env) (*core.Result, error)
}

var (
	providerID = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)
	checkID    = regexp.MustCompile(`^[a-z][a-z0-9]*(\.[a-z0-9]+(-[a-z0-9]+)*)+$`)
)

// validate rejects a provider description that would make results ambiguous.
func (info ProviderInfo) validate() error {
	if !providerID.MatchString(info.ID) {
		return fmt.Errorf("provider id %q must be lowercase letters, digits and dashes", info.ID)
	}
	if info.Title == "" {
		return fmt.Errorf("provider %s has no title", info.ID)
	}
	if !info.Stage.Valid() {
		return fmt.Errorf("provider %s has unknown stage %q", info.ID, info.Stage)
	}
	if len(info.Checks) == 0 {
		return fmt.Errorf("provider %s declares no checks", info.ID)
	}
	seen := make(map[string]bool, len(info.Checks))
	for _, c := range info.Checks {
		if !checkID.MatchString(c.ID) {
			return fmt.Errorf("provider %s: check id %q must look like area.name", info.ID, c.ID)
		}
		if seen[c.ID] {
			return fmt.Errorf("provider %s declares check %s twice", info.ID, c.ID)
		}
		seen[c.ID] = true
		if c.Title == "" {
			return fmt.Errorf("check %s has no title", c.ID)
		}
		if !c.Kind.Valid() {
			return fmt.Errorf("check %s has unknown kind %q", c.ID, c.Kind)
		}
		switch c.Mode {
		case "", core.ModePassive, core.ModeActive, core.ModeDestructive:
		default:
			return fmt.Errorf("check %s has unknown mode %q", c.ID, c.Mode)
		}
	}
	return nil
}

// CheckIDs lists the ids of the provider's checks.
func (info ProviderInfo) CheckIDs() []string {
	ids := make([]string, len(info.Checks))
	for i, c := range info.Checks {
		ids[i] = c.ID
	}
	return ids
}

// Check returns the spec of one of the provider's checks.
func (info ProviderInfo) Check(id string) (CheckSpec, bool) {
	for _, c := range info.Checks {
		if c.ID == id {
			return c, true
		}
	}
	return CheckSpec{}, false
}

// Registry holds the providers of one secgate build.
type Registry struct {
	providers map[string]Provider
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{providers: make(map[string]Provider)}
}

// Register adds a provider. A malformed or duplicate provider is a programming error and panics at start-up,
// where the tests catch it, rather than producing confusing results later.
func (r *Registry) Register(p Provider) {
	info := p.Info()
	if err := info.validate(); err != nil {
		panic("engine: " + err.Error())
	}
	if _, dup := r.providers[info.ID]; dup {
		panic("engine: provider " + info.ID + " registered twice")
	}
	// A check implemented by several providers must mean the same thing in each.
	for _, other := range r.providers {
		for _, c := range info.Checks {
			if prev, ok := other.Info().Check(c.ID); ok && (prev.Title != c.Title || prev.Kind != c.Kind || prev.Mode != c.Mode) {
				panic(fmt.Sprintf("engine: check %s is described differently by %s and %s", c.ID, other.Info().ID, info.ID))
			}
		}
	}
	r.providers[info.ID] = p
}

// Get returns a provider by id.
func (r *Registry) Get(id string) (Provider, bool) {
	p, ok := r.providers[id]
	return p, ok
}

// All lists every provider, in pipeline order (stage, then id).
func (r *Registry) All() []Provider {
	out := make([]Provider, 0, len(r.providers))
	for _, p := range r.providers {
		out = append(out, p)
	}
	rank := func(s core.Stage) int {
		for i, v := range core.Stages {
			if v == s {
				return i
			}
		}
		return len(core.Stages)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i].Info(), out[j].Info()
		if a.Stage != b.Stage {
			return rank(a.Stage) < rank(b.Stage)
		}
		return a.ID < b.ID
	})
	return out
}

// ByStage lists the providers of one stage.
func (r *Registry) ByStage(stage core.Stage) []Provider {
	var out []Provider
	for _, p := range r.All() {
		if p.Info().Stage == stage {
			out = append(out, p)
		}
	}
	return out
}

// IDs lists every provider id, sorted.
func (r *Registry) IDs() []string {
	ids := make([]string, 0, len(r.providers))
	for id := range r.providers {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
