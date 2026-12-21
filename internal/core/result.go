package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// ResultSchema names the result file format. Fields are only ever added; a change of meaning bumps the version.
const ResultSchema = "secgate.result/v1"

// Stage is the point of the pipeline at which a provider can run: what it needs to exist.
type Stage string

const (
	StageSource   Stage = "source"   // the repository checkout
	StageArtifact Stage = "artifact" // built images or packages
	StageRuntime  Stage = "runtime"  // a running deployment
	StageCloud    Stage = "cloud"    // credentials to read the live cloud account
	StageMeta     Stage = "meta"     // the security programme itself (coverage, repository settings)
)

// Stages lists every stage in pipeline order.
var Stages = []Stage{StageSource, StageArtifact, StageRuntime, StageCloud, StageMeta}

// Valid reports whether s is a known stage.
func (s Stage) Valid() bool {
	for _, v := range Stages {
		if v == s {
			return true
		}
	}
	return false
}

// Mode says how intrusive a check is.
type Mode string

const (
	ModePassive     Mode = "passive"     // reads only what any visitor could read; allowed against production
	ModeActive      Mode = "active"      // sends attack-shaped requests; staging only, needs explicit authorisation
	ModeDestructive Mode = "destructive" // may change or delete data; needs an extra opt-in per endpoint or scenario
)

// Status is how a provider run ended.
type Status string

const (
	StatusOK      Status = "ok"
	StatusSkipped Status = "skipped" // nothing to examine, or switched off — Reason says which
	StatusError   Status = "error"   // the provider could not do its job; the gate treats this as a failed required check
)

// SkipReason says why a provider did not run, in a form the gate can act on. A missing prerequisite (no Docker,
// no token) is not a skip: that is StatusError, because the check was supposed to happen and did not.
type SkipReason string

const (
	SkipDisabled      SkipReason = "disabled"       // switched off in the configuration
	SkipNotApplicable SkipReason = "not_applicable" // nothing of the kind it examines exists here
	SkipExperimental  SkipReason = "experimental"   // not proven yet, off unless asked for
)

// CheckStatus is the outcome of one check. "Nothing found" is recorded too: coverage needs to know it ran.
type CheckStatus string

const (
	CheckPass          CheckStatus = "pass"
	CheckFail          CheckStatus = "fail"
	CheckError         CheckStatus = "error"
	CheckSkipped       CheckStatus = "skipped"
	CheckNotApplicable CheckStatus = "not_applicable"
)

// CheckRun records that a check was executed and how it ended.
type CheckRun struct {
	ID       string      `json:"id"`
	Status   CheckStatus `json:"status"`
	Detail   string      `json:"detail,omitempty"`   // why skipped / not applicable / errored
	Findings int         `json:"findings,omitempty"` // how many findings this check produced
}

// ToolInfo records exactly what ran, for the audit trail.
type ToolInfo struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Digest  string `json:"digest,omitempty"` // sha256 of the executable, or the image digest
	// Unpinned is true when a development fallback ran instead of the pinned build. Never true in CI.
	Unpinned bool `json:"unpinned,omitempty"`
}

// Result is the output of one provider run. It is what the gate reads.
type Result struct {
	Schema     string         `json:"schema"`
	Provider   string         `json:"provider"`
	Stage      Stage          `json:"stage"`
	Status     Status         `json:"status"`
	Skip       SkipReason     `json:"skip,omitempty"` // set when Status is "skipped"
	Reason     string         `json:"reason,omitempty"`
	Target     string         `json:"target,omitempty"` // runtime target name or image reference this run was about
	Tool       *ToolInfo      `json:"tool,omitempty"`
	StartedAt  time.Time      `json:"startedAt"`
	DurationMs int64          `json:"durationMs"`
	Checks     []CheckRun     `json:"checks"`
	Findings   []Finding      `json:"findings"`
	Notes      []string       `json:"notes,omitempty"`
	Stats      map[string]any `json:"stats,omitempty"`
}

// NewResult starts a result for a provider.
func NewResult(provider string, stage Stage) *Result {
	return &Result{Schema: ResultSchema, Provider: provider, Stage: stage, Status: StatusOK, StartedAt: time.Now().UTC()}
}

// Add appends findings, stamping the provider name. Each must name a check.
func (r *Result) Add(findings ...Finding) {
	for _, f := range findings {
		if f.Provider == "" {
			f.Provider = r.Provider
		}
		r.Findings = append(r.Findings, f)
	}
}

// Note records something the reader of the report should know (a partial scan, a fallback).
func (r *Result) Note(format string, args ...any) {
	r.Notes = append(r.Notes, fmt.Sprintf(format, args...))
}

// SetCheck records the outcome of a check explicitly (skipped, not applicable, error).
// Pass/fail for executed checks is derived from the findings by Finalize.
func (r *Result) SetCheck(id string, status CheckStatus, detail string) {
	for i := range r.Checks {
		if r.Checks[i].ID == id {
			r.Checks[i].Status, r.Checks[i].Detail = status, detail
			return
		}
	}
	r.Checks = append(r.Checks, CheckRun{ID: id, Status: status, Detail: detail})
}

// Finalize validates every finding and settles the check runs: each id in executed becomes "fail" when it has
// findings and "pass" otherwise, unless SetCheck already recorded something else for it.
// A finding that names a check outside executed is a bug in the provider and is reported as an error.
func (r *Result) Finalize(executed []string) error {
	if r.Schema == "" {
		r.Schema = ResultSchema
	}
	if !r.Stage.Valid() {
		return fmt.Errorf("result %s: unknown stage %q", r.Provider, r.Stage)
	}
	known := make(map[string]bool, len(executed))
	for _, id := range executed {
		known[id] = true
	}
	for _, c := range r.Checks {
		known[c.ID] = true
	}
	perCheck := make(map[string]int)
	var errs []error
	for i := range r.Findings {
		f := &r.Findings[i]
		if f.Provider == "" {
			f.Provider = r.Provider
		}
		if err := f.Normalize(); err != nil {
			errs = append(errs, err)
			continue
		}
		if !known[f.Check] {
			errs = append(errs, fmt.Errorf("finding %s/%s names check %q that this run did not declare", f.Provider, f.ID, f.Check))
		}
		perCheck[f.Check]++
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	r.Findings = Dedupe(r.Findings)
	SortFindings(r.Findings)

	explicit := make(map[string]bool, len(r.Checks))
	for i := range r.Checks {
		c := &r.Checks[i]
		explicit[c.ID] = true
		c.Findings = perCheck[c.ID]
		// A check marked "pass" by hand that nevertheless has findings is a contradiction: findings win.
		if c.Findings > 0 && c.Status == CheckPass {
			c.Status = CheckFail
		}
	}
	for _, id := range executed {
		if explicit[id] {
			continue
		}
		status := CheckPass
		if perCheck[id] > 0 {
			status = CheckFail
		}
		r.Checks = append(r.Checks, CheckRun{ID: id, Status: status, Findings: perCheck[id]})
	}
	sort.Slice(r.Checks, func(i, j int) bool { return r.Checks[i].ID < r.Checks[j].ID })
	if r.Findings == nil {
		r.Findings = []Finding{}
	}
	if r.Checks == nil {
		r.Checks = []CheckRun{}
	}
	return nil
}

// WriteFile stores the result atomically (a half-written file must never be read as "no findings").
func (r *Result) WriteFile(path string) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".result-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// MaxResultBytes bounds the size of a result file ReadResult accepts. It is far above what a run writes (a
// provider that reports a hundred thousand findings stays below it) and keeps a planted or broken file from
// exhausting memory.
const MaxResultBytes = 128 << 20

// ErrTooLarge is returned (wrapped) by ReadRegular for a file above its bound.
var ErrTooLarge = errors.New("file is too large")

// ReadResult loads and validates a result file of at most MaxResultBytes. Unknown schemas are refused rather
// than guessed at; a link, a folder or a device is refused rather than followed.
func ReadResult(path string) (*Result, error) {
	data, err := ReadRegular(path, MaxResultBytes)
	if err != nil {
		return nil, err
	}
	return ParseResult(path, data)
}

// ReadRegular reads path, which has to be a regular file — not a symbolic link, a junction, a folder or a
// device — of at most max bytes. A file that is replaced between the check and the read is refused.
func ReadRegular(path string, max int64) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file (%s)", path, before.Mode().Type())
	}
	if before.Size() > max {
		return nil, fmt.Errorf("%s: %w (%d bytes, at most %d)", path, ErrTooLarge, before.Size(), max)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(before, opened) || !opened.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: the file changed while it was being read", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s: %w (more than %d bytes)", path, ErrTooLarge, max)
	}
	return data, nil
}

// ParseResult validates the content of a result file; path names it in errors.
func ParseResult(path string, data []byte) (*Result, error) {
	var r Result
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if r.Schema != ResultSchema {
		return nil, fmt.Errorf("%s: schema %q is not %s", path, r.Schema, ResultSchema)
	}
	if r.Provider == "" || !r.Stage.Valid() {
		return nil, fmt.Errorf("%s: missing provider or stage", path)
	}
	switch r.Status {
	case StatusOK, StatusError:
	case StatusSkipped:
		switch r.Skip {
		case SkipDisabled, SkipNotApplicable, SkipExperimental:
		default:
			return nil, fmt.Errorf("%s: skipped without a known reason (%q)", path, r.Skip)
		}
	default:
		return nil, fmt.Errorf("%s: unknown status %q", path, r.Status)
	}
	for i := range r.Findings {
		if err := r.Findings[i].Normalize(); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	return &r, nil
}
