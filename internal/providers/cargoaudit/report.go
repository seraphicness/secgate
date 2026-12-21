package cargoaudit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// report is what cargo-audit prints with --json: one line, the serialised rustsec::Report. Only what the
// provider uses is declared. The parts that decide the outcome are pointers, so that a document of another
// shape is noticed instead of being read as "nothing found".
type report struct {
	Database *struct {
		AdvisoryCount *int `json:"advisory-count"`
		// LastCommit is set only when cargo-audit loaded the database through its Git repository, which it
		// does when it fetches. With --no-fetch it reads plain files and says null.
		LastCommit *string `json:"last-commit"`
	} `json:"database"`
	Lockfile *struct {
		DependencyCount *int `json:"dependency-count"`
	} `json:"lockfile"`
	Settings        *reportSettings `json:"settings"`
	Vulnerabilities *struct {
		Found *bool            `json:"found"`
		Count *int             `json:"count"`
		List  *[]vulnerability `json:"list"`
	} `json:"vulnerabilities"`
	// Warnings holds the advisories that are not vulnerabilities, by kind.
	Warnings map[string][]warning `json:"warnings"`
}

// reportSettings is what cargo-audit says it filtered by. Without a configuration file nothing is filtered.
type reportSettings struct {
	TargetArch            []string `json:"target_arch"`
	TargetOS              []string `json:"target_os"`
	Severity              *string  `json:"severity"`
	Ignore                []string `json:"ignore"`
	InformationalWarnings []string `json:"informational_warnings"`
}

type vulnerability struct {
	Advisory *advisory    `json:"advisory"`
	Versions *versions    `json:"versions"`
	Package  *lockedCrate `json:"package"`
}

type warning struct {
	Kind    string       `json:"kind"`
	Package *lockedCrate `json:"package"`
	// Advisory and Versions are null for a version its author withdrew ("yanked"): there is no advisory then.
	Advisory *advisory `json:"advisory"`
	Versions *versions `json:"versions"`
	// Denied is set when a configuration file told cargo-audit to fail on warnings of this kind.
	Denied bool `json:"denied"`
}

type advisory struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Aliases     []string `json:"aliases"`
	// CVSS is a vector ("CVSS:3.1/AV:N/…"), never a score.
	CVSS       *string  `json:"cvss"`
	References []string `json:"references"`
	URL        *string  `json:"url"`
}

type versions struct {
	// Patched lists version requirements; a version that meets one of them has the fix.
	Patched []string `json:"patched"`
}

type lockedCrate struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// The kinds of warning the pinned cargo-audit knows (rustsec: warning.rs).
const (
	kindNotice       = "notice"
	kindUnmaintained = "unmaintained"
	kindUnsound      = "unsound"
	kindYanked       = "yanked"
)

// yankedID is the id of a finding about a withdrawn version, which has no advisory to take one from.
const yankedID = "crate.yanked"

// parseReport reads the JSON line. A document that cannot be read, lacks a part or contradicts itself is an
// error, never "nothing found".
func parseReport(line []byte) (*report, error) {
	var rep report
	if err := json.Unmarshal(line, &rep); err != nil {
		return nil, fmt.Errorf("cargo-audit 보고서를 읽지 못했어요: %w", err)
	}
	switch {
	case rep.Database == nil || rep.Database.AdvisoryCount == nil:
		return nil, errors.New("cargo-audit 보고서에 권고 DB 정보(database.advisory-count)가 없어요")
	case rep.Lockfile == nil || rep.Lockfile.DependencyCount == nil:
		return nil, errors.New("cargo-audit 보고서에 잠금 파일 정보(lockfile.dependency-count)가 없어요")
	case rep.Settings == nil:
		return nil, errors.New("cargo-audit 보고서에 적용된 설정(settings)이 없어요")
	case rep.Vulnerabilities == nil || rep.Vulnerabilities.Found == nil || rep.Vulnerabilities.Count == nil || rep.Vulnerabilities.List == nil:
		return nil, errors.New("cargo-audit 보고서에 취약점 목록(vulnerabilities)이 없어요")
	case rep.Warnings == nil:
		return nil, errors.New("cargo-audit 보고서에 경고 목록(warnings)이 없어요")
	case *rep.Database.AdvisoryCount < 0 || *rep.Lockfile.DependencyCount < 0:
		return nil, errors.New("cargo-audit 보고서의 개수가 음수예요")
	}
	list := *rep.Vulnerabilities.List
	if *rep.Vulnerabilities.Count != len(list) || *rep.Vulnerabilities.Found != (len(list) > 0) {
		return nil, fmt.Errorf("cargo-audit 보고서가 앞뒤가 맞지 않아요 (found=%v, count=%d, 목록 %d개)", *rep.Vulnerabilities.Found, *rep.Vulnerabilities.Count, len(list))
	}
	for _, v := range list {
		if v.Advisory == nil || v.Advisory.ID == "" || v.Versions == nil || v.Package == nil || v.Package.Name == "" || v.Package.Version == "" {
			return nil, errors.New("cargo-audit 보고서에 권고 번호나 패키지가 없는 취약점 항목이 있어요")
		}
	}
	for kind, warnings := range rep.Warnings {
		for _, w := range warnings {
			if w.Kind != kind || w.Package == nil || w.Package.Name == "" || w.Package.Version == "" {
				return nil, fmt.Errorf("cargo-audit 보고서에 종류나 패키지가 맞지 않는 경고 항목이 있어요 (%s)", kind)
			}
			if w.Advisory == nil && kind != kindYanked {
				return nil, fmt.Errorf("cargo-audit 보고서에 권고가 없는 경고 항목이 있어요 (%s)", kind)
			}
			if w.Advisory != nil && w.Advisory.ID == "" {
				return nil, fmt.Errorf("cargo-audit 보고서에 권고 번호가 없는 경고 항목이 있어요 (%s)", kind)
			}
		}
	}
	return &rep, nil
}

func (r *report) advisories() int   { return *r.Database.AdvisoryCount }
func (r *report) dependencies() int { return *r.Lockfile.DependencyCount }

// denied reports whether a warning is marked as one cargo-audit was told to fail on.
func (r *report) denied() bool {
	for _, warnings := range r.Warnings {
		for _, w := range warnings {
			if w.Denied {
				return true
			}
		}
	}
	return false
}

// hasVulnerability reports whether the report holds the advisory for the package at that version.
func (r *report) hasVulnerability(id, name, version string) bool {
	for _, v := range *r.Vulnerabilities.List {
		if v.Advisory.ID == id && v.Package.Name == name && v.Package.Version == version {
			return true
		}
	}
	return false
}

// hasWarning is hasVulnerability for an advisory of a given kind that is not a vulnerability.
func (r *report) hasWarning(kind, id, name, version string) bool {
	for _, w := range r.Warnings[kind] {
		if w.Advisory != nil && w.Advisory.ID == id && w.Package.Name == name && w.Package.Version == version {
			return true
		}
	}
	return false
}

// filtered describes what a configuration made cargo-audit leave out, in the words of its settings. It is empty
// when nothing is left out, which is what a run without a configuration file must say.
func (s *reportSettings) filtered() []string {
	var out []string
	if len(s.Ignore) > 0 {
		out = append(out, "ignore = "+strings.Join(s.Ignore, ", "))
	}
	if s.Severity != nil {
		out = append(out, "severity_threshold = "+*s.Severity)
	}
	if len(s.TargetArch) > 0 {
		out = append(out, "target.arch = "+strings.Join(s.TargetArch, ", "))
	}
	if len(s.TargetOS) > 0 {
		out = append(out, "target.os = "+strings.Join(s.TargetOS, ", "))
	}
	// The three kinds are reported by default; a configuration can only take some away.
	shown := make(map[string]bool, len(s.InformationalWarnings))
	for _, kind := range s.InformationalWarnings {
		shown[kind] = true
	}
	var hidden []string
	for _, kind := range []string{kindUnmaintained, kindUnsound, kindNotice} {
		if !shown[kind] {
			hidden = append(hidden, kind)
		}
	}
	if len(hidden) > 0 {
		out = append(out, "informational_warnings 에서 뺀 종류 = "+strings.Join(hidden, ", "))
	}
	return out
}

// outcome is what one run of cargo-audit amounted to.
type outcome struct {
	// report is set when cargo-audit examined the lock file.
	report *report
	// unloadable is set instead when cargo-audit could not load the lock file. It holds cargo-audit's reason.
	unloadable string
	// self lists the advisories the database holds about this very version of cargo-audit.
	self []string
}

// The message cargo-audit prints when the database holds advisories about cargo-audit itself (presenter.rs,
// print_self_report). It is the one thing a run with --json that printed a report may write to the error
// output.
const (
	selfAdvisoryMessage = "This copy of cargo-audit has known advisories!"
	selfAdvisoryAdvice  = "cargo install --force cargo-audit"
)

// selfAdvisoryLine is a line of the block cargo-audit then appends to the report: "ID:        RUSTSEC-…".
var selfAdvisoryLine = regexp.MustCompile(`^(Title|Date|ID|URL|Severity):\s+\S.*$`)

// classify decides what a finished run of cargo-audit means. lock is the lock file as it was named on the
// command line; tail shortens error output for a message.
//
// Verified for the pinned version (commands/audit.rs, auditor.rs, presenter.rs, and by running it):
//
//	exit 0  a report was printed; no vulnerability, no warning it was told to fail on
//	exit 1  a report was printed and holds a vulnerability (or such a warning) — or there is no report: the
//	        database or a configuration file could not be loaded
//	exit 2  no report: the lock file could not be loaded ("error: not found: Couldn't load <file>"), or the
//	        command line was wrong
//
// Exit code 1 alone therefore says nothing. What counts is the report, and that it agrees with the exit code
// (see agree).
func classify(out *toolchain.Output, lock string, tail func([]byte) string) (*outcome, error) {
	failure := func(what string) error {
		return fmt.Errorf("%s (종료 코드 %d): %s", what, out.ExitCode, tail(out.Stderr))
	}
	if out.StdoutTruncated || out.StderrTruncated {
		return nil, errors.New("cargo-audit 의 출력이 너무 길어서 잘렸어요. 잘린 보고서는 믿을 수 없어요")
	}
	stderr := strings.TrimSpace(string(out.Stderr))
	switch out.ExitCode {
	case 0, 1:
	case 2:
		first, rest, _ := strings.Cut(stderr, "\n")
		first = strings.TrimSpace(first)
		if len(bytes.TrimSpace(out.Stdout)) == 0 && strings.HasPrefix(first, "error: ") && strings.HasSuffix(first, "Couldn't load "+lock) {
			return &outcome{unloadable: loadFailure(rest)}, nil
		}
		return nil, failure("cargo-audit 가 실패했어요")
	default:
		return nil, failure("cargo-audit 가 실패했어요")
	}

	line, rest, _ := bytes.Cut(out.Stdout, []byte("\n"))
	if len(bytes.TrimSpace(line)) == 0 {
		return nil, failure("cargo-audit 가 보고서 없이 끝났어요")
	}
	rep, err := parseReport(line)
	if err != nil {
		return nil, err
	}
	oc := &outcome{report: rep}

	// After the report nothing follows, except the advisories about cargo-audit itself.
	for _, l := range strings.Split(string(rest), "\n") {
		l = strings.TrimRight(l, "\r")
		if strings.TrimSpace(l) == "" {
			continue
		}
		if !selfAdvisoryLine.MatchString(l) {
			return nil, errors.New("cargo-audit 가 보고서 뒤에 알 수 없는 내용을 출력했어요. 결과를 믿을 수 없어요")
		}
		if id, ok := strings.CutPrefix(l, "ID:"); ok {
			oc.self = append(oc.self, strings.TrimSpace(id))
		}
	}
	announced := false
	for _, l := range strings.Split(stderr, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		said, isWarning := strings.CutPrefix(l, "warning: ")
		if !isWarning {
			said, isWarning = strings.CutPrefix(l, "error: ") // with a configuration that fails on warnings
		}
		if !isWarning || !strings.HasPrefix(said, selfAdvisoryMessage) || !strings.HasSuffix(said, selfAdvisoryAdvice) {
			return nil, fmt.Errorf("cargo-audit 가 검사 중에 문제를 알렸어요. 일부만 검사됐을 수 있어 결과를 통과로 볼 수 없어요: %s", tail(out.Stderr))
		}
		announced = true
	}
	if announced != (len(oc.self) > 0) {
		return nil, errors.New("cargo-audit 가 자기 자신에 대한 권고를 알리는 방식이 예상과 달라요. 결과를 믿을 수 없어요")
	}
	return oc, nil
}

// maxReason bounds what is repeated of cargo-audit's reason for not loading a lock file.
const maxReason = 200

// loadFailure takes cargo-audit's reason out of what follows "Couldn't load": the first cause, on one line.
// The excerpt of the file that a parse error shows is left out. Some reasons repeat a value of the file all the
// same ("invalid Cargo.lock format version: `5`"), so the reason is kept short and to plain characters: it is
// there to tell the reader what kind of problem it is, not to carry the file's text into the result.
func loadFailure(causes string) string {
	for _, l := range strings.Split(causes, "\n") {
		cause, ok := strings.CutPrefix(strings.TrimSpace(l), "-> ")
		if !ok {
			continue
		}
		for {
			inner, nested := strings.CutPrefix(cause, "I/O operation failed: ")
			if !nested {
				break
			}
			cause = inner
		}
		cause = strings.TrimSpace(strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return ' '
			}
			return r
		}, cause))
		if cause != "" {
			return clip(cause, maxReason)
		}
	}
	return "이유를 알리지 않았어요"
}

// agree checks a report against what is known from outside it: the exit code, how the database was read, and
// whether a configuration file was in play.
//
// configured is false when cargo-audit ran without any configuration file. Its settings must then be the
// defaults and no warning can be one it was told to fail on: anything else means something configured it
// after all.
func (oc *outcome) agree(exitCode int, configured bool) error {
	rep := oc.report
	found := len(*rep.Vulnerabilities.List) > 0
	if !configured {
		if filtered := rep.Settings.filtered(); len(filtered) > 0 {
			return fmt.Errorf("설정 파일 없이 실행했는데 cargo-audit 는 설정이 적용됐다고 해요 (%s). 무언가 검사를 바꾸고 있어서 결과를 믿을 수 없어요", strings.Join(filtered, "; "))
		}
		if rep.denied() {
			return errors.New("설정 파일 없이 실행했는데 cargo-audit 가 경고를 실패로 처리했어요. 무언가 검사를 바꾸고 있어서 결과를 믿을 수 없어요")
		}
	}
	// With a configuration that fails on warnings, advisories about cargo-audit itself also make it exit 1.
	mayFail := found || rep.denied() || (configured && len(oc.self) > 0)
	switch {
	case exitCode == 0 && (found || rep.denied()):
		return errors.New("cargo-audit 가 취약점을 보고하고도 성공(종료 코드 0)으로 끝났어요. 결과를 믿을 수 없어요")
	case exitCode == 1 && !mayFail:
		return errors.New("cargo-audit 가 실패(종료 코드 1)로 끝났는데 보고서에는 그럴 이유가 없어요. 결과를 믿을 수 없어요")
	}
	if rep.Database.LastCommit != nil {
		return errors.New("cargo-audit 가 권고 DB를 Git 저장소로 읽었어요. 준비해 둔 파일만 읽어야 하는데 그러지 않았다는 뜻이라 결과를 믿을 수 없어요")
	}
	return nil
}

// maxVectorShown bounds what a finding repeats of an advisory's CVSS vector. A vector of CVSS 4.0 with every
// metric in it has 178 characters.
const maxVectorShown = 200

// rate gives the severity an advisory's own CVSS vector stands for: its base score, by the rules of the version
// it names (3.0, 3.1 or 4.0). rated is false when the advisory has no vector — RustSec publishes one for about
// half of its advisories —, one that cannot be scored, or one that scores nothing. The caller then picks its
// fallback deliberately; how says what was found, for the reader.
func rate(a *advisory) (severity core.Severity, how string, rated bool) {
	if a == nil || a.CVSS == nil || strings.TrimSpace(*a.CVSS) == "" {
		return "", "권고문에 CVSS 점수가 없어요.", false
	}
	vector := strings.TrimSpace(*a.CVSS)
	shown := clip(vector, maxVectorShown)
	score, err := core.CVSSBaseScore(vector)
	switch {
	case err != nil:
		return "", fmt.Sprintf("권고문의 CVSS(%s)는 secgate 가 점수로 바꾸지 못하는 형식이에요.", shown), false
	case score <= 0:
		// "No impact on anything" is not what an advisory about a defect can mean.
		return "", fmt.Sprintf("권고문의 CVSS(%s)는 점수가 0.0이라 심각도를 정하는 데 쓰지 않았어요.", shown), false
	}
	return core.SeverityFromCVSS(score), fmt.Sprintf("CVSS %.1f (%s)", score, shown), true
}

// The severity of an advisory that is not a vulnerability and carries no usable score (the reasons are in the
// package documentation). A kind this code does not know is "medium": nothing is known about it, so not "low".
var kindSeverity = map[string]core.Severity{
	kindUnsound:      core.SeverityMedium,
	kindNotice:       core.SeverityMedium,
	kindUnmaintained: core.SeverityLow,
	kindYanked:       core.SeverityMedium,
}

const otherKindSeverity = core.SeverityMedium

// findings turns a report into findings: one for an advisory and a package, however many versions of that
// package the lock file holds. rel is the lock file.
func findings(rel string, rep *report) []core.Finding {
	type key struct{ kind, id, name string }
	var order []key
	merged := make(map[key]*core.Finding)
	installed := make(map[key][]string)
	add := func(k key, version string, build func() core.Finding) {
		if _, seen := merged[k]; !seen {
			f := build()
			merged[k] = &f
			order = append(order, k)
		}
		installed[k] = appendOnce(installed[k], version)
	}

	for _, v := range *rep.Vulnerabilities.List {
		add(key{"", v.Advisory.ID, v.Package.Name}, v.Package.Version, func() core.Finding {
			return vulnerabilityFinding(rel, v)
		})
	}
	kinds := make([]string, 0, len(rep.Warnings))
	for kind := range rep.Warnings {
		kinds = append(kinds, kind)
	}
	sort.Strings(kinds)
	for _, kind := range kinds {
		for _, w := range rep.Warnings[kind] {
			id := yankedID
			if w.Advisory != nil {
				id = w.Advisory.ID
			}
			add(key{kind, id, w.Package.Name}, w.Package.Version, func() core.Finding {
				return healthFinding(rel, id, w)
			})
		}
	}

	out := make([]core.Finding, 0, len(order))
	for _, k := range order {
		f := merged[k]
		versions := installed[k]
		f.Location.Version = strings.Join(versions, ", ")
		if len(versions) > 1 {
			f.Evidence += fmt.Sprintf(" 이 파일에 %s 이(가) %d가지 버전으로 들어 있어요: %s", k.name, len(versions), strings.Join(versions, ", "))
		}
		out = append(out, *f)
	}
	return out
}

// vulnerabilityFinding reports a package version with a published vulnerability.
func vulnerabilityFinding(rel string, v vulnerability) core.Finding {
	a, name := v.Advisory, v.Package.Name
	severity, how, rated := rate(a)
	if !rated {
		// Nobody rated it, which is not the same as harmless.
		severity = core.SeverityHigh
		how += " 얼마나 위험한지 알 수 없어서 심각도를 '높음'으로 봤어요."
	}
	fixed := strings.Join(v.Versions.Patched, " || ")
	remediation := "아직 고쳐진 버전이 없어요. 이 패키지를 쓰지 않는 방법을 찾거나, 영향을 받는 기능을 쓰는지 확인해 주세요."
	if fixed != "" {
		remediation = fmt.Sprintf("%s 을(를) 고쳐진 버전(%s)으로 올려 주세요.", name, fixed)
	}
	title := name + " 의 알려진 취약점 " + a.ID
	if a.Title != "" {
		title = name + " 의 알려진 취약점: " + a.Title
	}
	return core.Finding{
		Check:        checks.SCAVuln.ID,
		ID:           a.ID,
		Aliases:      a.Aliases,
		Kind:         core.KindVuln,
		Severity:     severity,
		Title:        title,
		Location:     core.Location{Path: rel, Package: name, Fixed: fixed},
		Description:  described("이 잠금 파일에 고정된 "+name+" 버전이 RustSec 권고 "+a.ID+" 의 영향을 받아요.", a),
		Remediation:  remediation,
		Evidence:     how,
		Refs:         refs(a),
		FixAvailable: core.Bool(fixed != ""),
		Confidence:   "high",
	}
}

// healthFinding reports an advisory that is not a vulnerability: the package is unsound, no longer maintained
// or the subject of a notice — or, without an advisory, this version was withdrawn.
func healthFinding(rel, id string, w warning) core.Finding {
	name, kind := w.Package.Name, w.Kind
	severity, how, rated := rate(w.Advisory)
	if !rated {
		fallback, known := kindSeverity[kind]
		if !known {
			fallback = otherKindSeverity
		}
		severity = fallback
		how += " 이 종류(" + kind + ")의 기본 심각도를 썼어요."
		if w.Advisory == nil {
			how = "권고가 아니라 crates.io 의 철회 표시라서 점수가 없어요. 기본 심각도를 썼어요."
		}
	}
	fixed := ""
	if w.Versions != nil {
		fixed = strings.Join(w.Versions.Patched, " || ")
	}
	subject := ""
	if w.Advisory != nil && w.Advisory.Title != "" {
		subject = ": " + w.Advisory.Title
	}
	var title, lead, remediation string
	switch kind {
	case kindUnsound:
		title = name + " 에 안전하지 않은(unsound) API 가 있어요" + subject
		lead = "이 잠금 파일에 고정된 " + name + " 버전에는, 안전한 Rust 코드만으로도 메모리 오류나 정의되지 않은 동작을 일으킬 수 있는 API 가 있어요 (RustSec 권고 " + id + ")."
		remediation = "권고문에서 어떤 API 인지 확인하고, 쓰고 있다면 다른 방법으로 바꿔 주세요."
	case kindUnmaintained:
		title = name + " 은(는) 더 이상 관리되지 않아요" + subject
		lead = name + " 은(는) 관리가 중단된 패키지예요 (RustSec 권고 " + id + "). 앞으로 취약점이 나와도 고쳐지지 않아요."
		remediation = "권고문이 안내하는 대체 패키지로 옮기는 것을 검토해 주세요."
	case kindNotice:
		title = name + " 에 대한 보안 안내가 있어요" + subject
		lead = name + " 에 대해 RustSec 이 보안 안내(" + id + ")를 냈어요. 취약점으로 분류되지는 않았지만 보안과 관련된 내용이에요."
		remediation = "권고문을 읽고 이 프로젝트에 해당하는지 확인해 주세요."
	case kindYanked:
		title = name + " 의 이 버전은 작성자가 철회했어요 (yanked)"
		lead = "이 잠금 파일에 고정된 " + name + " 버전은 작성자가 crates.io 에서 거둬들였어요. 이유는 알 수 없지만 결함 때문인 경우가 많아요."
		remediation = "철회되지 않은 버전으로 바꿔 주세요."
	default:
		title = name + " 에 대한 권고가 있어요 (" + kind + ")" + subject
		lead = name + " 에 대해 secgate 가 아직 모르는 종류(" + kind + ")의 RustSec 권고 " + id + " 가 있어요."
		remediation = "권고문을 읽고 이 프로젝트에 해당하는지 확인해 주세요."
	}
	if fixed != "" {
		remediation = fmt.Sprintf("%s 을(를) 고쳐진 버전(%s)으로 올려 주세요. 올릴 수 없다면: %s", name, fixed, remediation)
	}
	f := core.Finding{
		Check:       checks.SCAHealth.ID,
		ID:          id,
		Kind:        core.KindSupplyChain,
		Severity:    severity,
		Title:       title,
		Location:    core.Location{Path: rel, Package: name, Fixed: fixed},
		Description: lead,
		Remediation: remediation,
		Evidence:    how,
		Confidence:  "high",
	}
	if w.Advisory != nil {
		f.Aliases, f.Refs = w.Advisory.Aliases, refs(w.Advisory)
		f.Description = described(lead, w.Advisory)
	}
	return f
}

// described puts secgate's own sentence in front of the advisory's text, which RustSec writes in English.
func described(lead string, a *advisory) string {
	if text := strings.TrimSpace(a.Description); text != "" {
		return lead + " 권고문(영문): " + text
	}
	return lead
}

// refs lists where to read about an advisory: its page at rustsec.org first.
func refs(a *advisory) []string {
	out := []string{"https://rustsec.org/advisories/" + a.ID + ".html"}
	if a.URL != nil {
		out = append(out, *a.URL)
	}
	return append(out, a.References...)
}
