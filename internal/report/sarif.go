package report

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/policy"
)

// The structures of a SARIF 2.1.0 log, limited to what GitHub code scanning reads ("SARIF support for code
// scanning", "Supported properties") and what a reader of the file needs to see that something was left out.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool              sarifTool         `json:"tool"`
	AutomationDetails sarifAutomation   `json:"automationDetails"`
	Invocations       []sarifInvocation `json:"invocations"`
	Results           []sarifResult     `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name     sarifText   `json:"name"`
	FullName sarifText   `json:"fullName,omitempty"`
	Version  sarifText   `json:"version,omitempty"`
	Rules    []sarifRule `json:"rules"`
}

type sarifAutomation struct {
	ID sarifText `json:"id"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool                `json:"executionSuccessful"`
	Notifications       []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Level   string      `json:"level"`
	Message sarifString `json:"message"`
}

type sarifString struct {
	Text sarifText `json:"text"`
}

type sarifHelp struct {
	Text     sarifText `json:"text"`
	Markdown sarifText `json:"markdown"`
}

type sarifRule struct {
	ID               sarifText      `json:"id"`
	ShortDescription sarifString    `json:"shortDescription"`
	FullDescription  sarifString    `json:"fullDescription"`
	Help             sarifHelp      `json:"help"`
	Properties       sarifRuleProps `json:"properties"`
}

type sarifRuleProps struct {
	Tags             []sarifText `json:"tags"`
	SecuritySeverity string      `json:"security-severity,omitempty"`
}

type sarifResult struct {
	RuleID              sarifText            `json:"ruleId"`
	RuleIndex           int                  `json:"ruleIndex"`
	Level               string               `json:"level"`
	Message             sarifString          `json:"message"`
	Locations           []sarifLocation      `json:"locations"`
	PartialFingerprints map[string]sarifText `json:"partialFingerprints,omitempty"`
	// Suppressions is written for every result, empty when there is none: within a run the property is
	// "either all null or all non-null" (§3.27.23).
	Suppressions []sarifSuppression `json:"suppressions"`
	Properties   sarifResultProps   `json:"properties"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI       sarifURI `json:"uri"`
	URIBaseID string   `json:"uriBaseId"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
	EndLine   int `json:"endLine,omitempty"`
}

type sarifSuppression struct {
	Kind          string    `json:"kind"`
	Status        string    `json:"status"`
	Justification sarifText `json:"justification"`
}

type sarifResultProps struct {
	Outcome  sarifText `json:"secgate/outcome"`
	Severity sarifText `json:"secgate/severity"`
	Check    sarifText `json:"secgate/check"`
	Kind     sarifText `json:"secgate/kind"`
	Anchored bool      `json:"secgate/anchored,omitempty"`
}

const (
	// sarifSchema is the address GitHub's documentation gives for the schema of version 2.1.0.
	sarifSchema  = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion = "2.1.0"
	// srcRoot is the base GitHub's examples give a path of the repository ("uriBaseId": "%SRCROOT%").
	srcRoot = "%SRCROOT%"
	// lineHash is the one partial fingerprint GitHub reads ("Code scanning only uses the
	// primaryLocationLineHash"); ownHash is the same value under a name of secgate's own, in the form the
	// specification asks of a name (§3.27.17: a versioned hierarchical string).
	lineHash = "primaryLocationLineHash"
	ownHash  = "secgateFingerprint/v1"
)

// SARIFOptions say how the SARIF files are made.
type SARIFOptions struct {
	// AnchorPath is a file of the repository (the workflow that runs the gate, the secgate configuration) that
	// findings without a file of their own are attached to: an image, an address, a cloud resource. GitHub
	// does not show a result without a place in a file. When it is empty, such findings are left out of the
	// files and the report says how many.
	AnchorPath string
	// MaxResultsPerRun is the most results one run holds; the least important are left out. The default is
	// 5,000, the number GitHub keeps; more than 25,000 are refused, as GitHub refuses them.
	MaxResultsPerRun int
	// MaxUploadBytes is the most the gzip-compressed, Base64-encoded file may weigh. The default and the most
	// is MaxSARIFUploadBytes.
	MaxUploadBytes int
	// NoLineHash leaves partialFingerprints.primaryLocationLineHash out, so that GitHub's upload action
	// computes it from the text of the line a result points at.
	//
	// By default the fingerprint of a finding is written under that name, because it is the only fingerprint
	// GitHub reads: an alert then follows the finding as secgate identifies it, and two findings of one rule
	// that point at the same line (two packages of a lock file without line numbers, two images attached to
	// AnchorPath) stay two alerts. The price: for every result whose file is in the checkout, the upload
	// action logs a warning that the value it would have computed is a different one (github/codeql-action,
	// src/fingerprints.ts). With NoLineHash there is no such warning, and findings that share rule and line
	// become one alert.
	NoLineHash bool
}

// SARIFFile is one file to upload. Each file has to be uploaded on its own: GitHub accepts at most 20 runs in
// one upload, and its upload action joins the files it is given into a single upload.
type SARIFFile struct {
	Name    string // "secgate-001.sarif"
	Data    []byte
	Runs    int
	Results int
}

// LeftKind says why something is not in the SARIF files.
type LeftKind string

const (
	// LeftIncomplete: the run ended in an error, or one of its checks did. GitHub closes every alert that an
	// upload for the same tool and category no longer contains; a run that did not finish knows nothing about
	// the alerts it did not get to, and uploading it would mark them as fixed.
	LeftIncomplete LeftKind = "incomplete"
	// LeftSkipped: the provider was switched off or is experimental. Nothing was examined, so nothing is said.
	LeftSkipped LeftKind = "skipped"
	// LeftDuplicate: two results would be the same run (same tool, same category). GitHub refuses that, and
	// nothing says which of the two to believe.
	LeftDuplicate LeftKind = "duplicate"
	// LeftNoResult: findings of the decision that are in none of the results given.
	LeftNoResult LeftKind = "no_result"
	// LeftNoDecision: findings of a result that the decision does not hold.
	LeftNoDecision LeftKind = "no_decision"
	// LeftNoLocation: findings without a file, when no AnchorPath was given.
	LeftNoLocation LeftKind = "no_location"
	// LeftLimit: results beyond MaxResultsPerRun.
	LeftLimit LeftKind = "limit"
	// LeftSize: results left out to keep the file under MaxUploadBytes.
	LeftSize LeftKind = "size"
	// LeftInvalid: an empty entry in the list of results.
	LeftInvalid LeftKind = "invalid"
)

// SARIFLeft is one thing that is not in the files. Provider and Target are cleaned text.
type SARIFLeft struct {
	Kind     LeftKind
	Provider string
	Target   string
	Findings int
}

// SARIFReport says what the files hold and what they do not.
type SARIFReport struct {
	Runs    int
	Results int
	Left    []SARIFLeft
}

// Lines says in Korean what is not in the files, one line per entry, for a log or a summary. The lines hold
// cleaned text only.
func (r SARIFReport) Lines() []string {
	var lines []string
	for _, l := range r.Left {
		about := "제공자 " + l.Provider
		if l.Target != "" {
			about += " (대상 " + l.Target + ")"
		}
		n := grouped(l.Findings)
		switch l.Kind {
		case LeftIncomplete:
			lines = append(lines, about+": 검사가 끝까지 되지 않아서 SARIF 에 넣지 않았어요 (문제 "+n+"건). 끝나지 않은 실행을 올리면 GitHub 가 이번에 못 본 알림을 고쳐진 것으로 닫아요.")
		case LeftSkipped:
			lines = append(lines, about+": 실행하지 않은 검사라서 SARIF 에 넣지 않았어요.")
		case LeftDuplicate:
			lines = append(lines, about+": 같은 검사의 결과가 여러 개라서 SARIF 에 넣지 않았어요 (문제 "+n+"건).")
		case LeftNoResult:
			lines = append(lines, about+": 판정에는 있는데 전달된 결과에는 없는 문제 "+n+"건은 SARIF 에 넣지 않았어요.")
		case LeftNoDecision:
			lines = append(lines, about+": 결과에는 있는데 판정에는 없는 문제 "+n+"건은 SARIF 에 넣지 않았어요.")
		case LeftNoLocation:
			lines = append(lines, about+": 저장소의 파일에 있지 않은 문제 "+n+"건은 SARIF 에 넣지 않았어요. GitHub 는 파일 위치가 없는 결과를 보여 주지 않아요.")
		case LeftLimit:
			lines = append(lines, about+": 한 실행에 넣을 수 있는 수를 넘어서 덜 심각한 문제 "+n+"건은 SARIF 에 넣지 않았어요.")
		case LeftSize:
			lines = append(lines, about+": 파일 크기 제한 때문에 덜 심각한 문제 "+n+"건은 SARIF 에 넣지 않았어요.")
		case LeftInvalid:
			lines = append(lines, "결과 목록의 빈 항목 "+n+"개는 SARIF 에 넣지 않았어요.")
		}
	}
	return lines
}

// runPlan is one run before it is written.
type runPlan struct {
	result   *core.Result
	provider line
	target   line
	name     sarifText // tool.driver.name
	category sarifText // automationDetails.id
	items    []*policy.FindingDecision
	results  []sarifResult // built once, in the order of items
	keep     int           // how many of items are written
	alone    int           // what a file with this run alone weighs when uploaded; 0 before shrink measured it
	capped   int           // how many were left out for MaxResultsPerRun
	notes    []sarifNotification
}

// SARIF renders the findings as SARIF 2.1.0 files for GitHub code scanning.
//
// One run is written for every result that ended well (see LeftIncomplete for why not for the others), under
// a tool name and a category of its own, "secgate-<provider>" and "secgate/<provider>/<stage>[/<target>]/":
// GitHub keeps the alerts of each tool and category apart, so an upload about one image leaves the alerts of
// another alone, and so does the upload of one stage of a pipeline with the alerts of another stage. A result that had nothing to examine (skipped as not applicable) becomes a run without results,
// which closes what earlier runs reported there. The outcome of each finding comes from the decision; the
// two are matched by content.
//
// What GitHub would reject or drop is settled here, in a fixed order, and reported: at most 20 runs per file
// (more files are made), at most MaxResultsPerRun results per run and at most MaxUploadBytes per file (the
// least important results are left out: what stops the deploy stays longest, then by severity). The files
// are the same for the same input, byte for byte.
func SARIF(in Input, opt SARIFOptions) ([]SARIFFile, SARIFReport, error) {
	var report SARIFReport
	if in.Decision == nil {
		return nil, report, errors.New("판정이 없어서 SARIF 를 만들 수 없어요")
	}
	var anchor line
	if opt.AnchorPath != "" {
		p, ok := repoPath(opt.AnchorPath)
		if !ok {
			return nil, report, errors.New("AnchorPath 는 저장소 안의 상대 경로여야 해요")
		}
		anchor = p
	}
	switch {
	case opt.MaxResultsPerRun == 0:
		opt.MaxResultsPerRun = sarifShownResults
	case opt.MaxResultsPerRun < 0 || opt.MaxResultsPerRun > sarifMaxResultsPerRun:
		return nil, report, fmt.Errorf("MaxResultsPerRun 은 1 이상 %d 이하여야 해요", sarifMaxResultsPerRun)
	}
	switch {
	case opt.MaxUploadBytes == 0:
		opt.MaxUploadBytes = MaxSARIFUploadBytes
	case opt.MaxUploadBytes < 0 || opt.MaxUploadBytes > MaxSARIFUploadBytes:
		return nil, report, fmt.Errorf("MaxUploadBytes 는 1 이상 %d 이하여야 해요", MaxSARIFUploadBytes)
	}

	v := in.viewOf()
	if v.nilResults > 0 {
		report.Left = append(report.Left, SARIFLeft{Kind: LeftInvalid, Findings: v.nilResults})
	}

	// Which decision belongs to which finding of which result.
	d := in.Decision
	waiting := make(map[contentKey][]*policy.FindingDecision, len(d.Findings))
	for i := range d.Findings {
		key := contentHash(&d.Findings[i].Finding)
		waiting[key] = append(waiting[key], &d.Findings[i])
	}
	used := make(map[*policy.FindingDecision]bool, len(d.Findings))

	var plans []*runPlan
	byIdentity := map[string][]*runPlan{}
	for _, r := range v.results {
		p := &runPlan{result: r, provider: clean(r.Provider, showName, 0), target: clean(r.Target, showWhere, 0)}
		undecided := 0
		for i := range r.Findings {
			key := contentHash(&r.Findings[i])
			queue := waiting[key]
			if len(queue) == 0 {
				// The policy judges a copy that went through core's Normalize. For a finding as the core
				// leaves it that changes nothing; this one is in another form, so its copy is looked for.
				// Normalize builds the lists it changes anew: the finding of the caller stays as it was.
				c := r.Findings[i]
				_ = c.Normalize()
				key = contentHash(&c)
				queue = waiting[key]
			}
			if len(queue) == 0 {
				undecided++
				continue
			}
			p.items, waiting[key] = append(p.items, queue[0]), queue[1:]
			used[queue[0]] = true
		}
		if undecided > 0 {
			report.Left = append(report.Left, p.left(LeftNoDecision, undecided))
		}
		switch {
		case r.Status == core.StatusSkipped && r.Skip == core.SkipNotApplicable && len(r.Findings) == 0:
		case r.Status == core.StatusSkipped && len(r.Findings) == 0:
			report.Left = append(report.Left, p.left(LeftSkipped, 0))
			continue
		case r.Status != core.StatusOK || hasCheckError(r):
			report.Left = append(report.Left, p.left(LeftIncomplete, len(p.items)))
			continue
		}
		p.name = "secgate-" + sarifSlug(r.Provider)
		p.category = "secgate/" + sarifSlug(r.Provider) + "/" + sarifSlug(string(r.Stage))
		if r.Target != "" {
			p.category += "/" + sarifSlug(r.Target)
		}
		p.category += "/"
		identity := string(p.name) + "\x00" + string(p.category)
		byIdentity[identity] = append(byIdentity[identity], p)
		plans = append(plans, p)
	}
	// Findings of the decision that no result holds, counted per provider in the order of the decision.
	orphans := map[line]int{}
	var orphanOrder []line
	for i := range d.Findings {
		if used[&d.Findings[i]] {
			continue
		}
		provider := clean(d.Findings[i].Finding.Provider, showName, 0)
		if orphans[provider] == 0 {
			orphanOrder = append(orphanOrder, provider)
		}
		orphans[provider]++
	}
	sort.Slice(orphanOrder, func(i, j int) bool { return orphanOrder[i] < orphanOrder[j] })
	for _, provider := range orphanOrder {
		report.Left = append(report.Left, SARIFLeft{Kind: LeftNoResult, Provider: string(provider), Findings: orphans[provider]})
	}

	// Two runs with one identity: neither is written.
	unique := plans[:0]
	for _, p := range plans {
		if len(byIdentity[string(p.name)+"\x00"+string(p.category)]) > 1 {
			report.Left = append(report.Left, p.left(LeftDuplicate, len(p.items)))
			continue
		}
		unique = append(unique, p)
	}
	plans = unique

	for _, p := range plans {
		sortByOutcome(p.items)
		located := p.items[:0]
		nowhere, unmarked := 0, 0
		for _, fd := range p.items {
			res, ok := buildResult(fd, anchor, !opt.NoLineHash)
			if !ok {
				nowhere++
				continue
			}
			if res.PartialFingerprints == nil {
				unmarked++
			}
			located = append(located, fd)
			p.results = append(p.results, res)
		}
		p.items = located
		p.keep = len(p.items)
		if nowhere > 0 {
			report.Left = append(report.Left, p.left(LeftNoLocation, nowhere))
			p.note("warning", "저장소의 파일에 있지 않은 문제 "+sarifNumber(nowhere)+"건은 이 파일에 넣지 않았어요. 요약과 결과 파일에는 있어요.")
		}
		if unmarked > 0 {
			p.note("warning", "fingerprint 가 없는 문제 "+sarifNumber(unmarked)+"건은 실행마다 같은 알림으로 이어지지 않을 수 있어요.")
		}
		if over := p.keep - opt.MaxResultsPerRun; over > 0 {
			p.keep, p.capped = opt.MaxResultsPerRun, over
			report.Left = append(report.Left, p.left(LeftLimit, over))
			p.note("warning", "한 실행에 넣는 수("+sarifNumber(opt.MaxResultsPerRun)+"건)를 넘어서 덜 심각한 문제 "+sarifNumber(over)+"건은 이 파일에 넣지 않았어요.")
		}
		if r := p.result; r.Status == core.StatusSkipped {
			text := sarifText("검사할 대상이 없어서 실행되지 않았어요.")
			if reason := sarifMessage(r.Reason, showNote); reason != "" {
				text = "검사할 대상이 없어서 실행되지 않았어요: " + reason
			}
			p.note("note", text)
		}
	}

	files, err := pack(plans, opt.MaxUploadBytes, &report)
	if err != nil {
		return nil, report, err
	}
	for i := range files {
		files[i].Name = fmt.Sprintf("secgate-%03d.sarif", i+1)
		report.Runs += files[i].Runs
		report.Results += files[i].Results
	}
	return files, report, nil
}

func hasCheckError(r *core.Result) bool {
	for _, c := range r.Checks {
		if c.Status == core.CheckError {
			return true
		}
	}
	return false
}

func (p *runPlan) left(kind LeftKind, findings int) SARIFLeft {
	return SARIFLeft{Kind: kind, Provider: string(p.provider), Target: string(p.target), Findings: findings}
}

func (p *runPlan) note(level string, text sarifText) {
	p.notes = append(p.notes, sarifNotification{Level: level, Message: sarifString{Text: text}})
}

// pack writes the runs into files of at most sarifMaxRuns runs and at most limit bytes when uploaded, in the
// order of the runs.
//
// The next twenty runs are written and weighed; when they fit, that is the file. When they do not, every run
// is made to fit a file of its own — one that is too large loses its least important results until it does —
// and the file takes the runs whose sizes on their own add up to no more than the limit. Such a file is
// weighed again as a whole and divided in two if it is too large after all (compressed together, runs do not
// weigh exactly the sum of what they weigh alone).
func pack(plans []*runPlan, limit int, report *SARIFReport) ([]SARIFFile, error) {
	var files []SARIFFile
	for start := 0; start < len(plans); {
		// Nearly every upload fits as it is, and one measurement shows it.
		end := min(start+sarifMaxRuns, len(plans))
		data, results, err := encode(plans[start:end])
		if err != nil {
			return nil, err
		}
		if uploadSize(data) <= limit {
			files = append(files, SARIFFile{Data: data, Runs: end - start, Results: results})
			start = end
			continue
		}
		sum := 0
		for end = start; end < len(plans) && end-start < sarifMaxRuns; end++ {
			size, err := plans[end].shrink(limit, report)
			if err != nil {
				return nil, err
			}
			if end > start && sum+size > limit {
				break
			}
			sum += size
		}
		written, err := split(plans[start:end], limit)
		if err != nil {
			return nil, err
		}
		files = append(files, written...)
		start = end
	}
	return files, nil
}

// shrink leaves out the least important results of a run until a file that holds the run alone fits the
// limit, and returns what that file weighs.
func (p *runPlan) shrink(limit int, report *SARIFReport) (int, error) {
	for p.alone == 0 {
		data, _, err := encode([]*runPlan{p})
		if err != nil {
			return 0, err
		}
		size := uploadSize(data)
		if size <= limit {
			p.alone = size
			break
		}
		if p.keep == 0 {
			return 0, fmt.Errorf("결과를 하나도 넣지 않은 SARIF 파일도 크기 제한(%d바이트)에 들어가지 않아요", limit)
		}
		// Keep as many results as the limit holds at the present size per result, less a tenth, and at least
		// one fewer than now.
		next := min(int(int64(p.keep)*int64(limit)/int64(size)*9/10), p.keep-1)
		cut := p.keep - next
		p.keep = next
		merged := false
		for i := range report.Left {
			if l := &report.Left[i]; l.Kind == LeftSize && l.Provider == string(p.provider) && l.Target == string(p.target) {
				l.Findings += cut
				merged = true
			}
		}
		if !merged {
			report.Left = append(report.Left, p.left(LeftSize, cut))
		}
	}
	return p.alone, nil
}

// split writes runs that each fit a file into one file, or into two halves when the file is too large.
func split(plans []*runPlan, limit int) ([]SARIFFile, error) {
	data, results, err := encode(plans)
	if err != nil {
		return nil, err
	}
	if len(plans) == 1 || uploadSize(data) <= limit {
		return []SARIFFile{{Data: data, Runs: len(plans), Results: results}}, nil
	}
	first, err := split(plans[:len(plans)/2], limit)
	if err != nil {
		return nil, err
	}
	second, err := split(plans[len(plans)/2:], limit)
	if err != nil {
		return nil, err
	}
	return append(first, second...), nil
}

// uploadSize is what a file weighs when it is uploaded: gzip-compressed, then Base64-encoded.
func uploadSize(data []byte) int {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(data)
	_ = zw.Close()
	return base64.StdEncoding.EncodedLen(buf.Len())
}

// encode writes the runs as one SARIF log.
func encode(plans []*runPlan) (data []byte, results int, err error) {
	log := sarifLog{Schema: sarifSchema, Version: sarifVersion, Runs: make([]sarifRun, 0, len(plans))}
	for _, p := range plans {
		run := p.build()
		results += len(run.Results)
		log.Runs = append(log.Runs, run)
	}
	data, err = json.Marshal(&log)
	if err != nil {
		return nil, 0, fmt.Errorf("SARIF 를 쓰지 못했어요: %w", err)
	}
	return append(data, '\n'), results, nil
}

// build writes the run with the first keep of its results and the rules those results name.
func (p *runPlan) build() sarifRun {
	run := sarifRun{
		Tool:              sarifTool{Driver: sarifDriver{Name: p.name, Rules: []sarifRule{}}},
		AutomationDetails: sarifAutomation{ID: p.category},
		Results:           make([]sarifResult, p.keep),
	}
	if t := p.result.Tool; t != nil {
		run.Tool.Driver.Version = sarifPlain(t.Version, showName)
		if name := sarifPlain(t.Name, showName); name != "" {
			run.Tool.Driver.FullName = p.name + " (" + name + ")"
		}
	}
	notes := append([]sarifNotification(nil), p.notes...)
	// Results left out for the size of the file; the ones over MaxResultsPerRun have their own note.
	if sized := len(p.items) - p.keep - p.capped; sized > 0 {
		notes = append(notes, sarifNotification{Level: "warning", Message: sarifString{Text: "덜 심각한 문제 " + sarifNumber(sized) + "건은 이 파일에 넣지 않았어요. 요약과 결과 파일에는 있어요."}})
	}
	run.Invocations = []sarifInvocation{{ExecutionSuccessful: true, Notifications: notes}}

	// Rules: one for each id among the results that are written, in the order of their ids.
	rules := map[sarifText]*ruleDraft{}
	var ids []sarifText
	for i := 0; i < p.keep; i++ {
		id := p.results[i].RuleID
		draft := rules[id]
		if draft == nil {
			draft = &ruleDraft{id: id}
			rules[id] = draft
			ids = append(ids, id)
		}
		draft.add(p.items[i])
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	index := make(map[sarifText]int, len(ids))
	for i, id := range ids {
		index[id] = i
		run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, rules[id].rule())
	}
	for i := 0; i < p.keep; i++ {
		res := p.results[i]
		res.RuleIndex = index[res.RuleID]
		run.Results[i] = res
	}
	return run
}

// buildResult writes one finding as a result. ok is false when the finding has no place in a file of the
// repository and there is no anchor to attach it to.
func buildResult(fd *policy.FindingDecision, anchor line, withLineHash bool) (res sarifResult, ok bool) {
	f := &fd.Finding
	res = sarifResult{
		RuleID: sarifPlain(f.ID, showID),
		Level:  sarifLevel(fd.Outcome, fd.Severity),
		Properties: sarifResultProps{
			Outcome: sarifPlain(string(fd.Outcome), showName), Severity: sarifPlain(string(fd.Severity), showName),
			Check: sarifPlain(f.Check, showName), Kind: sarifPlain(string(f.Kind), showName),
		},
		Suppressions: []sarifSuppression{},
	}
	if res.RuleID == "" {
		res.RuleID = "secgate.unnamed"
	}

	region := sarifRegion{StartLine: 1}
	path, inRepo := repoFile(f)
	switch {
	case inRepo:
		if f.Location.Line >= 1 {
			region.StartLine = f.Location.Line
			if f.Location.EndLine >= f.Location.Line {
				region.EndLine = f.Location.EndLine
			}
		}
	case anchor != "":
		path = anchor
		res.Properties.Anchored = true
	default:
		return res, false
	}
	res.Locations = []sarifLocation{{PhysicalLocation: sarifPhysical{
		ArtifactLocation: sarifArtifact{URI: artifactURI(path), URIBaseID: srcRoot},
		Region:           region,
	}}}

	text := sarifMessage(f.Title, showTitle)
	if text == "" {
		text = "제목이 없는 문제예요"
	}
	if where := sarifMessage(f.Location.String(), showWhere); where != "" {
		text += " — 위치: " + where
	}
	if reason := sarifMessage(fd.Reason, showDescription); reason != "" {
		text += " — 판정: " + reason
	}
	if fix := sarifMessage(f.Remediation, showDescription); fix != "" {
		text += " — 조치: " + fix
	}
	res.Message = sarifString{Text: text}

	if fp := sarifPlain(f.Fingerprint, showID); fp != "" {
		res.PartialFingerprints = map[string]sarifText{ownHash: fp}
		if withLineHash {
			res.PartialFingerprints[lineHash] = fp
		}
	}

	switch outcomeClass(fd.Outcome) {
	case policy.OutcomeIgnored:
		why := sarifText("예외 규칙 정보가 없어요.")
		if e := fd.Exception; e != nil {
			rule, expires, reason := sarifPlain(e.Rule, showName), sarifPlain(e.Expires, showName), sarifPlain(e.Reason, showDescription)
			if rule == "" {
				rule = "(이름 없음)"
			}
			if expires == "" {
				expires = "적혀 있지 않음"
			}
			if reason == "" {
				reason = "까닭이 적혀 있지 않아요."
			}
			why = "예외 규칙 " + rule + " (만료일 " + expires + "): " + reason
		}
		res.Suppressions = []sarifSuppression{{Kind: "external", Status: "accepted", Justification: why}}
	case policy.OutcomeBaselined:
		res.Suppressions = []sarifSuppression{{Kind: "external", Status: "accepted", Justification: "기준선에 들어 있는 문제예요."}}
	}
	return res, true
}

// ruleDraft gathers what the findings of one id have in common.
type ruleDraft struct {
	id         sarifText
	first      *policy.FindingDecision
	sameTitle  bool
	sameText   bool
	sameFix    bool
	sameNames  bool
	sameRefs   bool
	worst      core.Severity
	kinds      map[sarifText]bool
	checks     map[sarifText]bool
	weaknesses map[sarifText]bool
}

func (d *ruleDraft) add(fd *policy.FindingDecision) {
	f := &fd.Finding
	if d.first == nil {
		d.first, d.worst = fd, fd.Severity
		d.sameTitle, d.sameText, d.sameFix, d.sameNames, d.sameRefs = true, true, true, true, true
		d.kinds, d.checks, d.weaknesses = map[sarifText]bool{}, map[sarifText]bool{}, map[sarifText]bool{}
	}
	g := &d.first.Finding
	d.sameTitle = d.sameTitle && f.Title == g.Title
	d.sameText = d.sameText && f.Description == g.Description
	d.sameFix = d.sameFix && f.Remediation == g.Remediation
	d.sameNames = d.sameNames && slices.Equal(f.Aliases, g.Aliases)
	d.sameRefs = d.sameRefs && slices.Equal(f.Refs, g.Refs)
	if severityRank(fd.Severity) < severityRank(d.worst) {
		d.worst = fd.Severity
	}
	if kind := sarifPlain(string(f.Kind), 40); kind != "" {
		d.kinds[kind] = true
	}
	if check := sarifPlain(f.Check, showName); check != "" {
		d.checks[check] = true
	}
	for _, w := range f.CWE[:min(len(f.CWE), listedInEntry)] {
		if tag, ok := weaknessTag(w); ok {
			d.weaknesses[tag] = true
		}
	}
}

// rule writes the rule of an id. A rule describes all findings of its id, so it says of a finding only what
// all of them share: the title when they have the same one, and likewise the description, the way to fix it,
// the other names and the references. What differs from finding to finding is in the message of each result.
func (d *ruleDraft) rule() sarifRule {
	f := &d.first.Finding
	short := d.id
	if title := sarifPlain(f.Title, showTitle); d.sameTitle && title != "" {
		short = d.id + ": " + title
	}
	full := short
	if text := sarifPlain(f.Description, sarifMaxDescription); d.sameText && text != "" {
		full = text
	}
	fix, fixMD := sarifText("조치 방법은 문제마다 달라요. 각 결과의 메시지를 봐 주세요."), Static("조치 방법은 문제마다 달라요. 각 결과의 메시지를 봐 주세요.")
	if d.sameFix {
		fix, fixMD = "조치 방법이 적혀 있지 않아요. 각 결과의 메시지를 봐 주세요.", Static("조치 방법이 적혀 있지 않아요. 각 결과의 메시지를 봐 주세요.")
		if text := sarifPlain(f.Remediation, showRemediation); text != "" {
			fix, fixMD = "조치: "+text, Join(Static("조치: "), CodeN(f.Remediation, showRemediation))
		}
	}
	text, md := fix, []Markdown{fixMD}
	if names := sarifWords(showName, f.Aliases[:min(len(f.Aliases), listedInEntry)]); d.sameNames && names != "" {
		text += "\n다른 이름: " + names
		md = append(md, Join(Static("다른 이름: "), codeList(f.Aliases, showName)))
	}
	if refs := sarifWords(showWhere, f.Refs[:min(len(f.Refs), listedInEntry)]); d.sameRefs && refs != "" {
		text += "\n참고: " + refs
		md = append(md, Join(Static("참고 (주소는 글자로만 적어요): "), codeList(f.Refs, showWhere)))
	}

	// Tags: "security" first, then what kind of finding and which check, then the weaknesses, each group in
	// the order of its text. GitHub keeps ten.
	tags := []sarifText{"security"}
	listed := map[sarifText]bool{"security": true}
	for _, group := range []map[sarifText]bool{d.kinds, d.checks, d.weaknesses} {
		sorted := make([]sarifText, 0, len(group))
		for tag := range group {
			sorted = append(sorted, tag)
		}
		sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
		for _, tag := range sorted {
			if !listed[tag] { // the tags of a rule are a set (§3.8.2.1): a kind and a check of the same name are one tag
				listed[tag] = true
				tags = append(tags, tag)
			}
		}
	}
	tags = tags[:min(len(tags), sarifShownTags)]

	return sarifRule{
		ID:               d.id,
		ShortDescription: sarifString{Text: short},
		FullDescription:  sarifString{Text: full},
		Help:             sarifHelp{Text: text, Markdown: sarifMarkdown(Sep("\n\n", md...))},
		Properties:       sarifRuleProps{Tags: tags, SecuritySeverity: securitySeverity(d.worst)},
	}
}
