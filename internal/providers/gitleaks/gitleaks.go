// Package gitleaks looks for credentials in the whole Git history, including commits that later removed them.
//
// Two things about gitleaks shape this provider (both verified against the pinned version):
//
//   - It always reads ".gitleaksignore" from the directory it scans, and takes its configuration from there
//     unless told otherwise. A repository could therefore hide its own leaks. gitleaks is never run in the
//     repository: it reads a snapshot of the history that contains none of the repository's files.
//   - When Git fails while gitleaks reads the history (an object is missing, the process is killed), gitleaks
//     still exits successfully and reports what it had seen so far — possibly nothing. A history that could not
//     be read would look clean. The snapshot therefore ends in a planted commit, and the run only counts when
//     gitleaks reports what was planted there.
//
// gitleaks reads "git log --patch". With the options it uses by default, that output leaves out what a merge
// commit itself added, a link that became a file, and the content of a file moved from somewhere else; the
// options of gitx.Snapshot.LogArgs show them.
//
// What this check still does not see, because the log does not carry it or gitleaks skips it — the list that
// TestKnownGaps pins down, to be closed by secgate's own scan of every stored object:
//
//   - files Git treats as binary (a NUL byte near the start), which includes UTF-16 text, and archives;
//   - paths the built-in rules skip: node_modules, vendor trees, lock files, images, fonts, office documents;
//   - a value written over several commits, a line at a time, so that no single commit adds all of it;
//   - what a tag points at when that is a file or a folder rather than a commit (counted and noted);
//   - commits no ref leads to any more, and the content of submodules and of Git LFS.
package gitleaks

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/gitx"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// ID is the provider's name in configuration and results.
const ID = "gitleaks"

type provider struct{}

// New returns the provider.
func New() engine.Provider { return provider{} }

func (provider) Info() engine.ProviderInfo {
	return engine.ProviderInfo{
		ID:      ID,
		Title:   "Gitleaks — Git 기록 전체의 비밀 값",
		Stage:   core.StageSource,
		Checks:  []engine.CheckSpec{checks.SecretHistory},
		Timeout: 30 * time.Minute,
	}
}

// settings has no keys yet: anything written under providers.gitleaks besides the common ones is an error.
type settings struct{}

func (provider) Applicable(ctx context.Context, env *engine.Env) (bool, string, error) {
	if _, err := gitx.Open(ctx, env.Tools, env.Root); err != nil {
		if errors.Is(err, gitx.ErrNotARepo) {
			return false, "Git 저장소가 아니라 기록을 볼 수 없어요 (현재 파일의 비밀 값은 trivy 가 검사해요)", nil
		}
		return false, "", err
	}
	return true, "", nil
}

func (provider) Run(ctx context.Context, env *engine.Env) (*core.Result, error) {
	res := core.NewResult(ID, core.StageSource)
	var cfg settings
	if err := env.Decode(&cfg); err != nil {
		return res, err
	}
	repo, err := gitx.Open(ctx, env.Tools, env.Root)
	if err != nil {
		return res, err
	}
	tool, err := env.Tools.Binary(ctx, "gitleaks")
	if err != nil {
		return res, err
	}
	res.Tool = &core.ToolInfo{Name: "gitleaks", Version: tool.Version, Digest: "sha256:" + tool.SHA256}

	mark, err := newSentinel()
	if err != nil {
		return res, err
	}
	snap, err := repo.Snapshot(ctx, filepath.Join(env.WorkDir, "history.git"), mark.file)
	if err != nil {
		return res, err
	}
	gitVersion, err := repo.Version(ctx)
	if err != nil {
		return res, err
	}
	res.Stats = map[string]any{"commits": snap.Commits, "git": gitVersion}

	// By default the repository has no say in how it is scanned: gitleaks' built-in rules, no ignore file, and
	// inline "gitleaks:allow" comments are not honoured.
	honor := env.HonorSuppressions()
	rules, ignorePath, dir := defaultConfig, filepath.Join(env.WorkDir, "no-ignore-file"), env.WorkDir
	if honor {
		own, err := repo.ReadTopFile(".gitleaks.toml")
		if err != nil {
			return res, err
		}
		if own != nil {
			rules = string(own)
		}
		// Run where gitleaks would normally run, so that paths written in the repository's configuration resolve.
		ignorePath, dir = repo.Top, repo.Top
	} else if err := os.Mkdir(ignorePath, 0o700); err != nil {
		return res, err
	}
	configFile := filepath.Join(env.WorkDir, "gitleaks.toml")
	if err := os.WriteFile(configFile, []byte(configText(rules, mark)), 0o600); err != nil {
		return res, err
	}
	report := filepath.Join(env.WorkDir, "report.json")

	out, err := env.Tools.Run(ctx, tool, toolchain.Cmd{
		Args: arguments(snap, report, configFile, ignorePath, honor),
		Dir:  dir,
		Env:  gitx.NeutralEnv(),
	})
	if err != nil {
		return res, err
	}
	// gitleaks writes its report even when it then exits with a failure. What it found until then is reported
	// in any case; whether the check counts is decided afterwards.
	failed := out.Expect(env.Tools, "gitleaks", 0)
	data, err := os.ReadFile(report)
	if err != nil {
		if failed != nil {
			return res, failed
		}
		return res, errors.New("gitleaks 가 보고서를 남기지 않았어요")
	}
	leaks, err := parseReport(data)
	if err != nil {
		if failed != nil {
			return res, failed
		}
		return res, err
	}
	leaks, incomplete := checkSentinel(leaks, mark, snap.Tip, !honor)
	collapsed, collapseErr := collapse(ctx, snap, leaks)
	if collapseErr == nil {
		leaks = collapsed
	}
	found, outside := findings(leaks, repo.Prefix)
	res.Add(found...)
	if outside > 0 {
		res.Note("저장소 맨 위가 아니라 하위 폴더 %s 를 검사했어요. 이 폴더 밖의 기록에서 찾은 비밀 값 %d개는 보고하지 않았어요 — 저장소 맨 위에서 실행하면 전부 검사해요.", repo.Prefix, outside)
	}
	if snap.OtherRefs > 0 {
		res.Note("커밋이 아니라 파일이나 폴더를 직접 가리키는 태그(ref)가 %d개 있어요. 그 내용은 어느 커밋에도 속하지 않아서 이 검사가 보지 못했어요.", snap.OtherRefs)
	}

	// From here on, whatever was found is reported, but the check itself only counts when the scan was complete.
	switch {
	case failed != nil:
		return res, failed
	case collapseErr != nil:
		// Reading back from the snapshot what was just scanned failed: something is wrong with the stored history.
		return res, fmt.Errorf("기록 사본에서 파일을 다시 읽지 못했어요: %w", collapseErr)
	case len(strings.TrimSpace(string(out.Stderr))) > 0:
		// The log level is "error": anything gitleaks printed is a failure, and after a failure of Git it stops
		// reading the history early.
		return res, fmt.Errorf("gitleaks 가 기록을 읽는 중에 오류를 알렸어요. 일부만 검사됐을 수 있어 결과를 통과로 볼 수 없어요: %s", env.Tools.Tail(out.Stderr, 12))
	case incomplete != nil:
		if honor {
			return res, fmt.Errorf("%w (저장소의 .gitleaks.toml 이 검사 대상을 통째로 제외하고 있어도 이렇게 돼요)", incomplete)
		}
		return res, incomplete
	case snap.Shallow:
		return res, fmt.Errorf("얕은 체크아웃이라 Git 기록 전체를 볼 수 없었어요 (커밋 %d개만 있음). 기록 전체를 받아 주세요 — GitHub Actions 는 actions/checkout 에 fetch-depth: 0", snap.Commits)
	}
	return res, nil
}

// defaultConfig makes gitleaks use the rules built into the pinned version.
const defaultConfig = "title = \"secgate\"\n\n[extend]\nuseDefault = true\n"

const (
	// sentinelRule is the rule secgate adds to find its own marker.
	sentinelRule = "secgate-sentinel"
	// builtinRule is the built-in rule the planted token must trigger.
	builtinRule = "github-pat"
)

// sentinel is what secgate plants at the end of the snapshot to prove that a scan was complete.
type sentinel struct {
	file gitx.File
	// marker is found by secgate's own rule: the history was read to its end.
	marker string
	// token is shaped like a credential and found by a built-in rule: the scanner's own rules were active.
	token string
}

func newSentinel() (*sentinel, error) {
	dir, err := randomHex(8)
	if err != nil {
		return nil, err
	}
	marker, err := randomHex(20)
	if err != nil {
		return nil, err
	}
	token, err := fakeToken()
	if err != nil {
		return nil, err
	}
	s := &sentinel{marker: "secgate-sentinel-" + marker, token: token}
	s.file = gitx.File{
		Path: "secgate-sentinel-" + dir + "/marker",
		Content: []byte("# Planted by secgate in a private copy of the history. It proves that the scan read the history\n" +
			"# to its end and that the scanner's rules were active. Nothing here is a real credential.\n" +
			"marker = " + s.marker + "\n" +
			"GITHUB_TOKEN=" + s.token + "\n"),
	}
	return s, nil
}

func randomHex(n int) (string, error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// fakeToken returns random text in the shape of a GitHub personal access token. It is valid nowhere. Tokens with
// few distinct characters are not used: a scanner may dismiss them as too regular to be a credential.
func fakeToken() (string, error) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	for {
		raw := make([]byte, 36)
		if _, err := rand.Read(raw); err != nil {
			return "", err
		}
		distinct := make(map[byte]bool)
		for i, b := range raw {
			raw[i] = alphabet[int(b)%len(alphabet)]
			distinct[raw[i]] = true
		}
		if len(distinct) >= 24 {
			return "ghp_" + string(raw), nil
		}
	}
}

// configText returns the gitleaks configuration: the given rules plus the rule that finds the sentinel's marker.
func configText(rules string, s *sentinel) string {
	if !strings.HasSuffix(rules, "\n") {
		rules += "\n"
	}
	return rules + "\n[[rules]]\n" +
		"id = \"" + sentinelRule + "\"\n" +
		"description = \"secgate: proof that the history was read to its end\"\n" +
		"regex = '''" + regexp.QuoteMeta(s.marker) + "'''\n" +
		"keywords = [\"secgate-sentinel\"]\n"
}

// arguments builds the gitleaks command line.
func arguments(snap *gitx.Snapshot, report, configFile, ignorePath string, honor bool) []string {
	args := []string{
		"git",
		"--redact=100", // secrets never leave gitleaks in clear text
		"--no-banner", "--no-color",
		"--report-format", "json", "--report-path", report,
		"--exit-code", "0", // findings are data, not a failure of the tool
		"--log-level", "error", // so that anything printed means something went wrong
		"--platform", "none", // no look-up of a remote address
		"--max-decode-depth", "5", // also look inside base64, hex and percent-encoded text (a Kubernetes Secret)
		"--config", configFile,
		"--gitleaks-ignore-path", ignorePath,
		// gitleaks splits this at single spaces; it replaces the options gitleaks would choose itself.
		"--log-opts=" + strings.Join(snap.LogArgs(), " "),
	}
	if !honor {
		args = append(args, "--ignore-gitleaks-allow")
	}
	return append(args, snap.Dir)
}

// leak is one entry of a gitleaks JSON report. Fields that identify people (author, e-mail, commit message) are
// deliberately not read.
type leak struct {
	RuleID      string   `json:"RuleID"`
	Description string   `json:"Description"`
	StartLine   int      `json:"StartLine"`
	EndLine     int      `json:"EndLine"`
	StartColumn int      `json:"StartColumn"`
	EndColumn   int      `json:"EndColumn"`
	File        string   `json:"File"`
	Commit      string   `json:"Commit"`
	Date        string   `json:"Date"`
	Tags        []string `json:"Tags"`
	Fingerprint string   `json:"Fingerprint"`

	// also are the other commits that added the same text to the same file (see collapse).
	also []string
}

// parseReport reads a gitleaks JSON report. A report that cannot be read is an error, never "no leaks".
func parseReport(data []byte) ([]leak, error) {
	var leaks []leak
	if err := json.Unmarshal(data, &leaks); err != nil {
		return nil, fmt.Errorf("gitleaks 보고서를 읽지 못했어요: %w", err)
	}
	for _, l := range leaks {
		if l.RuleID == "" || l.File == "" {
			return nil, errors.New("gitleaks 보고서에 규칙이나 파일이 없는 항목이 있어요")
		}
	}
	return leaks, nil
}

// checkSentinel takes the planted findings out of the report and says whether they prove a complete scan:
// the marker must have been reported in the sentinel commit and — when gitleaks ran with its built-in rules —
// the planted token too. The returned error is nil when the scan is proven complete.
func checkSentinel(leaks []leak, s *sentinel, tip string, builtin bool) ([]leak, error) {
	rest := make([]leak, 0, len(leaks))
	sawMarker, sawToken := false, false
	for _, l := range leaks {
		if l.File != s.file.Path {
			rest = append(rest, l)
			continue
		}
		if l.Commit == tip {
			switch l.RuleID {
			case sentinelRule:
				sawMarker = true
			case builtinRule:
				sawToken = true
			}
		}
	}
	switch {
	case !sawMarker:
		return rest, errors.New("gitleaks 가 기록 맨 끝에 심어 둔 확인용 표식을 보고하지 않았어요. 기록을 끝까지 읽지 못했다는 뜻이라 결과를 통과로 볼 수 없어요")
	case builtin && !sawToken:
		return rest, errors.New("gitleaks 가 확인용으로 심어 둔 가짜 토큰을 찾지 못했어요. 기본 규칙이 적용되지 않았다는 뜻이라 결과를 통과로 볼 수 없어요")
	}
	return rest, nil
}

// findings turns leaks into findings. prefix is the examined directory relative to the top of the repository:
// leaks outside it are counted but not reported, and paths are made relative to it.
func findings(leaks []leak, prefix string) (out []core.Finding, outside int) {
	out = make([]core.Finding, 0, len(leaks))
	for _, l := range leaks {
		path := l.File
		if prefix != "" {
			rel, ok := strings.CutPrefix(path, prefix+"/")
			if !ok {
				outside++
				continue
			}
			path = rel
		}
		severity := core.SeverityCritical
		if strings.HasPrefix(l.RuleID, "generic-") {
			// Pattern-and-entropy rules without a known token format: still blocking, but a step below a
			// recognised credential.
			severity = core.SeverityHigh
		}
		// The commit, file, rule and line never change once committed: a stable identity for this exposure.
		anchor := l.Fingerprint
		if anchor == "" {
			anchor = fmt.Sprintf("%s:%s:%s:%d", l.Commit, l.File, l.RuleID, l.StartLine)
		}
		var evidence []string
		if len(l.Commit) >= 7 {
			evidence = append(evidence, "커밋 "+l.Commit[:7])
		}
		if day, _, ok := strings.Cut(l.Date, "T"); ok && day != "" {
			evidence = append(evidence, day)
		}
		for _, tag := range l.Tags {
			if encoding, ok := strings.CutPrefix(tag, "decoded:"); ok {
				evidence = append(evidence, "인코딩("+encoding+")을 풀어서 찾았어요")
			}
		}
		if n := len(l.also); n > 0 {
			shown := make([]string, 0, maxAlsoShown)
			for _, c := range l.also {
				if len(shown) < maxAlsoShown && len(c) >= 7 {
					shown = append(shown, c[:7])
				}
			}
			text := fmt.Sprintf("같은 내용이 다른 커밋 %d개에도 들어 있어요: %s", n, strings.Join(shown, ", "))
			if n > len(shown) {
				text += " …"
			}
			evidence = append(evidence, text)
		}
		out = append(out, core.Finding{
			Check:       checks.SecretHistory.ID,
			ID:          l.RuleID,
			Kind:        core.KindSecret,
			Severity:    severity,
			Title:       "Git 기록에 비밀 값이 있어요 (" + l.RuleID + ")",
			Description: l.Description,
			Location:    core.Location{Path: path, Line: l.StartLine, EndLine: l.EndLine},
			Evidence:    strings.Join(evidence, " · "),
			Remediation: "이 값을 지금 폐기하고 새로 발급하세요. 파일에서 지우거나 기록을 고쳐 써도 이미 내려받은 사본에는 남아 있어서, 폐기만이 안전해요. 그다음 Secret Manager 같은 비밀 저장소로 옮기세요.",
			Refs:        []string{"https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository"},
			CWE:         []string{"CWE-798"},
			Confidence:  confidenceOf(l.RuleID),
			Anchor:      anchor,
		})
	}
	return out, outside
}

const (
	// maxAlsoShown is how many of the other commits of a repeated leak are named.
	maxAlsoShown = 6
	// maxCollapseFileBytes bounds the files read back to recognise a repeated leak. A leak in a larger file is
	// reported once per commit.
	maxCollapseFileBytes = 8 << 20
	// maxCollapseLines bounds how many lines one leak may span to be compared.
	maxCollapseLines = 2000
)

// collapse reports text that the history added several times as one leak.
//
// The same line is added in the commit that wrote it, in every merge that carried it onto another branch (a merge
// is read as what it changed there), in a cherry-pick, in a revert of its removal. gitleaks reports each with a
// commit of its own. They are one leak: one commit stands for all of them and names the others.
//
// Two leaks are the same when the rule, the file, the position in the line and the text of the lines are equal.
// The text is read back from the snapshot; a leak whose text cannot be read stays on its own.
//
// The commit that stands for the others is chosen from what the commits themselves say, so that the choice —
// and with it the identity of the finding — stays the same when branches come and go: a commit that is not a
// merge before a merge, then the earlier one, then the smaller id.
func collapse(ctx context.Context, snap *gitx.Snapshot, leaks []leak) ([]leak, error) {
	at := make(map[gitx.FileAt][]int)
	var files []gitx.FileAt
	for i, l := range leaks {
		last := max(l.EndLine, l.StartLine)
		if l.StartLine < 1 || last-l.StartLine >= maxCollapseLines {
			continue
		}
		f := gitx.FileAt{Commit: l.Commit, Path: l.File}
		if _, seen := at[f]; !seen {
			files = append(files, f)
		}
		at[f] = append(at[f], i)
	}
	text := make(map[int][sha256.Size]byte)
	err := snap.EachFile(ctx, files, maxCollapseFileBytes, func(f gitx.FileAt, content []byte) {
		starts := lineStarts(content)
		for _, i := range at[f] {
			if span, ok := lineSpan(content, starts, leaks[i].StartLine, max(leaks[i].EndLine, leaks[i].StartLine)); ok {
				text[i] = sha256.Sum256(span)
			}
		}
	})
	if err != nil {
		return nil, err
	}
	commits := make([]string, 0, len(text))
	for i := range text {
		commits = append(commits, leaks[i].Commit)
	}
	info, err := snap.CommitInfos(ctx, commits)
	if err != nil {
		return nil, err
	}
	return merge(leaks, text, info), nil
}

// merge keeps, of the leaks that are the same, those of one commit (see collapse for which). text holds a digest
// of the lines of each leak that could be read; it never leaves this process.
func merge(leaks []leak, text map[int][sha256.Size]byte, info map[string]gitx.CommitInfo) []leak {
	type key struct {
		rule, file string
		start, end int
		text       [sha256.Size]byte
	}
	groups := make(map[key][]int)
	var order []key
	out := make([]leak, 0, len(leaks))
	for i, l := range leaks {
		digest, ok := text[i]
		if !ok {
			out = append(out, l)
			continue
		}
		k := key{l.RuleID, l.File, l.StartColumn, l.EndColumn, digest}
		if _, seen := groups[k]; !seen {
			order = append(order, k)
		}
		groups[k] = append(groups[k], i)
	}
	for _, k := range order {
		members := groups[k]
		sort.SliceStable(members, func(a, b int) bool {
			return before(leaks[members[a]].Commit, leaks[members[b]].Commit, info)
		})
		first := leaks[members[0]].Commit
		var also []string
		seen := map[string]bool{first: true}
		for _, i := range members {
			if c := leaks[i].Commit; !seen[c] {
				seen[c] = true
				also = append(also, c)
			}
		}
		// That commit may hold the text more than once (two lines that read the same): each is kept.
		for _, i := range members {
			if l := leaks[i]; l.Commit == first {
				l.also = also
				out = append(out, l)
			}
		}
	}
	return out
}

// before orders the commits of one leak: the first one stands for the rest.
func before(a, b string, info map[string]gitx.CommitInfo) bool {
	ia, ib := info[a], info[b]
	if am, bm := ia.Parents > 1, ib.Parents > 1; am != bm {
		return !am
	}
	if ia.Time != ib.Time {
		return ia.Time < ib.Time
	}
	return a < b
}

// lineStarts returns the offset at which each line of content begins.
func lineStarts(content []byte) []int {
	starts := []int{0}
	for i, b := range content {
		if b == '\n' && i+1 < len(content) {
			starts = append(starts, i+1)
		}
	}
	return starts
}

// lineSpan returns lines first to last (counted from 1) with every kind of line ending written the same way, so
// that a file whose line endings were converted still compares equal.
func lineSpan(content []byte, starts []int, first, last int) ([]byte, bool) {
	if first < 1 || last < first || last > len(starts) {
		return nil, false
	}
	end := len(content)
	if last < len(starts) {
		end = starts[last]
	}
	span := bytes.ReplaceAll(content[starts[first-1]:end], []byte("\r\n"), []byte("\n"))
	return bytes.TrimRight(span, "\r\n"), true
}

func confidenceOf(rule string) string {
	if strings.HasPrefix(rule, "generic-") {
		return "medium"
	}
	return "high"
}
