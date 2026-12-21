package gcp

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/seraphicness/secgate/internal/core"
)

// inventory gathers the assets of every input and remembers everything that was not examined.
type inventory struct {
	s *settings
	// assets in scope and owned, keyed by type and name.
	assets map[string]*asset
	// typesSeen counts the asset types that came with resource content, in or out of scope: a type that came
	// for some other project was exported, so its absence in scope means there is none there.
	typesSeen map[string]int
	// policies counts records that carried an IAM policy, in or out of scope.
	policies int
	records  int
	stopped  bool // the bound on assets was reached

	badLines    map[string][]string // input label → "줄 N: reason"
	tooLong     map[string][]int
	unknown     map[string]map[string]bool // input label → field paths
	unexamined  map[string]int             // content part → records
	noContent   map[string]int             // input label → records
	duplicates  []string
	noAncestors []string
	empty       []string
	truncated   []string // why reading stopped early

	outOfScope    int
	excluded      []string
	excludedCount int
	notOwnedUsed  map[string]bool
	// containers are projects, folders and organizations by name, in scope or not: their IAM policies carry the
	// audit configuration that applies to the projects below them.
	containers map[string]*asset
}

func newInventory(s *settings) *inventory {
	return &inventory{
		s: s, assets: map[string]*asset{}, typesSeen: map[string]int{},
		badLines: map[string][]string{}, tooLong: map[string][]int{}, unknown: map[string]map[string]bool{},
		unexamined: map[string]int{}, noContent: map[string]int{}, notOwnedUsed: map[string]bool{},
		containers: map[string]*asset{},
	}
}

// complete reports whether every record of every input was read.
func (inv *inventory) complete() bool {
	return len(inv.truncated) == 0 && len(inv.badLines) == 0 && len(inv.tooLong) == 0 && len(inv.empty) == 0
}

func key(typ, name string) string { return typ + " " + name }

// errStop ends the reading of all inputs: a global bound was reached.
var errStop = errors.New("stop")

// add takes one parsed record.
func (inv *inventory) add(a *asset, p parsed, label string) error {
	if inv.records >= maxAssets {
		if !inv.stopped {
			inv.stopped = true
			inv.truncated = append(inv.truncated, fmt.Sprintf("자산이 %d개를 넘어서 그 뒤는 읽지 않았어요", maxAssets))
		}
		return errStop
	}
	inv.records++
	if len(p.Unknown) > 0 {
		if inv.unknown[label] == nil {
			inv.unknown[label] = map[string]bool{}
		}
		for _, u := range p.Unknown {
			if len(inv.unknown[label]) < 200 {
				inv.unknown[label][u] = true
			}
		}
	}
	for _, part := range p.Unexamined {
		inv.unexamined[part]++
	}
	if a.Data == nil && a.Policy == nil {
		if len(p.Unexamined) == 0 {
			inv.noContent[label]++
		}
		return nil
	}
	if a.Data != nil {
		inv.typesSeen[a.Type]++
	}
	if a.Policy != nil {
		inv.policies++
	}
	anc := a.Ancestors
	// A project, folder or organization is its own scope.
	if self, ok := strings.CutPrefix(a.Name, "//cloudresourcemanager.googleapis.com/"); ok && ancestorRe.MatchString(self) {
		anc = append([]string{self}, anc...)
	}
	if strings.HasPrefix(a.Name, rmPrefix) && (a.Type == typeProject || a.Type == typeFolder || a.Type == typeOrganization) {
		if c := inv.containers[a.Name]; c == nil {
			cp := *a
			cp.Ancestors = anc
			inv.containers[a.Name] = &cp
		} else {
			if c.Policy == nil {
				c.Policy = a.Policy
			}
			if c.Data == nil {
				c.Data = a.Data
			}
		}
	}
	if len(anc) == 0 {
		if len(inv.noAncestors) < 1000 {
			inv.noAncestors = append(inv.noAncestors, a.Name)
		}
		return nil
	}
	if !inv.inScope(anc) {
		inv.outOfScope++
		return nil
	}
	if p, ok := patternMatch(inv.s.NotOwned, a.Name); ok {
		inv.notOwnedUsed[p] = true
		inv.excludedCount++
		if len(inv.excluded) < 1000 {
			inv.excluded = append(inv.excluded, a.Name)
		}
		return nil
	}
	a.Ancestors = anc
	k := key(a.Type, a.Name)
	prev, seen := inv.assets[k]
	if !seen {
		inv.assets[k] = a
		return nil
	}
	if (prev.Data != nil && a.Data != nil) || (prev.Policy != nil && a.Policy != nil) {
		inv.duplicates = append(inv.duplicates, a.Name)
		return nil
	}
	if a.Data != nil {
		prev.Data = a.Data
	}
	if a.Policy != nil {
		prev.Policy = a.Policy
	}
	return nil
}

func (inv *inventory) inScope(anc []string) bool {
	for _, x := range anc {
		for _, list := range [][]string{inv.s.Scope.Projects, inv.s.Scope.Folders, inv.s.Scope.Organizations} {
			for _, want := range list {
				if x == want {
					return true
				}
			}
		}
	}
	return false
}

// readInput reads one configured input. Problems of single records are remembered; an error means the input
// could not be read at all.
func (inv *inventory) readInput(r io.Reader, format, label string) error {
	switch format {
	case formatExport:
		return inv.readExport(r, label)
	case formatIAMSearch:
		return inv.readSearch(r, label)
	}
	return fmt.Errorf("모르는 형식 %q", format)
}

func (inv *inventory) bad(label string, line int, err error) {
	if len(inv.badLines[label]) < 1000 {
		inv.badLines[label] = append(inv.badLines[label], fmt.Sprintf("줄 %d: %s", line, shown(err.Error(), 160)))
	}
}

// readExport reads newline-delimited JSON, one Asset per line.
func (inv *inventory) readExport(r io.Reader, label string) error {
	lr := newLineReader(r, maxFileBytes)
	n := 0
	for {
		line, _, err := lr.next()
		switch {
		case errors.Is(err, io.EOF):
			if n == 0 {
				inv.empty = append(inv.empty, label)
			}
			return nil
		case errors.Is(err, errLineTooLong):
			inv.tooLong[label] = append(inv.tooLong[label], lr.line)
			n++
			continue
		case errors.Is(err, errFileTooBig):
			inv.truncated = append(inv.truncated, fmt.Sprintf("%s 가 %d바이트를 넘어서 그 뒤는 읽지 않았어요", label, int64(maxFileBytes)))
			return nil
		case err != nil:
			return err
		}
		if len(strings.TrimSpace(string(line))) == 0 {
			inv.bad(label, lr.line, errEmptyValue)
			continue
		}
		n++
		v, err := parseStrict(line)
		if err != nil {
			inv.bad(label, lr.line, err)
			continue
		}
		a, p, err := parseAsset(v, fmt.Sprintf("%s 줄 %d", label, lr.line))
		if err != nil {
			inv.bad(label, lr.line, err)
			continue
		}
		if err := inv.add(a, p, label); err != nil {
			return err
		}
	}
}

// readSearch reads the JSON array `gcloud asset search-all-iam-policies --format=json` prints. Each element is
// bounded and validated on its own.
func (inv *inventory) readSearch(r io.Reader, label string) error {
	limited := &countingReader{r: bufio.NewReader(io.LimitReader(r, maxFileBytes+1))}
	dec := json.NewDecoder(limited)
	tok, err := dec.Token()
	if errors.Is(err, io.EOF) {
		inv.empty = append(inv.empty, label)
		return nil
	}
	if err != nil || tok != json.Delim('[') {
		inv.bad(label, 1, errors.New("JSON 배열로 시작하지 않아요"))
		return nil
	}
	n := 0
	for dec.More() {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			if limited.n > maxFileBytes {
				inv.truncated = append(inv.truncated, fmt.Sprintf("%s 가 %d바이트를 넘어서 그 뒤는 읽지 않았어요", label, int64(maxFileBytes)))
				return nil
			}
			inv.bad(label, n+1, fmt.Errorf("%d번째 원소: %w", n+1, err))
			return nil
		}
		n++
		if len(raw) > maxSearchElementBytes {
			inv.tooLong[label] = append(inv.tooLong[label], n)
			continue
		}
		v, err := parseStrict(raw)
		if err != nil {
			inv.bad(label, n, fmt.Errorf("%d번째 원소: %w", n, err))
			continue
		}
		a, p, err := parseSearchResult(v, fmt.Sprintf("%s %d번째 원소", label, n))
		if err != nil {
			inv.bad(label, n, fmt.Errorf("%d번째 원소: %w", n, err))
			continue
		}
		if err := inv.add(a, p, label); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil {
		inv.bad(label, n+1, errors.New("배열이 닫히지 않았어요 (파일이 잘렸을 수 있어요)"))
		return nil
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		inv.bad(label, n+1, errTrailing)
	}
	if n == 0 {
		inv.empty = append(inv.empty, label)
	}
	return nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// openInput opens a configured inventory file. A relative path is taken inside the policy folder and may not
// leave it; an absolute path (from the configuration, typically through an environment variable) is taken as
// it is. Either way only a regular file is read, never a link or a folder.
func openInput(policyDir, p string) (*os.File, error) {
	if filepath.IsAbs(p) || filepath.VolumeName(p) != "" {
		info, err := os.Lstat(p)
		if err != nil {
			return nil, pathless(err)
		}
		if !info.Mode().IsRegular() {
			return nil, errors.New("일반 파일이 아니에요 (링크나 폴더는 읽지 않아요)")
		}
		f, err := os.Open(p)
		return f, pathless(err)
	}
	clean := path.Clean(strings.ReplaceAll(p, `\`, "/"))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || path.IsAbs(clean) {
		return nil, errors.New("정책 폴더 밖을 가리키는 상대 경로예요")
	}
	if policyDir == "" {
		return nil, errors.New("정책 폴더가 정해지지 않았어요")
	}
	root, err := os.OpenRoot(policyDir)
	if err != nil {
		return nil, pathless(err)
	}
	defer root.Close()
	name := filepath.FromSlash(clean)
	info, err := root.Lstat(name)
	if err != nil {
		return nil, pathless(err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("일반 파일이 아니에요 (링크나 폴더는 읽지 않아요)")
	}
	f, err := root.Open(name)
	return f, pathless(err)
}

// pathless drops the path of this machine from a file-system error: what is returned ends up in a result.
func pathless(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// gaps turns what was not examined about the input into findings, filed under cloud.inventory.
func (inv *inventory) gaps() []core.Finding {
	var out []core.Finding
	labels := func(m map[string][]string) []string {
		ks := make([]string, 0, len(m))
		for k := range m {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		return ks
	}
	for _, l := range labels(inv.badLines) {
		lines := inv.badLines[l]
		out = append(out, gap(CheckInventory.ID, gapLine, core.SeverityHigh, l, "",
			fmt.Sprintf("자산 목록의 %d개 기록을 읽지 못했어요: %s", len(lines), shown(l, 120)),
			"이 기록들은 JSON 이 깨졌거나 문서에 적힌 자산 모양과 달라서 검사하지 못했어요. 어떤 자산인지 알 수 없으니 그 자산의 설정은 확인되지 않은 거예요. "+listed(lines),
			exportAgain))
	}
	tl := make([]string, 0, len(inv.tooLong))
	for l := range inv.tooLong {
		tl = append(tl, l)
	}
	sort.Strings(tl)
	for _, l := range tl {
		nums := make([]string, 0, len(inv.tooLong[l]))
		for _, n := range inv.tooLong[l] {
			nums = append(nums, fmt.Sprint(n))
		}
		out = append(out, gap(CheckInventory.ID, gapLine, core.SeverityHigh, l, "too-long",
			fmt.Sprintf("자산 목록에 한도(%d바이트)보다 긴 기록이 %d개 있어요: %s", maxLineBytes, len(nums), shown(l, 120)),
			"너무 긴 기록은 읽지 않고 건너뛰었어요. 그 자산의 설정은 확인되지 않은 거예요. 위치: "+strings.Join(nums[:min(len(nums), maxListed)], ", "),
			"자산 유형을 나눠서 내보내 주세요 (--asset-types)."))
	}
	for _, why := range inv.truncated {
		out = append(out, gap(CheckInventory.ID, gapTruncated, core.SeverityHigh, "inventory", why,
			"자산 목록을 끝까지 읽지 못했어요", why+" 읽지 못한 부분의 자산은 검사되지 않았어요.",
			"프로젝트나 자산 유형별로 나눠 내보내 주세요."))
	}
	for _, l := range inv.empty {
		out = append(out, gap(CheckInventory.ID, gapEmpty, core.SeverityHigh, l, "",
			"자산 목록 파일이 비어 있어요: "+shown(l, 120),
			"기록이 하나도 없는 파일은 \"자산이 없다\"는 증거가 아니에요. 내보내기가 실패했거나 다른 파일을 가리키고 있을 수 있어요.",
			exportAgain))
	}
	ul := make([]string, 0, len(inv.unknown))
	for l := range inv.unknown {
		ul = append(ul, l)
	}
	sort.Strings(ul)
	for _, l := range ul {
		var fields []string
		sev := core.SeverityMedium
		for f := range inv.unknown[l] {
			fields = append(fields, f)
			if strings.HasPrefix(f, "iamPolicy.") || strings.HasPrefix(f, "policy.") {
				sev = core.SeverityHigh
			}
		}
		out = append(out, gap(CheckInventory.ID, gapUnknownField, sev, l, "",
			"자산 목록에 이 제공자가 모르는 필드가 있어요: "+shown(l, 120),
			"문서에 적힌 자산 모양에 없는 필드는 읽지 않았어요. 권한 정책 안의 필드라면 그 안의 권한 부여가 검사되지 않았을 수 있어요. 필드: "+listed(fields),
			"secgate 를 새 버전으로 올리거나, 내보낸 파일을 손대지 않았는지 확인해 주세요."))
	}
	nl := make([]string, 0, len(inv.noContent))
	for l := range inv.noContent {
		nl = append(nl, l)
	}
	sort.Strings(nl)
	for _, l := range nl {
		out = append(out, gap(CheckInventory.ID, gapNoContent, core.SeverityMedium, l, "",
			fmt.Sprintf("자산 목록에 이름만 있고 설정 내용이 없는 기록이 %d개 있어요: %s", inv.noContent[l], shown(l, 120)),
			"--content-type 없이 내보내면 자산의 이름만 담겨요. 이름만으로는 아무 설정도 검사할 수 없어요.",
			exportAgain))
	}
	if len(inv.duplicates) > 0 {
		out = append(out, gap(CheckInventory.ID, gapDuplicate, core.SeverityMedium, "inventory", "",
			fmt.Sprintf("같은 자산이 같은 내용으로 두 번 나와요 (%d개)", len(inv.duplicates)),
			"같은 자산의 같은 내용이 여러 번 있으면 어느 것이 실제 상태인지 알 수 없어서 처음 것만 검사했어요. 여러 시점의 내보내기를 섞은 것일 수 있어요. "+listed(inv.duplicates),
			"한 시점에 내보낸 파일만 넘겨 주세요."))
	}
	if len(inv.noAncestors) > 0 {
		out = append(out, gap(CheckInventory.ID, gapNoAncestors, core.SeverityHigh, "inventory", "",
			fmt.Sprintf("어느 프로젝트의 것인지 알 수 없는 자산이 %d개 있어요", len(inv.noAncestors)),
			"ancestors 가 없는 자산은 검사 범위 안인지 밖인지 정할 수 없어서 검사하지 않았어요. "+listed(inv.noAncestors),
			exportAgain))
	}
	var parts []string
	for part, n := range inv.unexamined {
		parts = append(parts, fmt.Sprintf("%s(%d)", part, n))
	}
	var types []string
	for t, n := range inv.typesSeen {
		if _, ruled := neededTypes[t]; !ruled {
			types = append(types, fmt.Sprintf("%s(%d)", t, n))
		}
	}
	if len(parts) > 0 || len(types) > 0 {
		out = append(out, gap(CheckInventory.ID, gapUnexamined, core.SeverityInfo, "inventory", "",
			"자산 목록 가운데 규칙이 없어 검사하지 않은 부분이 있어요",
			"이 제공자에 규칙이 없는 내용은 읽기만 하고 판단하지 않았어요 (권한 정책의 공개 여부는 모든 유형에서 봐요). 내용: "+listed(parts)+" / 자산 유형: "+listed(types),
			"필요하면 Security Command Center 같은 다른 검사로 보완해 주세요."))
	}
	return out
}
