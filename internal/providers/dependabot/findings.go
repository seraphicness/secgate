package dependabot

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/seraphicness/secgate/internal/core"
)

// The findings of this provider. The ids name the rule, never the place.
const (
	// ruleNoConfig: the tree has manifests and no Dependabot configuration.
	ruleNoConfig = "no-config"
	// ruleUncovered: a folder with manifests that no entry of the configuration names.
	ruleUncovered = "uncovered-manifest"
	// ruleInvalid: the configuration is not what the documented format says it has to be.
	ruleInvalid = "config-invalid"
	// ruleLimit, ruleIgnore, ruleAllow: an entry that is there and makes no pull requests for version updates.
	ruleLimit  = "updates-disabled.pull-request-limit"
	ruleIgnore = "updates-disabled.ignore"
	ruleAllow  = "updates-disabled.allow"

	// gapUnread: a configuration file that was not evaluated at all.
	gapUnread = "gap.config-unread"
	// gapAmbiguous: something in the configuration of which the documentation does not say whether GitHub
	// accepts it.
	gapAmbiguous = "gap.config-ambiguous"
	// gapEcosystem: a package-ecosystem value the catalogue does not have.
	gapEcosystem = "gap.ecosystem-unknown"
	// gapTarget, gapPattern, gapExclude, gapReach: a manifest of which it could not be decided whether an
	// entry covers it, and why.
	gapTarget  = "gap.target-branch"
	gapPattern = "gap.directory-pattern"
	gapExclude = "gap.exclude-paths"
	gapReach   = "gap.indirect-coverage"
	// gapUpdates: an ignore or allow rule of which it could not be decided whether it switches updates off.
	gapUpdates = "gap.updates-undecided"
	// gapUnmapped: a lock file that no entry can be matched with by its name.
	gapUnmapped = "gap.manifest-unmapped"
	// gapLimit: more manifests than are examined.
	gapLimit = "gap.manifest-limit"
	// gapRegistries: the configuration relies on private registries, which the tree says nothing about.
	gapRegistries = "gap.registries"
	// gapRenovate: the tree configures Renovate, which secgate does not examine.
	gapRenovate = "gap.renovate"
)

// severities rates every finding. A gap is rated like the worst it can stand for: one that leaves open whether
// GitHub applies the file at all like an invalid file, one that leaves open whether a manifest is covered like
// an uncovered manifest. The two low ones state a limit of the examination and no suspicion.
var severities = map[string]core.Severity{
	ruleInvalid:  core.SeverityHigh,
	gapUnread:    core.SeverityHigh,
	gapAmbiguous: core.SeverityHigh,
	gapEcosystem: core.SeverityHigh,

	ruleNoConfig:  core.SeverityMedium,
	ruleUncovered: core.SeverityMedium,
	ruleLimit:     core.SeverityMedium,
	ruleIgnore:    core.SeverityMedium,
	ruleAllow:     core.SeverityMedium,
	gapTarget:     core.SeverityMedium,
	gapPattern:    core.SeverityMedium,
	gapExclude:    core.SeverityMedium,
	gapReach:      core.SeverityMedium,
	gapUpdates:    core.SeverityMedium,
	gapUnmapped:   core.SeverityMedium,
	gapLimit:      core.SeverityMedium,

	gapRegistries: core.SeverityLow,
	gapRenovate:   core.SeverityLow,
}

// Bounds on what a finding repeats of the tree.
const (
	// maxShown bounds one value taken from the tree.
	maxShown = 80
	// maxNamedFiles bounds how many files one finding names.
	maxNamedFiles = 4
	// maxListed bounds how many findings of one rule are listed one by one.
	maxListed = 200
)

const (
	docOptions    = "https://docs.github.com/en/code-security/dependabot/working-with-dependabot/dependabot-options-reference"
	docEcosystems = "https://docs.github.com/en/code-security/dependabot/ecosystems-supported-by-dependabot/supported-ecosystems-and-repositories"
)

// finding builds a finding of this provider.
func finding(id string, where core.Location, anchor, title, description, remediation string) core.Finding {
	kind := core.KindConfig
	if strings.HasPrefix(id, "gap.") {
		kind = core.KindGap
	}
	return core.Finding{
		Check:       Updates.ID,
		ID:          id,
		Kind:        kind,
		Severity:    severities[id],
		Title:       title,
		Location:    where,
		Description: description,
		Remediation: remediation,
		Anchor:      anchored(anchor),
		Refs:        []string{docOptions},
		Confidence:  "high",
	}
}

// shown prepares text taken from the tree — a path, a key, a value — for a finding: one line, no control
// characters and none of the characters that change the direction or the look of a line, no backquote (which
// would end the code span the text is put in), and a bounded length.
func shown(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == maxShown-1 {
			b.WriteRune('…')
			break
		}
		switch {
		case r == unicode.ReplacementChar, unicode.IsControl(r), unicode.Is(unicode.Cf, r), unicode.Is(unicode.Zl, r), unicode.Is(unicode.Zp, r):
			r = '?'
		case r == '`':
			r = '\''
		case unicode.IsSpace(r):
			r = ' '
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// anchored prepares the text that tells one finding of a rule from another. It may hold values from the tree
// (an ecosystem as written, a key): one that is long, or holds anything but printing characters, is replaced
// by its hash, so that two different values still give two different anchors.
func anchored(raw string) string {
	plain := len(raw) <= 160
	for _, r := range raw {
		if r == unicode.ReplacementChar || !unicode.IsPrint(r) {
			plain = false
		}
	}
	if plain {
		return raw
	}
	sum := sha256.Sum256([]byte(raw))
	return "sha256:" + hex.EncodeToString(sum[:16])
}

// quoted shows a value in quotation marks.
func quoted(s string) string {
	if s == "" {
		return "(빈 값)"
	}
	return `"` + shown(s) + `"`
}

func sortedKeys[V any](set map[string]V) []string {
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// code writes values as code spans, joined by a word.
func code(values []string, joiner string) string {
	spans := make([]string, len(values))
	for i, v := range values {
		spans[i] = "`" + shown(v) + "`"
	}
	return strings.Join(spans, joiner)
}

// firstFew is the start of a list that a finding names in full.
func firstFew(list []string) []string {
	if len(list) > maxNamedFiles {
		return list[:maxNamedFiles]
	}
	return list
}

// listed names the first few values of a list and counts the rest.
func listed(values []string) string {
	out := code(firstFew(values), ", ")
	if more := len(values) - maxNamedFiles; more > 0 {
		out += fmt.Sprintf(" 외 %d개", more)
	}
	return out
}

// entryExample is the entry that would cover a group, in words.
func entryExample(g group) string {
	return fmt.Sprintf("`package-ecosystem: \"%s\"` 와 `directory: \"%s\"`", shown(g.ecosystems[0]), shown(g.dirs[0]))
}

func ecosystemWords(values []string) string {
	if len(values) == 1 {
		return code(values, "")
	}
	return code(values, " 또는 ") + " (프로젝트가 쓰는 쪽 하나면 돼요)"
}

// entryWords names an entry for a description.
func entryWords(cfg *config, e *entry) string {
	return fmt.Sprintf("%s 의 %d번째 `updates` 항목(%d번째 줄, 생태계 %s, 폴더 %s)", shown(cfg.file), e.index+1, e.line, code([]string{e.ecosystem}, ""), listed(rawDirs(e)))
}

// entryTitle names an entry for a title.
func entryTitle(e *entry) string {
	dirs := rawDirs(e)
	if len(dirs) > 2 {
		dirs = append(dirs[:2:2], "…")
	}
	return shown(e.ecosystem) + ", " + shown(strings.Join(dirs, " "))
}

func rawDirs(e *entry) []string {
	dirs := make([]string, 0, len(e.dirs))
	for _, spec := range e.dirs {
		dirs = append(dirs, spec.raw)
	}
	return dirs
}

// entryAnchor identifies an entry in a way that survives reordering the file.
func entryAnchor(e *entry) string {
	return e.ecosystem + "|" + strings.Join(rawDirs(e), ",") + "|" + e.targetBranch
}

func entryWhere(cfg *config, e *entry, line int) core.Location {
	return core.Location{Path: cfg.file, Line: line, Resource: "updates[" + strconv.Itoa(e.index) + "]"}
}

const (
	// settingsNote: what no file of the tree can tell.
	settingsNote = "보안 업데이트(알려진 취약점을 고치는 PR)는 이 파일이 아니라 저장소 설정에서 켜는 기능이고, 켜져 있는지는 저장소의 파일만으로는 알 수 없어요."
	// byName: how a manifest was recognised.
	byName = "secgate 는 매니페스트를 파일 이름으로 알아봐요. 의존성이 적혀 있지 않은 파일이라면 secgate.yml 의 exclude 에 넣어 주세요."
	// accept: how to keep a finding that describes what is meant.
	accept = "의도한 설정이라면 secgate.yml 의 policy.ignore 에 사유와 만료일을 적어 예외로 등록해 주세요."
)

// noConfig: manifests, and no configuration file.
func noConfig(manifests []manifest, renovate []string) core.Finding {
	counts := make(map[string]int)
	for _, m := range manifests {
		for _, c := range m.claims {
			counts[c.eco.value]++
		}
	}
	description := fmt.Sprintf("이 저장소에는 Dependabot 이 갱신할 수 있는 매니페스트가 %d개 있는데(읽는 생태계: %s) `.github/dependabot.yml` 도 `.github/dependabot.yaml` 도 없어요. 이 파일이 없으면 Dependabot 은 버전 업데이트 PR을 만들지 않아요. %s",
		len(manifests), strings.Join(sortedKeys(counts), ", "), settingsNote)
	if len(renovate) > 0 {
		description += " 이 저장소에는 Renovate 설정(" + code(renovate[:1], "") + ")이 있어요. 의존성 갱신을 Renovate 가 맡고 있을 수 있지만, secgate 는 아직 Renovate 설정을 검사하지 않아서 그 설정이 매니페스트를 모두 덮는지는 확인하지 못했어요."
	}
	// The proposal: the first manifest, and of the ecosystems that read it the commoner one.
	first := manifests[0]
	proposed := first.claims[0]
	for _, c := range first.claims {
		if !c.eco.second {
			proposed = c
			break
		}
	}
	return finding(ruleNoConfig, core.Location{Path: configNames[0]}, "",
		"Dependabot 버전 업데이트 설정이 없어요 (.github/dependabot.yml)", description,
		fmt.Sprintf("`.github/dependabot.yml` 을 만들고 `version: 2` 와 `updates` 목록을 적어 주세요. 매니페스트가 있는 폴더마다 항목이 필요해요 — 예를 들어 %s 에는 `package-ecosystem: \"%s\"`, `directory: \"%s\"`, `schedule.interval` 이 있는 항목이에요.",
			code([]string{first.rel}, ""), shown(proposed.eco.value), shown(proposed.dirs[0])))
}

// groupFinding is the finding for a group of manifests that is not covered.
func groupFinding(cfg *config, g group) core.Finding {
	where := core.Location{Path: g.files[0]}
	anchor := strings.Join(g.ecosystems, ",") + "|" + g.dir
	what := fmt.Sprintf("%s 폴더의 %s 은(는) Dependabot 의 %s 생태계가 읽는 매니페스트예요.", code([]string{g.dir}, ""), listed(g.files), ecosystemWords(g.ecosystems))
	// direct says what the entries have to do with the folder itself.
	direct := "`updates` 에 이 폴더를 가리키는 이 생태계 항목은 없어요."
	if g.state.left {
		direct = entryWords(cfg, g.state.by) + "이 이 폴더를 가리키지만, 그 항목의 `exclude-paths`(" + listed(g.state.by.excludePaths) + ")가 이 파일을 대상에서 빼요."
	}
	switch g.state.why {
	case whyTarget:
		return finding(gapTarget, where, anchor,
			"다른 브랜치만 대상으로 하는 항목이 가리키는 매니페스트예요: "+shown(g.files[0]),
			what+" 이 폴더를 가리키는 것은 "+entryWords(cfg, g.state.by)+"인데, 그 항목에는 `target-branch: "+shown(g.state.by.targetBranch)+"` 가 있어요. 문서에 따르면 `target-branch` 를 쓰면 그 브랜치의 매니페스트만 버전 업데이트 대상이 되고, 그 항목의 옵션은 보안 업데이트에 적용되지 않아요 (보안 업데이트는 늘 기본 브랜치를 써요). secgate 는 지금 검사하는 파일들이 어느 브랜치의 것인지 알 수 없어서, 이 매니페스트가 갱신되는지 판단하지 못했어요.",
			"기본 브랜치의 매니페스트도 갱신하려면 같은 생태계·폴더로 `target-branch` 가 없는 항목을 하나 더 추가해 주세요. "+accept)
	case whyPattern:
		return finding(gapPattern, where, anchor,
			"항목이 적은 폴더가 이 매니페스트의 폴더에 맞는지 판단하지 못했어요: "+shown(g.files[0]),
			what+" "+entryWords(cfg, g.state.by)+"이 이 폴더를 가리킬 수도 있고 아닐 수도 있어요. 문서가 설명하는 `directories` 패턴은 `*` 와 `**` 뿐이에요. 그 밖의 문법(대괄호·중괄호·역슬래시·`..`), 와일드카드가 폴더 자신(`.`)에 맞는 경우, GitHub Actions 워크플로 폴더를 `/` 가 아닌 표기로 가리킨 경우는 문서에 없어서 secgate 가 덮인다고도 안 덮인다고도 하지 않아요.",
			"이 폴더를 패턴 없이 그대로 적어 주세요 (예: `\""+shown(g.dirs[0])+"\"`). 그러면 덮이는지가 분명해져요.")
	case whyExclude:
		return finding(gapExclude, where, anchor,
			"`exclude-paths` 가 이 매니페스트를 빼는지 판단하지 못했어요: "+shown(g.files[0]),
			what+" "+entryWords(cfg, g.state.by)+"이 이 폴더를 가리키지만, 그 항목의 `exclude-paths`("+listed(g.state.by.excludePaths)+")가 이 파일을 빼는지는 읽는 방법에 따라 달라요. 문서는 패턴이 `directory` 기준이고 `*` 는 경로 한 단계에만 맞는다고 하는데, 공개된 dependabot-core 소스(v0.409.0, common/lib/dependabot/file_filtering.rb)는 `*` 가 `/` 를 넘는 방식으로도 비교하고 저장소 맨 위 기준 경로와도 비교해요. 두 읽는 법의 결과가 다르거나 secgate 가 평가하지 않는 문법(대괄호·중괄호·역슬래시)이 있어서 판단하지 못했어요.",
			"이 매니페스트를 갱신 대상에 두려면 `exclude-paths` 의 패턴을 이 파일에 걸리지 않게 좁혀 주세요. 일부러 뺀 것이라면 이 파일의 경로를 패턴 없이 그대로 적으면 분명해져요.")
	case whyReach:
		other := "다만 이 생태계의 항목이 다른 폴더를 가리키고 있고"
		if g.state.left {
			other = "다만 이 생태계에는 다른 항목도 있고"
		}
		return finding(gapReach, where, anchor,
			"이 매니페스트가 다른 매니페스트를 거쳐 갱신되는지 판단하지 못했어요: "+shown(g.files[0]),
			what+" "+direct+" "+other+", 이 생태계의 Dependabot 은 항목이 가리킨 폴더의 매니페스트가 참조하는 다른 폴더의 매니페스트("+g.reach+")도 함께 읽어요. secgate 는 그런 참조를 따라가지 않아서, 이 매니페스트가 그렇게 함께 갱신되는지 판단하지 못했어요. "+byName,
			"이미 덮인 매니페스트에 딸린 것(워크스페이스 구성원·하위 모듈)이라면 "+accept+" 독립된 프로젝트라면 `updates` 에 "+entryExample(g)+" 인 항목을 추가해 주세요.")
	}
	return finding(ruleUncovered, where, anchor,
		"Dependabot 설정이 덮지 않는 매니페스트예요: "+shown(g.files[0]),
		what+" "+direct+" 그래서 여기 적힌 의존성에는 버전 업데이트 PR이 만들어지지 않아요. "+settingsNote+" "+byName,
		"`updates` 에 "+entryExample(g)+" 인 항목을 추가해 주세요 (같은 생태계 항목이 이미 있으면 그 항목의 `directories` 목록에 이 폴더를 더해도 돼요). 갱신하지 않기로 한 파일이라면 "+accept)
}

// problemFinding is the finding for a problem of the configuration file itself.
func problemFinding(file string, p problem) core.Finding {
	where := core.Location{Path: file, Line: p.line, Resource: p.where}
	if p.more > 0 {
		return finding(p.rule, where, "overflow",
			fmt.Sprintf("Dependabot 설정에 같은 종류의 문제(%s)가 %d개 더 있어요", p.rule, p.more),
			fmt.Sprintf("이 파일의 문제가 너무 많아 처음 %d개만 하나씩 적었어요. 적지 않은 것 가운데 이 종류(%s)가 %d개 더 있어요.", maxProblems, p.rule, p.more),
			"앞에 적힌 문제를 고친 뒤 다시 검사하면 나머지가 보여요.")
	}
	anchor := p.where + "|" + p.key
	at := ""
	if p.where != "" {
		at = " (" + shown(p.where) + ")"
	}
	switch p.rule {
	case gapUnread:
		return finding(gapUnread, where, anchor,
			"Dependabot 설정 파일을 판단하지 못했어요: "+shown(file),
			p.what+" 그래서 secgate 는 이 설정이 매니페스트를 덮는지 검사하지 못했어요.",
			"파일을 문서에 나온 모양의 평범한 YAML 로 고쳐 주세요: UTF-8, 문서 하나, 키는 한 번씩, `.github/dependabot.yml` 한 곳에만.")
	case gapAmbiguous:
		return finding(gapAmbiguous, where, anchor,
			"Dependabot 설정에 GitHub 가 받아들이는지 확인할 수 없는 부분이 있어요"+at,
			p.what,
			"문서에 나온 형식만 쓰도록 고치면 판단할 수 있어요. GitHub 에서 이 설정이 실제로 동작하는 것을 확인했다면(저장소의 Insights → Dependency graph → Dependabot) "+accept)
	case gapEcosystem:
		known := make([]string, len(ecosystems))
		for i := range ecosystems {
			known[i] = ecosystems[i].value
		}
		f := finding(gapEcosystem, where, anchor,
			"secgate 가 모르는 package-ecosystem 값이에요"+at,
			"`package-ecosystem` 의 값 "+quoted(p.key)+" 은 secgate 가 가진 목록(GitHub 문서의 표, 2026-12-21 기준 "+strconv.Itoa(len(ecosystems))+"개)에 없어요. 그 뒤에 추가된 생태계일 수도 있고 오타일 수도 있어요 — 오타라면 GitHub 가 이 설정 파일을 받아들이지 않을 수 있어요. secgate 는 이 항목이 어떤 매니페스트를 덮는지 판단하지 못했고, 이 항목이 가리키는 폴더의 매니페스트는 '덮이지 않음'으로 판정하지 않았어요. 아는 값: "+strings.Join(known, ", ")+".",
			"값이 맞는지 GitHub 문서의 표에서 확인해 주세요. 새로 추가된 생태계라면 secgate 의 목록을 갱신해야 해요.")
		f.Refs = []string{docEcosystems}
		return f
	}
	return finding(ruleInvalid, where, anchor,
		"Dependabot 설정이 문서에 정해진 형식과 달라요"+at,
		p.what+" 형식에 맞지 않는 설정 파일을 GitHub 가 받아들이지 않으면, 이 파일에 적힌 버전 업데이트 설정이 적용되지 않아요 (받아들였는지는 저장소의 Insights → Dependency graph → Dependabot 에서 볼 수 있어요).",
		"옵션 참조 문서에 맞게 고쳐 주세요: "+docOptions)
}

// renovateGap: the tree configures Renovate.
func renovateGap(files []string) core.Finding {
	return finding(gapRenovate, core.Location{Path: files[0]}, "renovate",
		"Renovate 설정이 있어요 — secgate 는 아직 Renovate 설정을 검사하지 않아요: "+shown(files[0]),
		"이 저장소에는 Renovate 설정 파일("+listed(files)+")이 있어요. Renovate 도 의존성 갱신 PR을 만드는 도구예요. secgate 는 아직 Renovate 설정을 읽지 않아서, 그 설정이 켜져 있는지·매니페스트를 모두 덮는지 검사하지 않았어요. 이 검사(sca.updates)의 다른 결과는 Dependabot 설정만 보고 낸 것이에요: Dependabot 설정이 덮지 않는다고 나온 매니페스트를 Renovate 가 갱신하고 있을 수 있어요.",
		"Renovate 가 갱신하는 매니페스트라면 해당 결과를 secgate.yml 의 policy.ignore 에 사유와 만료일을 적어 예외로 등록해 주세요.")
}

// registriesGap: the configuration relies on private registries.
func registriesGap(cfg *config) core.Finding {
	return finding(gapRegistries, core.Location{Path: cfg.file, Line: cfg.registriesLine, Resource: "registries"}, "registries",
		"비공개 레지스트리를 쓰는 설정이에요 — 접근이 되는지는 검사하지 못해요",
		"이 설정은 비공개 레지스트리를 정의하거나 참조해요. Dependabot 이 그 레지스트리에 실제로 접근할 수 있는지(주소, 인증 정보, 저장소에 등록한 비밀 값)는 저장소의 파일에 나타나지 않아서 secgate 가 검사하지 않았어요. 접근에 실패하면 그 레지스트리에서 받는 의존성은 갱신되지 않아요.",
		"저장소의 Insights → Dependency graph → Dependabot 에서 최근 실행이 성공했는지 확인해 주세요.")
}

// unmappedGap: a lock file that no entry can be matched with by its name.
func unmappedGap(l lock) core.Finding {
	where := core.Location{Path: l.rel}
	if len(l.ecosystems) == 0 {
		return finding(gapUnmapped, where, "format|"+string(l.format),
			"Dependabot 생태계와 연결하지 못한 의존성 파일이에요: "+shown(l.rel),
			code([]string{l.rel}, "")+" 은(는) 의존성 버전이 적힌 파일("+string(l.format)+" 형식)인데, secgate 의 목록(GitHub 문서의 `package-ecosystem` 표)에는 이 형식을 갱신하는 생태계가 없어요. 그래서 이 파일의 의존성이 Dependabot 으로 갱신되는지 secgate 는 검사하지 못했어요.",
			"이 의존성을 다른 방법으로 갱신하고 있다면 "+accept)
	}
	return finding(gapUnmapped, where, "alone|"+string(l.format),
		"매니페스트 없이 혼자 있는 잠금 파일이에요: "+shown(l.rel),
		code([]string{l.rel}, "")+" 은(는) "+code(l.ecosystems, " 또는 ")+" 생태계의 잠금 파일("+string(l.format)+" 형식)인데, 같은 폴더에 그 생태계의 매니페스트가 없어요. Dependabot 의 항목은 매니페스트가 있는 폴더를 가리켜야 해서, 어느 항목이 이 파일의 의존성을 갱신하는지 secgate 는 파일 이름만으로 판단하지 못했어요.",
		"매니페스트를 같은 폴더에 두거나, 쓰지 않는 잠금 파일이면 지워 주세요. "+accept)
}

// limitGap: more manifests than are examined.
func limitGap(first string, dropped int) core.Finding {
	return finding(gapLimit, core.Location{Path: first}, "limit",
		fmt.Sprintf("매니페스트·잠금 파일이 너무 많아 %d개는 검사하지 못했어요", dropped),
		fmt.Sprintf("secgate 는 한 저장소에서 매니페스트와 잠금 파일을 각각 %d개까지 검사해요. 그 뒤의 %d개(%s 부터)는 Dependabot 설정이 덮는지 검사하지 않았어요.", maxManifests, dropped, code([]string{first}, "")),
		"검사할 필요가 없는 폴더(생성물, 서드파티 사본)를 secgate.yml 의 exclude 에 넣어 주세요.")
}

// overflow stands for the findings of one rule that are not listed one by one.
func overflow(id, file string, more int) core.Finding {
	return finding(id, core.Location{Path: file}, "overflow",
		fmt.Sprintf("같은 종류의 결과(%s)가 %d개 더 있어요", id, more),
		fmt.Sprintf("같은 종류의 결과가 너무 많아 처음 %d개만 하나씩 적었어요. 나머지 %d개도 같은 상태예요.", maxListed, more),
		"앞에 적힌 결과와 같은 방법으로 해결해 주세요.")
}
