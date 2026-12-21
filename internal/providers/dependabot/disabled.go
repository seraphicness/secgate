package dependabot

import (
	"slices"
	"strings"

	"github.com/seraphicness/secgate/internal/core"
)

// Entries that are there and open no pull requests.
//
// What the options reference says (read on 2026-12-21), and what it means here:
//
//   - open-pull-requests-limit, marked "Version updates only": "You can temporarily disable version updates for
//     a package manager by setting this option to zero", and "Security update pull requests are subject to a
//     separate, fixed limit of 10 open pull requests, which cannot be configured using
//     open-pull-requests-limit". So a limit of 0 switches version updates off, and security updates not.
//   - ignore, marked for version updates and for security updates: dependency-name matches names, "optionally
//     using * to match zero or more characters"; versions and update-types narrow a rule. A rule for "*" that
//     nothing narrows ignores every update of every dependency. A rule for "*" whose update-types name all
//     three levels ignores every version update of a dependency whose versions have the form x.y.z. Of
//     update-types of ignore the reference does not say whether they hold for security updates.
//   - allow, marked for both: "If a dependency is matched by an allow and an ignore statement, then it is
//     ignored." An allow list whose names are all ignored admits nothing. "update-types only affects version
//     updates, not security updates."
//
// Where the source of the updater says something else or more (dependabot-core v0.409.0): for a security
// update it applies of an ignore rule only the versions that are written out, not the rule for the whole
// dependency and not its update-types (common/lib/dependabot/config/ignore_condition.rb:41-46;
// updater/lib/dependabot/job.rb:516 logs update-types as "(doesn't apply to security update)"). The
// documentation's mark and the source do not agree on whether a rule without versions holds back security
// updates; the findings say what each of them says and claim neither.
//
// Names are compared as written. Whether GitHub compares them without regard to letter case is not documented,
// and the part of the updater that compares names was not read. So an allow name that differs from an ignore
// name only in case is not found to be ignored: no verdict rests on an assumption.

// everyName reports whether a dependency-name stands for every dependency.
func everyName(name string) bool { return name != "" && strings.Trim(name, "*") == "" }

// starMatch matches a name against a pattern in which "*" stands for any run of characters and every other
// character for itself.
func starMatch(pattern, name string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == name
	}
	if !strings.HasPrefix(name, parts[0]) {
		return false
	}
	name = name[len(parts[0]):]
	for _, part := range parts[1 : len(parts)-1] {
		i := strings.Index(name, part)
		if i < 0 {
			return false
		}
		name = name[i+len(part):]
	}
	return strings.HasSuffix(name, parts[len(parts)-1])
}

// ignoredWhole reports whether the ignore rules of an entry leave nothing of the dependencies an allow name
// stands for: a rule that nothing narrows, for that very name or for a pattern the name matches. An allow name
// that is itself a pattern is only compared as written.
func ignoredWhole(e *entry, name string) bool {
	for _, r := range e.ignore {
		if !r.hasName || r.versions || len(r.updateTypes) > 0 {
			continue
		}
		if r.name == name || everyName(r.name) || (!strings.Contains(name, "*") && starMatch(r.name, name)) {
			return true
		}
	}
	return false
}

// typeSupport: the package managers the options reference names for a dependency-type of allow, in its column
// "Supported by package managers". "direct" and "all" are for all of them; of the others it does not say what
// happens with a package manager that is not named.
var typeSupport = map[string][]string{
	"indirect":    {"bundler", "pip", "composer", "cargo", "gomod", "uv"},
	"production":  {"bundler", "composer", "mix", "maven", "npm", "pip", "uv"},
	"development": {"bundler", "composer", "mix", "maven", "npm", "pip", "uv"},
}

// switchedOff lists what the options of the entries switch off.
func switchedOff(cfg *config) []core.Finding {
	var out []core.Finding
	for _, e := range cfg.entries {
		if e.ecosystem == "" {
			// An entry without an ecosystem updates nothing whatever else it says, and is reported as invalid.
			continue
		}
		out = append(out, entrySwitches(cfg, e)...)
	}
	return out
}

func entrySwitches(cfg *config, e *entry) []core.Finding {
	var out []core.Finding
	who := entryWords(cfg, e)
	add := func(id, key string, line int, title, description, remediation string) {
		out = append(out, finding(id, entryWhere(cfg, e, line), entryAnchor(e)+"|"+key, title+" ("+entryTitle(e)+")", description, remediation))
	}
	const securityOpen = "보안 업데이트에 대해서는 자료가 서로 달라요: 문서는 `ignore` 를 보안 업데이트에도 적용되는 옵션으로 표시하는데, 공개된 dependabot-core 소스(v0.409.0, common/lib/dependabot/config/ignore_condition.rb)는 보안 업데이트에는 `versions` 로 적어 둔 버전만 적용해요. 그래서 이 규칙이 보안 업데이트까지 막는지는 secgate 가 판단하지 못했어요."

	if e.limit != nil && *e.limit == 0 {
		add(ruleLimit, "limit", e.limitLine,
			"open-pull-requests-limit 가 0이라 버전 업데이트 PR이 만들어지지 않아요",
			who+"의 `open-pull-requests-limit` 가 0이에요. 문서에 따르면 이 값을 0으로 두면 그 패키지 관리자의 버전 업데이트가 꺼져요. 보안 업데이트는 이 옵션의 영향을 받지 않아요: 보안 업데이트 PR에는 따로 고정된 한도(열린 PR 10개)가 있고 이 옵션으로 바꿀 수 없다고 문서에 적혀 있어요. "+settingsNote,
			"버전 업데이트를 받으려면 이 줄을 지우거나(기본값 5) 1 이상으로 바꿔 주세요. "+accept)
	}

	// The rules of ignore that stand for every dependency.
	var whole, versioned, nameless *depRule
	levels := map[string]bool{}
	for i := range e.ignore {
		r := &e.ignore[i]
		switch {
		case !r.hasName || r.name == "":
			if nameless == nil {
				nameless = r
			}
		case !everyName(r.name):
		case r.versions:
			// How versions and update-types of one rule combine is not documented: such a rule is not counted
			// towards the levels either.
			if versioned == nil {
				versioned = r
			}
		default:
			for _, level := range r.updateTypes {
				levels[level] = true
			}
			if len(r.updateTypes) == 0 && whole == nil {
				whole = r
			}
		}
	}
	switch {
	case whole != nil:
		add(ruleIgnore, "whole", whole.line,
			"ignore 규칙이 모든 의존성을 무시해서 버전 업데이트 PR이 만들어지지 않아요",
			who+"의 `ignore` 에 `dependency-name: \""+shown(whole.name)+"\"` 만 적은 규칙이 있어요. 문서에 따르면 `*` 는 모든 이름에 맞고, `versions` 도 `update-types` 도 없는 규칙은 맞는 의존성의 업데이트를 모두 무시해요. 그래서 이 항목에서는 버전 업데이트 PR이 만들어지지 않아요. "+securityOpen,
			"무시할 의존성만 이름으로 적거나, `update-types` 로 무시할 단계(예: major)만 적어 주세요. "+accept)
	case len(levels) == len(updateTypes):
		add(ruleIgnore, "levels", e.line,
			"ignore 규칙이 모든 의존성의 major·minor·patch 업데이트를 무시해서 버전 업데이트 PR이 만들어지지 않아요",
			who+"의 `ignore` 에서 모든 의존성(`*`)에 건 규칙들의 `update-types` 를 합치면 major, minor, patch 세 단계가 모두 들어 있어요. 버전이 x.y.z 꼴인 의존성은 어떤 버전 업데이트도 받지 못해요. `update-types` 가 보안 업데이트에 미치는 영향은 문서에 적혀 있지 않고, 공개된 dependabot-core 소스(v0.409.0)는 보안 업데이트에는 `update-types` 를 적용하지 않아요.",
			"받지 않을 단계만 남겨 주세요 (예: major 만 무시). "+accept)
	}
	if versioned != nil {
		add(gapUpdates, "versions", versioned.line,
			"모든 의존성에 건 ignore 규칙의 versions 가 업데이트를 모두 막는지 판단하지 못했어요",
			who+"의 `ignore` 에 모든 의존성(`"+shown(versioned.name)+"`)에 `versions` 조건을 건 규칙이 있어요. 버전 범위의 문법은 패키지 관리자마다 달라서 secgate 는 그 범위가 모든 버전을 포함하는지 평가하지 않아요. 모든 버전을 포함한다면 이 항목의 업데이트는 만들어지지 않아요 — `versions` 로 적은 조건은 문서의 표시로도 공개된 소스로도 보안 업데이트에까지 적용돼요.",
			"범위가 일부 버전만 가리키는지 확인해 주세요. "+accept)
	}
	if nameless != nil {
		add(gapUpdates, "nameless", nameless.line,
			"dependency-name 이 없는 ignore 규칙이 어떤 의존성에 적용되는지 판단하지 못했어요",
			who+"의 `ignore` 에 `dependency-name` 이 없는 규칙이 있어요. 이름이 없는 규칙이 어떤 의존성에 적용되는지(모든 의존성인지, 아무것도 아닌지), GitHub 가 그런 규칙을 받아들이는지는 문서에 적혀 있지 않아요. 모든 의존성에 적용된다면 이 항목의 업데이트가 꺼질 수 있어요.",
			"규칙에 `dependency-name` 을 적어 주세요 (모든 의존성이면 `\"*\"`).")
	}

	// The allow list.
	switch {
	case e.allowEmpty:
		add(gapUpdates, "allow-empty", e.allowLine,
			"비어 있는 allow 목록이 업데이트를 모두 막는지 판단하지 못했어요",
			who+"의 `allow` 가 빈 목록이에요. 문서는 `allow` 를 적으면 허용한 의존성만 갱신한다고 하는데, 목록이 비었을 때 아무것도 허용하지 않는 것인지 옵션이 없는 것과 같은지는 적혀 있지 않아요.",
			"`allow` 줄을 지우거나 허용할 의존성을 적어 주세요.")
	case e.allowSet && len(e.allow) > 0 && whole == nil:
		var names []string
		admits, unsupported := false, ""
		for _, a := range e.allow {
			switch {
			case a.hasName && a.name != "" && ignoredWhole(e, a.name):
				names = append(names, a.name)
			case a.depType != "" && e.known != nil && typeSupport[a.depType] != nil && !slices.Contains(typeSupport[a.depType], e.ecosystem):
				unsupported = a.depType
			default:
				admits = true
			}
		}
		switch {
		case admits:
		case unsupported != "":
			add(gapUpdates, "allow-type", e.allowLine,
				"allow 규칙의 dependency-type 이 이 생태계에서 무엇을 허용하는지 판단하지 못했어요",
				who+"의 `allow` 규칙은 `dependency-type: "+shown(unsupported)+"` 으로만 의존성을 허용해요. 문서의 표는 이 값을 지원하는 패키지 관리자로 "+strings.Join(typeSupport[unsupported], ", ")+" 만 들고 있고, 그 밖의 패키지 관리자에서 이 값이 어떻게 처리되는지는 적혀 있지 않아요. 아무 의존성도 해당하지 않는다면 이 항목은 업데이트를 만들지 않아요.",
				"이 생태계가 지원하는 값(`direct`, `all`)을 쓰거나 의존성을 이름으로 허용해 주세요. "+accept)
		default:
			add(ruleAllow, "allow", e.allowLine,
				"allow 로 허용한 의존성이 모두 ignore 로 무시돼서 버전 업데이트 PR이 만들어지지 않아요",
				who+"의 `allow` 는 "+listed(names)+" 만 허용하는데, 같은 항목의 `ignore` 가 그 의존성의 업데이트를 모두 무시해요. 문서에 따르면 `allow` 와 `ignore` 에 함께 걸린 의존성은 무시돼요. 그래서 이 항목에서 갱신되는 의존성이 없어요. "+securityOpen,
				"`allow` 와 `ignore` 가 서로 다른 의존성을 가리키도록 고쳐 주세요. "+accept)
		}
	}
	return out
}
