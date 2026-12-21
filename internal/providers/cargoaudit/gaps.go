package cargoaudit

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
)

// The gaps this provider reports. A gap is not a weakness: it is something that was to be examined and was not
// (core.KindGap). It is judged like any other finding, because what was not examined cannot be called clean.
const (
	// gapLockUnread: a Cargo.lock nothing was learned from — secgate could not read it, or cargo-audit could
	// not load it.
	gapLockUnread = "gap.lockfile-unread"
	// gapLockEmpty: a Cargo.lock in which cargo-audit found no package at all. It calls such a file clean.
	gapLockEmpty = "gap.lockfile-empty"
	// gapLockUnverified: a Cargo.lock cargo-audit examined, of which secgate could not tell which packages
	// were passed over.
	gapLockUnverified = "gap.lockfile-unverified"
	// gapPackageSkipped: a package cargo-audit passed over because it does not come from crates.io — or of which
	// that cannot be ruled out — although the database holds advisories for a package of that name.
	gapPackageSkipped = "gap.package-skipped"
	// gapAdvisoryKind: a package with an advisory of a kind the pinned cargo-audit does not report.
	gapAdvisoryKind = "gap.advisory-kind"
)

// maxListed bounds how many gaps of one kind are listed one by one for one lock file.
const maxListed = 200

// maxNamed bounds how many advisory ids one gap names.
const maxNamed = 8

// maxSources bounds how many sources of one package name one gap names.
const maxSources = 4

// maxSourceShown bounds what is shown of one source.
const maxSourceShown = 160

const (
	// sourceCut follows a source of which a part is not shown.
	sourceCut = " (주소의 일부는 적지 않았어요)"
	// sourceHidden stands for an address that is not shown at all.
	sourceHidden = "(적지 않은 주소)"
)

const regenerate = "`cargo generate-lockfile` 로 잠금 파일을 다시 만들어 주세요. 쓰지 않는 파일이면 지우거나 secgate.yml 의 exclude 에 넣어 주세요."

// gap builds a finding for something that was not examined.
func gap(check, id string, where core.Location, anchor, title, description, remediation string) core.Finding {
	return core.Finding{
		Check:       check,
		ID:          id,
		Kind:        core.KindGap,
		Severity:    core.SeverityHigh,
		Title:       title,
		Location:    where,
		Description: description,
		Remediation: remediation,
		Anchor:      anchor,
		Confidence:  "high",
	}
}

// unreadableGap: secgate itself could not read the lock file, so cargo-audit was never given it.
func unreadableGap(rel string, err error) core.Finding {
	return gap(checks.SCAVuln.ID, gapLockUnread, core.Location{Path: rel}, "",
		"Cargo.lock 을 읽지 못해 의존성을 확인하지 못했어요: "+rel,
		fmt.Sprintf("secgate 가 이 파일을 읽지 못했어요 (%v). 여기 적힌 의존성은 권고 DB와 대조하지 못했어요.", err),
		"파일을 읽을 수 있는 상태인지 확인해 주세요. 쓰지 않는 파일이면 지우거나 secgate.yml 의 exclude 에 넣어 주세요.")
}

// unloadableGap: cargo-audit could not load the lock file. why is the reason it gave.
func unloadableGap(rel, why string) core.Finding {
	return gap(checks.SCAVuln.ID, gapLockUnread, core.Location{Path: rel}, "",
		"Cargo.lock 을 읽지 못해 의존성을 확인하지 못했어요: "+rel,
		fmt.Sprintf("cargo-audit 가 이 파일을 잠금 파일로 읽지 못했어요 (cargo-audit 가 알린 이유: %s). 형식이 깨졌거나, 이 버전의 cargo-audit 가 모르는 형식이에요. 여기 적힌 의존성은 권고 DB와 대조하지 못했어요.", why),
		regenerate)
}

// emptyGap: cargo-audit read the file and found no package in it.
func emptyGap(rel string) core.Finding {
	return gap(checks.SCAVuln.ID, gapLockEmpty, core.Location{Path: rel}, "",
		"Cargo.lock 에 패키지가 하나도 없어요: "+rel,
		"cargo-audit 는 이 파일을 오류 없이 읽었지만 패키지를 하나도 찾지 못했고, 그런 파일을 \"문제 없음\"으로 처리해요. Cargo 가 만든 잠금 파일에는 적어도 프로젝트 자신이 들어 있어요. 파일이 비었거나 잘렸다면 실제로 빌드에 쓰이는 의존성은 검사되지 않은 거예요.",
		regenerate)
}

// unverifiedGap: the file was examined, but secgate could not list its packages itself. why says what stood
// in the way.
func unverifiedGap(rel, why string) core.Finding {
	return gap(checks.SCAVuln.ID, gapLockUnverified, core.Location{Path: rel}, "",
		"cargo-audit 가 건너뛴 패키지가 있는지 확인하지 못했어요: "+rel,
		"cargo-audit 는 crates.io 에서 받는 패키지만 권고 DB와 대조하고, Git 저장소·다른 레지스트리·로컬 경로에서 오는 패키지는 아무 말 없이 건너뛰어요. 그래서 secgate 가 잠금 파일을 직접 읽어 건너뛴 패키지를 찾는데, 이 파일은 "+why+" 그렇게 하지 못했어요.",
		"`cargo generate-lockfile` 이나 `cargo update --workspace` 로 Cargo 가 잠금 파일을 다시 쓰게 해 주세요. 손으로 고친 잠금 파일은 쓰지 않는 편이 안전해요.")
}

var (
	// sourceKind is the word before the "+" of a source: "git", "registry", "sparse".
	sourceKind = regexp.MustCompile(`^[a-z]{1,16}$`)
	// sourceHost is a host name or an address, with or without a port, in plain characters.
	sourceHost = regexp.MustCompile(`^([A-Za-z0-9._-]{1,253}|\[[0-9A-Fa-f:.]{2,45}\])(:[0-9]{1,5})?$`)
)

// shownSource is how the source of a package is written into a finding.
//
// A source is the lock file's own text, and its address may carry a credential: a user and a password before
// the host, a token in the query. So a finding shows only what says where the package comes from — the kind,
// the scheme, the host and the path — and says so when it leaves out the rest (user and password, query,
// fragment). An address that cannot be taken apart with certainty is not shown at all, and what is shown is
// plain text of a bounded length whatever the lock file holds.
//
// A credential written into the path of an address cannot be told from a path. It is shown like one; the
// engine's own masks apply to it as to any text of a finding.
func shownSource(source string) string {
	kind, address, ok := strings.Cut(source, "+")
	if !ok || !sourceKind.MatchString(kind) {
		return sourceHidden
	}
	u, err := url.Parse(address)
	// An address without a host has nothing here that is safe to show: "mailto:…" and its like keep everything
	// after the scheme in one piece, and a "file:" address is a path of some machine.
	if err != nil || u.Scheme == "" || !sourceHost.MatchString(u.Host) {
		return kind + "+" + sourceHidden
	}
	shown := clip(kind+"+"+u.Scheme+"://"+u.Host+u.EscapedPath(), maxSourceShown)
	if u.User != nil || strings.ContainsAny(address, "?#") {
		shown += sourceCut
	}
	return shown
}

// clip shortens text to at most max characters, the last of them saying that it was shortened.
func clip(text string, max int) string {
	runes := []rune(text)
	if len(runes) <= max {
		return text
	}
	return string(runes[:max-1]) + "…"
}

// packageGaps reports what cargo-audit's answer for a lock file leaves open, package by package.
//
// A package cargo-audit passed over matters only when the database has something to say about a package of
// its name: without an advisory for that name the answer would have been the same had it been examined. So a
// gap is reported for exactly those. Whether the advisory applies to the version at hand is not decided here —
// comparing versions is cargo-audit's work, and it did not do it.
func packageGaps(rel string, packages []lockPackage, index *advisoryIndex) []core.Finding {
	type group struct {
		versions, sources []string
		// local: an entry without a source. skipped: an entry cargo-audit certainly passed over.
		local, skipped bool
	}
	skipped := make(map[string]*group)
	unreported := make(map[string][]string) // examined packages → the advisories cargo-audit keeps to itself
	var skippedNames, unreportedNames []string

	for _, p := range packages {
		advisories := index.crates[p.name]
		how := sourceTreatment(p.source)
		if how == examined {
			if _, seen := unreported[p.name]; seen {
				continue
			}
			var ids []string
			for _, a := range advisories {
				if a.unreported() {
					ids = append(ids, idOrUnknown(a))
				}
			}
			if len(ids) > 0 {
				unreported[p.name] = ids
				unreportedNames = append(unreportedNames, p.name)
			}
			continue
		}
		inForce := false
		for _, a := range advisories {
			inForce = inForce || !a.withdrawn
		}
		if !inForce {
			continue
		}
		g := skipped[p.name]
		if g == nil {
			g = &group{}
			skipped[p.name] = g
			skippedNames = append(skippedNames, p.name)
		}
		g.versions = appendOnce(g.versions, p.version)
		g.skipped = g.skipped || how == passedOver
		if p.source == "" {
			g.local = true
		} else {
			g.sources = appendOnce(g.sources, shownSource(p.source))
		}
	}

	var out []core.Finding
	sort.Strings(skippedNames)
	for i, name := range skippedNames {
		if i == maxListed {
			out = append(out, overflowGap(checks.SCAVuln.ID, gapPackageSkipped, rel, len(skippedNames)-maxListed))
			break
		}
		g := skipped[name]
		var ids []string
		for _, a := range index.crates[name] {
			if !a.withdrawn {
				ids = append(ids, idOrUnknown(a))
			}
		}
		var from []string
		if g.local {
			from = append(from, "출처 없이(프로젝트 안의 경로에서 가져오는 패키지)")
		}
		if len(g.sources) > 0 {
			listed := g.sources
			if len(listed) > maxSources {
				listed = append(append([]string{}, listed[:maxSources-1]...), fmt.Sprintf("%s 외 %d곳", listed[maxSources-1], len(g.sources)-maxSources))
			}
			from = append(from, "출처 "+strings.Join(listed, ", "))
		}
		where := core.Location{Path: rel, Package: name, Version: strings.Join(g.versions, ", ")}
		if !g.skipped {
			// Every entry of this name gives a registry address that is not written the way Cargo writes
			// crates.io. cargo-audit may have taken it for crates.io, or not: its report does not tell.
			out = append(out, gap(checks.SCAVuln.ID, gapPackageSkipped, where, "",
				name+" 이(가) 권고와 대조됐는지 확인하지 못했어요 (출처 표기가 crates.io 의 표준 표기와 달라요)",
				fmt.Sprintf("%s 은(는) 이 잠금 파일에 %s 들어 있어요. cargo-audit 는 crates.io 에서 받는 패키지만 권고 DB와 대조하고 나머지는 아무 말 없이 건너뛰어요. 이 출처는 Cargo 가 crates.io 를 적는 표기(%s)와 달라서, cargo-audit 가 이 패키지를 대조했는지 건너뛰었는지 secgate 가 알 수 없어요. 권고 DB에는 같은 이름의 패키지에 대한 권고가 %d개 있어요: %s. 이 권고들이 위에 따로 보고되지 않았다면, 이 버전이 해당하는지는 확인되지 않은 거예요.",
					name, strings.Join(from, ", 그리고 "), cratesIO, len(ids), named(ids)),
				"crates.io 에서 받는 패키지라면 `cargo generate-lockfile` 로 Cargo 가 잠금 파일을 다시 쓰게 해 주세요 (출처가 표준 표기로 바뀌어요). 다른 레지스트리에서 받는 패키지라면, 위 권고가 이 버전에 해당하는지 rustsec.org 에서 직접 확인해 주세요. 이름만 같은 다른 패키지라면 secgate.yml 의 policy.ignore 에 사유와 만료일을 적어 예외로 등록해 주세요."))
			continue
		}
		out = append(out, gap(checks.SCAVuln.ID, gapPackageSkipped, where, "",
			name+" 은(는) crates.io 에서 받는 패키지가 아니라서 권고와 대조되지 않았어요",
			fmt.Sprintf("%s 은(는) 이 잠금 파일에 %s 들어 있어요. cargo-audit 는 crates.io 에서 받는 패키지만 권고 DB와 대조하고 나머지는 아무 말 없이 건너뛰기 때문에, 이 패키지는 확인되지 않았어요. 그런데 권고 DB에는 같은 이름의 패키지에 대한 권고가 %d개 있어요: %s. 이 버전이 해당하는지는 아무도 확인하지 않았어요.",
				name, strings.Join(from, ", 그리고 "), len(ids), named(ids)),
			"이 패키지가 crates.io 의 "+name+" 을(를) 복사했거나 고친 것(포크·벤더링·미러 레지스트리)이라면, 위 권고가 이 버전에 해당하는지 rustsec.org 에서 직접 확인하고 고쳐진 버전으로 올려 주세요. 이름만 같은 다른 패키지라면 secgate.yml 의 policy.ignore 에 사유와 만료일을 적어 예외로 등록해 주세요."))
	}

	sort.Strings(unreportedNames)
	for i, name := range unreportedNames {
		if i == maxListed {
			out = append(out, overflowGap(checks.SCAHealth.ID, gapAdvisoryKind, rel, len(unreportedNames)-maxListed))
			break
		}
		ids := unreported[name]
		var versions []string
		for _, p := range packages {
			if p.name == name && sourceTreatment(p.source) == examined {
				versions = appendOnce(versions, p.version)
			}
		}
		out = append(out, gap(checks.SCAHealth.ID, gapAdvisoryKind,
			core.Location{Path: rel, Package: name, Version: strings.Join(versions, ", ")}, "",
			name+" 에 대한 권고 가운데 이 버전의 cargo-audit 가 보고하지 않는 종류가 있어요",
			fmt.Sprintf("권고 DB에는 %s 에 대한 권고가 있는데(%s), 종류(informational)가 secgate 가 고정해 둔 cargo-audit 버전이 아는 것(unmaintained, unsound, notice)이 아니에요. cargo-audit 는 모르는 종류의 권고를 아무 말 없이 버리기 때문에, 이 권고가 이 버전에 해당하는지 확인되지 않았어요.",
				name, named(ids)),
			"rustsec.org 에서 위 권고를 읽고 이 프로젝트에 해당하는지 확인해 주세요. secgate 가 쓰는 cargo-audit 를 이 종류를 아는 버전으로 올리면 자동으로 검사돼요."))
	}
	return out
}

// overflowGap stands for the gaps of one kind that are not listed one by one.
func overflowGap(check, id, rel string, more int) core.Finding {
	return gap(check, id, core.Location{Path: rel}, "overflow",
		fmt.Sprintf("확인하지 못한 패키지(%s)가 %d개 더 있어요: %s", id, more, rel),
		fmt.Sprintf("같은 종류의 항목이 너무 많아 처음 %d개만 하나씩 적었어요. 나머지 %d개도 똑같이 확인되지 않았어요.", maxListed, more),
		"앞에 적힌 항목과 같은 방법으로 해결해 주세요.")
}

func idOrUnknown(a advisoryMeta) string {
	if a.id == "" {
		return "(번호를 읽지 못한 권고)"
	}
	return a.id
}

// named joins advisory ids, leaving out all but the first few.
func named(ids []string) string {
	if len(ids) <= maxNamed {
		return strings.Join(ids, ", ")
	}
	return fmt.Sprintf("%s 외 %d개", strings.Join(ids[:maxNamed], ", "), len(ids)-maxNamed)
}

func appendOnce(list []string, v string) []string {
	for _, have := range list {
		if have == v {
			return list
		}
	}
	return append(list, v)
}
