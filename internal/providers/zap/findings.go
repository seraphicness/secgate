package zap

import (
	"html"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/redact"
)

// Bounds of what a finding repeats of ZAP's report. The report is tool output about responses of the target,
// which may carry anything — credentials included — so every piece is cut short, made one line, stripped of
// control and bidirectional characters, and masked.
const (
	maxInstancesPerAlert = 20
	maxEvidencePart      = 200
	maxNameLen           = 160
	maxParamLen          = 100
	maxDescLen           = 1200
	maxRefs              = 6
)

// severityOf maps ZAP's risk and confidence onto secgate's scale. ZAP's risk is the step (3 high, 2 medium,
// 1 low, 0 informational). A low confidence lowers it by one step; a "false positive" confidence — which only a
// person sets in ZAP, and nobody did here — counts as low. ZAP never says "critical".
func severityOf(risk, confidence string) (core.Severity, string) {
	var sev core.Severity
	switch risk {
	case "3":
		sev = core.SeverityHigh
	case "2":
		sev = core.SeverityMedium
	case "1":
		sev = core.SeverityLow
	default:
		sev = core.SeverityInfo
	}
	switch confidence {
	case "0", "1":
		return sev.Lower(), "low"
	case "2":
		return sev, "medium"
	default:
		return sev, "high"
	}
}

// alertFindings turns one alert into findings, one per listed instance up to a bound. The second value is how
// many instances were not turned into findings (beyond the bound, or not listed by ZAP at all).
func alertFindings(targetName string, a zapAlert, red *redact.Redactor) ([]core.Finding, int) {
	plugin, _ := strconv.Atoi(a.PluginID)
	check := DASTPassive.ID
	if isActiveRule(plugin) {
		check = DASTActive.ID
	}
	sev, conf := severityOf(a.RiskCode, a.Confidence)
	name := clean(a.Name, maxNameLen, red)
	desc := clean(stripTags(a.Desc), maxDescLen, red)
	if w, _ := strconv.Atoi(a.WASCID); w > 0 {
		desc += " (WASC-" + strconv.Itoa(w) + ")"
	}
	var cwe []string
	if c, _ := strconv.Atoi(a.CWEID); c > 0 {
		cwe = []string{"CWE-" + strconv.Itoa(c)}
	}
	refs := references(a.Reference)
	remediation := clean(stripTags(a.Solution), maxDescLen, red)

	insts := append([]zapInstance(nil), a.Instances...)
	sort.SliceStable(insts, func(i, j int) bool {
		if insts[i].URI != insts[j].URI {
			return insts[i].URI < insts[j].URI
		}
		return insts[i].Param < insts[j].Param
	})
	count, _ := strconv.Atoi(a.Count)
	var out []core.Finding
	seen := map[string]bool{}
	for _, in := range insts {
		if len(out) == maxInstancesPerAlert {
			break
		}
		loc := core.Location{URL: shownURL(in.URI), Method: in.Method, Param: clean(in.Param, maxParamLen, red), Resource: targetName}
		key := loc.Method + " " + loc.URL + " " + loc.Param
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, core.Finding{
			Check:       check,
			ID:          "zap." + a.AlertRef,
			Kind:        core.KindDAST,
			Severity:    sev,
			Title:       "ZAP: " + name,
			Location:    loc,
			Description: desc,
			Remediation: remediation,
			Evidence:    evidence(in, red),
			Refs:        refs,
			CWE:         cwe,
			Confidence:  conf,
		})
	}
	return out, max(0, count-len(out))
}

// shownURL is the instance's address without its query values and fragment: the scheme, host, path and the
// names of the query parameters. A query can carry a token, and the attack value is in the evidence anyway.
func shownURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return clipText(oneLine(stripControls(raw)), 200)
	}
	shown := u.Scheme + "://" + u.Host + u.EscapedPath()
	if u.RawQuery != "" {
		names := map[string]bool{}
		for _, part := range strings.Split(u.RawQuery, "&") {
			k, _, _ := strings.Cut(part, "=")
			if k != "" && len(names) < 12 {
				names[clipText(k, 40)] = true
			}
		}
		list := make([]string, 0, len(names))
		for k := range names {
			list = append(list, k+"=…")
		}
		sort.Strings(list)
		shown += "?" + strings.Join(list, "&")
	}
	return clipText(stripControls(shown), 300)
}

func evidence(in zapInstance, red *redact.Redactor) string {
	var parts []string
	if in.Attack != "" {
		parts = append(parts, "공격 값: "+clean(in.Attack, maxEvidencePart, red))
	}
	if in.Evidence != "" {
		parts = append(parts, "응답 근거: "+clean(in.Evidence, maxEvidencePart, red))
	}
	if in.OtherInfo != "" {
		parts = append(parts, "참고: "+clean(in.OtherInfo, maxEvidencePart, red))
	}
	return strings.Join(parts, " / ")
}

var (
	tagPattern = regexp.MustCompile(`<[^>]{0,500}>`)
	urlPattern = regexp.MustCompile(`https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{1,300}`)
)

// stripTags turns ZAP's paragraph markup into text.
func stripTags(s string) string {
	s = strings.ReplaceAll(s, "</p>", " ")
	return html.UnescapeString(tagPattern.ReplaceAllString(s, ""))
}

func references(s string) []string {
	var out []string
	for _, m := range urlPattern.FindAllString(stripTags(s), -1) {
		m = strings.TrimRight(m, ".,;)")
		if len(out) < maxRefs && !contains(out, m) {
			out = append(out, m)
		}
	}
	return out
}

// clean makes tool text fit to repeat: masked, without control or bidirectional characters, one line, bounded.
// Masking comes first, so that a credential cut in half by the bound is still recognised whole.
func clean(s string, n int, red *redact.Redactor) string {
	s = stripControls(s)
	if red != nil {
		s = red.String(s)
	} else {
		s = redact.New().String(s)
	}
	return clipText(oneLine(s), n)
}

// stripControls replaces control characters (ANSI escapes included) and Unicode format characters (the
// bidirectional controls among them) with spaces.
func stripControls(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' {
			return ' '
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '�' {
			return ' '
		}
		return r
	}, s)
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

func clipText(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func sortStrings(list []string) { sort.Strings(list) }
