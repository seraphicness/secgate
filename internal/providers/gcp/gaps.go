package gcp

import (
	"fmt"
	"sort"
	"strings"
	"unicode"

	"github.com/seraphicness/secgate/internal/core"
)

// The gaps this provider reports. A gap is not a weakness: it is something that was to be examined and was not
// (core.KindGap). It is judged like any other finding, because what was not examined cannot be called clean.
const (
	// Filed under cloud.inventory: the input itself.
	gapLine         = "gap.inventory-line"          // records that could not be read (bad JSON, bad shape, too long)
	gapTruncated    = "gap.inventory-truncated"     // a bound was reached; what follows was not read
	gapEmpty        = "gap.inventory-empty"         // an input without any record
	gapUnknownField = "gap.inventory-unknown-field" // fields outside the documented representation
	gapNoContent    = "gap.inventory-no-content"    // records with neither resource nor IAM policy content
	gapUnexamined   = "gap.inventory-unexamined"    // content types and asset types no rule examines
	gapDuplicate    = "gap.asset-duplicate"         // one asset given twice with the same content
	gapNoAncestors  = "gap.asset-no-ancestors"      // an asset whose project cannot be told

	// Filed under the check whose rule could not decide.
	gapTypeMissing   = "gap.asset-type-missing" // the input holds no asset of a type a rule needs
	gapPolicyMissing = "gap.iam-policy-missing" // the input holds no IAM policy at all
	gapUnreadable    = "gap.asset-unreadable"   // a field a rule needs has an unexpected type or value
	gapAuditUnknown  = "gap.audit-ancestor-unknown"
)

// maxShown bounds a name repeated in a finding.
const maxShown = 300

// maxListed bounds how many names one aggregated gap lists.
const maxListed = 10

// shown makes text from the input fit to be repeated in a finding: one line, no control characters (ANSI
// escapes and the Unicode bidirectional and other format characters included), at most max runes.
func shown(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= max {
			b.WriteString("…")
			break
		}
		switch {
		case r == '\uFFFD', unicode.IsControl(r), unicode.Is(unicode.Cf, r), unicode.Is(unicode.Zl, r), unicode.Is(unicode.Zp, r):
			b.WriteByte('?')
		case unicode.IsSpace(r):
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
		n++
	}
	return b.String()
}

// gap builds a finding for something that was not examined.
func gap(check, id string, sev core.Severity, resource, anchor, title, description, remediation string) core.Finding {
	return core.Finding{
		Check: check, ID: id, Kind: core.KindGap, Severity: sev,
		Title: title, Location: core.Location{Resource: shown(resource, maxShown)},
		Description: description, Remediation: remediation, Anchor: anchor, Confidence: "high",
	}
}

// listed joins up to maxListed names and says how many more there were.
func listed(names []string) string {
	sorted := append([]string(nil), names...)
	sort.Strings(sorted)
	out := make([]string, 0, maxListed)
	for i, n := range sorted {
		if i == maxListed {
			break
		}
		out = append(out, shown(n, 120))
	}
	s := strings.Join(out, ", ")
	if len(sorted) > maxListed {
		s += fmt.Sprintf(" 외 %d개", len(sorted)-maxListed)
	}
	return s
}

const exportAgain = "`gcloud asset export --content-type=resource` 와 `--content-type=iam-policy` 로 다시 내보낸 파일을 손대지 않고 넘겨 주세요."
