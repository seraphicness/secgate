package zizmor

import (
	"encoding/json"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// hangul finds Korean text: what a reader of a report is shown is written in Korean.
var hangul = regexp.MustCompile(`[가-힣]`)

// polite matches the end of a sentence in the polite style, with or without an example in brackets after it.
var polite = regexp.MustCompile(`요( \([^()]*\))?\.$`)

// pinnedAudits are the audits of zizmor 1.33.1: the ones its registry registers (read in its source,
// crates/zizmor/src/registry.rs — the tool has no command that lists them). When the pin moves, compare this
// list with the new version's and give every new audit a text.
var pinnedAudits = []string{
	"adhoc-packages", "anonymous-definition", "archived-uses", "artipacked", "bot-conditions", "cache-poisoning",
	"concurrency-limits", "dangerous-triggers", "dependabot-cooldown", "dependabot-execution", "excessive-permissions",
	"forbidden-uses", "github-app", "github-env", "hardcoded-container-credentials", "impostor-commit",
	"insecure-commands", "insecure-url-scheme", "known-vulnerable-actions", "misfeature", "obfuscation",
	"overprovisioned-secrets", "ref-confusion", "ref-version-mismatch", "secrets-inherit", "secrets-outside-env",
	"self-hosted-runner", "self-repository", "stale-action-refs", "superfluous-actions", "template-injection",
	"typosquat-uses", "undocumented-permissions", "unpinned-images", "unpinned-tools", "unpinned-uses",
	"unredacted-secrets", "unsafe-checkout", "unsound-condition", "unsound-contains", "unsound-ternary",
	"use-trusted-publishing",
}

func TestAuditTexts(t *testing.T) {
	var have []string
	for id := range auditTexts {
		have = append(have, id)
	}
	sort.Strings(have)
	if !reflect.DeepEqual(have, pinnedAudits) {
		t.Errorf("the audits with a text are not the audits of the pinned version:\n have %q\n want %q", have, pinnedAudits)
	}
	for id, text := range auditTexts {
		for name, s := range map[string]string{"title": text.title, "what": text.what, "fix": text.fix} {
			if !hangul.MatchString(s) {
				t.Errorf("%s: %s is not written for the reader: %q", id, name, s)
			}
			if s != strings.TrimSpace(s) || strings.Contains(s, "\n") {
				t.Errorf("%s: %s has stray white space", id, name)
			}
		}
		// A title is a phrase; the explanation and the advice are sentences, in the polite style.
		if strings.HasSuffix(text.title, ".") {
			t.Errorf("%s: the title ends with a full stop", id)
		}
		for name, s := range map[string]string{"what": text.what, "fix": text.fix} {
			if !polite.MatchString(s) {
				t.Errorf("%s: %s does not end as a polite sentence: %q", id, name, s)
			}
		}
	}
}

func TestOfflineSkipped(t *testing.T) {
	want := []string{"impostor-commit", "known-vulnerable-actions", "ref-confusion", "ref-version-mismatch", "stale-action-refs"}
	if !reflect.DeepEqual(offlineSkipped, want) {
		t.Errorf("offlineSkipped = %q", offlineSkipped)
	}
	for _, id := range offlineSkipped {
		if _, known := auditTexts[id]; !known {
			t.Errorf("%s is no audit of the pinned version", id)
		}
	}
	// What the pinned zizmor says it leaves out, in a real run.
	skipped := make(map[string]bool)
	for _, line := range storedLog(t, "neutral") {
		if rest, ok := strings.CutPrefix(line, "DEBUG "+logSkipping); ok {
			audit, reason, _ := strings.Cut(rest, ": ")
			if reason != skipReason {
				t.Errorf("%s is left out for another reason: %q", audit, reason)
			}
			skipped[audit] = true
		}
	}
	if len(skipped) != len(want) {
		t.Errorf("the stored run leaves out %d audits", len(skipped))
	}
	for _, id := range want {
		if !skipped[id] {
			t.Errorf("the stored run does not leave out %s", id)
		}
	}
}

// TestStoredAuditsAreKnown: every audit that speaks in a stored run has a text, and none of them is one of
// those that cannot run.
func TestStoredAuditsAreKnown(t *testing.T) {
	seen := make(map[string]bool)
	for _, r := range storedRuns {
		if r.exit != 0 {
			continue
		}
		stdout, _ := r.read(t)
		var list []struct {
			Ident string `json:"ident"`
		}
		if err := json.Unmarshal(stdout, &list); err != nil {
			t.Fatalf("%s: %v", r.name, err)
		}
		for _, f := range list {
			seen[f.Ident] = true
		}
	}
	if len(seen) < 10 {
		t.Fatalf("only %d audits speak in the stored runs", len(seen))
	}
	for id := range seen {
		if _, known := auditTexts[id]; !known {
			t.Errorf("%s has no text", id)
		}
		for _, off := range offlineSkipped {
			if id == off {
				t.Errorf("%s reported something although it cannot run offline", id)
			}
		}
	}
}
