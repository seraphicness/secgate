package semgrep

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// The canary is a folder of planted files and a planted rule that matches only them. Semgrep scans it in the
// same run as the copy; a run counts only if every planted file was scanned and reported exactly as expected.
// That proves, for this run, that
//
//   - Semgrep loaded and ran rules at all (an empty or broken rule set would report nothing);
//   - its built-in list of ignored paths was not in effect (canaries below "tests/", "node_modules/" and a
//     dot-folder);
//   - a ".gitignore" that names everything changes nothing;
//   - "nosemgrep" comments were obeyed or not, as the policy says;
//   - with suppressions honoured, a ".semgrepignore" in a folder of the copy is obeyed.
type canary struct {
	rule  []byte            // the planted rule file
	files map[string]string // path below the canary folder → content
	// expect lists the planted files the canary rule must report (each at line 1); every other planted file
	// it must not report.
	expect map[string]bool
	// ignored is the planted file that a planted ".semgrepignore" names, when suppressions are honoured.
	ignored string
}

// canaryCall is the call the canary rule looks for. The token is random: no file of the tree can contain it.
func canaryCall(token string) string { return "secgate_canary_" + token }

func plantCanary(token string, honor bool) *canary {
	call := canaryCall(token) + "()\n"
	c := &canary{
		files: map[string]string{
			"plain.py":                   call,
			"tests/test_canary.py":       call,
			"node_modules/pkg/canary.py": call,
			".hidden/canary.py":          call,
			"nosem.py":                   canaryCall(token) + "()  # nosemgrep\n",
			".gitignore":                 "*\n",
		},
		expect: map[string]bool{
			"plain.py": true, "tests/test_canary.py": true, "node_modules/pkg/canary.py": true, ".hidden/canary.py": true,
			// Reported only when "nosemgrep" is not obeyed.
			"nosem.py": !honor,
		},
	}
	if honor {
		c.ignored = "ignored/canary.py"
		c.files[c.ignored] = call
		c.files["ignored/"+ignoreFileName] = "canary.py\n"
	}
	c.rule = []byte(fmt.Sprintf(`rules:
  - id: %s
    languages: [python]
    severity: INFO
    message: secgate canary
    pattern: %s(...)
`, canaryRuleID, canaryCall(token)))
	return c
}

// write lays the planted files into the canary folder and the planted rule into the rule folder.
func (c *canary) write(canaryDir, ruleDir string) error {
	names := make([]string, 0, len(c.files))
	for name := range c.files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := writeNew(canaryDir, name, []byte(c.files[name])); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(ruleDir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(ruleDir, "canary.yaml"), c.rule, 0o644)
}

// canaryCheck collects what Semgrep said about the canary folder during the reading of its report.
type canaryCheck struct {
	c        *canary
	scanned  map[string]bool
	reported map[string]int
	problems []string
}

func newCanaryCheck(c *canary) *canaryCheck {
	return &canaryCheck{c: c, scanned: make(map[string]bool), reported: make(map[string]int)}
}

func (k *canaryCheck) fail(format string, args ...any) {
	if len(k.problems) < 8 {
		k.problems = append(k.problems, fmt.Sprintf(format, args...))
	}
}

// verdict says why the run does not count, or "" when the canary came out as expected.
func (k *canaryCheck) verdict() string {
	names := make([]string, 0, len(k.c.files))
	for name := range k.c.files {
		if strings.HasSuffix(name, ".py") {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		if name == k.c.ignored {
			if k.scanned[name] || k.reported[name] > 0 {
				k.fail("심어 둔 .semgrepignore 가 이름을 적은 %s 를 Semgrep 이 검사했어요", name)
			}
			continue
		}
		if !k.scanned[name] {
			k.fail("심어 둔 파일 %s 를 Semgrep 이 검사하지 않았어요", name)
		}
		switch want, got := k.c.expect[name], k.reported[name]; {
		case want && got != 1:
			k.fail("심어 둔 파일 %s 에서 심어 둔 규칙이 %d번 걸렸어요 (1번이어야 해요)", name, got)
		case !want && got != 0:
			k.fail("심어 둔 파일 %s 에서 심어 둔 규칙이 걸렸어요 (nosemgrep 주석을 정책과 다르게 다뤘어요)", name)
		}
	}
	// Semgrep may speak only of planted files in the canary folder.
	for _, seen := range []map[string]int{k.reportedSet(), k.scannedSet()} {
		for _, name := range sortedKeys(seen) {
			if _, planted := k.c.files[name]; !planted {
				k.fail("Semgrep 이 심지 않은 파일 %s 를 확인용 폴더에서 봤다고 해요", clean(name, 120))
			}
		}
	}
	if len(k.problems) == 0 {
		return ""
	}
	return "확인용으로 심어 둔 파일이 예상대로 검사되지 않아서 이번 Semgrep 실행을 믿을 수 없어요: " + strings.Join(k.problems, "; ")
}

func (k *canaryCheck) reportedSet() map[string]int { return k.reported }

func (k *canaryCheck) scannedSet() map[string]int {
	out := make(map[string]int, len(k.scanned))
	for name := range k.scanned {
		out[name] = 1
	}
	return out
}

func sortedKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
