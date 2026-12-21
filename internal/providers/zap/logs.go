package zap

import (
	"bufio"
	"bytes"
	"regexp"
	"sort"
	"strings"
)

// What ZAP says about its own run, read from its standard output (the Automation Framework's progress) and from
// its log file (zap.log in its home directory). Both are bounded on reading; a log secgate could not read to the
// end is itself reported, because a rule that failed would be written there.

const maxLogBytes = 16 << 20

// runLog is what the progress output and the log say.
type runLog struct {
	PlanSucceeded bool     // "Automation plan succeeded!"
	PlanFailed    bool     // "Automation plan failures:" or a job error
	Terminated    []string // jobs stopped by their time limit ("Job activeScan terminated")
	JobErrors     []string // error lines of the plan (bounded)
	RuleErrors    []string // scan rules that logged that they could not run or failed (class names)
	OtherErrors   int      // other ERROR lines of zap.log
	LogTruncated  bool
}

var (
	terminatedLine = regexp.MustCompile(`^Job ([A-Za-z-]{1,40}) terminated\b`)
	// A scan rule's class logging a warning or an error, as in
	// "... [ZAP-ActiveScanner-1] WARN  DomXssScanRule - Skipping scanner, failed to start browser: ...".
	ruleLogLine = regexp.MustCompile(`\b(WARN|ERROR)\s+([A-Za-z0-9_$.]{1,120}(?:ScanRule|Scanner|ScanRules|AbstractPlugin|PluginPassiveScanner))\b\s*-\s*(.*)$`)
	errorLine   = regexp.MustCompile(`\bERROR\s+[A-Za-z0-9_$.]{1,120}\s+-\s`)
)

// readProgress reads the Automation Framework's standard output.
func readProgress(stdout []byte, into *runLog) {
	sc := bufio.NewScanner(bytes.NewReader(stdout))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "Automation plan succeeded!":
			into.PlanSucceeded = true
		case strings.HasPrefix(line, "Automation plan failures:"):
			into.PlanFailed = true
		case strings.HasPrefix(line, "ERROR ") || strings.HasPrefix(line, "Job ") && strings.Contains(line, " error"):
			into.PlanFailed = true
			if len(into.JobErrors) < 10 {
				into.JobErrors = append(into.JobErrors, clipText(oneLine(stripControls(line)), 300))
			}
		}
		if m := terminatedLine.FindStringSubmatch(line); m != nil && !contains(into.Terminated, m[1]) {
			into.Terminated = append(into.Terminated, m[1])
		}
	}
	if sc.Err() != nil {
		into.LogTruncated = true
	}
}

// readZapLog reads zap.log for scan rules that could not do their work.
func readZapLog(data []byte, truncated bool, into *runLog) {
	if truncated {
		into.LogTruncated = true
	}
	rules := map[string]bool{}
	for _, raw := range bytes.Split(data, []byte("\n")) {
		line := string(raw)
		if m := ruleLogLine.FindStringSubmatch(line); m != nil {
			// A WARN of a rule is only a failure when it says it skipped or failed; an ERROR always is.
			msg := strings.ToLower(m[3])
			if m[1] == "ERROR" || strings.Contains(msg, "skipping") || strings.Contains(msg, "failed") || strings.Contains(msg, "exception") {
				short := m[2][strings.LastIndexByte(m[2], '.')+1:]
				rules[short] = true
			}
			continue
		}
		if errorLine.MatchString(line) {
			into.OtherErrors++
		}
	}
	for r := range rules {
		into.RuleErrors = append(into.RuleErrors, r)
	}
	sort.Strings(into.RuleErrors)
	if len(into.RuleErrors) > 50 {
		into.RuleErrors = into.RuleErrors[:50]
	}
}
