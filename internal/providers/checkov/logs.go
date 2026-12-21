package checkov

import (
	"regexp"
	"strings"
)

// Checkov's log on the error output is the only trace of much that it leaves out: a Terraform module it did not
// load, a Helm chart it could not render. With LOG_LEVEL=WARNING it writes warnings and errors, one record per
// line in the form of checkov/logging_init.py — "2026-12-21 00:36:25,063 [MainThread  ] [WARNI]  message" —
// followed by the lines of a traceback when there is one. Every record is given a meaning here (classify); a
// record that has none becomes a gap, never "all examined".

// logRecord is one record of Checkov's log.
type logRecord struct {
	level string
	// text is the first line of the message. Continuation lines (a traceback) are not kept: they can hold
	// text of the examined files.
	text string
}

var logLine = regexp.MustCompile(`^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} \[[^\]]*\] \[([A-Z]+)\] +(.*)$`)

// maxLogRecords bounds how many records are kept; the error output itself is bounded by the tool runner.
const maxLogRecords = 2000

// parseLog splits the error output into records. A line that is not a record and does not follow one — text a
// library printed on its own — is kept as a record of level "" so that it is classified like any other.
// overflow counts the records that were not kept.
func parseLog(stderr []byte) (records []logRecord, overflow int) {
	inRecord := false
	for _, line := range strings.Split(strings.ReplaceAll(string(stderr), "\r\n", "\n"), "\n") {
		if m := logLine.FindStringSubmatch(line); m != nil {
			inRecord = true
			if len(records) >= maxLogRecords {
				overflow++
				continue
			}
			records = append(records, logRecord{level: m[1], text: strings.TrimSpace(m[2])})
			continue
		}
		if inRecord || strings.TrimSpace(line) == "" {
			continue
		}
		if len(records) >= maxLogRecords {
			overflow++
			continue
		}
		records = append(records, logRecord{text: strings.TrimSpace(line)})
	}
	return records, overflow
}

// What a record means.
type logMeaning int

const (
	// logUnknown: nothing is known about the record. It is reported as a gap.
	logUnknown logMeaning = iota
	// logQuiet: the record says nothing about what was examined (its level is below a warning).
	logQuiet
	// logModuleDownload: a Terraform module was not downloaded (the network is off and downloads are not asked
	// for). source holds what Checkov names: "<source>:<version>".
	logModuleDownload
	// logModuleLoad: a Terraform module could not be loaded. source holds the source or path Checkov names.
	logModuleLoad
)

var (
	// terraform/module_loading/module_finder.py: the message ends with the hint about the flag.
	moduleDownload = regexp.MustCompile(`^Failed to download module (.+?) \(for external modules, the --download-external-modules flag is required\)$`)
	// terraform/module_loading/registry.py.
	moduleLoadVia = regexp.MustCompile(`^Module (.+) failed to load via <class '[A-Za-z0-9_.]+'> due to: `)
	// terraform/tf_parser.py.
	moduleUnable = regexp.MustCompile(`^Unable to load module - source: (.*), version: (.*), error: `)
	// terraform/module_loading/module_finder.py, for a registry module without a version (run: "list index out
	// of range").
	moduleUnableShort = regexp.MustCompile(`^Unable to load module \((.+)\): `)
)

// classify gives a record its meaning, and the module source it names when it is about a module.
func classify(r logRecord) (logMeaning, string) {
	switch r.level {
	case "DEBUG", "INFO":
		return logQuiet, ""
	case "WARNI", "ERROR", "CRITI", "":
	default:
		return logUnknown, ""
	}
	if m := moduleDownload.FindStringSubmatch(r.text); m != nil {
		return logModuleDownload, m[1]
	}
	if m := moduleLoadVia.FindStringSubmatch(r.text); m != nil {
		return logModuleLoad, m[1]
	}
	if m := moduleUnable.FindStringSubmatch(r.text); m != nil {
		return logModuleLoad, m[1]
	}
	if m := moduleUnableShort.FindStringSubmatch(r.text); m != nil {
		return logModuleLoad, m[1]
	}
	return logUnknown, ""
}
