// Package semgrep examines first-party source code for weaknesses with Semgrep (check sast.code).
//
// # How Semgrep is run
//
// Semgrep never reads the examined tree. The engine's walk says which files belong to the tree (Git-tracked
// files and untracked files outside tool folders, minus the configuration's exclude); each is read through the
// engine (bounded by engine.MaxFileBytes) and copied, byte for byte, into a private folder, the stage:
//
//	stage/.semgrepignore            secgate's own, holding only a comment
//	stage/t<random>/<tree paths>    the copy
//	stage/c<random>/…               the canary (canary.go)
//
// The pinned image (pins.json "semgrep", 1.190.0, by digest) runs through toolchain.RunContainer with the
// toolchain's defaults unchanged: no network, read-only root file system, all capabilities dropped, no new
// privileges. The stage and the rule folder are mounted read-only; HOME points at the in-memory /tmp, where
// Semgrep keeps its settings file. The command line is
//
//	semgrep scan --json --verbose --metrics off --disable-version-check --oss-only --no-rewrite-rule-ids
//	       --no-git-ignore --max-target-bytes 0 --timeout <ruleTimeout> --timeout-threshold 0
//	       [--disable-nosem] --config /rules /src
//
// with SEMGREP_ENABLE_VERSION_CHECK=0 and SEMGREP_SEND_METRICS=off in its environment.
//
//   - --verbose: without it the report has no "paths.skipped" list, and files Semgrep passed over are only
//     counted on its log (E, out1.json vs out2.json).
//   - --disable-version-check: without it, and without a network, a run waits about two minutes for the
//     version server before it scans (E: 2 min 1 s with, 11 s without).
//   - --no-rewrite-rule-ids: otherwise a rule id gets the rule file's folder as a prefix ("rules.py-eval"), and
//     the id would depend on secgate's file layout (E). The report's ids are then exactly the validated ones;
//     a result naming any other id makes the run not count.
//   - --max-target-bytes 0: the default (1 000 000 bytes) skips larger files (E, out1.json: "Files larger than
//     1.0 MB: 1"). secgate's own bound (8 MiB, engine.MaxFileBytes) applies instead, and a source file above
//     it is reported as a gap.
//   - --timeout-threshold 0: by default a file is dropped after three rules timed out on it. Every timeout is
//     reported anyway (gap.sast-partial), so there is nothing to gain from dropping the file.
//   - --oss-only and --metrics off: nothing is sent anywhere and the commercial engine is never asked for; a
//     report that says another engine ran does not count.
//   - --no-git-ignore: the stage holds no ".git", so Semgrep does not treat it as a repository; a ".gitignore"
//     there had no effect in the experiment without the flag either (E TestCanaryCatchesMisconfiguredRuns). The
//     flag stays as a second line; the canary holds a ".gitignore" naming everything.
//
// # Which files Semgrep would leave out, and what is done about each
//
// What the pinned version does, found by experiment (E, scratch experiments and the stored runs in
// testdata/runs) and from the enumerations in its report schema (S, semgrep_output_v1.py in the image):
//
//   - Without a ".semgrepignore" at the top of the project Semgrep applies a built-in list of ignored paths
//     (tests, node_modules, vendor, build output and more; E: with the stage's own file removed, the canary
//     below "tests/" is not scanned — TestCanaryCatchesMisconfiguredRuns, "default ignore list back in
//     force"). With an ignore file at the top the list is not applied (E out1.json: "tests/" and
//     "node_modules/" were scanned). The stage's own file switches the list off, and the canary below
//     "tests/", "node_modules/" and a dot-folder proves it on every run.
//   - A ".semgrepignore" in any folder of the scanned tree is obeyed, not only at the top (E out2.json:
//     sub/.semgrepignore hid sub/s.py). The tree's ignore files are therefore not copied unless
//     policy.suppressions is "honor" (see env.HonorSuppressions); a note counts them.
//   - "nosemgrep" comments (also "nosemgrep: <rule>") hide a finding on their line. --disable-nosem reports it
//     (E out2.json, stored run "hostile": src/nos.py and src/nos_rule.py are reported). The canary's nosem.py
//     must be reported, or the run does not count. With suppressions honoured the flag is left out and the
//     canary's nosem.py must not be reported. Semgrep's report marks nothing as suppressed in either case
//     ("is_ignored" was absent in every recorded run).
//   - Files above the size limit: see --max-target-bytes.
//   - Text stored as UTF-16 or UTF-32, and UTF-8 text that starts with a byte-order mark, is listed as scanned
//     and yields nothing — no finding, no error (E out2.json: bom.py, utf16.py). Such files are put on the stage
//     as UTF-8 without the mark (internal/textenc); every line stays where it was, so line numbers are those of
//     the original. A note counts them. Text with bytes that are not UTF-8 (Latin-1) is examined as it is (E).
//   - A file that cannot be parsed in full is reported in "errors" (PartialParsing, Syntax error, …) and, for a
//     failed analysis, also in "paths.skipped" with reason analysis_failed_parser_or_internal_error (E). Both
//     become one gap per file (gap.sast-partial). A rule that runs out of time or memory on a file does the
//     same (E out2.json: "Timeout" on a 1.6 MB file with a 5 s limit).
//   - Every other entry of "paths.skipped" — whatever the reason (S SkipReason: binary, minified, too_big,
//     Dotfile, Gitignore_patterns_match, …) — is a gap (gap.sast-skipped). Minified files are not excluded
//     unless --exclude-minified-files is given, which it is not (S --help; E the stored run scans app.min.js).
//   - A rule Semgrep did not run is listed in "skipped_rules" (S) and becomes a gap (gap.sast-rule-skipped).
//   - A warning that names no file becomes a gap (gap.sast-scanner-warning). Any other error that does not
//     concern one file — a rule that does not parse, an unknown language, a missing plugin, a fatal error,
//     any error of level "error" that is not about one file — makes the run not count.
//
// What secgate leaves out itself, and reports:
//
//   - a file whose name has a control character, a direction control or other format character, a line or
//     paragraph separator, bytes that are not UTF-8, or a backslash: not handed over, reported under an
//     escaped name (gap.sast-name);
//   - a symbolic link, a Windows junction (which Go reports as an irregular entry), or another special file:
//     the engine's walk passes over these without a word; a second walk reports each one (gap.sast-link);
//   - a source file above engine.MaxFileBytes or one that cannot be read (gap.sast-too-large,
//     gap.sast-unreadable). Other files that cannot be read are counted in a note.
//
// # The canary
//
// Planted with a random token in its file contents and folder name, so no file of the tree can imitate it:
// plain.py, tests/test_canary.py, node_modules/pkg/canary.py, .hidden/canary.py, nosem.py (with a nosemgrep
// comment) and a .gitignore naming everything; with suppressions honoured also ignored/canary.py and a
// .semgrepignore naming it. A planted rule (secgate.canary) matches only the token. A run counts only when every
// planted .py file is listed as scanned, the planted rule matched each exactly once at line 1 — nosem.py not at
// all when "nosemgrep" is honoured, ignored/canary.py neither scanned nor matched — Semgrep reported no error on
// a planted file, and the report names no file of the canary folder that was not planted. The planted rule
// matching a file of the copy makes the run not count. Findings of configured rules on planted files are
// dropped.
//
// # Rules
//
// Semgrep's registry ("p/default", "auto", …) needs the network, which the container does not have, and the
// rules in it are under the "Semgrep Rules License v1.0" (https://semgrep.dev/legal/rules-license, linked from
// the LICENSE of github.com/semgrep/semgrep-rules): use for one's own internal business purposes only, no
// distribution, no making them available to others as a service. No such rule is shipped or fetched.
//
// The rules that run are:
//
//   - The rules secgate ships (rules/*.yaml, embedded), unless "builtin: false": seven rules written for
//     secgate — Python eval/exec, subprocess with shell=True, pickle; JavaScript/TypeScript eval and
//     new Function, child_process exec; Go shell commands and InsecureSkipVerify. Each has must-catch and
//     must-not-catch examples in testdata/rules, checked against the real Semgrep (TestBuiltinRules).
//   - The rule files the configuration names ("rules"), relative to the policy folder — outside the tree when
//     a pull request is examined. A path that leaves the policy folder, absolutely or through a link, is
//     refused, and so is a rule folder holding anything but folders and regular files (a link, a Windows
//     junction). Nothing is read from the examined tree unless the configuration names a path in it.
//
// Every rule file is read strictly before Semgrep sees it: one YAML document, the single top-level key
// "rules", a non-empty list of mappings with a plain-text "id" ([A-Za-z0-9][A-Za-z0-9._-]{0,199}); no
// duplicate key at any depth, no alias, no merge key; at most 4 MiB a file, 500 files, 5000 rules. Ids are
// unique across files, and configured rules may not use the prefix "secgate.". Semgrep gets exactly the
// validated bytes. A run with no rule at all is an error, never a pass.
//
// # The report
//
// The JSON report is read strictly (output.go): valid UTF-8, one value, no duplicate key at any depth, at most
// 64 levels deep, no field that the pinned version's schema does not have, and none of the fields that only
// commercial products write (sca_info, secret_hash, historical_info, subprojects, mcp_scan_results,
// explanations). Every enumerated word must be one of the pinned version's. The version must be 1.190.0.
// Every path in it must be a staged file or a canary file; the exit code must be 0; output beyond 256 MiB
// is a failure. A finding in a file not listed as scanned makes the run not count.
//
// # Findings
//
// A finding keeps the rule id as its ID. Severity: CRITICAL → critical; ERROR, HIGH → high; WARNING,
// MEDIUM → medium; INFO, LOW → low; INVENTORY, EXPERIMENT → info (and said so). Confidence comes from
// metadata.confidence (HIGH, MEDIUM, LOW; another word makes the report unacceptable). CWE ids are taken from
// metadata.cwe ("CWE-<n>" at the start of an entry), OWASP entries go into the description, and
// metadata.references only when it is a plain http(s) address. The title names only the rule; the rule's
// message, which Semgrep fills with code of the tree, goes into the description, which the engine masks, after
// control characters are removed. Semgrep's own fingerprint needs a login ("requires login"); the anchor is a
// hash of the rule id, the matched bytes of the staged copy and the number of earlier identical matches in the
// file — the line number is left out, so a finding keeps its identity when code above it moves. The matched
// text never leaves the process. At most 5000 findings are kept; one gap counts the rest.
//
// Source files that Semgrep neither scanned nor skipped had no rule for their language. For the extensions in
// sourceExtensions that is one gap per extension (gap.sast-uncovered), unless "allowUncovered" names it; other
// files are counted in a note.
//
// # Settings (providers.semgrep)
//
//	rules:          []   rule files or folders, relative to the policy folder
//	builtin:        true run the rules secgate ships
//	ruleTimeout:    30   seconds one rule may take on one file (1–600)
//	allowUncovered: []   extensions (".sh") whose files no rule needs to examine
//
// # What this provider does not examine
//
// TestKnownGaps pins each of these down:
//
//   - Flows across files or functions: the open-source engine examines one file at a time; every result
//     says so in a note.
//   - Anything the rules do not look for. The seven shipped rules cover a handful of weaknesses in Python,
//     JavaScript/TypeScript and Go only; real coverage depends on the rule files the configuration adds.
//   - Registry rules: there is no network, and their licence forbids shipping them.
//   - A file counts as covered when any rule examined it; a configured rule that narrows itself with "paths"
//     is not checked file by file.
//   - Files that are not source code by sourceExtensions and that no rule examined: counted only.
//   - Code lost in syntax errors that Semgrep's parsers recover from without reporting anything: the stored
//     run's src/broken.py ("def f(:") has no error, and code after the error was still examined; whether
//     some recoveries drop code silently is not known.
//   - What a link or junction points to (reported, not examined).
//   - Characters of a UTF-16/32 file that are not valid in its encoding: replaced by U+FFFD in the copy.
//
// Not verified here: behaviour on Linux and macOS hosts (only Windows with Docker Desktop was available; the
// stage and the container are the same there, the file-name gap test runs only where such names can be made,
// and the symbolic-link test needs a privilege this machine did not give).
package semgrep
