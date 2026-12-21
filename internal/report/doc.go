// Package report turns the results of a run and the decision of the gate into what people and GitHub read:
// a Korean Markdown summary (the job summary of a workflow step, the body of a pull-request comment or of an
// issue), SARIF 2.1.0 files for GitHub code scanning, and workflow annotations.
//
// It only renders. Every function takes values and returns bytes or writes to an io.Writer; nothing here
// opens a file, reads the environment, starts a process or talks to a network (TestOnlyRenders holds the
// imports of the package to that). The output depends on the input alone and is the same, byte for byte,
// for the same input, whatever order the results and findings arrive in. Posting a comment, uploading a
// SARIF file and printing annotations to the log of a step are the caller's.
//
// # What is rendered
//
// Summary, with JobSummary and Comment for the two places it goes to, writes the summary. The verdict comes
// first, then, in this order: what stops the deploy (severity, title, place, id, provider and check, what the
// gate decided and why, what to do); what could not be judged (the errors of the decision and the checks
// that did not happen as they were supposed to); what was not examined (the findings of kind "gap"); the
// warnings; the exceptions in use, expired and unused, and the baseline; the counts; what ran; what the
// providers noted. Somebody who reads only the summary can act on it.
//
// The summary is a list of sections behind the Section interface. The renderer lays out what a section
// builds and decides what fits; a section of another package — the coverage matrix — is added through
// SummaryOptions.Sections without a change here. Such a section is made of the same pieces: Static, Code,
// Number, Join, Sep, Link, and a Table whose rows hold numbers (Row) or pieces (Cells).
//
// SARIF writes the findings for GitHub code scanning, one run for each result that finished, and Annotations
// writes the most important findings as ::error, ::warning and ::notice lines.
//
// # Text that somebody else wrote
//
// Every text of a finding, of a result and of the configuration is written by somebody else: a scanner
// reports what is in a dependency's advisory, in a file name, in a commit message, in the response of a
// server under test. Rendered carelessly, such text forges a verdict, hides an entry, mentions people,
// loads an image from a server that then knows who looked, or runs a command of the workflow runner.
//
// The package does not look for dangerous text. It gives untrusted text no way into the output other than
// through a function that makes it harmless for the format in question, and it uses types to hold itself to
// that:
//
//   - clean (text.go) is the first step for every format. It returns a value of type line: one line of
//     characters that are displayed. Line ends and all white space become one space; what is not displayed —
//     controls, the escape character, bidirectional controls, zero-width and other default-ignorable
//     characters, variation selectors, tag characters, private-use and unassigned code points, invalid
//     UTF-8 — becomes one U+FFFD per run, and so does a combining mark that has no character of the same
//     text to sit on (at the start, after white space, after something replaced) and every mark after the
//     fourth in a row: a mark must not be drawn on what the renderer wrote. The text is cut to a bound, at
//     a character, with "…". Which characters are displayed is decided by Go's Unicode
//     tables (an allow-list), not by a list of known bad ones. clean reads the input only as far as the
//     bound needs, so the size of a text costs nothing. It also breaks up "##[", which the runner of GitHub
//     Actions reads as a command wherever it stands in a line of a log.
//
//   - Markdown (markdown.go) is an opaque type. A value is made from text written in the source code
//     (Static, whose parameter type only an untyped constant satisfies), from a number, or from untrusted
//     text by Code — and Code puts the cleaned text into a code span, the one construct of Markdown inside
//     which nothing has a meaning: no emphasis, link, image, HTML, entity, mention, issue reference, emoji
//     name or address is recognised there. The delimiter is one backtick longer than the longest run in the
//     text, so the text cannot close the span. Untrusted text is never escaped with backslashes. In a
//     table cell, which ends at every "|" even inside a code span, a "|" of the text is written as "/".
//     Every line of a summary begins with characters the renderer wrote.
//
//   - sarifText and sarifURI (sarif_text.go) are the only types the structures of a SARIF document have for
//     text. encoding/json does the JSON; on top of clean, "](" is broken up, because SARIF defines
//     "[text](target)" as a link in every plain-text message and has no escape for it, and "{" and "}" are
//     doubled in message strings, where they mark placeholders. A path becomes a relative URI with every
//     byte outside the unreserved set percent-encoded.
//
//   - cmdValue (annotations.go) is a value escaped for a workflow command, exactly as GitHub's toolkit
//     escapes it (actions/toolkit, packages/core/src/command.ts: escapeData, escapeProperty). Every line of
//     Annotations begins with the renderer's own "::error ", "::warning " or "::notice ".
//
// TestTrustBoundary reads the source of the package and fails when a conversion to one of these types
// stands anywhere but in the file that neutralises text for it. The fuzz tests and the tables of attack
// texts then check the outcome for each format: no line of annotations that is not one complete command of
// the three kinds; in a summary nothing outside a code span that the renderer did not write, and no
// backtick string without its partner; SARIF that is valid JSON with visible one-line text in every string.
//
// Credentials are masked before a finding gets here (by the engine). This package does not rely on that for
// anything above and does not undo it: a masked value is rendered as the mask.
//
// # Decisions on the strict side
//
// The verdict shown is the decision's. Without a decision, or with a verdict that is none of pass, blocked
// and error, the summary says "error". When the verdict contradicts the lists of the same decision (a pass
// with findings that block), the summary says so in its first lines instead of passing the verdict on
// alone; the same goes for counts that contradict the list.
//
// An outcome that is none of the five the policy knows is treated as blocking, as the policy treats it; a
// severity that is none of the five is listed first, not last, and shown as the worst in SARIF.
//
// The section of what was not examined is part of every summary, also of an empty one and of one cut to its
// limit: its heading, its count and the line that says how many entries are missing are never left out.
//
// What the reports do with a finding:
//
//	outcome     summary                         SARIF level                   annotation
//	block       "배포를 막는 문제"              error                         ::error
//	warn        "경고"                          warning                       ::warning
//	record      counted only                    note                          ::notice
//	ignored     "예외와 기준선", by rule        by severity, with suppression none
//	baselined   "예외와 기준선", one line each  by severity, with suppression none
//	(unknown)   as block                        error                         ::error
//
// "By severity" is error for critical and high, warning for medium, note for low and info: a finding the
// gate did not judge keeps the level its severity gives it, so that a viewer that ignores suppressions does
// not show an excepted critical finding as a note. A finding of kind "gap" is listed under what was not
// examined, whatever its outcome, and counts among what blocks when it does.
//
// A clean pass still shows what ran (every result with its checks), what was not examined, the exceptions
// in use and the counts; only the sections that would be empty lists of findings are left out.
//
// Order: findings are listed as core.SortFindings orders them — most severe first, then provider, id and
// place — by the severity the gate judged with; fingerprint, title and the whole content settle what that
// leaves open. Results are listed by provider, stage and target. The errors of the decision and the problems
// of providers keep the order the decision gives them, the problems that block first.
//
// # Limits
//
// A job summary may hold 1 MiB per step ("Job summaries are isolated between steps and each step is
// restricted to a maximum size of 1MiB", GitHub Docs, Workflow commands for GitHub Actions; the runner
// refuses a larger file, actions/runner, src/Runner.Worker/FileCommandManager.cs). The body of a comment or
// an issue may hold 65,536 characters; GitHub's documentation does not state this limit, its API reports it
// ("Body is too long (maximum is 65536 characters)"), and what it counts is not documented. Summary
// therefore counts bytes of UTF-8, which is never more lenient.
//
// A summary never exceeds its limit and is never cut inside an entry. The headings, leads and tables of all
// sections are always there. Entries are added while they fit: first every section in turn gets one entry,
// three times over, then the rest, section by section. Entries that do not fit are left out whole from the
// end of their section — the least severe first — and the section says "길이 제한 때문에 N건 가운데 M건은 여기에
// 싣지 못했어요" and where the complete list is. SummaryReport names every section that was cut.
//
// Summary returns an error, not a shorter summary, when the limit is below MinSummaryBytes (8,192 bytes) or
// when the parts that are never cut do not fit the limit. The default sections need about 5,000 bytes for
// those parts at the most (TestSkeletonFitsTheSmallestLimit); sections of the caller's own can need more.
//
// GitHub takes a SARIF file of at most 10 MB gzip-compressed, with at most 20 runs, 25,000 results per run
// of which it keeps the 5,000 most severe, 20 tags per rule of which it shows 10, and descriptions of at
// most 1,024 characters (GitHub Docs, SARIF support for code scanning). SARIF writes more files when there
// are more than 20 runs, keeps the 5,000 most important results of a run by default (what blocks first,
// then by severity), writes at most 10 tags, and measures every file as it is uploaded — gzip, then Base64 —
// against 10,000,000 bytes, dividing runs between files before it leaves results out. Everything left out
// is listed in SARIFReport and noted inside the run it is missing from.
//
// The severity GitHub shows for a rule comes from properties.security-severity ("over 9.0 is critical, from
// 7.0 to 8.9 is high, from 4.0 to 6.9 is medium and from 0.1 to 3.9 is low", same page). The rule gets 9.5,
// 8.0, 5.5 or 2.0 for the worst severity among its findings and no score when that is info.
//
// partialFingerprints carries the fingerprint of the finding under "secgateFingerprint/v1" and, unless
// SARIFOptions.NoLineHash is set, under "primaryLocationLineHash", the only fingerprint GitHub reads. With
// it an alert follows the finding as secgate identifies it; the price is one warning in the log of GitHub's
// upload action for every result whose file is in the checkout, because the action would have computed
// another value from the text of the line (github/codeql-action, src/fingerprints.ts). With NoLineHash the
// action computes the value itself, and findings of one rule that point at the same line become one alert.
//
// A run is named after what GitHub tells analyses apart by: the tool "secgate-<provider>" and the category
// "secgate/<provider>/<stage>[/<target>]/", with every part reduced to lower-case letters, digits and "-".
//
// A result that ended in an error, or one of whose checks did, gets no run: GitHub closes the alerts an
// upload for the same tool and category no longer contains, and a run that did not finish knows nothing of
// the alerts it did not get to. A result that had nothing to examine gets an empty run, which is what
// closes the alerts of the past. Two results that would be the same run for GitHub are both left out.
//
// A finding that is not in a file of the repository (an image, an address, a cloud resource, or a path this
// package cannot use) is attached to SARIFOptions.AnchorPath at line 1 when the caller gives one, with its
// real place in the message; otherwise it is left out of SARIF and reported, because GitHub does not show a
// result without a location in a file. In annotations such a finding has no file and its place in the text.
//
// # Checking the SARIF files
//
// The tests check every file they render for the structure the specification and GitHub ask for; that check
// is the package's own reading of SARIF 2.1.0, not the schema. The official JSON Schema is consulted only on
// request: TestSARIFAgainstTheSchema runs when the environment variable SECGATE_SARIF_VALIDATOR names a
// validator command — its words, separated by spaces, then the path of one file; status 0 means valid — and
// is skipped otherwise. Only that test reads the variable; the package reads nothing from the environment.
//
// # What this package does not examine
//
// Each of these is pinned by TestKnownGaps.
//
//   - It does not check the decision against the results. It renders the verdict it is given and points out
//     contradictions inside the decision, but it does not judge again and does not notice a decision that
//     was made from other results; SARIF only reports findings it cannot match.
//   - It does not mask credentials. A secret that reaches it in a text is shown.
//   - It does not show a text in full. Every text is cut to a bound (a title to 300 characters); the rest is
//     in the result files only.
//   - It does not say which character it replaced. A zero-width joiner in a Persian or Indic word or in an
//     emoji sequence, a variation selector and a control character all become U+FFFD, text with more
//     than four combining marks in a row loses the rest of them, and a combining mark at the start of a
//     text or after a space (the usual way to show a mark on its own) is replaced as well. Runs of more
//     than six backticks are shortened in Markdown, and in a table cell "|" is shown as "/".
//   - It does not detect text that only looks like something else: letters of another script that resemble
//     Latin ones, or a title that reads like a verdict. Such text is shown as it is, inside a code span.
//   - It was not tested against a Markdown renderer, GitHub's included. The properties above are checked
//     against the code-span rule of CommonMark with a scanner of the package's own, and the bound on
//     backtick runs against the source of GitHub's parser (github/cmark-gfm, src/inlines.c, MAXBACKTICKS).
//   - It does not know which unit GitHub counts a comment in. Counting bytes can leave up to two thirds of
//     the room unused for Korean text.
//   - SARIF: a finding without a file is left out unless an anchor is given; results beyond the limits are
//     left out, and GitHub then shows their alerts as fixed until they fit again; findings of a run that did
//     not finish do not reach code scanning at all; columns are not written. GitHub's documentation does not
//     mention suppressions, so an excepted finding may be shown as an open alert. Go's gzip does not produce
//     the bytes of the upload action's, so the size is measured against the strictest reading of the limit
//     instead of the exact one. No limit on the uncompressed size is documented, and none is enforced.
//   - Annotations: GitHub shows only some annotations per step and does not document how many; the caller
//     chooses the number. The length an annotation may have is not documented either.
//   - Findings that are only recorded are counted in the summary, not listed.
package report
