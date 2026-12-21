// Package coverage answers the one question a gate can answer for certain: is there a requirement that nobody
// examined? "No vulnerabilities" cannot be proven; "no requirement left unexamined" can (docs/architecture.md §7).
//
// # What is judged
//
// The requirements of published standards are held, word for word, as data files in the standards package
// (ASVS, WSTG, API Security Top 10, MASVS; README.md there names every source and digest). The configuration
// selects standards (coverage.standards). For every control of a selected standard the judgement gives exactly
// one status:
//
//	failed          a check mapped to the control reported a problem
//	passed          a proven check that is full evidence for the control ran and found nothing, and no check
//	                mapped to the control failed, ended in an error or is missing from the results
//	attested        not passed, and a person's "verified" statement is in force
//	not_applicable  not passed, and a person's "not_applicable" statement is in force
//	expired         not passed, and the last day of the person's statement is over
//	unmapped        none of the above — with the reason: no check is mapped (no_check), the mapped checks left
//	                no evidence (no_evidence), only partial evidence passed (partial_only), a mapped check ended
//	                in an error (check_error) or left no outcome in the results (check_missing)
//
// With coverage.enforce, every unmapped and every expired control is a finding of kind "coverage" and severity
// "high", which blocks under the default policy. Without it the matrix is produced, a note says how many
// controls are open, and no finding is made.
//
// # Inputs
//
// Evaluate is a pure function: no file, no network, no clock. It takes the catalogue, the selectors, the
// descriptions of the providers (every check declares the controls it is evidence for in
// engine.CheckSpec.Controls, as "<standard>:<id>", with a trailing "~" for partial evidence), the results of
// the run, the attestations and the moment of the judgement. The same input gives the same matrix byte for
// byte, in whatever order providers and results are handed over.
//
// Selectors (coverage.standards) are "<standard>" for every control or "<standard>@<level>" for the controls
// of that level and of every lower one, for example "asvs-5.0@L2". A standard id ends at the first ":" of a
// reference, so control ids keep the colons of their standard ("api-top10-2023:API1:2023").
//
// # The attestations file
//
// What cannot be automated is stated by a person, in the file coverage.attestations names:
//
//	version: 1
//	attestations:
//	  - control: asvs-5.0:6.4.3        # exactly one control, written as the catalogue writes it
//	    status: verified               # or not_applicable
//	    evidence: "what was examined and where the proof is"   # mandatory for verified, 10 to 1000 characters
//	    by: "who stands for the statement"                     # 1 to 100 characters
//	    date: 2026-11-30               # the day of the verification
//	    expires: 2027-05-31            # the last day the statement counts; at most one year after date
//	  - control: masvs-2.1:MASVS-RESILIENCE-1
//	    status: not_applicable
//	    reason: "why the control does not apply to this system"  # mandatory for not_applicable
//	    by: "who"
//	    date: 2026-11-30
//	    expires: 2027-05-31
//
// The file is read from the policy folder and from nowhere else (ReadAttestations). When a pull request is
// examined the policy folder is a copy taken from the base branch (engine.Env.PolicyDir): a change under review
// cannot attest its own requirements. An attestations file inside the examined tree has no effect.
//
// # Decisions taken on the strict side
//
//   - A failed check fails every control it is mapped to, fully or partially, proven or experimental. No
//     attestation overrides a failure.
//   - Only a proven check that is full evidence can pass a control, and only when no other check mapped to the
//     same control failed, ended in an error or is missing. A check that was skipped, switched off, not
//     applicable or experimental is not evidence. A recorded "pass" does not count when the run it belongs to
//     did not end well, when the check has findings, or when its status is a word nobody knows.
//   - A check that is described and has no outcome in the results is missing: deleting the result file of a
//     failing provider must not let another provider's pass stand alone.
//   - Partial evidence never passes a control by itself. It needs a person's "verified" statement, and the
//     status is then "attested", not "passed".
//   - "Not applicable" expires like every other statement: a system changes, and "we have no file upload" is
//     true only until somebody adds one. No statement is valid for more than a year after its date.
//   - A statement counts during the whole of its last day in UTC and not one second longer (the rule of
//     config.Date.ExpiredAt). A day of verification is "in the future", and an error, when it has not begun
//     anywhere on Earth yet (UTC+14).
//   - A mapping to a control the catalogue does not hold is an error of the whole judgement, for every
//     standard of the catalogue and not only the selected ones. So is an unknown selector.
//   - In the attestations file: unknown and repeated keys, anchors, aliases, merge keys, tags, a second
//     document, a value of another type ("expires: never", "by: 123"), a control in another case or with space
//     around it, a control named twice, a wildcard or a chapter in place of a control. One bad entry makes the
//     whole file unusable; nothing is dropped or repaired.
//   - All problems of a file or of the mappings are reported together, bounded to 20 spelled out, with the
//     exact count.
//
// # Volume
//
// A standard that was just switched on can have hundreds of controls without evidence. Under one finding id
// the first MaxFindingsPerGroup controls of a standard are reported one by one, with the control in
// Location.Resource; the rest are reported in one more finding that says how many they are and lists every one
// of them in its Controls. A note on the result says so. The matrix always holds every control.
//
// # What this package does not examine
//
//   - Whether a mapping is true. That a check really is evidence for the control it names is a claim of the
//     check's author, reviewed by people; this package verifies only that the control exists.
//   - Whether an attestation is true, and who wrote it. The evidence text is recorded, not followed or checked.
//   - Which findings made a check fail. A failed check fails all the controls it is mapped to, also those its
//     findings have nothing to do with; the controls listed on a single finding are not consulted.
//   - What the policy did with a finding. A control whose check failed stays "failed" in the matrix when the
//     policy exempts the finding (policy.ignore, a baseline).
//   - Whether the results belong to the tree and the revision being judged, and whether every stage ran: the
//     caller hands over the providers it expects, and a check of a provider that is not listed is not missed.
//   - How many results a provider should have left. A provider that runs once per image leaves one result per
//     image, and nothing here says how many images there were: when the result of one image is absent, the
//     outcomes of the others stand. Only a check with no outcome at all is missing.
//   - Results of providers that are not described: they are named in a note and are evidence for nothing.
//   - Whether the policy folder really is the copy from the base branch. The attestations are read from the
//     folder the caller names; a caller that names the examined tree lets the tree attest itself. (The engine
//     never takes the tree on its own: given no policy folder, the attestations file cannot be read and the
//     run ends in an error.)
//   - Whether the judgement is asked for at all. secgate scan always runs it last (it cannot be chosen with
//     --only or --skip, and providers.coverage is refused); a caller that runs the providers without the
//     command line and never calls this package has no judgement, and the gate has to count a missing
//     coverage result as a failure (policy.required).
//   - Whether a data file says what the standard says. This package checks the structure of a data file; that
//     the text is the published one rests on the digests pinned in the standards package and on the generator
//     described in its README.md.
//   - The fourth part of the design's coverage promise, the API routes (docs/architecture.md §7 item 4): that
//     belongs to the routes provider and the red-team engine. Nothing but the outcomes of checks is read from
//     a result.
//
// Each of these limits is pinned by TestKnownGaps.
package coverage
