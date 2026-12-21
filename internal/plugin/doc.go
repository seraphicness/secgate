// Package plugin is the host of secgate's plugins: checks written as separate programs, in another language
// or with heavy dependencies, that run as ordinary providers.
//
// # Protocol
//
// A plugin is started as "<plugin> run" and speaks protocol version 1 (ProtocolVersion) over its standard
// input and output, in frames: a 4-byte big-endian length followed by that many bytes of one JSON object.
//
//	plugin → host   hello    {"type":"hello","protocol":1,"plugin":"<name>","version":"<version>"}
//	host → plugin   request  {"type":"request","protocol":1,"plugin":"<name>","checks":[…],"files":N,"maxFindings":M}
//	host → plugin   file     {"type":"file","path":"<repository-relative>","size":S,"content":"<base64>"}   × N
//	host → plugin   end      {"type":"end"}
//	plugin → host   finding  {"type":"finding","check","id","severity","title","path","offset","length",
//	                          "description","remediation","evidence","confidence","cwe"}                × any
//	plugin → host   gap      {"type":"gap","check","id","path","reason"}                                 × any
//	plugin → host   done     {"type":"done","files":N}
//	plugin → host   error    {"type":"error","message":"…"}   instead of done, with a non-zero exit code
//
// The plugin gets the content of the files to examine, read by the host through engine.Env (confined to the
// tree, bounded by engine.MaxFileBytes); it never gets a path of the machine. The Rust side of the protocol is
// the crate plugins/secgate-plugin; plugins/proto-scan is a plugin built on it.
//
// # What the host refuses
//
// The plugin is a program like any scanner, and its answer is read like hostile input. Every departure from
// the protocol makes the run an error, and no finding of that answer is kept: an answer that breaks the
// protocol cannot be told apart from one that lost findings.
//
//   - The executable must have the SHA-256 written in the configuration (outside the examined tree). It is
//     copied into a private directory while being hashed, and the copy runs; toolchain.Run hashes the copy
//     again right before it starts. An unpinned, missing or changed executable does not run.
//   - It runs without a shell, in an empty directory of its own, with the sealed environment of
//     toolchain.Sealed (no PATH to other programs, proxies pointing at a closed port, no credentials of
//     secgate's environment; on Windows the few system variables a program needs to start), a throw-away
//     home, and the provider's time limit. Its process tree is killed when the time is up.
//   - Exit code other than 0, a crash, a time-out, standard output above (maxFindings+3) frames of 64 KiB,
//     more than 64 KiB on standard error: error. What it wrote on standard error is repeated in a note, five
//     lines at most, with characters that could mislead a reader replaced.
//   - The output must be exactly: hello first (same protocol version, same name as configured, a version made
//     of letters, digits, '.', '+', '-'), then findings and gaps, then done naming the number of files that
//     were sent, then nothing. A zero-length frame, a frame above 64 KiB, a frame cut short, more frames than
//     maxFindings+3, an unknown message type: error.
//   - Each message is read strictly: valid UTF-8, an object, no duplicate key at any level, keys exactly as
//     written in the protocol (encoding/json alone would match them without regard to case), no unknown key,
//     nesting of at most eight levels, integers where integers are due, nothing after the object.
//   - A finding names a check of the provider, an id of lowercase letters, digits, '.' and '-' that does not
//     start with "gap.", one of the five severities, a confidence, and the file and byte range (offset,
//     length ≥ 1) it is about, which must lie inside a file that was sent. Text is bounded (title 300,
//     description 2000, remediation 1200, evidence 800 characters, at most 12 CWE ids of the form CWE-n) and
//     refused when it carries a control character (line breaks only in description and remediation), a
//     format character (bidirectional controls, zero-width characters, the byte order mark) or a line or
//     paragraph separator. Text is refused rather than cleaned.
//   - The plugin cannot steer the gate. Its findings take the kind of their check; provider, fingerprint and
//     controls are the engine's; the anchor is computed by the host from the bytes the finding points at, so
//     the identity of a finding does not depend on what the plugin says about it. There is no message to set
//     the outcome of a check, to suppress or to change a verdict: a check passes only when the engine derives
//     it from an answer without findings.
//   - Findings and gaps together are at most maxFindings per run; more is an error (the SDK replaces what
//     would go over by one gap, so a working plugin never reaches the error).
//
// # Which files are sent
//
// Every regular file of the tree that the definition's Select chooses from its path and first 8000 bytes.
// Files that are not the project's own (Env.Foreign: Git's data, folders that tools fill and Git does not
// track) are left out; the configuration's exclude list applies only when the definition says so (it does
// not for proto-scan: a credential is a leak in any folder). Symbolic links are not followed. A file above
// engine.MaxFileBytes is not sent and becomes a gap (gap.file-too-large), as does a file that cannot be read
// (gap.file-unreadable). Files are sent in batches of at most batchBytes of content and 4096 files; each batch
// is one run of the plugin. More than 200000 files in all is an error.
//
// # Settings (providers.<id>)
//
//	path         the plugin executable: absolute, or relative to the folder of the policy files. Required.
//	sha256       its SHA-256, 64 lowercase hex digits. Required.
//	maxFindings  findings and gaps one run may report (default 1000, 1 to 100000).
//	batchBytes   content sent to one run (default 32 MiB, 1 MiB to 256 MiB).
//
// A provider without path and sha256 is not applicable (the reason says that it is not configured); with
// "enabled: true" it is an error. Only one of the two, or anything else wrong, is an error.
//
// # proto-scan
//
// NewProtoScan is the provider of the plugin plugins/proto-scan (check secret.binary-keys): private keys
// built into binary files — PEM blocks of private keys whose content is confirmed to be what the label says,
// and DER private keys (PKCS#8 plain and encrypted, PKCS#1, SEC 1, DSA, PKCS#12). A file is binary when its
// first 8000 bytes hold a NUL byte (Git's test) or its name ends in an extension of executables, libraries or
// key containers. The plugin's own documentation lists what it recognises and how.
//
// # What this package does not examine
//
// Pinned by TestKnownGaps (with a control each) and the tests named in brackets:
//
//   - keys in compressed data are not reliably found (deflated PEM is not; deflate keeps incompressible DER
//     partly verbatim, so a DER key sometimes is);
//   - text in UTF-16, bare base64 without PEM armour, raw key bytes without structure (a 32-byte seed);
//   - text files: a PEM key in a file with no NUL byte in its first 8000 bytes and no binary extension is not
//     sent — the text secret scanners (secret.files) are the check for those [TestSelection];
//   - files above engine.MaxFileBytes are not sent; they are reported as gaps, not examined [TestHostGaps];
//   - symbolic links and files that are not the project's own [walk];
//   - the plugin side: keys split into pieces, BER indefinite lengths, PEM blocks over 64 KiB, key formats not
//     listed (PuTTY, JWK, Java KeyStore's own format) — pinned by the plugin's tests (known_gap_*).
//
// The isolation of a plugin is that of toolchain.Run with a sealed environment: a barrier, not a sandbox. A
// plugin can still open a socket or read files of the machine of its own accord; that is why it must be pinned.
package plugin
