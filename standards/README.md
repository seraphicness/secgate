# Standards catalogue

This folder holds the requirement lists of published security standards as data. The coverage judgement
(`internal/coverage`) reads them to answer one question: is there a requirement that nobody examined?

| File | Standard | Controls | Groups |
|---|---|---|---|
| `asvs-5.0.json` | OWASP Application Security Verification Standard 5.0.0 | 345 (L1 70, L2 183, L3 92) | 17 chapters, 80 sections |
| `wstg-4.2.json` | OWASP Web Security Testing Guide v4.2 | 97 | 12 categories |
| `api-top10-2023.json` | OWASP API Security Top 10, 2023 edition | 10 | none |
| `masvs-2.1.json` | OWASP Mobile Application Security Verification Standard v2.1.0 | 24 | 8 categories |

`standards.go` makes the files available to the engine (`standards.FS`); they are compiled into the binary.
`standards_test.go` pins the SHA-256 of every data file. `.gitattributes` keeps Git from rewriting their line
ends.

## Licence of the data

**The data files in this folder are not covered by the licence of the code.** They are extracts of works of
the OWASP Foundation and are licensed, by their authors, under the
[Creative Commons Attribution-ShareAlike 4.0 International License](https://creativecommons.org/licenses/by-sa/4.0/)
(CC BY-SA 4.0). That licence applies to the `*.json` files here and to nothing else in the repository.

What the licence asks for is carried by every data file itself, in its `license` member:

- `attribution`: the title of the work, the copyright notice of its authors, where it was taken from, and
  the name of the licence;
- `url`: the address of the licence;
- `changes`: a plain statement of what differs from the original (the licence requires changes to be
  indicated). The requirement text itself is never changed.

Whoever passes these files on, changed or unchanged, has to keep that attribution and has to pass them on
under the same licence. Two consequences are worth knowing before they come up:

- A program built from this repository contains the files. Shipping such a program is passing the files on;
  the attribution should travel with it (a notice file, or a command that prints it). The coverage matrix
  repeats the licence name and the attribution of every standard it shows, because it quotes requirement
  text.
- A report that quotes requirement text quotes CC BY-SA material.

This is the reading of the people who wrote the importer, not legal advice. The licence of each source was
read at the source on the day of retrieval: the licence file and the notice in the front matter of each
repository (ASVS: `LICENSE.md` and the frontispiece, "Copyright © 2008-2025 The OWASP Foundation"; WSTG:
`LICENSE` and the frontispiece, "Copyright (c) 2020 The OWASP Foundation"; API Security: `LICENSE` and
`0x01-about-owasp.md`, "Copyright © 2003-2023 The OWASP Foundation"; MASVS: `License.md`, the frontispiece,
"Copyright © The OWASP Foundation", and the licence id inside the release artefact).

## Sources

Retrieved on 2026-12-21. Each artefact is identified by its address, the commit the tag pointed to on that
day, and the SHA-256 of the downloaded bytes.

| Data file | Artefact | Tag → commit | SHA-256 of the artefact |
|---|---|---|---|
| `asvs-5.0.json` | `https://github.com/OWASP/ASVS/releases/download/v5.0.0_release/OWASP_Application_Security_Verification_Standard_5.0.0_en.json` | `v5.0.0_release` → `5cf9b032440be53ce345ab3c130fda46ba1ce7a2` | `bcdbec214d70abcfad9284a31d4f9e5134305831d628aad3aa85d7e26626cb35` |
| `wstg-4.2.json` | `https://raw.githubusercontent.com/OWASP/wstg/dd33419e10edb22b78d89325a6c2aad9f184e3a2/checklist/checklist.json` | `v4.2` → `dd33419e10edb22b78d89325a6c2aad9f184e3a2` | `12e11356b02fc9d6ea1b65554145e14dfdffceb9829ff9d93edf14d3654bdf3c` |
| `api-top10-2023.json` | `https://raw.githubusercontent.com/OWASP/API-Security/33cea37b2ffde3e2e62f6b5d79a029a22a846633/editions/2023/en/0x11-t10.md` | branch `master` on that day → `33cea37b2ffde3e2e62f6b5d79a029a22a846633` | `c396a9fc70a64ea6bccba608b482a99750f00f0ad6c283d6fbdd5c4d936040a3` |
| `masvs-2.1.json` | `https://github.com/OWASP/masvs/releases/download/v2.1.0/OWASP_MASVS.cdx.json` | `v2.1.0` → `8e133d09f4140518ed04cc254b18be9ff4990ffc` | `abedfcdf6cbd38ffa30a2ae6fc9f98ad7cddff59f0ad35932117559a2a27e0ae` |

Two more artefacts of the same releases are downloaded only to hold the main one against a second copy:

| Used for | Artefact | SHA-256 |
|---|---|---|
| ASVS | `https://github.com/OWASP/ASVS/releases/download/v5.0.0_release/OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json` | `8201b20eec2908c3380ac600c91c8ba746346fbb808859366abb232027532311` |
| MASVS | `https://github.com/OWASP/masvs/releases/download/v2.1.0/OWASP_MASVS.yaml` | `1175fe92ddb846c327b48f8efbd3fcb0148397cfb1ae0bb5a06f8c169e5e34a8` |

How "current" was decided, and what to watch for:

- **ASVS.** 5.0.0 is the newest release. The repository also has a release called `latest`: a build of the
  development branch that is rebuilt as the branch moves and that carries files with the same names as the
  5.0.0 artefacts and other content. It is not a release of the standard and is not what was taken. The
  digest above tells the two apart.
- **WSTG.** v4.2 is the newest stable release; the newer tags are marked as pre-releases. The machine-readable
  list is `checklist/checklist.json` in the tagged tree (the release has no artefact of its own).
- **API Security Top 10.** The repository holds the editions 2019 and 2023 and publishes no releases and no
  machine-readable list. The source is the table of the ten risks in the English text of the 2023 edition, at
  the commit the default branch pointed to on the day of retrieval.
- **MASVS.** v2.1.0 is the newest release. Its CycloneDX artefact holds every control with its statement and
  description.

## Format of a data file (`secgate.standard/v1`)

One JSON document:

```
schema     "secgate.standard/v1"
id         the name of the standard in secgate, e.g. "asvs-5.0"; the file is named <id>.json
title      the title of the standard
version    the exact version of the standard, as the source writes it
source     { url, release (when there is one), commit, sha256, retrieved }
license    { spdx, url, attribution, changes }
levels     the levels of the standard from lowest to highest; left out when it has none
groups     [ { id, parent (when it has one), title } ]; left out when the standard has none
controls   [ { id, group, level, title, text, details } ]; "group" exactly when the standard has groups,
           "level" exactly when it has levels, at least one of "title" and "text", "details" when present
```

A control is referred to as `<standard id>:<control id>`, for example `asvs-5.0:6.4.3` or
`api-top10-2023:API1:2023`.

The reader (`coverage.ParseStandard`) is strict, and its tests state every rule: unknown and repeated
members, a member name in another case, a second document, a control id used twice (also when only the case
differs), a control id that is also a group id, a group named before its parent, an unknown level or group,
empty text, text with space around it, and text holding control characters, invisible characters or
bidirectional controls are all errors. Every text is one line.

The bytes are fixed as well, so that a digest can pin a file:

- UTF-8 without a byte order mark, line ends are a single line feed, the file ends with one line feed.
- Line 1 is `{`. Then one line per member, indented by two spaces, in the order `schema`, `id`, `title`,
  `version`, `source`, `license`, `levels`; each ends with a comma.
- `  "groups": [`, then one group per line indented by four spaces, a comma behind each but the last, then
  `  ],`. The same for `  "controls": [`, closed by `  ]` without a comma. The last line is `}`.
- Every value on such a line is compact JSON with `, ` between members and elements and `: ` behind a name;
  members in the order given in the table above; characters outside ASCII written as themselves, not as
  `\u` escapes.

## Conversion

The conversion is done by a script, `standards.py` (Python 3, standard library only, about 290 lines). It is
kept outside this repository. This section describes it completely enough to write it again, and the digests
at the end tell whether a rewrite is faithful: the same sources and the same rules give the same bytes. It
downloads nothing and executes nothing it reads. It is run as

```
python -I -X utf8 standards.py <downloads folder> <output folder>
```

and expects the artefacts under these names inside the downloads folder, each in a folder of its own:

```
asvs-release/OWASP_Application_Security_Verification_Standard_5.0.0_en.json
asvs-release/OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json
wstg-repo/checklist_checklist.json
apisec-repo/editions_2023_en_0x11-t10.md
masvs-cdx/OWASP_MASVS.cdx.json
masvs-release/OWASP_MASVS.yaml
```

Before anything else it compares the SHA-256 of every artefact with the values above and stops when one
differs. Every text it copies is checked and never altered: it stops on empty text, on space around a text
and on any of the characters U+0000–U+001F, U+007F–U+009F, U+061C, U+200B–U+200F, U+2028–U+202E, U+2060,
U+2066–U+2069 and U+FEFF. It stops when control ids are not unique. `retrieved` is written as `2026-12-21`.

Rules per standard:

**ASVS** (`asvs-5.0`, version from the member `Version`, which has to be `5.0.0`; levels `L1`, `L2`, `L3`).
The artefact is `Requirements[]` (chapters) → `Items[]` (sections) → `Items[]` (requirements).

- Chapter: group with id = `Shortcode` (`V1` … `V17`), title = `Name`.
- Section: group with id = `Shortcode` (`V1.1`), parent = the chapter, title = `Name`. Groups are written in
  the order of the artefact, every chapter directly before its sections.
- Requirement: control with id = `Shortcode` without the leading `V` (`1.1.1`), group = the section's
  `Shortcode`, level = `L` followed by the member `L` (`1`, `2` or `3`), text = `Description`.
- The id without `V` is the form the standard defines for a requirement identifier,
  `<chapter>.<section>.<requirement>` (section "How to Reference ASVS Requirements" of the standard).
- Cross-check: the sequence of (chapter id, chapter name, section id, section name, requirement id,
  description, level) has to equal the sequence in `requirements[]` of the flat artefact (`chapter_id`,
  `chapter_name`, `section_id`, `section_name`, `req_id`, `req_description`, `L`).
- Not taken: the members `Ordinal` and `ShortName` of chapters, sections and requirements, the document's
  own `Name`, `ShortName` and `Description`, and everything of the standard that is not in the artefact
  (chapter introductions, the appendices).

**WSTG** (`wstg-4.2`, version `4.2`). The artefact is `categories`, an object from the name of a category to
`{ id, tests[] }`; a test is `{ name, id, reference, objectives[] }`.

- Category: group with id = `id` (`WSTG-INFO`), title = the name (the key of the object).
- Test: control with id = `id` (`WSTG-INFO-01`), group = the category's `id`, title = `name`, details = the
  entries of `objectives` that are not empty, in their order; no `details` member when none is left.
- Not taken: `reference` (a link into the guide).
- **Left out: exactly one entry**, `{ "name": "Testing for Buffer Overflow", "id": "WSTG-INPV-13",
  "objectives": [""] }`. The artefact lists two tests under `WSTG-INPV-13`. The other one, "Testing for Format
  String Injection", is the test the guide's table of contents lists under that id; the page of the buffer
  overflow test in the tagged tree says that its content has been removed. The script stops unless it finds
  exactly this one entry. The artefact therefore has 98 entries and the data file 97 controls.
- Three tests whose pages say that their content was merged into another test are in the artefact with an
  empty objective and are kept, with their id and name and without details: `WSTG-INFO-09`, `WSTG-INPV-03`,
  `WSTG-ERRH-02`. (Four empty objectives in all are dropped: these three and the one of the entry left out.)

**API Security Top 10** (`api-top10-2023`, version `2023`; no levels, no groups). The artefact is a Markdown
file; its first line has to be `# OWASP Top 10 API Security Risks – 2023`. Every line that begins with
`| [API` has to match

```
^\| \[(API([0-9]+):2023) - ([^\]]+)\]\[api([0-9]+)\] \| (.*) \|$
```

with both numbers equal and counting up from 1; there have to be ten such lines.

- Control: id = group 1 (`API1:2023`), title = group 3 (the name of the risk), text = group 5 with the space
  characters that pad the table cell removed from both ends.
- The text keeps the Markdown link syntax of the source: one description, that of `API3:2023`, contains
  `[API3:2019 Excessive Data Exposure][1]`. The link targets at the end of the artefact are not taken.

**MASVS** (`masvs-2.1`, version from the artefact, which has to be `v2.1.0`; no levels). The artefact is a
CycloneDX document; the list is `definitions.standards[0].requirements[]`, and
`metadata.licenses[].license.id` has to be exactly `CC-BY-SA-4.0`.

- An entry without `parent` is a category: group with id = `identifier` (`MASVS-STORAGE`), title = `title`.
  Its `text` (the description of the category) is not taken.
- An entry with `parent` is a control: id = `identifier` (`MASVS-STORAGE-1`), group = `parent` (which has to
  be the category named last), text = `title` (the statement of the control), details = `text` split at
  every empty line (`"\n\n"`): one entry per paragraph. Two controls have a description of more than one
  paragraph.
- Cross-check: for every category the YAML artefact has to hold the lines `- id: <identifier>` and
  `  title: <title>`, and for every control the lines `  - id: <identifier>` and
  `    statement: <title>`.

## Repeating and checking a conversion

1. Download every artefact of the two tables into a folder of its own and compare its SHA-256.
2. Run the script. It prints, for every file, the number of controls and groups, the size and the SHA-256.
3. Compare with the data files here:

| Data file | Bytes | SHA-256 of the data file |
|---|---|---|
| `api-top10-2023.json` | 4838 | `569dc8d8f10396f776399efeba7ec9c75ab8a266f404cf9f4cdb0e56cdbd8580` |
| `asvs-5.0.json` | 112939 | `c1a8b3578018739cf2c1a32f21ba427985ef9ba070a49e1b05a1126d3ba5c9d2` |
| `masvs-2.1.json` | 13886 | `157ec0166e9fb045a224772bfeb3f850f1c3a5ff23bcc272f228ed8f26569e47` |
| `wstg-4.2.json` | 26016 | `553ea95a72d5ef372fd48a97a7ab95f6c56513ceada6c8e47a3c9458fd0a210a` |

The tests hold the same values: `go test ./standards/` pins the digest of every data file and fails on a file
that is not pinned, on a carriage return and on a missing final line feed; `go test ./internal/coverage/`
pins, per standard, the number of controls and groups, the levels, the commit and the digest of the source,
the licence, and a few requirements word for word, and applies every structural rule.

## Changing the catalogue

- **Never edit a data file by hand**, and never "improve" a requirement text. A correction is made in the
  source's next release and arrives here through a new conversion.
- **A new version of a standard is a new file with a new id** (`asvs-5.1.json`). Mappings in checks and
  entries in attestation files name the standard id, so the old file stays until they have moved. Requirement
  ids are not stable across major versions of these standards.
- For a new or changed file: add the source to the tables above with its commit and digest, state the
  conversion rules here, extend the script, put the digest of the data file into `standards_test.go` and the
  counts into `internal/coverage/catalogue_test.go`.
- Check the licence of a new source at the source. When a licence does not allow the text to be copied, the
  file holds identifiers only (`title` set to the identifier) and this document says so.
