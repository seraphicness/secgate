package trivy

import (
	"archive/zip"
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"path"
	"strings"
)

// A Terraform plan is what Terraform is about to do, saved to a file: as an archive ("terraform plan -out",
// which holds the plan and the code it was made from) or written out as JSON ("terraform show -json"). Trivy
// examines both, and each plan of the tree is handed to it by itself (plans.go). This file decides which files
// are plans. The rules are Trivy's own, made wider where that costs nothing — so that secgate knows of every
// plan Trivy would read, and can say so when Trivy does not read one.

// planKind tells the two forms of a plan apart.
type planKind int

const (
	// planSnapshot is the archive that "terraform plan -out" writes.
	planSnapshot planKind = iota + 1
	// planJSON is a plan written out as JSON.
	planJSON
)

// planUnfit says why a plan was not examined.
type planUnfit int

const (
	// planFit: nothing stands against it.
	planFit planUnfit = iota
	// planUnreadable: the file is named like a saved plan and is neither form of one.
	planUnreadable
	// planTooLarge: reading it could take more memory than a plan has any use for.
	planTooLarge
	// planTooMany: there are more plans than are examined in one run (maxPlanRuns).
	planTooMany
	// planNotCopied: it could not be put where Trivy examines it.
	planNotCopied
	// planFailed: the run of Trivy over it failed.
	planFailed
	// planSilent: Trivy ran and said nothing about it.
	planSilent
	// planNotWritten: a plan written as JSON that secgate cannot write as code (planCode); the detail says why.
	planNotWritten
)

// planFile is a file of the project that is a Terraform plan, or is named like one.
type planFile struct {
	path string
	// kind is 0 for a file that is named like a plan and cannot be read as one.
	kind  planKind
	unfit planUnfit
}

const (
	// maxPlanDirectory bounds how much of an archive is read to learn what it holds. The list of what a zip
	// archive holds is read as a whole, and its size is whatever the archive says.
	maxPlanDirectory = 8 << 20
	// maxPlanEntries and maxPlanCode bound the archive Trivy is given: how many files it may hold, and how
	// large the ones Trivy unpacks may be together. Trivy unpacks them into memory without a limit of its own
	// (parseSnapshot in pkg/iac/scanners/terraformplan/snapshot of the pinned version).
	maxPlanEntries = 20000
	maxPlanCode    = 32 << 20
	// maxPlanJSON bounds a plan written as JSON: it is read into memory as a whole (planCode).
	maxPlanJSON = 256 << 20
)

// The names inside the archive of a saved plan that Trivy reads (the same file of the pinned version): the
// plan itself, the list of modules, and the code of each module.
const (
	planEntry        = "tfplan"
	planModulesEntry = "tfconfig/modules.json"
	planCodePrefix   = "tfconfig/m-"
)

// namedLikeSnapshot reports whether Trivy looks into a file of this name for a saved plan: "x.tfplan", or just
// "tfplan" (Required in pkg/fanal/analyzer/config/terraformplan/snapshot of the pinned version). Trivy wants
// the name in small letters; here any will do, because the plan is handed to Trivy under a name of secgate's.
func namedLikeSnapshot(base string) bool {
	base = strings.ToLower(base)
	return path.Ext(base) == ".tfplan" || base == planEntry
}

// namedLikeJSON reports whether Trivy looks into a file of this name for a plan written as JSON: "x.json"
// (Required in pkg/fanal/analyzer/config/terraformplan/json), again in any case of the letters.
func namedLikeJSON(base string) bool {
	return path.Ext(strings.ToLower(base)) == ".json"
}

// planSource is an open file, as sniffPlan reads it.
type planSource interface {
	io.ReadSeeker
	io.ReaderAt
}

// sniffPlan decides whether the file named base — open as f, size bytes long — is a Terraform plan. A file
// named like a saved plan is always one for the list: when it cannot be read as either form, it is a plan that
// was not examined. A JSON file is one when it looks like a plan (looksLikePlan). The path is left to the
// caller to fill in.
func sniffPlan(base string, f planSource, size int64) (p planFile, isPlan bool, err error) {
	named := namedLikeSnapshot(base)
	if !named && !namedLikeJSON(base) {
		return planFile{}, false, nil
	}
	if named {
		if snapshot, unfit := sniffSnapshot(f, size); snapshot {
			return planFile{kind: planSnapshot, unfit: unfit}, true, nil
		}
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return planFile{}, false, err
	}
	written, err := looksLikePlan(f)
	switch {
	case err != nil:
		return planFile{}, false, err
	case written && size > maxPlanJSON:
		return planFile{kind: planJSON, unfit: planTooLarge}, true, nil
	case written:
		return planFile{kind: planJSON}, true, nil
	case named:
		return planFile{unfit: planUnreadable}, true, nil
	}
	return planFile{}, false, nil
}

// errPlanDirectory is what metered answers with when its allowance is used up.
var errPlanDirectory = errors.New("the list of what the archive holds is too long")

// metered hands out no more than a given number of bytes of what it reads from.
type metered struct {
	r    io.ReaderAt
	left int64
}

func (m *metered) ReadAt(p []byte, off int64) (int, error) {
	if int64(len(p)) > m.left {
		return 0, errPlanDirectory
	}
	m.left -= int64(len(p))
	return m.r.ReadAt(p, off)
}

// sniffSnapshot reports whether a file is a saved plan by the test Trivy applies (IsPlanSnapshot in
// pkg/iac/scanners/terraformplan/snapshot of the pinned version): a zip archive, as the reader of Go's library
// reads one, that holds a file called "tfplan". unfit says whether it may be handed to Trivy.
//
// The reader makes a record of every file the archive lists before anything can be asked of it, and how many
// it lists is up to the archive. So it reads through a meter: an archive whose list does not fit the allowance
// is taken for a plan that is too large, whatever it holds. What an entry unpacks to is bounded by the size
// the list gives for it: the reader fails an entry that turns out larger.
func sniffSnapshot(at io.ReaderAt, size int64) (isPlan bool, unfit planUnfit) {
	archive, err := zip.NewReader(&metered{r: at, left: maxPlanDirectory}, size)
	switch {
	case errors.Is(err, errPlanDirectory):
		return true, planTooLarge
	case errors.Is(err, zip.ErrInsecurePath) && archive != nil:
		// The archive is read all the same; the names in it are never used as paths.
	case err != nil:
		return false, planFit
	}
	holdsPlan := false
	var code uint64
	for _, entry := range archive.File {
		switch {
		case entry.Name == planEntry:
			holdsPlan = true
		case entry.Name != planModulesEntry && !strings.HasPrefix(entry.Name, planCodePrefix):
			continue
		}
		// Each is added only while the sum is in bounds, so the sum cannot run over.
		if code <= maxPlanCode {
			code += min(entry.UncompressedSize64, maxPlanCode+1)
		}
	}
	switch {
	case !holdsPlan:
		return false, planFit
	case len(archive.File) > maxPlanEntries || code > maxPlanCode:
		return true, planTooLarge
	}
	return true, planFit
}

// planKeys are the two names by which Trivy takes a JSON document for a plan: both must be among the members of
// the object the document is (detectTerraformPlanJSON in pkg/iac/detection of the pinned version).
var planKeys = [...]string{"terraform_version", "format_version"}

// maxRawKey is the longest a name of planKeys can be written in a document: each character as "\u0000".
const maxRawKey = 6 * len("terraform_version")

// looksLikePlan reports whether what r holds begins as a JSON object that has both names of planKeys among its
// own members.
//
// For a document that is valid JSON this is exactly the question Trivy asks. Trivy asks two more: that the
// document is valid as a whole, and that it can be decoded (a number too large for a float64 cannot). They are
// not asked here, on purpose. A file that fails them is a plan all the same — cut short, damaged, or written by
// a tool that counts differently — and one that Trivy will not read: it is then reported as a plan that was not
// examined, which is what it is (plans.go). The other way round nothing is lost: whatever Trivy takes for a
// plan is taken for one here (TestLooksLikePlanCoversTrivy).
//
// The document is read once, from its start, and nothing of it is kept but a name at a time: a value of any
// size costs no memory.
func looksLikePlan(r io.Reader) (bool, error) {
	in := bufio.NewReaderSize(r, 64<<10)
	var seen [len(planKeys)]bool
	open, err := afterSpace(in)
	if err != nil || open != '{' {
		return false, unlessEnd(err)
	}
	for {
		quote, err := afterSpace(in)
		if err != nil || quote != '"' {
			// The end of the object, of the file, or something no object holds.
			return false, unlessEnd(err)
		}
		name, err := memberName(in)
		if err != nil {
			return false, unlessEnd(err)
		}
		colon, err := afterSpace(in)
		if err != nil || colon != ':' {
			return false, unlessEnd(err)
		}
		all := true
		for i, key := range planKeys {
			seen[i] = seen[i] || name == key
			all = all && seen[i]
		}
		if all {
			return true, nil
		}
		if err := skipValue(in); err != nil {
			return false, unlessEnd(err)
		}
		comma, err := afterSpace(in)
		if err != nil || comma != ',' {
			return false, unlessEnd(err)
		}
	}
}

// unlessEnd passes on an error that is not the end of what is read.
func unlessEnd(err error) error {
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

// afterSpace returns the first byte that is not white space in JSON.
func afterSpace(in *bufio.Reader) (byte, error) {
	for {
		c, err := in.ReadByte()
		if err != nil {
			return 0, err
		}
		if c != ' ' && c != '\t' && c != '\n' && c != '\r' {
			return c, nil
		}
	}
}

// memberName reads a JSON string whose opening quote has been read, and returns what it stands for when that
// could be one of planKeys ("" otherwise: a string too long to be one is read to its end and not kept).
func memberName(in *bufio.Reader) (string, error) {
	raw := append(make([]byte, 0, 32), '"')
	long := false
	keep := func(c byte) {
		if len(raw) > maxRawKey {
			long = true
			return
		}
		raw = append(raw, c)
	}
	for {
		c, err := in.ReadByte()
		if err != nil {
			return "", err
		}
		switch c {
		case '"':
			var name string
			if long || json.Unmarshal(append(raw, '"'), &name) != nil {
				return "", nil
			}
			return name, nil
		case '\\':
			// What follows a backslash is part of the string, a quote too.
			escaped, err := in.ReadByte()
			if err != nil {
				return "", err
			}
			keep(c)
			keep(escaped)
		default:
			keep(c)
		}
	}
}

// skipString reads to the end of a JSON string whose opening quote has been read.
func skipString(in *bufio.Reader) error {
	for {
		c, err := in.ReadByte()
		if err != nil {
			return err
		}
		switch c {
		case '"':
			return nil
		case '\\':
			if _, err := in.ReadByte(); err != nil {
				return err
			}
		}
	}
}

// skipValue reads one JSON value: a string, an object or a list with all it holds, or a word (a number,
// "true", "false", "null"), which ends before the comma, the bracket or the white space after it.
func skipValue(in *bufio.Reader) error {
	first, err := afterSpace(in)
	if err != nil {
		return err
	}
	switch first {
	case '"':
		return skipString(in)
	case '{', '[':
		for depth := 1; depth > 0; {
			c, err := in.ReadByte()
			if err != nil {
				return err
			}
			switch c {
			case '"':
				if err := skipString(in); err != nil {
					return err
				}
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
		}
		return nil
	}
	for {
		c, err := in.ReadByte()
		if err != nil {
			return err
		}
		switch c {
		case ',', '}', ']', ' ', '\t', '\n', '\r':
			return in.UnreadByte()
		}
	}
}
