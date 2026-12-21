// Package standards holds the requirement lists of published security standards as data: one file per
// standard, converted from the publisher's own release. README.md in this folder names every source and its
// digest, describes the conversion, and states the licence of each list.
//
// The package only embeds the files; internal/coverage reads and validates them.
//
// The data files are not under the licence of the code. Each one carries the licence of the standard it was
// taken from and the attribution that licence asks for.
package standards

import "embed"

// FS holds the data files: one "<standard id>.json" per standard, and nothing else.
//
//go:embed *.json
var FS embed.FS
