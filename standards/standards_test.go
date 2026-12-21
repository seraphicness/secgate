package standards

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"sort"
	"testing"
)

// digests pins every data file. A file changes only by running the conversion again (README.md), and then
// the digest here, the table in README.md and the counts in internal/coverage change in the same commit.
var digests = map[string]string{
	"api-top10-2023.json": "569dc8d8f10396f776399efeba7ec9c75ab8a266f404cf9f4cdb0e56cdbd8580",
	"asvs-5.0.json":       "c1a8b3578018739cf2c1a32f21ba427985ef9ba070a49e1b05a1126d3ba5c9d2",
	"masvs-2.1.json":      "157ec0166e9fb045a224772bfeb3f850f1c3a5ff23bcc272f228ed8f26569e47",
	"wstg-4.2.json":       "553ea95a72d5ef372fd48a97a7ab95f6c56513ceada6c8e47a3c9458fd0a210a",
}

// TestDataFilesArePinned fails when a data file is added, removed or changed without its digest.
func TestDataFilesArePinned(t *testing.T) {
	entries, err := fs.ReadDir(FS, ".")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
		data, err := fs.ReadFile(FS, e.Name())
		if err != nil {
			t.Fatal(err)
		}
		want, known := digests[e.Name()]
		if !known {
			t.Errorf("%s is embedded but not pinned", e.Name())
			continue
		}
		sum := sha256.Sum256(data)
		if got := hex.EncodeToString(sum[:]); got != want {
			hint := ""
			if bytes.Contains(data, []byte("\r\n")) {
				hint = " (the file has CRLF line ends: Git rewrote it; standards/.gitattributes must keep *.json as -text)"
			}
			t.Errorf("%s: sha256 is %s, pinned %s%s", e.Name(), got, want, hint)
		}
		if bytes.Contains(data, []byte("\r")) {
			t.Errorf("%s has a carriage return; data files are written with LF only", e.Name())
		}
		if len(data) == 0 || data[len(data)-1] != '\n' {
			t.Errorf("%s does not end with a line feed", e.Name())
		}
	}
	sort.Strings(names)
	if len(names) != len(digests) {
		t.Errorf("embedded files %v, pinned %d", names, len(digests))
	}
}

// TestDigestPinNoticesAChange is the control of the pin: one changed byte gives another digest.
func TestDigestPinNoticesAChange(t *testing.T) {
	data, err := fs.ReadFile(FS, "masvs-2.1.json")
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Replace(data, []byte("securely"), []byte("Securely"), 1)
	if bytes.Equal(changed, data) {
		t.Fatal("the control did not change the file")
	}
	sum := sha256.Sum256(changed)
	if hex.EncodeToString(sum[:]) == digests["masvs-2.1.json"] {
		t.Fatal("a changed file has the pinned digest")
	}
}
