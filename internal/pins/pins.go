// Package pins is the list of external tools secgate is allowed to run, each fixed to one exact build.
//
// The list is compiled into the binary on purpose. A scanner runs with read access to the whole source tree,
// so "which scanner build may run" is a trust decision: it changes only through a reviewed change to this
// repository, never through a file in the repository being scanned or through the environment.
package pins

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
)

//go:embed pins.json
var raw []byte

// Asset is one downloadable release file for one platform.
type Asset struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

// Binary is a tool distributed as a release file on GitHub.
type Binary struct {
	Repo    string `json:"repo"`    // "owner/name"
	Tag     string `json:"tag"`     // release tag
	Version string `json:"version"` // version without decoration, for display
	Bin     string `json:"bin"`     // executable name inside the archive, without ".exe"
	// Raw is true when the release file is the executable itself rather than an archive.
	Raw    bool             `json:"raw,omitempty"`
	Assets map[string]Asset `json:"assets"` // by platform, "linux/amd64"
}

// Image is a tool distributed as a container image.
type Image struct {
	Image  string `json:"image"`
	Tag    string `json:"tag"`
	Digest string `json:"digest"`
}

// Set is the whole pin list.
type Set struct {
	Binaries map[string]Binary `json:"binaries"`
	Images   map[string]Image  `json:"images"`
}

var (
	sha256Hex    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	repoPattern  = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	filePattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.+-]*$`)
	tagPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.+/-]*$`)
	imagePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]*$`)
)

var (
	once    sync.Once
	loaded  *Set
	loadErr error
)

// Default returns the compiled-in pin list.
func Default() (*Set, error) {
	once.Do(func() { loaded, loadErr = Parse(raw) })
	return loaded, loadErr
}

// Parse reads and validates a pin list. Anything malformed is an error: a pin that cannot be checked is not a pin.
func Parse(data []byte) (*Set, error) {
	var s Set
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("pins: %w", err)
	}
	for name, b := range s.Binaries {
		if !repoPattern.MatchString(b.Repo) {
			return nil, fmt.Errorf("pins: %s: repo %q is not owner/name", name, b.Repo)
		}
		if !tagPattern.MatchString(b.Tag) || strings.Contains(b.Tag, "..") {
			return nil, fmt.Errorf("pins: %s: tag %q is not usable", name, b.Tag)
		}
		if !filePattern.MatchString(b.Bin) || b.Version == "" {
			return nil, fmt.Errorf("pins: %s: bin or version is missing", name)
		}
		if len(b.Assets) == 0 {
			return nil, fmt.Errorf("pins: %s: no assets", name)
		}
		for platform, a := range b.Assets {
			if !filePattern.MatchString(a.File) {
				return nil, fmt.Errorf("pins: %s (%s): file name %q is not usable", name, platform, a.File)
			}
			if !sha256Hex.MatchString(a.SHA256) {
				return nil, fmt.Errorf("pins: %s (%s): sha256 must be 64 lowercase hex characters", name, platform)
			}
		}
	}
	for name, img := range s.Images {
		if !imagePattern.MatchString(img.Image) {
			return nil, fmt.Errorf("pins: image %s: name %q is not usable", name, img.Image)
		}
		digest, ok := strings.CutPrefix(img.Digest, "sha256:")
		if !ok || !sha256Hex.MatchString(digest) {
			return nil, fmt.Errorf("pins: image %s: digest must be sha256:<64 hex>", name)
		}
	}
	return &s, nil
}

// Platform names the platform this process runs on, in the form used as asset keys.
func Platform() string { return runtime.GOOS + "/" + runtime.GOARCH }

// Asset returns the release file for a platform.
func (b Binary) Asset(platform string) (Asset, bool) {
	a, ok := b.Assets[platform]
	return a, ok
}

// URL is where the release file is downloaded from.
func (b Binary) URL(a Asset) string {
	// A tag may contain "/" (for example "cargo-audit/v0.23.0"); GitHub wants it as one escaped path segment.
	return "https://github.com/" + b.Repo + "/releases/download/" + url.PathEscape(b.Tag) + "/" + url.PathEscape(a.File)
}

// Platforms lists the platforms a binary is pinned for.
func (b Binary) Platforms() []string {
	out := make([]string, 0, len(b.Assets))
	for p := range b.Assets {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// Ref is the image reference to run: by digest, so that a moved tag cannot change what runs.
func (i Image) Ref() string { return i.Image + "@" + i.Digest }

// Display is the human-readable form: name, tag and a short digest.
func (i Image) Display() string {
	return i.Image + ":" + i.Tag + "@" + i.Digest[:19] + "…"
}
