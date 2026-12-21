package cosign

import (
	"errors"
	"regexp"
	"strings"
)

// maxRefLen bounds an image reference. Registries accept far shorter names; anything longer is refused.
const maxRefLen = 512

// imageRef is an image reference taken apart: "registry/repo[:tag][@sha256:hex]".
type imageRef struct {
	Repo   string // registry and repository, without tag or digest
	Tag    string // "" when none was written
	Digest string // "sha256:<64 hex>", "" when none was written
}

var (
	// digestPattern is the only digest form accepted: sha256 written in lower-case hex, as registries print it.
	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	// repoPattern is a registry host (with optional port) followed by one or more path components, as the OCI
	// distribution specification defines components: lower-case letters and digits with single separators.
	repoPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?(/[a-z0-9]+(([._]|__|-+)[a-z0-9]+)*)+$`)
	tagPattern  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
)

var errRef = errors.New("이미지 참조가 올바르지 않아요")

// parseImageRef reads an image reference strictly. The registry host must be written out (no implicit Docker
// Hub: a short name means different images to different tools), and the only digest accepted is sha256.
func parseImageRef(s string) (imageRef, error) {
	if s == "" || len(s) > maxRefLen || strings.TrimSpace(s) != s {
		return imageRef{}, errRef
	}
	var r imageRef
	rest := s
	if i := strings.IndexByte(rest, '@'); i >= 0 {
		r.Digest = rest[i+1:]
		rest = rest[:i]
		if !digestPattern.MatchString(r.Digest) {
			return imageRef{}, errRef
		}
	}
	if slash := strings.LastIndexByte(rest, '/'); slash >= 0 {
		if colon := strings.LastIndexByte(rest, ':'); colon > slash {
			r.Tag = rest[colon+1:]
			rest = rest[:colon]
			if !tagPattern.MatchString(r.Tag) {
				return imageRef{}, errRef
			}
		}
	}
	if !repoPattern.MatchString(rest) {
		return imageRef{}, errRef
	}
	host := rest[:strings.IndexByte(rest, '/')]
	// A first component without a dot, a colon or "localhost" would be read as a Docker Hub namespace.
	if !strings.ContainsAny(host, ".:") && host != "localhost" {
		return imageRef{}, errRef
	}
	r.Repo = rest
	return r, nil
}

// pinned is the reference cosign is asked about: by digest alone, so that the tag cannot move in between.
func (r imageRef) pinned() string {
	if r.Digest == "" {
		return r.String()
	}
	return r.Repo + "@" + r.Digest
}

// String writes the reference back as it was read.
func (r imageRef) String() string {
	s := r.Repo
	if r.Tag != "" {
		s += ":" + r.Tag
	}
	if r.Digest != "" {
		s += "@" + r.Digest
	}
	return s
}
