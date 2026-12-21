package cosign

// memRegistry is a minimal OCI distribution registry kept in memory, enough for cosign to push and pull images, signatures and
// attestations. It answers the referrers API with 404, so that clients fall back to the tag schema.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

type memRegistry struct {
	mu        sync.Mutex
	blobs     map[string][]byte            // digest -> content
	manifests map[string]storedManifest    // digest -> manifest
	tags      map[string]map[string]string // repository -> tag -> digest
	uploads   map[string][]byte            // upload id -> content so far
	requests  []string                     // method and path of every request, for tests
	// requireAuth makes every request fail with 401, as a registry that needs credentials does to a client
	// without any.
	requireAuth bool
}

type storedManifest struct {
	mediaType string
	body      []byte
}

func newMemRegistry() *memRegistry {
	return &memRegistry{
		blobs:     map[string][]byte{},
		manifests: map[string]storedManifest{},
		tags:      map[string]map[string]string{},
		uploads:   map[string][]byte{},
	}
}

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func registryError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"errors":[{"code":%q,"message":%q}]}`, code, code)
}

// putBlob stores a blob directly (test set-up).
func (r *memRegistry) putBlob(b []byte) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	d := digestOf(b)
	r.blobs[d] = append([]byte(nil), b...)
	return d
}

// putManifest stores a manifest directly (test set-up) and tags it when tag is not empty.
func (r *memRegistry) putManifest(repo, tag, mediaType string, body []byte) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	d := digestOf(body)
	r.manifests[d] = storedManifest{mediaType: mediaType, body: append([]byte(nil), body...)}
	if tag != "" {
		if r.tags[repo] == nil {
			r.tags[repo] = map[string]string{}
		}
		r.tags[repo][tag] = d
	}
	return d
}

// pushImage stores a small, valid single-platform image and returns its manifest digest.
func (r *memRegistry) pushImage(repo, tag, salt string) string {
	layer := []byte("layer content " + salt)
	layerDigest := r.putBlob(layer)
	config, _ := json.Marshal(map[string]any{
		"architecture": "amd64", "os": "linux",
		"rootfs": map[string]any{"type": "layers", "diff_ids": []string{layerDigest}},
		"config": map[string]any{},
	})
	configDigest := r.putBlob(config)
	manifest, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config":        map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": configDigest, "size": len(config)},
		"layers":        []any{map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": layerDigest, "size": len(layer)}},
	})
	return r.putManifest(repo, tag, "application/vnd.oci.image.manifest.v1+json", manifest)
}

func (r *memRegistry) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	r.requests = append(r.requests, req.Method+" "+req.URL.Path)
	r.mu.Unlock()
	if r.requireAuth {
		w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
		registryError(w, http.StatusUnauthorized, "UNAUTHORIZED")
		return
	}
	path := req.URL.Path
	if path == "/v2/" || path == "/v2" {
		w.WriteHeader(http.StatusOK)
		return
	}
	rest, ok := strings.CutPrefix(path, "/v2/")
	if !ok {
		registryError(w, http.StatusNotFound, "NAME_UNKNOWN")
		return
	}
	for _, sep := range []string{"/manifests/", "/blobs/uploads/", "/blobs/uploads", "/blobs/", "/referrers/"} {
		if i := strings.LastIndex(rest, sep); i > 0 {
			repo, ref := rest[:i], rest[i+len(sep):]
			switch sep {
			case "/manifests/":
				r.manifest(w, req, repo, ref)
			case "/blobs/uploads/", "/blobs/uploads":
				r.upload(w, req, repo, ref)
			case "/blobs/":
				r.blob(w, req, ref)
			case "/referrers/":
				registryError(w, http.StatusNotFound, "NAME_UNKNOWN")
			}
			return
		}
	}
	registryError(w, http.StatusNotFound, "NAME_UNKNOWN")
}

func (r *memRegistry) manifest(w http.ResponseWriter, req *http.Request, repo, ref string) {
	switch req.Method {
	case http.MethodPut:
		body, err := io.ReadAll(io.LimitReader(req.Body, 4<<20))
		if err != nil {
			registryError(w, http.StatusBadRequest, "MANIFEST_INVALID")
			return
		}
		tag := ""
		if !strings.HasPrefix(ref, "sha256:") {
			tag = ref
		}
		d := r.putManifest(repo, tag, req.Header.Get("Content-Type"), body)
		w.Header().Set("Docker-Content-Digest", d)
		w.Header().Set("Location", "/v2/"+repo+"/manifests/"+d)
		w.WriteHeader(http.StatusCreated)
	case http.MethodGet, http.MethodHead:
		r.mu.Lock()
		d := ref
		if !strings.HasPrefix(ref, "sha256:") {
			d = r.tags[repo][ref]
		}
		m, found := r.manifests[d]
		r.mu.Unlock()
		if !found {
			registryError(w, http.StatusNotFound, "MANIFEST_UNKNOWN")
			return
		}
		w.Header().Set("Content-Type", m.mediaType)
		w.Header().Set("Docker-Content-Digest", d)
		w.Header().Set("Content-Length", fmt.Sprint(len(m.body)))
		w.WriteHeader(http.StatusOK)
		if req.Method == http.MethodGet {
			w.Write(m.body)
		}
	default:
		registryError(w, http.StatusMethodNotAllowed, "UNSUPPORTED")
	}
}

func (r *memRegistry) blob(w http.ResponseWriter, req *http.Request, d string) {
	r.mu.Lock()
	b, found := r.blobs[d]
	r.mu.Unlock()
	if !found {
		registryError(w, http.StatusNotFound, "BLOB_UNKNOWN")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Docker-Content-Digest", d)
	w.Header().Set("Content-Length", fmt.Sprint(len(b)))
	w.WriteHeader(http.StatusOK)
	if req.Method == http.MethodGet {
		w.Write(b)
	}
}

func (r *memRegistry) upload(w http.ResponseWriter, req *http.Request, repo, id string) {
	body, err := io.ReadAll(io.LimitReader(req.Body, 16<<20))
	if err != nil {
		registryError(w, http.StatusBadRequest, "BLOB_UPLOAD_INVALID")
		return
	}
	finish := func(content []byte) {
		want := req.URL.Query().Get("digest")
		if digestOf(content) != want {
			registryError(w, http.StatusBadRequest, "DIGEST_INVALID")
			return
		}
		r.putBlob(content)
		w.Header().Set("Docker-Content-Digest", want)
		w.Header().Set("Location", "/v2/"+repo+"/blobs/"+want)
		w.WriteHeader(http.StatusCreated)
	}
	switch req.Method {
	case http.MethodPost:
		if req.URL.Query().Get("digest") != "" {
			finish(body)
			return
		}
		raw := make([]byte, 8)
		rand.Read(raw)
		id = hex.EncodeToString(raw)
		r.mu.Lock()
		r.uploads[id] = body
		r.mu.Unlock()
		w.Header().Set("Location", "/v2/"+repo+"/blobs/uploads/"+id)
		w.Header().Set("Range", fmt.Sprintf("0-%d", max(len(body)-1, 0)))
		w.WriteHeader(http.StatusAccepted)
	case http.MethodPatch, http.MethodPut:
		r.mu.Lock()
		content, found := r.uploads[id]
		if found {
			content = append(content, body...)
			r.uploads[id] = content
		}
		r.mu.Unlock()
		if !found {
			registryError(w, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN")
			return
		}
		if req.Method == http.MethodPut {
			r.mu.Lock()
			delete(r.uploads, id)
			r.mu.Unlock()
			finish(content)
			return
		}
		w.Header().Set("Location", "/v2/"+repo+"/blobs/uploads/"+id)
		w.Header().Set("Range", fmt.Sprintf("0-%d", max(len(content)-1, 0)))
		w.WriteHeader(http.StatusAccepted)
	default:
		registryError(w, http.StatusMethodNotAllowed, "UNSUPPORTED")
	}
}

// serve starts the registry on a free loopback port and returns its address ("127.0.0.1:port").
func (r *memRegistry) serve(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: r, ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String()
}
