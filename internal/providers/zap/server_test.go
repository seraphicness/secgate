package zap

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeToken is the credential the tests configure for their targets. It is obviously not a real one.
const fakeToken = "fake-staging-token-not-a-secret-0123456789"

// seen is one request a test server received.
type seen struct {
	Method, Path, Query string
	Auth                bool
	ScanID              string
}

// recorder is a test server that remembers every request.
type recorder struct {
	mu   sync.Mutex
	reqs []seen
	srv  *httptest.Server
}

func (r *recorder) record(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reqs = append(r.reqs, seen{Method: req.Method, Path: req.URL.Path, Query: req.URL.RawQuery,
		Auth: req.Header.Get("X-Test-Auth") == fakeToken, ScanID: req.Header.Get("X-ZAP-Scan-ID")})
}

func (r *recorder) all() []seen {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]seen(nil), r.reqs...)
}

// newOther starts a server that only counts requests: a site the scan must never reach.
func newOther(t *testing.T) *recorder {
	r := &recorder{}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.record(req)
		io.WriteString(w, "<html><body>other</body></html>")
	}))
	t.Cleanup(r.srv.Close)
	return r
}

// newVulnerable starts a small, deliberately vulnerable web application on a random local port:
//
//	/app/            links to the pages below, to /admin/ (outside the /app/ prefix) and to the other server
//	/app/search?q=   reflects q unescaped (reflected XSS)
//	/app/item?id=    answers a quote with a database error message (SQL injection)
//	/app/echo        echoes the X-Test-Auth header it received (a response that carries the credential)
//	/admin/          a page outside the prefix
//
// It sets a cookie without flags and sends no security headers, so the passive rules have something to say.
func newVulnerable(t *testing.T, other string) *recorder {
	r := &recorder{}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.record(req)
		w.Header().Set("Set-Cookie", "sid=abc123; Path=/")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch req.URL.Path {
		case "/", "/app/":
			fmt.Fprintf(w, `<html><body><a href="/app/search?q=hello">search</a> <a href="/app/item?id=3">item</a>
<a href="/app/echo">echo</a> <a href="/admin/">admin</a> <a href="%s/off">elsewhere</a>
<form action="/app/save" method="post"><input name="title"></form></body></html>`, other)
		case "/app/search":
			fmt.Fprintf(w, "<html><body>results for %s</body></html>", req.URL.Query().Get("q"))
		case "/app/item":
			id := req.URL.Query().Get("id")
			if strings.ContainsAny(id, `'"`) {
				w.WriteHeader(http.StatusInternalServerError)
				fmt.Fprintf(w, "<html><body>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version near '%s'</body></html>", id)
				return
			}
			io.WriteString(w, "<html><body>item 3</body></html>")
		case "/app/echo":
			fmt.Fprintf(w, "<html><body>your key: %s</body></html>", req.Header.Get("X-Test-Auth"))
		default:
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, "<html><body>not found</body></html>")
		}
	}))
	t.Cleanup(r.srv.Close)
	return r
}
