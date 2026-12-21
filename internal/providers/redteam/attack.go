package redteam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/testenv"
)

// anonymous is the caller without credentials.
const anonymous = "anonymous"

// maxBody bounds what is read of an answer: only its status and size are used.
const maxBody = 1 << 20

// caller is one identity with its credential in hand.
type caller struct {
	name string
	role string
	vars map[string]string
	// attach adds the credential to a request; nil for anonymous.
	attach func(*http.Request)
	// jwt is the bearer token when it is a JSON Web Token.
	jwt string
	// attachToken attaches another token the same way the credential is attached.
	attachToken func(*http.Request, string)
}

type attacker struct {
	env         *engine.Env
	res         *core.Result
	target      string
	base        *url.URL
	lock        *testenv.Lock
	destructive bool
	callers     []*caller // anonymous first, then the identities by name
}

func (a *attacker) run(ctx context.Context, only []string) error {
	names := only
	if len(names) == 0 {
		names = sortedKeys(a.env.Config.Identities)
	}
	a.callers = []*caller{{name: anonymous, role: anonymous, vars: map[string]string{}}}
	for _, n := range names {
		c, err := a.signIn(ctx, n, a.env.Config.Identities[n])
		if err != nil {
			return fmt.Errorf("테스트 계정 %s: %w", n, err)
		}
		a.callers = append(a.callers, c)
	}
	if err := a.accessRules(ctx); err != nil {
		return err
	}
	return a.tokens(ctx)
}

// signIn obtains the credential of an identity and the way to attach it.
func (a *attacker) signIn(ctx context.Context, name string, id config.Identity) (*caller, error) {
	c := &caller{name: name, role: id.Role, vars: map[string]string{}}
	for _, k := range sortedKeys(id.Vars) {
		v, err := a.env.Resolver.Text(id.Vars[k])
		if err != nil {
			return nil, fmt.Errorf("vars.%s: %w", k, err)
		}
		c.vars[k] = v
	}
	var token string
	var err error
	switch {
	case id.Token.IsSet():
		token, err = a.env.Resolver.Secret(id.Token)
	case id.Cookie.IsSet():
		token, err = a.env.Resolver.Secret(id.Cookie)
	case id.Login != nil:
		token, err = a.login(ctx, id.Login)
	default:
		return nil, errors.New("token · cookie · login 이 없어요")
	}
	if err != nil {
		return nil, err
	}
	if token == "" || strings.ContainsAny(token, "\r\n") {
		return nil, errors.New("자격 증명이 비어 있거나 줄바꿈이 있어요")
	}
	a.env.Redactor.Add(token)
	kind := id.Attach.Type
	if kind == "" {
		kind = "bearer"
		if id.Cookie.IsSet() {
			kind = "cookie"
		}
	}
	c.attachToken = func(r *http.Request, tok string) {
		switch kind {
		case "bearer":
			r.Header.Set("Authorization", "Bearer "+tok)
		case "cookie":
			if id.Attach.Name != "" {
				r.AddCookie(&http.Cookie{Name: id.Attach.Name, Value: tok})
			} else {
				r.Header.Add("Cookie", tok)
			}
		case "header":
			r.Header.Set(id.Attach.Name, id.Attach.Prefix+tok)
		}
	}
	c.attach = func(r *http.Request) { c.attachToken(r, token) }
	if (kind == "bearer" || (kind == "header" && strings.EqualFold(id.Attach.Prefix, "Bearer "))) && looksLikeJWT(token) {
		c.jwt = token
	}
	return c, nil
}

// login performs a login request and takes the credential from its answer.
func (a *attacker) login(ctx context.Context, l *config.Login) (string, error) {
	req, err := a.request(ctx, l.Request)
	if err != nil {
		return "", fmt.Errorf("login: %w", err)
	}
	resp, err := a.lock.Client().Do(req)
	if err != nil {
		return "", fmt.Errorf("login: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return "", err
	}
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("login 이 %d 로 답했어요", resp.StatusCode)
	}
	kind, key, _ := strings.Cut(l.Token, ":")
	switch kind {
	case "header":
		return resp.Header.Get(key), nil
	case "cookie":
		for _, c := range resp.Cookies() {
			if c.Name == key {
				return c.Value, nil
			}
		}
		return "", fmt.Errorf("login 응답에 쿠키 %s 가 없어요", key)
	case "json":
		var doc any
		if err := json.Unmarshal(body, &doc); err != nil {
			return "", errors.New("login 응답이 JSON 이 아니에요")
		}
		for _, part := range strings.Split(key, ".") {
			m, ok := doc.(map[string]any)
			if !ok {
				return "", fmt.Errorf("login 응답에 %s 가 없어요", key)
			}
			doc = m[part]
		}
		s, ok := doc.(string)
		if !ok {
			return "", fmt.Errorf("login 응답의 %s 가 문자열이 아니에요", key)
		}
		return s, nil
	}
	return "", fmt.Errorf("token %q 를 이해할 수 없어요", l.Token)
}

// request builds a configured request against the target.
func (a *attacker) request(ctx context.Context, r config.Request) (*http.Request, error) {
	var target string
	if r.URL.IsSet() {
		v, err := a.env.Resolver.Text(r.URL)
		if err != nil {
			return nil, err
		}
		target = v
	} else {
		v, err := a.env.Resolver.Text(r.Path)
		if err != nil {
			return nil, err
		}
		target = a.base.String() + v
	}
	u, err := url.Parse(target)
	if err != nil {
		return nil, err
	}
	if !a.lock.InScope(u) {
		return nil, fmt.Errorf("%s 는 대상의 범위 밖이에요", u.Redacted())
	}
	q := u.Query()
	for _, k := range sortedKeys(r.Query) {
		v, err := a.env.Resolver.Text(r.Query[k])
		if err != nil {
			return nil, err
		}
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	var body io.Reader
	contentType := ""
	switch {
	case r.JSON.Kind != 0:
		var v any
		if err := r.JSON.Decode(&v); err != nil {
			return nil, err
		}
		v, err = a.expandJSON(v)
		if err != nil {
			return nil, err
		}
		b, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		body, contentType = strings.NewReader(string(b)), "application/json"
	case len(r.Form) > 0:
		f := url.Values{}
		for _, k := range sortedKeys(r.Form) {
			v, err := a.env.Resolver.Secret(r.Form[k])
			if err != nil {
				return nil, err
			}
			f.Set(k, v)
		}
		body, contentType = strings.NewReader(f.Encode()), "application/x-www-form-urlencoded"
	}
	req, err := http.NewRequestWithContext(ctx, strings.ToUpper(r.Method), u.String(), body)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for _, k := range sortedKeys(r.Headers) {
		v, err := a.env.Resolver.Secret(r.Headers[k])
		if err != nil {
			return nil, err
		}
		req.Header.Set(k, v)
	}
	return req, nil
}

// expandJSON expands ${ENV} references inside the strings of a JSON value; they are treated as secrets.
func (a *attacker) expandJSON(v any) (any, error) {
	switch t := v.(type) {
	case string:
		return a.env.Resolver.Secret(config.Secret(t))
	case []any:
		for i := range t {
			e, err := a.expandJSON(t[i])
			if err != nil {
				return nil, err
			}
			t[i] = e
		}
	case map[string]any:
		for k := range t {
			e, err := a.expandJSON(t[k])
			if err != nil {
				return nil, err
			}
			t[k] = e
		}
	}
	return v, nil
}

// outcome is how the target answered one request.
type outcome int

const (
	allowed outcome = iota
	refused
	unclear
)

// answer is one request's result.
type answer struct {
	status int
	size   int
	err    error
}

func (w answer) outcome() outcome {
	switch {
	case w.err != nil:
		return unclear
	case w.status/100 == 2:
		return allowed
	case w.status == http.StatusUnauthorized || w.status == http.StatusForbidden || w.status == http.StatusNotFound:
		return refused
	}
	return unclear
}

func (w answer) String() string {
	if w.err != nil {
		return "요청 실패"
	}
	return fmt.Sprintf("%d (%d바이트)", w.status, w.size)
}

// send makes one request as a caller (with a token in place of its credential when tok is set).
func (a *attacker) send(ctx context.Context, method, path string, c *caller, tok string) answer {
	u := *a.base
	u.Path = a.base.Path + path
	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return answer{err: err}
	}
	switch {
	case tok != "":
		c.attachToken(req, tok)
	case c.attach != nil:
		c.attach(req)
	}
	resp, err := a.lock.Client().Do(req)
	if err != nil {
		return answer{err: err}
	}
	defer resp.Body.Close()
	n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))
	return answer{status: resp.StatusCode, size: int(n)}
}

// varPattern is a path variable written {name}.
var varPattern = regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// fill puts the variables of a caller into a path. ok is false when one is missing.
func fill(path string, vars map[string]string) (string, bool) {
	ok := true
	out := varPattern.ReplaceAllStringFunc(path, func(m string) string {
		v, have := vars[m[1:len(m)-1]]
		if !have || v == "" {
			ok = false
			return m
		}
		return url.PathEscape(v)
	})
	return out, ok
}

func varsOf(path string) []string {
	var names []string
	for _, m := range varPattern.FindAllStringSubmatch(path, -1) {
		names = append(names, m[1])
	}
	return names
}

func looksLikeJWT(tok string) bool {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" {
		return false
	}
	_, err := decodeSegment(parts[0])
	return err == nil
}
