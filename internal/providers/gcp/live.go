package gcp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// The live mode reads the same assets straight from the Cloud Asset Inventory API (assets.list), read-only:
// GET requests to one configured endpoint, with an access token taken from the environment. It is
// experimental (it has only ever been run against a fake server) and runs only when secgate is asked for
// experimental checks.

// maxPageBytes bounds one response of the API.
const maxPageBytes = 64 << 20

// liveTimeout bounds one request.
const liveTimeout = 60 * time.Second

// contentTypes are the two kinds of content the rules read, as the API names them.
var contentTypes = []string{"RESOURCE", "IAM_POLICY"}

// checkEndpoint allows https, and plain http only to the loopback interface (a test server).
func checkEndpoint(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("주소를 읽지 못했어요")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || u.Host == "" {
		return errors.New("주소는 https://<호스트> 모양이어야 해요 (경로·질의·사용자 정보 없이)")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
		return errors.New("http 는 이 컴퓨터 안의 시험 서버(127.0.0.1)에만 쓸 수 있어요")
	}
	return errors.New("https 주소여야 해요")
}

type liveSource struct {
	client   *http.Client
	endpoint string
	token    string
	pageSize int
	maxPages int
}

func newLiveSource(spec *liveSpec, token string) *liveSource {
	return &liveSource{
		client: &http.Client{
			Timeout: liveTimeout,
			// A redirect could carry the token elsewhere: none is followed.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport:     &http.Transport{Proxy: nil, TLSHandshakeTimeout: 20 * time.Second, ResponseHeaderTimeout: liveTimeout},
		},
		endpoint: strings.TrimSuffix(spec.Endpoint, "/"),
		token:    token,
		pageSize: spec.PageSize,
		maxPages: spec.MaxPages,
	}
}

// fetch reads every asset of every parent into the inventory.
func (l *liveSource) fetch(ctx context.Context, inv *inventory, parents []string) error {
	for _, parent := range parents {
		for _, ct := range contentTypes {
			label := "live " + parent + " " + ct
			token := ""
			pages := 0
			for {
				if pages == l.maxPages {
					inv.truncated = append(inv.truncated, fmt.Sprintf("%s: 쪽 수 한도(%d쪽)에 닿아서 그 뒤는 읽지 않았어요", label, l.maxPages))
					break
				}
				pages++
				next, err := l.page(ctx, inv, parent, ct, token, label, pages)
				if err != nil {
					return fmt.Errorf("%s: %w", label, err)
				}
				if next == "" {
					break
				}
				if next == token {
					return fmt.Errorf("%s: 다음 쪽 표식이 바뀌지 않아요 (같은 쪽을 계속 돌려줘요)", label)
				}
				token = next
			}
		}
	}
	return nil
}

func (l *liveSource) page(ctx context.Context, inv *inventory, parent, ct, token, label string, n int) (string, error) {
	q := url.Values{}
	q.Set("contentType", ct)
	q.Set("pageSize", fmt.Sprint(l.pageSize))
	if token != "" {
		q.Set("pageToken", token)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.endpoint+"/v1/"+parent+"/assets?"+q.Encode(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+l.token)
	req.Header.Set("Accept", "application/json")
	resp, err := l.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the address is known; the error need not repeat it
		}
		return "", fmt.Errorf("요청이 실패했어요: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPageBytes+1))
	if err != nil {
		return "", fmt.Errorf("응답을 읽지 못했어요: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("API 가 %d 로 답했어요", resp.StatusCode)
	}
	if len(body) > maxPageBytes {
		return "", fmt.Errorf("응답이 %d바이트를 넘어요", maxPageBytes)
	}
	v, err := parseStrict(body)
	if err != nil {
		return "", fmt.Errorf("응답이 올바른 JSON 이 아니에요: %v", err)
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return "", errors.New("응답이 JSON 객체가 아니에요")
	}
	for k := range obj {
		switch k {
		case "readTime", "assets", "nextPageToken":
		default:
			if inv.unknown[label] == nil {
				inv.unknown[label] = map[string]bool{}
			}
			inv.unknown[label]["(응답)."+k] = true
		}
	}
	next, _, err := str(obj, "nextPageToken")
	if err != nil {
		return "", err
	}
	assets, err := list(obj, "assets")
	if err != nil {
		return "", err
	}
	for i, raw := range assets {
		a, p, err := parseAsset(raw, fmt.Sprintf("%s %d쪽 %d번째", label, n, i+1))
		if err != nil {
			inv.bad(label, n, fmt.Errorf("%d쪽 %d번째 자산: %w", n, i+1, err))
			continue
		}
		if err := inv.add(a, p, label); err != nil {
			if errors.Is(err, errStop) {
				return "", nil
			}
			return "", err
		}
	}
	return next, nil
}
