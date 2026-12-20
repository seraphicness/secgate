package toolchain

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
)

// FetchData downloads a data file — scanner rules, never anything executable — over HTTPS.
//
// Unlike tools, rule packs are not pinned: they are meant to follow newly published rules. What protects the
// run is that rules are only data to a scanner that itself runs isolated; the caller records a hash of what
// was used so the run can be audited afterwards.
func (t *Toolchain) FetchData(ctx context.Context, rawURL string, max int64) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("HTTPS 주소만 내려받을 수 있어요: %q", rawURL)
	}
	if t.opts.Offline {
		return nil, fmt.Errorf("오프라인 모드라 %s 에서 내려받을 수 없어요", u.Host)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "secgate")
	resp, err := t.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s 에서 내려받지 못했어요: %w", u.Host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s%s: HTTP %d", u.Host, u.Path, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, fmt.Errorf("%s 에서 내려받다가 끊겼어요: %w", u.Host, err)
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s%s 가 허용 크기(%d MB)를 넘어요", u.Host, u.Path, max>>20)
	}
	return data, nil
}

// DataDir returns a directory under the cache where a tool may keep data between runs (a vulnerability
// database). Such data is never executed and never trusted for a verdict beyond what the tool itself does.
func (t *Toolchain) DataDir(name string) (string, error) {
	dir := filepath.Join(t.opts.CacheDir, "data", name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return dir, nil
}
