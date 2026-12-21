package toolchain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"github.com/seraphicness/secgate/internal/pins"
)

// fetch returns the path of the pinned release file, taken from the cache or downloaded. Either way the file's
// SHA-256 has just been compared with the pin when fetch returns.
func (t *Toolchain) fetch(ctx context.Context, name string, pin pins.Binary, asset pins.Asset) (string, error) {
	return t.fetchWith(ctx, t.client, name, pin, asset, maxDownloadBytes)
}

// fetchWith is fetch with the HTTP client and the size bound of the caller: a bundle is larger than any binary.
func (t *Toolchain) fetchWith(ctx context.Context, client *http.Client, name string, pin pins.Binary, asset pins.Asset, max int64) (string, error) {
	dir := filepath.Join(t.opts.CacheDir, "downloads", name, pin.Version)
	path := filepath.Join(dir, asset.File)

	if sum, err := hashFile(path); err == nil {
		if sum == asset.SHA256 {
			return path, nil
		}
		// The cache is not trusted. A file that does not match is thrown away and fetched again.
		t.logf("캐시에 있던 %s 가 고정된 해시와 달라 버리고 다시 받아요", asset.File)
		if err := os.Remove(path); err != nil {
			return "", fmt.Errorf("해시가 다른 캐시 파일을 지우지 못했어요: %w", err)
		}
	}
	if t.opts.Offline {
		return "", fmt.Errorf("%s %s 가 캐시에 없고, 오프라인 모드라 내려받을 수 없어요", name, pin.Version)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}

	url := pin.URL(asset)
	t.logf("%s %s 내려받는 중 (%s)", name, pin.Version, asset.File)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "secgate")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("%s 를 내려받지 못했어요: %w", asset.File, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s 를 내려받지 못했어요: HTTP %d", asset.File, resp.StatusCode)
	}

	tmp, err := os.CreateTemp(dir, ".download-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name()) // a no-op after the rename below
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, max+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", fmt.Errorf("%s 를 내려받다가 끊겼어요: %w", asset.File, err)
	}
	if n > max {
		return "", fmt.Errorf("%s 가 허용 크기(%d MB)를 넘어요", asset.File, max>>20)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != asset.SHA256 {
		// Never keep, unpack or run a file that fails the check.
		return "", fmt.Errorf("%s 의 SHA-256 이 고정된 값과 달라요 (받은 값 %s…). 실행하지 않아요", asset.File, got[:16])
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return "", err
	}
	return path, nil
}
