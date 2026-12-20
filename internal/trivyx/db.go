package trivyx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// ToolName is the name of Trivy in the pin list.
const ToolName = "trivy"

// DefaultMaxDBAge is how old the vulnerability database may be before a scan with it no longer counts. The
// database is rebuilt every few hours; three days leaves room for a registry outage over a weekend.
const DefaultMaxDBAge = 72 * time.Hour

// downloadTimeout bounds one refresh of the database.
const downloadTimeout = 20 * time.Minute

// DB is the vulnerability database a scan uses.
type DB struct {
	// CacheDir is the Trivy cache directory that holds the database (give it as --cache-dir).
	CacheDir string
	// Version is the format of the database.
	Version int
	// UpdatedAt is when the database was built; DownloadedAt, when it was fetched.
	UpdatedAt    time.Time
	DownloadedAt time.Time
	// Stale is set when the database could not be refreshed and the copy of an earlier run is used. It says why.
	Stale string
}

// Stats is what a result records about the database, for the audit trail.
func (db *DB) Stats() map[string]any {
	return map[string]any{
		"version":      db.Version,
		"updatedAt":    db.UpdatedAt.UTC().Format(time.RFC3339),
		"downloadedAt": db.DownloadedAt.UTC().Format(time.RFC3339),
	}
}

// Binary returns the pinned Trivy and how a result names it.
func Binary(ctx context.Context, tools *toolchain.Toolchain) (*toolchain.Tool, *core.ToolInfo, error) {
	tool, err := tools.Binary(ctx, ToolName)
	if err != nil {
		return nil, nil, err
	}
	return tool, &core.ToolInfo{Name: ToolName, Version: tool.Version, Digest: "sha256:" + tool.SHA256}, nil
}

// prepareMu lets one provider at a time refresh the database: they share the cache.
var prepareMu sync.Mutex

// Prepare makes sure the cache holds a vulnerability database that is recent enough, refreshing it when
// downloads are allowed.
//
// This is the one step in which Trivy uses the network, and in it Trivy reads nothing of the examined tree: it
// runs in scratch, an empty directory, and is given no target. The scans that follow read the tree and are cut
// off from the network (see toolchain.Sealed).
//
// A refresh that fails — the registry is down, or limits requests — is tolerated while the database in the
// cache is younger than maxAge. An older one is an error: vulnerabilities published since would be missed, and
// the check would pass on yesterday's knowledge.
func Prepare(ctx context.Context, tools *toolchain.Toolchain, tool *toolchain.Tool, scratch string, maxAge time.Duration, now time.Time) (*DB, error) {
	cache, err := tools.DataDir(ToolName)
	if err != nil {
		return nil, err
	}
	if maxAge <= 0 {
		maxAge = DefaultMaxDBAge
	}
	prepareMu.Lock()
	defer prepareMu.Unlock()

	var refreshErr error
	if tools.Offline() {
		refreshErr = errors.New("오프라인 모드라 새로 받지 않았어요")
	} else {
		out, err := tools.Run(ctx, tool, toolchain.Cmd{
			Args:    []string{"fs", "--download-db-only", "--cache-dir", cache, "--skip-version-check", "--disable-telemetry", "--no-progress", "--config", ""},
			Dir:     scratch,
			Timeout: downloadTimeout,
		})
		switch {
		case err != nil:
			if ctx.Err() != nil {
				return nil, err
			}
			refreshErr = err
		default:
			refreshErr = out.Expect(tools, ToolName, 0)
		}
	}

	db, err := readDB(cache)
	if err != nil {
		if refreshErr != nil {
			return nil, fmt.Errorf("취약점 DB를 준비하지 못했어요. 새로 받지 못했고(%w) 캐시에도 쓸 수 있는 DB가 없어요", refreshErr)
		}
		return nil, fmt.Errorf("Trivy 가 받은 취약점 DB를 읽지 못했어요: %w", err)
	}
	if age := now.Sub(db.UpdatedAt); age > maxAge {
		msg := fmt.Sprintf("취약점 DB가 %s 전에 만들어진 것이라(허용: %s) 그 뒤에 공개된 취약점을 놓쳐요", roundAge(age), roundAge(maxAge))
		if refreshErr != nil {
			return nil, fmt.Errorf("%s. 새로 받지도 못했어요: %w", msg, refreshErr)
		}
		return nil, errors.New(msg)
	}
	if refreshErr != nil {
		db.Stale = refreshErr.Error()
	}
	return db, nil
}

// readDB reads what the cache says about its database.
func readDB(cache string) (*DB, error) {
	dir := filepath.Join(cache, "db")
	data, err := os.ReadFile(filepath.Join(dir, "metadata.json"))
	if err != nil {
		return nil, err
	}
	var meta struct {
		Version      int       `json:"Version"`
		UpdatedAt    time.Time `json:"UpdatedAt"`
		DownloadedAt time.Time `json:"DownloadedAt"`
	}
	if err := json.Unmarshal(data, &meta); err != nil {
		return nil, fmt.Errorf("metadata.json: %w", err)
	}
	if meta.UpdatedAt.IsZero() {
		return nil, errors.New("metadata.json 에 DB를 만든 시각이 없어요")
	}
	if info, err := os.Stat(filepath.Join(dir, "trivy.db")); err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return nil, errors.New("trivy.db 파일이 없거나 비어 있어요")
	}
	return &DB{CacheDir: cache, Version: meta.Version, UpdatedAt: meta.UpdatedAt, DownloadedAt: meta.DownloadedAt}, nil
}

// roundAge writes a duration the way a person would say it.
func roundAge(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%d일", int(d.Hours()/24))
	case d >= time.Hour:
		return fmt.Sprintf("%d시간", int(d.Hours()))
	default:
		return fmt.Sprintf("%d분", int(d.Minutes()))
	}
}
