package cargoaudit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// advisoryDBURL is where the advisory database comes from: GitHub's archive of the default branch of the
// repository cargo-audit itself would fetch (rustsec: repository/git.rs, DEFAULT_URL). The address is fixed
// here; nothing in the examined tree or in the settings can change it.
const advisoryDBURL = "https://github.com/RustSec/advisory-db/archive/HEAD.tar.gz"

// DefaultMaxDBAge is how long the advisory database of an earlier run may stand in for one that could not be
// fetched. The same three days as for the other vulnerability database: room for an outage over a weekend.
const DefaultMaxDBAge = 72 * time.Hour

// upstreamStaleAfter is the age of the last change of the database beyond which cargo-audit itself refuses it
// when it fetches (rustsec: repository/git/commit.rs, STALE_AFTER): a database nobody has touched for that
// long is more likely an abandoned copy than a quiet quarter.
const upstreamStaleAfter = 90 * 24 * time.Hour

// clockSlack is how far in the future a time stamp may lie and still be taken for "now".
const clockSlack = 10 * time.Minute

// database is the advisory database one run scans with.
type database struct {
	// dir holds the advisories as plain files, in a directory of this run: what cargo-audit is given as --db.
	dir string
	// digest is the SHA-256 of the archive the files were taken from.
	digest string
	// commit and committedAt say which state of the upstream repository this is.
	commit      string
	committedAt time.Time
	// refreshedAt is when the archive was fetched.
	refreshedAt time.Time
	// stale is set when no new archive could be fetched and the one of an earlier run is used. It says why.
	stale string
	// unsaved is set when the fetched archive could not be kept for later runs. It says why.
	unsaved string
	// advisories is the number of advisories cargo-audit loaded from dir, as it reported for the canary.
	advisories int
	index      *advisoryIndex
}

// stats is what a result records about the database, for the audit trail.
func (db *database) stats() map[string]any {
	out := map[string]any{
		"advisories":  db.advisories,
		"digest":      "sha256:" + db.digest,
		"refreshedAt": db.refreshedAt.UTC().Format(time.RFC3339),
	}
	if db.commit != "" {
		out["commit"] = db.commit
	}
	if !db.committedAt.IsZero() {
		out["committedAt"] = db.committedAt.UTC().Format(time.RFC3339)
	}
	return out
}

// The cache keeps the last archive that worked, and a note about it. Both are small files that are only ever
// replaced as a whole, so runs that share a cache cannot see half of one.
const (
	stateFile     = "state.json"
	archivePrefix = "advisory-db-"
	archiveSuffix = ".tar.gz"
	stateSchema   = 1
)

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// cacheState is the note kept beside the archive.
type cacheState struct {
	Schema int `json:"schema"`
	// Digest is the SHA-256 of the archive; the archive file carries it in its name.
	Digest string `json:"digest"`
	// RefreshedAt is when the archive was last fetched and found to be what upstream serves.
	RefreshedAt time.Time `json:"refreshedAt"`
}

// cacheMu lets one run at a time of this process read and replace the cached archive.
var cacheMu sync.Mutex

// prepare gets the advisory database ready for this run.
//
// This is the one step that uses the network, and it reads nothing of the examined tree: the archive is
// fetched from a fixed address by secgate itself (cargo-audit never goes online here), unpacked into a
// directory of this run, and proven usable by the canary. The scans that follow read the tree and are cut off
// from the network.
//
// A refresh that fails — GitHub is unreachable, the archive is damaged, the pinned cargo-audit cannot read
// what upstream now publishes — is tolerated while the archive kept from an earlier run was fetched less than
// maxAge ago. An older one is an error: advisories published since would be missed, and the check would pass
// on old knowledge. The age counts from the last successful fetch, not from the last change upstream: the
// database changes only when an advisory is filed, and weeks can pass between two changes.
func (s *scan) prepare(ctx context.Context, maxAge time.Duration) error {
	if maxAge <= 0 {
		maxAge = DefaultMaxDBAge
	}
	tools := s.env.Tools
	cache, err := tools.DataDir(ID)
	if err != nil {
		return err
	}
	now := s.env.Now()
	cacheMu.Lock()
	defer cacheMu.Unlock()

	var refreshErr error
	if tools.Offline() {
		refreshErr = errors.New("오프라인 모드라 새로 받지 않았어요")
	} else {
		archive, err := tools.FetchData(ctx, advisoryDBURL, maxArchiveBytes)
		if err == nil {
			var db *database
			if db, err = s.load(ctx, archive, "fetched", now); err == nil {
				db.refreshedAt = now
				if err := saveCache(cache, archive, db.digest, now); err != nil {
					db.unsaved = err.Error()
				}
				s.db = db
				return nil
			}
		}
		if ctx.Err() != nil {
			return err
		}
		refreshErr = err
	}

	// No new archive: fall back on the one an earlier run kept, if it is recent enough.
	state, archive, err := readCache(cache)
	if err != nil {
		return fmt.Errorf("권고 DB를 준비하지 못했어요. 새로 받지 못했고(%w) 캐시에도 쓸 수 있는 DB가 없어요 (%v)", refreshErr, err)
	}
	age := now.Sub(state.RefreshedAt)
	switch {
	case age < -clockSlack:
		return fmt.Errorf("캐시에 있는 권고 DB의 시각(%s)이 지금보다 뒤라서 얼마나 오래됐는지 알 수 없어요. 새로 받지도 못했어요: %w",
			state.RefreshedAt.UTC().Format("2006-01-02 15:04 UTC"), refreshErr)
	case age > maxAge:
		passed, allowed := roundAge(age), roundAge(maxAge)
		if passed == allowed {
			// "3일 (허용: 3일)" would not say what is wrong.
			passed, allowed = fmt.Sprintf("%d시간", int(age.Hours())), fmt.Sprintf("%d시간", int(maxAge.Hours()))
		}
		if passed == allowed {
			passed, allowed = fmt.Sprintf("%d분", int(age.Minutes())), fmt.Sprintf("%d분", int(maxAge.Minutes()))
		}
		return fmt.Errorf("권고 DB를 마지막으로 받은 지 %s 이 지나서(허용: %s) 그 뒤에 공개된 권고를 놓쳐요. 새로 받지도 못했어요: %w",
			passed, allowed, refreshErr)
	}
	db, err := s.load(ctx, archive, "cached", now)
	if err != nil {
		if ctx.Err() != nil {
			return err
		}
		return fmt.Errorf("권고 DB를 준비하지 못했어요. 새로 받지 못했고(%w) 캐시에 있던 DB도 쓸 수 없어요: %v", refreshErr, err)
	}
	db.refreshedAt, db.stale = state.RefreshedAt, refreshErr.Error()
	s.db = db
	return nil
}

// load unpacks an archive into a directory of this run and proves, with the canary, that cargo-audit reads it
// and finds what is known to be in it. An archive that fails here is not used, wherever it came from.
func (s *scan) load(ctx context.Context, archive []byte, label string, now time.Time) (*database, error) {
	sum := sha256.Sum256(archive)
	dir := filepath.Join(s.env.WorkDir, "db-"+label)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, err
	}
	content, err := unpack(archive, dir)
	if err != nil {
		return nil, fmt.Errorf("받은 권고 DB를 쓸 수 없어요: %w", err)
	}
	db := &database{
		dir:         dir,
		digest:      hex.EncodeToString(sum[:]),
		commit:      content.commit,
		committedAt: content.committedAt,
		index:       content.index,
	}
	if err := upstreamAge(db, now); err != nil {
		return nil, err
	}
	if db.advisories, err = s.canary(ctx, db); err != nil {
		return nil, err
	}
	return db, nil
}

// upstreamAge refuses a database whose last change is older than cargo-audit itself would accept.
func upstreamAge(db *database, now time.Time) error {
	if db.committedAt.IsZero() {
		return errors.New("권고 DB가 언제 마지막으로 바뀌었는지 알 수 없어요 (압축 파일에 시각이 없어요). 오래 방치된 DB일 수 있어서 쓰지 않아요")
	}
	if age := now.Sub(db.committedAt); age > upstreamStaleAfter {
		return fmt.Errorf("권고 DB가 마지막으로 바뀐 지 %s 이 지났어요 (%s). cargo-audit 도 90일 넘게 그대로인 DB는 방치된 것으로 보고 쓰지 않아요",
			roundAge(age), db.committedAt.UTC().Format("2006-01-02"))
	}
	return nil
}

// readCache returns the archive an earlier run kept, checked against the digest recorded with it.
func readCache(dir string) (*cacheState, []byte, error) {
	data, err := readBounded(filepath.Join(dir, stateFile), 64<<10)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, errors.New("받아 둔 DB가 없어요")
		}
		return nil, nil, err
	}
	var state cacheState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, nil, fmt.Errorf("%s 를 읽지 못했어요: %w", stateFile, err)
	}
	if state.Schema != stateSchema || !digestPattern.MatchString(state.Digest) || state.RefreshedAt.IsZero() {
		return nil, nil, fmt.Errorf("%s 의 내용이 올바르지 않아요", stateFile)
	}
	archive, err := readBounded(filepath.Join(dir, archivePrefix+state.Digest+archiveSuffix), maxArchiveBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("받아 둔 DB 파일을 읽지 못했어요: %w", err)
	}
	if sum := sha256.Sum256(archive); hex.EncodeToString(sum[:]) != state.Digest {
		// The cache is not trusted: a file that is not what the note says is not used.
		return nil, nil, errors.New("받아 둔 DB 파일이 기록된 해시와 달라요")
	}
	return &state, archive, nil
}

// saveCache keeps an archive that worked, for runs that cannot fetch one.
func saveCache(dir string, archive []byte, digest string, now time.Time) error {
	name := archivePrefix + digest + archiveSuffix
	// The same archive is fetched again and again between two changes upstream; it is then already there.
	if kept, err := readBounded(filepath.Join(dir, name), maxArchiveBytes); err != nil || sha256.Sum256(kept) != sha256.Sum256(archive) {
		if err := replaceFile(filepath.Join(dir, name), archive); err != nil {
			return err
		}
	}
	state, err := json.Marshal(cacheState{Schema: stateSchema, Digest: digest, RefreshedAt: now.UTC()})
	if err != nil {
		return err
	}
	if err := replaceFile(filepath.Join(dir, stateFile), append(state, '\n')); err != nil {
		return err
	}
	// Archives of earlier states are no longer needed. One that was written a moment ago may still be read by
	// another run that started before this one, so only older ones go. Failing to tidy up is not a failure.
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	for _, e := range entries {
		old := strings.HasPrefix(e.Name(), archivePrefix) && strings.HasSuffix(e.Name(), archiveSuffix) && e.Name() != name
		if !old && !strings.HasPrefix(e.Name(), tempPrefix) {
			continue
		}
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() && now.Sub(info.ModTime()) > time.Hour {
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
	return nil
}

const tempPrefix = ".tmp-"

// replaceFile writes a file so that a reader sees either the old content or the new, never a part.
func replaceFile(path string, content []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), tempPrefix+"*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // a no-op after the rename below
	_, err = tmp.Write(content)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// readBounded reads a regular file of at most max bytes.
func readBounded(path string, max int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: 일반 파일이 아니에요", filepath.Base(path))
	}
	if info.Size() > max {
		return nil, fmt.Errorf("%s: 파일이 너무 커요", filepath.Base(path))
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s: 파일이 너무 커요", filepath.Base(path))
	}
	return data, nil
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
