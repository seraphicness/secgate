package cargoaudit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/providers/ptest"
)

// The advisory database: fetched by secgate before anything of the tree is read, kept for runs that cannot
// fetch one, and trusted no further than it can be proven. These tests run the provider with the stand-in for
// cargo-audit, a network that is the test's, and a clock that is the test's.

func cacheOf(t *testing.T, w *world) string {
	t.Helper()
	dir, err := w.toolchainFor().DataDir(ID)
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func dbStats(t *testing.T, res *core.Result) map[string]any {
	t.Helper()
	db, ok := res.Stats["db"].(map[string]any)
	if !ok {
		t.Fatalf("the result does not record the database: %v", res.Stats)
	}
	return db
}

func digestOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func readState(t *testing.T, dir string) cacheState {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, stateFile))
	if err != nil {
		t.Fatal(err)
	}
	var state cacheState
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	return state
}

// A world with one lock file that cargo-audit calls clean, whatever database it is given.
func databaseWorld(t *testing.T) (*world, string) {
	t.Helper()
	w := fakeWorld(t)
	w.answer(canaryAnswer(2), cleanAnswer(plainLock, 2, 2))
	return w, plainTree(t)
}

func TestDatabaseIsFetchedAndKept(t *testing.T) {
	w, root := databaseWorld(t)
	archive := archiveOf(t, canaryAdvisories(), w.now.Add(-time.Hour))
	w.serveBytes(archive)
	res := w.run(root, "")
	ptest.MustBeClean(t, res)
	if w.fetches != 1 {
		t.Errorf("the database was fetched %d times", w.fetches)
	}
	db := dbStats(t, res)
	if db["digest"] != "sha256:"+digestOf(archive) || db["commit"] != testCommit || db["advisories"] != 2 {
		t.Errorf("recorded: %v", db)
	}
	if db["refreshedAt"] != w.now.Format(time.RFC3339) || db["committedAt"] != w.now.Add(-time.Hour).Format(time.RFC3339) {
		t.Errorf("recorded times: %v", db)
	}
	if len(res.Notes) != 0 {
		t.Errorf("notes: %q", res.Notes)
	}

	// The cache holds the archive as it was served and a note about it — not the unpacked files.
	cache := cacheOf(t, w)
	name := archivePrefix + digestOf(archive) + archiveSuffix
	if got := listTree(cache); len(got) != 2 || got[0] != name || got[1] != stateFile {
		t.Fatalf("cache holds %v", got)
	}
	if kept, err := os.ReadFile(filepath.Join(cache, name)); err != nil || digestOf(kept) != digestOf(archive) {
		t.Errorf("the kept archive is not the one that was served (%v)", err)
	}
	if state := readState(t, cache); state.Schema != stateSchema || state.Digest != digestOf(archive) || !state.RefreshedAt.Equal(w.now) {
		t.Errorf("state: %+v", state)
	}

	// The database is fetched for every run; the same archive is not written again, its date moves on.
	first := w.now
	w.now = first.Add(5 * time.Hour)
	ptest.MustBeClean(t, w.run(root, ""))
	if w.fetches != 2 {
		t.Errorf("the second run fetched %d times in all, want 2", w.fetches)
	}
	if state := readState(t, cache); state.Digest != digestOf(archive) || !state.RefreshedAt.Equal(w.now) {
		t.Errorf("state after the second run: %+v", state)
	}

	// When upstream has moved on, so does the cache.
	newer := archiveOf(t, with(map[string]string{"crates/left/RUSTSEC-2099-0001.md": advisoryText("RUSTSEC-2099-0001", "left", "")}), w.now.Add(-time.Minute))
	w.serveBytes(newer)
	w.answer(canaryAnswer(3), cleanAnswer(plainLock, 3, 2))
	res = w.run(root, "")
	ptest.MustBeClean(t, res)
	if state := readState(t, cache); state.Digest != digestOf(newer) {
		t.Errorf("state after upstream changed: %+v", state)
	}
	if db := dbStats(t, res); db["digest"] != "sha256:"+digestOf(newer) || db["advisories"] != 3 {
		t.Errorf("recorded: %v", db)
	}
}

// A database that cannot be refreshed may be used for a while, and the result says so. After that the run
// fails: it would pass on old knowledge.
func TestDatabaseOutage(t *testing.T) {
	w, root := databaseWorld(t)
	first := w.now
	ptest.MustBeClean(t, w.run(root, ""))
	w.outage()

	stale := func(res *core.Result) {
		t.Helper()
		ptest.MustBeClean(t, res)
		n := notes(res)
		if len(res.Notes) != 1 || !strings.Contains(n, "새로 받지 못해서") || !strings.Contains(n, "2026-06-01 12:00 UTC") || !strings.Contains(n, "network is down") {
			t.Errorf("the result does not say that an older database was used, from when, and why: %q", res.Notes)
		}
		if db := dbStats(t, res); db["refreshedAt"] != first.Format(time.RFC3339) {
			t.Errorf("recorded: %v", db)
		}
	}

	w.now = first.Add(71 * time.Hour)
	stale(w.run(root, ""))
	w.now = first.Add(72 * time.Hour)
	stale(w.run(root, ""))

	w.calls()
	w.now = first.Add(73 * time.Hour)
	res := w.run(root, "")
	ptest.MustFail(t, res, "마지막으로 받은 지 73시간 이 지나서(허용: 72시간)")
	ptest.MustFail(t, res, "network is down")
	if len(w.calls()) != 0 {
		t.Error("with a database that is too old, cargo-audit must not be started at all")
	}
	w.now = first.Add(40 * 24 * time.Hour)
	ptest.MustFail(t, w.run(root, ""), "마지막으로 받은 지 40일 이 지나서(허용: 3일)")

	// The allowance is a setting.
	stale(w.run(root, "version: 1\nproviders:\n  cargo-audit:\n    maxDbAge: 1000h\n"))
	w.now = first.Add(2 * time.Hour)
	stale(w.run(root, ""))
	ptest.MustFail(t, w.run(root, "version: 1\nproviders:\n  cargo-audit:\n    maxDbAge: 1h\n"), "마지막으로 받은 지 2시간 이 지나서(허용: 1시간)")
	w.now = first.Add(61 * time.Minute)
	ptest.MustFail(t, w.run(root, "version: 1\nproviders:\n  cargo-audit:\n    maxDbAge: 1h\n"), "마지막으로 받은 지 61분 이 지나서(허용: 60분)")

	// Once the network is back, the next run fetches again and the note is gone.
	w.now = first.Add(80 * time.Hour)
	w.serve(canaryAdvisories())
	if res := w.run(root, ""); res.Status != core.StatusOK || len(res.Notes) != 0 || dbStats(t, res)["refreshedAt"] != w.now.Format(time.RFC3339) {
		t.Errorf("after the outage: %s %q %v", res.Status, res.Notes, res.Stats)
	}
}

// Without any database there is no examination.
func TestDatabaseUnavailable(t *testing.T) {
	w, root := databaseWorld(t)
	w.outage()
	res := w.run(root, "")
	ptest.MustFail(t, res, "권고 DB를 준비하지 못했어요")
	ptest.MustFail(t, res, "network is down")
	ptest.MustFail(t, res, "받아 둔 DB가 없어요")
	if len(w.calls()) != 0 {
		t.Error("cargo-audit was started without a database")
	}
	if kept := listTree(cacheOf(t, w)); len(kept) != 0 {
		t.Errorf("cache: %v", kept)
	}
}

// In offline mode nothing is fetched: the database of an earlier run is used while it is recent enough.
func TestDatabaseOffline(t *testing.T) {
	w, root := databaseWorld(t)
	first := w.now

	// Never fetched: nothing to examine with.
	w.restart(true)
	w.answer(canaryAnswer(2), cleanAnswer(plainLock, 2, 2))
	ptest.MustFail(t, w.run(root, ""), "오프라인 모드라 새로 받지 않았어요")
	if w.fetches != 0 {
		t.Errorf("fetched %d times in offline mode", w.fetches)
	}

	w.restart(false)
	w.answer(canaryAnswer(2), cleanAnswer(plainLock, 2, 2))
	ptest.MustBeClean(t, w.run(root, ""))
	if w.fetches != 1 {
		t.Fatalf("fetched %d times", w.fetches)
	}

	w.restart(true)
	w.answer(canaryAnswer(2), cleanAnswer(plainLock, 2, 2))
	w.now = first.Add(48 * time.Hour)
	res := w.run(root, "")
	ptest.MustBeClean(t, res)
	if n := notes(res); len(res.Notes) != 1 || !strings.Contains(n, "오프라인 모드라 새로 받지 않았어요") {
		t.Errorf("notes: %q", res.Notes)
	}
	w.now = first.Add(96 * time.Hour)
	ptest.MustFail(t, w.run(root, ""), "마지막으로 받은 지 4일 이 지나서(허용: 3일)")
	if w.fetches != 1 {
		t.Errorf("fetched %d times in all, want 1: offline mode must not fetch", w.fetches)
	}
}

// A date in the future says nothing about the age of the database.
func TestDatabaseClock(t *testing.T) {
	w, root := databaseWorld(t)
	first := w.now
	ptest.MustBeClean(t, w.run(root, ""))
	w.outage()

	w.now = first.Add(-24 * time.Hour)
	ptest.MustFail(t, w.run(root, ""), "지금보다 뒤라서")
	// A clock that is a few minutes off is a clock that is a few minutes off.
	w.now = first.Add(-5 * time.Minute)
	if res := w.run(root, ""); res.Status != core.StatusOK || len(res.Notes) != 1 {
		t.Errorf("status %s (%s), notes %q", res.Status, res.Reason, res.Notes)
	}
}

// The cache is a place on disk like any other: what lies there is checked before it is used.
func TestDatabaseCacheIsNotTrusted(t *testing.T) {
	w, root := databaseWorld(t)
	ptest.MustBeClean(t, w.run(root, ""))
	cache := cacheOf(t, w)
	good := readState(t, cache)
	archivePath := filepath.Join(cache, archivePrefix+good.Digest+archiveSuffix)
	archive, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	w.outage()
	w.now = w.now.Add(time.Hour)

	writeState := func(state any) {
		t.Helper()
		data, err := json.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cache, stateFile), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	restore := func() {
		t.Helper()
		writeState(good)
		if err := os.WriteFile(archivePath, archive, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The control: as the run left it, the cache is used.
	if res := w.run(root, ""); res.Status != core.StatusOK || len(res.Notes) != 1 {
		t.Fatalf("status %s (%s)", res.Status, res.Reason)
	}

	// Another archive under the recorded name.
	other := archiveOf(t, map[string]string{"crates/left/RUSTSEC-2099-0001.md": advisoryText("RUSTSEC-2099-0001", "left", "")}, w.now)
	if err := os.WriteFile(archivePath, other, 0o600); err != nil {
		t.Fatal(err)
	}
	ptest.MustFail(t, w.run(root, ""), "기록된 해시와 달라요")

	// The same, with the note rewritten to match: the archive is then what the note says — and still has to
	// pass the canary, which a database without the known advisories does not.
	otherPath := filepath.Join(cache, archivePrefix+digestOf(other)+archiveSuffix)
	if err := os.WriteFile(otherPath, other, 0o600); err != nil {
		t.Fatal(err)
	}
	writeState(cacheState{Schema: stateSchema, Digest: digestOf(other), RefreshedAt: w.now})
	w.answer(fakeRule{Lock: "Written by secgate", Stdout: fakeReport{advisories: 1, dependencies: 2}.String()}, cleanAnswer(plainLock, 1, 2))
	res := w.run(root, "")
	ptest.MustFail(t, res, "캐시에 있던 DB도 쓸 수 없어요")
	ptest.MustFail(t, res, canaryVulnID+" 를 보고하지 않았어요")
	os.Remove(otherPath)
	w.answer(canaryAnswer(2), cleanAnswer(plainLock, 2, 2))

	// The archive is gone.
	restore()
	os.Remove(archivePath)
	ptest.MustFail(t, w.run(root, ""), "받아 둔 DB 파일을 읽지 못했어요")

	// The archive is not a file.
	if err := os.Mkdir(archivePath, 0o700); err != nil {
		t.Fatal(err)
	}
	ptest.MustFail(t, w.run(root, ""), "일반 파일이 아니에요")
	os.Remove(archivePath)

	// The note is damaged, of another version, or names something that is no digest.
	restore()
	if err := os.WriteFile(filepath.Join(cache, stateFile), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	ptest.MustFail(t, w.run(root, ""), "state.json 를 읽지 못했어요")
	for name, state := range map[string]any{
		"another schema":   cacheState{Schema: stateSchema + 1, Digest: good.Digest, RefreshedAt: good.RefreshedAt},
		"no date":          cacheState{Schema: stateSchema, Digest: good.Digest},
		"no digest":        cacheState{Schema: stateSchema, RefreshedAt: good.RefreshedAt},
		"a path as digest": cacheState{Schema: stateSchema, Digest: "../../../../somewhere/else", RefreshedAt: good.RefreshedAt},
		"an empty object":  map[string]any{},
	} {
		writeState(state)
		if res := w.run(root, ""); res.Status != core.StatusError || !strings.Contains(res.Reason, "state.json 의 내용이 올바르지 않아요") {
			t.Errorf("%s: status %s (%s)", name, res.Status, res.Reason)
		}
	}

	// The control again: put back, it works.
	restore()
	if res := w.run(root, ""); res.Status != core.StatusOK {
		t.Fatalf("status %s (%s)", res.Status, res.Reason)
	}
}

// What was fetched is used only if it can be unpacked and passes the canary. Otherwise the run falls back on
// the database it kept — within the same limits as when nothing could be fetched.
func TestFetchedDatabaseUnusable(t *testing.T) {
	w, root := databaseWorld(t)

	// Nothing kept yet: an unusable download is the end of the run.
	w.serveBytes([]byte("<html>rate limit exceeded</html>"))
	res := w.run(root, "")
	ptest.MustFail(t, res, "받은 권고 DB를 쓸 수 없어요")
	ptest.MustFail(t, res, "받아 둔 DB가 없어요")
	if kept := listTree(cacheOf(t, w)); len(kept) != 0 {
		t.Errorf("an unusable download was kept: %v", kept)
	}

	first := w.now
	w.serve(canaryAdvisories())
	ptest.MustBeClean(t, w.run(root, ""))
	good := readState(t, cacheOf(t, w))
	w.calls()

	// Damaged on the way.
	w.now = first.Add(time.Hour)
	w.serveBytes([]byte("<html>rate limit exceeded</html>"))
	res = w.run(root, "")
	ptest.MustBeClean(t, res)
	if n := notes(res); len(res.Notes) != 1 || !strings.Contains(n, "새로 받지 못해서") || !strings.Contains(n, "압축을 풀지 못했어요") {
		t.Errorf("notes: %q", res.Notes)
	}

	// Complete, but cargo-audit cannot read what upstream now publishes: the canary fails with the new
	// database and passes with the old one.
	w.serve(with(map[string]string{"crates/left/RUSTSEC-2099-0001.md": "```toml\n[advisory]\nfuture = true\n```\n"}))
	w.answer(
		fakeRule{DB: "db-fetched", Exit: 1, Stderr: testdata(t, "database-broken.stderr")},
		canaryAnswer(2), cleanAnswer(plainLock, 2, 2))
	w.calls()
	res = w.run(root, "")
	ptest.MustBeClean(t, res)
	if n := notes(res); len(res.Notes) != 1 || !strings.Contains(n, "새로 받지 못해서") || !strings.Contains(n, "unexpected start of advisory") {
		t.Errorf("notes: %q", res.Notes)
	}
	calls := w.calls()
	if len(calls) != 3 || !strings.HasSuffix(argAfter(calls[0], "--db"), "db-fetched") || !strings.HasSuffix(argAfter(calls[1], "--db"), "db-cached") || argAfter(calls[2], "--db") != argAfter(calls[1], "--db") {
		t.Errorf("want a canary with the new database, one with the kept one, and the scan with the kept one; got %d calls", len(calls))
	}
	if db := dbStats(t, res); db["digest"] != "sha256:"+good.Digest || db["refreshedAt"] != first.Format(time.RFC3339) {
		t.Errorf("recorded: %v", db)
	}
	// What failed did not replace what works.
	if state := readState(t, cacheOf(t, w)); state != good {
		t.Errorf("state: %+v, want %+v", state, good)
	}

	// The same limits apply as in an outage.
	w.now = first.Add(100 * time.Hour)
	ptest.MustFail(t, w.run(root, ""), "마지막으로 받은 지 4일 이 지나서(허용: 3일)")
}

// A database nobody has touched for months is refused, as cargo-audit's own update would.
func TestDatabaseAbandonedUpstream(t *testing.T) {
	w, root := databaseWorld(t)
	w.serveBytes(archiveOf(t, canaryAdvisories(), w.now.Add(-91*24*time.Hour)))
	res := w.run(root, "")
	ptest.MustFail(t, res, "마지막으로 바뀐 지 91일 이 지났어요")
	if len(w.calls()) != 0 {
		t.Error("cargo-audit was started with a database that is refused")
	}
	if kept := listTree(cacheOf(t, w)); len(kept) != 0 {
		t.Errorf("a refused database was kept: %v", kept)
	}

	w.serveBytes(archiveOf(t, canaryAdvisories(), w.now.Add(-89*24*time.Hour)))
	ptest.MustBeClean(t, w.run(root, ""))

	// Kept, and grown too old in the cache: refused as well.
	w.outage()
	w.now = w.now.Add(48 * time.Hour)
	res = w.run(root, "")
	ptest.MustFail(t, res, "캐시에 있던 DB도 쓸 수 없어요")
	ptest.MustFail(t, res, "마지막으로 바뀐 지 91일 이 지났어요")
}

func TestUpstreamAge(t *testing.T) {
	now := testNow
	for name, c := range map[string]struct {
		committed time.Time
		// want is part of the refusal; empty when the database is accepted.
		want string
	}{
		"an hour ago":      {now.Add(-time.Hour), ""},
		"90 days ago":      {now.Add(-90 * 24 * time.Hour), ""},
		"90 days and more": {now.Add(-90*24*time.Hour - time.Second), "마지막으로 바뀐 지 90일 이 지났어요"},
		"years ago":        {time.Unix(0, 0), "지났어요 (1970-01-01)"},
		// No time at all is not "a very long time ago": the reason given is that it is not known.
		"unknown": {time.Time{}, "언제 마지막으로 바뀌었는지 알 수 없어요"},
		// A commit dated ahead of this machine's clock is not old.
		"tomorrow": {now.Add(24 * time.Hour), ""},
	} {
		err := upstreamAge(&database{committedAt: c.committed}, now)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: refused: %v", name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v, want a refusal mentioning %q", name, err, c.want)
		}
	}
}

// A run whose database could not be kept still counts; the result says what that means for later runs.
func TestDatabaseCannotBeKept(t *testing.T) {
	w, root := databaseWorld(t)
	// A folder where the note belongs: it cannot be replaced by a file.
	if err := os.Mkdir(filepath.Join(cacheOf(t, w), stateFile), 0o700); err != nil {
		t.Fatal(err)
	}
	res := w.run(root, "")
	ptest.MustBeClean(t, res)
	if n := notes(res); len(res.Notes) != 1 || !strings.Contains(n, "캐시에 저장하지 못했어요") {
		t.Errorf("notes: %q", res.Notes)
	}
	// And a later run that cannot fetch finds nothing it could use.
	w.outage()
	ptest.MustFail(t, w.run(root, ""), "캐시에도 쓸 수 있는 DB가 없어요")
}

// Archives of earlier states are removed once no run can still be reading them.
func TestDatabaseCacheIsTidied(t *testing.T) {
	w, root := databaseWorld(t)
	// The age of a file is measured against the clock of the run, so this test runs at the real time.
	w.now = time.Now()
	first := archiveOf(t, canaryAdvisories(), w.now.Add(-2*time.Hour))
	w.serveBytes(first)
	ptest.MustBeClean(t, w.run(root, ""))
	cache := cacheOf(t, w)
	leftover := filepath.Join(cache, tempPrefix+"123")
	unrelated := filepath.Join(cache, "notes.txt")
	for _, path := range []string{leftover, unrelated} {
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// A new state half an hour later: the old archive may still be in use by a run that started earlier.
	w.now = w.now.Add(30 * time.Minute)
	second := archiveOf(t, canaryAdvisories(), w.now.Add(-time.Minute))
	w.serveBytes(second)
	ptest.MustBeClean(t, w.run(root, ""))
	names := func() string { return strings.Join(listTree(cache), " ") }
	for _, want := range []string{archivePrefix + digestOf(first) + archiveSuffix, archivePrefix + digestOf(second) + archiveSuffix, tempPrefix + "123", "notes.txt", stateFile} {
		if !strings.Contains(names(), want) {
			t.Errorf("after 30 minutes the cache lacks %s: %s", want, names())
		}
	}

	// Two hours later it is removed, with what an interrupted run left behind. Other files are not touched.
	w.now = w.now.Add(2 * time.Hour)
	third := archiveOf(t, canaryAdvisories(), w.now.Add(-time.Minute))
	w.serveBytes(third)
	ptest.MustBeClean(t, w.run(root, ""))
	want := []string{archivePrefix + digestOf(third) + archiveSuffix, "notes.txt", stateFile}
	got := listTree(cache)
	if strings.Join(got, " ") != strings.Join(sorted(want), " ") {
		t.Errorf("cache holds %v, want %v", got, sorted(want))
	}
}

func sorted(list []string) []string {
	out := append([]string{}, list...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func TestRoundAge(t *testing.T) {
	for d, want := range map[time.Duration]string{
		30 * time.Second:    "0분",
		59 * time.Minute:    "59분",
		90 * time.Minute:    "1시간",
		47 * time.Hour:      "47시간",
		48 * time.Hour:      "2일",
		73 * time.Hour:      "3일",
		91 * 24 * time.Hour: "91일",
	} {
		if got := roundAge(d); got != want {
			t.Errorf("roundAge(%s) = %q, want %q", d, got, want)
		}
	}
}
