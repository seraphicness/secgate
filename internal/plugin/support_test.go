package plugin

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/providers/ptest"
)

// The test binary doubles as a fake plugin: started with the single argument "run" it speaks the protocol
// instead of running tests. What it does is chosen by the content of the file "mode.bin" it is sent, so that
// one executable covers every way a plugin can misbehave.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "run" {
		os.Exit(fakePlugin())
	}
	os.Exit(m.Run())
}

// sentinelVar is set in the test process; a plugin must not see it.
const sentinelVar = "SECGATE_PLUGIN_TEST_SENTINEL"

func fakePlugin() int {
	in, _ := io.ReadAll(os.Stdin)
	frames, err := splitFrames(in, 64<<20, 1<<20)
	if err != nil || len(frames) < 2 {
		fmt.Fprintln(os.Stderr, "fake: bad input", err)
		return 2
	}
	var req requestMsg
	if err := json.Unmarshal(frames[0], &req); err != nil {
		return 2
	}
	var files []fileMsg
	mode := "ok"
	for _, f := range frames[1 : len(frames)-1] {
		var m fileMsg
		if err := json.Unmarshal(f, &m); err != nil {
			return 2
		}
		files = append(files, m)
		if m.Path == "mode.bin" {
			raw, _ := base64.StdEncoding.DecodeString(m.Content)
			mode = strings.TrimSpace(strings.Trim(string(raw), "\x00"))
		}
	}
	out := &bytes.Buffer{}
	put := func(v any) {
		data, _ := json.Marshal(v)
		appendFrame(out, data)
	}
	raw := func(s string) { appendFrame(out, []byte(s)) }
	name := req.Plugin
	if mode == "name" {
		name = "other"
	}
	version := ProtocolVersion
	if mode == "version" {
		version = 2
	}
	switch mode {
	case "empty":
		return 0
	case "garbage":
		os.Stdout.Write([]byte("not a frame at all, just text\n"))
		return 0
	case "crash":
		put(helloMsg{Type: typeHello, Protocol: version, Plugin: name, Version: "0.0.1"})
		os.Stdout.Write(out.Bytes())
		panic("fake plugin crashed")
	case "hang":
		time.Sleep(time.Hour)
	case "oversize":
		os.Stdout.Write([]byte{0, 0x10, 0, 0})
		os.Stdout.Write(bytes.Repeat([]byte{'{'}, 1<<20))
		return 0
	case "flood":
		os.Stderr.Write(bytes.Repeat([]byte("flood\n"), 30000))
	case "chatty":
		fmt.Fprintln(os.Stderr, "warning: something \x1b[31mred\x1b[0m\nsecond line")
	case "bigout":
		os.Stdout.Write(bytes.Repeat([]byte{0, 0, 0, 1, '{'}, 1<<20))
		return 0
	}
	put(helloMsg{Type: typeHello, Protocol: version, Plugin: name, Version: "0.0.1"})
	for _, f := range files {
		content, _ := base64.StdEncoding.DecodeString(f.Content)
		report := bytes.HasPrefix(content, []byte("KEY")) ||
			(mode == "env" && (os.Getenv(sentinelVar) != "" || os.Getenv("HTTPS_PROXY") != "http://127.0.0.1:1")) ||
			(mode == "cwd" && f.Path == "mode.bin" && fileExists("mode.bin"))
		if report {
			put(findingMsg{Type: typeFinding, Check: req.Checks[0], ID: "fake.key", Severity: "critical", Title: "가짜 키", Path: f.Path,
				Offset: ptr(int64(0)), Length: ptr(int64(3)), Confidence: "high", Evidence: "KEY 3바이트"})
		}
	}
	switch mode {
	case "error":
		put(errorMsg{Type: typeError, Message: "망가졌어요"})
		os.Stdout.Write(out.Bytes())
		return 1
	case "exit1":
		put(doneMsg{Type: typeDone, Files: ptr(len(files))})
		os.Stdout.Write(out.Bytes())
		return 1
	case "nodone":
		os.Stdout.Write(out.Bytes())
		return 0
	case "toomany":
		for range req.MaxFindings + 1 {
			put(gapMsg{Type: typeGap, Check: req.Checks[0], ID: "gap.fake", Reason: "많아요"})
		}
	case "gap":
		put(gapMsg{Type: typeGap, Check: req.Checks[0], ID: "gap.fake", Path: "mode.bin", Reason: "이 파일은 못 봤어요"})
	case "badfinding":
		raw(`{"type":"finding","check":"` + req.Checks[0] + `","id":"x","severity":"critical","title":"t\u202e","path":"mode.bin","offset":0,"length":1,"description":"","remediation":"","evidence":"","confidence":"high","cwe":[]}`)
	}
	put(doneMsg{Type: typeDone, Files: ptr(len(files))})
	if mode == "extra" {
		put(endMsg{Type: typeEnd})
	}
	os.Stdout.Write(out.Bytes())
	return 0
}

func ptr[T any](v T) *T { return &v }

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

var (
	fakeOnce sync.Once
	fakePath string
	fakeHash string
	fakeErr  error
)

// fake returns a copy of the test binary, to be configured as a plugin, and its SHA-256.
func fake(t *testing.T) (string, string) {
	t.Helper()
	fakeOnce.Do(func() {
		self, err := os.Executable()
		if err != nil {
			fakeErr = err
			return
		}
		data, err := os.ReadFile(self)
		if err != nil {
			fakeErr = err
			return
		}
		dir, err := os.MkdirTemp("", "secgate-fake-plugin-*")
		if err != nil {
			fakeErr = err
			return
		}
		fakePath = filepath.Join(dir, "fake-plugin.exe")
		if err := os.WriteFile(fakePath, data, 0o700); err != nil {
			fakeErr = err
			return
		}
		sum := sha256.Sum256(data)
		fakeHash = hex.EncodeToString(sum[:])
	})
	if fakeErr != nil {
		t.Fatal(fakeErr)
	}
	return fakePath, fakeHash
}

// config is a configuration that points proto-scan at a plugin.
func config(path, hash string, extra string) string {
	return fmt.Sprintf("version: 1\nproviders:\n  proto-scan:\n    path: '%s'\n    sha256: '%s'\n%s", path, hash, extra)
}

// tree builds a tree with the given files and a mode.bin naming the fake plugin's behaviour.
func tree(t *testing.T, mode string, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	ptest.WriteFile(t, dir, "mode.bin", "\x00"+mode)
	for rel, content := range files {
		ptest.WriteFile(t, dir, rel, content)
	}
	return dir
}

// runFake runs proto-scan with the fake plugin on a tree in the given mode.
func runFake(t *testing.T, mode string, files map[string]string, extra string) *core.Result {
	t.Helper()
	path, hash := fake(t)
	return ptest.Run(t, NewProtoScan(), tree(t, mode, files), config(path, hash, extra))
}

// frameOf builds plugin output from raw JSON messages.
func frameOf(msgs ...string) []byte {
	var buf bytes.Buffer
	for _, m := range msgs {
		appendFrame(&buf, []byte(m))
	}
	return buf.Bytes()
}

// rawFrame is a frame with an arbitrary length header.
func rawFrame(n uint32, body []byte) []byte {
	head := make([]byte, 4)
	binary.BigEndian.PutUint32(head, n)
	return append(head, body...)
}
