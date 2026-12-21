package plugin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// Bounds of one run of a plugin.
const (
	// maxPluginBytes bounds the size of a plugin executable.
	maxPluginBytes = 256 << 20
	// maxStderrBytes bounds the error output of one run. A plugin that writes more is flooding: an error.
	maxStderrBytes = 64 << 10
	// stderrNoteLines is how many lines of a plugin's error output are repeated in the result.
	stderrNoteLines = 5
)

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// pinned is a plugin executable that was copied into a private directory and found to match its pin.
type pinned struct {
	tool *toolchain.Tool
}

// pinPlugin copies the executable at path into dir, hashing what it copies, and refuses it unless the hash is
// want. Running the private copy, not the original, means that the original can be changed or swapped after
// the check without effect; toolchain.Run hashes the copy once more right before every start.
func pinPlugin(name, path, want, dir string) (*pinned, error) {
	if !sha256Hex.MatchString(want) {
		return nil, errors.New("플러그인의 sha256 은 소문자 16진수 64자여야 해요")
	}
	src, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("플러그인 실행 파일을 열지 못했어요: %w", err)
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return nil, fmt.Errorf("플러그인 실행 파일을 읽지 못했어요: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("플러그인 실행 파일이 일반 파일이 아니에요")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	exe := name
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	dest := filepath.Join(dir, exe)
	out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(src, maxPluginBytes+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > maxPluginBytes {
		err = fmt.Errorf("플러그인 실행 파일이 허용 크기(%d MB)를 넘어요", maxPluginBytes>>20)
	}
	if err == nil {
		if got := hex.EncodeToString(h.Sum(nil)); got != want {
			err = fmt.Errorf("플러그인 %s 실행 파일의 SHA-256 이 설정에 고정한 값과 달라요. 실행하지 않아요", name)
		}
	}
	if err != nil {
		os.Remove(dest)
		return nil, err
	}
	return &pinned{tool: &toolchain.Tool{Name: name, Path: dest, SHA256: want, Source: "plugin"}}, nil
}

// runOnce runs the plugin on one batch of files and returns its validated answer and what it wrote on its
// error output (bounded, for a note). Every way of failing is an error: the plugin could not be started, did
// not finish in time, exited with a code other than 0, wrote more than allowed on either output, or broke the
// protocol.
func runOnce(ctx context.Context, env *engine.Env, p *pinned, exp expectation, maxOutput int64) (*answer, []byte, error) {
	ids := make([]string, len(exp.checks))
	for i, c := range exp.checks {
		ids[i] = c.ID
	}
	req, err := encodeRequest(exp.plugin, ids, exp.files, exp.maxFindings)
	if err != nil {
		return nil, nil, err
	}
	sealed, err := env.Tools.Sealed()
	if err != nil {
		return nil, nil, err
	}
	// The plugin starts in an empty directory of its own, not in the tree: it gets the files it is to examine
	// through the protocol and has no business with the rest.
	cwd, err := os.MkdirTemp(env.WorkDir, "cwd-*")
	if err != nil {
		return nil, nil, err
	}
	out, err := env.Tools.Run(ctx, p.tool, toolchain.Cmd{
		Args:      []string{"run"},
		Dir:       cwd,
		Env:       sealed,
		Stdin:     bytes.NewReader(req),
		MaxStdout: maxOutput,
		MaxStderr: maxStderrBytes,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("플러그인 %s: %w", exp.plugin, err)
	}
	switch {
	case out.StdoutTruncated:
		return nil, out.Stderr, fmt.Errorf("플러그인 %s 의 출력이 한도(%d바이트)를 넘었어요", exp.plugin, maxOutput)
	case out.StderrTruncated:
		return nil, out.Stderr, fmt.Errorf("플러그인 %s 가 오류 출력에 한도(%d바이트)보다 많이 썼어요", exp.plugin, maxStderrBytes)
	case out.ExitCode != 0:
		why := ""
		// A plugin that failed may have said why in an error message; that is worth repeating.
		if _, perr := parseAnswer(out.Stdout, exp); perr != nil {
			why = ": " + perr.Error()
		}
		return nil, out.Stderr, fmt.Errorf("플러그인 %s 가 실패했어요 (종료 코드 %d)%s", exp.plugin, out.ExitCode, why)
	}
	ans, err := parseAnswer(out.Stdout, exp)
	if err != nil {
		return nil, out.Stderr, fmt.Errorf("플러그인 %s 의 답이 규약에 맞지 않아요: %w", exp.plugin, err)
	}
	return ans, out.Stderr, nil
}

// stderrNote condenses a plugin's error output into one bounded line for the result, or "" when it wrote
// nothing. Characters a reader could be misled by are replaced; the engine masks credentials in notes.
func stderrNote(name string, stderr []byte) string {
	text := strings.TrimSpace(string(bytes.ToValidUTF8(stderr, []byte("?"))))
	if text == "" {
		return ""
	}
	lines := strings.Split(text, "\n")
	more := ""
	if len(lines) > stderrNoteLines {
		more = fmt.Sprintf(" (외 %d줄)", len(lines)-stderrNoteLines)
		lines = lines[len(lines)-stderrNoteLines:]
	}
	for i, l := range lines {
		lines[i] = clipRunes(safeLine(strings.TrimSpace(l)), 200)
	}
	return "플러그인 " + name + " 의 오류 출력: " + strings.Join(lines, " / ") + more
}
