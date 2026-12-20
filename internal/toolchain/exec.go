package toolchain

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// ErrTimeout is returned (wrapped) when a tool did not finish in its time limit.
var ErrTimeout = errors.New("시간 제한을 넘었어요")

// Cmd describes one execution. There is no shell: Args is passed to the program as is.
type Cmd struct {
	Args []string
	Dir  string
	// Env sets variables explicitly.
	Env map[string]string
	// PassEnv names variables of secgate's own environment the program may also see. Every use is a deliberate
	// decision visible in the provider's code: the default is that a tool sees no credentials at all.
	PassEnv []string
	Stdin   io.Reader
	// Timeout defaults to the caller's own deadline when it has one, otherwise to DefaultTimeout.
	Timeout time.Duration
	// MaxStdout and MaxStderr bound what is kept in memory. Output beyond the bound is dropped and flagged, so
	// a truncated report is never mistaken for a complete one.
	MaxStdout int64
	MaxStderr int64
}

// Output is what a finished program left behind.
type Output struct {
	Stdout          []byte
	Stderr          []byte
	ExitCode        int
	Duration        time.Duration
	StdoutTruncated bool
}

const (
	DefaultTimeout   = 20 * time.Minute
	defaultMaxStdout = 256 << 20
	defaultMaxStderr = 1 << 20
	// killGrace is how long output pipes may stay open after the process was killed (a grandchild holding them).
	killGrace = 10 * time.Second
)

// Variables every program gets from secgate's environment: what a program needs to start and to reach the
// network through a proxy. No credentials.
var baseEnv = []string{
	"PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "no_proxy", "all_proxy",
	"SSL_CERT_FILE", "SSL_CERT_DIR",
}

var windowsEnv = []string{
	"SystemRoot", "SystemDrive", "windir", "PATHEXT", "ComSpec", "OS", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE",
	"ProgramData", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "CommonProgramFiles", "ALLUSERSPROFILE", "PUBLIC",
}

// Variables that say where a user's files are. A pinned scanner gets throw-away directories instead (it must not
// read ~/.gitconfig, cloud credentials or tokens saved by other tools). A host program such as docker or git,
// which the machine's owner installed and configured, gets the real ones.
var homeEnv = []string{
	"HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA",
	"XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR",
	"TMPDIR", "TEMP", "TMP",
}

// Run executes a pinned tool in isolation: checked against its hash, a throw-away home, an allowlisted environment.
func (t *Toolchain) Run(ctx context.Context, tool *Tool, c Cmd) (*Output, error) {
	if err := tool.verify(); err != nil {
		return nil, err
	}
	home, err := t.sandboxHome(tool.Name)
	if err != nil {
		return nil, err
	}
	env := t.environment(c, false)
	for k, v := range home {
		if _, set := c.Env[k]; !set {
			env[k] = v
		}
	}
	return t.execute(ctx, tool.Path, c, env)
}

// RunHost executes a program installed on the machine (docker, git). It is found on PATH, never in the working
// directory, and keeps the user's real home so that its own configuration works. It still receives only the
// allowlisted environment.
func (t *Toolchain) RunHost(ctx context.Context, program string, c Cmd) (*Output, error) {
	path, err := LookHost(program)
	if err != nil {
		return nil, err
	}
	return t.execute(ctx, path, c, t.environment(c, true))
}

// LookHost finds a host program on PATH and returns its absolute path.
func LookHost(program string) (string, error) {
	if strings.ContainsAny(program, `/\`) {
		return "", fmt.Errorf("호스트 프로그램은 이름으로만 지정해요: %q", program)
	}
	path, err := exec.LookPath(program)
	if err != nil {
		// Includes exec.ErrDot: a program found only in the current directory is refused, not run.
		return "", fmt.Errorf("%s 를 찾지 못했어요: %w", program, err)
	}
	return filepath.Abs(path)
}

// sandboxHome creates the throw-away directories a pinned tool sees as the user's home.
func (t *Toolchain) sandboxHome(name string) (map[string]string, error) {
	home := filepath.Join(t.private, "home", name)
	dirs := map[string]string{
		"HOME":            home,
		"USERPROFILE":     home,
		"APPDATA":         filepath.Join(home, "AppData", "Roaming"),
		"LOCALAPPDATA":    filepath.Join(home, "AppData", "Local"),
		"XDG_CONFIG_HOME": filepath.Join(home, ".config"),
		"XDG_CACHE_HOME":  filepath.Join(home, ".cache"),
		"XDG_DATA_HOME":   filepath.Join(home, ".local", "share"),
		"XDG_STATE_HOME":  filepath.Join(home, ".local", "state"),
		"TMPDIR":          filepath.Join(home, "tmp"),
		"TEMP":            filepath.Join(home, "tmp"),
		"TMP":             filepath.Join(home, "tmp"),
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	return dirs, nil
}

// environment builds the variables a program receives. Nothing is inherited implicitly.
func (t *Toolchain) environment(c Cmd, realHome bool) map[string]string {
	env := make(map[string]string)
	pass := append([]string{}, baseEnv...)
	if runtime.GOOS == "windows" {
		pass = append(pass, windowsEnv...)
	}
	if realHome {
		pass = append(pass, homeEnv...)
	}
	pass = append(pass, c.PassEnv...)
	for _, name := range pass {
		if v, ok := os.LookupEnv(name); ok {
			env[name] = v
			// A proxy address may carry a password; keep it out of any error text.
			if strings.Contains(strings.ToLower(name), "proxy") && strings.Contains(v, "@") && t.opts.Redactor != nil {
				t.opts.Redactor.Add(v)
			}
		}
	}
	for k, v := range c.Env {
		env[k] = v
	}
	return env
}

func (t *Toolchain) execute(ctx context.Context, path string, c Cmd, env map[string]string) (*Output, error) {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
		// A caller that already runs under a deadline (a provider under its time limit) is bound by that alone.
		if deadline, ok := ctx.Deadline(); ok {
			timeout = time.Until(deadline) + time.Second
		}
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, path, c.Args...)
	cmd.Dir = c.Dir
	cmd.Env = make([]string, 0, len(env))
	for k, v := range env {
		if k == "" || strings.ContainsAny(k, "=\x00") || strings.Contains(v, "\x00") {
			return nil, fmt.Errorf("환경 변수 %q 를 넘길 수 없어요", k)
		}
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	sort.Strings(cmd.Env)
	cmd.Stdin = c.Stdin
	stdout := &capBuffer{max: orDefault(c.MaxStdout, defaultMaxStdout)}
	stderr := &capBuffer{max: orDefault(c.MaxStderr, defaultMaxStderr)}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	setProcessGroup(cmd)
	cmd.Cancel = func() error { return killProcessTree(cmd) }
	cmd.WaitDelay = killGrace

	start := time.Now()
	err := cmd.Run()
	out := &Output{
		Stdout:          stdout.buf.Bytes(),
		Stderr:          stderr.buf.Bytes(),
		Duration:        time.Since(start),
		StdoutTruncated: stdout.truncated,
	}
	name := filepath.Base(path)
	if ctxErr := ctx.Err(); ctxErr != nil {
		if errors.Is(ctxErr, context.DeadlineExceeded) {
			return out, fmt.Errorf("%s: %w (%s)", name, ErrTimeout, timeout)
		}
		return out, fmt.Errorf("%s: %w", name, ctxErr)
	}
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit):
		out.ExitCode = exit.ExitCode()
	default:
		return out, fmt.Errorf("%s 를 실행하지 못했어요: %w", name, err)
	}
	return out, nil
}

// Expect returns an error unless the exit code is one of codes. The message carries the end of the tool's
// error output, masked.
func (o *Output) Expect(t *Toolchain, tool string, codes ...int) error {
	for _, c := range codes {
		if o.ExitCode == c {
			return nil
		}
	}
	return fmt.Errorf("%s 가 실패했어요 (종료 코드 %d): %s", tool, o.ExitCode, t.Tail(o.Stderr, 12))
}

// Tail returns the last lines of a tool's output with credentials masked.
func (t *Toolchain) Tail(output []byte, lines int) string {
	return t.opts.Redactor.Lines(string(output), lines)
}

func orDefault(v, def int64) int64 {
	if v > 0 {
		return v
	}
	return def
}

// capBuffer keeps at most max bytes and remembers whether anything was dropped.
type capBuffer struct {
	buf       bytes.Buffer
	max       int64
	truncated bool
}

func (w *capBuffer) Write(p []byte) (int, error) {
	room := w.max - int64(w.buf.Len())
	if room <= 0 {
		w.truncated = w.truncated || len(p) > 0
		return len(p), nil
	}
	if int64(len(p)) > room {
		w.buf.Write(p[:room])
		w.truncated = true
		return len(p), nil
	}
	return w.buf.Write(p)
}
