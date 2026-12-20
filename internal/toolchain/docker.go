package toolchain

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/seraphicness/secgate/internal/pins"
)

// Mount binds a host directory into a container.
type Mount struct {
	Source   string // absolute host path
	Target   string // absolute path inside the container
	ReadOnly bool
}

// Container describes one run of a pinned image. The defaults are the locked-down ones; each relaxation is a
// field a provider has to set on purpose.
type Container struct {
	// Image is the name of the pinned image (a key of the pin list), never a free-form reference.
	Image      string
	Entrypoint string
	Args       []string
	Mounts     []Mount
	// Env is passed by name: values never appear on a command line.
	Env     map[string]string
	WorkDir string
	// Network is "none" unless set: "bridge" for a tool that must download rules or reach a target.
	Network string
	// AddHosts maps extra host names ("name:ip"), e.g. to reach a service on the machine running Docker.
	AddHosts []string
	// Tmpfs are in-memory writable paths; the root file system is read-only. Defaults to a /tmp.
	Tmpfs []string
	// WritableRoot gives up the read-only root file system (some images write next to their program files).
	WritableRoot bool
	// KeepImageUser runs as the user the image declares instead of the caller's uid.
	KeepImageUser bool
	Memory        string // default "4g"
	CPUs          string
	PidsLimit     int // default 1024
	Timeout       time.Duration
	MaxStdout     int64
}

// Variables the docker client needs to find its daemon. No registry credentials are added by secgate.
var dockerEnv = []string{"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY"}

// DockerAvailable reports whether a Docker daemon can be used, and why not otherwise. The answer is found once.
func (t *Toolchain) DockerAvailable(ctx context.Context) (bool, string) {
	t.dockerOnce.Do(func() {
		if _, err := LookHost("docker"); err != nil {
			t.dockerErr = errors.New("docker 가 설치돼 있지 않아요")
			return
		}
		out, err := t.RunHost(ctx, "docker", Cmd{Args: []string{"version", "--format", "{{.Server.Version}}"}, Timeout: 20 * time.Second, PassEnv: dockerEnv})
		if err != nil || out.ExitCode != 0 || strings.TrimSpace(string(out.Stdout)) == "" {
			t.dockerErr = errors.New("docker 데몬에 연결할 수 없어요 (실행 중이 아님)")
		}
	})
	if t.dockerErr != nil {
		return false, t.dockerErr.Error()
	}
	return true, ""
}

// Image returns a pinned image.
func (t *Toolchain) Image(name string) (pins.Image, error) {
	img, ok := t.pins.Images[name]
	if !ok {
		return pins.Image{}, fmt.Errorf("이미지 %q 는 고정 목록에 없어요. 고정되지 않은 이미지는 실행하지 않아요", name)
	}
	return img, nil
}

// RunContainer runs a pinned image by digest with the network off, the root file system read-only, all
// capabilities dropped and privilege escalation disabled, unless the description relaxes one of those.
func (t *Toolchain) RunContainer(ctx context.Context, c Container) (*Output, error) {
	img, err := t.Image(c.Image)
	if err != nil {
		return nil, err
	}
	if ok, why := t.DockerAvailable(ctx); !ok {
		return nil, errors.New(why)
	}
	ref := img.Ref()

	suffix := make([]byte, 6)
	if _, err := rand.Read(suffix); err != nil {
		return nil, err
	}
	name := "secgate-" + c.Image + "-" + hex.EncodeToString(suffix)
	args, env, err := containerArgs(c, ref, name, currentUser())
	if err != nil {
		return nil, err
	}

	// Pull separately so that a slow download does not eat the tool's own time limit and a failure reads clearly.
	if out, err := t.RunHost(ctx, "docker", Cmd{Args: []string{"image", "inspect", "--format", "{{.Id}}", ref}, Timeout: time.Minute, PassEnv: dockerEnv}); err != nil || out.ExitCode != 0 {
		t.logf("이미지 %s 내려받는 중", img.Display())
		out, err := t.RunHost(ctx, "docker", Cmd{Args: []string{"pull", "--quiet", ref}, Timeout: 20 * time.Minute, PassEnv: dockerEnv})
		if err != nil {
			return nil, fmt.Errorf("이미지 %s 를 내려받지 못했어요: %w", img.Display(), err)
		}
		if err := out.Expect(t, "docker pull", 0); err != nil {
			return nil, err
		}
	}

	out, err := t.RunHost(ctx, "docker", Cmd{Args: args, Env: env, Timeout: c.Timeout, MaxStdout: c.MaxStdout, PassEnv: dockerEnv})
	if err != nil {
		// Stopping the client does not stop the container: do that explicitly, on a context of its own.
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		_, _ = t.RunHost(stopCtx, "docker", Cmd{Args: []string{"rm", "--force", name}, Timeout: 30 * time.Second, PassEnv: dockerEnv})
	}
	return out, err
}

// containerArgs builds the docker command line and the environment the docker client needs for it.
func containerArgs(c Container, ref, name, user string) (args []string, env map[string]string, err error) {
	network := c.Network
	if network == "" {
		network = "none"
	}
	if network != "none" && network != "bridge" && network != "host" {
		return nil, nil, fmt.Errorf("컨테이너 네트워크 %q 는 쓸 수 없어요", network)
	}
	args = []string{
		"run", "--rm", "--name", name,
		"--network", network,
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--pids-limit", strconv.Itoa(intOr(c.PidsLimit, 1024)),
		"--memory", strOr(c.Memory, "4g"),
	}
	if c.CPUs != "" {
		args = append(args, "--cpus", c.CPUs)
	}
	if !c.WritableRoot {
		args = append(args, "--read-only")
	}
	tmpfs := c.Tmpfs
	if tmpfs == nil {
		tmpfs = []string{"/tmp:rw,nosuid,nodev,size=2g"}
	}
	for _, spec := range tmpfs {
		args = append(args, "--tmpfs", spec)
	}
	if user != "" && !c.KeepImageUser {
		args = append(args, "--user", user)
	}
	for _, m := range c.Mounts {
		if !filepath.IsAbs(m.Source) || !strings.HasPrefix(m.Target, "/") {
			return nil, nil, fmt.Errorf("마운트 경로는 절대 경로여야 해요: %s → %s", m.Source, m.Target)
		}
		if strings.ContainsAny(m.Source+m.Target, ",\"\n\r") {
			return nil, nil, fmt.Errorf("마운트 경로에 쓸 수 없는 문자가 있어요: %s", m.Source)
		}
		spec := "type=bind,source=" + m.Source + ",target=" + m.Target
		if m.ReadOnly {
			spec += ",readonly"
		}
		args = append(args, "--mount", spec)
	}
	env = make(map[string]string, len(c.Env))
	names := make([]string, 0, len(c.Env))
	for k := range c.Env {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		if k == "" || strings.ContainsAny(k, "= \t") {
			return nil, nil, fmt.Errorf("환경 변수 이름 %q 는 쓸 수 없어요", k)
		}
		// By name only: the value travels in the docker client's environment, not on its command line.
		args = append(args, "--env", k)
		env[k] = c.Env[k]
	}
	for _, h := range c.AddHosts {
		args = append(args, "--add-host", h)
	}
	if c.WorkDir != "" {
		args = append(args, "--workdir", c.WorkDir)
	}
	if c.Entrypoint != "" {
		args = append(args, "--entrypoint", c.Entrypoint)
	}
	args = append(args, ref)
	return append(args, c.Args...), env, nil
}

// Unpinned development fallback ------------------------------------------------------------------------------

// UvxAvailable reports whether the uvx fallback may be used: it has to be allowed explicitly and installed.
func (t *Toolchain) UvxAvailable() (bool, string) {
	if !t.opts.AllowUnpinned {
		return false, "고정되지 않은 대체 실행은 꺼져 있어요 (--allow-unpinned 로 개발 중에만 켤 수 있어요)"
	}
	if _, err := LookHost("uvx"); err != nil {
		return false, "uvx 가 설치돼 있지 않아요"
	}
	return true, ""
}

// RunUvx runs a Python-packaged scanner through uvx on the host. This is a development convenience for machines
// without Docker: the package version is fixed but its dependency tree is not verified by hash and the program
// is not isolated, so results obtained this way are marked "unpinned" and CI must not use it.
func (t *Toolchain) RunUvx(ctx context.Context, pkg, version, program string, c Cmd) (*Output, error) {
	if ok, why := t.UvxAvailable(); !ok {
		return nil, errors.New(why)
	}
	c.Args = append([]string{"--from", pkg + "==" + version, program}, c.Args...)
	return t.RunHost(ctx, "uvx", c)
}

func intOr(v, def int) int {
	if v > 0 {
		return v
	}
	return def
}

func strOr(v, def string) string {
	if v != "" {
		return v
	}
	return def
}
