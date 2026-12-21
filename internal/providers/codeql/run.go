package codeql

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// deadEnd is where every proxy setting points: a local port nothing listens on.
const deadEnd = "127.0.0.1:1"

// javaNoNetwork makes every Java virtual machine CodeQL starts send its HTTP, HTTPS and SOCKS connections to
// the dead end. Java does not read the *_PROXY variables; it reads JAVA_TOOL_OPTIONS. Measured with 2.27.7:
// the Java extractor in build mode "none" fetches dependencies from Maven Central of its own accord; with these
// options every such connection went to the proxy address instead, and none left the machine.
const javaNoNetwork = "-Dhttp.proxyHost=127.0.0.1 -Dhttp.proxyPort=1 -Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort=1 " +
	"-Dhttp.nonProxyHosts= -DsocksProxyHost=127.0.0.1 -DsocksProxyPort=1 -Djava.net.useSystemProxies=false"

// scan is one run of the provider.
type scan struct {
	env    *engine.Env
	res    *core.Result
	tool   *toolchain.Tool
	cfg    *settings
	mirror *mirror
	// canary is the folder of the planted canaries inside the copy.
	canary string
	// neutral is an empty directory CodeQL runs in, so that nothing of a working directory is read.
	neutral string
	cmdEnv  map[string]string
	// hostDirs maps a host program to the directory it was found in.
	hostDirs map[string]string
	// stats collects per language what was examined.
	stats map[string]any
}

// examinePlan decides, per language present, whether it is examined, and reports what is not.
func (s *scan) plan() []language {
	present := s.mirror.inv
	var todo []language
	for _, name := range present.names() {
		files := present[name]
		l, supported := lookup(name)
		if !supported {
			l, _ = lookupAny(name)
		}
		switch {
		case slices.Contains(s.cfg.SkipLanguages, name):
			s.res.Note("설정(providers.codeql.skipLanguages)에 따라 %s 코드 %d개 파일은 CodeQL 로 검사하지 않았어요.", l.Display, len(files))
			continue
		case !supported:
			s.res.Add(unsupportedGap(l, files))
			continue
		case len(s.cfg.Languages) > 0 && !slices.Contains(s.cfg.Languages, name):
			s.res.Note("설정(providers.codeql.languages)에 없는 언어라 %s 코드 %d개 파일은 CodeQL 로 검사하지 않았어요.", l.Display, len(files))
			continue
		}
		mode := s.cfg.buildMode(l)
		if mode == "" {
			s.res.Add(needsBuildGap(l, files))
			continue
		}
		if missing, why := s.missingProgram(l); missing != "" {
			s.res.Add(needsProgramGap(l, files, missing, why))
			continue
		}
		todo = append(todo, l)
	}
	for _, name := range s.cfg.Languages {
		if _, ok := present[name]; !ok {
			s.res.Note("설정(providers.codeql.languages)에 적힌 %s 코드는 트리에 없어요.", name)
		}
	}
	return todo
}

// needs lists the host programs a language's extractor needs on this platform.
func needs(l language) []string {
	if l.Name == "python" {
		// The Python extractor starts "python"; on Windows it insists on the "py" launcher as well (2.27.7,
		// measured). Elsewhere it starts "python3" (autobuild.sh; source only).
		if runtime.GOOS == "windows" {
			return []string{"python", "py"}
		}
		return []string{"python3"}
	}
	return l.Needs
}

// missingProgram returns the first host program a language needs that is not available, and why.
func (s *scan) missingProgram(l language) (string, string) {
	for _, p := range needs(l) {
		if !slices.Contains(s.cfg.HostPrograms, p) {
			return p, "설정(providers.codeql.hostPrograms)에 이 프로그램이 없어서, CodeQL 은 다른 프로그램을 찾을 수 없는 환경에서 돌아요."
		}
		if _, ok := s.hostDirs[p]; !ok {
			return p, "설정에는 적혀 있지만 이 컴퓨터의 PATH 에서 찾지 못했어요."
		}
	}
	return "", ""
}

// setUp prepares the neutral directory, the environment of every CodeQL process and the host programs.
func (s *scan) setUp() error {
	s.neutral = filepath.Join(s.env.WorkDir, "empty")
	if err := os.Mkdir(s.neutral, 0o700); err != nil {
		return err
	}
	sealed, err := s.env.Tools.Sealed()
	if err != nil {
		return err
	}
	sealed["JAVA_TOOL_OPTIONS"] = javaNoNetwork
	sealed["CODEQL_PROXY_HOST"] = "127.0.0.1"
	sealed["CODEQL_PROXY_PORT"] = "1"
	s.hostDirs = map[string]string{}
	var dirs []string
	for _, p := range s.cfg.HostPrograms {
		found, err := toolchain.LookHost(p)
		if err != nil {
			continue
		}
		dir := filepath.Dir(found)
		s.hostDirs[p] = dir
		if !slices.Contains(dirs, dir) {
			dirs = append(dirs, dir)
		}
	}
	if len(dirs) > 0 {
		// Everything else in these directories becomes reachable too; the package documentation says so.
		sealed["PATH"] = strings.Join(dirs, string(os.PathListSeparator))
	}
	s.cmdEnv = sealed
	return nil
}

// codeql runs the CLI with the environment of this run, in the neutral directory.
func (s *scan) codeql(ctx context.Context, timeout time.Duration, args ...string) (*toolchain.Output, error) {
	return s.env.Tools.Run(ctx, s.tool, toolchain.Cmd{
		Args:      args,
		Dir:       s.neutral,
		Env:       s.cmdEnv,
		Timeout:   timeout,
		MaxStdout: 16 << 20,
		MaxStderr: 4 << 20,
	})
}

// reason shortens CodeQL's output for a message: its last lines, with the paths of this run left out.
func (s *scan) reason(out *toolchain.Output) string {
	text := s.env.Tools.Tail(append(append([]byte{}, out.Stdout...), out.Stderr...), 6)
	text = strings.ReplaceAll(text, s.env.WorkDir, "(작업 폴더)")
	text = strings.ReplaceAll(text, filepath.Dir(s.tool.Path), "(CodeQL)")
	return shown(text, 700)
}

// examine makes a database of one language, analyses it and records what was found and what was left open.
// An error means the run as a whole cannot be trusted.
func (s *scan) examine(ctx context.Context, l language) error {
	files := s.mirror.inv[l.Name]
	db := filepath.Join(s.env.WorkDir, "db-"+l.Name)
	defer os.RemoveAll(db)
	timeout := s.cfg.LanguageTimeout.Std()
	mode := s.cfg.buildMode(l)
	if mode != "none" {
		s.res.Note("설정(providers.codeql.buildModes.%s: %s)에 따라 %s 코드를 빌드해서 분석했어요. 이때 검사하는 저장소의 빌드 스크립트가 실행됐어요.", l.Name, mode, l.Display)
	}
	started := time.Now()
	out, err := s.codeql(ctx, timeout, "database", "create", db,
		"--language="+l.Name, "--build-mode="+mode, "--source-root="+s.mirror.dir,
		"--threads="+strconv.Itoa(s.cfg.Threads), "--ram="+strconv.Itoa(s.cfg.RAM))
	if err != nil {
		if ctx.Err() != nil {
			return err
		}
		if errors.Is(err, toolchain.ErrTimeout) {
			s.res.Add(extractionFailedGap(l, files, fmt.Sprintf("언어 하나에 주어진 시간(%s, providers.codeql.languageTimeout)을 넘었어요.", timeout)))
			return nil
		}
		return err
	}
	if out.ExitCode != 0 {
		s.res.Add(extractionFailedGap(l, files, fmt.Sprintf("codeql database create 종료 코드 %d: %s", out.ExitCode, s.reason(out))))
		return nil
	}
	size, err := dirSize(db, s.cfg.MaxDatabaseByte)
	if err != nil {
		return err
	}
	if size > s.cfg.MaxDatabaseByte {
		s.res.Add(extractionFailedGap(l, files, fmt.Sprintf("데이터베이스가 providers.codeql.maxDatabaseBytes(%d바이트)보다 커요.", s.cfg.MaxDatabaseByte)))
		return nil
	}
	sarif := filepath.Join(s.env.WorkDir, "result-"+l.Name+".sarif")
	args := []string{"database", "analyze", db,
		"codeql/" + l.Name + "-queries:codeql-suites/" + l.Name + "-" + s.cfg.Suite + ".qls",
		"--format=sarif-latest", "--output=" + sarif,
		"--no-download",
		"--sarif-include-query-help=never",
		"--threads=" + strconv.Itoa(s.cfg.Threads), "--ram=" + strconv.Itoa(s.cfg.RAM),
		"--common-caches=" + filepath.Join(s.env.WorkDir, "caches"),
	}
	if !s.cfg.TreeConfig {
		args = append(args, "--no-database-extension-packs", "--no-database-threat-models")
	}
	left := timeout - time.Since(started)
	if left < time.Minute {
		left = time.Minute
	}
	out, err = s.codeql(ctx, left, args...)
	if err != nil {
		if ctx.Err() != nil {
			return err
		}
		if errors.Is(err, toolchain.ErrTimeout) {
			s.res.Add(extractionFailedGap(l, files, fmt.Sprintf("분석이 언어 하나에 주어진 시간(%s)을 넘었어요.", timeout)))
			return nil
		}
		return err
	}
	if out.ExitCode != 0 {
		return fmt.Errorf("CodeQL 이 %s 분석에 실패했어요 (종료 코드 %d): %s", l.Display, out.ExitCode, s.reason(out))
	}
	data, err := readBounded(sarif, maxSARIFBytes)
	if err != nil {
		return err
	}
	log, err := parseSARIF(data)
	if err != nil {
		return fmt.Errorf("%s: %w", l.Display, err)
	}
	c, ok := canaries[l.Name]
	rule := ""
	if ok {
		rule = c.rule
	}
	conv, err := convert(log, l, s.canary, rule, s.cfg.MaxResults, s.mirror.dir)
	if err != nil {
		return fmt.Errorf("%s: %w", l.Display, err)
	}
	s.res.Add(conv.findings...)
	s.res.Add(notExtractedGaps(l, files, conv.extracted)...)
	if ok && !conv.canaryFound {
		return fmt.Errorf("CodeQL 이 확인용으로 넣어 둔 %s 표본의 약점(%s)을 보고하지 않았어요. 이 언어의 분석이 동작하지 않았다는 뜻이라 결과를 통과로 볼 수 없어요", l.Display, rule)
	}
	if !ok {
		s.res.Note("%s 에는 secgate 가 확인한 표본(canary)이 없어서, 분석이 실제로 동작했는지는 따로 증명하지 않았어요.", l.Display)
	}
	if s.stats == nil {
		s.stats = map[string]any{}
	}
	s.stats[l.Name] = map[string]any{"files": len(files), "results": len(log.Runs[0].Results), "buildMode": mode, "seconds": int(time.Since(started).Seconds())}
	return nil
}

// readBounded reads a file of this run, refusing one above max.
func readBounded(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("CodeQL 의 보고서가 허용 크기(%d MB)를 넘어요", max>>20)
	}
	return data, nil
}

// dirSize adds up the sizes of the files below dir; it stops counting once the total passes limit.
func dirSize(dir string, limit int64) (int64, error) {
	var total int64
	err := filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			info, err := d.Info()
			if err != nil {
				return err
			}
			total += info.Size()
			if total > limit {
				return fs.SkipAll
			}
		}
		return nil
	})
	return total, err
}
