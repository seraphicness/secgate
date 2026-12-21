package main

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/seraphicness/secgate/internal/pins"
	"github.com/seraphicness/secgate/internal/redact"
	"github.com/seraphicness/secgate/internal/toolchain"
)

const toolsHelp = `사용법: secgate tools [옵션] [이름...]

이 빌드에 고정된 도구를 캐시에 받고, 받은 파일과 꺼낸 실행 파일을 고정된 SHA-256 으로 확인해요.
이름을 주지 않으면 이 플랫폼용으로 고정된 도구를 전부 다뤄요. 하나라도 받거나 확인하지 못하면 종료 코드 2 예요.
컨테이너 이미지로 도는 도구는 다루지 않아요 (도커가 실행할 때 다이제스트로 받아요).

옵션:
  --cache-dir 폴더   받은 파일을 두는 캐시 (기본: 환경 변수 SECGATE_CACHE_DIR, 없으면 사용자 캐시 폴더/secgate)
  --offline          내려받지 않고 캐시에 있는 것만 확인해요
`

// toolchainOptions builds the options shared by scan and tools.
func toolchainOptions(a *app, cacheDir string, offline, unpinned bool, red *redact.Redactor, logf func(string, ...any)) toolchain.Options {
	if cacheDir == "" && a.lookupEnv != nil {
		if v, ok := a.lookupEnv("SECGATE_CACHE_DIR"); ok {
			cacheDir = v
		}
	}
	opts := toolchain.Options{CacheDir: cacheDir, Offline: offline, AllowUnpinned: unpinned, Redactor: red, Logf: logf}
	if a.toolOptions != nil {
		a.toolOptions(&opts)
	}
	return opts
}

func runTools(ctx context.Context, a *app, args []string, stdout, stderr io.Writer) (int, error) {
	fs := newFlagSet("tools")
	var cacheDir onceString
	fs.Var(&cacheDir, "cache-dir", "")
	offline := fs.Bool("offline", false, "")
	names, err := parse(fs, args, -1)
	if err != nil {
		return exitUsage, err
	}
	log := newSafeWriter(stderr)
	defer log.Flush()
	red := redact.New()
	opts := toolchainOptions(a, cacheDir.value, *offline, false, red, func(format string, args ...any) {
		fmt.Fprintln(log, red.String(fmt.Sprintf(format, args...)))
	})
	tc, err := toolchain.New(opts)
	if err != nil {
		return exitError, err
	}
	defer tc.Close()

	pinned := tc.Pins().Binaries
	platform := opts.Platform
	if platform == "" {
		platform = pins.Platform()
	}
	if len(names) == 0 {
		for _, name := range sortedKeys(pinned) {
			if _, ok := pinned[name].Asset(platform); ok {
				names = append(names, name)
			}
		}
		if len(names) == 0 {
			return exitError, fmt.Errorf("이 플랫폼(%s)용으로 고정된 도구가 없어요", platform)
		}
	}
	var unknown []string
	for _, n := range names {
		if _, ok := pinned[n]; !ok {
			unknown = append(unknown, n)
		}
	}
	if len(unknown) > 0 {
		return exitUsage, usagef("고정 목록에 없는 도구예요: %s (있는 도구: %s)", strings.Join(unknown, ", "), strings.Join(sortedKeys(pinned), ", "))
	}
	slices.Sort(names)
	failed := 0
	for _, name := range names {
		tool, err := tc.Binary(ctx, name)
		if err != nil {
			failed++
			fmt.Fprintf(log, "%s: 실패 — %s\n", name, red.String(err.Error()))
			continue
		}
		fmt.Fprintf(stdout, "%-14s %-10s sha256:%s  %s\n", tool.Name, tool.Version, tool.SHA256, tool.Source)
	}
	if ctx.Err() != nil {
		return exitError, fmt.Errorf("중간에 취소됐어요")
	}
	if failed > 0 {
		return exitError, fmt.Errorf("도구 %d개 가운데 %d개를 받거나 확인하지 못했어요", len(names), failed)
	}
	return exitPass, nil
}
