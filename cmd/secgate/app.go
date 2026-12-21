package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/policy"
	"github.com/seraphicness/secgate/internal/providers"
	"github.com/seraphicness/secgate/internal/redact"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// Exit status of the program. The first three are the policy's (policy.ExitPass and so on).
const (
	exitPass    = policy.ExitPass
	exitBlocked = policy.ExitBlocked
	exitError   = policy.ExitError
	exitUsage   = 3
)

// app holds what the commands take from the world, so that tests can hand in their own.
type app struct {
	// providers returns the providers to register.
	providers func() []engine.Provider
	// now is the clock of the decision and of the results.
	now func() time.Time
	// lookupEnv reads the environment. Only SECGATE_CACHE_DIR is read.
	lookupEnv func(string) (string, bool)
	// toolOptions, when set, adjusts the options of the toolchain (tests only: pins, transport).
	toolOptions func(*toolchain.Options)
}

func defaultApp() *app {
	return &app{providers: providers.All, now: time.Now, lookupEnv: os.LookupEnv}
}

type command struct {
	name    string
	summary string
	run     func(ctx context.Context, a *app, args []string, stdout, stderr io.Writer) (int, error)
	help    string
}

func commands() []command {
	return []command{
		{"scan", "트리에 게이트를 돌려 결과와 보고서를 써요", runScan, scanHelp},
		{"report", "저장된 결과를 다른 형식으로 다시 만들어요", runReport, reportHelp},
		{"tools", "고정된 도구를 캐시에 받고 해시를 확인해요", runTools, toolsHelp},
		{"checks", "제공자와 검사 목록을 보여 줘요", runChecks, checksHelp},
		{"version", "버전과 고정된 도구를 보여 줘요", runVersion, versionHelp},
	}
}

const mainHelp = `secgate — 배포 전 보안 게이트

사용법:
  secgate <명령> [옵션] [인자]

명령:
%s
  help [명령]   도움말을 보여 줘요

종료 코드:
  0  통과 (scan) · 요청한 일을 마쳤어요 (그 밖의 명령)
  1  정책이 배포를 막았어요 (scan)
  2  오류 또는 끝나지 않은 실행: 판정하지 못했거나, 중간에 취소됐거나, 결과·보고서를 쓰지 못했거나,
     경로·설정을 거부했거나, 도구를 받거나 확인하지 못했어요. 끝나지 않은 실행은 0 으로 끝나지 않아요.
  3  명령줄 오류: 모르는 옵션, 빠지거나 잘못된 값, 빠지거나 남는 인자

명령마다의 옵션: secgate <명령> -h
`

func usageText() string {
	list := ""
	for _, c := range commands() {
		list += fmt.Sprintf("  %-12s %s\n", c.name, c.summary)
	}
	return fmt.Sprintf(mainHelp, list)
}

// run is the program without the process around it: it returns the exit status.
func run(ctx context.Context, args []string, stdout, stderr io.Writer, a *app) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText())
		return exitUsage
	}
	name, rest := args[0], args[1:]
	switch name {
	case "help", "-h", "-help", "--help":
		if len(rest) == 0 {
			fmt.Fprint(stdout, usageText())
			return exitPass
		}
		for _, c := range commands() {
			if c.name == rest[0] && len(rest) == 1 {
				fmt.Fprint(stdout, c.help)
				return exitPass
			}
		}
		fmt.Fprintf(stderr, "secgate: 모르는 명령이에요: %s\n", neutralise(rest[0]))
		return exitUsage
	}
	for _, c := range commands() {
		if c.name != name {
			continue
		}
		code, err := c.run(ctx, a, rest, stdout, stderr)
		var usage *usageError
		switch {
		case errors.Is(err, errHelp):
			fmt.Fprint(stdout, c.help)
			return exitPass
		case errors.As(err, &usage):
			fmt.Fprintf(stderr, "secgate %s: %s\n자세한 사용법: secgate %s -h\n", c.name, neutralise(usage.msg), c.name)
			return exitUsage
		case err != nil:
			// The message may quote a file or a tool: masked for credential shapes, and one safe line at a time.
			w := newSafeWriter(stderr)
			fmt.Fprintf(w, "secgate %s: %s\n", c.name, redact.New().String(err.Error()))
			w.Flush()
			if code == exitPass {
				// An error never ends as a pass, whatever the command said.
				code = exitError
			}
			return code
		}
		return code
	}
	fmt.Fprintf(stderr, "secgate: 모르는 명령이에요: %s\n\n%s", neutralise(name), usageText())
	return exitUsage
}

// newRegistry registers the providers. A malformed or duplicate provider panics in engine.Register; that is a
// defect of the build, reported as an error rather than a crash.
func newRegistry(a *app) (reg *engine.Registry, err error) {
	defer func() {
		if r := recover(); r != nil {
			reg, err = nil, fmt.Errorf("제공자 목록이 올바르지 않아요: %v", r)
		}
	}()
	reg = engine.NewRegistry()
	for _, p := range a.providers() {
		reg.Register(p)
	}
	return reg, nil
}
