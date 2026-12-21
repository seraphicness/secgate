package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"sort"
	"strings"

	"github.com/seraphicness/secgate/internal/coverage"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/pins"
)

const versionHelp = `사용법: secgate version

secgate 의 버전, 빌드한 Go 버전, 플랫폼, 이 빌드에 고정된 도구와 버전을 보여 줘요.
`

func runVersion(_ context.Context, _ *app, args []string, stdout, _ io.Writer) (int, error) {
	fs := newFlagSet("version")
	if _, err := parse(fs, args, 0); err != nil {
		return exitUsage, err
	}
	set, err := pins.Default()
	if err != nil {
		return exitError, err
	}
	fmt.Fprintf(stdout, "secgate %s\nGo %s, %s/%s\n", version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	fmt.Fprintln(stdout, "고정된 도구:")
	for _, name := range sortedKeys(set.Binaries) {
		b := set.Binaries[name]
		mark := ""
		if _, ok := b.Asset(pins.Platform()); !ok {
			mark = " (이 플랫폼용 고정 없음)"
		}
		fmt.Fprintf(stdout, "  %-14s %s%s\n", name, b.Version, mark)
	}
	if len(set.Images) > 0 {
		fmt.Fprintln(stdout, "고정된 컨테이너 이미지:")
		for _, name := range sortedKeys(set.Images) {
			fmt.Fprintf(stdout, "  %-14s %s\n", name, set.Images[name].Ref())
		}
	}
	return exitPass, nil
}

const checksHelp = `사용법: secgate checks [--json]

이 빌드에 들어 있는 제공자와, 제공자마다 구현하는 검사를 단계 순서로 보여 줘요.
coverage 는 다른 제공자의 결과를 판정하는 메타 단계예요 (scan 이 마지막에 돌려요).

옵션:
  --json   사람이 읽는 표 대신 JSON 으로 써요
`

type checkListing struct {
	ID           string   `json:"id"`
	Title        string   `json:"title"`
	Kind         string   `json:"kind"`
	Mode         string   `json:"mode"`
	Experimental bool     `json:"experimental"`
	Controls     []string `json:"controls"`
}

type providerListing struct {
	ID           string         `json:"id"`
	Title        string         `json:"title"`
	Stage        string         `json:"stage"`
	Experimental bool           `json:"experimental"`
	Checks       []checkListing `json:"checks"`
}

func listing(info engine.ProviderInfo) providerListing {
	p := providerListing{ID: info.ID, Title: info.Title, Stage: string(info.Stage), Experimental: info.Experimental, Checks: []checkListing{}}
	for _, c := range info.Checks {
		mode := string(c.Mode)
		if mode == "" {
			mode = "passive"
		}
		controls := append([]string{}, c.Controls...)
		if controls == nil {
			controls = []string{}
		}
		p.Checks = append(p.Checks, checkListing{ID: c.ID, Title: c.Title, Kind: string(c.Kind), Mode: mode, Experimental: c.Experimental, Controls: controls})
	}
	return p
}

func runChecks(_ context.Context, a *app, args []string, stdout, _ io.Writer) (int, error) {
	fs := newFlagSet("checks")
	asJSON := fs.Bool("json", false, "")
	if _, err := parse(fs, args, 0); err != nil {
		return exitUsage, err
	}
	reg, err := newRegistry(a)
	if err != nil {
		return exitError, err
	}
	var list []providerListing
	for _, p := range reg.All() {
		list = append(list, listing(p.Info()))
	}
	list = append(list, listing(coverage.NewProvider(coverage.Source{}).Info()))
	if *asJSON {
		data, err := json.MarshalIndent(list, "", "  ")
		if err != nil {
			return exitError, err
		}
		fmt.Fprintf(stdout, "%s\n", data)
		return exitPass, nil
	}
	for _, p := range list {
		mark := ""
		if p.Experimental {
			mark = " [실험]"
		}
		fmt.Fprintf(stdout, "%s (%s 단계) — %s%s\n", p.ID, p.Stage, p.Title, mark)
		for _, c := range p.Checks {
			mark := ""
			if c.Experimental {
				mark = " [실험]"
			}
			fmt.Fprintf(stdout, "  %-28s %-14s %-8s %s%s\n", c.ID, c.Kind, c.Mode, c.Title, mark)
			if len(c.Controls) > 0 {
				fmt.Fprintf(stdout, "  %-28s 기준 항목: %s\n", "", strings.Join(c.Controls, ", "))
			}
		}
	}
	return exitPass, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
