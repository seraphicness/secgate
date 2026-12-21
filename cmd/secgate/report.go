package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seraphicness/secgate/internal/policy"
	"github.com/seraphicness/secgate/internal/report"
)

const reportHelp = `사용법: secgate report --in 폴더 --format 형식 [옵션]

secgate scan 이 쓴 결과 폴더(decision.json · run.json · results/)에서 보고서를 다시 만들어요.
다시 판정하지 않아요: 저장된 판정을 그대로 보여 줘요. 보고서를 만들었으면 종료 코드 0 이에요
(판정이 차단이어도 0 이에요. 게이트의 종료 코드는 scan 이 정해요).

필수:
  --in 폴더             scan 의 결과 폴더
  --format 형식         summary (Markdown, 1 MiB 까지) · comment (Markdown, 65,536바이트까지, 첫 줄에 숨은 표식)
                        · sarif · annotations (GitHub Actions 주석) · decision (decision.json 그대로)

옵션:
  --out 경로            쓸 곳. summary·comment·annotations·decision 은 새 파일(기본: 표준 출력),
                        sarif 는 없는 폴더나 빈 폴더(필수)예요. 있는 파일은 덮어쓰지 않아요.
  --marker 키           comment 의 표식 키 (기본 gate)
  --sarif-anchor 경로   파일이 없는 문제를 붙일 저장소 안의 파일
  --max N               annotations 의 최대 개수 (기본 10)
`

var reportFormats = []string{"summary", "comment", "sarif", "annotations", "decision"}

// saved is what a scan left in its folder.
type saved struct {
	run       *runRecord
	decision  *policy.Decision
	rawDecide []byte
	input     report.Input
}

func runReport(_ context.Context, _ *app, args []string, stdout, stderr io.Writer) (int, error) {
	fs := newFlagSet("report")
	var in, format, out, marker, anchor onceString
	max := onceInt{min: 1, max: 1000, value: report.DefaultAnnotations}
	fs.Var(&in, "in", "")
	fs.Var(&format, "format", "")
	fs.Var(&out, "out", "")
	fs.Var(&marker, "marker", "")
	fs.Var(&anchor, "sarif-anchor", "")
	fs.Var(&max, "max", "")
	if _, err := parse(fs, args, 0); err != nil {
		return exitUsage, err
	}
	switch {
	case !in.set:
		return exitUsage, usagef("--in 이 없어요. scan 의 결과 폴더를 주세요")
	case !format.set:
		return exitUsage, usagef("--format 이 없어요 (%s)", strings.Join(reportFormats, " · "))
	case !slices.Contains(reportFormats, format.value):
		return exitUsage, usagef("모르는 형식이에요: %s (%s)", format.value, strings.Join(reportFormats, " · "))
	case format.value == "sarif" && !out.set:
		return exitUsage, usagef("sarif 는 여러 파일이라 --out 폴더가 필요해요")
	case max.set && format.value != "annotations":
		return exitUsage, usagef("--max 는 annotations 에만 써요")
	case marker.set && format.value != "comment":
		return exitUsage, usagef("--marker 는 comment 에만 써요")
	case anchor.set && format.value != "sarif":
		return exitUsage, usagef("--sarif-anchor 는 sarif 에만 써요")
	}
	key := "gate"
	if marker.set {
		if _, err := report.Marker(marker.value); err != nil {
			return exitUsage, usagef("--marker: %v", err)
		}
		key = marker.value
	}
	s, err := loadSaved(in.value)
	if err != nil {
		return exitError, err
	}
	log := newSafeWriter(stderr)
	defer log.Flush()
	if !s.run.Complete {
		fmt.Fprintln(log, "주의: 이 결과는 끝까지 돌지 않은 실행의 것이에요 (run.json 의 complete 가 false). 판정에 그 사실이 적혀 있어요")
	}

	var data []byte
	switch format.value {
	case "decision":
		data = s.rawDecide
	case "summary":
		data, _, err = report.JobSummary(s.input, report.Static("결과 폴더의 decision.json 과 results/"))
	case "comment":
		data, _, err = report.Comment(s.input, key, report.Static("결과 폴더의 summary.md 와 decision.json"))
	case "annotations":
		var buf bytes.Buffer
		_, err = report.Annotations(&buf, s.input, max.value)
		data = buf.Bytes()
	case "sarif":
		files, rep, err := report.SARIF(s.input, report.SARIFOptions{AnchorPath: anchor.value})
		if err != nil {
			return exitError, err
		}
		for _, line := range rep.Lines() {
			fmt.Fprintln(log, "SARIF: "+line)
		}
		dir, err := resolvePath(out.value)
		if err != nil {
			return exitError, err
		}
		if err := prepareOutDir(dir); err != nil {
			return exitError, err
		}
		for _, f := range files {
			if err := writeNew(filepath.Join(dir, f.Name), f.Data); err != nil {
				return exitError, fmt.Errorf("%s: %w", f.Name, unwrapPath(err))
			}
		}
		fmt.Fprintf(log, "SARIF 파일 %d개를 썼어요\n", len(files))
		return exitPass, nil
	}
	if err != nil {
		return exitError, err
	}
	if out.set {
		path, err := resolvePath(out.value)
		if err != nil {
			return exitError, err
		}
		if err := writeNew(path, data); err != nil {
			return exitError, fmt.Errorf("%s 를 쓰지 못했어요 (있는 파일은 덮어쓰지 않아요): %w", out.value, unwrapPath(err))
		}
		return exitPass, nil
	}
	if _, err := stdout.Write(data); err != nil {
		return exitError, err
	}
	return exitPass, nil
}

// loadSaved reads a scan's folder strictly: run.json and decision.json of the formats this build writes, and
// every result file. A part that is missing or malformed is an error, never a report with less in it.
func loadSaved(dir string) (*saved, error) {
	runData, err := readBounded(filepath.Join(dir, "run.json"), maxRunBytes)
	if err != nil {
		return nil, fmt.Errorf("run.json 을 읽지 못했어요: %w", unwrapPath(err))
	}
	var rec runRecord
	if err := decodeStrict(runData, &rec); err != nil {
		return nil, fmt.Errorf("run.json: %w", err)
	}
	if rec.Schema != runSchema {
		return nil, fmt.Errorf("run.json 의 형식 %q 를 이 secgate 는 읽을 수 없어요 (%s)", rec.Schema, runSchema)
	}
	decData, err := readBounded(filepath.Join(dir, "decision.json"), maxDecisionBytes)
	if err != nil {
		return nil, fmt.Errorf("decision.json 을 읽지 못했어요: %w", unwrapPath(err))
	}
	var d policy.Decision
	if err := decodeStrict(decData, &d); err != nil {
		return nil, fmt.Errorf("decision.json: %w", err)
	}
	if d.Schema != policy.DecisionSchema {
		return nil, fmt.Errorf("decision.json 의 형식 %q 를 이 secgate 는 읽을 수 없어요 (%s)", d.Schema, policy.DecisionSchema)
	}
	if string(d.Verdict) != rec.Verdict {
		return nil, fmt.Errorf("decision.json 의 판정(%s)과 run.json 의 판정(%s)이 달라요. 한 실행의 파일이 아니에요", d.Verdict, rec.Verdict)
	}
	results, err := policy.LoadResults(filepath.Join(dir, "results"))
	if err != nil {
		return nil, err
	}
	return &saved{
		run: &rec, decision: &d, rawDecide: decData,
		input: report.Input{Decision: &d, Results: results, Meta: report.Meta{Stage: string(rec.Stage), Ref: rec.Ref, Commit: rec.Commit, Version: rec.Version}},
	}, nil
}

// decodeStrict decodes one JSON document: unknown fields and anything after the document are errors.
func decodeStrict(data []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("문서 뒤에 다른 내용이 붙어 있어요")
	}
	return nil
}
