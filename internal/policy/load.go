package policy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/seraphicness/secgate/internal/core"
)

// Bounds of LoadResults. They are far above what a run writes and keep a planted or broken folder from
// exhausting memory or time. Variables, so that tests can lower them.
var (
	maxResultFiles          = 1000                // result files in one folder
	maxResultBytes    int64 = core.MaxResultBytes // one result file
	maxTotalBytes     int64 = 256 << 20           // all result files together
	maxResultFindings       = 200_000             // findings of one result
	maxTotalFindings        = 1_000_000           // findings of all results together
)

// LoadResults reads every result file (*.json) in dir, in the order of their names.
//
// Every one of them has to be a valid result. A file that cannot be read or is not a result of the format
// this build understands is an error of the gate: leaving it out would turn "this check failed to report"
// into "this check found nothing". All such files are named at once, and no results are returned with them.
// A result file that is a link, a folder or larger than maxResultBytes, or a result with more than
// maxResultFindings findings, is such a file.
//
// A folder beyond the bounds as a whole (more than maxResultFiles result files, more than maxTotalBytes or
// maxTotalFindings in all) is an error at once: nothing of it is judged, since judging a part would leave the
// rest out.
//
// Other files (the temporary files of a write in progress, logs) are not result files and are left alone. A
// folder without a single result is not an error here: Judge calls a run without results what it is.
func LoadResults(dir string) ([]*core.Result, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("결과 폴더를 읽지 못했어요: %w", err)
	}
	var names []string
	for _, e := range entries {
		if strings.EqualFold(filepath.Ext(e.Name()), ".json") {
			names = append(names, e.Name())
		}
	}
	if len(names) > maxResultFiles {
		return nil, fmt.Errorf("결과 폴더에 결과 파일이 %d개 있어요. %d개까지만 읽어요: 한 실행이 남기는 수보다 훨씬 많으니 폴더를 확인해 주세요", len(names), maxResultFiles)
	}
	results := []*core.Result{}
	var failed []error
	var totalBytes int64
	totalFindings := 0
	for _, name := range names {
		path := filepath.Join(dir, name)
		// The file may not take more than what is left of the whole: the bound holds even for a file that
		// grows after it was listed.
		limit := min(maxResultBytes, maxTotalBytes-totalBytes)
		data, err := core.ReadRegular(path, limit)
		if errors.Is(err, core.ErrTooLarge) && limit < maxResultBytes {
			return nil, fmt.Errorf("결과 파일들이 모두 합쳐 %d바이트를 넘어요. 일부만 판정할 수는 없어서 읽지 않았어요", maxTotalBytes)
		}
		if err != nil {
			failed = append(failed, err)
			continue
		}
		totalBytes += int64(len(data))
		res, err := core.ParseResult(path, data)
		if err != nil {
			failed = append(failed, err)
			continue
		}
		if len(res.Findings) > maxResultFindings {
			failed = append(failed, fmt.Errorf("%s: 문제가 %d개예요. 결과 하나에 %d개까지만 읽어요", path, len(res.Findings), maxResultFindings))
			continue
		}
		totalFindings += len(res.Findings)
		if totalFindings > maxTotalFindings {
			return nil, fmt.Errorf("결과 파일들의 문제가 모두 합쳐 %d개를 넘어요. 일부만 판정할 수는 없어서 읽지 않았어요", maxTotalFindings)
		}
		results = append(results, res)
	}
	if len(failed) > 0 {
		return nil, fmt.Errorf("결과 파일 %d개를 읽지 못했어요: %w", len(failed), errors.Join(failed...))
	}
	return results, nil
}
