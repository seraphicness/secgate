package policy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/seraphicness/secgate/internal/core"
)

// LoadResults reads every result file (*.json) in dir, in the order of their names.
//
// Every one of them has to be a valid result. A file that cannot be read or is not a result of the format
// this build understands is an error of the gate: leaving it out would turn "this check failed to report"
// into "this check found nothing". All such files are named at once, and no results are returned with them.
//
// Other files (the temporary files of a write in progress, logs) are not result files and are left alone. A
// folder without a single result is not an error here: Judge calls a run without results what it is.
func LoadResults(dir string) ([]*core.Result, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("결과 폴더를 읽지 못했어요: %w", err)
	}
	results := []*core.Result{}
	var failed []error
	for _, e := range entries {
		if !strings.EqualFold(filepath.Ext(e.Name()), ".json") {
			continue
		}
		res, err := core.ReadResult(filepath.Join(dir, e.Name()))
		if err != nil {
			failed = append(failed, err)
			continue
		}
		results = append(results, res)
	}
	if len(failed) > 0 {
		return nil, fmt.Errorf("결과 파일 %d개를 읽지 못했어요: %w", len(failed), errors.Join(failed...))
	}
	return results, nil
}
