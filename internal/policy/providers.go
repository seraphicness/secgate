package policy

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
)

// judgeProviders judges what the providers did, apart from what they found. results are well-formed and in a
// fixed order. It returns the problems, and the reasons — if any — why the run cannot be judged at all.
//
//   - A run that ended in an error, or one of whose checks did, blocks: the check was supposed to happen and
//     did not. The policy softens that to a warning for a provider it lists as optional.
//   - A provider the policy requires has to have run, completely, every time it was asked to: no result, an
//     error, or a skip for whatever reason blocks, and "optional" does not soften it. Having nothing to
//     examine is no excuse: if what a required provider looks at was removed from the repository, the policy
//     has to be edited on purpose — otherwise deleting a lock file would quietly retire a required check.
//   - A provider that was expected and left no result blocks (warns, when optional).
//   - Results of providers nobody expected are judged like any other.
func judgeProviders(p *config.Policy, results []*core.Result, expected []string) ([]ProviderProblem, []string) {
	required, optional := toSet(p.Required), toSet(p.Optional)
	problems := []ProviderProblem{}
	var errs []string

	type subject struct {
		provider string
		stage    core.Stage
		target   string
	}
	count := map[subject]int{}
	var subjects []subject // in the order of results, which is sorted
	have := map[string]bool{}
	ran := false
	for _, r := range results {
		s := subject{r.Provider, r.Stage, r.Target}
		if count[s] == 0 {
			subjects = append(subjects, s)
		}
		count[s]++
		have[r.Provider] = true
		ran = ran || executed(r)
		problems = append(problems, resultProblems(r, required[r.Provider], optional[r.Provider])...)
	}

	// Providers that left no result at all.
	wanted := slices.Concat(p.Required, expected)
	sort.Strings(wanted)
	for _, id := range slices.Compact(wanted) {
		if have[id] {
			continue
		}
		out := failure(required[id], optional[id])
		problems = append(problems, ProviderProblem{
			Provider: id, Kind: ProblemMissing, Outcome: out, Required: required[id],
			Reason: "결과가 없어요. 실행되지 않았거나 결과 파일이 게이트까지 오지 않았어요. " + consequence(required[id], out),
		})
	}

	// Two results about the same thing: nothing says which of them is the one to believe.
	for _, s := range subjects {
		if n := count[s]; n > 1 {
			about := fmt.Sprintf("제공자 %s, 단계 %s", s.provider, s.stage)
			if s.target != "" {
				about += ", 대상 " + s.target
			}
			errs = append(errs, fmt.Sprintf("같은 검사의 결과가 %d개 있어요 (%s). 어느 것이 맞는지 알 수 없어서 판정하지 않아요.", n, about))
		}
	}

	// "No finding" means something only when a check looked.
	switch {
	case len(results) == 0:
		errs = append(errs, "판정할 결과가 하나도 없어요. 아무 검사도 돌지 않은 게이트는 통과가 아니라 오류예요.")
	case !ran:
		errs = append(errs, "끝까지 실행된 검사가 하나도 없어요. 아무 검사도 돌지 않은 게이트는 통과가 아니라 오류예요.")
	}

	sort.SliceStable(problems, func(i, j int) bool {
		a, b := &problems[i], &problems[j]
		if a.Provider != b.Provider {
			return a.Provider < b.Provider
		}
		if a.Stage != b.Stage {
			return stageRank(a.Stage) < stageRank(b.Stage)
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		// Only two results for the same run get this far. The decision is an error then; it still does not
		// depend on which of them was handed over first.
		x, _ := json.Marshal(a)
		y, _ := json.Marshal(b)
		return string(x) < string(y)
	})
	return problems, errs
}

// resultProblems is what one result says went wrong with its run.
func resultProblems(r *core.Result, required, optional bool) []ProviderProblem {
	problem := func(kind ProblemKind, outcome Outcome, reason string) ProviderProblem {
		return ProviderProblem{
			Provider: r.Provider, Stage: r.Stage, Target: r.Target, Kind: kind, Outcome: outcome,
			Reason: reason, Required: required,
		}
	}
	var failed, details []string
	for _, c := range r.Checks {
		if c.Status == core.CheckError {
			failed = append(failed, c.ID)
			if c.Detail != "" {
				details = append(details, c.ID+": "+c.Detail)
			}
		}
	}
	out := failure(required, optional)

	if r.Status == core.StatusError {
		p := problem(ProblemError, out, "검사를 끝까지 하지 못했어요. "+consequence(required, out))
		p.Checks, p.Detail = failed, r.Reason
		return []ProviderProblem{p}
	}

	var problems []ProviderProblem
	if len(failed) > 0 {
		// The run as a whole did not fail, a check inside it did: for that check it comes to the same.
		p := problem(ProblemCheckError, out, fmt.Sprintf("검사 일부가 오류로 끝났어요 (%s). %s", strings.Join(failed, ", "), consequence(required, out)))
		p.Checks, p.Detail = failed, strings.Join(details, " / ")
		problems = append(problems, p)
	}
	if !required {
		return problems
	}
	switch {
	case r.Status == core.StatusSkipped:
		p := problem(ProblemSkipped, OutcomeBlock, skipped(r.Skip)+" 필수 검사(policy.required)는 건너뛸 수 없어서 배포를 막아요. 더는 필요 없는 검사라면 policy.required 에서 직접 빼 주세요.")
		p.Skip, p.Detail = r.Skip, r.Reason
		problems = append(problems, p)
	case len(failed) == 0 && !executed(r):
		// "ok" with every check skipped or not applicable is a skip under another name.
		problems = append(problems, problem(ProblemNoCheck, OutcomeBlock, "결과에 실제로 실행된 검사가 하나도 없어요. 필수 검사(policy.required)가 실행되지 않은 것과 같아서 배포를 막아요."))
	}
	return problems
}

// executed reports whether a result stands for a check that really happened: the run ended well and at least
// one of its checks was carried out to a pass or a fail.
func executed(r *core.Result) bool {
	if r.Status != core.StatusOK {
		return false
	}
	for _, c := range r.Checks {
		if c.Status == core.CheckPass || c.Status == core.CheckFail {
			return true
		}
	}
	return false
}

// failure is what it costs when a provider did not do its job. It blocks; the policy softens that to a
// warning by listing the provider as optional — but never for a provider it also requires.
func failure(required, optional bool) Outcome {
	if optional && !required {
		return OutcomeWarn
	}
	return OutcomeBlock
}

func consequence(required bool, outcome Outcome) string {
	switch {
	case outcome == OutcomeWarn:
		return "policy.optional 에 있는 검사라서 경고만 해요."
	case required:
		return "필수 검사(policy.required)라서 배포를 막아요."
	default:
		return "하기로 한 검사가 되지 않은 것이라 배포를 막아요."
	}
}

func skipped(why core.SkipReason) string {
	switch why {
	case core.SkipDisabled:
		return "검사를 꺼 두어서 실행되지 않았어요."
	case core.SkipNotApplicable:
		return "검사할 대상이 없어서 실행되지 않았어요."
	case core.SkipExperimental:
		return "아직 검증이 끝나지 않은 검사라서 실행되지 않았어요."
	default:
		return "검사가 실행되지 않았어요."
	}
}

func toSet(list []string) map[string]bool {
	set := make(map[string]bool, len(list))
	for _, v := range list {
		set[v] = true
	}
	return set
}
