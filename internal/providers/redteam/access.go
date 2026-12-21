package redteam

import (
	"context"
	"fmt"
	"strings"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/core"
)

// readMethods are sent without destructive: true.
var readMethods = map[string]bool{"GET": true}

// allMethods are tried for a rule written for every method ("*") when destructive: true.
var allMethods = []string{"GET", "POST", "PUT", "PATCH", "DELETE"}

// accessRules runs rt.authz.role and rt.authz.owner over every access rule.
func (a *attacker) accessRules(ctx context.Context) error {
	for i, rule := range a.env.Config.Access.Rules {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := a.lock.Err(); err != nil {
			return err
		}
		at := fmt.Sprintf("access.rules[%d]", i)
		if strings.TrimSpace(rule.Untested) != "" {
			a.res.Note("%s (%s) 는 시험하지 않았어요: %s", at, rule.Route, rule.Untested)
			continue
		}
		method, path, _ := strings.Cut(rule.Route, " ")
		if strings.Contains(path, "*") {
			a.gap(CheckRole, "gap.redteam-route-pattern", at, rule.Route,
				"와일드카드가 있는 경로라 요청으로 바꿀 수 없어요",
				fmt.Sprintf("%s 의 경로 %s 에 * 이 있어서, 레드팀이 실제 요청을 보낼 수 없었어요. 이 규칙이 지켜지는지는 확인하지 않았어요.", at, path),
				"구체적인 경로({변수} 는 써도 돼요)로 규칙을 하나 더 적거나, 시험하지 않는 이유를 untested 에 적어 주세요.")
			continue
		}
		methods := []string{method}
		if method == "*" {
			methods = []string{"GET"}
			if a.destructive {
				methods = allMethods
			}
		}
		for _, m := range methods {
			if !readMethods[m] && !a.destructive {
				a.gap(CheckRole, "gap.redteam-destructive", at, rule.Route,
					"데이터를 바꾸는 메서드라 시험하지 않았어요",
					fmt.Sprintf("%s 는 %s 요청이에요. destructive: true 가 아니라서 보내지 않았고, 이 규칙이 지켜지는지는 확인하지 않았어요.", at, m),
					"보안 테스트 환경의 데이터가 바뀌어도 된다면 providers.redteam.targets.<대상>.destructive: true 로 켜 주세요.")
				continue
			}
			a.roleRule(ctx, at, rule, m, path)
			if rule.Owner != "" {
				a.ownerRule(ctx, at, rule, m, path)
			}
		}
	}
	return a.lock.Err()
}

func allows(rule config.AccessRule, role string) bool {
	for _, r := range rule.Allow {
		if r == role {
			return true
		}
	}
	return false
}

// roleRule tries one rule as every caller.
func (a *attacker) roleRule(ctx context.Context, at string, rule config.AccessRule, method, path string) {
	// A path for each caller: an allowed caller asks for its own resource; another caller asks for the resource of
	// an allowed caller (it must be refused either way).
	var donor map[string]string
	for _, c := range a.callers {
		if allows(rule, c.role) {
			if _, ok := fill(path, c.vars); ok {
				donor = c.vars
				break
			}
		}
	}
	controls := 0
	for _, c := range a.callers {
		if allows(rule, c.role) {
			p, ok := fill(path, c.vars)
			if !ok {
				continue
			}
			if w := a.send(ctx, method, p, c, ""); w.outcome() == allowed {
				controls++
			} else {
				a.res.Note("%s: 허락된 %s 가 %s %s 에서 %s 를 받았어요", at, c.name, method, p, w)
			}
		}
	}
	if controls == 0 {
		a.gap(CheckRole, "gap.redteam-no-control", at, rule.Route,
			"허락된 계정이 이 경로를 부르지 못해 판정할 수 없어요",
			fmt.Sprintf("%s 를 허락된 역할(%s)의 계정으로 불러 보았지만 성공한 계정이 없어요(또는 그런 계정이 없어요). 이 경로가 거절하는 것이 권한 때문인지 알 수 없어서, 다른 역할의 거절도 판정하지 않았어요.", rule.Route, strings.Join(rule.Allow, ", ")),
			"허락된 역할의 테스트 계정을 identities 에 넣고, 경로의 변수를 그 계정의 vars 에 적어 주세요.")
		return
	}
	for _, c := range a.callers {
		if allows(rule, c.role) {
			continue
		}
		vars := c.vars
		if _, ok := fill(path, vars); !ok {
			vars = donor
		}
		p, ok := fill(path, vars)
		if !ok {
			continue
		}
		w := a.send(ctx, method, p, c, "")
		switch w.outcome() {
		case allowed:
			sev := core.SeverityHigh
			if c.name == anonymous {
				sev = core.SeverityCritical
			}
			a.finding(CheckRole, "rt.authz.role", sev, method, p, rule.Route, c.name,
				fmt.Sprintf("%s 역할로 %s %s 를 부를 수 있어요", c.role, method, rule.Route),
				fmt.Sprintf("접근 규칙 %s 는 이 경로를 %s 에게만 허락해요. 그런데 %s(역할 %s)로 부르자 %s 를 받았어요.", at, strings.Join(rule.Allow, ", "), c.name, c.role, w),
				"서버에서 이 경로의 권한 검사를 확인해 주세요. 역할 검사는 경로마다 서버 쪽에서 해야 해요.",
				fmt.Sprintf("%s %s as %s → %s", method, p, c.name, w))
		case unclear:
			a.gap(CheckRole, "gap.redteam-unclear", at, rule.Route+"|"+c.name,
				"거절인지 허락인지 알 수 없는 응답이에요",
				fmt.Sprintf("%s %s 를 %s 로 불렀더니 %s 를 받았어요. 401·403·404 도 2xx 도 아니라서 판정하지 않았어요.", method, p, c.name, w),
				"요청 본문이 필요하거나 서버 오류라면, 이 경로를 untested 로 적거나 테스트 환경을 고쳐 주세요.")
		}
	}
}

// ownerRule asks, as every allowed caller, for the resource of every other allowed caller.
func (a *attacker) ownerRule(ctx context.Context, at string, rule config.AccessRule, method, path string) {
	var owners []*caller
	for _, c := range a.callers {
		if c.name == anonymous || !allows(rule, c.role) {
			continue
		}
		if _, ok := fill(path, c.vars); ok && c.vars[rule.Owner] != "" {
			owners = append(owners, c)
		}
	}
	tried := 0
	for _, owner := range owners {
		own, _ := fill(path, owner.vars)
		if w := a.send(ctx, method, own, owner, ""); w.outcome() != allowed {
			a.res.Note("%s: %s 가 자기 자원 %s %s 에서 %s 를 받아 다른 계정의 시도를 판정하지 않았어요", at, owner.name, method, own, w)
			continue
		}
		for _, other := range owners {
			if other == owner || other.vars[rule.Owner] == owner.vars[rule.Owner] {
				continue
			}
			tried++
			w := a.send(ctx, method, own, other, "")
			switch w.outcome() {
			case allowed:
				a.finding(CheckOwner, "rt.authz.owner", core.SeverityHigh, method, own, rule.Route, other.name+"→"+owner.name,
					fmt.Sprintf("다른 사람의 자원을 가져올 수 있어요: %s %s", method, rule.Route),
					fmt.Sprintf("접근 규칙 %s 는 %s 의 주인만 부를 수 있다고 해요. %s 의 자원(%s)을 %s 로 부르자 %s 를 받았어요.", at, rule.Owner, owner.name, own, other.name, w),
					"서버에서 요청한 사람이 이 자원의 주인인지 확인해 주세요. 경로의 id 만 믿으면 안 돼요.",
					fmt.Sprintf("%s %s (owned by %s) as %s → %s", method, own, owner.name, other.name, w))
			case unclear:
				a.gap(CheckOwner, "gap.redteam-unclear", at, rule.Route+"|"+other.name+"→"+owner.name,
					"거절인지 허락인지 알 수 없는 응답이에요",
					fmt.Sprintf("%s 의 자원 %s %s 를 %s 로 불렀더니 %s 를 받았어요.", owner.name, method, own, other.name, w),
					"이 경로를 untested 로 적거나 테스트 환경을 고쳐 주세요.")
			}
		}
	}
	if tried == 0 {
		a.gap(CheckOwner, "gap.redteam-no-pair", at, rule.Route,
			"주인이 다른 계정 둘이 없어 IDOR 을 시험하지 못했어요",
			fmt.Sprintf("%s 는 %s 의 주인만 부를 수 있다는 규칙이에요. 이 경로를 부를 수 있고 %s 값이 서로 다른 테스트 계정이 둘 이상 있어야 시험할 수 있어요.", rule.Route, rule.Owner, rule.Owner),
			fmt.Sprintf("허락된 역할의 테스트 계정 둘에 vars.%s 를 서로 다르게 적어 주세요.", rule.Owner))
	}
}
