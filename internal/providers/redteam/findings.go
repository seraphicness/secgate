package redteam

import (
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
)

// finding records a weakness proven by a request.
func (a *attacker) finding(check engine.CheckSpec, id string, sev core.Severity, method, path, route, who, title, description, remediation, evidence string) {
	u := *a.base
	u.Path = a.base.Path + path
	u.RawQuery = ""
	a.res.Add(core.Finding{
		Check: check.ID, ID: id, Kind: core.KindRedTeam, Severity: sev,
		Title:       title,
		Location:    core.Location{URL: u.String(), Method: method, Resource: "target:" + a.target, Param: who},
		Description: a.env.Redactor.String(description),
		Remediation: remediation,
		Evidence:    a.env.Redactor.String(evidence),
		Confidence:  "high",
		Anchor:      a.target + "|" + id + "|" + method + " " + route + "|" + who,
	})
}

// gap records a part of a scenario that could not be judged. Gaps of the red team are high: an access rule
// that was not exercised is not known to hold.
func (a *attacker) gap(check engine.CheckSpec, id, at, anchor, title, description, remediation string) {
	a.res.Add(core.Finding{
		Check: check.ID, ID: id, Kind: core.KindGap, Severity: core.SeverityHigh,
		Title:       title,
		Location:    core.Location{Resource: "target:" + a.target, Param: at},
		Description: a.env.Redactor.String(description),
		Remediation: remediation,
		Confidence:  "high",
		Anchor:      a.target + "|" + id + "|" + anchor,
	})
}
