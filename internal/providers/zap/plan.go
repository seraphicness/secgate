package zap

import (
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// The scan is described to ZAP as an Automation Framework plan written by secgate. Nothing of the examined tree
// goes into it: every value comes from the checked target (settings.go) or from this file.

const (
	containerWork    = "/zap/wrk"
	containerOut     = containerWork + "/out"
	containerHome    = containerWork + "/home"
	planFile         = "plan.yaml"
	proxyConfigFile  = "proxy.properties"
	reportName       = "report"
	contextName      = "target"
	proxyUser        = "secgate"
	maxAlertsPerRule = 50
)

type afPlan struct {
	Env  afEnv   `yaml:"env"`
	Jobs []afJob `yaml:"jobs"`
}

type afEnv struct {
	Contexts   []afContext `yaml:"contexts"`
	Parameters afEnvParams `yaml:"parameters"`
}

type afContext struct {
	Name         string   `yaml:"name"`
	URLs         []string `yaml:"urls"`
	IncludePaths []string `yaml:"includePaths"`
}

type afEnvParams struct {
	FailOnError      bool `yaml:"failOnError"`
	FailOnWarning    bool `yaml:"failOnWarning"`
	ProgressToStdout bool `yaml:"progressToStdout"`
}

type afJob struct {
	Type             string         `yaml:"type"`
	Parameters       map[string]any `yaml:"parameters,omitempty"`
	PolicyDefinition *afPolicy      `yaml:"policyDefinition,omitempty"`
	Rules            []afRule       `yaml:"rules,omitempty"`
	Risks            []string       `yaml:"risks,omitempty"`
	Confidences      []string       `yaml:"confidences,omitempty"`
}

type afPolicy struct {
	DefaultStrength  string   `yaml:"defaultStrength"`
	DefaultThreshold string   `yaml:"defaultThreshold"`
	Rules            []afRule `yaml:"rules"`
}

type afRule struct {
	ID        int    `yaml:"id"`
	Name      string `yaml:"name,omitempty"`
	Strength  string `yaml:"strength,omitempty"`
	Threshold string `yaml:"threshold"`
}

// timing splits a target's budget between the jobs, in whole minutes as ZAP takes them.
type timing struct {
	Spider, Wait, Active int
}

func splitBudget(t target) timing {
	total := int(t.Budget.Minutes())
	if total < 2 {
		total = 2
	}
	if !t.Active {
		spider := max(1, total*6/10)
		return timing{Spider: spider, Wait: max(1, total-spider)}
	}
	if total < 3 {
		return timing{Spider: 1, Wait: 1, Active: 1}
	}
	spider := max(1, total*2/10)
	wait := max(1, total/10)
	return timing{Spider: spider, Wait: wait, Active: max(1, total-spider-wait)}
}

// includePattern is ZAP's regular expression (Java syntax, matched against the whole URL) for one prefix of
// one endpoint: the prefix itself and what lies below it, with or without a query. It accepts the same paths as
// underPrefix.
func includePattern(e endpoint, prefix string) string {
	return regexp.QuoteMeta(zapOrigin(e)+strings.TrimSuffix(prefix, "/")) + "([/?].*)?"
}

// zapOrigin is an origin the way ZAP writes it: without the default port.
func zapOrigin(e endpoint) string {
	if (e.Scheme == "http" && e.Port == 80) || (e.Scheme == "https" && e.Port == 443) {
		return e.Scheme + "://" + bracketHost(e.Host)
	}
	return e.Scheme + "://" + bracketHost(e.Host) + ":" + strconv.Itoa(e.Port)
}

func bracketHost(h string) string {
	if strings.Contains(h, ":") {
		return "[" + h + "]"
	}
	return h
}

// buildPlan writes the Automation Framework plan for one target.
func buildPlan(t target) ([]byte, error) {
	ctx := afContext{Name: contextName, URLs: t.StartURLs}
	for _, e := range t.Scope {
		for _, p := range t.Prefixes {
			ctx.IncludePaths = append(ctx.IncludePaths, includePattern(e, p))
		}
	}
	tm := splitBudget(t)
	var passiveRules []afRule
	for _, id := range sortedIDs(passiveOff) {
		passiveRules = append(passiveRules, afRule{ID: id, Threshold: "off"})
	}
	jobs := []afJob{{
		Type: "passiveScan-config",
		Parameters: map[string]any{
			"scanOnlyInScope":  true,
			"maxAlertsPerRule": maxAlertsPerRule,
			"enableTags":       false,
		},
		Rules: passiveRules,
	}}
	perSpider := max(1, tm.Spider/len(t.StartURLs))
	for _, u := range t.StartURLs {
		jobs = append(jobs, afJob{Type: "spider", Parameters: map[string]any{
			"context":           contextName,
			"url":               u,
			"maxDuration":       perSpider,
			"threadCount":       t.Concurrency,
			"postForm":          false,
			"processForm":       true,
			"acceptCookies":     true,
			"parseRobotsTxt":    true,
			"parseSitemapXml":   true,
			"sendRefererHeader": true,
		}})
	}
	jobs = append(jobs, afJob{Type: "passiveScan-wait", Parameters: map[string]any{"maxDuration": tm.Wait}})
	if t.Active {
		policy := &afPolicy{DefaultStrength: "medium", DefaultThreshold: "off"}
		for _, id := range sortedIDs(activeAllowed) {
			policy.Rules = append(policy.Rules, afRule{ID: id, Strength: "medium", Threshold: "medium"})
		}
		for _, id := range sortedIDs(activeExcluded) {
			policy.Rules = append(policy.Rules, afRule{ID: id, Threshold: "off"})
		}
		jobs = append(jobs, afJob{
			Type: "activeScan",
			Parameters: map[string]any{
				"context":                contextName,
				"maxScanDurationInMins":  tm.Active,
				"maxRuleDurationInMins":  tm.Active,
				"threadPerHost":          t.Concurrency,
				"delayInMs":              0,
				"handleAntiCSRFTokens":   true,
				"injectPluginIdInHeader": true,
				"scanHeadersAllRequests": false,
				"addQueryParam":          false,
			},
			PolicyDefinition: policy,
		})
	}
	jobs = append(jobs, afJob{
		Type: "report",
		Parameters: map[string]any{
			"template":   "traditional-json",
			"reportDir":  containerOut,
			"reportFile": reportName,
		},
		Risks:       []string{"info", "low", "medium", "high"},
		Confidences: []string{"falsepositive", "low", "medium", "high", "confirmed"},
	})
	p := afPlan{
		Env:  afEnv{Contexts: []afContext{ctx}, Parameters: afEnvParams{FailOnError: true, FailOnWarning: false, ProgressToStdout: true}},
		Jobs: jobs,
	}
	return yaml.Marshal(p)
}

// proxyConfig is the file of ZAP options (-configfile) that sends every connection through the gate. It is a
// file rather than -config arguments so that the run's proxy password does not appear on a command line.
func proxyConfig(host string, port int, password string, timeoutSecs int) []byte {
	lines := []string{
		"network.connection.httpProxy.enabled=true",
		"network.connection.httpProxy.host=" + host,
		"network.connection.httpProxy.port=" + strconv.Itoa(port),
		"network.connection.httpProxy.authEnabled=true",
		"network.connection.httpProxy.username=" + proxyUser,
		"network.connection.httpProxy.password=" + password,
		"network.connection.socksProxy.enabled=false",
		"network.connection.timeoutInSecs=" + strconv.Itoa(timeoutSecs),
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

// zapArgs is ZAP's command line: command-line mode, no unsolicited connections of its own (-silent: no check
// for updates, no news, no telemetry), the plan, and the option file.
func zapArgs() []string {
	return []string{"-cmd", "-silent", "-dir", containerHome,
		"-configfile", containerWork + "/" + proxyConfigFile,
		"-autorun", containerWork + "/" + planFile}
}
