// Package config reads secgate.yml.
//
// Reading is strict on purpose: an unknown key, a misspelt provider name or an exception without a reason is an
// error, not a warning. A security gate that silently ignores part of its configuration is worse than one that
// refuses to start.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"go.yaml.in/yaml/v3"

	"github.com/seraphicness/secgate/internal/core"
)

// Version is the configuration format this build understands.
const Version = 1

// FileNames are looked up, in order, in the repository root.
var FileNames = []string{"secgate.yml", "secgate.yaml", ".secgate/config.yml", ".secgate/config.yaml"}

// ToolFolders are the names of folders that tools fill with what is not the project's own source: installed
// dependencies, build output, caches. The checks that walk files leave what lies in such a folder alone —
// unless Git tracks it. The name of a folder must not be a way out of the examination: a file that is committed
// is part of the project wherever it lies (see engine.Env.Foreign for the exact rule).
var ToolFolders = []string{"node_modules", "target", ".terraform", ".venv", "__pycache__", ".gradle"}

// Config is the whole of secgate.yml.
type Config struct {
	Version    int         `yaml:"version"`
	Project    string      `yaml:"project"`
	Components []Component `yaml:"components"`
	// Exclude lists extra path patterns the file-walking scanners skip.
	Exclude []string `yaml:"exclude"`
	Policy  Policy   `yaml:"policy"`
	// Providers holds each provider's own settings, decoded strictly by that provider.
	Providers     map[string]yaml.Node `yaml:"providers"`
	Images        []Image              `yaml:"images"`
	Authorization Authorization        `yaml:"authorization"`
	Targets       map[string]Target    `yaml:"targets"`
	Identities    map[string]Identity  `yaml:"identities"`
	Access        Access               `yaml:"access"`
	Coverage      Coverage             `yaml:"coverage"`
	Plugins       []Plugin             `yaml:"plugins"`
	Report        Report               `yaml:"report"`

	// Path is the file this configuration was read from ("" for the built-in defaults).
	Path string `yaml:"-"`
}

// Component is a part of the repository owned by someone: a service, an app, the infrastructure code.
// Findings are attributed to the first component whose paths match.
type Component struct {
	Name   string   `yaml:"name"`
	Paths  []string `yaml:"paths"`
	Owners []string `yaml:"owners"`
}

// Policy decides what the gate does with findings.
type Policy struct {
	// Block and Warn list the severities that stop a deploy and that are reported as warnings. A severity is
	// never treated more mildly than a lower one: what blocks at "high" blocks at "critical".
	Block []core.Severity `yaml:"block"`
	Warn  []core.Severity `yaml:"warn"`
	// Unfixed says what to do with a vulnerable dependency that has no fixed version yet: "block" (the
	// default) judges it like any other, "warn" turns what would block into a warning.
	Unfixed string `yaml:"unfixed"`
	// Suppressions says whether scanner-native suppressions inside the repository (nosemgrep, trivy:ignore,
	// .gitleaksignore, ...) are honoured. "deny" (the default) means only policy.ignore can exempt a finding.
	Suppressions string `yaml:"suppressions"`
	// Required lists providers that must have run successfully. Optional lists providers whose failure to run
	// is reported but does not block. Every other provider blocks only when it ran and errored.
	Required []string `yaml:"required"`
	Optional []string `yaml:"optional"`
	// MaxIgnoreDays bounds how far in the future an exception may expire.
	MaxIgnoreDays int          `yaml:"maxIgnoreDays"`
	Ignore        []IgnoreRule `yaml:"ignore"`
	Raise         []Raise      `yaml:"raise"`
	// Baseline is a file of fingerprints accepted when the gate was first adopted.
	Baseline string `yaml:"baseline"`
}

// IgnoreRule exempts matching findings until it expires. Reason and Expires are mandatory. It is the only way
// the policy takes a finding out of the judgement, and a leaked credential only by its fingerprint: a rule
// for an id or a path would also cover the next credential that turns up there.
type IgnoreRule struct {
	ID          string `yaml:"id"`          // rule or advisory id; "*" wildcards allowed
	Fingerprint string `yaml:"fingerprint"` // exact fingerprint of one finding
	Provider    string `yaml:"provider"`
	Check       string `yaml:"check"`
	Path        string `yaml:"path"` // pattern on where the finding is (file, URL, image or resource)
	Component   string `yaml:"component"`
	Reason      string `yaml:"reason"`
	Owner       string `yaml:"owner"`
	Expires     Date   `yaml:"expires"`
}

// Raise has matching findings judged with at least the severity it names: what a scanner grades low may be
// grave where it was found. It never lowers a severity — a rule that could would be an exception without an
// end. At least one of Provider, ID and Path says which findings are meant.
type Raise struct {
	Provider string        `yaml:"provider"`
	ID       string        `yaml:"id"`   // rule or advisory id; "*" wildcards allowed
	Path     string        `yaml:"path"` // pattern on where the finding is (file, URL, image or resource)
	Severity core.Severity `yaml:"severity"`
	Reason   string        `yaml:"reason"`
}

// Image is a container image the artifact stage examines.
type Image struct {
	Name string `yaml:"name"`
	Ref  Text   `yaml:"ref"`
}

// Authorization is the owner's statement that active tests against the configured targets are allowed.
// Without Confirmed, only passive checks run.
type Authorization struct {
	Confirmed bool   `yaml:"confirmed"`
	By        string `yaml:"by"`
	Note      string `yaml:"note"`
}

// Target is a running deployment the runtime stage examines.
type Target struct {
	// Environment "production" (or "prod") makes the target passive-only, whatever else is configured.
	Environment string `yaml:"environment"`
	BaseURL     Text   `yaml:"baseUrl"`
	APIURL      Text   `yaml:"apiUrl"`
	WSURL       Text   `yaml:"wsUrl"`
	// Scope lists the hosts (host or host:port) requests may go to. Defaults to the hosts of the URLs above.
	Scope  []Text `yaml:"scope"`
	Limits Limits `yaml:"limits"`
	// Headers are added to every request to this target (for example a staging access key).
	Headers map[string]Secret `yaml:"headers"`
}

// Limits bound what the runtime stage may send. Zero values mean the built-in defaults.
type Limits struct {
	RPS         float64  `yaml:"rps"`
	MaxRequests int      `yaml:"maxRequests"`
	Timeout     Duration `yaml:"timeout"`
	Concurrency int      `yaml:"concurrency"`
}

// Identity is a test account the runtime stage acts as.
type Identity struct {
	Role string `yaml:"role"`
	// Exactly one of Token, Cookie or Login says how the credential is obtained.
	Token  Secret `yaml:"token"`
	Cookie Secret `yaml:"cookie"`
	Login  *Login `yaml:"login"`
	Attach Attach `yaml:"attach"`
	// Vars are values belonging to this identity (its user id, a room it owns) usable as {name} in routes.
	Vars map[string]Text `yaml:"vars"`
}

// Login obtains a credential with one request.
type Login struct {
	Request Request `yaml:"request"`
	// Token says where the credential is in the response: "json:<dotted.path>", "header:<name>" or "cookie:<name>".
	Token string `yaml:"token"`
}

// Request describes an HTTP request in the configuration.
type Request struct {
	Method  string            `yaml:"method"`
	Path    Text              `yaml:"path"` // relative to the target's API URL
	URL     Text              `yaml:"url"`  // absolute; must be inside the target's scope
	Headers map[string]Secret `yaml:"headers"`
	Query   map[string]Text   `yaml:"query"`
	// JSON is sent as the body. Strings inside it may use ${ENV} references.
	JSON yaml.Node         `yaml:"json"`
	Form map[string]Secret `yaml:"form"`
}

// Attach says how an identity's credential is sent. The default is "Authorization: Bearer <credential>".
type Attach struct {
	Type   string `yaml:"type"` // "bearer" | "cookie" | "header"
	Name   string `yaml:"name"`
	Prefix string `yaml:"prefix"`
}

// Access is the access matrix: who may call what. Every route in the inventory must match a rule.
type Access struct {
	Roles []string     `yaml:"roles"`
	Rules []AccessRule `yaml:"rules"`
}

// AccessRule states which roles may call the routes matching Route.
type AccessRule struct {
	// Route is "<METHOD> <path pattern>", e.g. "GET /v1/me" or "* /v1/admin/**".
	Route string   `yaml:"route"`
	Allow []string `yaml:"allow"`
	// Owner names the path variable that identifies whose resource it is: other identities must be refused.
	Owner string `yaml:"owner"`
	// Untested, when set, explains why the rule is declared but not exercised against the running target.
	Untested string `yaml:"untested"`
	Note     string `yaml:"note"`
}

// Coverage selects the standards whose requirements must all have evidence.
type Coverage struct {
	Standards []string `yaml:"standards"`
	// Enforce makes a requirement without evidence block the gate.
	Enforce      bool   `yaml:"enforce"`
	Attestations string `yaml:"attestations"`
}

// Plugin is an external executable that speaks the provider protocol.
type Plugin struct {
	ID      string     `yaml:"id"`
	Command []string   `yaml:"command"`
	SHA256  string     `yaml:"sha256"`
	Stage   core.Stage `yaml:"stage"`
	Timeout Duration   `yaml:"timeout"`
}

// Report configures where the gate's verdict is published besides the job log.
type Report struct {
	Title     string      `yaml:"title"`
	PRComment bool        `yaml:"prComment"`
	Issue     IssueReport `yaml:"issue"`
}

// IssueReport keeps one tracking issue for findings that warn but do not block.
type IssueReport struct {
	Enabled bool     `yaml:"enabled"`
	Labels  []string `yaml:"labels"`
}

// Default is the configuration used when the repository has no secgate.yml: everything applicable runs with
// the standard policy.
func Default() *Config {
	c := &Config{Version: Version}
	c.applyDefaults()
	return c
}

func (c *Config) applyDefaults() {
	if c.Policy.Block == nil {
		c.Policy.Block = []core.Severity{core.SeverityCritical, core.SeverityHigh}
	}
	if c.Policy.Warn == nil {
		c.Policy.Warn = []core.Severity{core.SeverityMedium}
	}
	if c.Policy.Unfixed == "" {
		c.Policy.Unfixed = "block"
	}
	if c.Policy.Suppressions == "" {
		c.Policy.Suppressions = "deny"
	}
	if c.Policy.MaxIgnoreDays == 0 {
		c.Policy.MaxIgnoreDays = 180
	}
}

// Discover returns the configuration file of the repository at dir, if it has one.
func Discover(dir string) (string, bool) {
	for _, name := range FileNames {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p, true
		}
	}
	return "", false
}

// Load reads and validates a configuration file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.Path = path
	return c, nil
}

// Parse reads a configuration from YAML text, fills defaults and validates it.
func Parse(data []byte) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	// A second document in the file would be silently ignored by the decoder: refuse it.
	var extra yaml.Node
	if err := dec.Decode(&extra); err == nil {
		return nil, errors.New("설정 파일에 문서가 둘 이상 있어요 (--- 구분선). 하나만 쓸 수 있어요")
	}
	if c.Version == 0 {
		return nil, fmt.Errorf("version 이 없어요. 맨 위에 \"version: %d\" 을 적어 주세요", Version)
	}
	if c.Version != Version {
		return nil, fmt.Errorf("version %d 은 이 secgate 가 읽을 수 없어요 (지원: %d)", c.Version, Version)
	}
	c.applyDefaults()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// DecodeStrict decodes a YAML node into out, rejecting unknown keys. Providers use it for their own section.
func DecodeStrict(node *yaml.Node, out any) error {
	if node == nil || node.Kind == 0 {
		return nil
	}
	data, err := yaml.Marshal(node)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

// ProviderCommon are the settings every provider has.
type ProviderCommon struct {
	Enabled Toggle
	Timeout Duration
}

// ProviderSection splits a provider's section into the common settings and the rest, which the provider
// decodes itself. A provider that is not mentioned gets the defaults (enabled: auto).
func (c *Config) ProviderSection(id string) (ProviderCommon, *yaml.Node, error) {
	common := ProviderCommon{Enabled: ToggleAuto}
	node, ok := c.Providers[id]
	if !ok || node.Kind == 0 {
		return common, nil, nil
	}
	if node.Kind != yaml.MappingNode {
		return common, nil, fmt.Errorf("providers.%s (line %d): 키: 값 형태여야 해요", id, node.Line)
	}
	rest := &yaml.Node{Kind: yaml.MappingNode, Tag: node.Tag, Line: node.Line, Column: node.Column}
	for i := 0; i+1 < len(node.Content); i += 2 {
		key, value := node.Content[i], node.Content[i+1]
		switch key.Value {
		case "enabled":
			if err := value.Decode(&common.Enabled); err != nil {
				return common, nil, fmt.Errorf("providers.%s: %w", id, err)
			}
		case "timeout":
			if err := value.Decode(&common.Timeout); err != nil {
				return common, nil, fmt.Errorf("providers.%s: %w", id, err)
			}
		default:
			rest.Content = append(rest.Content, key, value)
		}
	}
	if len(rest.Content) == 0 {
		return common, nil, nil
	}
	return common, rest, nil
}

// ComponentOf names the component that owns a repository path, or "" when none does.
func (c *Config) ComponentOf(path string) string {
	for _, comp := range c.Components {
		for _, p := range comp.Paths {
			if matchPath(p, path) {
				return comp.Name
			}
		}
	}
	return ""
}

// Dir is the directory relative paths in the configuration are resolved against.
func (c *Config) Dir() string {
	if c.Path == "" {
		return "."
	}
	dir := filepath.Dir(c.Path)
	// .secgate/config.yml sits one level below the repository root.
	if filepath.Base(dir) == ".secgate" {
		return filepath.Dir(dir)
	}
	return dir
}
