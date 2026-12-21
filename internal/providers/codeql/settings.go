package codeql

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/seraphicness/secgate/internal/config"
)

// The licence declarations the settings accept. secgate cannot check any of them: they are the word of whoever
// writes the configuration, and the result repeats which one was in force.
const (
	// licenseAdvancedSecurity: the use is covered by a paid GitHub Advanced Security (Code Security) licence.
	// The Terms then lift the restrictions on automated analysis and on code that is not open source.
	licenseAdvancedSecurity = "advanced-security"
	// licenseOpenSourceGitHub: the examined code is released under an OSI-approved licence and hosted and
	// maintained on GitHub.com — the one case in which the Terms allow databases for automated analysis, CI or
	// CD without a paid licence.
	licenseOpenSourceGitHub = "open-source-github"
	// licenseOpenSource: the examined code is released under an OSI-approved licence, but is not hosted on
	// GitHub.com. Analysis is allowed; automated analysis (CI) is not.
	licenseOpenSource = "open-source"
	// licenseResearch: academic research, or a demonstration of CodeQL. Not in CI.
	licenseResearch = "research"
)

var licenses = []string{licenseAdvancedSecurity, licenseOpenSourceGitHub, licenseOpenSource, licenseResearch}

// The query suites a configuration may choose, by the name the bundle gives them after "<language>-".
var suites = []string{"security-extended", "code-scanning", "security-and-quality", "security-experimental"}

// defaultSuite is the suite run when none is chosen: every security query of high and of medium precision.
const defaultSuite = "security-extended"

// safeHosts are the host programs an extractor may be given in build mode "none" without more ado: each one
// only parses the files (the TypeScript compiler on node, the Python extractor on python). Any other program
// needs a build mode other than "none" to be configured as well, because it can run the tree's own code.
var safeHosts = []string{"node", "python", "py"}

var hostName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// Defaults of the bounds. Each can be set in the configuration.
const (
	defaultThreads           = 2
	defaultRAM               = 4096
	defaultMaxSourceBytes    = 1 << 30
	defaultMaxSourceFiles    = 200_000
	defaultMaxDatabaseBytes  = 8 << 30
	defaultLanguageTimeout   = 30 * time.Minute
	defaultMaxResults        = 20_000
	maxSettingsListLength    = 64
	minRAM, maxRAM           = 1024, 1 << 20
	minThreads, maxThreads   = 1, 256
	maxConfigurableBytes     = 1 << 40
	maxConfigurableFileCount = 10_000_000
)

// settings are the keys under providers.codeql besides the common ones. Anything else written there is an
// error. See the package documentation for each.
type settings struct {
	License         string            `yaml:"license"`
	Languages       []string          `yaml:"languages"`
	SkipLanguages   []string          `yaml:"skipLanguages"`
	BuildModes      map[string]string `yaml:"buildModes"`
	HostPrograms    []string          `yaml:"hostPrograms"`
	Suite           string            `yaml:"suite"`
	Threads         int               `yaml:"threads"`
	RAM             int               `yaml:"ram"`
	LanguageTimeout config.Duration   `yaml:"languageTimeout"`
	MaxSourceBytes  int64             `yaml:"maxSourceBytes"`
	MaxSourceFiles  int               `yaml:"maxSourceFiles"`
	MaxDatabaseByte int64             `yaml:"maxDatabaseBytes"`
	MaxResults      int               `yaml:"maxResults"`
	// TreeConfig, when true, lets the CodeQL configuration the tree keeps take effect: query and model packs,
	// "extensions" folders and CodeQL configuration files are then copied into what CodeQL reads, and the
	// database's own extension packs are applied. Off by default (principle 4).
	TreeConfig bool `yaml:"treeConfig"`
}

// normalize checks the settings and fills the defaults. ci says whether the run is automated.
func (s *settings) normalize(ci bool) error {
	switch {
	case s.License == "":
		return errNoLicense
	case !slices.Contains(licenses, s.License):
		return fmt.Errorf("providers.codeql.license 는 %s 가운데 하나여야 해요 (지금 값: %q)", strings.Join(licenses, ", "), s.License)
	case ci && (s.License == licenseOpenSource || s.License == licenseResearch):
		return fmt.Errorf("providers.codeql.license 가 %q 이면 CodeQL 이용 약관상 자동 분석(CI)에 쓸 수 없어요. GitHub.com 에 있는 오픈 소스 코드라면 %q, 유료 라이선스가 있으면 %q 로 적어 주세요", s.License, licenseOpenSourceGitHub, licenseAdvancedSecurity)
	}
	for _, list := range []struct {
		key    string
		values []string
	}{{"languages", s.Languages}, {"skipLanguages", s.SkipLanguages}} {
		if len(list.values) > maxSettingsListLength {
			return fmt.Errorf("providers.codeql.%s 에 값이 너무 많아요 (%d개)", list.key, len(list.values))
		}
		seen := map[string]bool{}
		for _, name := range list.values {
			if seen[name] {
				return fmt.Errorf("providers.codeql.%s 에 %q 가 두 번 있어요", list.key, name)
			}
			seen[name] = true
			if list.key == "languages" {
				if _, ok := lookup(name); !ok {
					return fmt.Errorf("providers.codeql.languages: %q 는 CodeQL 이 분석하는 언어가 아니에요 (쓸 수 있는 이름: %s)", name, strings.Join(names(languages), ", "))
				}
			} else if _, ok := lookupAny(name); !ok {
				return fmt.Errorf("providers.codeql.skipLanguages: %q 는 모르는 언어 이름이에요 (쓸 수 있는 이름: %s)", name, strings.Join(append(names(languages), names(unsupported)...), ", "))
			}
		}
	}
	for _, name := range s.Languages {
		if slices.Contains(s.SkipLanguages, name) {
			return fmt.Errorf("providers.codeql: %q 가 languages 와 skipLanguages 에 함께 있어요", name)
		}
	}
	building := false
	modes := make([]string, 0, len(s.BuildModes))
	for name := range s.BuildModes {
		modes = append(modes, name)
	}
	sort.Strings(modes)
	for _, name := range modes {
		mode := s.BuildModes[name]
		l, ok := lookup(name)
		if !ok {
			return fmt.Errorf("providers.codeql.buildModes: %q 는 CodeQL 이 분석하는 언어가 아니에요", name)
		}
		switch mode {
		case "none":
			if !l.Buildless {
				return fmt.Errorf("providers.codeql.buildModes.%s: 이 언어는 빌드 없이(none) 분석할 수 없어요. autobuild 만 쓸 수 있어요", name)
			}
		case "autobuild":
			building = true
		default:
			return fmt.Errorf("providers.codeql.buildModes.%s 는 none 또는 autobuild 여야 해요 (지금 값: %q). manual 은 지원하지 않아요", name, mode)
		}
	}
	if len(s.HostPrograms) > maxSettingsListLength {
		return fmt.Errorf("providers.codeql.hostPrograms 에 값이 너무 많아요 (%d개)", len(s.HostPrograms))
	}
	seen := map[string]bool{}
	for _, p := range s.HostPrograms {
		switch {
		case !hostName.MatchString(p) || strings.Contains(p, ".."):
			return fmt.Errorf("providers.codeql.hostPrograms: %q 는 프로그램 이름이 아니에요 (경로 없이 이름만 적어 주세요)", p)
		case seen[p]:
			return fmt.Errorf("providers.codeql.hostPrograms 에 %q 가 두 번 있어요", p)
		case !slices.Contains(safeHosts, p) && !building:
			return fmt.Errorf("providers.codeql.hostPrograms: %q 는 검사하는 코드의 빌드를 실행할 수 있는 프로그램이라, buildModes 에 autobuild 를 적은 경우에만 쓸 수 있어요 (그 밖에 쓸 수 있는 것: %s)", p, strings.Join(safeHosts, ", "))
		}
		seen[p] = true
	}
	if s.Suite == "" {
		s.Suite = defaultSuite
	} else if !slices.Contains(suites, s.Suite) {
		return fmt.Errorf("providers.codeql.suite 는 %s 가운데 하나여야 해요 (지금 값: %q)", strings.Join(suites, ", "), s.Suite)
	}
	var err error
	if s.Threads, err = bounded("threads", s.Threads, defaultThreads, minThreads, maxThreads); err != nil {
		return err
	}
	if s.RAM, err = bounded("ram", s.RAM, defaultRAM, minRAM, maxRAM); err != nil {
		return err
	}
	if s.MaxSourceFiles, err = bounded("maxSourceFiles", s.MaxSourceFiles, defaultMaxSourceFiles, 1, maxConfigurableFileCount); err != nil {
		return err
	}
	if s.MaxResults, err = bounded("maxResults", s.MaxResults, defaultMaxResults, 1, 1_000_000); err != nil {
		return err
	}
	if s.MaxSourceBytes, err = bounded("maxSourceBytes", s.MaxSourceBytes, defaultMaxSourceBytes, 1, maxConfigurableBytes); err != nil {
		return err
	}
	if s.MaxDatabaseByte, err = bounded("maxDatabaseBytes", s.MaxDatabaseByte, defaultMaxDatabaseBytes, 1<<20, maxConfigurableBytes); err != nil {
		return err
	}
	switch t := s.LanguageTimeout.Std(); {
	case t == 0:
		s.LanguageTimeout = config.Duration(defaultLanguageTimeout)
	case t < time.Minute || t > 24*time.Hour:
		return fmt.Errorf("providers.codeql.languageTimeout 는 1분에서 24시간 사이여야 해요 (지금 값: %s)", t)
	}
	return nil
}

// buildMode returns the build mode for a language: what the configuration says, otherwise "none" where the
// extractor supports it, otherwise "" (the language cannot be examined without running a build, which needs
// an explicit setting).
func (s *settings) buildMode(l language) string {
	if mode, ok := s.BuildModes[l.Name]; ok {
		return mode
	}
	if l.Buildless {
		return "none"
	}
	return ""
}

func bounded[T int | int64](key string, v, def, lo, hi T) (T, error) {
	if v == 0 {
		return def, nil
	}
	if v < lo || v > hi {
		return 0, fmt.Errorf("providers.codeql.%s 는 %d 에서 %d 사이여야 해요 (지금 값: %d)", key, lo, hi, v)
	}
	return v, nil
}

func names(list []language) []string {
	out := make([]string, len(list))
	for i, l := range list {
		out[i] = l.Name
	}
	return out
}
