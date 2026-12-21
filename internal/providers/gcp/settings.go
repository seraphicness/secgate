package gcp

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/seraphicness/secgate/internal/config"
)

// settings is the provider's section of the configuration (providers.gcp). See the package documentation.
type settings struct {
	Inventory       []inputSpec `yaml:"inventory"`
	Scope           scopeSpec   `yaml:"scope"`
	NotOwned        []string    `yaml:"not_owned"`
	PublicServices  []string    `yaml:"public_services"`
	PublicBuckets   []string    `yaml:"public_buckets"`
	ExpectNone      []string    `yaml:"expect_none"`
	MaxRotationDays int         `yaml:"max_rotation_days"`
	MaxKeyAgeDays   int         `yaml:"max_key_age_days"`
	Live            *liveSpec   `yaml:"live"`
}

type inputSpec struct {
	Path   config.Text `yaml:"path"`
	Format string      `yaml:"format"`
}

type scopeSpec struct {
	Projects      []string `yaml:"projects"`
	Folders       []string `yaml:"folders"`
	Organizations []string `yaml:"organizations"`
}

type liveSpec struct {
	Endpoint string        `yaml:"endpoint"`
	Token    config.Secret `yaml:"token"`
	PageSize int           `yaml:"page_size"`
	MaxPages int           `yaml:"max_pages"`
}

const (
	formatExport    = "export"
	formatIAMSearch = "iam-search"

	defaultRotationDays = 90
	defaultKeyAgeDays   = 90
	defaultEndpoint     = "https://cloudasset.googleapis.com"
	defaultPageSize     = 500
	defaultMaxPages     = 2000
)

var (
	scopeProject = regexp.MustCompile(`^projects/[0-9]{1,30}$`)
	scopeFolder  = regexp.MustCompile(`^folders/[0-9]{1,30}$`)
	scopeOrg     = regexp.MustCompile(`^organizations/[0-9]{1,30}$`)
	// ownedPattern is a full resource name, or one that ends in "/**" (everything below it).
	ownedPattern = regexp.MustCompile(`^//[a-z0-9.-]{1,100}\.googleapis\.com/[!-~]{1,1000}$`)
)

// validate checks the settings and fills defaults. Every mistake is reported, the first few at once.
func (s *settings) validate() error {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }

	if len(s.Inventory) == 0 && s.Live == nil {
		add("inventory 에 자산 목록 파일을 하나 이상 적거나 live 를 설정해 주세요")
	}
	if len(s.Inventory) > maxFiles {
		add("inventory 에 파일이 너무 많아요 (최대 %d개)", maxFiles)
	}
	for i, in := range s.Inventory {
		if !in.Path.IsSet() {
			add("inventory[%d].path 가 비어 있어요", i)
		}
		switch in.Format {
		case formatExport, formatIAMSearch:
		case "":
			add("inventory[%d].format 을 적어 주세요 (export 또는 iam-search)", i)
		default:
			add("inventory[%d].format %q 는 모르는 형식이에요 (export 또는 iam-search). search-all-resources 의 결과는 자원의 설정 값을 담고 있지 않아서 받지 않아요", i, shown(in.Format, 40))
		}
	}
	if len(s.Scope.Projects)+len(s.Scope.Folders)+len(s.Scope.Organizations) == 0 {
		add("scope 에 검사할 프로젝트(projects/<번호>)·폴더·조직을 하나 이상 적어 주세요")
	}
	check := func(list []string, re *regexp.Regexp, key, form string) {
		seen := map[string]bool{}
		for _, v := range list {
			if !re.MatchString(v) {
				add("scope.%s 의 %q 는 %q 모양이어야 해요 (프로젝트 ID 가 아니라 번호예요)", key, shown(v, 60), form)
			}
			if seen[v] {
				add("scope.%s 에 %q 가 두 번 있어요", key, shown(v, 60))
			}
			seen[v] = true
		}
	}
	check(s.Scope.Projects, scopeProject, "projects", "projects/<번호>")
	check(s.Scope.Folders, scopeFolder, "folders", "folders/<번호>")
	check(s.Scope.Organizations, scopeOrg, "organizations", "organizations/<번호>")
	for key, list := range map[string][]string{"not_owned": s.NotOwned, "public_services": s.PublicServices, "public_buckets": s.PublicBuckets} {
		for _, v := range list {
			body := strings.TrimSuffix(v, "/**")
			if !ownedPattern.MatchString(body) || strings.ContainsAny(body, "*?") {
				add("%s 의 %q 는 전체 자원 이름(//<서비스>.googleapis.com/…)이어야 하고, 끝에 \"/**\" 만 붙일 수 있어요", key, shown(v, 80))
			}
		}
	}
	for _, t := range s.ExpectNone {
		if !assetTypeRe.MatchString(t) {
			add("expect_none 의 %q 는 자산 유형(<서비스>.googleapis.com/<종류>)이어야 해요", shown(t, 80))
		} else if _, ok := neededTypes[t]; !ok {
			add("expect_none 의 %q 는 이 제공자가 검사하는 유형이 아니에요", shown(t, 80))
		}
	}
	switch {
	case s.MaxRotationDays == 0:
		s.MaxRotationDays = defaultRotationDays
	case s.MaxRotationDays < 1 || s.MaxRotationDays > 3650:
		add("max_rotation_days 는 1~3650 이어야 해요")
	}
	switch {
	case s.MaxKeyAgeDays == 0:
		s.MaxKeyAgeDays = defaultKeyAgeDays
	case s.MaxKeyAgeDays < 1 || s.MaxKeyAgeDays > 3650:
		add("max_key_age_days 는 1~3650 이어야 해요")
	}
	if l := s.Live; l != nil {
		if l.Endpoint == "" {
			l.Endpoint = defaultEndpoint
		}
		if err := checkEndpoint(l.Endpoint); err != nil {
			add("live.endpoint: %v", err)
		}
		if !l.Token.IsSet() {
			add("live.token 을 환경 변수로 적어 주세요 (예: ${GCP_ACCESS_TOKEN})")
		} else if !strings.Contains(string(l.Token), "${") {
			add("live.token 은 설정 파일에 값을 직접 적지 말고 환경 변수로 적어 주세요")
		}
		switch {
		case l.PageSize == 0:
			l.PageSize = defaultPageSize
		case l.PageSize < 1 || l.PageSize > 1000:
			add("live.page_size 는 1~1000 이어야 해요")
		}
		switch {
		case l.MaxPages == 0:
			l.MaxPages = defaultMaxPages
		case l.MaxPages < 1 || l.MaxPages > 100000:
			add("live.max_pages 는 1~100000 이어야 해요")
		}
	}
	if len(problems) > 0 {
		return errors.New("providers.gcp 설정에 문제가 있어요: " + strings.Join(problems, "; "))
	}
	return nil
}

// patternMatch reports whether a full resource name matches a configured name, or a "<name>/**" pattern: the
// name itself and everything below it.
func patternMatch(patterns []string, name string) (string, bool) {
	for _, p := range patterns {
		if prefix, ok := strings.CutSuffix(p, "/**"); ok {
			if name == prefix || strings.HasPrefix(name, prefix+"/") {
				return p, true
			}
			continue
		}
		if p == name {
			return p, true
		}
	}
	return "", false
}
