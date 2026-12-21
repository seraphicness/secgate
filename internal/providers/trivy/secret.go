package trivy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/textenc"
	"github.com/seraphicness/secgate/internal/trivyx"
)

// secretRules is the configuration secgate gives Trivy's secret scan.
//
// By default Trivy looks for credentials only where it expects them to matter in a container image. It passes
// over everything below a folder called "tests" or "vendor", every Markdown file, every path with "example" in
// it, lock files, and files with the extension of a picture or an archive whatever they hold — thirteen "allow"
// rules and twenty-three patterns in the pinned version. A credential in a repository is a leak in any of these
// places. This configuration switches all of them off; the canary plants a token at a path of every one and
// fails when one is passed over.
//
// One rule replaces what is switched off: the key pair AWS prints throughout its documentation, which Trivy's
// "examples" rule let through, is valid nowhere.
func secretRules() string {
	var b strings.Builder
	b.WriteString("# Written by secgate for this run.\ndisable-allow-rules:\n")
	for _, id := range builtinExemptions {
		b.WriteString("  - " + id + "\n")
	}
	b.WriteString("allow-rules:\n" +
		"  - id: " + ownExemption + "\n" +
		"    description: " + ownExemptionWhy + "\n" +
		"    regex: " + documentedKeys() + "\n" +
		"skip-patterns: []\n")
	return b.String()
}

// builtinExemptions are the "allow" rules built into the pinned Trivy, every one of them.
var builtinExemptions = []string{
	"dist-info", "tests", "examples", "vendor", "usr-dirs", "locale-dir", "markdown",
	"node.js", "golang", "python", "rubygems", "wordpress", "anaconda-log",
}

// ownExemption is the one "allow" rule secgate adds.
const (
	ownExemption    = "secgate-aws-documentation-keys"
	ownExemptionWhy = "The key pair AWS prints in its documentation. It is valid nowhere."
)

// documentedKeys is the regular expression of ownExemption. It is written in pieces: nothing in secgate's
// source is shaped like a credential.
func documentedKeys() string {
	return strings.Join([]string{"AKIA" + "IOSFODNN7" + "EXAMPLE", "wJalrXUtnFEMI" + "/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"}, "|")
}

// secretFile is the secret configuration of the pinned Trivy, key for key (Config, Rule, AllowRule and
// ExcludeBlock in pkg/fanal/secret). A regular expression is kept as the text it is written as, and a key that
// is not written stays unwritten: Trivy tells "no regular expression" from an empty one, which matches
// everything.
type secretFile struct {
	EnableBuiltinRules []string       `yaml:"enable-builtin-rules,omitempty"`
	DisableRules       []string       `yaml:"disable-rules,omitempty"`
	DisableAllowRules  []string       `yaml:"disable-allow-rules"`
	Rules              []secretRule   `yaml:"rules,omitempty"`
	AllowRules         []secretAllow  `yaml:"allow-rules"`
	ExcludeBlock       *secretExclude `yaml:"exclude-block,omitempty"`
	SkipPatterns       *[]string      `yaml:"skip-patterns"`
}

type secretRule struct {
	ID              string         `yaml:"id"`
	Category        string         `yaml:"category,omitempty"`
	Title           string         `yaml:"title,omitempty"`
	Severity        string         `yaml:"severity,omitempty"`
	Regex           *string        `yaml:"regex,omitempty"`
	Keywords        []string       `yaml:"keywords,omitempty"`
	Path            *string        `yaml:"path,omitempty"`
	AllowRules      []secretAllow  `yaml:"allow-rules,omitempty"`
	ExcludeBlock    *secretExclude `yaml:"exclude-block,omitempty"`
	SecretGroupName string         `yaml:"secret-group-name,omitempty"`
}

type secretAllow struct {
	ID          string  `yaml:"id"`
	Description string  `yaml:"description,omitempty"`
	Regex       *string `yaml:"regex,omitempty"`
	Path        *string `yaml:"path,omitempty"`
}

type secretExclude struct {
	Description string    `yaml:"description,omitempty"`
	Regexes     []*string `yaml:"regexes"`
}

// honoured says what a repository's secret configuration switches off, for the note about it.
type honoured struct {
	onlyRules, disabledRules, ownRules, allowRules, skipPatterns int
	excludeBlock                                                 bool
}

// honouredSecretRules is the configuration of a secret scan that honours the secret configuration of the
// repository (policy.suppressions: honor). What that file says is taken over as it stands: the rules it
// switches off or adds, what it lets through, the paths it skips. What it does not speak of stays as secgate
// sets it (secretRules): the exemptions built into Trivy do not come back because a repository has such a file
// — Trivy applies them whenever its configuration does not switch them off, so the file alone, put in the
// place of secgate's, would bring all thirteen back, and its skip patterns as well.
//
// The file is read strictly. A key the pinned Trivy does not know is an error here, while Trivy would pass it
// over: what the author meant by it would not be in effect, and secgate cannot say what was. A second document
// in the file is an error for the same reason.
func honouredSecretRules(data []byte) (string, honoured, error) {
	var repo secretFile
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	switch err := decoder.Decode(&repo); {
	case errors.Is(err, io.EOF):
		// An empty file says nothing.
	case err != nil:
		return "", honoured{}, fmt.Errorf("읽을 수 없는 내용이에요: %w", err)
	default:
		if err := decoder.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
			return "", honoured{}, errors.New("문서가 하나보다 많아요 (Trivy 는 첫 문서만 읽어요)")
		}
	}
	if err := repo.compiles(); err != nil {
		return "", honoured{}, err
	}

	merged := secretFile{
		EnableBuiltinRules: repo.EnableBuiltinRules,
		DisableRules:       repo.DisableRules,
		DisableAllowRules:  builtinExemptions,
		Rules:              repo.Rules,
		AllowRules:         []secretAllow{{ID: ownExemption, Description: ownExemptionWhy, Regex: ptr(documentedKeys())}},
		ExcludeBlock:       repo.ExcludeBlock,
		SkipPatterns:       &[]string{},
	}
	what := honoured{
		onlyRules: len(repo.EnableBuiltinRules), disabledRules: len(repo.DisableRules), ownRules: len(repo.Rules),
		excludeBlock: repo.ExcludeBlock != nil && len(repo.ExcludeBlock.Regexes) > 0,
	}
	// Trivy sets the default patterns for a key without a value, as for a key that is not there.
	if repo.SkipPatterns != nil {
		merged.SkipPatterns = repo.SkipPatterns
		what.skipPatterns = len(*repo.SkipPatterns)
	}
	for _, rule := range repo.AllowRules {
		// A rule of the file that the file itself switches off is off.
		if slices.Contains(repo.DisableAllowRules, rule.ID) {
			continue
		}
		// Trivy switches "allow" rules off by their name, its own and the file's alike. A rule of the file
		// that has the name of a built-in one must not go the way of that one.
		if slices.Contains(builtinExemptions, rule.ID) || rule.ID == ownExemption {
			rule.ID = "repository:" + rule.ID
		}
		merged.AllowRules = append(merged.AllowRules, rule)
		what.allowRules++
	}
	out, err := yaml.Marshal(merged)
	if err != nil {
		return "", honoured{}, err
	}
	return "# Written by secgate for this run, from its own rules and those of the repository.\n" + string(out), what, nil
}

func ptr[T any](v T) *T { return &v }

// honouredSecretNote is the note about a secret configuration of the repository that was honoured.
const honouredSecretNote = "저장소의 %s 를 인정했어요 (policy.suppressions: honor): %s. 거기서 끈 규칙과 건너뛰게 한 경로는 검사되지 않아요. " +
	"그 파일이 정하지 않은 것은 그대로라서, Trivy 가 스스로 건너뛰는 곳(Markdown 문서, tests·vendor 폴더, 이름에 example 이 든 경로 등)은 계속 검사해요."

// String says what the file switches off, for the note.
func (h honoured) String() string {
	var parts []string
	add := func(n int, format string) {
		if n > 0 {
			parts = append(parts, fmt.Sprintf(format, n))
		}
	}
	add(h.onlyRules, "기본 규칙 가운데 %d개만 켬")
	add(h.disabledRules, "끈 규칙 %d개")
	add(h.ownRules, "더한 규칙 %d개")
	add(h.allowRules, "통과시키는 규칙 %d개")
	add(h.skipPatterns, "건너뛰는 경로 패턴 %d개")
	if h.excludeBlock {
		parts = append(parts, "검사에서 빼는 구간 지정")
	}
	if len(parts) == 0 {
		return "정한 것이 없어요"
	}
	return strings.Join(parts, ", ")
}

// compiles checks every regular expression of the file the way Trivy would when it loads it (Go's regexp), so
// that a broken one is named here and not in a log line of Trivy that is not passed on.
func (f *secretFile) compiles() error {
	check := func(where string, expressions ...*string) error {
		for _, expression := range expressions {
			if expression == nil {
				continue
			}
			if _, err := regexp.Compile(*expression); err != nil {
				return fmt.Errorf("%s 의 정규식을 읽을 수 없어요", where)
			}
		}
		return nil
	}
	block := func(where string, b *secretExclude) error {
		if b == nil {
			return nil
		}
		for _, expression := range b.Regexes {
			if expression == nil {
				return fmt.Errorf("%s 에 빈 항목이 있어요", where)
			}
		}
		return check(where, b.Regexes...)
	}
	allow := func(where string, rules []secretAllow) error {
		for i, rule := range rules {
			if err := check(fmt.Sprintf("%s %d번째 항목", where, i+1), rule.Regex, rule.Path); err != nil {
				return err
			}
		}
		return nil
	}
	if err := allow("allow-rules", f.AllowRules); err != nil {
		return err
	}
	if err := block("exclude-block", f.ExcludeBlock); err != nil {
		return err
	}
	for i, rule := range f.Rules {
		where := fmt.Sprintf("rules %d번째 항목", i+1)
		if err := check(where, rule.Regex, rule.Path); err != nil {
			return err
		}
		if err := allow(where+"의 allow-rules", rule.AllowRules); err != nil {
			return err
		}
		if err := block(where+"의 exclude-block", rule.ExcludeBlock); err != nil {
			return err
		}
	}
	return nil
}

// repositorySecretConfig is the file Trivy would take its secret rules from if it ran in the tree.
const repositorySecretConfig = "trivy-secret.yaml"

const (
	// maxWideFile bounds a file that is converted to UTF-8 for the secret scan, and maxWideTotal all of them.
	maxWideFile  = 64 << 20
	maxWideTotal = 512 << 20
)

// writeSecretConfig stores a configuration under a name nobody can know beforehand. Trivy does not examine a
// file whose path ends the way the path of its configuration does, so that it does not report its own rules; a
// file of the tree with the right name at the right place would be passed over. No file of the tree can have a
// name that is made up now.
func (s *scan) writeSecretConfig(content string) (string, error) {
	var random [12]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	file := filepath.Join(s.env.WorkDir, "secret-rules-"+hex.EncodeToString(random[:])+".yaml")
	return file, os.WriteFile(file, []byte(content), 0o600)
}

// secrets looks for credentials in the files as they are now.
func (s *scan) secrets(ctx context.Context) error {
	own, err := s.writeSecretConfig(secretRules())
	if err != nil {
		return err
	}
	cache := filepath.Join(s.env.WorkDir, "secret-cache")
	if err := s.secretCanary(ctx, own, cache); err != nil {
		return err
	}
	config := own
	if s.honor && s.env.Exists(repositorySecretConfig) {
		data, err := s.env.ReadFile(repositorySecretConfig)
		if err != nil {
			return fmt.Errorf("저장소의 %s 를 읽지 못했어요: %w", repositorySecretConfig, err)
		}
		rules, what, err := honouredSecretRules(data)
		if err != nil {
			return fmt.Errorf("저장소의 %s 를 인정할 수 없어요 (policy.suppressions: honor): %w", repositorySecretConfig, err)
		}
		if config, err = s.writeSecretConfig(rules); err != nil {
			return err
		}
		s.res.Stats["secretConfig"] = repositorySecretConfig
		s.res.Note(honouredSecretNote, repositorySecretConfig, what)
	}
	base := trivyRun{
		name: "secret", scanner: scannerSecret, cache: cache,
		flags: []string{"--secret-config", config}, secretConfig: config,
	}

	inPlace := base
	inPlace.skip = s.inv.skippable()
	scans, err := s.scanTree(ctx, inPlace, s.env.Root, false)
	if err != nil {
		return err
	}
	found, err := s.addSecrets(scans)
	if err != nil {
		return err
	}

	// Text stored as UTF-16 or UTF-32 is binary data to Trivy, or text in which nothing matches. It is examined
	// in a UTF-8 copy, with the same rules.
	copies, converted, err := s.convertWide(ctx)
	if err != nil {
		return err
	}
	if converted > 0 {
		wide := base
		wide.name = "secret-wide"
		scans, err := s.scanTree(ctx, wide, copies, true)
		if err != nil {
			return err
		}
		more, err := s.addSecrets(scans)
		if err != nil {
			return err
		}
		found += more
		s.res.Stats["wideTextFiles"] = converted
		s.res.Note("UTF-16·UTF-32 로 저장된 텍스트 파일 %d개는 Trivy 가 그대로는 읽지 못해서, UTF-8 로 바꾼 사본으로 검사했어요.", converted)
	}
	s.res.Stats["secrets"] = found
	if s.inv.binary > 0 {
		s.res.Stats["binaryFiles"] = s.inv.binary
		s.res.Note("바이너리로 보이는 파일 %d개(앞 300바이트 안에 제어 문자가 있는 파일)는 Trivy 의 비밀 값 검사가 읽지 않았어요.", s.inv.binary)
	}
	return nil
}

// addSecrets turns what the secret scan reported into findings, and returns how many.
//
// Of a credential, only where it is and which rule recognised it is taken over. Trivy also reports the line it
// stands on, with the credential masked — and whatever else is on that line not masked.
func (s *scan) addSecrets(scans []scanned) (int, error) {
	found := 0
	for _, sc := range scans {
		for _, result := range sc.out.report.Results {
			if len(result.Secrets) == 0 {
				continue
			}
			rel, ok := treePath(sc.run.sub, result.Target)
			if !ok {
				return found, errors.New("Trivy 가 검사한 폴더 밖의 경로에서 비밀 값을 보고했어요. 어느 파일인지 알 수 없어 결과를 쓸 수 없어요")
			}
			// The exclude list of the configuration does not apply: a credential is a leak in any folder.
			if s.env.Foreign(rel) {
				s.dropped += len(result.Secrets)
				continue
			}
			ordinal := make(map[string]int)
			for _, secret := range result.Secrets {
				ordinal[secret.RuleID]++
				title := "파일에 비밀 값이 있어요 (" + secret.RuleID + ")"
				s.res.Add(core.Finding{
					Check:       checks.SecretFiles.ID,
					ID:          secret.RuleID,
					Kind:        core.KindSecret,
					Severity:    trivyx.Severity(secret.Severity, core.SeverityHigh),
					Title:       title,
					Description: secret.Title,
					Location:    core.Location{Path: rel, Line: secret.StartLine, EndLine: secret.EndLine},
					Remediation: "이 값을 지금 폐기하고 새로 발급하세요. 파일에서 지우기만 하면 Git 기록과 이미 내려받은 사본에 남아 있어서, 폐기만이 안전해요. 그다음 Secret Manager 같은 비밀 저장소로 옮기세요.",
					CWE:         []string{"CWE-798"},
					Confidence:  "high",
					// Which of the credentials of this kind in the file it is. A line number would change
					// with every edit above it.
					Anchor: fmt.Sprintf("%s#%d", secret.RuleID, ordinal[secret.RuleID]),
				})
				found++
			}
		}
	}
	return found, nil
}

// convertWide writes UTF-8 copies of the files stored in a wide encoding, each at its own path below one
// folder, and returns that folder and how many copies it holds.
func (s *scan) convertWide(ctx context.Context) (root string, converted int, err error) {
	root = filepath.Join(s.env.WorkDir, "text", "r")
	total := int64(0)
	for _, file := range s.inv.wide {
		if err := ctx.Err(); err != nil {
			return root, converted, err
		}
		if file.size > maxWideFile || total+file.size > maxWideTotal {
			s.addGap(secretUnreadGap(file.path, fmt.Sprintf("이 파일은 %s 로 저장된 텍스트라서 Trivy 가 그대로는 읽지 못해요. UTF-8 로 바꿔서 검사하는데, 파일이 너무 크거나(한 파일 %d MiB) 이런 파일이 너무 많아서(모두 합쳐 %d MiB) 바꾸지 못했어요.", file.enc, maxWideFile>>20, maxWideTotal>>20)))
			continue
		}
		total += file.size
		ok, err := s.convertOne(root, file)
		if err != nil {
			return root, converted, err
		}
		if ok {
			converted++
		}
	}
	return root, converted, nil
}

// convertOne writes the UTF-8 copy of one file. ok is false when there is nothing to scan in it: the file
// could not be read (reported as a gap), or the copy is still binary data to Trivy (counted as such).
func (s *scan) convertOne(root string, file wideFile) (ok bool, err error) {
	src, err := s.env.Open(file.path)
	if err != nil {
		s.addGap(unreadableGap(file.path))
		return false, nil
	}
	defer src.Close()
	dest := filepath.Join(root, filepath.FromSlash(file.path))
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return false, err
	}
	out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false, err
	}
	// One byte more than the limit: a file that grew since it was measured must not be cut off unnoticed.
	limited := &io.LimitedReader{R: src, N: maxWideFile + 1}
	_, convertErr := textenc.Transcode(out, limited, file.enc)
	if err := out.Close(); err != nil && convertErr == nil {
		convertErr = err
	}
	if convertErr == nil && limited.N <= 0 {
		convertErr = errors.New("검사하는 동안 파일이 커졌어요")
	}
	if convertErr != nil {
		os.Remove(dest)
		// Writing the copy failing is secgate's own trouble; reading the original failing is a gap of the scan.
		// The two cannot be told apart here, and neither may pass as "examined".
		return false, fmt.Errorf("%s 를 UTF-8 로 바꾸지 못했어요: %w", file.path, convertErr)
	}
	head := make([]byte, binaryHead)
	copied, err := os.Open(dest)
	if err != nil {
		return false, err
	}
	n, _ := io.ReadFull(copied, head)
	copied.Close()
	if looksBinary(head[:n]) {
		os.Remove(dest)
		s.inv.binary++
		return false, nil
	}
	return true, nil
}
