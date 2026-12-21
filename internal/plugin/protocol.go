package plugin

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
)

// Message types. The host sends request, file … file, end; the plugin answers hello, then finding and gap
// messages in any order, then done — or error at any point after hello.
const (
	typeRequest = "request"
	typeFile    = "file"
	typeEnd     = "end"
	typeHello   = "hello"
	typeFinding = "finding"
	typeGap     = "gap"
	typeDone    = "done"
	typeError   = "error"
)

// Bounds on what a plugin may say. A message over a bound is not clipped: the whole answer is refused, because
// a plugin that writes more than the protocol allows is not behaving as tested.
const (
	maxTitleRunes       = 300
	maxDescriptionRunes = 2000
	maxRemediationRunes = 1200
	maxEvidenceRunes    = 800
	maxReasonRunes      = 500
	maxCWE              = 12
	// maxOutputFrame bounds one message of the plugin. The largest legal finding is well below it.
	maxOutputFrame = 64 << 10
)

var (
	findingID     = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,63}$`)
	gapID         = regexp.MustCompile(`^gap\.[a-z0-9][a-z0-9.-]{0,59}$`)
	pluginVersion = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$`)
	cweID         = regexp.MustCompile(`^CWE-[1-9][0-9]{0,5}$`)
)

// Host → plugin.

type requestMsg struct {
	Type        string   `json:"type"`
	Protocol    int      `json:"protocol"`
	Plugin      string   `json:"plugin"`
	Checks      []string `json:"checks"`
	Files       int      `json:"files"`
	MaxFindings int      `json:"maxFindings"`
}

type fileMsg struct {
	Type    string `json:"type"`
	Path    string `json:"path"`
	Size    int    `json:"size"`
	Content string `json:"content"` // standard base64 with padding
}

type endMsg struct {
	Type string `json:"type"`
}

// Plugin → host. Pointers mark fields that must be present even when their value is zero.

type helloMsg struct {
	Type     string `json:"type"`
	Protocol int    `json:"protocol"`
	Plugin   string `json:"plugin"`
	Version  string `json:"version"`
}

type findingMsg struct {
	Type        string   `json:"type"`
	Check       string   `json:"check"`
	ID          string   `json:"id"`
	Severity    string   `json:"severity"`
	Title       string   `json:"title"`
	Path        string   `json:"path"`
	Offset      *int64   `json:"offset"`
	Length      *int64   `json:"length"`
	Description string   `json:"description"`
	Remediation string   `json:"remediation"`
	Evidence    string   `json:"evidence"`
	Confidence  string   `json:"confidence"`
	CWE         []string `json:"cwe"`
}

type gapMsg struct {
	Type   string `json:"type"`
	Check  string `json:"check"`
	ID     string `json:"id"`
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

type doneMsg struct {
	Type  string `json:"type"`
	Files *int   `json:"files"`
}

type errorMsg struct {
	Type    string `json:"type"`
	Message string `json:"message"`
}

// typeOnly reads the type of a message before the message is read in full.
type typeOnly struct {
	Type string `json:"type"`
}

// batchFile is one file of the tree sent to the plugin.
type batchFile struct {
	Path    string
	Content []byte
}

// encodeRequest builds what the host writes to the plugin's standard input for one batch.
func encodeRequest(name string, checks []string, files []batchFile, maxFindings int) ([]byte, error) {
	var buf bytes.Buffer
	put := func(v any) error {
		data, err := json.Marshal(v)
		if err != nil {
			return err
		}
		appendFrame(&buf, data)
		return nil
	}
	if err := put(requestMsg{Type: typeRequest, Protocol: ProtocolVersion, Plugin: name, Checks: checks, Files: len(files), MaxFindings: maxFindings}); err != nil {
		return nil, err
	}
	for _, f := range files {
		if err := put(fileMsg{Type: typeFile, Path: f.Path, Size: len(f.Content), Content: base64.StdEncoding.EncodeToString(f.Content)}); err != nil {
			return nil, err
		}
	}
	if err := put(endMsg{Type: typeEnd}); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// answer is what the host accepted from one run of a plugin.
type answer struct {
	Version  string
	Findings []core.Finding
}

// expectation is what the host knows when it reads an answer: whom it ran, which checks it may report, which
// files it sent, and how much it accepts.
type expectation struct {
	plugin      string
	checks      []engine.CheckSpec
	files       []batchFile
	maxFindings int
}

// parseAnswer reads and validates a plugin's whole output. Nothing a plugin writes is taken on trust: every
// message is read strictly, every finding is checked field by field, every location must point into a file
// that was sent, and the answer must end with done naming every file. Any departure is an error and no
// finding of the answer is kept, because an answer that breaks the protocol cannot be told apart from one that
// lost findings.
func parseAnswer(out []byte, exp expectation) (*answer, error) {
	frames, err := splitFrames(out, maxOutputFrame, exp.maxFindings+3)
	if err != nil {
		return nil, err
	}
	if len(frames) == 0 {
		return nil, errors.New("플러그인이 아무것도 출력하지 않았어요")
	}
	var hello helloMsg
	if err := decodeTyped(frames[0], typeHello, &hello); err != nil {
		return nil, fmt.Errorf("첫 메시지가 올바른 hello 가 아니에요: %w", err)
	}
	if hello.Protocol != ProtocolVersion {
		return nil, fmt.Errorf("플러그인의 규약 버전 %d 는 이 secgate 의 버전 %d 와 달라요", hello.Protocol, ProtocolVersion)
	}
	if hello.Plugin != exp.plugin {
		return nil, fmt.Errorf("플러그인이 자기 이름을 %q 라고 밝혔는데 설정의 이름은 %q 예요", clipRunes(safeLine(hello.Plugin), 64), exp.plugin)
	}
	if !pluginVersion.MatchString(hello.Version) {
		return nil, errors.New("플러그인 버전 표기가 올바르지 않아요")
	}
	ans := &answer{Version: hello.Version}
	files := make(map[string][]byte, len(exp.files))
	for _, f := range exp.files {
		files[f.Path] = f.Content
	}
	checks := make(map[string]engine.CheckSpec, len(exp.checks))
	for _, c := range exp.checks {
		checks[c.ID] = c
	}
	done := false
	for i, frame := range frames[1:] {
		if done {
			return nil, errors.New("done 뒤에 다른 메시지가 있어요")
		}
		var head typeOnly
		if err := json.Unmarshal(frame, &head); err != nil {
			return nil, fmt.Errorf("%d번째 메시지를 읽지 못했어요: %w", i+2, err)
		}
		switch head.Type {
		case typeFinding:
			var m findingMsg
			if err := decodeTyped(frame, typeFinding, &m); err != nil {
				return nil, err
			}
			f, err := m.finding(checks, files)
			if err != nil {
				return nil, err
			}
			ans.Findings = append(ans.Findings, f)
		case typeGap:
			var m gapMsg
			if err := decodeTyped(frame, typeGap, &m); err != nil {
				return nil, err
			}
			f, err := m.finding(exp.plugin, checks, files)
			if err != nil {
				return nil, err
			}
			ans.Findings = append(ans.Findings, f)
		case typeDone:
			var m doneMsg
			if err := decodeTyped(frame, typeDone, &m); err != nil {
				return nil, err
			}
			if m.Files == nil || *m.Files != len(exp.files) {
				return nil, fmt.Errorf("파일 %d개를 보냈는데 플러그인이 끝까지 본 파일 수가 맞지 않아요", len(exp.files))
			}
			done = true
		case typeError:
			var m errorMsg
			if err := decodeTyped(frame, typeError, &m); err != nil {
				return nil, err
			}
			return nil, fmt.Errorf("플러그인이 오류를 알렸어요: %s", clipRunes(safeLine(m.Message), maxReasonRunes))
		default:
			return nil, fmt.Errorf("%d번째 메시지의 종류를 모르겠어요", i+2)
		}
		if len(ans.Findings) > exp.maxFindings {
			return nil, fmt.Errorf("플러그인이 보고한 문제가 한도 %d개를 넘어요", exp.maxFindings)
		}
	}
	if !done {
		return nil, errors.New("플러그인이 done 으로 끝맺지 않았어요 (검사가 끝까지 됐는지 알 수 없어요)")
	}
	return ans, nil
}

// decodeTyped reads a message strictly and checks that it is of the expected type.
func decodeTyped(frame []byte, want string, out any) error {
	if err := decodeStrict(frame, out); err != nil {
		return fmt.Errorf("%s 메시지: %w", want, err)
	}
	var head typeOnly
	_ = json.Unmarshal(frame, &head) // cannot fail: decodeStrict just read the same bytes
	if head.Type != want {
		return fmt.Errorf("%s 메시지가 와야 할 자리에 다른 메시지가 있어요", want)
	}
	return nil
}

// finding turns a finding message into a finding, refusing anything outside the protocol. The plugin chooses
// the rule id, the severity and its own text. It cannot choose the kind (that of the check), the provider, the
// fingerprint, the anchor (the host computes it from the bytes the location points at), the controls or
// anything that would steer the gate.
func (m findingMsg) finding(checks map[string]engine.CheckSpec, files map[string][]byte) (core.Finding, error) {
	spec, ok := checks[m.Check]
	if !ok {
		return core.Finding{}, errors.New("플러그인이 이 실행에 없는 검사의 문제를 보고했어요")
	}
	if !findingID.MatchString(m.ID) || strings.HasPrefix(m.ID, "gap.") {
		return core.Finding{}, errors.New("플러그인이 보고한 문제의 id 가 올바르지 않아요")
	}
	sev := core.Severity(m.Severity)
	if !sev.Valid() {
		return core.Finding{}, fmt.Errorf("문제 %s: 심각도가 올바르지 않아요", m.ID)
	}
	content, ok := files[m.Path]
	if !ok {
		return core.Finding{}, fmt.Errorf("문제 %s: 보내지 않은 파일을 가리켜요", m.ID)
	}
	if m.Offset == nil || m.Length == nil || *m.Offset < 0 || *m.Length < 1 || *m.Offset > int64(len(content)) || *m.Length > int64(len(content))-*m.Offset {
		return core.Finding{}, fmt.Errorf("문제 %s: 위치(offset, length)가 파일 밖이에요", m.ID)
	}
	switch m.Confidence {
	case "high", "medium", "low":
	default:
		return core.Finding{}, fmt.Errorf("문제 %s: 확신도(confidence)가 올바르지 않아요", m.ID)
	}
	for _, field := range []struct {
		value     string
		max       int
		multiline bool
		required  bool
	}{
		{m.Title, maxTitleRunes, false, true},
		{m.Description, maxDescriptionRunes, true, false},
		{m.Remediation, maxRemediationRunes, true, false},
		{m.Evidence, maxEvidenceRunes, false, false},
	} {
		if err := checkText(field.value, field.max, field.multiline, field.required); err != nil {
			return core.Finding{}, fmt.Errorf("문제 %s: %w", m.ID, err)
		}
	}
	if len(m.CWE) > maxCWE {
		return core.Finding{}, fmt.Errorf("문제 %s: CWE 가 너무 많아요", m.ID)
	}
	for _, c := range m.CWE {
		if !cweID.MatchString(c) {
			return core.Finding{}, fmt.Errorf("문제 %s: CWE 표기가 올바르지 않아요", m.ID)
		}
	}
	off, n := *m.Offset, *m.Length
	sum := sha256.Sum256(content[off : off+n])
	return core.Finding{
		Check:       spec.ID,
		ID:          m.ID,
		Kind:        spec.Kind,
		Severity:    sev,
		Title:       m.Title,
		Location:    core.Location{Path: m.Path, Resource: fmt.Sprintf("offset 0x%x, %d바이트", off, n)},
		Description: m.Description,
		Remediation: m.Remediation,
		Evidence:    m.Evidence,
		CWE:         m.CWE,
		Confidence:  m.Confidence,
		Anchor:      hex.EncodeToString(sum[:8]),
	}, nil
}

// finding turns a gap message into a gap finding. The title is the host's; the plugin's reason is the
// description.
func (m gapMsg) finding(plugin string, checks map[string]engine.CheckSpec, files map[string][]byte) (core.Finding, error) {
	spec, ok := checks[m.Check]
	if !ok {
		return core.Finding{}, errors.New("플러그인이 이 실행에 없는 검사의 빈틈을 보고했어요")
	}
	if !gapID.MatchString(m.ID) {
		return core.Finding{}, errors.New("플러그인이 보고한 빈틈의 id 가 올바르지 않아요")
	}
	if m.Path != "" {
		if _, ok := files[m.Path]; !ok {
			return core.Finding{}, fmt.Errorf("빈틈 %s: 보내지 않은 파일을 가리켜요", m.ID)
		}
	}
	if err := checkText(m.Reason, maxReasonRunes, false, true); err != nil {
		return core.Finding{}, fmt.Errorf("빈틈 %s: %w", m.ID, err)
	}
	return core.Finding{
		Check:       spec.ID,
		ID:          m.ID,
		Kind:        core.KindGap,
		Severity:    core.SeverityHigh,
		Title:       "플러그인 " + plugin + " 가 끝까지 검사하지 못한 부분이 있어요",
		Location:    core.Location{Path: m.Path},
		Description: m.Reason,
		Remediation: "이 부분은 검사되지 않았어요. 직접 확인하거나 플러그인을 고쳐 주세요.",
		Anchor:      m.ID,
	}, nil
}

// checkText refuses text that is too long, empty when required, or that carries a character a reader of the
// report could be misled by: control characters (line breaks are allowed only in multi-line fields), format
// characters (the bidirectional controls, zero-width characters, the byte order mark) and line or paragraph
// separators. The text is refused rather than cleaned: a plugin that writes such text is broken or hostile.
func checkText(s string, max int, multiline, required bool) error {
	if required && strings.TrimSpace(s) == "" {
		return errors.New("필요한 글이 비어 있어요")
	}
	if utf8.RuneCountInString(s) > max {
		return fmt.Errorf("글이 %d자를 넘어요", max)
	}
	for _, r := range s {
		if r == '\n' && multiline {
			continue
		}
		if !allowedRune(r) {
			return fmt.Errorf("글에 쓸 수 없는 문자(U+%04X)가 있어요", r)
		}
	}
	return nil
}

// allowedRune reports whether r may appear in text taken from a plugin.
func allowedRune(r rune) bool {
	return r != utf8.RuneError && !unicode.IsControl(r) && !unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}

// safeLine replaces every character allowedRune refuses, for text that is shown although it was refused.
func safeLine(s string) string {
	return strings.Map(func(r rune) rune {
		if allowedRune(r) {
			return r
		}
		return '?'
	}, s)
}

// clipRunes bounds s to max runes.
func clipRunes(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	return string([]rune(s)[:max]) + "…"
}
