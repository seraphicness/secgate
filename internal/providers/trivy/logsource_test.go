package trivy

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/seraphicness/secgate/internal/pins"
	"github.com/seraphicness/secgate/internal/trivyx"
)

// trivySource names the variable that holds the path of the source tree of the pinned Trivy. The test that
// reads it is skipped without it: secgate does not carry that source.
const trivySource = "SECGATE_TRIVY_SRC"

// logCall is one place of Trivy's source that logs a warning or an error.
type logCall struct {
	// file is the path below the source tree, line the line of the call.
	file  string
	line  int
	level string
	// text is the message. With open set it is only how the message starts: the rest is known when Trivy
	// runs (a format with values, a text put together from parts).
	text string
	open bool
}

func (c logCall) String() string {
	text := strconv.Quote(c.text)
	if c.open {
		text += "…"
	}
	return fmt.Sprintf("%-5s %s:%d %s", c.level, c.file, c.line, text)
}

// logLevels are the functions and methods Trivy logs a warning or an error with (pkg/log: the functions of
// log/slog under its own name, the same as methods of a logger, and two that take a format). ctx says that the
// message is the second argument, format that it is a format.
var logLevels = map[string]struct {
	level       string
	ctx, format bool
}{
	"Warn":         {level: trivyx.LevelWarn},
	"WarnContext":  {level: trivyx.LevelWarn, ctx: true},
	"Warnf":        {level: trivyx.LevelWarn, format: true},
	"Error":        {level: trivyx.LevelError},
	"ErrorContext": {level: trivyx.LevelError, ctx: true},
	"Errorf":       {level: trivyx.LevelError, format: true},
}

// loggers are the packages whose functions of those names log.
var loggers = map[string]bool{"github.com/aquasecurity/trivy/pkg/log": true, "log/slog": true}

var versionSuffix = regexp.MustCompile(`^v[0-9]+$`)

// importedAs returns the name a file knows an imported package by, when the import does not give one: the last
// part of its path, or the part before that when the last is a version ("…/v2").
func importedAs(importPath string) string {
	parts := strings.Split(importPath, "/")
	name := parts[len(parts)-1]
	if versionSuffix.MatchString(name) && len(parts) > 1 {
		name = parts[len(parts)-2]
	}
	return name
}

// leftmost returns the name an expression such as "a.b(c).d" starts with, or "" when it starts with something
// else than a name.
func leftmost(e ast.Expr) string {
	for {
		switch x := e.(type) {
		case *ast.Ident:
			return x.Name
		case *ast.SelectorExpr:
			e = x.X
		case *ast.CallExpr:
			e = x.Fun
		case *ast.IndexExpr:
			e = x.X
		case *ast.ParenExpr:
			e = x.X
		case *ast.StarExpr:
			e = x.X
		case *ast.TypeAssertExpr:
			e = x.X
		default:
			return ""
		}
	}
}

// formatText returns the part of a format that is the same whatever the values are: all of it when it takes no
// value, and else what stands before the first value.
func formatText(format string) (text string, open bool) {
	var b strings.Builder
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			b.WriteByte(format[i])
			continue
		}
		if i+1 < len(format) && format[i+1] == '%' {
			b.WriteByte('%')
			i++
			continue
		}
		return b.String(), true
	}
	return b.String(), false
}

// messageText reads the message of a log call off the expression it is given as: a text, texts joined with
// "+", or fmt.Sprintf with a text for a format. Whatever else stands there — a variable, a call — is only
// known when Trivy runs.
func messageText(e ast.Expr, format bool) (text string, open bool) {
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind != token.STRING {
			return "", true
		}
		text, err := strconv.Unquote(x.Value)
		if err != nil {
			return "", true
		}
		if format {
			return formatText(text)
		}
		return text, false
	case *ast.ParenExpr:
		return messageText(x.X, format)
	case *ast.BinaryExpr:
		if x.Op != token.ADD {
			return "", true
		}
		left, open := messageText(x.X, format)
		if open {
			return left, true
		}
		right, open := messageText(x.Y, format)
		return left + right, open
	case *ast.CallExpr:
		if fun, ok := x.Fun.(*ast.SelectorExpr); ok && fun.Sel.Name == "Sprintf" && leftmost(fun.X) == "fmt" && len(x.Args) > 0 {
			return messageText(x.Args[0], true)
		}
	}
	return "", true
}

// logCallsOf reads every Go file below pkg/ of the source tree, tests and test data aside, and returns the
// calls that log a warning or an error.
//
// Types are not worked out: a call counts when the function has one of the names of logLevels and is not
// taken from a package other than Trivy's log package. So a method of that name on something that is no
// logger counts as well, and has to be explained like a text without a rule.
func logCallsOf(t *testing.T, src string) []logCall {
	t.Helper()
	var calls []logCall
	fset := token.NewFileSet()
	err := filepath.WalkDir(filepath.Join(src, "pkg"), func(file string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(file, ".go") || strings.HasSuffix(file, "_test.go") {
			return nil
		}
		parsed, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, file)
		if err != nil {
			return err
		}
		// The packages this file imports, by the names it uses for them.
		imports := make(map[string]string)
		for _, spec := range parsed.Imports {
			importPath, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			name := importedAs(importPath)
			if spec.Name != nil {
				name = spec.Name.Name
			}
			imports[name] = importPath
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			fun, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			how, ok := logLevels[fun.Sel.Name]
			if !ok {
				return true
			}
			// xerrors.Errorf, http.Error and the like.
			if from, imported := imports[leftmost(fun.X)]; imported && !loggers[from] {
				return true
			}
			at := 0
			if how.ctx {
				at = 1
			}
			// err.Error() and the like.
			if len(call.Args) <= at {
				return true
			}
			text, open := messageText(call.Args[at], how.format)
			calls = append(calls, logCall{file: filepath.ToSlash(rel), line: fset.Position(call.Pos()).Line, level: how.level, text: text, open: open})
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Slice(calls, func(i, j int) bool {
		if calls[i].file != calls[j].file {
			return calls[i].file < calls[j].file
		}
		return calls[i].line < calls[j].line
	})
	return calls
}

// hasRule reports whether every line a call can log has a rule: the very text, or for a message that goes on
// with something only known when Trivy runs, a rule for every line that starts as it does.
func (c logCall) hasRule() bool {
	if !c.open {
		_, ok := ruleFor(trivyx.LogLine{Level: c.level, Text: c.text})
		return ok
	}
	for _, rule := range logRules {
		if rule.level == c.level && rule.prefix && strings.HasPrefix(c.text, rule.text) {
			return true
		}
	}
	return false
}

// sourceVersion returns the version of the Trivy a source tree is of.
func sourceVersion(t *testing.T, src string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(src, ".release-please-manifest.json"))
	if err != nil {
		t.Fatalf("%s does not look like the source tree of a release of Trivy: %v", trivySource, err)
	}
	var manifest map[string]string
	if err := json.Unmarshal(data, &manifest); err != nil || manifest["."] == "" {
		t.Fatalf("the version of the source tree cannot be read from .release-please-manifest.json: %v", err)
	}
	return manifest["."]
}

// Reasons several places share.
const (
	whyFailedRun   = "comes only with an error that ends the run, and a run that does not end with exit code 0 has failed whatever its log says"
	whyOptions     = "speaks of how the options are given — a name, a combination — and never of a value. The options are the ones arguments writes, the same in every run, without a configuration file (--config \"\") and without a TRIVY_ variable (the environment is made by the tool runner, not inherited). A warning about them would be in every run, also in those of the fixtures, which expect no gap"
	whyChecks      = "speaks of the checks, and no check comes from the tree: they are the ones built into the pinned Trivy (--skip-check-update, a cache without downloaded checks, no --config-check), the same in every run. It would be in every run, also in those of the fixtures"
	whyLeftOut     = "the reader it belongs to reads nothing: pom.xml and the environment files of conda are kept from Trivy in the vulnerability scan (leftOut), and the other scans run without the readers for dependencies (--pkg-types os)"
	whyOtherFormat = "written for another format of the report than JSON (--format json)"
	whyImages      = "container images, which the subcommand \"fs\" does not scan"
)

// needsNoRule explains every call without a rule: why no scan of a folder, run with the options arguments
// writes, can log it. where is a file, or with "/" at its end a folder and everything below it — a folder only
// where no scan goes through any of its code. calls is how many calls without a rule the entry speaks of: one
// more or one less — a new version of Trivy — and the entry has to be read again.
//
// Each reason was read off the source of the pinned Trivy at the places it speaks of, except where it says
// that it goes by the name.
var needsNoRule = []struct {
	where string
	calls int
	why   string
}{
	{"pkg/commands/app.go", 2, "the plugin manager is set up only when the folder for plugins exists (see pkg/plugin/); the other is the subcommand \"client\""},
	{"pkg/commands/run.go", 2, whyFailedRun},
	{"pkg/commands/artifact/run.go", 4, "one when the runner cannot be set up (" + whyFailedRun + "); one with --server; one when an SBOM is scanned; one when --misconfig-scanners names a scanner Trivy does not know — the names are misconfigScanners, and an unknown one would log this error in every configuration scan, the canary's first"},
	{"pkg/commands/operation/operation.go", 1, "only with --exit-on-eol, which no scan is given"},
	{"pkg/crypto/parser/", 19, "reads keys and certificates for the scanner \"crypto\", which no scan names (--scanners)"},
	{"pkg/db/db.go", 4, "three of them: " + whyFailedRun + ". The fourth only without --skip-db-update, which every vulnerability scan is given; the other scans open no database"},
	{"pkg/dependency/parser/conda/environment/parse.go", 1, whyLeftOut},
	{"pkg/dependency/parser/java/pom/artifact.go", 1, whyLeftOut},
	{"pkg/dependency/parser/java/pom/parse.go", 3, whyLeftOut},
	{"pkg/dependency/parser/java/pom/var.go", 1, whyLeftOut},
	{"pkg/detector/library/driver.go", 1, "about packages of conda, and no list of them is read: the environment files are kept from Trivy (leftOut), and the reader for installed packages is off when a folder is scanned (ScanFilesystem)"},
	{"pkg/downloader/", 1, "downloads, and no scan fetches anything (see pkg/oci/)"},
	{"pkg/fanal/artifact/image/", 2, whyImages},
	{"pkg/fanal/image/", 2, whyImages},
	{"pkg/fanal/secret/scanner.go", 1, "the sizes it compares are Trivy's own defaults: nothing outside its tests sets others (WithBufferSize, WithOverlapSize)"},
	{"pkg/fanal/walker/vm.go", 2, "by its name: walks the disk of a virtual machine, which the subcommand \"fs\" does not scan"},
	{"pkg/flag/options.go", 5, whyOptions},
	{"pkg/flag/remote_flags.go", 4, whyOptions},
	{"pkg/flag/report_flags.go", 5, whyOptions},
	{"pkg/flag/scan_flags.go", 1, whyOptions},
	{"pkg/flag/vulnerability_flags.go", 1, whyOptions},
	{"pkg/iac/rego/filter.go", 1, "about the version Trivy says it has: that of the pinned release, the same in every run"},
	{"pkg/iac/rego/load.go", 6, whyChecks},
	{"pkg/iac/rego/scanner.go", 1, whyChecks + ". (What a check says about itself is read when the checks are loaded; while a file is examined it is read again only for a check written the old way, which is warned about when the checks are loaded.)"},
	{"pkg/iac/rego/store.go", 1, "about folders of data for the checks, and none is given (--config-data)"},
	{"pkg/iac/scanners/terraform/executor/executor.go", 1, "only with --raw-config-scanners, which no scan is given"},
	{"pkg/iac/scanners/terraform/parser/load_vars.go", 1, "about a TF_VAR_ variable of the environment, and Trivy gets none: its environment is made by the tool runner, not inherited"},
	{"pkg/iac/scanners/terraform/parser/resolvers/remote.go", 1, "on the way to downloading a module, after the folder to download into was made — which fails, because a file stands in its place (shutIn; moduleCanary proves it on every run)"},
	{"pkg/iac/scanners/terraformplan/snapshot/snapshot.go", 1, "the list of modules of a saved plan is written to a fixed path of a file system in memory that is still empty, and holds nothing but texts: nothing in the plan decides whether that works"},
	{"pkg/javadb/client.go", 1, "the Java index is opened by the reader for JAR archives, which is off when a folder is scanned (ScanFilesystem)"},
	{"pkg/k8s/", 6, "the subcommand for clusters: nothing else uses this code"},
	{"pkg/licensing/expression/category.go", 2, "about the lists of licences built into Trivy, the same in every run"},
	{"pkg/licensing/expression/parser_gen.go", 1, "no log call: the method of the generated parser that keeps a syntax error (Lexer.Error)"},
	{"pkg/log/logger.go", 2, "no message of its own: Warnf and Errorf themselves, and every place that calls them is in the list"},
	{"pkg/misconf/scanner.go", 1, "a branch nothing leads to: the error it waits for is made by the reader for CloudFormation files alone (ParseFile), and the one place that calls that logs \"Error parsing file\" and goes on (ParseFS)"},
	{"pkg/module/", 3, "speaks for a WebAssembly module, and none is loaded: no scan names a folder of modules (--module-dir), and the one Trivy looks in otherwise lies in the home directory the tool runner makes for the run"},
	{"pkg/notification/notice.go", 1, "on the way to asking for news about Trivy, which --skip-version-check and --disable-telemetry together switch off before"},
	{"pkg/oci/", 2, "fetches from a registry — the database, the Java index, the checks — and no scan fetches any (--skip-db-update, --skip-java-db-update, --skip-check-update)"},
	{"pkg/plugin/", 6, "plugins: the folder for them would lie in the home directory the tool runner makes for the run, and without it no manager is made (DirExists)"},
	{"pkg/policy/policy.go", 1, "the note about downloaded checks is read to decide about fetching new ones, which --skip-check-update forbids, and for the subcommand \"version\""},
	{"pkg/report/sarif.go", 1, "by its name: " + whyOtherFormat},
	{"pkg/report/template.go", 1, "by its name: " + whyOtherFormat},
	{"pkg/report/writer.go", 1, "by its text: " + whyOtherFormat},
	{"pkg/report/table/", 4, whyOtherFormat},
	{"pkg/rpc/", 17, "client and server: no scan names a server (--server)"},
	{"pkg/sbom/", 12, "reads and writes lists of packages (SBOM): the reader is off when a folder is scanned (ScanFilesystem), and they are written for other formats of the report than JSON and for --vex"},
	{"pkg/vex/", 10, "only with --vex, which no scan is given: without a source the filter returns before it does anything (vex.New)"},
}

// TestEveryLogTextHasARule holds the table of log rules against the source of the pinned Trivy: every warning
// and every error its code can log while a folder is scanned has a rule, or a reason why no scan can log it
// (needsNoRule) — and every rule is about a line that code can log.
//
// What this cannot see, and what it takes on trust:
//   - Only the code below pkg/ is read. What the packages Trivy is built from log by themselves is not Trivy's
//     log format and not the business of the rules.
//   - No types are worked out (logCallsOf), and a message that is put together when Trivy runs is known only
//     as far as its text is fixed: a format counts as covered when a rule for a beginning covers its fixed start.
//   - Which code a scan can reach is not computed. It is judged by hand, file by file, from the options
//     arguments writes, and written down with the reason. The count of each entry makes a new or a vanished
//     call show; it does not make a wrong reason show.
//   - The step that fetches the database (trivyx.Prepare) is not one of the scans: its log is not judged by
//     these rules.
func TestEveryLogTextHasARule(t *testing.T) {
	src := os.Getenv(trivySource)
	if src == "" {
		t.Skipf("%s is not set: this test reads the source of the pinned Trivy", trivySource)
	}
	set, err := pins.Default()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := sourceVersion(t, src), set.Binaries["trivy"].Version; got != want {
		t.Fatalf("the source tree is of Trivy %s, and the pinned version is %s", got, want)
	}
	calls := logCallsOf(t, src)
	if len(calls) < len(logRules) {
		t.Fatalf("only %d calls that log a warning or an error were found below pkg/: this is not how Trivy logs any more", len(calls))
	}

	explained := make([]int, len(needsNoRule))
	without := 0
	for _, c := range calls {
		if c.hasRule() {
			continue
		}
		without++
		// The entry for the file, or else the one for the nearest folder above it.
		entry, length := -1, 0
		for i, e := range needsNoRule {
			if e.where == c.file || (strings.HasSuffix(e.where, "/") && strings.HasPrefix(c.file, e.where)) {
				if len(e.where) > length {
					entry, length = i, len(e.where)
				}
			}
		}
		if entry < 0 {
			t.Errorf("no rule, and no reason why none is needed: %s", c)
			continue
		}
		explained[entry]++
	}
	for i, e := range needsNoRule {
		if explained[i] != e.calls {
			t.Errorf("%s has %d calls without a rule, and the reason given is about %d: read them again", e.where, explained[i], e.calls)
		}
	}
	t.Logf("%d calls log a warning or an error; %d have no rule, each with a reason", len(calls), without)

	// The other way round: a rule that no call can match is a rule for a text Trivy does not log — mistyped,
	// or of another version.
	for _, rule := range logRules {
		logged := false
		for _, c := range calls {
			if c.level != rule.level {
				continue
			}
			switch {
			case !c.open && c.text == rule.text:
				logged = true
			case rule.prefix && strings.HasPrefix(c.text, rule.text):
				logged = true
			case c.open && c.text != "" && strings.HasPrefix(rule.text, c.text):
				logged = true
			}
		}
		if !logged {
			t.Errorf("no call of the pinned Trivy logs what this rule is about: %s %q", rule.level, rule.text)
		}
	}
}
