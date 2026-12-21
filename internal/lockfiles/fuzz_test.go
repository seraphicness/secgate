package lockfiles_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/seraphicness/secgate/internal/lockfiles"
)

// The fuzz targets, one for each way the proofs read a file. Each holds every proof of its family to two
// things: it neither panics nor takes long on any input, and when it calls a content empty, a second reader
// that shares no code with the proof — encoding/json, a YAML decoder, or a few lines that look for the marks
// of a package — finds no package in it either.

// slow is far more than a proof may take for one input; the proofs need milliseconds for a megabyte.
const slow = 5 * time.Second

// proven runs the proof of format on content, and fails the test when it takes long.
func proven(t *testing.T, format lockfiles.Format, content []byte) bool {
	t.Helper()
	start := time.Now()
	empty := lockfiles.ProvablyEmpty(format, content)
	if took := time.Since(start); took > slow {
		t.Fatalf("the proof of %q took %s for %d bytes", format, took, len(content))
	}
	return empty
}

// seed gives a fuzz target the contents the tests know for the formats, large ones left out.
func seed(f *testing.F, formats []lockfiles.Format) {
	f.Helper()
	for _, s := range samples(f) {
		if slices.Contains(formats, s.format) && len(s.content) <= 4096 {
			f.Add(s.content)
		}
	}
}

func FuzzJSONProofs(f *testing.F) {
	seed(f, jsonFormats)
	f.Fuzz(func(t *testing.T, content []byte) {
		for _, format := range jsonFormats {
			if !proven(t, format, content) {
				continue
			}
			if found := packagesInJSON(format, content); found != "" {
				t.Fatalf("%q is proven empty as %q, and holds %s", content, format, found)
			}
		}
	})
}

func FuzzLineProofs(f *testing.F) {
	seed(f, lineFormats)
	f.Fuzz(func(t *testing.T, content []byte) {
		for _, format := range lineFormats {
			if !proven(t, format, content) {
				continue
			}
			if found := packagesInLines(format, content); found != "" {
				t.Fatalf("%q is proven empty as %q, and holds %s", content, format, found)
			}
		}
	})
}

func FuzzTOMLProofs(f *testing.F) {
	seed(f, tomlFormats)
	f.Fuzz(func(t *testing.T, content []byte) {
		for _, format := range tomlFormats {
			if !proven(t, format, content) {
				continue
			}
			if found := packagesInTOML(content); found != "" {
				t.Fatalf("%q is proven empty as %q, and holds %s", content, format, found)
			}
		}
	})
}

// The second readers are held to the contents of the tests as well: they find nothing in what is known to be
// empty, and they are not blind — in the lock files of testdata that list packages they do find them.
func TestSecondReaders(t *testing.T) {
	find := func(s sample) string {
		switch {
		case slices.Contains(jsonFormats, s.format):
			return packagesInJSON(s.format, s.content)
		case slices.Contains(lineFormats, s.format):
			return packagesInLines(s.format, s.content)
		case slices.Contains(tomlFormats, s.format):
			return packagesInTOML(s.content)
		}
		return ""
	}
	for _, s := range samples(t) {
		if !slices.Contains(proofFormats, s.format) {
			continue
		}
		found := find(s)
		if s.empty && found != "" {
			t.Errorf("%s is empty, and the second reader finds %s", s.id, found)
		}
		if strings.HasPrefix(s.id, "testdata/listed/") && found == "" {
			t.Errorf("%s lists packages, and the second reader finds none", s.id)
		}
	}
}

// holds reports whether the object has a member of that name that is anything but an empty object or array.
func holds(object map[string]any, name string) bool {
	value, ok := object[name]
	if !ok {
		return false
	}
	switch v := value.(type) {
	case map[string]any:
		return len(v) > 0
	case []any:
		return len(v) > 0
	}
	return true
}

// packagesInJSON reads a lock file with encoding/json and names the first place where it holds a package, or
// something a lock file without packages has no use for. It returns "" when it finds nothing.
func packagesInJSON(format lockfiles.Format, content []byte) string {
	decoder := json.NewDecoder(bytes.NewReader(content))
	var doc map[string]any
	if err := decoder.Decode(&doc); err != nil {
		return "no JSON object: " + err.Error()
	}
	if _, err := decoder.Token(); err != io.EOF {
		return "something behind the document"
	}
	object := func(value any) map[string]any {
		m, _ := value.(map[string]any)
		return m
	}
	switch format {
	case lockfiles.NPM:
		for name := range object(doc["packages"]) {
			if name != "" {
				return "the package " + name
			}
		}
		if _, ok := doc["packages"].(map[string]any); !ok && doc["packages"] != nil {
			return "packages that are no object"
		}
		if holds(doc, "dependencies") {
			return "dependencies"
		}
		root := object(object(doc["packages"])[""])
		for _, name := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies",
			"bundleDependencies", "bundledDependencies", "workspaces"} {
			if holds(root, name) {
				return "a project with " + name
			}
		}
		// What npm does not take for a version: a path, an address, an archive.
		for _, holder := range []map[string]any{doc, root} {
			version, ok := holder["version"]
			if !ok {
				continue
			}
			text, _ := version.(string)
			lower := strings.ToLower(text)
			if text == "" || text[0] < '0' || text[0] > '9' || strings.ContainsAny(text, `/\:~^*<>=| `) ||
				strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".tar") || strings.HasSuffix(lower, ".tar.gz") {
				return "the version " + text
			}
		}
	case lockfiles.Pipenv:
		for name := range doc {
			if name != "_meta" && holds(doc, name) {
				return "the category " + name
			}
		}
	case lockfiles.Composer:
		for _, name := range []string{"packages", "packages-dev", "aliases"} {
			if holds(doc, name) {
				return name
			}
		}
	case lockfiles.NuGetLock:
		for target, dependencies := range object(doc["dependencies"]) {
			for name, dependency := range object(dependencies) {
				if d := object(dependency); d["type"] != "Project" || len(d) != 1 {
					return "the dependency " + name + " of " + target
				}
			}
			if _, ok := dependencies.(map[string]any); !ok {
				return "a target that is no object"
			}
		}
	case lockfiles.SBT:
		if holds(doc, "dependencies") {
			return "dependencies"
		}
	case lockfiles.Swift:
		if holds(doc, "pins") || holds(object(doc["object"]), "pins") {
			return "pins"
		}
	case lockfiles.Conan:
		for _, name := range []string{"requires", "build_requires", "python_requires", "config_requires", "graph_lock"} {
			if holds(doc, name) {
				return name
			}
		}
	}
	return ""
}

// packagesInLines reads a lock file of one of the line formats a second time. The YAML among them — a
// Podfile.lock, a pnpm-lock.yaml, a pubspec.lock, an environment.yml, the yarn.lock of Yarn 2 and later — is
// decoded with a YAML decoder, as Trivy does; for the others, the marks by which their readers tell a package
// are looked for.
func packagesInLines(format lockfiles.Format, content []byte) string {
	lines := strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n")
	switch format {
	case lockfiles.Pip:
		for _, line := range lines {
			// Trivy (pkg/dependency/parser/python/pip): spaces and backslashes out, cut at '#', ';' and "--";
			// what is left is a requirement.
			left := strings.NewReplacer(" ", "", `\`, "").Replace(line)
			for _, mark := range []string{"#", ";", "--"} {
				left, _, _ = strings.Cut(left, mark)
			}
			if strings.TrimSpace(left) != "" {
				return "the requirement " + line
			}
			// pip: the options that bring requirements in, in any spelling its option parser accepts — a short
			// option (none is expected here at all) or the long one, written out or cut short.
			option := strings.TrimSpace(line)
			if at := strings.IndexAny(option, " =\t"); at >= 0 {
				option = option[:at]
			}
			if strings.HasPrefix(option, "-") && !strings.HasPrefix(option, "--") {
				return "the option " + line
			}
			for _, long := range []string{"--requirement", "--constraint", "--editable"} {
				if len(option) > 2 && strings.HasPrefix(long, option) {
					return "the option " + line
				}
			}
		}
	case lockfiles.Gradle:
		for _, line := range lines {
			if !strings.HasPrefix(line, "#") && strings.Contains(line, ":") {
				return "the dependency " + line
			}
		}
	case lockfiles.Mix:
		if strings.Join(strings.Fields(string(content)), "") != "%{}" {
			return "more than an empty map"
		}
	case lockfiles.Bundler:
		section := ""
		for _, line := range lines {
			switch {
			case strings.HasPrefix(line, "    "):
				return "the gem " + line
			case line == "GIT" || line == "PATH" || line == "PLUGIN SOURCE":
				return "the source " + line
			case line != "" && !strings.HasPrefix(line, " "):
				section = line
			case section == "DEPENDENCIES" && strings.TrimSpace(line) != "":
				return "the dependency " + line
			case section == "CHECKSUMS" && strings.TrimSpace(line) != "" && !strings.HasPrefix(line, "  bundler "):
				return "the checksum " + line
			}
		}
	case lockfiles.Yarn:
		if slices.Contains(lines, "# yarn lockfile v1") {
			for _, line := range lines {
				if line != "" && !strings.HasPrefix(line, "#") {
					return "the line " + line
				}
			}
			return ""
		}
		doc, problem := decodeYAML(content)
		if problem != "" {
			return problem
		}
		if _, ok := doc["__metadata"]; !ok {
			return "no __metadata"
		}
		for heading, block := range doc {
			if heading == "__metadata" {
				continue
			}
			for _, descriptor := range strings.Split(heading, ",") {
				if !strings.Contains(descriptor, "@workspace:") {
					return "the package " + descriptor
				}
			}
			fields, _ := block.(map[string]any)
			for name, value := range fields {
				text := fmt.Sprint(value)
				switch {
				case name == "version", name == "languageName":
				case name == "linkType" && text == "soft":
				case name == "resolution" && strings.Contains(text, "@workspace:") && !strings.Contains(text, ","):
				default:
					return "the field " + name + " of " + heading
				}
			}
			if block != nil && fields == nil {
				return "a block that is no mapping"
			}
		}
	case lockfiles.PNPM:
		doc, problem := decodeYAML(content)
		if problem != "" {
			return problem
		}
		for name, value := range doc {
			switch name {
			case "lockfileVersion", "settings":
			case "importers":
				folders, _ := value.(map[string]any)
				for folder := range folders {
					if holds(folders, folder) {
						return "the folder " + folder
					}
				}
				if value != nil && folders == nil {
					return "importers that are no mapping"
				}
			default:
				return "the member " + name
			}
		}
	case lockfiles.Pub:
		doc, problem := decodeYAML(content)
		if problem != "" {
			return problem
		}
		if doc["packages"] != nil && holds(doc, "packages") {
			return "packages"
		}
		for name := range doc {
			if name != "packages" && name != "sdks" {
				return "the member " + name
			}
		}
	case lockfiles.CocoaPods:
		doc, problem := decodeYAML(content)
		if problem != "" {
			return problem
		}
		for name := range doc {
			if name != "PODFILE CHECKSUM" && name != "COCOAPODS" {
				return "the member " + name
			}
		}
	case lockfiles.Conda:
		doc, problem := decodeYAML(content)
		if problem != "" {
			return problem
		}
		for name, value := range doc {
			if !strings.EqualFold(name, "dependencies") {
				continue
			}
			if list, ok := value.([]any); name != "dependencies" || !ok || len(list) > 0 {
				return "the member " + name
			}
		}
	}
	return ""
}

// decodeYAML decodes content as one YAML document that is a mapping, and returns it with every key as the
// text it is written with (a folder named 0 is the number 0 for one reader of YAML and the text "0" for
// another). It names what keeps the content from being such a document — and what it holds that a lock file
// without packages has no use for: an anchor, an alias, a tag, a merge key, a key given twice.
func decodeYAML(content []byte) (doc map[string]any, problem string) {
	defer func() {
		if r := recover(); r != nil {
			doc, problem = nil, fmt.Sprint("a text the YAML decoder panics on: ", r)
		}
	}()
	decoder := yaml.NewDecoder(bytes.NewReader(content))
	var root, second yaml.Node
	if err := decoder.Decode(&root); err != nil {
		return nil, "no YAML document: " + err.Error()
	}
	if err := decoder.Decode(&second); err != io.EOF {
		return nil, "a second YAML document"
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) != 1 {
		return nil, "no YAML document"
	}
	value, problem := plainYAML(root.Content[0])
	if problem != "" {
		return nil, problem
	}
	doc, ok := value.(map[string]any)
	if !ok {
		return nil, "a YAML document that is no mapping"
	}
	return doc, ""
}

// plainYAML turns a node into maps, lists and texts; a null is nil.
func plainYAML(node *yaml.Node) (value any, problem string) {
	switch {
	case node.Anchor != "" || node.Alias != nil || node.Kind == yaml.AliasNode:
		return nil, "an anchor or an alias"
	case node.Style&yaml.TaggedStyle != 0:
		return nil, "a tag"
	}
	switch node.Kind {
	case yaml.ScalarNode:
		if node.Tag == "!!null" {
			return nil, ""
		}
		return node.Value, ""
	case yaml.SequenceNode:
		items := []any{}
		for _, child := range node.Content {
			item, problem := plainYAML(child)
			if problem != "" {
				return nil, problem
			}
			items = append(items, item)
		}
		return items, ""
	case yaml.MappingNode:
		members := map[string]any{}
		for i := 0; i+1 < len(node.Content); i += 2 {
			key := node.Content[i]
			if _, problem := plainYAML(key); problem != "" {
				return nil, problem
			}
			if key.Kind != yaml.ScalarNode || key.Tag == "!!merge" || key.Tag == "!!null" {
				return nil, "a key that is no name"
			}
			if _, twice := members[key.Value]; twice {
				return nil, "the key " + key.Value + " twice"
			}
			member, problem := plainYAML(node.Content[i+1])
			if problem != "" {
				return nil, problem
			}
			members[key.Value] = member
		}
		return members, ""
	}
	return nil, "a node of an unknown kind"
}

// quoted is a TOML string on one line, as the proofs accept them: without an escape.
var quoted = regexp.MustCompile(`"[^"]*"`)

// packagesInTOML looks for what a lock file written in TOML lists a package with: a table that is an element
// of an array ("[[package]]"), an inline table, a list of packages that is not empty.
func packagesInTOML(content []byte) string {
	for _, line := range strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		switch {
		case strings.HasPrefix(trimmed, "[["):
			return "the table " + trimmed
		case strings.Contains(quoted.ReplaceAllString(line, `""`), "{"):
			return "the inline table " + trimmed
		}
		name, value, ok := strings.Cut(trimmed, "=")
		if name = strings.TrimSpace(name); ok && (name == "package" || name == "packages") && strings.TrimSpace(value) != "[]" {
			return "the list " + trimmed
		}
		if trimmed == "[manifest]" || strings.HasPrefix(trimmed, "[tool") || strings.HasPrefix(trimmed, "[extras") ||
			strings.HasPrefix(trimmed, "[deps.") || strings.HasPrefix(trimmed, "[package") {
			return "the table " + trimmed
		}
	}
	return ""
}
