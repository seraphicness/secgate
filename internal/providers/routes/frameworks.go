package routes

import (
	"bytes"
	"encoding/json"
	"path"
	"regexp"
	"strings"
)

// A framework is known by the packages that bring it, in one ecosystem. Frameworks with an extractor are
// registered by the extractor's file (extract_*.go); the ones below have none yet. Each of them, declared by a
// manifest of the tree, is a gap finding: its routes are not listed, so nothing can say they all have rules.
//
// Presence is read from the manifests that declare direct dependencies, not from lock files: a lock file also
// lists what the dependencies pull in (FastAPI brings Starlette, a test tool may bring Express), and a
// framework nobody imports serves no route. requirements files are both, and are read.
type framework struct {
	id        string
	ecosystem string   // "cargo", "go", "npm", "pypi"
	packages  []string // dependency names; for Go, module paths (a longer path below one matches: ".../v5")
	extractor bool
}

var frameworks []framework

func registerFramework(f framework) { frameworks = append(frameworks, f) }

func init() {
	for _, f := range []framework{
		{id: "actix-web", ecosystem: "cargo", packages: []string{"actix-web"}},
		{id: "rocket", ecosystem: "cargo", packages: []string{"rocket"}},
		{id: "warp", ecosystem: "cargo", packages: []string{"warp"}},
		{id: "poem", ecosystem: "cargo", packages: []string{"poem"}},
		{id: "tide", ecosystem: "cargo", packages: []string{"tide"}},
		{id: "salvo", ecosystem: "cargo", packages: []string{"salvo"}},
		{id: "gotham", ecosystem: "cargo", packages: []string{"gotham"}},
		{id: "ntex", ecosystem: "cargo", packages: []string{"ntex"}},
		{id: "loco", ecosystem: "cargo", packages: []string{"loco-rs"}},
		{id: "echo", ecosystem: "go", packages: []string{"github.com/labstack/echo"}},
		{id: "fiber", ecosystem: "go", packages: []string{"github.com/gofiber/fiber"}},
		{id: "gorilla-mux", ecosystem: "go", packages: []string{"github.com/gorilla/mux"}},
		{id: "httprouter", ecosystem: "go", packages: []string{"github.com/julienschmidt/httprouter"}},
		{id: "beego", ecosystem: "go", packages: []string{"github.com/beego/beego", "github.com/astaxie/beego"}},
		{id: "go-restful", ecosystem: "go", packages: []string{"github.com/emicklei/go-restful"}},
		{id: "huma", ecosystem: "go", packages: []string{"github.com/danielgtaylor/huma"}},
		{id: "goa", ecosystem: "go", packages: []string{"goa.design/goa"}},
		{id: "koa", ecosystem: "npm", packages: []string{"koa", "@koa/router", "koa-router"}},
		{id: "hapi", ecosystem: "npm", packages: []string{"@hapi/hapi", "hapi"}},
		{id: "nestjs", ecosystem: "npm", packages: []string{"@nestjs/core"}},
		{id: "restify", ecosystem: "npm", packages: []string{"restify"}},
		{id: "hono", ecosystem: "npm", packages: []string{"hono"}},
		{id: "nextjs", ecosystem: "npm", packages: []string{"next"}},
		{id: "remix", ecosystem: "npm", packages: []string{"@remix-run/node", "@remix-run/server-runtime", "@remix-run/serve"}},
		{id: "react-router-server", ecosystem: "npm", packages: []string{"@react-router/node", "@react-router/serve", "@react-router/express"}},
		{id: "sveltekit", ecosystem: "npm", packages: []string{"@sveltejs/kit"}},
		{id: "nuxt", ecosystem: "npm", packages: []string{"nuxt"}},
		{id: "polka", ecosystem: "npm", packages: []string{"polka"}},
		{id: "trpc", ecosystem: "npm", packages: []string{"@trpc/server"}},
		{id: "h3", ecosystem: "npm", packages: []string{"h3"}},
		{id: "elysia", ecosystem: "npm", packages: []string{"elysia"}},
		{id: "adonis", ecosystem: "npm", packages: []string{"@adonisjs/core"}},
		{id: "loopback", ecosystem: "npm", packages: []string{"@loopback/rest"}},
		{id: "django", ecosystem: "pypi", packages: []string{"django", "djangorestframework"}},
		{id: "starlette", ecosystem: "pypi", packages: []string{"starlette"}},
		{id: "aiohttp", ecosystem: "pypi", packages: []string{"aiohttp"}},
		{id: "tornado", ecosystem: "pypi", packages: []string{"tornado"}},
		{id: "sanic", ecosystem: "pypi", packages: []string{"sanic"}},
		{id: "falcon", ecosystem: "pypi", packages: []string{"falcon"}},
		{id: "pyramid", ecosystem: "pypi", packages: []string{"pyramid"}},
		{id: "bottle", ecosystem: "pypi", packages: []string{"bottle"}},
		{id: "quart", ecosystem: "pypi", packages: []string{"quart"}},
		{id: "litestar", ecosystem: "pypi", packages: []string{"litestar"}},
		{id: "connexion", ecosystem: "pypi", packages: []string{"connexion"}},
		{id: "cherrypy", ecosystem: "pypi", packages: []string{"cherrypy"}},
	} {
		registerFramework(f)
	}
}

// manifestEcosystem says which ecosystem a file declares dependencies for, by its name.
func manifestEcosystem(rel string) string {
	name := path.Base(rel)
	switch {
	case name == "Cargo.toml":
		return "cargo"
	case name == "go.mod":
		return "go"
	case name == "package.json":
		return "npm"
	case name == "pyproject.toml", name == "Pipfile", isRequirements(rel):
		return "pypi"
	}
	return ""
}

var requirementsName = regexp.MustCompile(`(^|/)([^/]*requirements[^/]*\.(txt|in)|requirements/[^/]+\.(txt|in))$`)

func isRequirements(rel string) bool { return requirementsName.MatchString(rel) }

// declared is a framework found in a manifest.
type declared struct {
	fw       framework
	manifest string
}

// dependencyNames lists the dependency names a manifest declares. ok is false when the manifest could not be
// read as its format (a package.json that is not JSON); the caller reports that as a gap.
func dependencyNames(eco string, data []byte) (names map[string]bool, ok bool) {
	names = map[string]bool{}
	switch eco {
	case "cargo":
		cargoNames(data, names)
	case "go":
		goModNames(data, names)
	case "npm":
		var doc map[string]json.RawMessage
		dec := json.NewDecoder(bytes.NewReader(data))
		if err := dec.Decode(&doc); err != nil {
			return nil, false
		}
		for _, key := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
			raw, present := doc[key]
			if !present {
				continue
			}
			var deps map[string]json.RawMessage
			if err := json.Unmarshal(raw, &deps); err != nil {
				return nil, false
			}
			for n := range deps {
				names[n] = true
			}
		}
	case "pypi":
		pyNames(data, names)
	}
	return names, true
}

var (
	tomlHeader = regexp.MustCompile(`^\s*\[\[?\s*([^\]]+?)\s*\]\]?\s*(#.*)?$`)
	tomlKey    = regexp.MustCompile(`^\s*("([^"]+)"|'([^']+)'|([A-Za-z0-9_.-]+))\s*=`)
	tomlPkg    = regexp.MustCompile(`package\s*=\s*"([^"]+)"`)
)

// cargoNames reads the keys of every "dependencies" table of a Cargo.toml (also "dev-", "build-" and target
// tables, and "[dependencies.name]" headers), and the "package" a renamed dependency stands for.
func cargoNames(data []byte, names map[string]bool) {
	section := ""
	for _, line := range strings.Split(string(data), "\n") {
		if m := tomlHeader.FindStringSubmatch(line); m != nil {
			section = m[1]
			if i := strings.LastIndex(section, "dependencies."); i >= 0 {
				names[strings.Trim(section[i+len("dependencies."):], `"'`)] = true
			}
			continue
		}
		if !strings.HasSuffix(section, "dependencies") {
			if m := tomlPkg.FindStringSubmatch(line); m != nil && strings.Contains(section, "dependencies.") {
				names[m[1]] = true
			}
			continue
		}
		if m := tomlKey.FindStringSubmatch(line); m != nil {
			names[m[2]+m[3]+m[4]] = true
		}
		if m := tomlPkg.FindStringSubmatch(line); m != nil {
			names[m[1]] = true
		}
	}
}

// goModNames reads the module paths a go.mod requires directly (requirements marked "// indirect" are left
// out: the module does not import them).
func goModNames(data []byte, names map[string]bool) {
	block := false
	for _, line := range strings.Split(string(data), "\n") {
		t := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(t, "require ("), t == "require(":
			block = true
			continue
		case block && t == ")":
			block = false
			continue
		}
		var spec string
		if block {
			spec = t
		} else if rest, ok := strings.CutPrefix(t, "require "); ok {
			spec = rest
		} else {
			continue
		}
		if strings.Contains(spec, "// indirect") {
			continue
		}
		if f := strings.Fields(spec); len(f) > 0 {
			names[strings.Trim(f[0], `"`)] = true
		}
	}
}

var (
	pyQuoted = regexp.MustCompile(`["']([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]"']*\])?\s*([<>=!~;@][^"']*)?["']`)
	pyLine   = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)`)
)

// pyNames reads Python dependency names loosely: every name at the start of a line (requirements files,
// Pipfile and Poetry keys) and every quoted string that has the shape of a requirement, a name followed by
// nothing but extras, a version specifier or a marker (PEP 621 lists: "fastapi[standard]>=0.115"). A quoted
// sentence ("Django admin tool") is not a requirement.
func pyNames(data []byte, names map[string]bool) {
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if m := pyLine.FindStringSubmatch(line); m != nil {
			names[normPy(m[1])] = true
		}
		for _, m := range pyQuoted.FindAllStringSubmatch(line, -1) {
			names[normPy(m[1])] = true
		}
	}
}

var pySep = regexp.MustCompile(`[-_.]+`)

// normPy is the PEP 503 normal form of a Python distribution name.
func normPy(n string) string { return pySep.ReplaceAllString(strings.ToLower(n), "-") }

// declares reports whether a set of dependency names declares one of a framework's packages.
func declares(f framework, names map[string]bool) bool {
	for _, p := range f.packages {
		switch f.ecosystem {
		case "pypi":
			if names[normPy(p)] {
				return true
			}
		case "go":
			for n := range names {
				if n == p || strings.HasPrefix(n, p+"/") {
					return true
				}
			}
		default:
			if names[p] {
				return true
			}
		}
	}
	return false
}
