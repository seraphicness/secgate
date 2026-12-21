package trivy

import (
	"context"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/seraphicness/secgate/internal/checks"
	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/lockfiles"
	"github.com/seraphicness/secgate/internal/trivyx"
)

// vulnFlags are the options of every vulnerability scan.
func (s *scan) vulnFlags() []string {
	flags := []string{
		// The database was refreshed in a step of its own (trivyx.Prepare). While Trivy reads the tree it
		// fetches nothing: not the database, not the Java index, not what a pom.xml points to.
		"--skip-db-update", "--skip-java-db-update", "--offline-scan",
		// Examine what is declared without an exact version at the lowest version it allows, and the Go
		// toolchain a go.mod asks for. See the package documentation.
		"--detection-priority", "comprehensive",
		// Dependencies for development are always listed, also when the configuration leaves them out: that
		// is then done here, by the mark Trivy puts on them (withoutDevelopment). Without the option Trivy
		// removes them before it reports, and a lock file that holds nothing else is missing from the report
		// like one it could not read.
		"--include-dev-deps",
	}
	// Requirements files under the names projects really give them, not only "requirements.txt".
	for _, pattern := range lockfiles.TrivyFilePatterns() {
		flags = append(flags, "--file-patterns", pattern)
	}
	return flags
}

// matchedTypes are the kinds of packages Trivy has vulnerability data for (library.NewDriver in the pinned
// version). Packages of any other kind are listed and never matched against anything.
var matchedTypes = map[string]bool{
	"bundler": true, "gemspec": true, "rustbinary": true, "cargo": true, "composer": true, "composer-vendor": true,
	"gobinary": true, "gomod": true, "jar": true, "pom": true, "gradle": true, "sbt": true,
	"npm": true, "yarn": true, "pnpm": true, "bun": true, "node-pkg": true, "javascript": true,
	"nuget": true, "dotnet-core": true, "packages-props": true,
	"pipenv": true, "poetry": true, "pip": true, "python-pkg": true, "uv": true, "pylock": true,
	"pub": true, "hex": true, "conan": true, "swift": true, "cocoapods": true, "bitnami": true,
	"kubernetes": true, "julia": true,
}

// vulnerabilities looks for dependencies with published vulnerabilities.
func (s *scan) vulnerabilities(ctx context.Context) error {
	// The one step that uses the network. It reads nothing of the tree: Trivy runs in an empty folder.
	db, err := trivyx.Prepare(ctx, s.env.Tools, s.tool, s.cwd, s.maxDBAge(), s.now())
	if err != nil {
		return err
	}
	s.res.Stats["db"] = db.Stats()
	if db.Stale != "" {
		s.res.Note("취약점 DB를 새로 받지 못해서 캐시에 있던 것(%s 에 만들어진 DB)으로 검사했어요. 받지 못한 이유: %s", db.UpdatedAt.UTC().Format("2006-01-02 15:04 UTC"), db.Stale)
	}
	if err := s.vulnCanary(ctx, db.CacheDir); err != nil {
		return err
	}
	scans, err := s.scanTree(ctx, trivyRun{
		name: "vuln", scanner: scannerVuln, cache: db.CacheDir, flags: s.vulnFlags(), skip: s.inv.skippable(),
	}, s.env.Root, false)
	if err != nil {
		return err
	}
	s.unexamined(s.addVulnerabilities(scans))
	return nil
}

// unexamined holds what Trivy reported against what is in the tree, and reports what it did not examine. A
// lock file it could not read is missing from its report without a word. listed names the files it read
// dependencies from.
func (s *scan) unexamined(listed map[string]bool) {
	empty := 0
	for _, lock := range s.inv.locks {
		// What Trivy is not given to read (leftOut) cannot be in its report.
		switch lock.format {
		case lockfiles.Pom:
			s.addGap(mavenGap(lock.path))
			continue
		case lockfiles.Conda:
			s.addGap(condaGap(lock.path))
			continue
		}
		if listed[lock.path] {
			continue
		}
		// A lock file without a single dependency is rightly missing — when it can be shown to be one.
		if data, err := s.env.ReadFile(lock.path); err == nil && lockfiles.ProvablyEmpty(lock.format, data) {
			empty++
			continue
		}
		s.addGap(lockUnreadGap(lock.path, string(lock.format)))
	}
	s.res.Stats["lockFiles"] = len(s.inv.locks)
	if empty > 0 {
		s.res.Stats["emptyLockFiles"] = empty
	}

	for _, sbom := range s.inv.sboms {
		s.addGap(sbomGap(sbom))
	}

	archives := make(map[string]int)
	for _, jar := range s.inv.jars {
		archives[path.Dir(jar)]++
	}
	for dir, count := range archives {
		if dir == "." {
			dir = ""
		}
		s.addGap(jarGap(dir, count))
	}
}

// addVulnerabilities turns the vulnerability reports into findings. It returns the files Trivy read
// dependencies from.
func (s *scan) addVulnerabilities(scans []scanned) (listed map[string]bool) {
	listed = make(map[string]bool)
	packages, found := 0, 0
	devPackages, devAdvisories := 0, 0
	for _, sc := range scans {
		for _, result := range sc.out.report.Results {
			if result.Class != trivyx.ClassLangPkgs && result.Class != trivyx.ClassOSPkgs {
				continue
			}
			// The packages of an operating system belong to no file of their own. Trivy names the folder it
			// scanned — a path of this machine, which is not copied — and the system.
			where := core.Location{Path: sc.run.sub, Resource: "운영체제 패키지 (" + systemOf(result) + ")"}
			if result.Class == trivyx.ClassLangPkgs {
				rel, ok := treePath(sc.run.sub, result.Target)
				if !ok {
					s.addGap(treeGap(checks.SCAVuln.ID, gapLockUnread, "어느 파일의 것인지 알 수 없는 의존성 목록이 있어요",
						"Trivy 가 검사한 폴더 밖의 경로에서 의존성 목록을 보고했어요. 어느 파일인지 알 수 없어서 그 결과는 쓰지 않았어요."))
					continue
				}
				// A file is read when Trivy lists packages of it — also when all of them are for development
				// and the configuration leaves those out.
				if len(result.Packages) > 0 {
					listed[rel] = true
				}
				if !s.devDependencies() {
					var p, a int
					result, p, a = withoutDevelopment(result)
					devPackages, devAdvisories = devPackages+p, devAdvisories+a
				}
				if s.env.Excluded(rel) {
					s.dropped += len(result.Vulnerabilities)
					continue
				}
				where = core.Location{Path: rel}
				s.packageGaps(rel, result)
			}
			packages += len(result.Packages)
			found += s.addAdvisories(where, result.Vulnerabilities)
		}
	}
	s.res.Stats["packages"] = packages
	s.res.Stats["vulnerabilities"] = found
	if devPackages > 0 {
		s.res.Stats["devPackagesLeftOut"] = devPackages
		s.res.Note("개발·테스트에만 쓰는 의존성 %d개는 설정(providers.trivy.devDependencies: false)에 따라 검사하지 않았어요. 그 패키지들에 대한 권고 %d건도 결과에 넣지 않았어요.", devPackages, devAdvisories)
	}
	return listed
}

// withoutDevelopment returns a result without the packages Trivy marks as needed for development only, and
// without the advisories about them. It says how many of each it left out.
//
// This is what Trivy does itself when it is not told to include them (excludeDevDeps in pkg/scan/local of the
// pinned version: every package with the mark goes, before anything is looked up). An advisory names its
// package by the id Trivy gave it; one that names no listed package is kept.
func withoutDevelopment(result trivyx.Result) (kept trivyx.Result, packages, advisories int) {
	type nameVersion struct{ name, version string }
	development, other := make(map[string]bool), make(map[string]bool)
	devNamed, otherNamed := make(map[nameVersion]bool), make(map[nameVersion]bool)
	kept = result
	kept.Packages = nil
	for _, pkg := range result.Packages {
		if pkg.Dev {
			packages++
			development[pkg.ID], devNamed[nameVersion{pkg.Name, pkg.Version}] = true, true
			continue
		}
		other[pkg.ID], otherNamed[nameVersion{pkg.Name, pkg.Version}] = true, true
		kept.Packages = append(kept.Packages, pkg)
	}
	kept.Vulnerabilities = nil
	for _, v := range result.Vulnerabilities {
		forDevelopment := development[v.PkgID] && !other[v.PkgID]
		if v.PkgID == "" {
			named := nameVersion{v.PkgName, v.InstalledVersion}
			forDevelopment = devNamed[named] && !otherNamed[named]
		}
		if forDevelopment {
			advisories++
			continue
		}
		kept.Vulnerabilities = append(kept.Vulnerabilities, v)
	}
	return kept, packages, advisories
}

// systemOf names the operating system of a result about its packages: "alpine 3.19.1". Trivy gives it at the end
// of the target, after the folder: "<folder> (alpine 3.19.1)".
func systemOf(result trivyx.Result) string {
	if open := strings.LastIndex(result.Target, " ("); open >= 0 && strings.HasSuffix(result.Target, ")") {
		if name := result.Target[open+2 : len(result.Target)-1]; name != "" && !strings.ContainsAny(name, `/\`) {
			return name
		}
	}
	return result.Type
}

// packageGaps reports the packages of one file that were listed and not examined.
func (s *scan) packageGaps(rel string, result trivyx.Result) {
	if !matchedTypes[result.Type] && len(result.Packages) > 0 {
		s.addGap(ecosystemGap(rel, result.Type, len(result.Packages)))
		return
	}
	unversioned := 0
	for _, pkg := range result.Packages {
		// The project itself and the members of its workspace are listed too, and need no version.
		if pkg.Version == "" && pkg.Relationship != "root" && pkg.Relationship != "workspace" {
			unversioned++
		}
	}
	if unversioned > 0 {
		s.addGap(unversionedGap(rel, unversioned))
	}
}

// addAdvisories reports the vulnerabilities of one target: one finding for an advisory and a package, however
// many versions of the package are installed there. It returns how many findings that makes.
func (s *scan) addAdvisories(where core.Location, vulns []trivyx.Vulnerability) int {
	type key struct{ id, pkg string }
	var order []key
	merged := make(map[key]*core.Finding)
	versions := make(map[key][]string)
	for _, v := range vulns {
		k := key{v.VulnerabilityID, v.PkgName}
		versions[k] = append(versions[k], v.InstalledVersion)
		if existing, ok := merged[k]; ok {
			// Several versions of one package: the finding stands for the worst case.
			if severity := trivyx.VulnSeverity(v); severity.Rank() < existing.Severity.Rank() {
				existing.Severity = severity
			}
			if v.FixedVersion == "" {
				existing.FixAvailable = core.Bool(false)
				existing.Location.Fixed = ""
			}
			continue
		}
		location := where
		location.Package, location.Version, location.Fixed = v.PkgName, v.InstalledVersion, v.FixedVersion
		title := v.Title
		if title == "" {
			title = v.PkgName + " 의 알려진 취약점 " + v.VulnerabilityID
		}
		remediation := "아직 고쳐진 버전이 없어요. 이 패키지를 쓰지 않는 방법을 찾거나, 영향을 받는 기능을 쓰는지 확인해 주세요."
		if v.FixedVersion != "" {
			remediation = fmt.Sprintf("%s 을(를) %s 이상으로 올려 주세요.", v.PkgName, v.FixedVersion)
		}
		merged[k] = &core.Finding{
			Check:        checks.SCAVuln.ID,
			ID:           v.VulnerabilityID,
			Aliases:      v.VendorIDs,
			Kind:         core.KindVuln,
			Severity:     trivyx.VulnSeverity(v),
			Title:        title,
			Location:     location,
			Description:  v.Description,
			Remediation:  remediation,
			Refs:         append([]string{v.PrimaryURL}, v.References...),
			CWE:          v.CweIDs,
			FixAvailable: core.Bool(v.FixedVersion != ""),
			Confidence:   "high",
		}
		order = append(order, k)
	}
	for _, k := range order {
		finding := merged[k]
		if installed := distinct(versions[k]); len(installed) > 1 {
			finding.Location.Version = strings.Join(installed, ", ")
			finding.Evidence = fmt.Sprintf("이 파일에 %s 이(가) %d가지 버전으로 들어 있어요: %s", k.pkg, len(installed), strings.Join(installed, ", "))
		}
		s.res.Add(*finding)
	}
	return len(order)
}

// distinct returns the different values of a list, sorted.
func distinct(list []string) []string {
	seen := make(map[string]bool, len(list))
	var out []string
	for _, v := range list {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}
