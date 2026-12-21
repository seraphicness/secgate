package trivy

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/seraphicness/secgate/internal/config"
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/lockfiles"
	"github.com/seraphicness/secgate/internal/textenc"
	"github.com/seraphicness/secgate/internal/trivyx"
)

// inventory is secgate's own list of what is in the tree, taken before Trivy runs. Trivy's reports are held
// against it: whatever is listed here and missing there was not examined.
type inventory struct {
	// files and bytes count the regular files of the project (everything that is not foreign).
	files int
	bytes int64
	// unreadable lists files and folders of the project that could not be opened. Trivy passes over them
	// without a word.
	unreadable []string
	// binary counts files of the project the secret scan leaves out as binary data.
	binary int
	// wide lists files of the project whose text is stored as UTF-16 or UTF-32.
	wide []wideFile
	// locks lists the dependency lock files the vulnerability scan has to account for.
	locks []lockFile
	// jars lists JAR-like archives.
	jars []string
	// sboms lists the files that are lists of packages by their name (isSBOM). No scan reads them (leftOut).
	sboms []string
	// charts lists the Chart.yaml of each Helm chart that is not part of another chart; chartArchives, the
	// archives that hold a chart.
	charts, chartArchives []string
	// inputs lists every file the configuration scan reads — also files that are not the project's (a
	// downloaded Terraform module): Trivy reads them all the same. markers maps those of them that hold
	// "ignore" rules to how many.
	inputs  []string
	markers map[string]int
	// tooBig lists files that may hold such rules and are too large to be looked at as a whole.
	tooBig []string
	// subRoots lists folders Trivy leaves out when it scans the folder above them (see isSubRoot).
	subRoots []string
	// kept holds the names of tool folders (config.ToolFolders) of which at least one holds something of the
	// project. Folders with any other of those names are left out of every scan.
	kept map[string]bool
	// dockerfiles lists the container build files the configuration scan has to account for.
	dockerfiles []string
	// plans lists the Terraform plans, and the files named like one that cannot be read as one. Each is
	// examined by itself (plans.go).
	plans []planFile
}

// wideFile is a text file stored in a wide encoding.
type wideFile struct {
	path string
	enc  textenc.Encoding
	size int64
}

// lockFile is a dependency lock file.
type lockFile struct {
	path   string
	format lockfiles.Format
}

const (
	// binaryHead is how many bytes Trivy's secret scan looks at to decide that a file is binary data, and
	// minSecretSize the size below which it does not read a file at all (pkg/fanal/utils.IsBinary and
	// pkg/fanal/analyzer/secret in the pinned version).
	binaryHead    = 300
	minSecretSize = 10
	// maxMarkerFile bounds the files in which "ignore" rules are counted and disarmed: they are read as a whole.
	maxMarkerFile = 64 << 20
	// maxChartArchive is the size above which Trivy does not take an archive for a Helm chart, and
	// maxChartSniff how much of an unpacked archive is looked through for a chart.
	maxChartArchive = 209_715_200
	maxChartSniff   = 256 << 20
	maxChartEntries = 20000
)

// skippable lists the tool folder names Trivy is told to leave out: no folder of such a name holds anything of
// the project. keep names what must not be left out even so.
func (inv *inventory) skippable(keep ...string) []string {
	var names []string
	for _, name := range config.ToolFolders {
		if !inv.kept[name] && !slices.Contains(keep, name) {
			names = append(names, name)
		}
	}
	return names
}

// takeInventory walks the tree. It opens every file of the project once: that is the only way to learn what
// Trivy will not be able to open.
func takeInventory(ctx context.Context, env *engine.Env) (*inventory, error) {
	w := &walker{
		ctx: ctx, env: env, buf: make([]byte, 256<<10),
		inv: &inventory{markers: make(map[string]int), kept: make(map[string]bool)},
	}
	if err := w.walk(""); err != nil {
		return nil, err
	}
	// Tool folders that hold nothing of the project were passed by. Trivy reads them all the same when their
	// name cannot be left out: because another folder of that name does hold something of the project, or —
	// for the configuration scan — because Terraform keeps the modules it downloaded there.
	for len(w.deferred) > 0 {
		folders := w.deferred
		w.deferred = nil
		for _, dir := range folders {
			if name := path.Base(dir); name == terraformData || w.inv.kept[name] {
				if err := w.walk(dir); err != nil {
					return nil, err
				}
			}
		}
	}
	inv := w.inv
	sort.Strings(inv.unreadable)
	sort.Strings(inv.inputs)
	sort.Strings(inv.subRoots)
	sort.Strings(inv.jars)
	sort.Strings(inv.sboms)
	sort.Strings(inv.dockerfiles)
	sort.Slice(inv.plans, func(i, j int) bool { return inv.plans[i].path < inv.plans[j].path })
	sort.Slice(inv.locks, func(i, j int) bool { return inv.locks[i].path < inv.locks[j].path })
	sort.Slice(inv.wide, func(i, j int) bool { return inv.wide[i].path < inv.wide[j].path })
	inv.charts, inv.chartArchives = outermostCharts(inv.charts, inv.chartArchives)
	return inv, nil
}

// terraformData is the folder in which Terraform keeps downloaded modules. The configuration scan reads it.
const terraformData = ".terraform"

// outermostCharts drops what belongs to another chart: a chart below a chart's folder is a part of it (a
// sub-chart), and so is an archive there.
func outermostCharts(charts, archives []string) (outer, loose []string) {
	sort.Strings(charts)
	sort.Strings(archives)
	inside := func(file string) bool {
		for _, chart := range outer {
			if dir := path.Dir(chart); dir == "." || strings.HasPrefix(file, dir+"/") {
				return true
			}
		}
		return false
	}
	// Sorted, a chart comes after every chart whose folder is above its own… except when a sibling folder
	// sorts in between, so shorter paths go first.
	sort.SliceStable(charts, func(i, j int) bool { return strings.Count(charts[i], "/") < strings.Count(charts[j], "/") })
	for _, chart := range charts {
		if !inside(chart) {
			outer = append(outer, chart)
		}
	}
	sort.Strings(outer)
	for _, archive := range archives {
		if !inside(archive) {
			loose = append(loose, archive)
		}
	}
	return outer, loose
}

type walker struct {
	ctx context.Context
	env *engine.Env
	inv *inventory
	// deferred are tool folders that hold nothing of the project. Whether Trivy reads them is known only when
	// the walk is over (see takeInventory).
	deferred []string
	buf      []byte
}

// walk visits the folder at start ("" is the tree) and everything below it.
func (w *walker) walk(start string) error {
	top := filepath.Join(w.env.Root, filepath.FromSlash(start))
	return filepath.WalkDir(top, func(p string, d fs.DirEntry, err error) error {
		if cancelled := w.ctx.Err(); cancelled != nil {
			return cancelled
		}
		rel, relErr := filepath.Rel(w.env.Root, p)
		if relErr != nil {
			return relErr
		}
		rel = filepath.ToSlash(rel)
		if rel == "." {
			if err != nil {
				return fmt.Errorf("검사 대상 폴더를 읽지 못했어요: %w", err)
			}
			return nil
		}
		isDir := d != nil && d.IsDir()
		if err != nil {
			// A folder that cannot be listed, or an entry about which nothing can be learned.
			w.unreadable(rel, isDir)
			if isDir {
				return fs.SkipDir
			}
			return nil
		}
		switch {
		case isDir:
			return w.dir(rel, d.Name(), p == top)
		case d.Type().IsRegular():
			w.file(rel, d)
		}
		// Links and special files are not followed and not read, by Trivy as little as here.
		return nil
	})
}

func (w *walker) unreadable(rel string, isDir bool) {
	foreign := w.env.Foreign(rel)
	if isDir {
		foreign = w.env.ForeignDir(rel)
	}
	if !foreign {
		w.inv.unreadable = append(w.inv.unreadable, rel)
	}
}

func (w *walker) dir(rel, name string, isStart bool) error {
	if name == ".git" {
		return fs.SkipDir
	}
	if isSubRoot(rel) {
		w.inv.subRoots = append(w.inv.subRoots, rel)
	}
	if !isStart && slices.Contains(config.ToolFolders, name) {
		if w.env.ForeignDir(rel) {
			w.deferred = append(w.deferred, rel)
			return fs.SkipDir
		}
		w.inv.kept[name] = true
	}
	return nil
}

// isSubRoot reports whether Trivy leaves the folder at rel out. It never enters a folder called "dev", "proc"
// or "sys" that lies directly in the folder it was told to scan (defaultSkipDirs in pkg/fanal/walker of the
// pinned version: on a whole machine these are not files). Such a folder is scanned on its own; a folder of one
// of these names directly inside it is then left out again, and so on.
func isSubRoot(rel string) bool {
	for _, segment := range strings.Split(rel, "/") {
		if segment != "dev" && segment != "proc" && segment != "sys" {
			return false
		}
	}
	return true
}

func (w *walker) file(rel string, d fs.DirEntry) {
	inv := w.inv
	foreign := w.env.Foreign(rel)
	input := configInput(rel)
	if foreign && !input {
		return
	}
	failed := func() {
		if !foreign {
			inv.unreadable = append(inv.unreadable, rel)
		}
	}
	info, err := d.Info()
	if err != nil {
		failed()
		return
	}
	size := info.Size()
	f, err := w.env.Open(rel)
	if err != nil {
		failed()
		return
	}
	defer f.Close()
	head := w.buf[:textenc.HeadSize]
	n, err := io.ReadFull(f, head)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		failed()
		return
	}
	head = head[:n]

	if !foreign {
		inv.files++
		inv.bytes += size
		if size >= minSecretSize {
			if enc, ok := textenc.Detect(head); ok {
				inv.wide = append(inv.wide, wideFile{path: rel, enc: enc, size: size})
			} else if looksBinary(head[:min(len(head), binaryHead)]) && path.Ext(rel) != ".pyc" {
				// Trivy reads the printable parts of compiled Python files, and of nothing else that is binary.
				inv.binary++
			}
		}
	}
	if input {
		inv.inputs = append(inv.inputs, rel)
		rules, tooBig, err := countMarkers(f, size, w.buf)
		switch {
		case err != nil:
			failed()
			return
		case tooBig:
			inv.tooBig = append(inv.tooBig, rel)
		case rules > 0:
			inv.markers[rel] = rules
		}
	}
	if w.env.Excluded(rel) {
		return
	}
	// From here on: what the vulnerability and configuration scans have to account for.
	if format, ok := lockfiles.Recognise(rel); ok {
		inv.locks = append(inv.locks, lockFile{path: rel, format: format})
	}
	base := path.Base(rel)
	if isSBOM(rel) {
		inv.sboms = append(inv.sboms, rel)
	}
	switch {
	case isJAR(base):
		inv.jars = append(inv.jars, rel)
	case base == "Chart.yaml":
		inv.charts = append(inv.charts, rel)
	case isArchiveName(base) && size <= maxChartArchive:
		if holdsChart(f) {
			inv.chartArchives = append(inv.chartArchives, rel)
		}
	}
	if isDockerfile(base) {
		inv.dockerfiles = append(inv.dockerfiles, rel)
	}
	plan, isPlan, err := sniffPlan(base, f, size)
	switch {
	case err != nil:
		failed()
	case isPlan && plan.unfit == planUnreadable && isDockerfile(base):
		// "Dockerfile.tfplan" that is no plan: a container build file, and accounted for as one.
	case isPlan:
		plan.path = rel
		inv.plans = append(inv.plans, plan)
	}
}

// looksBinary is the test Trivy's secret scan applies to the first bytes of a file
// (pkg/fanal/utils.IsBinary in the pinned version): any of these control characters makes the file binary data.
func looksBinary(head []byte) bool {
	for _, b := range head {
		if b < 7 || b == 11 || (13 < b && b < 27) || (27 < b && b < 0x20) || b == 0x7f {
			return true
		}
	}
	return false
}

// configInput reports whether Trivy's configuration scan reads the file at rel. The rule is the union of what
// its analyzers ask for (the Required functions in pkg/fanal/analyzer/config of the pinned version), widened
// where that keeps it simple. Widening is harmless: a file taken for an input without being one costs a look at
// it. A file wrongly left out would be missing from the private copy — and the comparison of the two scans
// reports that (mirror.go).
func configInput(rel string) bool {
	base := strings.ToLower(path.Base(rel))
	switch path.Ext(base) {
	case ".json", ".yaml", ".yml", // CloudFormation, Kubernetes, Azure, Helm, Terraform as JSON
		".tf", ".tfvars", ".tofu",
		".tpl", ".tar", ".tgz", ".gz": // Helm templates and chart archives
		return true
	}
	// (Ansible's files are not read, and no saved Terraform plan: those scanners are off — misconfigScanners.
	// A plan is handed to Trivy by itself, as it is.)
	return base == ".helmignore" || isDockerfileName(base)
}

// isDockerfileName reports whether a file name could be one Trivy reads as a container build file. It is wider
// than the rule (isDockerfile), for the list of what the private copy has to hold.
func isDockerfileName(base string) bool {
	base = strings.ToLower(base)
	return strings.Contains(base, "dockerfile") || strings.Contains(base, "containerfile")
}

// isDockerfile reports whether Trivy reads a file of this name as a container build file: by its own rule
// (pkg/fanal/analyzer/config/dockerfile in the pinned version: "Dockerfile", "Dockerfile.<x>", "<x>.Dockerfile",
// the same with "Containerfile", in any case) or by the pattern this provider adds (dockerfilePattern:
// "Dockerfile" followed by "-", "_" or "." and anything).
func isDockerfile(base string) bool {
	base = strings.ToLower(base)
	for _, name := range []string{"dockerfile", "containerfile"} {
		if path.Ext(base) == "."+name {
			return true
		}
		if rest, ok := strings.CutPrefix(base, name); ok && (rest == "" || strings.ContainsRune("-_.", rune(rest[0]))) {
			return true
		}
	}
	return false
}

// sbomSuffixes are the ends of the names Trivy takes for a list of packages in the CycloneDX or SPDX format
// (pkg/fanal/analyzer/sbom of the pinned version).
var sbomSuffixes = []string{".cdx", ".cdx.json", ".spdx", ".spdx.json"}

// isSBOM reports whether the file at rel is such a list by its name. Every file leftOut keeps from Trivy for
// being one is one here, so that each is reported (TestWhatIsLeftOutIsReported). Trivy's own rule leaves out
// the lists inside the metadata of an installed Python package; nothing reads those either when a folder is
// scanned.
func isSBOM(rel string) bool {
	for _, suffix := range sbomSuffixes {
		if strings.HasSuffix(rel, suffix) {
			return true
		}
	}
	return false
}

// isJAR reports whether a file is a Java archive. Trivy reads the libraries inside such archives when it
// examines an image, and not at all when it examines a folder.
func isJAR(base string) bool {
	switch strings.ToLower(path.Ext(base)) {
	case ".jar", ".war", ".ear", ".par":
		return true
	}
	return false
}

// isArchiveName reports whether Trivy looks into a file of this name for a Helm chart.
func isArchiveName(base string) bool {
	return strings.HasSuffix(base, ".tgz") || strings.HasSuffix(base, ".tar.gz")
}

// holdsChart reports whether an archive holds a Helm chart, by the test Trivy applies
// (pkg/iac/detection.IsHelmChartArchive in the pinned version): a file whose name ends in "Chart.yaml". An
// archive too large to look through is taken for a chart: it is then reported as examined only in part, which
// is the truth either way.
func holdsChart(f io.ReadSeeker) bool {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return false
	}
	unpacked, err := gzip.NewReader(f)
	if err != nil {
		return false
	}
	defer unpacked.Close()
	limited := &io.LimitedReader{R: unpacked, N: maxChartSniff}
	entries := tar.NewReader(limited)
	for i := 0; i < maxChartEntries; i++ {
		header, err := entries.Next()
		if err != nil {
			// The end, damage — or the limit, which shows as an archive cut short.
			return limited.N <= 0
		}
		if header.Typeflag == tar.TypeReg && strings.HasSuffix(header.Name, "Chart.yaml") {
			return true
		}
	}
	return true
}

// countMarkers counts the "ignore" rules in a file. tooBig is set instead when the file may hold rules and is
// too large to be read as a whole.
func countMarkers(f io.ReadSeeker, size int64, buf []byte) (rules int, tooBig bool, err error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, false, err
	}
	may, err := mayHoldMarker(f, buf)
	if err != nil || !may {
		return 0, false, err
	}
	if size > maxMarkerFile {
		return 0, true, nil
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, false, err
	}
	content, err := io.ReadAll(io.LimitReader(f, maxMarkerFile+1))
	if err != nil {
		return 0, false, err
	}
	if len(content) > maxMarkerFile {
		return 0, true, nil
	}
	return len(trivyx.Markers(content)), false, nil
}

// mayHoldMarker reads r to its end and reports whether it contains what every "ignore" rule contains.
func mayHoldMarker(r io.Reader, buf []byte) (bool, error) {
	kept := 0
	for {
		n, err := r.Read(buf[kept:])
		if n > 0 {
			piece := buf[:kept+n]
			if trivyx.MayHoldMarker(piece) {
				return true, nil
			}
			// The end of this piece is looked at again with the next one: a rule may lie across the boundary.
			kept = min(len(piece), trivyx.MarkerOverlap)
			copy(buf, piece[len(piece)-kept:])
		}
		switch {
		case errors.Is(err, io.EOF):
			return false, nil
		case err != nil:
			return false, err
		}
	}
}

// maxListed bounds how many findings of one kind of gap are reported one by one. What is beyond is counted in
// one more finding, so that a tree with thousands of them still produces a result that can be read.
const maxListed = 200

// reportInventory records what the walk itself found out.
func (s *scan) reportInventory() {
	inv := s.inv
	s.res.Stats["files"] = inv.files
	s.res.Stats["bytes"] = inv.bytes
	if !s.env.Tracking() {
		s.res.Note("Git 저장소가 아니라서 어떤 파일이 프로젝트의 것인지 Git 에 물어볼 수 없었어요. 도구가 채우는 폴더(%s)는 이름만 보고 검사에서 뺐어요.", strings.Join(config.ToolFolders, ", "))
	}
	for _, rel := range inv.unreadable {
		s.addGap(unreadableGap(rel))
	}
	if len(inv.unreadable) > 0 {
		s.res.Stats["unreadable"] = len(inv.unreadable)
	}
}
