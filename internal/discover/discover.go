// Package discover finds dependency files in a directory tree for `vulnfox scan` without
// arguments, and reads the formats the API does not parse itself into package URLs.
//
// The walk never follows symbolic links (it cannot leave the tree through one), never enters
// installed dependencies, VCS metadata or virtual environments, and never runs project code
// (no npm, mvn, gradle, pip or go commands): it only reads files.
package discover

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// Mode says how a manifest is checked.
type Mode int

const (
	// Upload sends the file as is to /v1/scan (formats the API parses).
	Upload Mode = iota
	// Local parses the file here and sends only package URLs.
	Local
)

func (m Mode) String() string {
	if m == Local {
		return "local"
	}
	return "upload"
}

// Manifest is a dependency file found in the tree.
type Manifest struct {
	Path   string // relative to the root, with forward slashes
	Format string // e.g. "package-lock", "pom", "yarn-lock"
	Mode   Mode
}

// Skip is a file or directory that was seen but is not scanned, with a reason code:
// no_lockfile, unsupported, symlink or unreadable.
type Skip struct {
	Path   string
	Reason string
	Format string // what it looks like (package.json, csproj…), when known
}

// Result is what Walk found. Truncated is true when the walk stopped at a limit: the result
// is then incomplete and must not be reported as clean.
type Result struct {
	Manifests []Manifest
	Skipped   []Skip
	Truncated bool
}

// Limits of a walk (variables so tests can lower them).
var (
	MaxEntries   = 200_000 // directory entries visited
	MaxManifests = 1_000   // dependency files kept
)

// skipDirs are never entered: VCS metadata, installed dependencies, virtual environments,
// caches and build output that holds copies of manifests.
var skipDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true, ".jj": true,
	"node_modules": true, "bower_components": true, "jspm_packages": true, ".yarn": true, ".pnpm-store": true,
	"vendor": true, ".venv": true, "venv": true, ".tox": true, ".nox": true, "__pycache__": true,
	"site-packages": true, ".mypy_cache": true, ".pytest_cache": true, ".ruff_cache": true,
	".gradle": true, ".m2": true, "target": true, ".terraform": true, ".cache": true,
}

// upload: formats /v1/scan parses (the API picks the parser from the file name or content).
var uploadNames = map[string]string{
	"package-lock.json":   "package-lock",
	"npm-shrinkwrap.json": "package-lock",
	"poetry.lock":         "poetry-lock",
	"go.mod":              "go-mod",
	"Cargo.lock":          "cargo-lock",
	"Gemfile.lock":        "gemfile-lock",
	"composer.lock":       "composer-lock",
	"bom.json":            "cyclonedx",
}

// local: formats read here (see parse.go).
var localNames = map[string]string{
	"pom.xml":                     "pom",
	"gradle.lockfile":             "gradle-lockfile",
	"buildscript-gradle.lockfile": "gradle-lockfile",
	"settings-gradle.lockfile":    "gradle-lockfile",
	"yarn.lock":                   "yarn-lock",
	"pnpm-lock.yaml":              "pnpm-lock",
	"uv.lock":                     "uv-lock",
	"Pipfile.lock":                "pipfile-lock",
}

// Manifests that only list ranges: checkable once there is a lockfile. The value is the
// ecosystem group whose lockfiles cover them.
var needsLock = map[string]string{
	"package.json":     "node",
	"pyproject.toml":   "python",
	"Pipfile":          "pipfile",
	"setup.py":         "python",
	"setup.cfg":        "python",
	"build.gradle":     "gradle",
	"build.gradle.kts": "gradle",
	"Cargo.toml":       "cargo",
	"Gemfile":          "ruby",
	"composer.json":    "php",
}

// Lockfiles of each group. Node, Python, Cargo, Ruby and PHP workspaces keep one lockfile at
// the top, so a lockfile in the same directory or any parent covers a manifest; Gradle and
// Pipenv lock per directory.
var lockGroup = map[string]string{
	"package-lock.json": "node", "npm-shrinkwrap.json": "node", "yarn.lock": "node", "pnpm-lock.yaml": "node",
	"poetry.lock": "python", "uv.lock": "python", "Pipfile.lock": "python",
	"gradle.lockfile": "gradle", // buildscript- and settings- lockfiles lock plugins, not the build's dependencies
	"Cargo.lock":      "cargo", "Gemfile.lock": "ruby", "composer.lock": "php",
}

var sameDirOnly = map[string]bool{"gradle": true, "pipfile": true}

// LegacyGradleLocks is the format of a gradle/dependency-locks directory (Gradle 4.8 to 5.x
// wrote one <configuration>.lockfile per configuration there; Gradle 6+ writes gradle.lockfile).
// The directory is one manifest: its files repeat most coordinates, and checking them one by one
// would cost one scan per configuration.
const LegacyGradleLocks = "gradle-legacy-locks"

// isLegacyGradleLocks reports a gradle/dependency-locks directory (rel path, forward slashes).
func isLegacyGradleLocks(rel string) bool {
	return path.Base(rel) == "dependency-locks" && path.Base(path.Dir(rel)) == "gradle"
}

// Recognized but not supported yet.
var unsupportedNames = map[string]string{
	"packages.lock.json":        "nuget",
	"packages.config":           "nuget",
	"Directory.Packages.props":  "nuget",
	"build.sbt":                 "sbt",
	"Package.resolved":          "swift",
	"Podfile.lock":              "cocoapods",
	"mix.lock":                  "hex",
	"pubspec.lock":              "pub",
	"deno.lock":                 "deno",
	"bun.lock":                  "bun",
	"bun.lockb":                 "bun",
	"libs.versions.toml":        "gradle-catalog",
	"conda-lock.yml":            "conda",
	"environment.yml":           "conda",
	"gradle-wrapper.properties": "",
}

// Classify returns how a file name is handled: ok with a mode for scannable files, or a skip
// reason ("unsupported", "needs_lock:<group>") and a format label. Empty reason and !ok means
// the file is not a dependency file.
func Classify(dir, name string) (format string, mode Mode, ok bool, reason string) {
	if f, found := uploadNames[name]; found {
		return f, Upload, true, ""
	}
	if f, found := localNames[name]; found {
		return f, Local, true, ""
	}
	lower := strings.ToLower(name)
	if strings.HasSuffix(name, ".lockfile") && isLegacyGradleLocks(dir) {
		return "gradle-lockfile", Local, true, "" // one file of a legacy lock directory, given by hand
	}
	if strings.HasSuffix(lower, ".txt") && (strings.HasPrefix(lower, "requirements") || path.Base(dir) == "requirements") {
		return "requirements", Upload, true, ""
	}
	if strings.HasSuffix(lower, ".cdx.json") {
		return "cyclonedx", Upload, true, ""
	}
	if strings.HasSuffix(lower, ".spdx.json") {
		return "spdx", Upload, true, ""
	}
	if g, found := needsLock[name]; found {
		return name, 0, false, "needs_lock:" + g
	}
	if f, found := unsupportedNames[name]; found {
		if f == "" {
			return "", 0, false, ""
		}
		return f, 0, false, "unsupported"
	}
	for _, ext := range []string{".csproj", ".fsproj", ".vbproj"} {
		if strings.HasSuffix(lower, ext) {
			return "nuget", 0, false, "unsupported"
		}
	}
	return "", 0, false, ""
}

// Walk finds dependency files under root. Errors reading a directory are recorded as
// skipped ("unreadable") and the walk goes on; only a missing or unreadable root fails.
func Walk(root string) (*Result, error) {
	if _, err := os.Stat(root); err != nil {
		return nil, err
	}
	res := &Result{}
	locks := map[string]map[string]bool{} // dir -> lock groups present
	type pending struct{ dir, file, group, format string }
	var needs []pending
	entries := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if err != nil {
			if p == root {
				return err
			}
			res.Skipped = append(res.Skipped, Skip{Path: rel, Reason: "unreadable"})
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		entries++
		if entries > MaxEntries || len(res.Manifests) >= MaxManifests {
			res.Truncated = true
			return fs.SkipAll
		}
		name := d.Name()
		dir := path.Dir(rel)
		if d.Type()&fs.ModeSymlink != 0 {
			// Not followed. Report links that look like dependency files or directories.
			_, _, ok, reason := Classify(dir, name)
			st, statErr := os.Stat(p)
			if ok || reason != "" || (statErr == nil && st.IsDir() && !skipDirs[name]) {
				res.Skipped = append(res.Skipped, Skip{Path: rel, Reason: "symlink"})
			}
			return nil
		}
		if d.IsDir() {
			if p != root && (skipDirs[name] || isVirtualenv(p)) {
				return fs.SkipDir
			}
			if p != root && isLegacyGradleLocks(rel) {
				if hasLockfiles(p) {
					project := path.Dir(path.Dir(rel))
					if locks[project] == nil {
						locks[project] = map[string]bool{}
					}
					locks[project]["gradle"] = true
					res.Manifests = append(res.Manifests, Manifest{Path: rel, Format: LegacyGradleLocks, Mode: Local})
				}
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		format, mode, ok, reason := Classify(dir, name)
		if g, found := lockGroup[name]; found {
			if locks[dir] == nil {
				locks[dir] = map[string]bool{}
			}
			locks[dir][g] = true
			if name == "Pipfile.lock" {
				locks[dir]["pipfile"] = true
			}
		}
		if base := strings.ToLower(name); strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt") {
			if locks[dir] == nil {
				locks[dir] = map[string]bool{}
			}
			locks[dir]["python"] = true
		}
		switch {
		case ok:
			res.Manifests = append(res.Manifests, Manifest{Path: rel, Format: format, Mode: mode})
		case strings.HasPrefix(reason, "needs_lock:"):
			needs = append(needs, pending{dir, rel, strings.TrimPrefix(reason, "needs_lock:"), format})
		case reason != "":
			res.Skipped = append(res.Skipped, Skip{Path: rel, Reason: reason, Format: format})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	// A manifest without a lockfile that covers it: its versions are ranges, nothing to check.
	for _, n := range needs {
		if covered(locks, n.dir, n.group) {
			continue
		}
		res.Skipped = append(res.Skipped, Skip{Path: n.file, Reason: "no_lockfile", Format: n.format})
	}
	slices.SortFunc(res.Skipped, func(a, b Skip) int { return strings.Compare(a.Path, b.Path) })
	return res, nil
}

func covered(locks map[string]map[string]bool, dir, group string) bool {
	for {
		if locks[dir][group] {
			return true
		}
		if sameDirOnly[group] || dir == "." || dir == "/" || dir == "" {
			return false
		}
		dir = path.Dir(dir)
	}
}

// hasLockfiles reports a directory with at least one regular *.lockfile.
func hasLockfiles(dir string) bool {
	files, _ := LegacyLockfiles(dir)
	return len(files) > 0
}

// MaxLegacyLockfiles caps the files read from one gradle/dependency-locks directory.
var MaxLegacyLockfiles = 200

// LegacyLockfiles lists the regular *.lockfile files of a gradle/dependency-locks directory,
// sorted (symbolic links are not followed).
func LegacyLockfiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".lockfile") {
			out = append(out, filepath.Join(dir, e.Name()))
			if len(out) >= MaxLegacyLockfiles {
				break
			}
		}
	}
	return out, nil
}

// ReadLegacyLocks reads the lockfiles of a gradle/dependency-locks directory as one Gradle
// lockfile, up to maxBytes in total.
func ReadLegacyLocks(dir string, maxBytes int64) ([]byte, error) {
	files, err := LegacyLockfiles(dir)
	if err != nil {
		return nil, err
	}
	var out []byte
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		if int64(len(out)+len(b)+1) > maxBytes {
			return nil, ErrTooLarge
		}
		out = append(append(out, b...), '\n')
	}
	return out, nil
}

// ErrTooLarge is returned when a dependency file is over the API's size limit.
var ErrTooLarge = errors.New("too_large")

// isVirtualenv reports a Python virtual environment with any name (it has pyvenv.cfg).
func isVirtualenv(dir string) bool {
	st, err := os.Lstat(filepath.Join(dir, "pyvenv.cfg"))
	return err == nil && st.Mode().IsRegular()
}
