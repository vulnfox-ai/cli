package discover

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
	"go.yaml.in/yaml/v3"
)

// Notes say how complete a parse is. Anything above zero makes the file "partial".
type Notes struct {
	DirectOnly  bool // the file lists direct dependencies only (pom.xml)
	Unresolved  int  // dependencies without a version that can be read here (parent, BOM, ${prop}, range)
	NonRegistry int  // git, path, URL or file dependencies: not checkable by name and version
	Unpinned    int  // requirements lines without == (ranges, -e, URLs)
}

// Partial reports whether some dependencies were left out.
func (n Notes) Partial() bool {
	return n.DirectOnly || n.Unresolved > 0 || n.NonRegistry > 0 || n.Unpinned > 0
}

// ErrMalformed is returned when a file cannot be read in its format.
var ErrMalformed = errors.New("malformed")

// Parse reads a Local format into unique, sorted package URLs.
func Parse(format string, data []byte) ([]string, Notes, error) {
	var purls []string
	var n Notes
	var err error
	switch format {
	case "pom":
		purls, n, err = parsePom(data)
	case "gradle-lockfile":
		purls, err = parseGradleLock(data)
	case "yarn-lock":
		purls, n, err = parseYarn(data)
	case "pnpm-lock":
		purls, n, err = parsePnpm(data)
	case "uv-lock":
		purls, n, err = parseUv(data)
	case "pipfile-lock":
		purls, n, err = parsePipfileLock(data)
	default:
		return nil, n, fmt.Errorf("unknown local format %q", format)
	}
	if err != nil {
		return nil, n, err
	}
	slices.Sort(purls)
	return slices.Compact(purls), n, nil
}

// --- package URLs ----------------------------------------------------------------------------

func esc(s string) string { return strings.ReplaceAll(url.PathEscape(s), "@", "%40") }

func npmPURL(name, version string) string {
	parts := strings.Split(name, "/")
	for i := range parts {
		parts[i] = esc(parts[i])
	}
	return "pkg:npm/" + strings.Join(parts, "/") + "@" + esc(version)
}

func pypiPURL(name, version string) string {
	return "pkg:pypi/" + esc(strings.ToLower(name)) + "@" + esc(version)
}

func mavenPURL(group, artifact, version string) string {
	return "pkg:maven/" + esc(group) + "/" + esc(artifact) + "@" + esc(version)
}

var plainVersion = regexp.MustCompile(`^[0-9][\w.+~-]*$`)

// --- Maven pom.xml ---------------------------------------------------------------------------

type pomDep struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
}

type pomProp struct {
	XMLName xml.Name
	Value   string `xml:",chardata"`
}

type pomFile struct {
	XMLName xml.Name `xml:"project"`
	GroupID string   `xml:"groupId"`
	Version string   `xml:"version"`
	Parent  struct {
		GroupID string `xml:"groupId"`
		Version string `xml:"version"`
	} `xml:"parent"`
	Properties struct {
		Entries []pomProp `xml:",any"`
	} `xml:"properties"`
	Deps []pomDep `xml:"dependencies>dependency"`
	Mgmt []pomDep `xml:"dependencyManagement>dependencies>dependency"`
}

var pomRef = regexp.MustCompile(`\$\{([^}]+)\}`)

// parsePom reads the direct dependencies of one pom.xml. Versions come from the dependency,
// the pom's own dependencyManagement or its properties; a version set by a parent pom or an
// imported BOM cannot be known without Maven and is counted as unresolved. Transitive
// dependencies are never listed (DirectOnly).
func parsePom(data []byte) ([]string, Notes, error) {
	n := Notes{DirectOnly: true}
	var p pomFile
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	if err := dec.Decode(&p); err != nil {
		return nil, n, ErrMalformed
	}
	props := map[string]string{}
	for _, e := range p.Properties.Entries {
		props[e.XMLName.Local] = strings.TrimSpace(e.Value)
	}
	group := firstNonEmpty(p.GroupID, p.Parent.GroupID)
	version := firstNonEmpty(p.Version, p.Parent.Version)
	for k, v := range map[string]string{
		"project.groupId": group, "pom.groupId": group, "groupId": group,
		"project.version": version, "pom.version": version, "version": version,
		"project.parent.version": p.Parent.Version, "project.parent.groupId": p.Parent.GroupID,
	} {
		if _, set := props[k]; !set && v != "" {
			props[k] = v
		}
	}
	resolve := func(s string) string {
		s = strings.TrimSpace(s)
		for range 5 {
			if !strings.Contains(s, "${") {
				break
			}
			s = pomRef.ReplaceAllStringFunc(s, func(m string) string {
				if v, ok := props[m[2:len(m)-1]]; ok {
					return v
				}
				return m
			})
		}
		return s
	}
	managed := map[string]string{}
	for _, d := range p.Mgmt {
		managed[resolve(d.GroupID)+":"+resolve(d.ArtifactID)] = d.Version
	}
	var out []string
	for _, d := range p.Deps {
		g, a := resolve(d.GroupID), resolve(d.ArtifactID)
		v := d.Version
		if strings.TrimSpace(v) == "" {
			v = managed[g+":"+a]
		}
		v = resolve(v)
		if g == "" || a == "" || strings.Contains(g+a, "${") || !plainVersion.MatchString(v) {
			n.Unresolved++
			continue
		}
		out = append(out, mavenPURL(g, a, v))
	}
	return out, n, nil
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x = strings.TrimSpace(x); x != "" {
			return x
		}
	}
	return ""
}

// --- Gradle lockfile -------------------------------------------------------------------------

// parseGradleLock reads gradle.lockfile ("group:artifact:version=configurations"), which
// Gradle writes with the full resolved tree (dependency locking).
func parseGradleLock(data []byte) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "empty=") {
			continue
		}
		coord, _, _ := strings.Cut(line, "=")
		parts := strings.Split(coord, ":")
		if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
			return nil, ErrMalformed
		}
		out = append(out, mavenPURL(parts[0], parts[1], parts[2]))
	}
	return out, sc.Err()
}

// --- yarn.lock (v1 and Berry) ----------------------------------------------------------------

// yarnName returns the package name of a yarn.lock spec ("lodash@^4", "@s/p@npm:^1",
// "alias@npm:real@^2") and whether it points at a registry version.
func yarnName(spec string) (string, bool) {
	spec = strings.Trim(strings.TrimSpace(spec), `"`)
	i := strings.Index(spec[min(1, len(spec)):], "@")
	if i < 0 {
		return "", false
	}
	i += min(1, len(spec))
	name, rest := spec[:i], spec[i+1:]
	if registryTarball(name, rest) {
		return name, true
	}
	for _, local := range []string{"workspace:", "link:", "portal:", "file:", "exec:", "git", "http:", "https:", "github:"} {
		if strings.HasPrefix(rest, local) || strings.Contains(rest, "#") {
			return name, false
		}
	}
	if r, ok := strings.CutPrefix(rest, "npm:"); ok {
		if j := strings.LastIndex(r, "@"); j > 0 {
			name = r[:j] // alias: the real package
		}
	}
	return name, true
}

// registryTarball reports whether a yarn spec points at the npm registry's own tarball of the
// same package ("left-pad@https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"). That is
// the registry package (pnpm locks it as left-pad@1.3.0); any other URL is not checked.
func registryTarball(name, rest string) bool {
	u, err := url.Parse(rest)
	if err != nil || u.Scheme != "https" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if u.Host != "registry.npmjs.org" && u.Host != "registry.yarnpkg.com" {
		return false
	}
	pkg, file, ok := strings.Cut(strings.TrimPrefix(u.Path, "/"), "/-/")
	if !ok || pkg != name || strings.Contains(file, "/") {
		return false
	}
	base := name[strings.LastIndex(name, "/")+1:]
	ver, ok := strings.CutSuffix(strings.TrimPrefix(file, base+"-"), ".tgz")
	return ok && strings.HasPrefix(file, base+"-") && plainVersion.MatchString(ver)
}

// yamlMapping reports whether data is one well-formed YAML mapping. Berry yarn.lock and
// pnpm-lock.yaml are YAML: the line readers below are fast but lenient, so a garbled file is
// refused here instead of being half read.
func yamlMapping(data []byte) bool {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return false
	}
	return len(doc.Content) == 1 && doc.Content[0].Kind == yaml.MappingNode
}

var berryMetadata = regexp.MustCompile(`(?m)^"?__metadata"?:`)

func parseYarn(data []byte) ([]string, Notes, error) {
	var n Notes
	if berryMetadata.Match(data) && !yamlMapping(data) {
		return nil, n, ErrMalformed
	}
	var out []string
	name, registry, inEntry, sawEntry := "", false, false, false
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Every entry has a version and every quote is closed: a file cut in the middle of
		// an entry or a line is refused, not read up to the cut.
		if strings.Count(line, `"`)%2 == 1 {
			return nil, n, ErrMalformed
		}
		if f := strings.TrimSpace(line); line[0] == ' ' && !strings.Contains(f, " ") && !strings.HasSuffix(f, ":") {
			return nil, n, ErrMalformed // a field is "key value", "key: value" or "key:"
		}
		if !strings.HasPrefix(line, " ") {
			if inEntry || !strings.HasSuffix(line, ":") {
				return nil, n, ErrMalformed
			}
			inEntry = true
			head := strings.TrimSuffix(line, ":")
			if strings.Trim(head, `"`) == "__metadata" {
				inEntry = false
				continue
			}
			sawEntry = true
			specs := strings.Split(head, ",")
			name, registry = yarnName(specs[0])
			if name == "" {
				return nil, n, ErrMalformed
			}
			// Workspaces are the project itself; patch: entries repeat a package listed on its own.
			if !registry && !strings.Contains(head, "@workspace:") && !strings.Contains(head, "@patch:") {
				n.NonRegistry++
			}
			continue
		}
		if !inEntry || strings.HasPrefix(line, "    ") {
			continue
		}
		field := strings.TrimSpace(line)
		var v string
		if s, ok := strings.CutPrefix(field, "version: "); ok {
			v = s
		} else if s, ok := strings.CutPrefix(field, "version "); ok {
			v = s
		} else {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"`)
		if registry && plainVersion.MatchString(v) {
			out = append(out, npmPURL(name, v))
		}
		inEntry = false
	}
	if err := sc.Err(); err != nil {
		return nil, n, err
	}
	if inEntry {
		return nil, n, ErrMalformed
	}
	if !sawEntry && len(bytes.TrimSpace(data)) > 0 && !bytes.Contains(data, []byte("__metadata")) {
		return nil, n, ErrMalformed
	}
	return out, n, nil
}

// --- pnpm-lock.yaml (v5, v6, v9) ------------------------------------------------------------

var pnpmVersion = regexp.MustCompile(`(?m)^lockfileVersion:\s*['"]?(\d+)`)

func parsePnpm(data []byte) ([]string, Notes, error) {
	var n Notes
	m := pnpmVersion.FindSubmatch(data)
	if m == nil || !yamlMapping(data) {
		return nil, n, ErrMalformed
	}
	v5 := string(m[1]) == "5" || len(m[1]) == 1 && m[1][0] < '5'
	var out []string
	inPackages := false
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, " ") {
			inPackages = strings.TrimSpace(line) == "packages:"
			continue
		}
		if !inPackages || strings.HasPrefix(line, "   ") || !strings.HasSuffix(line, ":") {
			continue
		}
		key := strings.Trim(strings.TrimSuffix(strings.TrimSpace(line), ":"), `'"`)
		key = strings.TrimPrefix(key, "/")
		if i := strings.Index(key, "("); i > 0 {
			key = key[:i] // peer suffix (v6+)
		}
		var name, ver string
		if v5 {
			i := strings.LastIndex(key, "/")
			if i <= 0 {
				n.NonRegistry++
				continue
			}
			name, ver = key[:i], key[i+1:]
			if j := strings.Index(ver, "_"); j > 0 {
				ver = ver[:j]
			}
		} else {
			i := strings.LastIndex(key, "@")
			if i <= 0 {
				n.NonRegistry++
				continue
			}
			name, ver = key[:i], key[i+1:]
		}
		// Unscoped npm names have no "/": that is a git host path or a tarball.
		unscopedPath := !strings.HasPrefix(name, "@") && strings.Contains(name, "/")
		if strings.Contains(key, ":") || unscopedPath || !plainVersion.MatchString(ver) {
			n.NonRegistry++ // file:, link:, git, tarball URLs
			continue
		}
		out = append(out, npmPURL(name, ver))
	}
	return out, n, sc.Err()
}

// --- uv.lock ---------------------------------------------------------------------------------

type uvLock struct {
	Version int `toml:"version"`
	Package []struct {
		Name    string         `toml:"name"`
		Version string         `toml:"version"`
		Source  map[string]any `toml:"source"`
	} `toml:"package"`
}

// parseUv reads uv.lock as TOML (a broken file fails instead of being half read). Every
// resolved package is listed, transitive ones included. Packages from a registry are checked;
// the project itself and local members (editable, virtual, directory, path) are not
// dependencies to report; git and URL sources cannot be checked by name and version.
func parseUv(data []byte) ([]string, Notes, error) {
	var n Notes
	var lock uvLock
	if err := toml.Unmarshal(data, &lock); err != nil || lock.Version < 1 {
		return nil, n, ErrMalformed
	}
	var out []string
	for _, p := range lock.Package {
		if p.Name == "" {
			return nil, n, ErrMalformed
		}
		switch {
		case p.Source == nil || p.Source["registry"] != nil:
			if plainVersion.MatchString(p.Version) {
				out = append(out, pypiPURL(p.Name, p.Version))
			} else {
				n.Unresolved++
			}
		case p.Source["git"] != nil || p.Source["url"] != nil:
			n.NonRegistry++
		default:
			// editable, virtual, directory or path: the project itself or a local member
		}
	}
	return out, n, nil
}

// --- Pipfile.lock ----------------------------------------------------------------------------

type pipfileEntry struct {
	Version  string `json:"version"`
	Path     string `json:"path"`
	Editable bool   `json:"editable"`
}

// parsePipfileLock reads both sections of Pipfile.lock (it lists the whole resolved tree).
// Local paths and editable installs are the project or its members, like in uv.lock; git and
// file URLs have no version to check.
func parsePipfileLock(data []byte) ([]string, Notes, error) {
	var n Notes
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, n, ErrMalformed
	}
	if _, ok := doc["_meta"]; !ok {
		return nil, n, ErrMalformed
	}
	var out []string
	for _, section := range []string{"default", "develop"} {
		var pkgs map[string]pipfileEntry
		if raw, ok := doc[section]; ok {
			if err := json.Unmarshal(raw, &pkgs); err != nil {
				return nil, n, ErrMalformed
			}
		}
		for name, p := range pkgs {
			v := strings.TrimPrefix(p.Version, "==")
			switch {
			case plainVersion.MatchString(v):
				out = append(out, pypiPURL(name, v))
			case p.Version == "" && (p.Path != "" || p.Editable):
				// local member: nothing to check
			default:
				n.NonRegistry++ // git or file URL
			}
		}
	}
	return out, n, nil
}

// --- requirements.txt ------------------------------------------------------------------------

var reqPinned = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]*\])?\s*==\s*[^\s;,]+`)

// RequirementsCount counts pinned (==) and unpinned requirement lines. The API checks only
// pinned ones; option lines (-r, -c, --index-url, --hash…) are ignored and includes are not
// followed (included files found in the tree are scanned on their own).
func RequirementsCount(data []byte) (pinned, unpinned int) {
	text := strings.ReplaceAll(string(data), "\\\r\n", " ")
	text = strings.ReplaceAll(text, "\\\n", " ")
	for line := range strings.SplitSeq(text, "\n") {
		if i := strings.Index(line, " #"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "-e") && !strings.HasPrefix(line, "--editable") {
			continue
		}
		if reqPinned.MatchString(line) {
			pinned++
		} else {
			unpinned++
		}
	}
	return pinned, unpinned
}
