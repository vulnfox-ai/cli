package discover

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// .gitignore support for the walk: files git ignores are not part of the repository, so they
// are not scanned (build output, generated or downloaded copies of lockfiles). The matcher
// follows gitignore(5): "#" comments, "!" negation, a trailing "/" for directories only, a
// "/" at the start or in the middle anchors the pattern to its .gitignore's directory, and
// "*", "?", "[…]" and "**" globs. The last matching pattern wins, deeper .gitignore files after
// higher ones, .git/info/exclude first. A file inside an ignored directory stays ignored (the
// walk does not enter the directory). The global excludes file (core.excludesFile) is not read.

type ignoreRule struct {
	base    string // directory of the .gitignore, relative to the repository root ("" = root)
	re      *regexp.Regexp
	negate  bool
	dirOnly bool
}

type ignorer struct {
	rules []ignoreRule
}

// maxIgnoreBytes caps one .gitignore (larger files are read up to the cap).
const maxIgnoreBytes = 1 << 20

// load adds the rules of one ignore file whose patterns are relative to base.
func (g *ignorer) load(file, base string) {
	f, err := os.Open(file)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return
	}
	sc := bufio.NewScanner(io.LimitReader(f, maxIgnoreBytes))
	for sc.Scan() {
		if r, ok := parseIgnoreLine(sc.Text(), base); ok {
			g.rules = append(g.rules, r)
		}
	}
}

func parseIgnoreLine(line, base string) (ignoreRule, bool) {
	line = strings.TrimSuffix(line, "\r")
	// Trailing spaces are ignored unless escaped with a backslash.
	for strings.HasSuffix(line, " ") && !strings.HasSuffix(line, `\ `) {
		line = line[:len(line)-1]
	}
	if line == "" || strings.HasPrefix(line, "#") {
		return ignoreRule{}, false
	}
	r := ignoreRule{base: base}
	if strings.HasPrefix(line, "!") {
		r.negate, line = true, line[1:]
	} else if strings.HasPrefix(line, `\!`) || strings.HasPrefix(line, `\#`) {
		line = line[1:]
	}
	if strings.HasSuffix(line, "/") {
		r.dirOnly, line = true, strings.TrimRight(line, "/")
	}
	if line == "" {
		return ignoreRule{}, false
	}
	anchored := strings.Contains(line, "/")
	line = strings.TrimPrefix(line, "/")
	expr := globRegexp(line)
	if !anchored {
		expr = `(?:.*/)?` + expr
	}
	re, err := regexp.Compile(`^` + expr + `$`)
	if err != nil {
		return ignoreRule{}, false
	}
	r.re = re
	return r, true
}

// globRegexp turns a gitignore glob into a regular expression (without anchors).
func globRegexp(glob string) string {
	var b strings.Builder
	for i := 0; i < len(glob); i++ {
		c := glob[i]
		switch {
		case c == '*' && strings.HasPrefix(glob[i:], "**/") && (i == 0 || glob[i-1] == '/'):
			b.WriteString(`(?:.*/)?`) // "**/" : any number of directories, none included
			i += 2
		case c == '*' && glob[i:] == "**" && i > 0 && glob[i-1] == '/':
			b.WriteString(`.*`) // trailing "/**": everything inside
			i++
		case c == '*':
			b.WriteString(`[^/]*`)
		case c == '?':
			b.WriteString(`[^/]`)
		case c == '\\' && i+1 < len(glob):
			i++
			b.WriteString(regexp.QuoteMeta(string(glob[i])))
		case c == '[':
			j := strings.IndexByte(glob[i+1:], ']')
			if j < 0 {
				b.WriteString(`\[`)
				continue
			}
			class := glob[i+1 : i+1+j]
			if strings.HasPrefix(class, "!") {
				class = "^" + class[1:]
			}
			b.WriteString("[" + strings.ReplaceAll(class, `\`, `\\`) + "]")
			i += j + 1
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	return b.String()
}

// ignored reports whether rel (relative to the repository root, forward slashes) is ignored.
func (g *ignorer) ignored(rel string, isDir bool) bool {
	if g == nil {
		return false
	}
	out := false
	for _, r := range g.rules {
		sub := rel
		if r.base != "" {
			s, ok := strings.CutPrefix(rel, r.base+"/")
			if !ok {
				continue
			}
			sub = s
		}
		if r.dirOnly && !isDir {
			continue
		}
		if r.re.MatchString(sub) {
			out = !r.negate
		}
	}
	return out
}

// RepoRoot returns the root of the git work tree that holds dir (the nearest directory with a
// .git entry), or "" when dir is not inside one.
func RepoRoot(dir string) string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return ""
	}
	for {
		if _, err := os.Lstat(filepath.Join(abs, ".git")); err == nil {
			return abs
		}
		parent := filepath.Dir(abs)
		if parent == abs {
			return ""
		}
		abs = parent
	}
}

// newIgnorer loads .git/info/exclude and the .gitignore files of the directories above the walk
// root up to the repository root; rootRel is the walk root relative to the repository root. The
// walk loads the .gitignore of each directory it enters, the root's included.
func newIgnorer(repo, rootRel string) *ignorer {
	g := &ignorer{}
	g.load(filepath.Join(repo, ".git", "info", "exclude"), "")
	if rootRel == "" {
		return g
	}
	g.load(filepath.Join(repo, ".gitignore"), "")
	parts := strings.Split(rootRel, "/")
	for i := 1; i < len(parts); i++ {
		dir := strings.Join(parts[:i], "/")
		g.load(filepath.Join(repo, filepath.FromSlash(dir), ".gitignore"), dir)
	}
	return g
}

// isGitDirEntry reports a .git directory or file (a submodule or worktree has a file).
func isGitDirEntry(dir string) bool {
	_, err := os.Lstat(filepath.Join(dir, ".git"))
	return err == nil
}
