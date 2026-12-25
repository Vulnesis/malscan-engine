package archive

import (
	"bytes"
	"path"
	"regexp"
	"strings"
)

var (
	pyImportRe = regexp.MustCompile(`(?m)(?:^|;)[ \t]*(?:from[ \t]+(\.*[\w.]*)[ \t]+import[ \t]+(\([^()]*\)?|[\w.*, \t]+)|import[ \t]+([\w., \t]+))`)
	// pyLoadRe is a module loaded by its name as a string.
	pyLoadRe      = regexp.MustCompile(`\b(?:__import__|import_module|run_module|run_path)\(\s*["']([\w./]+)["']`)
	backendPathRe = regexp.MustCompile(`(?m)^\s*backend-path\s*=\s*\[([^\]]*)\]`)
	buildSystemRe = regexp.MustCompile(`(?m)^\s*build-backend\s*=\s*["']([\w.]+)`)
)

// The longest module name and backend-path list that are followed. Ordinary code is far
// below them.
const (
	maxModuleBytes = 255
	maxModuleParts = 32
	maxBackendDirs = 32
)

// buildHookScripts are scripts at the root of a source distribution that a build back end runs.
var buildHookScripts = []string{"setup.py", "hatch_build.py", "pdm_build.py", "build.py"}

func isPyMetadata(rel string) bool {
	return rel == "PKG-INFO" || path.Base(rel) == "METADATA" && strings.HasSuffix(path.Dir(rel), ".dist-info")
}

// headers returns the header lines of a PKG-INFO or METADATA file. What follows them is the
// long description, which is documentation.
func headers(b []byte) []byte {
	for _, sep := range []string{"\n\n", "\r\n\r\n"} {
		if i := bytes.Index(b, []byte(sep)); i >= 0 {
			return b[:i+1]
		}
	}
	return b
}

// module marks the files that importing name, from a file in dir, would run: the module and the
// __init__.py of every package on the way to it.
func (r *reader) module(dir, name string) {
	if len(name) > maxModuleBytes || strings.Count(strings.TrimLeft(name, "."), ".") >= maxModuleParts || r.expired() {
		return
	}
	if key := dir + "\x00" + name; r.modules[key] {
		return
	} else {
		r.modules[key] = true
	}
	level := len(name) - len(strings.TrimLeft(name, "."))
	name = name[level:]
	roots := []string{dir, ".", "src", "lib"}
	if level > 0 {
		base := dir
		for i := 1; i < level; i++ {
			base = path.Dir(base)
		}
		roots = []string{base}
	}
	parts := strings.Split(name, ".")
	if name == "" {
		parts = nil
	}
	for _, root := range roots {
		p := root
		for _, part := range parts {
			p = path.Join(p, part)
			r.mark(path.Join(p, "__init__.py"), GroupRun)
			r.mark(path.Clean(p)+".py", GroupRun)
		}
	}
}

// pyRefs marks the files of the package that a file which runs imports or names.
func (r *reader) pyRefs(dir string, text []byte) {
	for _, m := range pyImportRe.FindAllSubmatch(text, -1) {
		if r.expired() {
			return
		}
		if len(m[1]) > maxModuleBytes {
			continue
		}
		if from := string(m[1]); from != "" {
			r.module(dir, from)
			for _, n := range strings.Split(strings.Trim(string(m[2]), "()"), ",") {
				if f := strings.Fields(n); len(f) > 0 && f[0] != "*" {
					sep := "."
					if strings.HasSuffix(from, ".") {
						sep = ""
					}
					r.module(dir, from+sep+f[0])
				}
			}
			continue
		}
		for _, n := range strings.Split(string(m[3]), ",") {
			if f := strings.Fields(n); len(f) > 0 {
				r.module(dir, f[0])
			}
		}
	}
	for _, m := range pyLoadRe.FindAllSubmatch(text, -1) {
		if !bytes.ContainsAny(m[1], "/") {
			r.module(dir, string(m[1]))
		}
	}
	literals(text, func(ref string) {
		for _, p := range r.resolve(dir, ref) {
			r.mark(p, GroupRun)
		}
	})
}

// planPyPI finds what runs at build time or at interpreter start and what an import loads.
func (r *reader) planPyPI() {
	for _, m := range r.members {
		base := strings.ToLower(path.Base(m.rel))
		switch {
		case m.rel == "pyproject.toml" || m.rel == "setup.cfg":
			r.markMember(m, GroupRun)
		case strings.HasSuffix(base, ".pth") || base == "sitecustomize.py" || base == "usercustomize.py":
			r.markMember(m, GroupRun)
		}
	}
	for _, s := range buildHookScripts {
		r.mark(s, GroupRun)
	}
	r.follow(func(m *member, text []byte) {
		if m.rel == "pyproject.toml" {
			r.backend(text)
			return
		}
		if m.rel != "setup.cfg" {
			r.pyRefs(path.Dir(m.rel), text)
		}
	})
	for _, m := range r.members {
		if isPyEntry(m.rel) {
			r.markMember(m, GroupImport)
		}
	}
}

// backend marks the files of a build back end that the package ships itself.
func (r *reader) backend(pyproject []byte) {
	name := ""
	if m := buildSystemRe.FindSubmatch(pyproject); m != nil {
		name = string(m[1])
	}
	bp := backendPathRe.FindSubmatch(pyproject)
	if bp == nil {
		return
	}
	for i, part := range strings.SplitN(string(bp[1]), ",", maxBackendDirs+1) {
		if i == maxBackendDirs || r.expired() {
			r.cov().gap(Gap{Path: "", Reason: ReasonOverSizeLimit, Detail: "too many backend folders", CanRun: true})
			return
		}
		dir := path.Clean(strings.Trim(strings.TrimSpace(part), `"'`))
		if strings.HasPrefix(dir, "..") || strings.HasPrefix(dir, "/") {
			continue
		}
		if name != "" {
			p := path.Join(dir, strings.ReplaceAll(name, ".", "/"))
			r.mark(p+".py", GroupRun)
			r.mark(path.Join(p, "__init__.py"), GroupRun)
		}
		// A backend folder of its own runs as a whole; the root does not.
		if dir == "." {
			continue
		}
		for _, m := range r.members {
			if strings.HasPrefix(m.rel, dir+"/") && strings.HasSuffix(m.rel, ".py") {
				r.markMember(m, GroupRun)
			}
		}
	}
}

// isPyEntry reports whether a path is what an import of the package loads first: a top-level
// package's __init__.py, a top-level module, or a script of a wheel.
func isPyEntry(rel string) bool {
	parts := strings.Split(rel, "/")
	if len(parts) > 1 && (parts[0] == "src" || parts[0] == "lib") {
		parts = parts[1:]
	}
	if len(parts) == 3 && strings.HasSuffix(parts[0], ".data") && parts[1] == "scripts" {
		return true
	}
	switch len(parts) {
	case 1:
		return strings.HasSuffix(parts[0], ".py")
	case 2:
		return parts[1] == "__init__.py" || parts[1] == "__main__.py"
	}
	return false
}
