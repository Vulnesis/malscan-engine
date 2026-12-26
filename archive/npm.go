package archive

import (
	"encoding/json"
	"errors"
	"path"
	"regexp"
	"slices"
	"strings"
)

var (
	// hookRunRe is a command that starts scripts of the package by name: `npm run setup`,
	// `yarn setup`, `run-s clean setup`. The words after it are looked up in the scripts.
	hookRunRe = regexp.MustCompile(`\b(?:(?:npm|pnpm|yarn|bun)(?:\.cmd)?(?:[ \t]+-[-\w=./]+)*[ \t]+(?:run(?:-script)?[ \t]+)?|npm-run-all[ \t]+|run-[sp][ \t]+)([^;&|<>()"'\n]+)`)
)

var installHookNames = []string{"preinstall", "install", "postinstall"}

type npmManifest struct {
	Scripts map[string]json.RawMessage `json:"scripts"`
	Main    json.RawMessage            `json:"main"`
	Module  json.RawMessage            `json:"module"`
	Browser json.RawMessage            `json:"browser"`
	Bin     json.RawMessage            `json:"bin"`
	Exports json.RawMessage            `json:"exports"`
	GypFile *bool                      `json:"gypfile"`
}

// words splits a command line, or any text, into the words that could name a file.
func words(s string) []string {
	return strings.FieldsFunc(strings.ReplaceAll(s, `\`, "/"), func(c rune) bool {
		return strings.ContainsRune(" \t\r\n;&|<>()\"'`=,{}[]$!", c)
	})
}

// scriptExts are tried after a name that has none, as node and a shell do.
var scriptExts = []string{"", ".js", ".cjs", ".mjs", ".json", ".node", "/index.js", "/index.cjs", "/index.mjs"}

// named returns the paths of the package that ref can mean from the folder dir.
func (r *reader) named(dirs []string, ref string, exts []string) []string {
	ref = strings.ReplaceAll(ref, `\`, "/")
	if ref == "" || strings.HasPrefix(ref, "/") || strings.Contains(ref, "://") {
		return nil
	}
	var out []string
	for _, dir := range dirs {
		base := path.Join(dir, ref)
		for _, ext := range exts {
			p := path.Clean(base + ext)
			if len(r.byRel[p]) > 0 {
				out = append(out, p)
				break
			}
		}
	}
	return out
}

// interpreters are the programs that run a file they are given, whatever its ending.
var interpreters = map[string]bool{
	"node": true, "node.exe": true, "bun": true, "deno": true, "tsx": true, "ts-node": true,
	"sh": true, "bash": true, "zsh": true, "dash": true, "source": true, ".": true,
	"python": true, "python3": true, "ruby": true, "perl": true, "eval": true, "exec": true,
}

var commandEnd = strings.NewReplacer("&&", "\n", "||", "\n", ";", "\n")

// tokens splits a command line as a shell does, so that a quoted or escaped space stays
// inside its word.
func tokens(line string) []string {
	var out []string
	var word strings.Builder
	var quote rune
	escaped := false
	end := func() {
		if word.Len() > 0 {
			out = append(out, strings.ReplaceAll(word.String(), `\`, "/"))
			word.Reset()
		}
	}
	for _, c := range line {
		switch {
		case escaped:
			escaped = false
			// Before anything else a backslash is kept: it may separate folders.
			if !strings.ContainsRune(" \t\"'\\", c) {
				word.WriteByte('\\')
			}
			word.WriteRune(c)
		case c == '\\' && quote != '\'':
			escaped = true
		case quote != 0 && c == quote:
			quote = 0
		case quote != 0:
			word.WriteRune(c)
		case c == '"' || c == '\'':
			quote = c
		case strings.ContainsRune(" \t\r\n;&|<>()", c):
			end()
		default:
			word.WriteRune(c)
		}
	}
	end()
	return out
}

// maxCommandDirs is the most folders a command's words are looked up in.
const maxCommandDirs = 8

// commandDirs are the folders the names in one command are looked up in.
type commandDirs struct {
	from string
	dirs []string
}

// add takes a folder. It reports false when there is no room left for it.
func (c *commandDirs) add(d string) bool {
	if slices.Contains(c.dirs, d) {
		return true
	}
	if len(d) > maxNameBytes || len(c.dirs) >= maxCommandDirs {
		return false
	}
	c.dirs = append(c.dirs, d)
	return true
}

// changes adds the folders that the cd and pushd words of one command line lead to, and
// returns the folder the line ends in. It reports false when a folder had to be left out.
func (r *reader) changes(c *commandDirs, here string, ws []string) (string, bool) {
	for i, w := range ws {
		if i%1024 == 0 && r.expired() {
			return here, true
		}
		if w != "cd" && w != "pushd" || i+1 == len(ws) {
			continue
		}
		at := i + 1
		// cd takes options such as -P and -- before the folder.
		for at < len(ws)-1 && len(ws[at]) > 1 && ws[at][0] == '-' {
			at++
		}
		to := ws[at]
		// Where these lead cannot be told from the text.
		if to == "" || strings.ContainsAny(to[:1], "/~-$") || strings.Contains(to, "$") {
			continue
		}
		if len(here)+len(to) > maxNameBytes {
			return here, false
		}
		here = path.Join(here, to)
		if !c.add(here) || !c.add(path.Join(c.from, to)) {
			return here, false
		}
	}
	return here, true
}

// command marks the files that a command line, run in dir, names. A name is looked up in dir,
// in the package's root and in every folder the command changes to. A file named beside an
// interpreter, or started by its path, is one that runs as code.
func (r *reader) command(dir, cmd string) {
	c := &commandDirs{from: dir, dirs: []string{dir}}
	c.add(".")
	// Read once as written and once as a shell quotes it: a cd can be in either.
	herePlain, hereQuoted := dir, dir
	following := true
	n := 0
	// A word is looked up once for the folders known, so that a repeated one costs little.
	type lookup struct {
		dirs int
		runs bool
	}
	looked := map[string]lookup{}
	look := func(w string, runs bool) {
		if n++; n%1024 == 0 && r.expired() {
			return
		}
		if r.late || len(w) > maxWordBytes || strings.HasPrefix(w, "-") {
			return
		}
		if l := looked[w]; l.dirs == len(c.dirs) && (l.runs || !runs) {
			return
		}
		looked[w] = lookup{len(c.dirs), runs}
		for _, p := range r.named(c.dirs, w, scriptExts) {
			r.mark(p, GroupRun)
			if runs && !r.listing && !r.ran[p] {
				r.ran[p] = true
				for _, m := range r.byRel[p] {
					m.exec = true
				}
			}
		}
	}
	for _, line := range strings.Split(commandEnd.Replace(cmd), "\n") {
		if r.expired() {
			return
		}
		plain, quoted := words(line), tokens(line)
		runs := slices.ContainsFunc(plain, func(w string) bool { return interpreters[path.Base(w)] || w == "." })
		if following {
			var okPlain, okQuoted bool
			herePlain, okPlain = r.changes(c, herePlain, plain)
			hereQuoted, okQuoted = r.changes(c, hereQuoted, quoted)
			if following = okPlain && okQuoted; !following {
				r.leftOut()
			}
		}
		for _, ws := range [][]string{plain, quoted} {
			for i, w := range ws {
				look(w, runs || i == 0 && strings.HasPrefix(w, "./"))
			}
		}
		// A quoted string inside another one is a name too.
		literals([]byte(line), func(w string) { look(w, runs) })
	}
}

// leftOut records, once, that a command changes to more folders than are followed.
func (r *reader) leftOut() {
	if r.foldersLeft {
		return
	}
	r.foldersLeft = true
	r.cov().gap(Gap{Reason: ReasonOverSizeLimit, Detail: "a command changes folder more often than is followed", CanRun: true})
}

// gypCommandRe is a command that a gyp file has run while npm builds the package.
var gypCommandRe = regexp.MustCompile(`<!@?\(([^"\n]*)`)

// gyp marks the files a gyp file names. It lists its sources as data; only its commands give a
// file to an interpreter.
func (r *reader) gyp(dir, text string) {
	r.listing = true
	r.command(dir, text)
	r.listing = false
	for _, m := range gypCommandRe.FindAllStringSubmatch(text, -1) {
		r.command(dir, m[1])
	}
}

// installHooks returns what an install runs out of scripts: preinstall, install and
// postinstall, and under the same name every script they start, with its pre and post scripts.
func installHooks(scripts map[string]string) []Hook {
	var out []Hook
	for _, k := range installHookNames {
		seen := map[string]bool{}
		todo := []string{k}
		for len(todo) > 0 {
			name := todo[0]
			todo = todo[1:]
			cmd := scripts[name]
			if cmd == "" || seen[name] {
				continue
			}
			seen[name] = true
			out = append(out, Hook{k, cmd})
			for _, m := range hookRunRe.FindAllStringSubmatch(cmd, -1) {
				for _, w := range strings.Fields(m[1]) {
					todo = append(todo, "pre"+w, w, "post"+w)
				}
			}
		}
	}
	return out
}

func (r *reader) addHooks(dir string, scripts map[string]string) {
	for _, h := range installHooks(scripts) {
		if r.expired() {
			return
		}
		if !r.hookSeen[h] {
			r.hookSeen[h] = true
			r.p.Hooks = append(r.p.Hooks, h)
		}
		r.command(dir, h.Command)
	}
}

// packageJSON reads what a package.json runs. root says it is the package's own, or one of a
// package shipped inside it, whose install hooks run too.
func (r *reader) packageJSON(m *member, text []byte) {
	dir := path.Dir(m.rel)
	root := dir == "." || slices.Contains(r.byRel["package.json"], m)
	if root {
		dir = "."
	}
	var man npmManifest
	if err := json.Unmarshal(text, &man); err != nil {
		// Only the manifests npm reads must be readable; test data need not be.
		var mistyped *json.UnmarshalTypeError
		if root && !errors.As(err, &mistyped) {
			r.cov().gap(Gap{Path: m.path, Reason: ReasonCouldNotParse, CanRun: true})
			return
		}
	}
	scripts := map[string]string{}
	for k, raw := range man.Scripts {
		var cmd string
		if json.Unmarshal(raw, &cmd) == nil {
			scripts[k] = cmd
		}
	}
	r.addHooks(dir, scripts)
	if root {
		r.manifests++
		if hasInstallScript(scripts) || man.GypFile != nil && !*man.GypFile {
			r.ruledOut++
		}
	}
	if !root {
		return
	}
	for _, raw := range []json.RawMessage{man.Main, man.Module, man.Browser, man.Bin, man.Exports} {
		for _, ref := range jsonStrings(raw, 0) {
			for _, p := range r.named([]string{dir}, ref, scriptExts) {
				r.mark(p, GroupImport)
			}
		}
	}
}

// jsonStrings returns every string value in raw.
func jsonStrings(raw json.RawMessage, depth int) []string {
	var v any
	if len(raw) == 0 || json.Unmarshal(raw, &v) != nil {
		return nil
	}
	var out []string
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > 16 || len(out) > 1000 {
			return
		}
		switch t := v.(type) {
		case string:
			out = append(out, t)
		case []any:
			for _, x := range t {
				walk(x, depth+1)
			}
		case map[string]any:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			for _, k := range keys {
				walk(t[k], depth+1)
			}
		}
	}
	walk(v, depth)
	return out
}

// hasInstallScript reports whether scripts take the place of the build npm would do itself.
func hasInstallScript(scripts map[string]string) bool {
	return scripts["install"] != "" || scripts["preinstall"] != ""
}

// planNPM finds what runs at install and what an import loads.
func (r *reader) planNPM() {
	// The manifests first, then binding.gyp, which npm builds at install when there is no
	// install script.
	for _, m := range r.members {
		base := strings.ToLower(path.Base(m.rel))
		dir := path.Dir(m.rel)
		if base == "package.json" && (dir == "." || slices.Contains(r.byRel["package.json"], m) || strings.Contains("/"+dir+"/", "/node_modules/")) {
			r.markMember(m, GroupRun)
		}
	}
	r.mark("binding.gyp", GroupRun)
	r.addHooks(".", r.opts.Scripts)
	r.follow(func(m *member, text []byte) {
		switch base := strings.ToLower(path.Base(m.rel)); {
		case base == "package.json":
			r.packageJSON(m, text)
		case strings.HasSuffix(base, ".gyp") || strings.HasSuffix(base, ".gypi"):
			r.gyp(path.Dir(m.rel), string(text))
		default:
			r.localRefs(m, text)
		}
	})
	// With a binding.gyp and no install script of its own, npm runs node-gyp at install.
	// Of two files with one name npm keeps the last, so the build is left out only when every
	// manifest of the root rules it out; with none, the registry's scripts decide.
	ruledOut := r.manifests > 0 && r.ruledOut == r.manifests || r.manifests == 0 && hasInstallScript(r.opts.Scripts)
	if len(r.byRel["binding.gyp"]) > 0 && !ruledOut {
		r.p.Hooks = append(r.p.Hooks, Hook{"install", "node-gyp rebuild"})
	}
	r.mark("index.js", GroupImport)
}

// localRefs marks the files of the package that a file which runs names: a string with the
// name of a file, and in a shell script every word.
func (r *reader) localRefs(m *member, text []byte) {
	dir := path.Dir(m.rel)
	switch path.Ext(strings.ToLower(m.rel)) {
	case ".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx", ".cts", ".mts":
	case ".json", ".node":
		return
	default:
		// A shell script, or a script without an ending. Documents name files without running them.
		if canRun(m) || path.Ext(m.rel) == "" {
			r.command(dir, string(text))
			if dir != "." {
				r.command(".", string(text))
			}
		}
	}
	literals(text, func(ref string) {
		for _, p := range r.resolve(dir, ref) {
			r.mark(p, GroupRun)
		}
	})
}
