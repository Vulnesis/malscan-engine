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

// command marks the files that a command line, run in dir, names. A file named beside an
// interpreter, or started by its path, is one that runs as code.
func (r *reader) command(dir, cmd string) {
	n := 0
	for _, line := range strings.Split(commandEnd.Replace(cmd), "\n") {
		ws := words(line)
		runs := slices.ContainsFunc(ws, func(w string) bool { return interpreters[path.Base(w)] || w == "." })
		for i, w := range ws {
			if n++; n%1024 == 0 && r.expired() {
				return
			}
			if len(w) > maxWordBytes || strings.HasPrefix(w, "-") {
				continue
			}
			for _, p := range r.named([]string{dir}, w, scriptExts) {
				r.mark(p, GroupRun)
				if runs || i == 0 && strings.HasPrefix(w, "./") {
					for _, m := range r.byRel[p] {
						m.exec = true
					}
				}
			}
		}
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
			r.command(path.Dir(m.rel), string(text))
		default:
			r.localRefs(m, text)
		}
	})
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
