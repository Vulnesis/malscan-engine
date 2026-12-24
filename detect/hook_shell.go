package detect

import (
	"path"
	"regexp"
	"strings"
)

var (
	// shellRunsRE is a file that a command line gives to a shell: sh ./setup, source env.
	shellRunsRE = regexp.MustCompile(`\b(?:(?:ba|z|da|k|a)?sh|source)\s+(?:-\w+\s+)*["'\\]*([\w./@-]+)`)
	// hookLineRE is a line of npm hook text: "postinstall: <command>".
	hookLineRE = regexp.MustCompile(`(?m)^(?:pre|post)?(?:install|prepare|pack|publish)(?:Only)?: (.*)`)
	// nodeRenamedRE is a line in which node can be another program.
	nodeRenamedRE = regexp.MustCompile(`\bnode\s*\(|\b(?:alias|function|PATH)\b`)
	scriptWordRE  = regexp.MustCompile(`[\w:.-]+`)
)

// shellFiles are the files, by name, that a hook gives to anything other than node, and the files that a
// command line anywhere in content gives to a shell. Their ending does not say what reads them.
type shellFiles struct {
	names map[string]bool
	globs []string
}

func (s shellFiles) has(file string) bool {
	name := path.Base(strings.ReplaceAll(file, `\`, "/"))
	if s.names[name] {
		return true
	}
	for _, g := range s.globs {
		if ok, _ := path.Match(g, name); ok {
			return true
		}
	}
	return false
}

// newShellFiles reads the hooks in content, those of its package.json, and hooks, the hook text that a
// processor gives apart from the files.
func newShellFiles(content, eco, hooks string) shellFiles {
	s := shellFiles{names: map[string]bool{}}
	for _, m := range shellRunsRE.FindAllStringSubmatch(content, -1) {
		s.names[path.Base(m[1])] = true
	}
	if eco = strings.ToLower(strings.TrimSpace(eco)); eco != "npm" && eco != "node" {
		return s
	}
	for _, text := range []string{hooks, content} {
		for _, m := range hookLineRE.FindAllStringSubmatch(text, -1) {
			s.command(m[1])
		}
	}
	for _, manifest := range npmRootManifests(content, eco) {
		scripts, ok := npmScripts(manifest)
		if !ok {
			s.command(manifest)
			continue
		}
		// What the install runs, and the scripts that those commands name.
		next := []string{"preinstall", "install", "postinstall", "prepare"}
		for len(next) > 0 {
			cmd, known := scripts[next[0]]
			delete(scripts, next[0])
			if next = next[1:]; known {
				s.command(cmd)
				for _, w := range scriptWordRE.FindAllString(cmd, -1) {
					if _, known := scripts[w]; known {
						next = append(next, "pre"+w, w, "post"+w)
					}
				}
			}
		}
	}
	return s
}

// command adds the files that a command line names, except those that node runs.
func (s *shellFiles) command(line string) {
	node := !nodeRenamedRE.MatchString(line)
	for _, words := range shellCommands(line) {
		run := commandWords(words)
		byNode := node && len(run) > 0 && (run[0] == "node" || run[0] == "node.exe" || strings.HasPrefix(run[0], "/usr/") && path.Base(run[0]) == "node" || nodeExecRE.MatchString(run[0]))
		for _, w := range words {
			parts := strings.FieldsFunc(strings.ReplaceAll(w, `\`, "/"), func(c rune) bool { return strings.ContainsRune("<>=,:\"'`()|&; \t\r\n", c) })
			if byNode && len(parts) == 1 && len(parts[0]) == len(w) {
				continue // a file for node, or an argument of it
			}
			for _, p := range parts {
				if p = path.Base(p); strings.ContainsAny(p, "*?[") {
					if len(s.globs) < 100 {
						s.globs = append(s.globs, p)
					}
				} else {
					s.names[p] = true
				}
			}
		}
	}
}
