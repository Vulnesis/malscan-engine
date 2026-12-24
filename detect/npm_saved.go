package detect

import (
	"path"
	"regexp"
	"strings"
)

var (
	// npmWriteRE is a call that writes its second argument to a file, up to that argument: writeFileSync(path.join(d, "a"),
	npmWriteRE = regexp.MustCompile(`^(?:writeFile(?:Sync)?|outputFile(?:Sync)?|Bun\.write)\s*\(\s*(?:[^(){};]|\$\{[^{}]*\}|\((?:[^(){}]|\([^(){}]*\))*\))+,\s*$`)
	// npmEvalRE runs text as code, or gives require another name.
	npmEvalRE = regexp.MustCompile(`\bvm\.|["'](?:node:)?vm\\?["']|\brunIn\w*Context\b|\beval\b|\bFunction\s*\(|\._?compile\s*\(|\bdlopen\b|\b_load\b|\b_extensions\b|=\s*require\s*[;,)]`)
	npmLoadRE = regexp.MustCompile(`(function\s+)?\b(?:(require|import|fork|Worker)|(?:exec|spawn)\w*)\s*\(`)
	// npmRegexExecRE ends in a regular expression: /x/g.exec(s) runs no program.
	npmRegexExecRE = regexp.MustCompile(`/[dgimsuvy]*\.$`)
	npmTextRE      = regexp.MustCompile("^\\s*\\\\?(?:\"([^\"\\\\]*)\\\\?\"|'([^'\\\\]*)\\\\?'|`([^`$\\\\]*)`)\\s*")
	npmListRE      = regexp.MustCompile(`^,\s*\[([^\]]*)\]`)
	npmListTextRE  = regexp.MustCompile("^(?:\\s*(?:\"[^\"]*\"|'[^']*'|`[^`$]*`)\\s*,?)*\\s*$")
	npmScriptExtRE = regexp.MustCompile(`(?i)\.(?:[cm]?[jt]s|node|sh|py|rb|pl|php|ps1|bat|cmd|exe|vbs|jar)$`)
)

// npmWritesFile reports whether before ends in a call that writes what follows it to a file.
func npmWritesFile(before string) bool {
	at := max(strings.LastIndex(before, "writeFile"), strings.LastIndex(before, "outputFile"), strings.LastIndex(before, "Bun.write"))
	return at >= 0 && strings.HasSuffix(strings.TrimRight(before, " \t\r\n"), ",") &&
		(at == 0 || !isWordChar(before[at-1])) && npmWriteRE.MatchString(before[at:])
}

// fileTools read, unpack or mark the file they are given, and do not run it.
var fileTools = map[string]bool{
	"tar": true, "unzip": true, "gunzip": true, "gzip": true, "chmod": true, "xattr": true, "mkdir": true, "rm": true,
	"which": true, "where": true, "uname": true, "ldd": true, "echo": true, "git": true, "shasum": true, "sha256sum": true,
}

// npmRunsSaved reports whether an install loads or runs a file that it can have written itself: one that
// is not in the package, one whose name it also uses elsewhere, or one whose name is not known.
func npmRunsSaved(src, hooks string, files *fileIndex) bool {
	if npmEvalRE.MatchString(src) {
		return true
	}
	packed := map[string]bool{}
	if files != nil {
		for _, s := range files.segs {
			p := strings.ReplaceAll(s.path, `\`, "/")
			packed[path.Base(p)] = true
			if strings.HasPrefix(path.Base(p), "index.") {
				packed[path.Base(path.Dir(p))+".js"] = true
			}
		}
	}
	loaded := map[string]int{} // files of the package that are loaded, and how often the calls name them
	saved := func(name, call string) bool {
		name = strings.ReplaceAll(name, `\`, "/")
		base := path.Base(name)
		if strings.HasSuffix(base, ".json") || strings.HasPrefix(name, "/usr/") || strings.HasPrefix(name, "/bin/") || strings.Contains(name, "node_modules/") {
			return false
		}
		in := base == "." || base == ".."
		for _, e := range []string{"", ".js", ".cjs", ".mjs", ".ts"} {
			if packed[base+e] {
				in, base = true, base+e
				break
			}
		}
		loaded[base] += strings.Count(call, base)
		return !in
	}
	// runs judges one command by its program and the file that an interpreter is given.
	runs := func(words []string, call string) bool {
		words = commandWords(words)
		if len(words) == 0 {
			return false
		}
		name := programName(words[0])
		if fileTools[name] {
			return false
		}
		if strings.ContainsAny(words[0], `/\`) || npmScriptExtRE.MatchString(words[0]) && !strings.HasSuffix(words[0], ".cmd") {
			if saved(words[0], call) {
				return true
			}
		}
		switch name {
		case "sh", "bash", "zsh", "dash", "node", "python", "ruby", "perl", "php", "bun", "deno", "powershell", "pwsh", "cmd", "source", ".":
			for _, a := range words[1:] {
				if a == "-e" || a == "-p" || a == "--eval" || a == "--print" {
					return false // the text is part of src
				}
				if !strings.HasPrefix(a, "-") {
					return saved(a, call)
				}
			}
		}
		for _, a := range words[1:] {
			if npmScriptExtRE.MatchString(a) && saved(a, call) {
				return true
			}
		}
		return false
	}
	for _, line := range strings.Split(hooks, "\n") {
		if _, cmd, ok := strings.Cut(line, ": "); ok {
			for _, words := range shellCommands(cmd) {
				if runs(words, "") {
					return true
				}
			}
		}
	}
	commands := strings.Contains(src, "child_process")
	for _, m := range npmLoadRE.FindAllStringSubmatchIndex(src, -1) {
		load := m[4] >= 0
		if m[2] >= 0 || !load && (!commands || npmRegexExecRE.MatchString(src[max(0, m[0]-8):m[0]])) {
			continue
		}
		args := src[m[1]:min(len(src), m[1]+400)]
		t := npmTextRE.FindStringSubmatch(args)
		if load {
			if t == nil || !strings.HasPrefix(args[len(t[0]):], ")") && !strings.HasPrefix(args[len(t[0]):], ",") {
				end := strings.IndexByte(args, ')')
				if end < 0 || !strings.Contains(args[:end], ".json") {
					return true
				}
				continue
			}
			name := t[1] + t[2] + t[3]
			if (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "/")) && saved(name, t[0]) {
				return true
			}
			continue
		}
		if t == nil {
			return true
		}
		cmds, rest := shellCommands(t[1]+t[2]+t[3]), args[len(t[0]):]
		if list := npmListRE.FindStringSubmatch(rest); list != nil && len(cmds) == 1 {
			if npmListTextRE.MatchString(list[1]) {
				cmds[0] = append(cmds[0], shellWords(strings.ReplaceAll(list[1], ",", " "))...)
			} else if !fileTools[programName(cmds[0][0])] {
				return true
			}
		} else if !strings.HasPrefix(rest, ")") && !strings.HasPrefix(rest, ",") {
			// The command goes on with a value that is not known here.
			if len(cmds) != 1 || !fileTools[programName(cmds[0][0])] {
				return true
			}
		}
		for _, words := range cmds {
			if runs(words, t[0]) {
				return true
			}
		}
	}
	if len(loaded) > 64 {
		return true
	}
	for base, n := range loaded {
		if strings.Count(src, "/"+base)+strings.Count(src, `"`+base)+strings.Count(src, "'"+base)+strings.Count(src, "`"+base) > n+strings.Count(hooks, base) {
			return true
		}
	}
	return false
}

// shellWords returns the words of the first command in s.
func shellWords(s string) []string {
	if cmds := shellCommands(s); len(cmds) > 0 {
		return cmds[0]
	}
	return nil
}
