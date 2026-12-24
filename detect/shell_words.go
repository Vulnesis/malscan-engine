package detect

import (
	"path"
	"regexp"
	"strings"
)

var (
	// shellCodeRE is the flag of a shell whose next argument is a command, alone or joined with others: -c, -lc, -ce.
	shellCodeRE = regexp.MustCompile(`^-[a-zA-Z]*c[a-zA-Z]*$`)
	// cmdCodeRE is the same for cmd: /c, after or joined to its other switches, or to the command itself.
	cmdCodeRE  = regexp.MustCompile(`(?i)^(?:/(?:[dsqau]|[efvt]:\w+))*/[ck](.*)$`)
	pwshCodeRE = regexp.MustCompile(`(?i)^[-/]c(?:o(?:m(?:m(?:a(?:nd?)?)?)?)?)?$`)
	npmExecRE  = regexp.MustCompile(`(?i)^(?:\$\{?|%|!)npm_execpath\b`)
	nodeExecRE = regexp.MustCompile(`(?i)^(?:\$\{?|%|!)(?:npm_node_execpath|node)\b`)
	versionRE  = regexp.MustCompile(`^(pip|python)[\d.]+$`)
)

// shellCode returns the command line that a shell is given as an argument.
func shellCode(name string, args []string) string {
	for i, a := range args {
		switch name {
		case "sh", "bash", "zsh", "dash", "ash", "ksh", "su", "npx":
			if !shellCodeRE.MatchString(a) && !(a == "--command" && name == "su") && !(a == "--call" && name == "npx") {
				continue
			}
		case "cmd":
			m := cmdCodeRE.FindStringSubmatch(a)
			if m == nil {
				continue
			}
			return strings.Join(append([]string{m[1]}, args[i+1:]...), " ")
		case "powershell", "pwsh":
			if !pwshCodeRE.MatchString(a) {
				continue
			}
		default:
			return ""
		}
		rest := args[i+1:]
		for len(rest) > 0 && (strings.HasPrefix(rest[0], "-") || strings.HasPrefix(rest[0], "+")) {
			rest = rest[1:] // sh -c -e "command"
		}
		return strings.Join(rest, " ")
	}
	return ""
}

// programName is the command without its folder, its Windows ending and its version.
func programName(w string) string {
	w = strings.ToLower(path.Base(strings.ReplaceAll(w, `\`, "/")))
	for _, e := range []string{".exe", ".cmd", ".bat"} {
		w = strings.TrimSuffix(w, e)
	}
	switch m := versionRE.FindStringSubmatch(w); {
	case m != nil: // pip3.11, python3
		return m[1]
	case npmExecRE.MatchString(w):
		return "npm_execpath"
	case nodeExecRE.MatchString(w):
		return "node"
	case w == "npm-cli.js":
		return "npm"
	}
	return w
}

// wrappers run the command that follows them. The value lists their flags that take the next word.
var wrappers = map[string]string{
	"sudo": " -u -g -h -p -C -D -R -T -U -r -t --user --group --host --prompt --chdir --role --type ", "doas": " -u -C ",
	"env": " -u -C --unset --chdir ", "npx": " -p --package -w --workspace ", "exec": " -a ", "nice": " -n --adjustment ",
	"ionice": " -c -n -p ", "timeout": " -k -s --kill-after --signal ", "stdbuf": " -i -o -e ", "time": " -f -o ",
	"cross-env": "", "command": "", "builtin": "", "nohup": "", "setsid": "", "call": "", "start": "", "corepack": "",
	"if": "", "then": "", "else": "", "do": "", "while": "", "!": "", "{": "",
}

// commandWords drops what stands before the command itself: assignments, sudo, env and the like.
func commandWords(words []string) []string {
	for len(words) > 0 {
		w := words[0]
		if eq := strings.IndexByte(w, '='); eq > 0 && !strings.ContainsAny(w[:eq], "/.-") {
			words = words[1:]
			continue
		}
		withValue, wraps := wrappers[path.Base(w)]
		if !wraps || w == "npx" && shellCode("npx", words[1:]) != "" {
			return words
		}
		words = words[1:]
		for len(words) > 0 && (strings.HasPrefix(words[0], "-") || w == "start" && strings.HasPrefix(words[0], "/")) {
			n := 1
			if strings.Contains(withValue, " "+words[0]+" ") {
				n = min(2, len(words))
			}
			words = words[n:]
		}
		if path.Base(w) == "timeout" && len(words) > 0 {
			words = words[1:] // the time
		}
	}
	return nil
}

// shellCommands splits a command line into commands and their words. Quoted text is one word, so a
// command that is only printed is an argument of echo. $(...) and `...` run, so they are split off
// as commands also when they stand in double quotes.
func shellCommands(s string) [][]string { return shellCommandsAt(s, 0) }

func shellCommandsAt(s string, depth int) [][]string {
	var cmds [][]string
	var words []string
	var word strings.Builder
	inWord := false
	endWord := func() {
		if inWord {
			words = append(words, word.String())
		}
		word.Reset()
		inWord = false
	}
	endCmd := func() {
		endWord()
		if len(words) > 0 {
			cmds = append(cmds, words)
		}
		words = nil
	}
	unclosed := false                           // a $( without its partner; those after it have none either
	substitution := func(i int) (string, int) { // the text of $(...) or `...` at i, and the index after it
		if s[i] == '`' {
			if n := strings.IndexByte(s[i+1:], '`'); n >= 0 {
				return s[i+1 : i+1+n], i + n + 2
			}
			return "", i + 1
		}
		if unclosed {
			return "", i + 2
		}
		depth := 0
		for j := i + 1; j < len(s); j++ {
			switch s[j] {
			case '(':
				depth++
			case ')':
				if depth--; depth == 0 {
					return s[i+2 : j], j + 1
				}
			}
		}
		unclosed = true
		return "", i + 2
	}
	var nested []string
	quote := byte(0)
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case quote != '\'' && (c == '`' || c == '$' && i+1 < len(s) && s[i+1] == '('):
			var inner string
			inner, i = substitution(i)
			nested = append(nested, inner)
			word.WriteString("$()")
			inWord = true
			continue
		case quote != 0 && c == quote:
			quote = 0
		case quote != '\'' && c == '\\' && i+1 < len(s):
			i++
			if s[i] != '\n' {
				word.WriteByte(s[i])
				inWord = true
			}
		case quote != 0:
			word.WriteByte(c)
		case c == '"' || c == '\'':
			quote, inWord = c, true
		case c == ' ' || c == '\t':
			endWord()
		case c == '&' || c == '|' || c == ';' || c == '\n' || c == '(' || c == ')':
			endCmd()
		default:
			word.WriteByte(c)
			inWord = true
		}
		i++
	}
	endCmd()
	for _, n := range nested {
		if n != "" && depth < 16 {
			cmds = append(cmds, shellCommandsAt(n, depth+1)...)
		}
	}
	return cmds
}
