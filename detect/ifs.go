package detect

import (
	"regexp"
	"sort"
	"strings"
)

var (
	ifsUseRE = regexp.MustCompile(`\$\{?IFS\}?`)
	// ifsSaveRE is a plain copy of IFS into a variable: `local si=$IFS`, `OLDIFS="$IFS";`.
	ifsSaveRE  = regexp.MustCompile("(?m)(?:^|[\\s;&|(])([A-Za-z_]\\w*)=\"?\\$\\{?IFS\\}?\"?(?:$|[\\s;&|)\\\\`'\"])")
	shellVarRE = regexp.MustCompile(`\$\{?[!#]?([A-Za-z_]\w*)`)
	// ifsPutBackRE is what stands before a copy that is put back: IFS=$s, IFS="${s}", IFS=\"$s\" in a string.
	ifsPutBackRE = regexp.MustCompile(`(?:^|[^\w$\{])IFS=(?:\\?")?$`)
	ifsAfterRE   = regexp.MustCompile("^\\}?(?:\\\\?\")?(?:$|[\\s;&|)\\\\`'\"])")
	// ifsGluedRE is $name between two pieces of a command (cat$s/etc, curl$s"x"), and ifsCommandRE what
	// stands before a name that is glued to a program: curl${s}, "wget"$s.
	ifsGluedRE   = regexp.MustCompile("^[\\w\"'`}]\\$\\w+[/\"'$]$")
	ifsCommandRE = regexp.MustCompile("(?:^|[^\\w$.-])(?:curl|wget|cat|echo|printf|sh|bash|zsh|dash|nc|ncat|socat|ssh|scp|python3?|perl|ruby|node|php|base64|openssl|chmod|cp|mv|rm|eval|exec|source|sudo|env|tar|xxd|dig|nslookup|ping|git|npm|npx|pip3?)\\\\?[\"'`]?$")

	// nameExts are the languages in which `$name` and `${name}` can be a name or a value of the program itself.
	nameExts = []string{
		".js", ".cjs", ".mjs", ".jsx", ".ts", ".cts", ".mts", ".tsx", ".map", ".html", ".vue", ".svelte",
		".php", ".kt", ".kts", ".groovy", ".scala", ".dart", ".jl",
	}
	shellShebangRE = regexp.MustCompile(`^\s*#![^\n]*\b(?:ba|z|da|k|mk|a|fi)?sh\b`)
)

// ifsNear joins a copy and its use when a program builds one command from several strings.
const ifsNear = 4 << 10

func ifsRule(id string) bool { return id == "P-IFS-OBFUSCATION" || id == "P-INSTALL-IFS" }

// ifsCopies knows, for one text, the variables that only keep IFS and put it back. It reads the text
// once, however many lines the rule matches.
type ifsCopies struct {
	harmless map[string]bool
}

type ifsPart struct {
	text  string
	shell bool
}

// ifsParts splits content into its files and says which are read as a shell reads them: hook text, shell
// files, and every file in a language where $name is no name of its own. files is the index of content;
// nil means that content still has its markers, if any.
func ifsParts(content, eco string, hook bool, files *fileIndex) []ifsPart {
	npm := eco == "npm" || eco == "node"
	unmarked := func(text string) ifsPart {
		return ifsPart{text, hook || !npm || shellShebangRE.MatchString(text) || hookLineRE.MatchString(text)}
	}
	if files == nil {
		files = newFileIndex(content, eco)
	}
	lines := strings.SplitAfter(content, "\n")
	if files == nil || len(lines) != files.lines {
		return []ifsPart{unmarked(content)}
	}
	run := newShellFiles(files.src, eco, files.hooks)
	parts := []ifsPart{unmarked(strings.Join(lines[:files.segs[0].marker], ""))}
	for _, s := range files.segs {
		text := strings.Join(lines[s.start:s.end], "")
		parts = append(parts, ifsPart{text, !pathMatches(s.path, nameExts) || run.has(s.path) || shellShebangRE.MatchString(text)})
	}
	return parts
}

// newIFSCopies judges every variable that IFS is copied into. A copy is harmless only when each use of
// it is `IFS=$name`. Any other use can be a separator, so it keeps the finding.
func newIFSCopies(content, eco string, hook bool, files *fileIndex) *ifsCopies {
	c := &ifsCopies{harmless: map[string]bool{}}
	for _, m := range ifsSaveRE.FindAllStringSubmatch(content, -1) {
		c.harmless[m[1]] = true
	}
	if len(c.harmless) == 0 {
		return c
	}
	bad := map[string]bool{}
	for _, p := range ifsParts(content, eco, hook, files) {
		text := p.text
		saves := map[string][]int{}
		for _, m := range ifsSaveRE.FindAllStringSubmatchIndex(text, -1) {
			name := text[m[2]:m[3]]
			saves[name] = append(saves[name], m[2])
		}
		for _, m := range shellVarRE.FindAllStringSubmatchIndex(text, -1) {
			name := text[m[2]:m[3]]
			if !c.harmless[name] || bad[name] {
				continue
			}
			if ifsPutBackRE.MatchString(text[max(0, m[0]-8):m[0]]) && ifsAfterRE.MatchString(text[m[1]:min(len(text), m[1]+4)]) {
				continue
			}
			at := saves[name]
			i := sort.SearchInts(at, m[0])
			bad[name] = len(at) > 0 && (p.shell ||
				m[0] > 0 && ifsGluedRE.MatchString(text[m[0]-1:min(len(text), m[1]+1)]) ||
				i > 0 && m[0]-at[i-1] <= ifsNear || i < len(at) && at[i]-m[0] <= ifsNear) ||
				ifsCommandRE.MatchString(text[max(0, m[0]-12):m[0]])
		}
	}
	for name := range bad {
		if bad[name] {
			delete(c.harmless, name)
		}
	}
	return c
}

// onlySaved reports whether a line does nothing with $IFS but copy it into a harmless variable, which is
// what a script does before it changes IFS and puts it back: yargs' zsh completion template has
// `local si=$IFS`, and every package that bundles yargs carries it.
func (c *ifsCopies) onlySaved(line string) bool {
	saves := ifsSaveRE.FindAllStringSubmatch(line, -1)
	if len(saves) == 0 || len(saves) != len(ifsUseRE.FindAllStringIndex(line, -1)) {
		return false
	}
	for _, m := range saves {
		if !c.harmless[m[1]] {
			return false
		}
	}
	return true
}
