package detect

import (
	"fmt"
	"regexp"
	"strings"
)

// A high-entropy heredoc is a payload trigger (EntropyTriggerID). `<<` is a heredoc only in shell: in
// JavaScript, Go, Rust or C it shifts bits (`buffer[3] << 24`, `1 << iota`) and in Ruby it appends.
// A shift read as a heredoc runs on to the end of the package.
//
// So the text is judged by the language of its file: a shell file, a recipe or an npm hook line as a shell
// reads it, and a script embedded in other code by the string that holds it.

var (
	// closerTailRE is what may follow the closing word when a string literal ends on its line.
	closerTailRE = regexp.MustCompile("^[\"'`;),\\\\\\s]*$")
	numberRE     = regexp.MustCompile(`^\d+$`)
	// shiftLetRE is `let` with an open quote that holds arithmetic only. Without quotes, `let x=1 << n` is a heredoc.
	shiftLetRE   = regexp.MustCompile(`(?:^|[\s;&|])let\s+(?:'[\w\s$+*/%&|^~!=<>?:,.{}()\[\]-]*|"[\w\s$+*/%&|^~!=<>?:,.{}()\[\]-]*)$`)
	arithmeticRE = regexp.MustCompile(`^[\w\s$+*/%&|^~!=<>?:,.{}()\[\]-]*$`)

	// Files in a language where `<<` is an operator.
	codeExts = []string{
		".js", ".cjs", ".mjs", ".jsx", ".ts", ".cts", ".mts", ".tsx", ".map", ".json", ".go", ".rs", ".py", ".pyi", ".rb",
		".gemspec", ".php", ".java", ".kt", ".kts", ".scala", ".groovy", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh",
		".m", ".mm", ".cs", ".vb", ".fs", ".swift", ".dart", ".ex", ".exs", ".erl", ".jl", ".zig", ".lua", ".wat", ".s",
		".asm", ".glsl", ".wgsl", ".cl", ".cu", ".v", ".sv", ".html", ".css", ".xml", "go.mod",
	}
	// Ecosystems whose recipe or build script is not shell, for content without file markers.
	codeEcosystems = map[string]bool{
		"cargo": true, "rust": true, "go": true, "pypi": true, "python": true, "nuget": true, "dotnet": true,
		"maven": true, "hex": true, "julia": true, "conan": true, "rubygems": true, "gem": true, "homebrew": true,
		"packagist": true, "pubdev": true, "pub": true,
	}
)

// analyzeHeredocs judges the heredocs of content, file by file when its files are marked. hook says
// the content is an install hook: for npm that is a shell command line. hooks is the npm hook text when
// content is the files.
func analyzeHeredocs(content, eco, hooks string, hook bool) []Finding {
	if !strings.Contains(content, "<<") {
		return nil
	}
	lines := splitLines(content)
	eco = strings.ToLower(strings.TrimSpace(eco))
	code := codeEcosystems[eco] || (!hook && (eco == "npm" || eco == "node"))
	run := newShellFiles(content, eco, hooks)
	start := 0
	judge := func(end int) []Finding {
		if start < end {
			return heredocsIn(lines[start:end], code)
		}
		return nil
	}
	for i, l := range lines {
		m := fileMarkerRe.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		if f := judge(i); f != nil {
			return f
		}
		start, code = i+1, pathMatches(strings.TrimSpace(m[1]), codeExts) && !run.has(strings.TrimSpace(m[1]))
	}
	return judge(len(lines))
}

// analyzeHeredocEntropy judges shell text.
func analyzeHeredocEntropy(content string) []Finding {
	return heredocsIn(splitLines(content), false)
}

type heredocStart struct {
	line, end int // line index, and the offset in the line after the opening word
	word      string
}

func heredocsIn(lines []string, code bool) []Finding {
	var starts []heredocStart
	words := map[string][]int{} // opening word -> lines that close it
	for i, l := range lines {
		if !strings.Contains(l, "<<") {
			continue
		}
		for _, m := range heredocStartRE.FindAllStringSubmatchIndex(l, -1) {
			word := l[m[2]:m[3]]
			if code && numberRE.MatchString(word) || !code && !opensHeredoc(l, m[0]) {
				continue
			}
			starts = append(starts, heredocStart{i, m[1], word})
			words[word] = nil
			break
		}
	}
	if len(starts) == 0 {
		return nil
	}
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if at, ok := words[t]; ok {
			words[t] = append(at, i)
			continue
		}
		if !code {
			continue
		}
		n := 0
		for n < len(t) && isWordChar(t[n]) {
			n++
		}
		if at, ok := words[t[:n]]; ok && n > 0 && closerTailRE.MatchString(t[n:]) {
			words[t[:n]] = append(at, i)
		}
	}
	next := 0 // the first line after the last heredoc
	for _, s := range starts {
		if s.line < next {
			continue // the text of an earlier heredoc
		}
		if code {
			// A script written as one string: "cat <<EOF | sh\n...\nEOF".
			rest := lines[s.line][s.end:]
			if n := strings.Index(rest, `\n`+s.word); n > 0 {
				if f := heredocFinding(rest[:n]); f != nil {
					return f
				}
			}
		}
		at := words[s.word]
		for len(at) > 0 && at[0] <= s.line {
			at = at[1:]
		}
		words[s.word] = at
		end := len(lines)
		if len(at) > 0 {
			end = at[0]
		} else if code {
			continue
		}
		if f := heredocFinding(strings.Join(lines[s.line+1:end], "\n") + "\n"); f != nil {
			return f
		}
		next = end + 1
	}
	return nil
}

// opensHeredoc reports whether the `<<` at line[at] starts a heredoc in shell, and is not a here-string
// (`<<<`) or a shift in arithmetic: $((1 << n)), ((x <<= 1)), $[1 << n], let "x = 1 << n". The whole
// arithmetic expression must be there and hold nothing else, so `echo '(('` before a heredoc is no arithmetic.
func opensHeredoc(line string, at int) bool {
	if at > 0 && line[at-1] == '<' {
		return false
	}
	from := max(0, at-1<<10)
	before, after := line[from:at], line[at:min(len(line), at+1<<10)]
	if shiftLetRE.MatchString(before) {
		quote := before[strings.LastIndexAny(before, `"'`)]
		end := strings.IndexByte(after, quote)
		return end < 0 || !arithmeticRE.MatchString(after[:end])
	}
	for i := len(before) - 1; i >= 0; i-- { // the nearest text that can be arithmetic
		if !arithmeticRE.MatchString(before[i : i+1]) {
			break
		}
		open := before[i:]
		if strings.HasPrefix(open, "((") && closesArithmetic(open+after, "))") ||
			i > 0 && before[i-1] == '$' && open[0] == '[' && closesArithmetic(open+after, "]") {
			return false
		}
	}
	return true
}

// closesArithmetic reports whether the brackets that open s close with end, after arithmetic only.
func closesArithmetic(s, end string) bool {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', '[':
			depth++
		case ')', ']':
			depth--
			if depth == len(end)-1 {
				return strings.HasPrefix(s[i:], end) && strings.Contains(s[:i], "<<")
			}
		default:
			if !arithmeticRE.MatchString(s[i : i+1]) {
				return false
			}
		}
	}
	return false
}

// heredocFinding is a ClassTrigger, not standalone evidence: legitimate heredocs embed base64,
// certificates and fonts. It mints only combined with a supply-chain trigger (IsMaliciousCombined).
func heredocFinding(body string) []Finding {
	if len(body) <= 200 {
		return nil
	}
	entropy := shannonEntropy(body)
	if entropy <= 5.0 {
		return nil
	}
	return []Finding{{
		ID: EntropyTriggerID, Points: 55, Class: ClassTrigger,
		Description: fmt.Sprintf("heredoc with high entropy (%.1f bits/byte, %d bytes)", entropy, len(body)),
	}}
}
