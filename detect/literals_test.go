package detect

import (
	"os"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"testing"
)

func TestRequiredLiterals(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		want    []string
	}{
		{`\bcrontab\s+-`, []string{"crontab"}},
		{`curl.*\|\s*(ba)?sh`, []string{"curl"}},
		{`(?i)PowerShell`, []string{"powershell"}},
		{`eval\s|exec\(`, []string{"val", "xec("}}, // the parser factors the common e out,
		{`(?:foo|bar)baz`, []string{"barbaz", "foobaz"}},
		{`(abc)+\d`, []string{"abc"}},
		{`(abc){2,}`, []string{"abc"}},
		{`a[._-]b`, []string{"a-b", "a.b", "a_b"}},
		{`\d+`, nil},
		{`(abc)*`, nil},
		{`(abc){0,3}`, nil},
		{`abc|\d+`, nil}, // one branch says nothing
		{`(?i)é`, nil},   // folds to another character
		{"a\nb", nil},    // a line may be blanked, so a literal never spans two
	} {
		got := requiredLiterals(tc.pattern)
		if slices.Sort(got); !slices.Equal(got, tc.want) {
			t.Errorf("requiredLiterals(%q) = %q, want %q", tc.pattern, got, tc.want)
		}
	}
}

func TestFoldLiteral(t *testing.T) {
	for in, want := range map[string]string{
		"already lower é": "already lower é",
		"PowerShell É":    "powershell É",
		"\u017fudo":       "sudo", // (?i)s matches U+017F
		"\u212aill":       "kill", // (?i)k matches U+212A
		"\xc5\xe2A":       "\xc5\xe2a",
	} {
		if got := foldLiteral(in); got != want {
			t.Errorf("foldLiteral(%q) = %q, want %q", in, got, want)
		}
	}
}

// The case-insensitive engine matches two non-ASCII letters with an ASCII one. A text that hides a
// word with them must not get past the literal check.
func TestMayMatchFoldedLetters(t *testing.T) {
	p := testPattern(`(?i)sudo\s+kill`)
	text := "\u017fudo \u212aill"
	if !p.re.MatchString(text) {
		t.Fatal("the pattern itself should match")
	}
	if folded := foldLiteral(text); !p.mayMatch(folded) || !p.matches(text, folded) {
		t.Error("the fast path missed a match")
	}
}

func TestMatchesAnchored(t *testing.T) {
	p := testPattern(`(?:^|;)\s*at now`)
	for text, want := range map[string]bool{
		"at now":           true,
		"x\nat now":        false, // ^ is the start of the text: the line alone matches, the text does not
		"x\necho; at now":  true,
		"at now\nanything": true,
	} {
		if got := p.matches(text, foldLiteral(text)); got != want {
			t.Errorf("matches(%q) = %v, want %v", text, got, want)
		}
	}
}

// Every rule must decide the same with and without the fast path, on texts made to match it and on
// every fixture in the repository.
func TestFastPathAgreesWithRules(t *testing.T) {
	loadPatterns()
	corpus := testCorpus(t)
	checked, matched := 0, 0
	for section, rules := range patternsBySection {
		for _, p := range rules {
			texts := corpus
			if re, err := syntax.Parse(p.re.String(), syntax.Perl); err == nil {
				s := sampleMatch(re)
				texts = append(slices.Clip(texts), s, "first\n"+s+"\nlast", strings.ToUpper(s), "a "+s+" b")
			}
			for _, text := range texts {
				folded := foldLiteral(text)
				fast := p.mayMatch(folded) && p.matches(text, folded)
				full := p.re.MatchString(text)
				if !p.multiline && full {
					// Only a match that a line gives on its own is ever reported.
					full = slices.ContainsFunc(splitLines(text), p.re.MatchString)
				}
				checked++
				if full {
					matched++
				}
				if fast != full && len(folded) == len(text) {
					t.Errorf("%s/%s: fast path %v, rule %v on %.120q", section, p.id, fast, full, text)
				}
			}
		}
	}
	if matched < 200 {
		t.Errorf("only %d of %d checks matched: the samples prove little", matched, checked)
	}
	t.Logf("%d checks, %d matches", checked, matched)
}

// Nearly every rule should have literals; one without runs on every package.
func TestRulesHaveLiterals(t *testing.T) {
	loadPatterns()
	var without []string
	total := 0
	for _, rules := range patternsBySection {
		for _, p := range rules {
			if total++; len(p.literals) == 0 {
				without = append(without, p.id)
			}
		}
	}
	t.Logf("%d of %d rules have no literals: %v", len(without), total, without)
	if len(without)*10 > total {
		t.Errorf("%d of %d rules have no literals", len(without), total)
	}
}

func TestLooksLikePkgbuildAgreesWithRegexp(t *testing.T) {
	plain := regexp.MustCompile(`(?m)^\s*` + strings.TrimPrefix(pkgbuildMarkerRE.String(), "^"))
	texts := append(testCorpus(t),
		"pkgname=x", "  \t pkgver=1", "x\n\n  source_x86_64=(", "source=x", "build()", "build \n ()",
		"package main\nfunc build() {}", "xpkgname=", "x pkgname=", "\r\npkgrel=1", "arch=(", "arch=x", "\n", "prepare", "\vbuild()")
	for _, text := range texts {
		if got, want := looksLikePkgbuild(text), plain.MatchString(text); got != want {
			t.Errorf("looksLikePkgbuild = %v, regexp %v on %.120q", got, want, text)
		}
	}
}

func testPattern(pattern string) compiledPattern {
	return compiledPattern{
		re:        regexp.MustCompile(pattern),
		multiline: strings.Contains(pattern, `[\s\S]`),
		literals:  requiredLiterals(pattern),
		anchored:  anchoredToText(pattern),
	}
}

// testCorpus is the source of this package and its fixtures: the tests quote hundreds of payloads.
func testCorpus(t *testing.T) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(".", func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		out = append(out, string(b))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// sampleMatch writes a text that a pattern matches, except where a word boundary forbids it.
func sampleMatch(re *syntax.Regexp) string {
	var b strings.Builder
	switch re.Op {
	case syntax.OpLiteral:
		b.WriteString(string(re.Rune))
	case syntax.OpCharClass:
		if len(re.Rune) > 0 {
			r := re.Rune[0]
			for i := 0; i+1 < len(re.Rune); i += 2 {
				for _, c := range "a1 " {
					if re.Rune[i] <= c && c <= re.Rune[i+1] {
						r = c
					}
				}
			}
			b.WriteRune(r)
		}
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		b.WriteByte('x')
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			b.WriteString(sampleMatch(sub))
		}
	case syntax.OpAlternate:
		b.WriteString(sampleMatch(re.Sub[len(re.Sub)-1]))
	case syntax.OpCapture, syntax.OpPlus:
		b.WriteString(sampleMatch(re.Sub[0]))
	case syntax.OpRepeat:
		for range re.Min {
			b.WriteString(sampleMatch(re.Sub[0]))
		}
	}
	return b.String()
}
