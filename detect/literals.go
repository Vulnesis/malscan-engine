package detect

import (
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Most rules cannot match most packages, and finding that out with the regexp engine is what a
// scan spent its time on: 0.88 s of CPU for an average Go module, 94% of it here. Nearly every
// rule needs some fixed text to match at all, so requiredLiterals works that text out from the
// pattern and a rule whose text is absent is passed over without running it. It never changes a
// result: a pattern it cannot reason about gets no literals and always runs.

const (
	// maxExact bounds the strings kept for one sub-pattern, so that alternations inside
	// alternations do not multiply without end.
	maxExact = 32
	// maxClass bounds the characters of a class that is spelled out, like [._-].
	maxClass = 8
)

// requiredLiterals returns strings of which every match of pattern contains at least one, in the
// form foldLiteral gives. It returns nil when there is no such list. None contains a line break,
// so a list that fails on a text also fails on that text with some of its lines blanked.
func requiredLiterals(pattern string) []string {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	return literalsOf(re).best()
}

// mayMatch reports whether the rule could match a text, given foldLiteral of the text.
func (p compiledPattern) mayMatch(folded string) bool {
	if len(p.literals) == 0 {
		return true
	}
	for _, l := range p.literals {
		if strings.Contains(folded, l) {
			return true
		}
	}
	return false
}

// matches reports whether the rule matches a text, given foldLiteral of the text.
//
// A finding needs one line that matches on its own, unless the rule is multiline (reportableLine).
// So the lines that hold a literal are tried first, and matches may answer false where the only
// match crosses a line break. A line that matches is enough for the whole text to match too,
// except when the pattern refers to the start or end of the text.
func (p compiledPattern) matches(text, folded string) bool {
	if p.multiline || len(p.literals) == 0 || len(folded) != len(text) {
		return p.re.MatchString(text)
	}
	return p.matchesLine(text, folded) && (!p.anchored || p.re.MatchString(text))
}

// matchesLine reports whether a line that holds one of the literals matches on its own.
func (p compiledPattern) matchesLine(text, folded string) bool {
	for _, l := range p.literals {
		for from := 0; from < len(folded); {
			at := strings.Index(folded[from:], l)
			if at < 0 {
				break
			}
			at += from
			start := strings.LastIndexByte(folded[:at], '\n') + 1
			end := len(folded)
			if n := strings.IndexByte(folded[at:], '\n'); n >= 0 {
				end = at + n
			}
			if p.re.MatchString(text[start:end]) {
				return true
			}
			from = end
		}
	}
	return false
}

// anchoredToText reports whether a pattern refers to the start or end of the text.
func anchoredToText(pattern string) bool {
	re, err := syntax.Parse(pattern, syntax.Perl)
	return err != nil || refersToText(re)
}

func refersToText(re *syntax.Regexp) bool {
	return re.Op == syntax.OpBeginText || re.Op == syntax.OpEndText || slices.ContainsFunc(re.Sub, refersToText)
}

// foldLiteral lower-cases ASCII letters and the two other characters that a case-insensitive
// pattern matches with an ASCII letter: U+017F (s) and U+212A (k).
func foldLiteral(s string) string {
	plain := true
	for i := 0; i < len(s); i++ {
		if c := s[i]; 'A' <= c && c <= 'Z' || c == 0xC5 || c == 0xE2 {
			plain = false
			break
		}
	}
	if plain {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case 'A' <= c && c <= 'Z':
			b = append(b, c+'a'-'A')
		case c == 0xC5 && strings.HasPrefix(s[i:], "\u017f"):
			b = append(b, 's')
			i += len("\u017f") - 1
		case c == 0xE2 && strings.HasPrefix(s[i:], "\u212a"):
			b = append(b, 'k')
			i += len("\u212a") - 1
		default:
			b = append(b, c)
		}
	}
	return string(b)
}

// literalSet is what is known about the text a sub-pattern matches.
type literalSet struct {
	exact []string // it matches one of these and nothing else; nil when not known
	need  []string // every match contains one of these; nil when not known
}

// best returns the more selective of the two lists.
func (l literalSet) best() []string {
	return moreSelective(l.exact, l.need)
}

// moreSelective compares two lists by their shortest string. An empty string is in every text,
// so a list with one says nothing.
func moreSelective(a, b []string) []string {
	la, lb := shortest(a), shortest(b)
	switch {
	case la == 0 && lb == 0:
		return nil
	case la > lb, la == lb && len(a) <= len(b):
		return a
	}
	return b
}

func shortest(list []string) int {
	if len(list) == 0 {
		return 0
	}
	n := len(list[0])
	for _, s := range list[1:] {
		n = min(n, len(s))
	}
	return n
}

func literalsOf(re *syntax.Regexp) literalSet {
	switch re.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return literalSet{exact: []string{""}}
	case syntax.OpLiteral:
		if s, ok := literalText(re.Rune, re.Flags&syntax.FoldCase != 0); ok {
			return literalSet{exact: []string{s}}
		}
	case syntax.OpCharClass:
		return literalSet{exact: classTexts(re.Rune)}
	case syntax.OpCapture:
		return literalsOf(re.Sub[0])
	case syntax.OpPlus:
		return literalSet{need: literalsOf(re.Sub[0]).best()}
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return literalSet{need: literalsOf(re.Sub[0]).best()}
		}
	case syntax.OpQuest:
		if sub := literalsOf(re.Sub[0]); sub.exact != nil && len(sub.exact) < maxExact {
			return literalSet{exact: union(sub.exact, []string{""})}
		}
	case syntax.OpConcat:
		return concatLiterals(re.Sub)
	case syntax.OpAlternate:
		return alternateLiterals(re.Sub)
	}
	return literalSet{} // any character, any number of times: nothing is known
}

// concatLiterals joins neighbours whose text is fully known and keeps the most selective run.
func concatLiterals(subs []*syntax.Regexp) literalSet {
	run := []string{""}
	var need []string
	whole := true
	for _, sub := range subs {
		l := literalsOf(sub)
		if l.exact != nil && len(run)*len(l.exact) <= maxExact {
			joined := make([]string, 0, len(run)*len(l.exact))
			for _, a := range run {
				for _, b := range l.exact {
					joined = append(joined, a+b)
				}
			}
			run = union(joined, nil)
			continue
		}
		whole = false
		need = moreSelective(need, run)
		need = moreSelective(need, l.need)
		run = []string{""}
		if l.exact != nil {
			run = l.exact
		}
	}
	if whole {
		return literalSet{exact: run}
	}
	return literalSet{need: moreSelective(need, run)}
}

func alternateLiterals(subs []*syntax.Regexp) literalSet {
	var exact, need []string
	allExact := true
	allNeed := true
	for _, sub := range subs {
		l := literalsOf(sub)
		if l.exact == nil {
			allExact = false
		}
		exact = union(exact, l.exact)
		best := l.best()
		if best == nil {
			allNeed = false
		}
		need = union(need, best)
	}
	var out literalSet
	if allExact && len(exact) <= maxExact {
		out.exact = exact
	}
	if allNeed {
		out.need = need
	}
	return out
}

// literalText folds a literal. ok is false when the folded text might not be in a folded match.
func literalText(runes []rune, foldCase bool) (string, bool) {
	for _, r := range runes {
		if !usableRune(r, foldCase) {
			return "", false
		}
	}
	return foldLiteral(string(runes)), true
}

// classTexts lists the characters of a small class, given as ranges, or returns nil.
func classTexts(ranges []rune) []string {
	n := 0
	for i := 0; i+1 < len(ranges); i += 2 {
		n += int(ranges[i+1]-ranges[i]) + 1
		if n > maxClass {
			return nil
		}
	}
	var out []string
	for i := 0; i+1 < len(ranges); i += 2 {
		for r := ranges[i]; r <= ranges[i+1]; r++ {
			if !usableRune(r, false) {
				return nil
			}
			out = append(out, foldLiteral(string(r)))
		}
	}
	return union(out, nil)
}

// usableRune excludes the characters whose presence in a match does not mean the same bytes are
// in the folded text: a line break (lines may be blanked), the replacement character (it matches
// any invalid byte), and non-ASCII letters matched without regard to case.
func usableRune(r rune, foldCase bool) bool {
	if r == '\n' || r == utf8.RuneError {
		return false
	}
	return r < utf8.RuneSelf || !foldCase || unicode.SimpleFold(r) == r
}

// union returns the distinct strings of both lists in order.
func union(a, b []string) []string {
	if len(a)+len(b) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, s := range list {
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}
