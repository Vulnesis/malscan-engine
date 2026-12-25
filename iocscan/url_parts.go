package iocscan

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// One match of urlRe can hold more than an address: a shell or list separator and what comes
// after it are not excluded there, since a path or a query may hold the same characters. These
// helpers give the shorter readings, which are looked up beside the whole match.

// unescapeSlashes returns the address raw, found at offset base of a line, with each `\/`
// read as `/`. rawAt gives the offset in the line of an offset in the returned address.
func unescapeSlashes(raw string, base int) (u string, rawAt func(int) int) {
	if !strings.Contains(raw, `\/`) {
		return raw, func(i int) int { return base + i }
	}
	var b strings.Builder
	at := make([]int, 0, len(raw)+1)
	for i := 0; i < len(raw); i++ {
		at = append(at, base+i)
		if raw[i] == '\\' && i+1 < len(raw) && raw[i+1] == '/' {
			i++
		}
		b.WriteByte(raw[i])
	}
	at = append(at, base+len(raw))
	return b.String(), func(i int) int { return at[i] }
}

// nextURLRe finds where a further address starts inside one match.
var nextURLRe = regexp.MustCompile(`(?i)[;,|&]https?://`)

// maxURLCuts bounds the look-ups for one address.
const maxURLCuts = 8

// urlParts returns the spans of the addresses in u, one or more. A further address inside a
// query or a fragment is a value of the first one, unless a shell operator (`;`, `|`, `&&`)
// stands before it.
func urlParts(u string) [][2]int {
	var parts [][2]int
	start, seen := 0, 0
	inQuery := false
	for _, m := range nextURLRe.FindAllStringIndex(u, -1) {
		inQuery = inQuery || strings.ContainsAny(u[seen:m[0]], "?#")
		seen = m[0]
		shell := u[m[0]] == ';' || u[m[0]] == '|' || (u[m[0]] == '&' && m[0] > 0 && u[m[0]-1] == '&')
		if inQuery && !shell {
			continue
		}
		parts = append(parts, [2]int{start, m[0]})
		start = m[0] + 1
		inQuery = false
	}
	return append(parts, [2]int{start, len(u)})
}

// hostSpan returns where the host name of the address u starts and ends: it ends at the first
// byte that no host name holds. It reports false when there is no name to read, or when the
// name goes on after that byte.
func hostSpan(u string) (int, int, bool) {
	start := strings.Index(u, "://") + 3
	auth := u[start:]
	if i := strings.IndexAny(auth, "/?#"); i >= 0 {
		auth = auth[:i]
	}
	// A shell ends the word here, so an "@" further on is not the end of a user name.
	if i := strings.IndexAny(auth, ";|"); i >= 0 {
		auth = auth[:i]
	}
	if i := strings.LastIndexByte(auth, '@'); i >= 0 {
		start += i + 1
		auth = auth[i+1:]
	}
	n := hostLen(auth)
	if n == 0 {
		return 0, 0, false
	}
	if n < len(auth) {
		// `name.${REGION}.example` is a longer name, and `%2e` is an escaped part of one.
		if strings.IndexByte("${%", auth[n]) >= 0 && (auth[n-1] == '.' || auth[n-1] == '-') {
			return 0, 0, false
		}
		if auth[n] == '%' && n+2 < len(auth) && isHex(auth[n+1]) && isHex(auth[n+2]) {
			return 0, 0, false
		}
	}
	return start, start + n, true
}

// hostLen returns how many bytes at the start of s a host name may hold: letters, marks and
// digits of any script, and `.`, `-`, `_`. Punctuation and spaces of other scripts end it.
func hostLen(s string) int {
	for i, r := range s {
		if r != '.' && r != '-' && r != '_' && !isNameRune(r) {
			return i
		}
	}
	return len(s)
}

func isNameRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsMark(r) || unicode.IsDigit(r)
}

// endsOutsideASCII reports whether s starts with a character outside ASCII that no name holds.
func endsOutsideASCII(s string) bool {
	if s[0] < utf8.RuneSelf || !utf8.RuneStart(s[0]) {
		return false
	}
	r, _ := utf8.DecodeRuneInString(s)
	return !isNameRune(r)
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// urlCuts returns the lengths at which the address u may end before its last byte: after a host
// that something other than a port, path, query or fragment follows, before a shell operator or
// expansion, before punctuation or a space outside ASCII, and before trailing punctuation. A
// `&` also ends an address that has no query.
func urlCuts(u string) []int {
	var cuts []int
	if _, end, ok := hostSpan(u); ok && end < len(u) && strings.IndexByte(":/?#", u[end]) < 0 {
		cuts = append(cuts, end)
	}
	query := strings.IndexByte(u, '?')
	for i, found := 1, 0; i < len(u) && found < maxURLCuts; i++ {
		switch rest := u[i:]; {
		case rest[0] == ';', rest[0] == '|', strings.HasPrefix(rest, "&&"),
			strings.HasPrefix(rest, "$("), strings.HasPrefix(rest, "${"),
			rest[0] == '&' && (query < 0 || i < query),
			endsOutsideASCII(rest):
			cuts = append(cuts, i)
			found++
		}
	}
	if n := len(strings.TrimRight(u, ";,|&$({%:")); n > 0 && n < len(u) {
		cuts = append(cuts, n)
	}
	return cuts
}

// dottedHost reads the host of the address u with an ideographic full stop, in its full or half
// width form, taken as "." between letters or digits, as a browser takes it. It returns that
// name, where the host starts and how many bytes of u it covers; n is 0 when u holds no such
// stop. The stop also ends a sentence, so this reading is looked up beside the other one.
func dottedHost(u string) (name string, start, n int) {
	start, end, ok := hostSpan(u)
	if !ok || !isIdeographicStop(u[end:]) {
		return "", 0, 0
	}
	var b strings.Builder
	b.WriteString(u[start:end])
	last, _ := utf8.DecodeLastRuneInString(u[start:end])
	stops := 0
	i := end
	for i < len(u) {
		r, size := utf8.DecodeRuneInString(u[i:])
		if isIdeographicStop(u[i:]) {
			next, _ := utf8.DecodeRuneInString(u[i+size:])
			if !isNameRune(last) || !isNameRune(next) {
				break
			}
			r = '.'
			stops++
		} else if r != '.' && r != '-' && r != '_' && !isNameRune(r) {
			break
		}
		b.WriteRune(r)
		last = r
		i += size
	}
	if stops == 0 {
		return "", 0, 0
	}
	return b.String(), start, i - start
}

func isIdeographicStop(s string) bool {
	return strings.HasPrefix(s, "\u3002") || strings.HasPrefix(s, "\uff0e") || strings.HasPrefix(s, "\uff61")
}

// leadHost returns the name at the start of the address u, and where it starts and ends, when
// "&" or "," stands between it and an "@". hostSpan reads the name after the "@". end is not
// above start when there is no such name.
func leadHost(u string) (name string, start, end int) {
	start = strings.Index(u, "://") + 3
	auth := u[start:]
	if i := strings.IndexAny(auth, "/?#;|"); i >= 0 {
		auth = auth[:i]
	}
	at := strings.LastIndexByte(auth, '@')
	if at < 0 || !strings.ContainsAny(auth[:at], "&,") {
		return "", 0, 0
	}
	end = start + hostLen(auth)
	return u[start:end], start, end
}
