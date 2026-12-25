package iocscan

import (
	"regexp"
	"strings"
)

// One match of urlRe can hold more than an address: a shell or list separator and what comes
// after it are not excluded there, since a path or a query may hold the same characters. These
// helpers give the shorter readings, which are looked up beside the whole match.

// nextURLRe finds where a further address starts inside one match.
var nextURLRe = regexp.MustCompile(`(?i)[;,|&]https?://`)

// maxURLCuts bounds the look-ups for one address.
const maxURLCuts = 8

// urlParts returns the spans of the addresses in u, one or more. A further address inside a
// query or a fragment is a value of the first one and is not split off.
func urlParts(u string) [][2]int {
	var parts [][2]int
	start, seen := 0, 0
	inQuery := false
	for _, m := range nextURLRe.FindAllStringIndex(u, -1) {
		inQuery = inQuery || strings.ContainsAny(u[seen:m[0]], "?#")
		seen = m[0]
		if inQuery {
			break
		}
		parts = append(parts, [2]int{start, m[0]})
		start = m[0] + 1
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
	n := 0
	for n < len(auth) && isHostByte(auth[n]) {
		n++
	}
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

func isHostByte(c byte) bool {
	return c >= 0x80 || isASCIILetter(c) || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_'
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// urlCuts returns the lengths at which the address u may end before its last byte: after a host
// that something other than a port, path, query or fragment follows, before a shell operator or
// expansion, and before trailing punctuation.
func urlCuts(u string) []int {
	var cuts []int
	if _, end, ok := hostSpan(u); ok && end < len(u) && strings.IndexByte(":/?#", u[end]) < 0 {
		cuts = append(cuts, end)
	}
	for i, found := 1, 0; i < len(u) && found < maxURLCuts; i++ {
		switch rest := u[i:]; {
		case rest[0] == ';', rest[0] == '|', strings.HasPrefix(rest, "&&"),
			strings.HasPrefix(rest, "$("), strings.HasPrefix(rest, "${"):
			cuts = append(cuts, i)
			found++
		}
	}
	if n := len(strings.TrimRight(u, ";,|&$({%:")); n > 0 && n < len(u) {
		cuts = append(cuts, n)
	}
	return cuts
}
