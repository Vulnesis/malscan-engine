package detect

import (
	"encoding/hex"
	"regexp"
	"strings"
)

// Marker is the per-scan file marker of a concatenated package source. A scan's content names
// each file on a header line, `// ==== src/index.js ==== <marker>`, and only header lines that
// carry this scan's marker start a file. The marker comes from the SHA-256 of the archive the
// files were read from, so no file inside the archive can hold it.
//
// The empty Marker is the plain form, `// ==== src/index.js ====`, which Detect reads.
type Marker string

// headerLikeRe is the start of a line, after a line feed or a carriage return, that any reader of
// the plain form could take for a header.
var headerLikeRe = regexp.MustCompile(`(^|[\r\n])((?://|#|<!--)[ \t]*)====`)

// markerLen is the number of hex digits of the archive's SHA-256 that make a Marker.
const markerLen = 32

// MarkerFromSHA256 returns the Marker of an archive from its SHA-256.
func MarkerFromSHA256(sum [32]byte) Marker {
	return Marker(hex.EncodeToString(sum[:])[:markerLen])
}

var markerOpeners = []struct{ open, close string }{
	{"// ==== ", ""},
	{"# ==== ", ""},
	{"<!-- ==== ", " -->"},
}

// Header returns the header line (without a newline) for the file at path. comment is "//", "#"
// or "<!--"; any other value is read as "//". Line breaks and control characters are removed
// from path.
func (m Marker) Header(comment, path string) string {
	o := markerOpeners[0]
	switch comment {
	case "#":
		o = markerOpeners[1]
	case "<!--":
		o = markerOpeners[2]
	}
	line := o.open + CleanName(path) + " ===="
	if m != "" {
		line += " " + string(m)
	}
	return line + o.close
}

// Member reports whether line is a header of this Marker and returns the file's path. On the
// empty Marker it reports false: the plain form is read by the rules of Detect.
func (m Marker) Member(line string) (string, bool) {
	if m == "" {
		return "", false
	}
	line = strings.TrimRight(line, " \t\r")
	for _, o := range markerOpeners {
		rest, ok := strings.CutPrefix(line, o.open)
		if !ok {
			continue
		}
		rest, ok = strings.CutSuffix(rest, " ==== "+string(m)+o.close)
		if ok {
			return rest, true
		}
	}
	return "", false
}

// CleanName removes line breaks and other control characters from a file name, so that a name
// can never be read as more than one line.
func CleanName(name string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) || r == '\u2028' || r == '\u2029' {
			return -1
		}
		return r
	}, strings.ToValidUTF8(name, "\uFFFD"))
}

// Plain turns content that names its files with this Marker into the plain form that the
// readers of this module parse: a header of this Marker becomes a plain header, and any other
// line that looks like a header is changed by one character so that it is ordinary text. Line
// count and line lengths of the other lines are kept. With an empty Marker, content is returned
// as it is.
func (m Marker) Plain(content string) string {
	if m == "" || !strings.Contains(content, "====") {
		return content
	}
	lines := strings.Split(content, "\n")
	for i, l := range lines {
		path, ok := m.Member(l)
		if !ok {
			lines[i] = headerLikeRe.ReplaceAllString(l, "${1}${2}=-==")
			continue
		}
		comment, _, _ := strings.Cut(l, " ")
		lines[i] = Marker("").Header(comment, path)
	}
	return strings.Join(lines, "\n")
}

// DetectMarked is Detect for content that was built from an archive's files with the archive's
// Marker (see the archive package). Only header lines that carry mark start a file in
// PkgbuildContent and InstallScriptContent. With an empty mark it is Detect. ctx is not changed.
func DetectMarked(ctx *PackageContext, mark Marker) []Finding {
	if mark == "" {
		return Detect(ctx)
	}
	c := *ctx
	c.PkgbuildContent = mark.Plain(c.PkgbuildContent)
	c.InstallScriptContent = mark.Plain(c.InstallScriptContent)
	return Detect(&c)
}
