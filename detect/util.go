package detect

import (
	"regexp"
	"strings"
)

func splitLines(s string) []string { return strings.Split(s, "\n") }

func trimSpace(s string) string { return strings.TrimSpace(s) }

// pkgbuildMarkerRE matches, at the start of a line, the bash assignments/functions that are
// unique to an Arch PKGBUILD. It deliberately anchors at line start so it never
// fires on a declarative manifest (package.json/composer.json are JSON;
// setup.py/Cargo.toml/*.gemspec use different keys) — those carry no top-level
// `pkgname=` / `source=(` / `build()`.
var pkgbuildMarkerRE = regexp.MustCompile(`^(pkgname=|pkgver=|pkgrel=|arch=\(|source(_[a-z0-9]+)?=\(|(build|package|prepare|check)\s*\(\)\s*\{?)`)

// pkgbuildMarkerWords are what a match of pkgbuildMarkerRE can start with.
var pkgbuildMarkerWords = []string{"pkgname=", "pkgver=", "pkgrel=", "arch=(", "source", "build", "package", "prepare", "check"}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// looksLikePkgbuild reports whether content is an Arch PKGBUILD (or a shell
// snippet shaped like one). PKGBUILD-only analyzers (checksum arrays, source-URL
// hygiene) gate on this so they stop emitting on npm/pypi/etc. manifests, which
// is the source of the P-NO-CHECKSUMS / P-HTTP-SOURCE false positives.
func looksLikePkgbuild(content string) bool {
	if content == "" {
		return false
	}
	for rest := content; ; {
		at := strings.TrimLeft(rest, " \t\f\r")
		if hasAnyPrefix(at, pkgbuildMarkerWords) && pkgbuildMarkerRE.MatchString(at) {
			return true
		}
		n := strings.IndexByte(rest, '\n')
		if n < 0 {
			return false
		}
		rest = rest[n+1:]
	}
}
