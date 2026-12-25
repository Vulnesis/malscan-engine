// Package ioc extracts indicators of compromise (and artifact hashes) from a
// malicious package's PKGBUILD, install scripts, and latest-commit diff. It is
// dependency-free apart from its sibling packages, so it can be reused across the VDB processors and package-firewall.
package ioc

import (
	"regexp"
	"strings"

	"github.com/vulnesis/malscan-engine/allow"
	"github.com/vulnesis/malscan-engine/detect"
	"github.com/vulnesis/malscan-engine/iocscan"
)

// IOC is an indicator of compromise extracted from a malicious package. Type
// values match the production open set: domain | url | ipv4 | file-hash |
// install-command | exfil-endpoint | email | wallet | package-name.
type IOC struct {
	Type      string
	Value     string
	Ecosystem string
	Truncated bool
}

// RepoData is the subset of a cloned package repo the extractor needs.
type RepoData struct {
	PkgbuildContent string
	InstallScripts  string
	GitLog          []detect.GitCommit
}

const maxIOCs = 60

// lineWindow is how much of a line before and after an address is read. A minified file is one line.
const lineWindow = 4096

var (
	iocIPv4RE   = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`)
	iocURLRE    = regexp.MustCompile(`https?://[^\s'")\\]+`)
	iocSchemeRE = regexp.MustCompile(`https?://`)
	// iocLeadRE is a dotted name at the start of an address with a separator between it and an "@".
	iocLeadRE       = regexp.MustCompile(`^(https?://[^/?#:;|&,<>@]+\.[^/?#:;|&,<>@]+(?::[0-9]*)?)[;|&,<>][^/?#]*@`)
	iocMoneroRE     = regexp.MustCompile(`\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b`)
	iocEthRE        = regexp.MustCompile(`\b0x[a-fA-F0-9]{40}\b`)
	iocBtcRE        = regexp.MustCompile(`\b(?:bc1[a-z0-9]{25,87}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b`)
	iocHash64RE     = regexp.MustCompile(`\b[a-fA-F0-9]{64}\b`)
	iocInstallRE    = regexp.MustCompile(`\b(?:npm|bun|pnpm|yarn|pip|pip3)\s+(?:install|add|i)\b[^\n;&|]*`)
	emailRE         = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	checksumArrayRE = regexp.MustCompile(`(?ms)^(?:md5|sha1|sha224|sha256|sha384|sha512|b2)sums(?:_[a-zA-Z0-9_]+)?\s*=\s*\((.*?)\)`)
	hexTokenRE      = regexp.MustCompile(`[a-fA-F0-9]{32,128}`)
	hexOnlyRE       = regexp.MustCompile(`^[a-fA-F0-9]+$`)
)

// exfilHostMarkers classify a URL as an exfil/C2 endpoint rather than a source.
var exfilHostMarkers = []string{
	"discord.com/api/webhooks", "discordapp.com/api/webhooks", "api.telegram.org/bot",
	"pastebin.com", "paste.ee", "hastebin.com", "ptpb.pw", "ix.io",
	"bit.ly/", "tinyurl.com/", "t.co/", "is.gd/", "v.gd/", "short.io/",
	"duckdns.org", "no-ip.com", "ddns.net", "dynu.com", "ngrok.io", "ngrok-free.app",
	"webhook.site", "requestbin", "transfer.sh", "0x0.st", "termbin.com",
}

// ExtractIOCs pulls indicators from the PKGBUILD, install scripts, and the
// latest-commit added lines.
func ExtractIOCs(repo *RepoData) []IOC {
	if repo == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []IOC
	addedDiff := addedLines(latestDiff(repo))

	emit := func(typ, val, eco string) {
		val = strings.TrimSpace(strings.Trim(val, `"'<>`))
		if val == "" {
			return
		}
		// Drop benign indicators (reserved/placeholder IPs, registry/CDN/standards/
		// docs domains) so they never become IOCs — this is what stops legit spec
		// links and funding URLs in package source from polluting the STIX feed.
		// File-hash / install-command types are unknown to allow.Benign and are
		// always kept; a wallet is kept unless it is a well-known public constant
		// (zero/burn address, canonical stablecoin contract).
		if allow.Benign(typ, val) {
			return
		}
		key := typ + "|" + strings.ToLower(val)
		if seen[key] || len(out) >= maxIOCs {
			return
		}
		seen[key] = true
		out = append(out, IOC{Type: typ, Value: val, Ecosystem: eco})
	}

	content := repo.PkgbuildContent + "\n" + repo.InstallScripts

	for _, u := range urlValues(content) {
		if t := classifyURL(u); t != "" {
			emit(t, u, "")
		}
	}
	for _, loc := range iocIPv4RE.FindAllStringIndex(content, -1) {
		// Skip loopback/null and version/coordinate-shaped quads (all octets <=31),
		// so version tables in package source don't get minted as IP IOCs.
		ip := content[loc[0]:loc[1]]
		if ip == "127.0.0.1" || ip == "0.0.0.0" || allow.VersionLikeIP(ip) {
			continue
		}
		// The place tells the rest: <version>12.3.5.68</version> of a .nuspec is not an address.
		// Another place in the same text can still be one. The line is cut to what the check reads.
		from, to := max(0, loc[0]-lineWindow), min(len(content), loc[1]+lineWindow)
		if i := strings.LastIndexByte(content[from:loc[0]], '\n'); i >= 0 {
			from += i + 1
		}
		if i := strings.IndexByte(content[loc[1]:to], '\n'); i >= 0 {
			to = loc[1] + i
		}
		line, at := content[from:to], loc[0]-from
		if !iocscan.IPv4IsAddress(line, at, loc[1]-from) || iocscan.IPv4InVersionCall(line, at) {
			continue
		}
		emit("ipv4", ip, "")
	}
	for _, w := range iocMoneroRE.FindAllString(content, -1) {
		emit("wallet", w, "monero")
	}
	for _, w := range iocEthRE.FindAllString(content, -1) {
		emit("wallet", w, "ethereum")
	}
	for _, w := range iocBtcRE.FindAllString(content, -1) {
		emit("wallet", w, "bitcoin")
	}
	for _, cmd := range iocInstallRE.FindAllString(content, -1) {
		emit("install-command", collapseSpace(cmd), npmEcosystem(cmd))
	}
	for _, e := range emailRE.FindAllString(content, -1) {
		emit("email", e, "")
	}

	// File hashes only from added diff lines outside checksum arrays.
	for _, line := range addedDiff {
		if strings.Contains(strings.ToLower(line), "sums") || isChecksumish(line) {
			continue
		}
		for _, h := range iocHash64RE.FindAllString(line, -1) {
			emit("file-hash", h, "sha256")
		}
	}

	return out
}

// DeclaredHashes returns the integrity checksums declared in the PKGBUILD's
// *sums=() arrays. 'SKIP' and dynamic ($-interpolated) entries are excluded.
func DeclaredHashes(repo *RepoData) []string {
	if repo == nil || repo.PkgbuildContent == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range checksumArrayRE.FindAllStringSubmatch(repo.PkgbuildContent, -1) {
		for _, h := range hexTokenRE.FindAllString(m[1], -1) {
			lh := strings.ToLower(h)
			if !seen[lh] {
				seen[lh] = true
				out = append(out, h)
			}
		}
	}
	return out
}

// CandidateHashes returns every artifact hash associated with a package: the
// declared source checksums plus any 64-hex value introduced in the latest
// commit's added lines outside a checksum array.
func CandidateHashes(repo *RepoData) []string {
	if repo == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(h string) {
		lh := strings.ToLower(strings.TrimSpace(h))
		if lh == "" || seen[lh] {
			return
		}
		seen[lh] = true
		out = append(out, h)
	}
	for _, h := range DeclaredHashes(repo) {
		add(h)
	}
	for _, line := range addedLines(latestDiff(repo)) {
		if strings.Contains(strings.ToLower(line), "sums") || isChecksumish(line) {
			continue
		}
		for _, h := range iocHash64RE.FindAllString(line, -1) {
			add(h)
		}
	}
	return out
}

func latestDiff(repo *RepoData) string {
	if len(repo.GitLog) > 0 {
		return repo.GitLog[0].Diff
	}
	return ""
}

func addedLines(diff string) []string {
	if diff == "" {
		return nil
	}
	var out []string
	for l := range strings.SplitSeq(diff, "\n") {
		if strings.HasPrefix(l, "+") && !strings.HasPrefix(l, "+++") {
			out = append(out, strings.TrimPrefix(l, "+"))
		}
	}
	return out
}

// urlValues returns the addresses in content. A shell or list separator ends one: `;`, `|`,
// `&&`, and in an address with no query also `&` and a `,` before a further address. One that
// stands before the "@" of a user name ends nothing. A line can hold many addresses, so each
// byte is read a fixed number of times.
func urlValues(content string) []string {
	var out []string
	for _, rest := range iocURLRE.FindAllString(content, -1) {
		for {
			loc := iocSchemeRE.FindStringIndex(rest)
			if loc == nil || loc[1] == len(rest) {
				break
			}
			rest = rest[loc[0]:]
			end := addressEnd(rest, loc[1]-loc[0])
			out = append(out, strings.TrimRight(rest[:end], "&"))
			// Read the name before the separator as well as the one after the "@".
			if m := iocLeadRE.FindStringSubmatch(rest[:end]); m != nil {
				out = append(out, m[1])
			}
			rest = rest[end:]
		}
	}
	return out
}

// addressEnd returns the length of the address at the start of u, whose host starts at host.
// It reads no further than that, or than the next "/", "?" or "#".
func addressEnd(u string, host int) int {
	from := host
	authority := u[host:]
	if i := strings.IndexAny(authority, "/?#"); i >= 0 {
		authority = authority[:i]
	}
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		from += at + 1
	}
	query := false
	for i := from; i < len(u); i++ {
		switch u[i] {
		case '?':
			query = true
		case ';', '|':
			return i
		case '&':
			if !query || i+1 < len(u) && u[i+1] == '&' {
				return i
			}
		case ',':
			if next := u[i+1:]; !query && (strings.HasPrefix(next, "http://") || strings.HasPrefix(next, "https://")) {
				return i
			}
		}
	}
	return len(u)
}

func classifyURL(u string) string {
	lower := strings.ToLower(u)
	for _, m := range exfilHostMarkers {
		if strings.Contains(lower, m) {
			return "exfil-endpoint"
		}
	}
	return ""
}

func npmEcosystem(cmd string) string {
	lower := strings.ToLower(cmd)
	switch {
	case strings.HasPrefix(lower, "pip"):
		return "pypi"
	case strings.HasPrefix(lower, "npm"), strings.HasPrefix(lower, "bun"),
		strings.HasPrefix(lower, "pnpm"), strings.HasPrefix(lower, "yarn"):
		return "npm"
	}
	return ""
}

// isChecksumish reports a line that is just quoted hex tokens (a sums array body).
func isChecksumish(line string) bool {
	t := strings.TrimSpace(line)
	t = strings.Trim(t, "()")
	t = strings.ReplaceAll(t, "'", " ")
	t = strings.ReplaceAll(t, "\"", " ")
	fields := strings.Fields(t)
	if len(fields) == 0 {
		return false
	}
	for _, f := range fields {
		if f == "SKIP" {
			continue
		}
		if !iocHash64RE.MatchString(f) && len(f) < 32 {
			return false
		}
		if !hexOnlyRE.MatchString(f) && f != "SKIP" {
			return false
		}
	}
	return true
}

func collapseSpace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
