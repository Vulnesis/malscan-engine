package detect

import "strings"

// Publish says how far a rule's finding may go without a person. It is a property of the rule:
// every rule in data/patterns.toml declares it, and goPublish declares it for the rules whose ids
// are written in Go.
//
// It does not change what Detect finds or how it classes a finding. Whoever publishes a record
// reads it: a record needs a ClassEvidence finding from a PublishAlone rule, or whatever else that
// publisher accepts for a held one.
type Publish string

const (
	// PublishAlone: the finding may be published with no review.
	PublishAlone Publish = "alone"
	// PublishHeld: the finding waits for something that confirms it. It is the class of every id
	// that the engine does not know.
	PublishHeld Publish = "held"
	// PublishShadow: the finding is recorded and counts for nothing. Evidence, IsMalicious and
	// CombinedVerdict leave it out.
	PublishShadow Publish = "shadow"
)

func (p Publish) valid() bool {
	return p == PublishAlone || p == PublishHeld || p == PublishShadow
}

// goPublish is the publish class of every rule id that is written in Go. A test reads the module's
// source and fails on an id that is neither here nor in data/patterns.toml.
//
// IOC-HOST-NAMED is made by the scanners from an IOC-STIX-MATCH; it is listed so that they find it.
var goPublish = map[string]Publish{
	// Publish alone.
	KnownBadHashID:                  PublishAlone,
	"IOC-STIX-MATCH":                PublishAlone,
	"GEM-GLOBAL-INSTALL-HOOK":       PublishAlone,
	"GO-INIT-HTTP-EXEC":             PublishAlone,
	"JS-INSTALL-REMOTE-IMPORT":      PublishAlone,
	"NUGET-ASSEMBLYLOAD-EGRESS":     PublishAlone,
	"PY-PTH-AUTOIMPORT-PERSISTENCE": PublishAlone,
	"PY-SETUP-CRED-EXFIL":           PublishAlone,

	"B-BIN-DOMAIN-MISMATCH":        PublishHeld,
	"B-BIN-GITHUB-ORG-MISMATCH":    PublishHeld,
	"B-INSTALL-TOPLEVEL-CMD":       PublishHeld,
	"B-MAINTAINER-BATCH":           PublishHeld,
	"B-MAINTAINER-NEW":             PublishHeld,
	"B-MAINTAINER-SINGLE":          PublishHeld,
	"B-NAME-IMPERSONATE":           PublishHeld,
	"B-ORPHAN-TAKEOVER":            PublishHeld,
	"B-SUBMITTER-CHANGED":          PublishHeld,
	"B-TYPOSQUAT":                  PublishHeld,
	"CARGO-CONFIG-PERSISTENCE":     PublishHeld,
	CargoConfigUseID:               PublishHeld,
	HookInstallsPackageID:          PublishHeld,
	HookRunsDownloadID:             PublishHeld,
	HookRemoteCommandID:            PublishHeld,
	HookSendsEnvID:                 PublishHeld,
	HookHiddenProgramID:            PublishHeld,
	"IOC-HOST-NAMED":               PublishHeld,
	"JL-BUILD-DOWNLOAD":            PublishHeld,
	"JL-BUILD-UNVERIFIED-DOWNLOAD": PublishHeld,
	"JS-HOOK-DECODE-EGRESS-SEQ":    PublishHeld,
	"M-COMMENTS-SECURITY":          PublishHeld,
	"M-GITHUB-NOT-FOUND":           PublishHeld,
	"M-GITHUB-STARS-LOW":           PublishHeld,
	"M-GITHUB-STARS-ZERO":          PublishHeld,
	"M-NO-LICENSE":                 PublishHeld,
	"M-NO-MAINTAINER":              PublishHeld,
	"M-NO-URL":                     PublishHeld,
	"M-OUT-OF-DATE":                PublishHeld,
	"M-POP-ZERO":                   PublishHeld,
	"M-VOTES-LOW":                  PublishHeld,
	"M-VOTES-ZERO":                 PublishHeld,
	TriggerChangedEmail:            PublishHeld,
	TriggerNewContributor:          PublishHeld,
	TriggerNewMaintainer:           PublishHeld,
	TriggerNewReporter:             PublishHeld,
	TriggerOrphanAdoption:          PublishHeld,
	TriggerOwnerKnownBad:           PublishHeld,
	TriggerOwnershipTransfer:       PublishHeld,
	"P-CHECKSUM-MISMATCH":          PublishHeld,
	"P-HOMOGRAPH-MIXED-SCRIPT":     PublishHeld,
	"P-HTTP-SOURCE-SKIP":           PublishHeld,
	"P-IDN-PUNYCODE-HOST":          PublishHeld,
	"P-NO-CHECKSUMS":               PublishHeld,
	"P-ONION-C2":                   PublishHeld,
	"P-SKIP-ALL":                   PublishHeld,
	"P-WEAK-CHECKSUMS":             PublishHeld,
	"PY-SETUP-IMPORTLIB-EXEC":      PublishHeld,
	"SA-BINARY-DOWNLOAD-NOCOMPILE": PublishHeld,
	"SA-CHARBYCHAR-CONSTRUCT":      PublishHeld,
	"SA-DATA-BLOB-BASE64":          PublishHeld,
	"SA-DATA-BLOB-HEX":             PublishHeld,
	EntropyTriggerID:               PublishHeld,
	"SA-INDIRECT-EXEC":             PublishHeld,
	"SA-VAR-CONCAT-CMD":            PublishHeld,
	"SA-VAR-CONCAT-EXEC":           PublishHeld,
	"T-AUTHOR-CHANGE":              PublishHeld,
	"T-DIFF-CHECKSUM-REMOVED":      PublishHeld,
	"T-DIFF-MAJOR-REWRITE":         PublishHeld,
	"T-DIFF-NEW-SUSPICIOUS":        PublishHeld,
	"T-DIFF-SOURCE-DOMAIN-CHANGED": PublishHeld,
	"T-MALICIOUS-DIFF":             PublishHeld,
	"T-NEW-PACKAGE":                PublishHeld,
	"T-SINGLE-COMMIT":              PublishHeld,
}

// PublishClass returns the publish class of a rule id. The "IS-" prefix, which marks a match in
// what runs at install, is ignored: such a finding has the class of its rule. An id that no rule
// has is PublishHeld.
func PublishClass(id string) Publish {
	loadPatterns()
	id = strings.TrimPrefix(id, "IS-")
	if p, ok := patternPublish[id]; ok {
		return p
	}
	if p, ok := goPublish[id]; ok {
		return p
	}
	return PublishHeld
}

// RuleIDs returns the id of every rule, without the "IS-" prefix, in no particular order.
func RuleIDs() []string {
	loadPatterns()
	out := make([]string, 0, len(patternPublish)+len(goPublish))
	for id := range patternPublish {
		out = append(out, id)
	}
	for id := range goPublish {
		if _, ok := patternPublish[id]; !ok {
			out = append(out, id)
		}
	}
	return out
}

// shadowed reports whether a finding is from a rule that counts for nothing yet.
func shadowed(f Finding) bool { return PublishClass(f.ID) == PublishShadow }

// setPublish stamps the publish class on findings.
func setPublish(fs []Finding) {
	for i := range fs {
		fs[i].Publish = PublishClass(fs[i].ID)
	}
}
