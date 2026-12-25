package archive

import (
	"path"
	"strings"

	"github.com/vulnesis/malscan-engine/detect"
)

// Marker returns the file marker of this archive, for detect.DetectMarked and
// iocscan's MatchMarked.
func (p *Package) Marker() detect.Marker { return p.mark }

func (p *Package) comment() string {
	if p.Registry == PyPI {
		return "#"
	}
	return "//"
}

// Text returns the files that were read, in reading order, each after a header line that names
// it. With p.Marker() it is the content to scan. With the empty Marker it is the same files
// with plain headers, which do not depend on the archive's checksum: use that form to tell
// whether two releases hold the same text.
func (p *Package) Text(mark detect.Marker) string {
	return p.join(mark, func(File) bool { return true })
}

func (p *Package) join(mark detect.Marker, want func(File) bool) string {
	var b strings.Builder
	for _, f := range p.Files {
		if !want(f) {
			continue
		}
		b.WriteString("\n" + mark.Header(p.comment(), f.Path) + "\n")
		b.Write(f.Data)
	}
	return b.String()
}

// InstallText returns what an install runs, for PackageContext.InstallScriptContent.
//
// For npm: a "<hook>: <command>" line for each hook, then the files that run at install or
// start, without JSON and gyp files, and without documentation and C or C++ sources
// that no interpreter is given. For PyPI: setup.py.
func (p *Package) InstallText() string {
	if p.Registry == PyPI {
		var b strings.Builder
		for _, f := range p.Files {
			if f.Group == GroupRun && f.rel == "setup.py" {
				b.Write(f.Data)
				b.WriteByte('\n')
			}
		}
		return b.String()
	}
	var b strings.Builder
	for _, h := range p.Hooks {
		b.WriteString(h.Name + ": " + strings.NewReplacer("\n", " ", "\r", " ").Replace(h.Command) + "\n")
	}
	if len(p.Hooks) == 0 {
		return ""
	}
	for _, f := range p.Files {
		switch path.Ext(strings.ToLower(f.Path)) {
		case ".json", ".gyp", ".gypi":
			continue
		// Sources a gyp file lists are compiled, not run.
		case ".md", ".markdown", ".rst", ".adoc", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp":
			if !f.exec {
				continue
			}
		}
		if f.Group == GroupRun {
			b.Write(f.Data)
			b.WriteByte('\n')
		}
	}
	return b.String()
}
