package archive

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"path"
	"slices"
	"strings"

	"github.com/vulnesis/malscan-engine/detect"
)

const (
	sniffBytes = 512
	// maxManifestBytes is the most read of a manifest to plan the reading.
	maxManifestBytes = 4 << 20
	maxNameBytes     = 4096
	// maxRounds bounds how often a file that runs can lead to another that was not known.
	maxRounds = 8
)

// member is a file or link of the archive.
type member struct {
	entry
	path string // cleaned name
	rel  string // path below the package root
	// data is the index of the entry that holds the content: itself, or a link's target.
	data     int
	dataSize int64
	sniff    []byte
	binary   string // the type, when it is a compiled program
	sum      string // the SHA-256 of a binary
	group    Group  // 0 until planned
	order    int    // order in which it was found to run
	allow    int64
	bad      bool // the content could not be opened or read

	content []byte
	read    bool
	cut     bool
	head    int
	size    int64
}

type reader struct {
	p      *Package
	src    source
	limits Limits
	opts   Options

	members []*member
	byRel   map[string][]*member
	planned int
	// faulted says the archive's own fault is already recorded.
	faulted bool
}

func (r *reader) cov() *Coverage { return &r.p.Coverage }

// fault records why the archive as a whole was not read to its end. A later pass meets the
// same fault, so only the first is recorded.
func (r *reader) fault(err error) {
	if err == nil || r.faulted {
		return
	}
	r.faulted = true
	reason, detail := ReasonArchiveError, "the archive is damaged"
	switch {
	case errors.Is(err, errTooManyFiles), errors.Is(err, errTooMuch), errors.Is(err, errRatio), errors.Is(err, errTime):
		reason, detail = ReasonOverSizeLimit, err.Error()
	case errors.Is(err, errTrailing):
		detail = err.Error()
	}
	r.cov().gap(Gap{Reason: reason, Detail: detail, CanRun: true})
}

func (r *reader) run() {
	r.index()
	r.resolveLinks()
	r.relate()
	if r.opts.Registry == NPM {
		r.planNPM()
	} else {
		r.planPyPI()
	}
	r.planRest()
	r.extract()
	r.finish()
}

// cleanPath returns a name as a path inside the archive, and whether it had to be changed in
// a way an ordinary archive never needs.
func cleanPath(name string) (string, bool) {
	n := detect.CleanName(name)
	odd := n != name
	n = strings.ReplaceAll(n, `\`, "/")
	n = strings.TrimPrefix(n, "./")
	c := strings.TrimPrefix(path.Clean("/"+n), "/")
	if strings.HasPrefix(n, "/") || slices.Contains(strings.Split(n, "/"), "..") {
		odd = true
	}
	if len(c) >= 2 && c[1] == ':' {
		c, odd = strings.TrimPrefix(c[2:], "/"), true
	}
	if len(c) > maxNameBytes {
		c, odd = strings.ToValidUTF8(c[len(c)-maxNameBytes:], ""), true
	}
	return c, odd
}

// index lists every member, with the first bytes of each file.
func (r *reader) index() {
	err := r.src.walk(func(e entry, open func() (io.Reader, func(), error)) error {
		p, odd := cleanPath(e.name)
		if odd {
			r.cov().OddNames++
		}
		m := &member{entry: e, path: p, data: e.index, dataSize: e.size}
		r.members = append(r.members, m)
		if e.kind != kindFile {
			return nil
		}
		rd, done, err := open()
		if err != nil {
			m.bad = true
			return nil
		}
		defer done()
		buf := make([]byte, sniffBytes)
		n, err := io.ReadFull(rd, buf)
		m.sniff = buf[:n]
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			m.bad = true
			return r.archiveStop(err)
		}
		m.binary = binaryType(p, m.sniff)
		if m.binary == "" {
			return nil
		}
		h := sha256.New()
		_, _ = h.Write(m.sniff)
		if _, err := io.Copy(h, rd); err != nil {
			m.bad = true
			return r.archiveStop(err)
		}
		m.sum = hex.EncodeToString(h.Sum(nil))
		return nil
	})
	r.fault(err)
}

// archiveStop returns err when no later member can be read either: a limit, or a zip being
// the only format where one bad member leaves the others readable.
func (r *reader) archiveStop(err error) error {
	if r.src.format() != "zip" || errors.Is(err, errTooMuch) || errors.Is(err, errRatio) || errors.Is(err, errTime) {
		return err
	}
	return nil
}

// resolveLinks gives a link the content of the file of this archive that it names.
func (r *reader) resolveLinks() {
	byPath := map[string]*member{}
	for _, m := range r.members {
		byPath[m.path] = m // the last of a name, as an unpacking leaves it
	}
	for _, m := range r.members {
		if m.kind != kindSymlink && m.kind != kindHardlink {
			continue
		}
		r.cov().Links++
		t := m
		for hops := 0; t != nil && t.kind != kindFile && hops < 8; hops++ {
			var to string
			switch t.kind {
			case kindHardlink:
				to, _ = cleanPath(t.link)
			case kindSymlink:
				if path.IsAbs(t.link) {
					to = ""
					break
				}
				to = path.Join(path.Dir(t.path), t.link)
				if to == ".." || strings.HasPrefix(to, "../") {
					to = ""
				}
			}
			t = byPath[to]
		}
		if t == nil || t.kind != kindFile {
			m.bad = true
			continue
		}
		m.data, m.dataSize, m.sniff, m.binary, m.sum = t.index, t.dataSize, t.sniff, t.binary, t.sum
	}
}

// relate sets each member's path below the package root. npm unpacks a tarball without its
// first folder, whatever it is called, and a source distribution has one folder too. A wheel
// has none.
func (r *reader) relate() {
	wheel := false
	if r.opts.Registry == PyPI && r.src.format() == "zip" {
		for _, m := range r.members {
			top, _, _ := strings.Cut(m.path, "/")
			if strings.HasSuffix(top, ".dist-info") {
				wheel = true
				break
			}
		}
	}
	r.byRel = map[string][]*member{}
	seen := map[string]bool{}
	for _, m := range r.members {
		m.rel = m.path
		if _, below, ok := strings.Cut(m.path, "/"); ok && !wheel {
			m.rel = below
		}
		if seen[strings.ToLower(m.path)] {
			r.cov().Duplicates++
		}
		seen[strings.ToLower(m.path)] = true
		r.byRel[m.rel] = append(r.byRel[m.rel], m)
	}
}

// mark puts every member of the path rel into group, unless it is in an earlier one. It
// reports whether any member changed.
func (r *reader) mark(rel string, group Group) bool {
	changed := false
	for _, m := range r.byRel[rel] {
		changed = r.markMember(m, group) || changed
	}
	return changed
}

func (r *reader) markMember(m *member, group Group) bool {
	if m.group != 0 && m.group <= group {
		return false
	}
	r.planned++
	m.group, m.order = group, r.planned
	return true
}

// load reads the start of every member in want, up to its allow, in one pass.
func (r *reader) load(want []*member) {
	if len(want) == 0 {
		return
	}
	byData := map[int][]*member{}
	for _, m := range want {
		byData[m.data] = append(byData[m.data], m)
	}
	left := len(byData)
	err := r.src.walk(func(e entry, open func() (io.Reader, func(), error)) error {
		ms := byData[e.index]
		if len(ms) == 0 {
			return nil
		}
		left--
		rd, done, err := open()
		if err == nil {
			var limit int64
			for _, m := range ms {
				limit = max(limit, m.allow)
			}
			data, size, head, cut, rerr := headTail(rd, limit)
			done()
			for _, m := range ms {
				m.content, m.size, m.head, m.cut, m.read = data, size, head, cut, true
				m.bad = m.bad || rerr != nil
			}
			if rerr != nil {
				return r.archiveStop(rerr)
			}
		} else {
			for _, m := range ms {
				m.bad = true
			}
		}
		if left == 0 {
			return errStop
		}
		return nil
	})
	// The index pass has met every fault of the archive as a whole.
	r.fault(err)
}

// follow reads the manifests and every file known to run, and asks next what each of them runs,
// until that finds no new file.
func (r *reader) follow(next func(m *member, text []byte)) {
	done := map[*member]bool{}
	for round := 0; ; round++ {
		var want []*member
		var total int64
		for _, m := range r.inGroup(GroupRun) {
			if done[m] || m.binary != "" || m.bad {
				continue
			}
			done[m] = true
			m.allow = min(m.dataSize, maxManifestBytes, r.limits.RunFileBytes)
			if total+m.allow > r.limits.RunBytes {
				r.cov().gap(Gap{Path: m.path, Reason: ReasonOverSizeLimit, Detail: "too much runs at install to follow it all", CanRun: true})
				continue
			}
			total += m.allow
			want = append(want, m)
		}
		if len(want) == 0 {
			return
		}
		if round == maxRounds {
			r.cov().gap(Gap{Reason: ReasonOverSizeLimit, Detail: "files that run lead on too far to follow", CanRun: true})
			return
		}
		r.load(want)
		for _, m := range want {
			if !m.read {
				continue
			}
			if m.cut {
				r.cov().gap(Gap{Path: m.path, Reason: ReasonCut, Detail: "what it runs could not all be followed", CanRun: true})
			}
			next(m, m.content)
		}
	}
}

// inGroup returns the members of a group in the order they were found.
func (r *reader) inGroup(g Group) []*member {
	var out []*member
	for _, m := range r.members {
		if m.group == g {
			out = append(out, m)
		}
	}
	slices.SortStableFunc(out, func(a, b *member) int { return a.order - b.order })
	return out
}

// planRest puts every other file that is worth reading into the last group.
func (r *reader) planRest() {
	for _, m := range r.members {
		if m.group == 0 && m.binary == "" && m.kind != kindOther && (canRun(m) || r.opts.Registry == PyPI && isPyMetadata(m.rel)) {
			r.markMember(m, GroupRest)
		}
	}
}

// extract gives each planned file its share of its group's budget, in order, and reads them.
func (r *reader) extract() {
	var want []*member
	for _, g := range []Group{GroupRun, GroupImport, GroupRest} {
		file, total := r.limits.RunFileBytes, r.limits.RunBytes
		switch g {
		case GroupImport:
			file, total = r.limits.ImportFileBytes, r.limits.ImportBytes
		case GroupRest:
			file, total = r.limits.RestFileBytes, r.limits.RestBytes
		}
		for _, m := range r.inGroup(g) {
			m.content, m.read, m.cut, m.head = nil, false, false, 0
			if m.binary != "" || m.bad {
				continue
			}
			m.allow = min(m.dataSize, file, total)
			if m.allow == 0 && m.dataSize > 0 {
				continue
			}
			total -= m.allow
			want = append(want, m)
		}
	}
	r.load(want)
}

// finish fills the Package and the Coverage record.
func (r *reader) finish() {
	c := r.cov()
	c.FilesSeen = len(r.members)
	if c.FilesSeen == 0 {
		c.gap(Gap{Reason: ReasonArchiveError, Detail: "no file in the archive", CanRun: true})
	}
	slices.SortStableFunc(r.members, func(a, b *member) int {
		if a.group != b.group {
			return int(a.group) - int(b.group)
		}
		return a.order - b.order
	})
	for _, m := range r.members {
		runs := canRun(m) || m.group == GroupRun || m.group == GroupImport
		// Without its content, a file with no ending may be a script.
		runs = runs || m.bad && path.Ext(m.path) == ""
		if runs {
			c.CanRun++
		}
		if m.binary != "" && !m.bad {
			r.p.Binaries = append(r.p.Binaries, Binary{Path: m.path, Type: m.binary, Size: m.dataSize, SHA256: m.sum})
		}
		switch {
		case m.read:
			data := m.content
			if isPyMetadata(m.rel) && r.opts.Registry == PyPI {
				data = headers(data)
			}
			r.p.Files = append(r.p.Files, File{Path: m.path, Group: m.group, Data: data, Size: m.size, Cut: m.cut, Head: m.head})
			c.FilesRead++
			c.BytesRead += int64(len(m.content))
			switch {
			case m.bad:
				c.gap(Gap{Path: m.path, Reason: ReasonArchiveError, Detail: "could not be read to its end", CanRun: runs})
			case m.cut:
				c.FilesCut++
				c.gap(Gap{Path: m.path, Reason: ReasonCut, CanRun: runs})
			case runs:
				c.CanRunRead++
			}
			continue
		case m.kind == kindSymlink && m.bad, m.kind == kindHardlink && m.bad:
			c.gap(Gap{Path: m.path, Reason: ReasonTypeNotRead, Detail: "a link to nothing in the archive", CanRun: runs})
		case m.kind == kindOther:
			c.gap(Gap{Path: m.path, Reason: ReasonTypeNotRead, Detail: "not a file", CanRun: runs})
		case m.bad:
			c.gap(Gap{Path: m.path, Reason: ReasonArchiveError, Detail: "could not be read", CanRun: runs})
		case m.binary != "":
			c.gap(Gap{Path: m.path, Reason: ReasonTypeNotRead, Detail: m.binary + " program", CanRun: true})
		case m.group != 0:
			c.gap(Gap{Path: m.path, Reason: ReasonOverSizeLimit, Detail: "reading budget used up", CanRun: runs})
		default:
			c.gap(Gap{Path: m.path, Reason: ReasonTypeNotRead, CanRun: runs})
		}
		c.FilesSkipped++
	}
}

// codeExts are the names of files that an interpreter runs.
var codeExts = map[string]bool{
	".js": true, ".cjs": true, ".mjs": true, ".jsx": true, ".ts": true, ".tsx": true, ".cts": true, ".mts": true,
	".py": true, ".pyw": true, ".pth": true, ".sh": true, ".bash": true, ".zsh": true, ".fish": true,
	".ps1": true, ".psm1": true, ".bat": true, ".cmd": true, ".vbs": true, ".gyp": true, ".gypi": true,
	".rb": true, ".pl": true, ".php": true, ".lua": true,
}

// canRun reports whether a member can run by what it is: its name, its first line, or being a
// compiled program. A file that something runs is in GroupRun whatever it is.
func canRun(m *member) bool {
	if m.binary != "" {
		return true
	}
	base := strings.ToLower(path.Base(m.path))
	switch base {
	case "package.json", "pyproject.toml", "setup.cfg":
		return true
	}
	// A TypeScript declaration file holds types only.
	if strings.HasSuffix(base, ".d.ts") || strings.HasSuffix(base, ".d.mts") || strings.HasSuffix(base, ".d.cts") {
		return false
	}
	return codeExts[path.Ext(base)] || bytes.HasPrefix(m.sniff, []byte("#!"))
}

// binaryType names the kind of compiled program a file is, "" when it is none.
func binaryType(p string, head []byte) string {
	magic := func(s string) bool { return bytes.HasPrefix(head, []byte(s)) }
	switch {
	case magic("\x7fELF"):
		return "elf"
	case magic("MZ") && bytes.IndexByte(head, 0) >= 0:
		return "pe"
	case magic("\xfe\xed\xfa\xce"), magic("\xfe\xed\xfa\xcf"), magic("\xce\xfa\xed\xfe"), magic("\xcf\xfa\xed\xfe"):
		return "mach-o"
	case magic("\xca\xfe\xba\xbe") && bytes.IndexByte(head, 0) >= 0:
		if strings.HasSuffix(strings.ToLower(p), ".class") {
			return "class"
		}
		return "mach-o"
	case magic("\x00asm"):
		return "wasm"
	}
	switch strings.ToLower(path.Ext(p)) {
	case ".pyc", ".pyo":
		return "pyc"
	case ".node", ".so", ".dll", ".exe", ".dylib", ".pyd", ".wasm", ".class", ".jar":
		return "native"
	}
	return ""
}
