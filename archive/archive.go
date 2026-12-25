// Package archive reads a package archive from a registry into the files a scan needs, and
// records what it did and did not read.
//
// Which files run is read from the text. A name that code puts together while it runs, takes
// from a folder listing, decodes or downloads cannot be known, and Complete does not speak
// for it.
//
// Read takes the bytes of an npm tarball, a PyPI source distribution or a wheel. It reads in
// memory only: nothing is written to disk and nothing from the archive is run. The files that
// run at install or start come first, then the files an import loads, then the rest, each group
// with its own budget, so that filler cannot push a file that runs out of the reading.
//
// An archive is hostile input. Its size, its unpacked size, its ratio, its number of files and
// the time taken are limited; names are cleaned; a link is only ever resolved to another file
// of the same archive; and every copy of a repeated name is read. Whatever is not read is in
// the Coverage record, never silently left out.
package archive

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/vulnesis/malscan-engine/detect"
)

// Registry names the registry an archive came from. It decides the layout.
type Registry string

// The registries Read knows. The values are the engine's ecosystem slugs.
const (
	NPM  Registry = "npm"
	PyPI Registry = "pypi"
)

// Group says when a file runs.
type Group int

// The groups, in reading order.
const (
	// GroupRun files run at install or at start: manifests, install hooks and what they run,
	// setup.py and what it imports, build back ends, .pth and sitecustomize.py.
	GroupRun Group = iota + 1
	// GroupImport files run when the package is imported or its command is called.
	GroupImport
	// GroupRest is every other file that is read.
	GroupRest
)

// Reason says why something was not read in full.
type Reason string

// The reasons a Coverage record can hold.
const (
	ReasonDownloadFailed Reason = "download-failed"
	ReasonOverSizeLimit  Reason = "over-size-limit"
	ReasonCut            Reason = "cut"
	ReasonTypeNotRead    Reason = "type-not-read"
	ReasonArchiveError   Reason = "archive-error"
	ReasonCouldNotParse  Reason = "could-not-parse"
)

// Checksum is how the bytes read compare with the checksum the registry published.
type Checksum string

// The results of the comparison.
const (
	ChecksumMatched      Checksum = "matched"
	ChecksumMismatch     Checksum = "mismatch"
	ChecksumNotPublished Checksum = "not published"
)

// Limits bounds what Read does with one archive. A zero field takes its value from
// DefaultLimits.
type Limits struct {
	MaxArchiveBytes  int64         // the archive as downloaded
	MaxUnpackedBytes int64         // all bytes decompressed in one pass over the archive
	MaxRatio         int64         // unpacked to archive size, past 32 MiB unpacked
	MaxFiles         int           // entries in the archive
	MaxDuration      time.Duration // for the whole Read

	// The most read of one file and of all files of a group. A longer file is cut to its
	// start and its end.
	RunFileBytes, RunBytes       int64
	ImportFileBytes, ImportBytes int64
	RestFileBytes, RestBytes     int64
}

// DefaultLimits returns the limits Read uses for fields left at zero.
func DefaultLimits() Limits {
	return Limits{
		MaxArchiveBytes:  64 << 20,
		MaxUnpackedBytes: 512 << 20,
		MaxRatio:         200,
		MaxFiles:         50000,
		MaxDuration:      time.Minute,
		RunFileBytes:     12 << 20,
		RunBytes:         24 << 20,
		ImportFileBytes:  12 << 20,
		ImportBytes:      16 << 20,
		RestFileBytes:    2 << 20,
		RestBytes:        16 << 20,
	}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	set := func(v *int64, def int64) {
		if *v <= 0 {
			*v = def
		}
	}
	set(&l.MaxArchiveBytes, d.MaxArchiveBytes)
	set(&l.MaxUnpackedBytes, d.MaxUnpackedBytes)
	set(&l.MaxRatio, d.MaxRatio)
	set(&l.RunFileBytes, d.RunFileBytes)
	set(&l.RunBytes, d.RunBytes)
	set(&l.ImportFileBytes, d.ImportFileBytes)
	set(&l.ImportBytes, d.ImportBytes)
	set(&l.RestFileBytes, d.RestFileBytes)
	set(&l.RestBytes, d.RestBytes)
	if l.MaxFiles <= 0 {
		l.MaxFiles = d.MaxFiles
	}
	if l.MaxDuration <= 0 {
		l.MaxDuration = d.MaxDuration
	}
	return l
}

// Options says what an archive is.
type Options struct {
	Registry Registry
	Limits   Limits

	// Scripts are the lifecycle scripts of the npm registry's version document. The package's
	// own package.json can differ from them, so the files either one runs are read first.
	Scripts map[string]string

	// Published is the checksum the registry published for this archive: an npm "integrity"
	// value (sha512-… base64), or a sha1, sha256 or sha512 digest in hex. "" when it
	// published none.
	Published string
}

// File is a file that was read.
type File struct {
	Path  string // the name in the archive, cleaned
	Group Group
	// Data is the file, or with Cut its first Head bytes followed by a line break and its
	// last bytes.
	Data []byte
	Size int64 // bytes in the archive
	Cut  bool
	Head int // with Cut, how many bytes of Data are the start of the file

	rel  string // path below the package root
	exec bool   // a command hands it to an interpreter
}

// Binary is a compiled program or byte code in the archive. It is not read as text.
type Binary struct {
	Path   string `json:"path"`
	Type   string `json:"type"` // "elf", "pe", "mach-o", "wasm", "class", "pyc", "native"
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256,omitempty"` // "" when the file could not be read to its end
}

// Hook is a command that an install from the npm registry runs.
type Hook struct {
	Name    string // preinstall, install or postinstall
	Command string
}

// Gap is something that was not read in full.
type Gap struct {
	Path   string `json:"path,omitempty"` // "" for the archive as a whole
	Reason Reason `json:"reason"`
	Detail string `json:"detail,omitempty"`
	CanRun bool   `json:"can_run"`
}

// Coverage is the record of what a Read saw and read.
type Coverage struct {
	Format        string `json:"format,omitempty"` // "tar.gz" or "zip"
	ArchiveSHA256 string `json:"archive_sha256,omitempty"`
	ArchiveBytes  int64  `json:"archive_bytes"`

	FilesSeen    int   `json:"files_seen"` // files and links
	FilesRead    int   `json:"files_read"` // read in full or in part
	FilesCut     int   `json:"files_cut"`
	FilesSkipped int   `json:"files_skipped"`
	BytesRead    int64 `json:"bytes_read"`

	CanRun     int `json:"can_run"`      // files that can run
	CanRunRead int `json:"can_run_read"` // of those, read in full

	Links      int `json:"links,omitempty"`
	Duplicates int `json:"duplicates,omitempty"` // names that occur again
	OddNames   int `json:"odd_names,omitempty"`  // names that had to be cleaned

	GlobalHeaders int `json:"global_headers,omitempty"` // tar headers that apply to what follows

	// Complete is true only when everything that can run was read in full. Nothing else
	// may be taken from an empty Gaps list.
	Complete bool `json:"complete"`

	Reasons     map[Reason]int `json:"reasons,omitempty"` // files by reason, listed or not
	Gaps        []Gap          `json:"gaps,omitempty"`    // what can run, and the archive's own faults
	GapsDropped int            `json:"gaps_dropped,omitempty"`

	Checksum Checksum `json:"checksum,omitempty"`
}

// maxGaps is the most Gaps a Coverage record lists.
const maxGaps = 100

func (c *Coverage) gap(g Gap) {
	if c.Reasons == nil {
		c.Reasons = map[Reason]int{}
	}
	c.Reasons[g.Reason]++
	// A file that cannot run is counted, not listed.
	if g.Path != "" && !g.CanRun {
		return
	}
	c.Complete = false
	if len(c.Gaps) >= maxGaps {
		c.GapsDropped++
		return
	}
	c.Gaps = append(c.Gaps, g)
}

// Unavailable is the record of an archive that was not read at all, for example one that could
// not be downloaded.
func Unavailable(reason Reason, detail string) Coverage {
	var c Coverage
	c.gap(Gap{Reason: reason, Detail: detail, CanRun: true})
	return c
}

// Package is what was read from one archive.
type Package struct {
	Registry Registry
	Files    []File // in reading order: GroupRun, GroupImport, GroupRest
	Binaries []Binary
	Hooks    []Hook // npm: what an install runs, from both manifests
	Coverage Coverage

	mark detect.Marker
}

// ErrRegistry is returned for a registry whose layout Read does not know.
var ErrRegistry = errors.New("archive: registry not supported")

// Read reads the archive in data. A fault in the archive is not an error: it is in the
// Coverage record, beside what could be read. Read returns an error only for an unknown
// registry or when ctx ends.
func Read(ctx context.Context, data []byte, opts Options) (*Package, error) {
	if opts.Registry != NPM && opts.Registry != PyPI {
		return nil, fmt.Errorf("%w: %q", ErrRegistry, opts.Registry)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	limits := opts.Limits.withDefaults()
	sum := sha256.Sum256(data)
	p := &Package{Registry: opts.Registry, mark: detect.MarkerFromSHA256(sum)}
	p.Coverage = Coverage{
		ArchiveSHA256: hex.EncodeToString(sum[:]),
		ArchiveBytes:  int64(len(data)),
		Complete:      true,
		Checksum:      compare(data, opts.Published),
	}
	if int64(len(data)) > limits.MaxArchiveBytes {
		p.Coverage.gap(Gap{Reason: ReasonOverSizeLimit, Detail: "archive size", CanRun: true})
		return p, nil
	}
	timed, cancel := context.WithTimeout(ctx, limits.MaxDuration)
	defer cancel()
	src := newSource(timed, data, limits)
	if src == nil {
		p.Coverage.gap(Gap{Reason: ReasonTypeNotRead, Detail: "not a tar.gz or zip archive", CanRun: true})
		return p, nil
	}
	p.Coverage.Format = src.format()
	r := &reader{ctx: timed, p: p, src: src, limits: limits, opts: opts}
	r.run()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return p, nil
}
