package archive

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"strings"
)

type kind int

const (
	kindFile kind = iota
	kindSymlink
	kindHardlink
	kindOther // a device, a pipe, a socket
)

// entry is one member of an archive as its container describes it.
type entry struct {
	index int // position in the archive
	name  string
	kind  kind
	size  int64
	link  string
}

// source walks an archive from its start. open returns the content of the entry that visit was
// called with; it is valid until visit returns.
type source interface {
	format() string
	walk(visit func(e entry, open func() (io.Reader, func(), error)) error) error
}

var (
	errTooManyFiles = errors.New("more files than the limit")
	errTooMuch      = errors.New("more unpacked bytes than the limit")
	errRatio        = errors.New("unpacked to archive size ratio over the limit")
	errTime         = errors.New("time limit")
	errTrailing     = errors.New("data after the end of the archive")
	errStop         = errors.New("stop")
)

// ratioFloor is how much may unpack before the ratio is looked at: small archives of
// repetitive text have a high ratio and do no harm.
const ratioFloor = 32 << 20

// meter counts what one walk decompresses and stops it at the limits.
type meter struct {
	ctx    context.Context
	limits Limits
	packed int64
	total  int64
}

func (m *meter) add(n int) error {
	m.total += int64(n)
	switch {
	case m.ctx.Err() != nil:
		return errTime
	case m.total > m.limits.MaxUnpackedBytes:
		return errTooMuch
	case m.total > ratioFloor && m.total/max(m.packed, 1) > m.limits.MaxRatio:
		return errRatio
	}
	return nil
}

type metered struct {
	r io.Reader
	m *meter
}

func (r metered) Read(b []byte) (int, error) {
	n, err := r.r.Read(b)
	if stop := r.m.add(n); stop != nil {
		return n, stop
	}
	return n, err
}

func newSource(ctx context.Context, data []byte, limits Limits) source {
	switch {
	case len(data) > 2 && data[0] == 0x1f && data[1] == 0x8b:
		return &tarSource{ctx: ctx, data: data, limits: limits}
	case len(data) > 3 && data[0] == 'P' && data[1] == 'K':
		return &zipSource{ctx: ctx, data: data, limits: limits}
	}
	return nil
}

type tarSource struct {
	ctx    context.Context
	data   []byte
	limits Limits

	// What a walk saw that unpackers read in different ways.
	folderContent bool
	globals       int
	globalChanges bool
}

func (s *tarSource) format() string { return "tar.gz" }

func (s *tarSource) walk(visit func(entry, func() (io.Reader, func(), error)) error) error {
	gz, err := gzip.NewReader(bytes.NewReader(s.data))
	if err != nil {
		return err
	}
	defer func() { _ = gz.Close() }()
	r := metered{gz, &meter{ctx: s.ctx, limits: s.limits, packed: int64(len(s.data))}}
	tr := tar.NewReader(r)
	s.globals = 0
	for i := 0; ; i++ {
		h, err := tr.Next()
		if err == io.EOF {
			return trailing(r)
		}
		// A name that leaves the archive's folder is reported with a usable header.
		if err != nil && (!errors.Is(err, tar.ErrInsecurePath) || h == nil) {
			return err
		}
		if i >= s.limits.MaxFiles {
			return errTooManyFiles
		}
		e := entry{index: i, name: h.Name, size: h.Size, link: h.Linkname}
		switch h.Typeflag {
		case tar.TypeReg, '\x00', tar.TypeCont, tar.TypeGNUSparse:
			e.kind = kindFile
			// A name that ends "/" is a folder to some unpackers, npm's among them, which
			// then take what follows for further entries, so this reader and they differ.
			if strings.HasSuffix(h.Name, "/") {
				if h.Size == 0 {
					continue
				}
				s.folderContent = true
			}
		case tar.TypeDir:
			s.folderContent = s.folderContent || h.Size > 0
			continue
		case tar.TypeXGlobalHeader:
			s.globals++
			// git writes the commit as a comment, which changes nothing.
			for k := range h.PAXRecords {
				s.globalChanges = s.globalChanges || k != "comment"
			}
			continue
		case tar.TypeSymlink:
			e.kind = kindSymlink
		case tar.TypeLink:
			e.kind = kindHardlink
		default:
			e.kind = kindOther
		}
		err = visit(e, func() (io.Reader, func(), error) { return tr, func() {}, nil })
		if errors.Is(err, errStop) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// trailing reads what follows the end of a tar. Padding is zero bytes; anything else is content
// that another reader of the same archive might unpack.
func trailing(r io.Reader) error {
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Read(buf)
		for _, b := range buf[:n] {
			if b != 0 {
				return errTrailing
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

type zipSource struct {
	ctx    context.Context
	data   []byte
	limits Limits
}

func (s *zipSource) format() string { return "zip" }

func (s *zipSource) walk(visit func(entry, func() (io.Reader, func(), error)) error) error {
	zr, err := zip.NewReader(bytes.NewReader(s.data), int64(len(s.data)))
	if err != nil && (!errors.Is(err, zip.ErrInsecurePath) || zr == nil) {
		return err
	}
	m := &meter{ctx: s.ctx, limits: s.limits, packed: int64(len(s.data))}
	for i, f := range zr.File {
		if i >= s.limits.MaxFiles {
			return errTooManyFiles
		}
		if s.ctx.Err() != nil {
			return errTime
		}
		if strings.HasSuffix(f.Name, "/") && f.UncompressedSize64 == 0 {
			continue
		}
		e := entry{index: i, name: f.Name, size: int64(min(f.UncompressedSize64, 1<<62))}
		open := func() (io.Reader, func(), error) {
			rc, err := f.Open()
			if err != nil {
				return nil, func() {}, err
			}
			return metered{rc, m}, func() { _ = rc.Close() }, nil
		}
		err := visit(e, open)
		if errors.Is(err, errStop) {
			return nil
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// headTail reads r to its end and keeps at most limit bytes: all of it when it fits, else its
// start and its end joined by a line break. size is the number of bytes read and head the
// length of the start when cut.
func headTail(r io.Reader, limit int64) (data []byte, size int64, head int, cut bool, err error) {
	var buf bytes.Buffer
	n, err := io.CopyN(&buf, r, limit)
	size = n
	if err != nil {
		if err == io.EOF {
			err = nil
		}
		return buf.Bytes(), size, 0, false, err
	}
	all := buf.Bytes()
	half := int(limit / 2)
	tail := append([]byte(nil), all[half:]...) // a ring over the last len(tail) bytes
	at := 0
	chunk := make([]byte, 32<<10)
	for {
		m, rerr := r.Read(chunk)
		size += int64(m)
		if len(tail) > 0 {
			b := chunk[:m]
			if len(b) > len(tail) {
				b = b[len(b)-len(tail):]
			}
			k := copy(tail[at:], b)
			copy(tail, b[k:])
			at = (at + len(b)) % len(tail)
		}
		if rerr != nil {
			if rerr != io.EOF {
				err = rerr
			}
			break
		}
	}
	if size == limit {
		return all, size, 0, false, err
	}
	data = make([]byte, 0, int(limit)+1)
	data = append(data, all[:half]...)
	data = append(data, '\n')
	data = append(data, tail[at:]...)
	data = append(data, tail[:at]...)
	return data, size, half, true, err
}
