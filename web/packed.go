package web

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"
	"time"
)

// Packed is the panel as one archive: every file is a finished gzip body, stored as it goes to a
// browser. Serving one costs neither the time to compress it nor a copy of it in memory.
type Packed struct {
	files map[string]packedFile
	tag   string
}

type packedFile struct {
	gz   []byte // a slice of the archive
	size int64  // of the file itself
}

// Pack writes the files of src to w as OpenPacked reads them. trim is what a browser is given of a file.
func Pack(w io.Writer, src fs.FS, trim func(name string, b []byte) []byte) error {
	var names []string
	err := fs.WalkDir(src, ".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			names = append(names, p)
		}
		return err
	})
	if err != nil {
		return err
	}
	sort.Strings(names)
	zw := zip.NewWriter(w)
	for _, name := range names {
		b, err := fs.ReadFile(src, name)
		if err != nil {
			return err
		}
		out, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err != nil {
			return err
		}
		gz, err := gzip.NewWriterLevel(out, gzip.BestCompression)
		if err != nil {
			return err
		}
		if _, err := gz.Write(trim(name, b)); err != nil {
			return err
		}
		if err := gz.Close(); err != nil {
			return err
		}
	}
	return zw.Close()
}

// OpenPacked reads an archive Pack wrote. The files stay in b, which must not change.
func OpenPacked(b []byte) (*Packed, error) {
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil, err
	}
	p := &Packed{files: make(map[string]packedFile, len(zr.File))}
	h := fnv.New64a()
	for _, f := range zr.File {
		at, err := f.DataOffset()
		if err != nil {
			return nil, err
		}
		end := at + int64(f.UncompressedSize64) //nolint:gosec // checked against the archive below
		if f.Method != zip.Store || end < at+18 || end > int64(len(b)) {
			return nil, fmt.Errorf("%s is not a packed file of the panel", f.Name)
		}
		gz := b[at:end:end]
		p.files[f.Name] = packedFile{gz: gz, size: int64(binary.LittleEndian.Uint32(gz[len(gz)-4:]))}
		fmt.Fprintf(h, "%s\x00%08x\x00", f.Name, f.CRC32)
	}
	p.tag = fmt.Sprintf("%x", h.Sum64())
	return p, nil
}

// Tag changes whenever a file of the panel does.
func (p *Packed) Tag() string { return p.tag }

// Gzip is the file as a finished gzip body. It is not a copy.
func (p *Packed) Gzip(name string) ([]byte, bool) {
	f, ok := p.files[name]
	return f.gz, ok
}

// Open gives a file unpacked, for a browser that takes no gzip and for the daemon's own reading.
func (p *Packed) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	f, ok := p.files[name]
	if !ok {
		if entries := p.dir(name); entries != nil {
			return &openDir{info: packedInfo{name: path.Base(name), dir: true}, entries: entries}, nil
		}
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	zr, err := gzip.NewReader(bytes.NewReader(f.gz))
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	b := make([]byte, f.size)
	if _, err := io.ReadFull(zr, b); err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	return &openFile{Reader: bytes.NewReader(b), info: packedInfo{name: path.Base(name), size: f.size}}, nil
}

// Stat tells a file's size without unpacking it.
func (p *Packed) Stat(name string) (fs.FileInfo, error) {
	if f, ok := p.files[name]; ok {
		return packedInfo{name: path.Base(name), size: f.size}, nil
	}
	if fs.ValidPath(name) && p.dir(name) != nil {
		return packedInfo{name: path.Base(name), dir: true}, nil
	}
	return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
}

// dir is what the directory holds, sorted; nil when there is none of that name.
func (p *Packed) dir(name string) []fs.DirEntry {
	prefix := name + "/"
	if name == "." {
		prefix = ""
	}
	seen := map[string]packedInfo{}
	for file, f := range p.files {
		rest, ok := strings.CutPrefix(file, prefix)
		if !ok {
			continue
		}
		if sub, _, deeper := strings.Cut(rest, "/"); deeper {
			seen[sub] = packedInfo{name: sub, dir: true}
		} else {
			seen[rest] = packedInfo{name: rest, size: f.size}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]fs.DirEntry, 0, len(seen))
	for _, i := range seen {
		out = append(out, fs.FileInfoToDirEntry(i))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out
}

type packedInfo struct {
	name string
	size int64
	dir  bool
}

func (i packedInfo) Name() string       { return i.name }
func (i packedInfo) Size() int64        { return i.size }
func (i packedInfo) ModTime() time.Time { return time.Time{} }
func (i packedInfo) IsDir() bool        { return i.dir }
func (i packedInfo) Sys() any           { return nil }
func (i packedInfo) Mode() fs.FileMode {
	if i.dir {
		return fs.ModeDir | 0o555
	}
	return 0o444
}

type openFile struct {
	*bytes.Reader
	info packedInfo
}

func (f *openFile) Stat() (fs.FileInfo, error) { return f.info, nil }
func (f *openFile) Close() error               { return nil }

type openDir struct {
	info    packedInfo
	entries []fs.DirEntry
}

func (d *openDir) Stat() (fs.FileInfo, error) { return d.info, nil }
func (d *openDir) Close() error               { return nil }
func (d *openDir) Read([]byte) (int, error) {
	return 0, &fs.PathError{Op: "read", Path: d.info.name, Err: fs.ErrInvalid}
}

func (d *openDir) ReadDir(n int) ([]fs.DirEntry, error) {
	if n <= 0 || n > len(d.entries) {
		if n > 0 && len(d.entries) == 0 {
			return nil, io.EOF
		}
		n = len(d.entries)
	}
	out := d.entries[:n]
	d.entries = d.entries[n:]
	return out, nil
}
