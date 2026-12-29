package web

import (
	"bytes"
	"compress/gzip"
	"io"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"

	"wayhop/internal/uimin"
)

func packed4test(t *testing.T, src fs.FS) *Packed {
	t.Helper()
	var b bytes.Buffer
	if err := Pack(&b, src, uimin.Minify); err != nil {
		t.Fatal(err)
	}
	p, err := OpenPacked(b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The packed panel is the plain one: the same files, each as a browser is given it, whichever way it is read.
func TestPackedPanelIsThePlainOne(t *testing.T) {
	src := os.DirFS("dist")
	p := packed4test(t, src)
	n := 0
	err := fs.WalkDir(src, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		n++
		b, err := fs.ReadFile(src, name)
		if err != nil {
			return err
		}
		want := uimin.Minify(name, b)
		got, err := fs.ReadFile(p, name)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s reads otherwise: %v", name, err)
		}
		body, ok := p.Gzip(name)
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if !ok || err != nil {
			t.Fatalf("%s has no body: %v", name, err)
		}
		if sent, err := io.ReadAll(zr); err != nil || !bytes.Equal(sent, want) {
			t.Errorf("%s is sent otherwise: %v", name, err)
		}
		if i, err := fs.Stat(p, name); err != nil || i.Size() != int64(len(want)) {
			t.Errorf("%s: stat %v, %v", name, i, err)
		}
		return nil
	})
	if err != nil || n < 100 {
		t.Fatalf("%d files, %v", n, err)
	}
}

func TestPackedIsAFileSystem(t *testing.T) {
	src := fstest.MapFS{"index.html": {Data: []byte("<p>")}, "i18n/ru.js": {Data: []byte("1")}, "i18n/ru/dns.js": {Data: nil}}
	if err := fstest.TestFS(packed4test(t, src), "index.html", "i18n/ru.js", "i18n/ru/dns.js"); err != nil {
		t.Fatal(err)
	}
}

// A browser keeps what it has while the tag stays, so any change of a file must move it, and the same
// files must give the same archive: a release is built more than once.
func TestPackedTagFollowsTheFiles(t *testing.T) {
	src := func(name, text string) fstest.MapFS {
		return fstest.MapFS{"index.html": {Data: []byte("<p>")}, name: {Data: []byte(text)}}
	}
	base := packed4test(t, src("a.js", "one")).Tag()
	if again := packed4test(t, src("a.js", "one")).Tag(); again != base {
		t.Errorf("the same files: %s and %s", base, again)
	}
	for _, c := range [][2]string{{"a.js", "two"}, {"b.js", "one"}} {
		if packed4test(t, src(c[0], c[1])).Tag() == base {
			t.Errorf("%v has the tag of another panel", c)
		}
	}
}

func TestOpenPackedRefusesWhatPackDidNotWrite(t *testing.T) {
	var b bytes.Buffer
	if err := Pack(&b, fstest.MapFS{"a.js": {Data: []byte("one")}}, uimin.Minify); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string][]byte{"empty": nil, "cut": b.Bytes()[:b.Len()/2]} {
		if _, err := OpenPacked(bad); err == nil {
			t.Errorf("%s was opened", name)
		}
	}
}
