package server

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"wayhop/internal/uimin"
	"wayhop/web"
)

// A packed panel is served as the plain one is: the same text to a browser with gzip and without, 304 for
// what it has, and nothing for a name the panel does not have.
func TestStaticServesAPackedPanel(t *testing.T) {
	src := os.DirFS("../../web/dist")
	var b bytes.Buffer
	if err := web.Pack(&b, src, uimin.Minify); err != nil {
		t.Fatal(err)
	}
	packed, err := web.OpenPacked(b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	h := (&Server{ui: packed}).staticHandler()
	get := func(path string, head map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		for k, v := range head {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for path, name := range map[string]string{"/": "index.html", "/app.js": "app.js", "/i18n/ru.js": "i18n/ru.js", "/favicon.ico": "favicon.svg"} {
		raw, err := os.ReadFile("../../web/dist/" + name)
		if err != nil {
			t.Fatal(err)
		}
		want := uimin.Minify(name, raw)
		w := get(path, map[string]string{"Accept-Encoding": "gzip"})
		if w.Code != 200 || w.Header().Get("Content-Encoding") != "gzip" || w.Header().Get("Vary") != "Accept-Encoding" {
			t.Fatalf("%s: %d %v", path, w.Code, w.Header())
		}
		zr, err := gzip.NewReader(w.Body)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(zr); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: another text with gzip (%d bytes, %v)", path, len(got), err)
		}
		if p := get(path, nil); p.Code != 200 || p.Header().Get("Content-Encoding") != "" || !bytes.Equal(p.Body.Bytes(), want) {
			t.Errorf("%s without gzip: %d, %d bytes", path, p.Code, p.Body.Len())
		}
		if c := get(path, map[string]string{"If-None-Match": w.Header().Get("ETag")}); c.Code != http.StatusNotModified {
			t.Errorf("%s again: %d", path, c.Code)
		}
	}
	for _, path := range []string{"/nothing.js", "/i18n/xx.js", "/../ui.zip"} {
		if w := get(path, map[string]string{"Accept-Encoding": "gzip"}); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
}
