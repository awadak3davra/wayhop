package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

// TestComputeUIETag: every embedded asset (name + content) folds into the ETag, so editing a file that
// a hardcoded list used to omit (such as iptv-i18n.js) now busts the browser cache instead of
// returning a stale 304.
func TestComputeUIETag(t *testing.T) {
	base := fstest.MapFS{
		"index.html":   {Data: []byte("<html>")},
		"app.js":       {Data: []byte("app")},
		"i18n.js":      {Data: []byte("core-i18n")},
		"iptv-i18n.js": {Data: []byte("iptv-i18n")},
		"styles.css":   {Data: []byte("css")},
	}
	e1 := computeUIETag(base)
	if !strings.HasPrefix(e1, `W/"wr-`) {
		t.Fatalf("unexpected etag format: %q", e1)
	}
	if computeUIETag(base) != e1 {
		t.Fatal("etag must be deterministic for identical input")
	}
	// Editing ANY asset — including the ones the old hardcoded list omitted — must change the ETag.
	for _, f := range []string{"iptv-i18n.js", "app.js", "index.html", "i18n.js", "styles.css"} {
		m := fstest.MapFS{}
		for k, v := range base {
			m[k] = v
		}
		m[f] = &fstest.MapFile{Data: []byte("CHANGED")}
		if computeUIETag(m) == e1 {
			t.Fatalf("ETag must change when %s changes (stale-cache bug)", f)
		}
	}
	// Adding a brand-new asset also busts it (so a future file can't be silently omitted).
	added := fstest.MapFS{}
	for k, v := range base {
		added[k] = v
	}
	added["new-widget.js"] = &fstest.MapFile{Data: []byte("new")}
	if computeUIETag(added) == e1 {
		t.Fatal("ETag must change when a new asset is added")
	}
}

// TestHealthCarriesTheUIBuild: /api/health names the embedded panel's content hash, and it is the
// static ETag's hash. The panel appends it to every route chunk it loads (loadChunk), so a chunk of
// an earlier build is a different URL and cannot be paired with this build's app.js.
func TestHealthCarriesTheUIBuild(t *testing.T) {
	s := servererrorpaths_server(t)
	s.singbox = nil
	s.ui = fstest.MapFS{"app.js": {Data: []byte("app")}, "page-x.js": {Data: []byte("x")}}
	w := httptest.NewRecorder()
	s.handleHealth(w, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	want := strings.TrimSuffix(strings.TrimPrefix(s.uiETag(), `W/"`), `"`)
	if !strings.HasPrefix(want, "wr-") || !strings.Contains(w.Body.String(), `"ui":"`+want+`"`) {
		t.Fatalf("health must carry ui %q: %s", want, w.Body.String())
	}
}
