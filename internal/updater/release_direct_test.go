package updater

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The release a server is told to install as root comes from GitHub or not at all: a mirror would name
// the digest of its own build.
func TestReleaseDirectNeverAsksAMirror(t *testing.T) {
	mirrored := 0
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mirrored++
		fmt.Fprint(w, `{"tag_name":"v9.9.9"}`)
	}))
	defer mirror.Close()
	up := true
	github := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !up {
			http.Error(w, "limit", http.StatusForbidden)
			return
		}
		fmt.Fprintf(w, `{"tag_name":"v1.13.%d"}`, len(r.URL.Path)%10)
	}))
	defer github.Close()
	u := New(t.TempDir(), "arm64", []string{mirror.URL + "/"})
	directAt(t, u, github)
	e := EngineByID("sing-box")
	for _, version := range []string{"", "1.13.19"} {
		if r, err := u.ReleaseDirect(context.Background(), *e, version); err != nil || r.Tag == "" || r.Tag == "v9.9.9" {
			t.Fatalf("%q: %+v, %v", version, r, err)
		}
	}
	up = false
	if r, err := u.ReleaseDirect(context.Background(), *e, "1.13.20"); err == nil {
		t.Fatalf("GitHub refused, yet: %+v", r)
	}
	if mirrored != 0 {
		t.Fatalf("the mirror was asked %d time(s)", mirrored)
	}
}
