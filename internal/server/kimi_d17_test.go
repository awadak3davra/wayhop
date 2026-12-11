package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"wayhop/internal/pbr"
)

func TestKimiD17SubscriptionCapFailsClosed(t *testing.T) {
	body := subrefresh_link1 + "\n" + strings.Repeat("#", 8<<20)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write([]byte(body))
	}))
	defer ts.Close()
	s := subrefresh_server(t, ts.URL)

	added, err := s.refreshSubscriptionOnce(context.Background())
	if err == nil {
		t.Fatalf("body past the read cap was accepted as a complete refresh (added=%d)", added)
	}
	if added != 0 {
		t.Fatalf("a rejected refresh added %d endpoints", added)
	}
}

func kimiD17RemoteFileIdentity(t *testing.T, path string) os.FileInfo {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	return fi
}

func TestKimiD17RemoteCacheReplacesRatherThanTruncates(t *testing.T) {
	oldDir := fastDNSRunDir
	fastDNSRunDir = t.TempDir()
	t.Cleanup(func() { fastDNSRunDir = oldDir })

	saveRemoteCopy("srs", pbr.RemoteSet{Source: "https://example.test/feed", Domains: []string{"old.example"}})
	path := filepath.Join(fastDNSRunDir, "fastpath", "srs.remote.json.gz")
	before := kimiD17RemoteFileIdentity(t, path)
	saveRemoteCopy("srs", pbr.RemoteSet{Source: "https://example.test/feed", Domains: []string{"new.example"}})
	if os.SameFile(before, kimiD17RemoteFileIdentity(t, path)) {
		t.Fatal("the last-good cache was truncated and rewritten instead of atomically replaced")
	}
}
