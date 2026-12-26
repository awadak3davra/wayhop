package updater

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// With one download path configured its raw error was returned, and that names the whole address: a
// mirror prefix may carry a token, and the error goes to the log, the panel and Telegram. With two or
// more the paths were named without it.
func TestOneDownloadPathNamesNoMirrorAddress(t *testing.T) {
	const token = "MirrorToken-SeCrEt0045"
	gone := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	defer gone.Close()
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	for name, base := range map[string]string{"answers 418": gone.URL, "does not answer": dead.URL} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			u := New(dir, "amd64", []string{base + "/" + token + "/"})
			asset := Asset{Name: "sing-box.tar.gz", URL: "https://example.com/a.tar.gz", Size: 1 << 10}
			_, small := u.download(context.Background(), asset.URL, 1<<20)
			big := u.streamAssetToFile(context.Background(), asset, "sing-box", filepath.Join(dir, "sing-box.new"), false)
			for what, err := range map[string]error{"download": small, "engine install": big} {
				if err == nil {
					t.Fatalf("%s: want an error", what)
				}
				if strings.Contains(err.Error(), token) {
					t.Errorf("%s names the mirror's token: %v", what, err)
				}
			}
		})
	}
	// The cause stays readable to the callers that ask for it.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	u := New(t.TempDir(), "amd64", []string{gone.URL + "/" + token + "/"})
	if _, err := u.download(ctx, "https://example.com/a.tar.gz", 1<<20); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled download = %v, want context.Canceled in it", err)
	}
}

// A mirror saved without its scheme is left out, and the log says which one without repeating it.
func TestInvalidMirrorIsNotRepeatedInTheLog(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	const token = "MirrorToken-SeCrEt0044"
	if got := sanitizeMirrors([]string{"", "mirror.example.net/" + token + "/"}); len(got) != 1 {
		t.Fatalf("kept %d mirrors, want the direct one", len(got))
	}
	if s := logged.String(); strings.Contains(s, token) || !strings.Contains(s, "mirror 2") {
		t.Fatalf("log: %s", s)
	}
}
