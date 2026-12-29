package updater

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

type countingTransport struct{ asked []string }

func (c *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.asked = append(c.asked, r.URL.String())
	return nil, errors.New("no network in this test")
}

// A build from a distribution's feed asks GitHub for nothing of its own: no release list, no digest,
// no binary, whichever door the caller came through.
func TestAFeedBuildNeverAsksGitHubForAProgram(t *testing.T) {
	net := &countingTransport{}
	u := New(t.TempDir(), "arm64", nil)
	u.FeedOnly, u.hc = true, &http.Client{Transport: net}
	ctx := context.Background()
	e := *EngineByID("sing-box")
	asset := Asset{Name: "sing-box-1.12.17-linux-arm64.tar.gz", URL: "https://example.invalid/sing-box.tar.gz", Digest: "sha256:" + strings.Repeat("0", 64)}
	doors := map[string]func() error{
		"Latest":        func() error { _, err := u.Latest(ctx, e); return err },
		"List":          func() error { _, err := u.List(ctx, e, 5); return err },
		"Tags":          func() error { _, err := u.Tags(ctx, e, 5); return err },
		"companion":     func() error { _, err := u.List(ctx, *EngineByID("amneziawg-go"), 5); return err },
		"SelfLatest":    func() error { _, err := u.SelfLatest(ctx, ""); return err },
		"ReleaseDirect": func() error { _, err := u.ReleaseDirect(ctx, e, "1.12.17"); return err },
		"Fit":           func() error { _, err := u.Fit(ctx, e, "v1.12.17"); return err },
		"Install":       func() error { _, err := u.Install(ctx, e, "v1.12.17"); return err },
		"SelfUpdate":    func() error { _, err := u.SelfUpdate(ctx, "", "v0.6.7", t.TempDir()+"/wayhop"); return err },
		"download":      func() error { _, err := u.download(ctx, asset.URL, 1<<20); return err },
		"stream":        func() error { return u.streamAssetToFile(ctx, asset, "sing-box", t.TempDir()+"/x", true) },
	}
	for name, open := range doors {
		if err := open(); !errors.Is(err, ErrFeedOnly) {
			t.Errorf("%s: %v, want the feed refusal", name, err)
		}
	}
	if len(net.asked) != 0 {
		t.Fatalf("it still asked: %v", net.asked)
	}
	// The handlers answer it as a permanent property of the installation, not as a failed download.
	var managed *NativeManagedError
	if !errors.As(error(ErrFeedOnly), &managed) {
		t.Fatal("the refusal is not a NativeManagedError")
	}
	// A server the operator sets up over SSH is not the router.
	if _, err := u.Latest(ForServer(ctx), Engine{Repo: e.Repo}); errors.Is(err, ErrFeedOnly) || len(net.asked) == 0 {
		t.Fatalf("the lookup for a server was refused: %v", err)
	}
}
