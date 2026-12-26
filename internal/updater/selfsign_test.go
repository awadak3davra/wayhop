package updater

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// signRelease adds a checksum list over assets and its signature, made with a key of the test's own that
// takes the release key's place, and puts both files where rt serves them.
func signRelease(t *testing.T, rt *updaterinstall_rt, tag string, assets []Asset) []Asset {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	old := releaseKey
	releaseKey = base64.StdEncoding.EncodeToString(append([]byte("EdTESTKEY1"), pub...))
	t.Cleanup(func() { releaseKey = old })
	var list strings.Builder
	for _, a := range assets {
		list.WriteString(strings.TrimPrefix(a.Digest, "sha256:") + "  " + a.Name + "\n")
	}
	sums := []byte(list.String())
	sig := []byte("untrusted comment: test\n" + base64.StdEncoding.EncodeToString(append([]byte("EdTESTKEY1"), ed25519.Sign(priv, sums)...)) + "\n")
	for name, body := range map[string][]byte{releaseSumsName: sums, releaseSumsName + ".sig": sig} {
		rt.assets["/"+name] = body
		assets = append(assets, Asset{Name: name, URL: "https://github.com/" + DefaultSelfRepo + "/releases/download/" + tag + "/" + name, Digest: updaterinstall_sha256(body), Size: int64(len(body))})
	}
	return assets
}

// signListing signs every release of the listing rt serves.
func signListing(t *testing.T, rt *updaterinstall_rt) *updaterinstall_rt {
	t.Helper()
	var rels []Release
	if err := json.Unmarshal(rt.relJSON, &rels); err != nil {
		t.Fatal(err)
	}
	for i := range rels {
		rels[i].Assets = signRelease(t, rt, rels[i].Tag, rels[i].Assets)
	}
	var err error
	if rt.relJSON, err = json.Marshal(rels); err != nil {
		t.Fatal(err)
	}
	return rt
}

// AmneziaWG's program comes out of WayHop's releases and runs as root as well.
func TestCompanionInstallNeedsTheSignature(t *testing.T) {
	u, e, _ := companionRig(t, []byte("AMNEZIAWG-GO-arm64"))
	pub, _, _ := ed25519.GenerateKey(nil)
	releaseKey = base64.StdEncoding.EncodeToString(append([]byte("EdTESTKEY1"), pub...))
	if _, err := u.Install(context.Background(), e, companionFixtureVersion); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("installed with a signature of someone else's: %v", err)
	}
	if ents, _ := os.ReadDir(u.BinDir); len(ents) != 0 {
		t.Fatalf("%d files were left in the program directory", len(ents))
	}
}

// The key in the daemon, the one in the install scripts and the published one are the same key.
func TestReleaseKeyIsThePublishedOne(t *testing.T) {
	for _, p := range []string{"packaging/feed/keys/wayhop.pub", "packaging/bootstrap.sh", "packaging/install.sh", "packaging/openwrt/install.sh", "packaging/awg/install-awg.sh"} {
		b, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(p)))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), releaseKey) {
			t.Errorf("%s carries another release key", p)
		}
	}
}

// Whoever can write the release writes the digest too: without the maintainer's signature over it the
// running binary stays as it is.
func TestSelfUpdateNeedsTheMaintainersSignature(t *testing.T) {
	const tag, name = "v0.2.0", "wayhop-0.2.0-amd64.tar.gz"
	tgz := updaterinstall_tarGz(t, "wayhop-0.2.0-amd64", "wayhop-amd64", selfUpdateFakeBinary(t))
	other := updaterinstall_sha256([]byte("the build the maintainer signed"))
	run := func(t *testing.T, repo string, change func(rt *updaterinstall_rt, assets []Asset) []Asset) (string, error) {
		t.Helper()
		asset := Asset{Name: name, URL: "https://github.com/x/y/releases/download/" + tag + "/" + name, Digest: updaterinstall_sha256(tgz), Size: int64(len(tgz))}
		rt := &updaterinstall_rt{relPathSuffix: "/releases/tags/" + tag, assets: map[string][]byte{"/" + name: tgz}}
		rt.relJSON = updaterinstall_releaseJSON(t, tag, change(rt, []Asset{asset}))
		dir := t.TempDir()
		exe := filepath.Join(dir, "wayhop")
		if err := os.WriteFile(exe, []byte("OLD-BINARY"), 0o755); err != nil {
			t.Fatal(err)
		}
		u := New(dir, "amd64", nil)
		u.hc = &http.Client{Transport: rt}
		_, err := u.SelfUpdate(context.Background(), repo, tag, exe)
		now, _ := os.ReadFile(exe)
		if string(now) == "OLD-BINARY" {
			return "old", err
		}
		return "new", err
	}
	signed := func(rt *updaterinstall_rt, a []Asset) []Asset { return signRelease(t, rt, tag, a) }

	for what, c := range map[string]struct {
		change func(rt *updaterinstall_rt, a []Asset) []Asset
		says   string
	}{
		"no signature": {func(_ *updaterinstall_rt, a []Asset) []Asset { return a }, "no signed SHA256SUMS.txt"},
		"the archive replaced after signing": {func(rt *updaterinstall_rt, a []Asset) []Asset {
			real := a[0].Digest
			a[0].Digest = other
			a = signed(rt, a)
			a[0].Digest = real
			return a
		}, "replaced after the list was published"},
		"the list rewritten to match": {func(rt *updaterinstall_rt, a []Asset) []Asset {
			a = signed(rt, a)
			rt.assets["/"+releaseSumsName] = append(rt.assets["/"+releaseSumsName], '\n')
			return a
		}, "does not match"},
		"signed with another key": {func(rt *updaterinstall_rt, a []Asset) []Asset {
			a = signed(rt, a)
			releaseKey = base64.StdEncoding.EncodeToString(append([]byte("EdTESTKEY2"), make([]byte, 32)...))
			return a
		}, "not WayHop's"},
		"the archive not in the list": {func(rt *updaterinstall_rt, a []Asset) []Asset {
			return append(a, signed(rt, nil)...)
		}, "has no line for"},
	} {
		t.Run(what, func(t *testing.T) {
			if got, err := run(t, "", c.change); got != "old" || err == nil || !strings.Contains(err.Error(), c.says) {
				t.Fatalf("%s binary, %v", got, err)
			}
		})
	}
	// Everything of an older release, its signature too, published again under a newer version's tag.
	const newer = "v0.3.0"
	asset := Asset{Name: name, URL: "https://github.com/x/y/releases/download/" + newer + "/" + name, Digest: updaterinstall_sha256(tgz), Size: int64(len(tgz))}
	rt := &updaterinstall_rt{relPathSuffix: "/releases/tags/" + newer, assets: map[string][]byte{"/" + name: tgz}}
	rt.relJSON = updaterinstall_releaseJSON(t, newer, signRelease(t, rt, tag, []Asset{asset}))
	dir := t.TempDir()
	exe := filepath.Join(dir, "wayhop")
	if err := os.WriteFile(exe, []byte("OLD-BINARY"), 0o755); err != nil {
		t.Fatal(err)
	}
	u := New(dir, "amd64", nil)
	u.hc = &http.Client{Transport: rt}
	if _, err := u.SelfUpdate(context.Background(), "", newer, exe); err == nil || !strings.Contains(err.Error(), "another version") || !strings.HasPrefix(err.Error(), "not confirmed as WayHop's own release: ") {
		t.Fatalf("an older signed build was installed as %s: %v", newer, err)
	}
	if now, _ := os.ReadFile(exe); string(now) != "OLD-BINARY" {
		t.Fatal("the running binary was replaced")
	}
	if got, err := run(t, "Awadak3Davra/WayHop", signed); got != "new" || err != nil {
		t.Fatalf("signed release: %s binary, %v", got, err)
	}
	if got, err := run(t, "someone/fork", func(_ *updaterinstall_rt, a []Asset) []Asset { return a }); got != "new" || err != nil {
		t.Fatalf("a repository of the operator's own: %s binary, %v", got, err)
	}
}
