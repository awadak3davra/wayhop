package server

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"wayhop/internal/config"
)

// ownWithCopy is a server with a certificate added in Settings, its chain included. The copy is there at
// once, with no round of the certificate loop.
func ownWithCopy(t *testing.T) (s *Server, certPath, keyPath string) {
	t.Helper()
	s, _ = ownTestServer(t, nil)
	p := goodOwnPair(t)
	if w := putOwn(s, p.cert+p.caPEM, p.key); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	certPath, keyPath = s.panelOwnPaths()
	return s, certPath, keyPath
}

func readAll(t *testing.T, paths ...string) (out [][]byte) {
	t.Helper()
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

func overwrite(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A file lost or damaged on the flash took HTTPS away until somebody found the certificate and added it again.
func TestPanelCertificateComesBackFromItsCopy(t *testing.T) {
	s, cert, key := ownWithCopy(t)
	was := readAll(t, cert, key)
	for i, p := range []string{cert, key} {
		if c := readAll(t, p+panelGood); !bytes.Equal(c[0], was[i]) {
			t.Fatalf("the copy of %s is not the file", filepath.Base(p))
		}
		checkOwnerOnly(t, p+panelGood)
	}
	zeroed := func(b []byte, from int) []byte { return append(bytes.Clone(b[:from]), make([]byte, len(b)-from)...) }
	leaf := bytes.Index(was[0][1:], []byte("-----BEGIN")) + 1
	for name, hurt := range map[string]func(){
		"certificate zeroed":             func() { overwrite(t, cert, zeroed(was[0], 0)) },
		"certificate empty":              func() { overwrite(t, cert, nil) },
		"certificate gone":               func() { _ = os.Remove(cert) },
		"chain zeroed":                   func() { overwrite(t, cert, zeroed(was[0], leaf+100)) },
		"chain cut":                      func() { overwrite(t, cert, was[0][:leaf+100]) },
		"chain overwritten":              func() { overwrite(t, cert, append(bytes.Clone(was[0][:leaf+100]), "\nsomething else\n"...)) },
		"chain cut between certificates": func() { overwrite(t, cert, was[0][:leaf]) },
		"key zeroed":                     func() { overwrite(t, key, zeroed(was[1], 0)) },
		"key cut":                        func() { overwrite(t, key, was[1][:len(was[1])/2]) },
		"key gone":                       func() { _ = os.Remove(key) },
		"both gone":                      func() { _, _ = os.Remove(cert), os.Remove(key) },
		"certificate not one at all":     func() { overwrite(t, cert, []byte("not a certificate\n")) },
	} {
		hurt()
		s.keepPanelPair() // the hourly round of a WayHop still running must not take the damage over
		s.settlePanelFiles()
		if now := readPanelPair(cert, key); !now.usable || !bytes.Equal(now.cert, was[0]) || !bytes.Equal(now.key, was[1]) {
			t.Errorf("%s: not put back (usable %v)", name, now.usable)
			overwrite(t, cert, was[0])
			overwrite(t, key, was[1])
		}
		checkOwnerOnly(t, key)
	}
}

// A pair somebody put there by hand is theirs: sound files are never overwritten, and the copy follows them.
func TestPanelCopyNeverReplacesSoundFiles(t *testing.T) {
	s, cert, key := ownWithCopy(t)
	was := readAll(t, cert, key)
	other := goodOwnPair(t)
	overwrite(t, key, []byte(other.key))
	s.settlePanelFiles()
	if got := readAll(t, key); string(got[0]) != other.key {
		t.Fatal("the key put there by hand was overwritten")
	}
	s.keepPanelPair()
	if got := readAll(t, cert+panelGood, key+panelGood); !bytes.Equal(got[0], was[0]) || !bytes.Equal(got[1], was[1]) {
		t.Fatal("two files that do not belong together became the copy")
	}
	overwrite(t, cert, []byte(other.cert)) // shorter than the chain before it, and not a piece of it
	s.settlePanelFiles()
	if got := readAll(t, cert); string(got[0]) != other.cert {
		t.Fatal("the certificate put there by hand was overwritten")
	}
	s.keepPanelPair()
	if got := readAll(t, cert+panelGood, key+panelGood); string(got[0]) != other.cert || string(got[1]) != other.key {
		t.Fatal("the copy did not follow the new certificate")
	}

	// Damaged with a copy that is no use, or none: left as it is.
	overwrite(t, key+panelGood, nil)
	overwrite(t, cert, nil)
	s.settlePanelFiles()
	if got := readAll(t, cert); len(got[0]) != 0 {
		t.Fatal("something was put in place of the damaged file")
	}
}

func TestPanelCopyGoesWithTheCertificate(t *testing.T) {
	s, cert, key := ownWithCopy(t)
	left := func() (n int) {
		for _, p := range []string{cert, key, cert + panelGood, key + panelGood} {
			if _, err := os.Lstat(p); err == nil {
				n++
			}
		}
		return n
	}
	if left() != 4 {
		t.Fatalf("%d files before", left())
	}
	copied := readAll(t, key+panelGood)
	w := httptest.NewRecorder()
	s.handleDeletePanelOwnCert(w, httptest.NewRequest("DELETE", "/api/panel/tls/cert", nil))
	s.panelACMETick(context.Background(), false)
	if w.Code != 200 || left() != 0 {
		t.Fatalf("%d, %d files left after Remove", w.Code, left())
	}
	// Removed by a WayHop that knew no copies.
	overwrite(t, key+panelGood, copied[0])
	s.settlePanelFiles()
	if left() != 0 {
		t.Fatal("the private key of a removed certificate stays")
	}
}

// One WayHop obtains has a copy too: a damaged file would cost one of the week's five orders. Files named by
// hand are left alone, whatever their names.
func TestPanelCopyIsForWayHopsOwnFiles(t *testing.T) {
	s, dir := acmeTestServer(t)
	calls := 0
	s.panelACMEState().obtain = fakeObtain(t, time.Now, 90*24*time.Hour, &calls)
	s.panelACMETick(context.Background(), false)
	cert, key := filepath.Join(dir, "tls", panelACMECertFile), filepath.Join(dir, "tls", panelACMEKeyFile)
	was := readAll(t, cert, key)
	overwrite(t, cert, nil)
	s.SetPanelCert(nil)
	s.settlePanelFiles()
	s.panelACMETick(context.Background(), false)
	if got := readAll(t, cert, key); calls != 1 || !bytes.Equal(got[0], was[0]) || s.currentPanelCert() == nil {
		t.Fatalf("%d orders, the certificate back: %v", calls, bytes.Equal(got[0], was[0]))
	}
	if fi, _ := os.Stat(cert); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o644 {
		t.Errorf("the certificate came back as %v", fi.Mode().Perm())
	}

	s.cfg.PanelTLS = &config.PanelTLS{Cert: cert, Key: key}
	overwrite(t, cert, nil)
	s.settlePanelFiles()
	if got := readAll(t, cert); len(got[0]) != 0 {
		t.Error("a file named in config.json by hand was written")
	}
}

func TestPanelCopyNeedsRoom(t *testing.T) {
	old := panelFreeBytes
	panelFreeBytes = func(string) (uint64, bool) { return 8 << 10, true }
	t.Cleanup(func() { panelFreeBytes = old })
	_, cert, _ := ownWithCopy(t)
	if _, err := os.Lstat(cert + panelGood); err == nil {
		t.Fatal("the last of the flash went to a copy")
	}
}

// A pair is replaced because its key leaked, say. With no room for a copy of the new one, the copy of the old one
// stayed and came back into service when the new files were damaged.
func TestPanelCopyOfAReplacedPairGoes(t *testing.T) {
	s, cert, key := ownWithCopy(t)
	next := goodOwnPair(t)
	free := panelFreeBytes
	t.Cleanup(func() { panelFreeBytes = free })
	panelFreeBytes = func(string) (uint64, bool) { return panelRoom - 1, true }
	overwrite(t, cert, []byte(next.cert))
	overwrite(t, key, []byte(next.key))
	s.keepPanelPair()
	for _, p := range []string{cert + panelGood, key + panelGood} {
		if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s stays: %v", filepath.Base(p), err)
		}
	}
	if now := readAll(t, cert, key); string(now[1]) != string(next.key) {
		t.Error("the pair in service was touched")
	}
}

// Copied back by hand, a key came out readable by everyone, the unprivileged programs WayHop runs included.
func TestPanelSecretsAreForTheirOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		return
	}
	s, _, key := ownWithCopy(t)
	account, names := filepath.Join(filepath.Dir(key), "account.key"), filepath.Join(filepath.Dir(key), panelUnclearedFile)
	overwrite(t, account, []byte("x"))
	overwrite(t, names, []byte("[]"))
	loosen := func() {
		for _, p := range []string{key, key + panelGood, account, names} {
			if err := os.Chmod(p, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	loosen()
	s.settlePanelFiles()
	for _, p := range []string{key, key + panelGood, account, names} {
		checkOwnerOnly(t, p)
	}
	// Named by hand: it may be shared with another program on purpose.
	s.cfg.PanelTLS = &config.PanelTLS{Cert: "/x/cert.pem", Key: account}
	loosen()
	s.settlePanelFiles()
	if fi, _ := os.Stat(account); fi.Mode().Perm() != 0o644 {
		t.Error("the operator's own file was changed")
	}
}

// Files that go bad under a running WayHop: the certificate in service hides it until the next start.
func TestPanelTellsOfFilesThatWentBad(t *testing.T) {
	s, cert, key := ownWithCopy(t)
	was := readAll(t, cert, key)
	pc := s.currentPanelCert()
	at := time.Now()
	pc.now = func() time.Time { return at }
	problem := func() any {
		at = at.Add(panelCertRecheck + time.Second)
		return panelView(t, s, httptest.NewRequest("GET", "/api/panel/tls", nil))["problem"]
	}
	put := func(path string, b []byte, mtime time.Time) {
		overwrite(t, path, b)
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
	fi, _ := os.Stat(key)
	later := fi.ModTime().Add(time.Hour)
	if p := problem(); p != nil {
		t.Fatalf("problem %v with sound files", p)
	}
	put(key, []byte(goodOwnPair(t).key), later)
	if p := problem(); p != "not_reloaded" {
		t.Fatalf("problem = %v with the key of another certificate", p)
	}
	put(key, was[1], fi.ModTime())
	if p := problem(); p != nil {
		t.Fatalf("problem %v once the key is back", p)
	}
	put(key, nil, later)
	if p := problem(); p != nil {
		t.Fatalf("problem %v though the copy goes back at the next start", p)
	}
	_ = os.Remove(key + panelGood)
	if p := problem(); p != "not_reloaded" {
		t.Fatalf("problem = %v for a damaged key without a copy", p)
	}
	if b := s.backupPanel(s.config()); b != nil {
		t.Fatal("a backup carries a damaged certificate")
	}
}
