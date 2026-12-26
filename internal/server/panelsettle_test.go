package server

import (
	"os"
	"path/filepath"
	"testing"
)

// What a crash leaves in tls/ is a private key or the DNS provider's token under another name. A start
// removes it, and finishes a replacement that was cut off between its two renames.
func TestStartPutsThePanelFilesInOrder(t *testing.T) {
	s, _, _ := authTestServer(t)
	dir := s.panelTLSDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	pair := func(name string) (cert, key []byte) {
		t.Helper()
		tmp := t.TempDir()
		certPath, keyPath := filepath.Join(tmp, "c.pem"), filepath.Join(tmp, "k.pem")
		writePanelPair(t, certPath, keyPath, name)
		cert, _ = os.ReadFile(certPath)
		key, _ = os.ReadFile(keyPath)
		return cert, key
	}
	oldCert, oldKey := pair("old.example.com")
	newCert, newKey := pair("new.example.com")
	put := func(name string, b []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The ACME pair: a crash before the first rename. The old pair serves, the staged one goes.
	put(panelACMECertFile, oldCert)
	put(panelACMEKeyFile, oldKey)
	put(panelACMECertFile+panelStaged, newCert)
	put(panelACMEKeyFile+panelStaged, newKey)
	// The operator's pair: a crash between the renames. The new key is in place, its certificate is not.
	put(panelOwnCertFile, oldCert)
	put(panelOwnKeyFile, newKey)
	put(panelOwnCertFile+panelStaged, newCert)
	put("account.key.123.tmp", oldKey)
	put("panel-tls.json.456.tmp", []byte("{}"))
	put("mine.tmp", []byte("not WayHop's"))

	s.settlePanelFiles()

	for name, want := range map[string][]byte{panelACMECertFile: oldCert, panelACMEKeyFile: oldKey,
		panelOwnCertFile: newCert, panelOwnKeyFile: newKey, "mine.tmp": []byte("not WayHop's")} {
		if b, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(b) != string(want) {
			t.Errorf("%s is not what it should be (%v)", name, err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		switch e.Name() {
		case panelACMECertFile, panelACMEKeyFile, panelOwnCertFile, panelOwnKeyFile, "mine.tmp":
		default:
			t.Errorf("%s was left", e.Name())
		}
	}
}
