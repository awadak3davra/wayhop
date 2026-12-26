package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// dropsUnknown rewrites config.json as a build that does not know panel_tls would.
func dropsUnknown(t *testing.T, path string) {
	t.Helper()
	var m map[string]any
	data, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(data, &m)
	}
	if err != nil {
		t.Fatal(err)
	}
	delete(m, "panel_tls")
	delete(m, "panel_tls_kept")
	data, _ = json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPanelHTTPSSurvivesAStepBackToAnOlderVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	load := func() *Config {
		t.Helper()
		c, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := load()
	c.PanelTLS = &PanelTLS{Listen: ":8443", ACME: &PanelACME{Provider: PanelACMEDuckDNS, Domain: "myhome.duckdns.org", Token: testDuckToken}}
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	copyPath := filepath.Join(filepath.Dir(path), "tls", "panel-tls.json")
	if st, err := os.Stat(copyPath); err != nil || st.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("the copy: %v, %v", st, err)
	}

	dropsUnknown(t, path)
	c = load()
	if c.PanelTLS == nil || c.PanelTLS.Listen != ":8443" || c.PanelTLS.ACME == nil || c.PanelTLS.ACME.Token != testDuckToken {
		t.Fatalf("after the update: %+v", c.PanelTLS)
	}
	if again := load(); again.PanelTLS == nil || !again.PanelTLSKept {
		t.Fatal("it was not saved back")
	}

	// Taken out of the file by hand, it stays out, and the copy goes with the next save.
	c.PanelTLS = nil
	data, _ := json.MarshalIndent(c, "", "  ")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if c = load(); c.PanelTLS != nil {
		t.Fatalf("removed by hand, back anyway: %+v", c.PanelTLS)
	}
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(copyPath); !os.IsNotExist(err) {
		t.Fatalf("switched off, the copy stayed: %v", err)
	}
	dropsUnknown(t, path)
	if c = load(); c.PanelTLS != nil {
		t.Fatal("HTTPS came back after it was switched off")
	}
}

// panel_tls written into config.json by hand has its copy from the first start on.
func TestPanelHTTPSSetByHandIsKeptFromTheFirstStart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	c.PanelTLS = &PanelTLS{Cert: "/etc/wayhop/tls/a.pem", Key: "/etc/wayhop/tls/a.key"}
	data, _ := json.MarshalIndent(c, "", "  ")
	_ = os.WriteFile(path, data, 0o600)
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
	dropsUnknown(t, path)
	if c, err = Load(path); err != nil || c.PanelTLS == nil || c.PanelTLS.Cert != "/etc/wayhop/tls/a.pem" {
		t.Fatalf("%+v, %v", c.PanelTLS, err)
	}
}

// Settings the older version changed meanwhile may no longer fit: the panel then starts as it is.
func TestPanelHTTPSThatNoLongerFitsStaysOff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	c.PanelTLS = &PanelTLS{Listen: ":8443", Cert: "/etc/wayhop/tls/a.pem", Key: "/etc/wayhop/tls/a.key"}
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	c.Listen, c.Ports.UI = ":8443", 8443
	data, _ := json.MarshalIndent(c, "", "  ")
	_ = os.WriteFile(path, data, 0o600)
	dropsUnknown(t, path)
	if c, err = Load(path); err != nil || c.PanelTLS != nil {
		t.Fatalf("%+v, %v", c.PanelTLS, err)
	}
}
