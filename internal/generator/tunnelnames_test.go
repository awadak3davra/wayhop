package generator

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wayhop/internal/model"
)

func tunnelnames_profile(server string) *model.Profile {
	key := strings.Repeat("A", 42) + "E="
	return &model.Profile{Endpoints: []model.Endpoint{{ID: "wg", Name: "wg", Enabled: true, Engine: model.EngineSingBox, Protocol: model.ProtoWireGuard,
		Server: server, Port: 51820, Params: map[string]any{"private_key": key, "peer_public_key": key, "local_address": []string{"10.78.0.2/32"}}}}}
}

// A core before 1.14 ends, with everything it carries, when a WireGuard server's name is not found as it
// starts. There the name comes from the daemon's file; elsewhere nothing changes.
func TestWGNamesFromFile(t *testing.T) {
	gen := func(server, core string, dns *model.DNSSettings, override string) string {
		t.Helper()
		p := tunnelnames_profile(server)
		p.DNS = dns
		r, err := Generate(p, Options{MixedPort: 7890, CoreVersion: core, NamesFile: "/etc/wayhop/tunnel-names", CoreOverride: override})
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(r.Config)
		return string(b)
	}
	hosts := `{"path":["/etc/wayhop/tunnel-names"],"tag":"wayhop-tunnels","type":"hosts"}`
	uses := `"domain_resolver":{"server":"wayhop-tunnels"}`
	dns := &model.DNSSettings{Enabled: true, Final: "doh", Servers: []model.DNSServer{{Tag: "doh", Type: "https", Server: "192.0.2.53", Enabled: true}}}
	for _, core := range []string{"1.12.17", "1.13.13", ""} {
		if c := gen("Home.example.test", core, nil, ""); !strings.Contains(c, uses) ||
			!strings.Contains(c, `"dns":{"final":"local","servers":[{"tag":"local","type":"local"},`+hosts+`]}`) ||
			!strings.Contains(c, `"default_domain_resolver":{"server":"local"}`) {
			t.Errorf("core %q, no DNS of its own: %s", core, c)
		}
	}
	if c := gen("home.example.test", "1.13.13", dns, ""); !strings.Contains(c, uses) || !strings.Contains(c, `"final":"doh"`) || !strings.Contains(c, hosts+`]`) {
		t.Errorf("with DNS servers: %s", c)
	}
	if c := gen("home.example.test", "1.13.13", dns, `{"patch":{"dns":{"servers":[{"type":"local","tag":"doh"}]}}}`); !strings.Contains(c, uses) || !strings.Contains(c, hosts+`]`) {
		t.Errorf("an override of the DNS servers lost the file: %s", c)
	}
	for what, c := range map[string]string{"1.14": gen("home.example.test", "1.14.3", dns, ""), "an address": gen("192.0.2.7", "1.13.13", dns, ""), "an IPv6 address": gen("2001:db8::7", "1.13.13", nil, "")} {
		if strings.Contains(c, TunnelNamesTag) {
			t.Errorf("%s: the file is named: %s", what, c)
		}
	}
}

// The real core: a server whose name nobody knows does not stop it.
func TestWGNamesFromFileKeepsTheCoreUp(t *testing.T) {
	bin := os.Getenv("WR_SINGBOX")
	if bin == "" {
		t.Skip("WR_SINGBOX not set")
	}
	version, err := exec.Command(bin, "version").Output()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	names := filepath.Join(dir, "tunnel-names")
	r, err := Generate(tunnelnames_profile("gone.invalid"), Options{CoreVersion: string(version), NamesFile: names})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(r.Config)
	cfg := filepath.Join(dir, "c.json")
	if err := os.WriteFile(cfg, b, 0o600); err != nil {
		t.Fatal(err)
	}
	// An Apply checks the config before the daemon has written the file.
	if out, err := exec.Command(bin, "check", "-c", cfg).CombinedOutput(); err != nil {
		t.Fatalf("sing-box check: %v\n%s", err, out)
	}
	if err := os.WriteFile(names, []byte("192.0.2.1 gone.invalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", "-c", cfg)
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		t.Fatalf("the core ended: %v\n%s", err, out.String())
	case <-time.After(3 * time.Second):
		_ = cmd.Process.Kill()
		<-done
	}
}
