package changeset

import (
	"strings"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
)

// Turning on one of a VPN resolver's switches is a resolver change in the review, said without the
// resolver's details like any other, and undoing it puts the switch back.
func TestDiff_VPNResolverSwitchRowAndUndo(t *testing.T) {
	plane := func(def bool) *model.DNSSettings {
		return &model.DNSSettings{Enabled: true, Final: "doh", Servers: []model.DNSServer{
			{Tag: "doh", Type: "https", Server: "192.0.2.53", Enabled: true},
			{Tag: "office-dns", Type: "openvpn", Endpoint: "ovpn", AcceptDefaultResolvers: def, Enabled: true},
		}}
	}
	base := model.Profile{DNS: plane(false)}
	desired := model.Profile{DNS: plane(true)}
	cs := Diff("", "", base, desired, config.Config{}, config.Config{})
	row := find(t, cs, "dns", "Resolvers")
	if row.Before != "office-dns" || row.After != "accept default resolvers changed" || row.Subsystem != SubDNS {
		t.Fatalf("row = %+v", row)
	}
	gotP, gotC, err := Undo(base, desired, config.Config{}, config.Config{}, reqFor(row))
	if err != nil {
		t.Fatal(err)
	}
	if gotP.DNS.Servers[1].AcceptDefaultResolvers {
		t.Error("undo kept the switch on")
	}
	if after := Diff("", "", base, gotP, config.Config{}, gotC); hasRow(after, row) {
		t.Errorf("the row is still pending after undo: %+v", after.Changes)
	}
}

// U-F6: a resolver edit names the resolver and the settings that changed, never their values.
func TestDiff_ResolverEditNamesResolverAndFields(t *testing.T) {
	plane := func(addr, path string) *model.DNSSettings {
		return &model.DNSSettings{Enabled: true, Final: "dns_secure", Servers: []model.DNSServer{
			{Tag: "dns_secure", Type: "https", Server: "192.0.2.53", Path: path, Enabled: true},
			{Tag: "dns_secure_bk", Type: "https", Server: addr, Enabled: true},
		}}
	}
	base := model.Profile{DNS: plane("198.51.100.53", "")}
	desired := model.Profile{DNS: plane("203.0.113.53", "/custom-query")}
	row := find(t, Diff("", "", base, desired, config.Config{}, config.Config{}), "dns", "Resolvers")
	if row.Before != "dns_secure, dns_secure_bk" || row.After != "dns_secure: path changed; dns_secure_bk: address changed" {
		t.Fatalf("row = %q -> %q", row.Before, row.After)
	}
	for _, leak := range []string{"203.0.113.53", "198.51.100.53", "/custom-query"} {
		if strings.Contains(row.Before+row.After, leak) {
			t.Fatalf("a resolver value leaked into the review: %q", leak)
		}
	}
}
