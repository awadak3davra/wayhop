package keenetic

import (
	"strings"
	"testing"

	"wayhop/internal/model"
)

// An XHTTP connection with downloadSettings dials a second server for its download leg. The
// KeeneticOS plan routed only the main server to the ISP as the anti-loop bypass, so a list covering
// the download server's address sent the core's own download connection into the tunnel it carries.
func TestCompileRoutesBypassForXHTTPDownloadServer(t *testing.T) {
	xh := model.Endpoint{ID: "xh", Enabled: true, Engine: model.EngineSingBox, Protocol: model.ProtoVLESS,
		Server: "203.0.113.5", Port: 443, Params: map[string]any{"uuid": "11111111-2222-3333-4444-555555555555"},
		TLS: &model.TLS{Enabled: true, Type: "tls", SNI: "up.example.com"},
		Transport: &model.Transport{Type: model.TransportXHTTP, Path: "/up", Mode: "packet-up",
			Extra: `{"downloadSettings":{"address":"198.51.100.30","port":443,"network":"xhttp","security":"tls",` +
				`"tlsSettings":{"serverName":"dl.example.com"}}}`}}
	if got := xh.XHTTPDownloadAddress(); got != "198.51.100.30" {
		t.Fatalf("fixture: download address = %q", got)
	}
	p := &model.Profile{
		Endpoints: []model.Endpoint{xh},
		RoutingLists: []model.RoutingList{
			{ID: "vpn", Manual: []string{"198.51.100.0/24"}, Outbound: "xh", Enabled: true},
		},
	}
	plan, err := Compile(p, CompileOptions{Fallback: FallbackOptions{CoreVersion: "1.14.6-extended-2.7.4"}})
	if err != nil {
		t.Fatal(err)
	}
	cmds := strings.Join(plan.Commands(), "\n")
	for _, ip := range []string{"203.0.113.5", "198.51.100.30"} {
		if !strings.Contains(cmds, "ip route "+ip+" 255.255.255.255 ISP") {
			t.Errorf("no anti-loop bypass route for %s:\n%s", ip, cmds)
		}
	}
}
