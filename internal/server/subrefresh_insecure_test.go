package server

import (
	"context"
	"net/http"
	"testing"

	"wayhop/internal/model"
	"wayhop/internal/store"
)

// The operator switched certificate checks on (or off) for a subscription's connection, and then the
// provider changed another setting. The switch is still the operator's: taking the entry whole turned
// the checks off again, unasked.
func TestSubRefresh_AnotherChangeLeavesTheOperatorsCertificateCheck(t *testing.T) {
	const vless = "vless://00000000-0000-4000-8000-000000000001@203.0.113.10:443?type=tcp&security=tls&sni=a.example.com"
	const hy = "hysteria2://pw@203.0.113.10:443?sni=a.example.com&obfs=salamander&obfs-password="
	for _, c := range []struct {
		name          string
		before, after string
		own, restart  bool // own: what the operator sets Insecure to
		want          bool
	}{
		{"checks on", vless + "&allowInsecure=1&fp=chrome", vless + "&allowInsecure=1&fp=firefox", false, false, false},
		{"checks off", vless + "&fp=chrome", vless + "&fp=firefox", true, false, true},
		{"after a restart", hy + "one&insecure=1", hy + "two&insecure=1", false, true, false},
		{"the provider's own change", vless + "&fp=chrome", vless + "&fp=chrome&allowInsecure=1", false, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, prov := subprune_setup(t, true)
			prov.raw(c.before)
			subprune_refresh(t, s)
			e := s.store.Profile().Endpoints[0]
			rev := store.At(model.EndpointRev(e))
			tls := *e.TLS
			tls.Insecure, e.TLS = c.own, &tls
			if code, out := s.saveEndpoint(context.Background(), e, nil, rev); code != http.StatusOK {
				t.Fatalf("save: %d %v", code, out)
			}
			subprune_refresh(t, s)
			if c.restart {
				s.subStatus.forget()
			}
			prov.raw(c.after)
			_, res := subprune_refresh(t, s)
			got := s.store.Profile().Endpoints
			if len(got) != 1 || res.Updated != 1 || got[0].TLS.Insecure != c.want {
				t.Fatalf("certificate checks off = %v, want %v (%+v)", got[0].TLS.Insecure, c.want, res)
			}
		})
	}
}
