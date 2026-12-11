package keenetic

import (
	"reflect"
	"testing"

	"wayhop/internal/model"
)

// Block QUIC on the KeeneticOS fallback core: every TUN NDM routes into leads to a tunnel, so one
// rule ahead of the connections' rules rejects udp/443 from all of them; off, the config is as before.
func TestSingboxFallbackBlockQUIC(t *testing.T) {
	ep := func(id string) *model.Endpoint {
		return &model.Endpoint{ID: id, Enabled: true, Engine: model.EngineSingBox, Protocol: model.ProtoTrojan,
			Server: "198.51.100.30", Port: 443, Params: map[string]any{"password": "pw"}, TLS: &model.TLS{Enabled: true, Type: "tls"}}
	}
	eps := []*model.Endpoint{ep("a"), ep("b")}
	off, err := SingboxFallback(eps, FallbackOptions{})
	if err != nil {
		t.Fatal(err)
	}
	on, err := SingboxFallback(eps, FallbackOptions{BlockQUIC: true})
	if err != nil {
		t.Fatal(err)
	}
	offRules := off.Config["route"].(map[string]any)["rules"].([]map[string]any)
	rules := on.Config["route"].(map[string]any)["rules"].([]map[string]any)
	if len(rules) != len(offRules)+1 || !reflect.DeepEqual(rules[1:], offRules) {
		t.Fatalf("rules = %v", rules)
	}
	want := map[string]any{"inbound": []string{"tun-a", "tun-b"}, "network": "udp", "port": []int{443}, "action": "reject"}
	if !reflect.DeepEqual(rules[0], want) {
		t.Errorf("QUIC rule = %v", rules[0])
	}
}
