package netvpn

import (
	"fmt"
	"testing"

	"wayhop/internal/model"
)

// netifd routes the whole prefix of an interface's address into it (util.TunnelAddr).
func TestInterfaceAddressRoutesNoOtherNetwork(t *testing.T) {
	e := model.Endpoint{Name: "a", Protocol: model.ProtoWireGuard, Server: "198.51.100.10", Port: 51820, Params: map[string]any{
		"private_key": "k", "peer_public_key": "p", "local_address": []any{"1.1.1.1/1", "10.8.9.2/24"}}}
	iface, err := InterfaceFromEndpoint(e, "wg9", ProtoWireGuard)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(iface.Addresses); got != "[1.1.1.1/32 10.8.9.2/24]" {
		t.Errorf("addresses %s", got)
	}
}
