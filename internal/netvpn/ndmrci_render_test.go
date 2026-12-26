package netvpn

import (
	"testing"

	"wayhop/internal/ndmrci"
)

// rciShowInterface is `show interface` as the router's RCI answers it (shape from a live router on
// KeeneticOS 5.2.1, values made up): a switch port whose own `interface-name` is nested, and two
// WireGuard interfaces whose key sets differ, the first with a peer after its own key.
const rciShowInterface = `{"interface":{
 "GigabitEthernet0":{"id":"GigabitEthernet0","index":0,"interface-name":"GigabitEthernet0","type":"GigabitEthernet",
   "description":"","traits":["Mac","Switch"],"link":"up","connected":"yes","state":"up","mtu":1500,"tx-queue-length":2000,
   "port":{"1":{"id":"GigabitEthernet0/0","index":0,"interface-name":"1","type":"Port","link":"down","description":"lan port"}}},
 "Wireguard0":{"id":"Wireguard0","index":0,"interface-name":"Wireguard0","type":"Wireguard","description":"VPN A",
   "link":"up","connected":"yes","state":"up","mtu":1420,
   "wireguard":{"public-key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","listen-port":43926,
     "peer":[{"public-key":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=","description":"","remote-endpoint-address":"203.0.113.9","link":"running"}]}},
 "Wireguard4":{"id":"Wireguard4","interface-name":"Wireguard4","type":"Wireguard","description":"VPN B",
   "link":"down","connected":"no","state":"down","summary":{"layer":{"conf":"running","link":"pending"}},
   "wireguard":{"public-key":"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=","listen-port":51820}}
}}`

// What ndmc's reader takes from ndmc it takes the same from the RCI's answer once rendered.
func TestNDMInterfaceStatusReadsRCIRendering(t *testing.T) {
	text, refused, err := ndmrci.Text([]byte(rciShowInterface))
	if err != nil || refused {
		t.Fatalf("Text: %v, refused %v", err, refused)
	}
	got := ParseNDMInterfaceStatus(text)
	if len(got) != 3 {
		t.Fatalf("got %d interfaces, want 3 (a port read as an interface?):\n%s", len(got), text)
	}
	want := []NDMInterfaceStatus{
		{Name: "GigabitEthernet0", Type: "GigabitEthernet", Link: "up", Connected: "yes", State: "up", Up: true},
		{Name: "Wireguard0", Type: "Wireguard", Description: "VPN A", Link: "up", Connected: "yes", State: "up", Up: true,
			PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", ListenPort: 43926},
		{Name: "Wireguard4", Type: "Wireguard", Description: "VPN B", Link: "down", Connected: "no", State: "down",
			PublicKey: "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=", ListenPort: 51820},
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("interface %d = %+v\nwant %+v\nrendered:\n%s", i, got[i], want[i], text)
		}
	}
	vpns := parseNDMInterfaces(text)
	if len(vpns) != 2 || vpns[0].NDMName != "Wireguard0" || vpns[1].NDMName != "Wireguard4" || vpns[0].Name != "VPN A" {
		t.Errorf("discovered = %+v", vpns)
	}
}
