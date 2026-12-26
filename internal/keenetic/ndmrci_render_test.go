package keenetic

import (
	"testing"

	"wayhop/internal/ndmrci"
)

// `show ip policy` as the router's RCI answers it (shape from a live KeeneticOS 5.2.1 router, values
// made up), read by the policy reader written for ndmc's text.
func TestParsePoliciesReadsRCIRendering(t *testing.T) {
	raw := `{"policy":{
	 "Policy0":{"description":"Bypass","mark":"ffffaaa","table4":4096,
	   "route4":{"route":[{"destination":"0.0.0.0/0","gateway":"192.0.2.1","interface":"GigabitEthernet1","metric":1000,"mark":"ffffaab","table4":1}]},
	   "table6":4096},
	 "Policy1":{"description":"VPN","mark":"ffffaab","table4":4098}}}`
	text, refused, err := ndmrci.Text([]byte(raw))
	if err != nil || refused {
		t.Fatalf("Text: %v, refused %v", err, refused)
	}
	got := ParsePolicies(text)
	want := []Policy{{Name: "Policy0", Description: "Bypass", Mark: 0xffffaaa, Table: 4096}, {Name: "Policy1", Description: "VPN", Mark: 0xffffaab, Table: 4098}}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("ParsePolicies = %+v, want %+v\nrendered:\n%s", got, want, text)
	}
}

// `show interface <tunnel>`: the interface's own link and via come before its peer's.
func TestParseInterfaceStatusReadsRCIRendering(t *testing.T) {
	raw := `{"id":"Wireguard2","index":2,"interface-name":"Wireguard2","type":"Wireguard","link":"up","connected":"yes",
	 "state":"up","via":"Wireguard1","wireguard":{"public-key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	 "peer":[{"public-key":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=","remote-endpoint-address":"203.0.113.9","last-handshake":12,"link":"running","via":"GigabitEthernet1"}]}}`
	text, _, err := ndmrci.Text([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	st, ok := ParseInterfaceStatus(text)
	if !ok || st.Link != "up" || st.State != "up" || st.Via != "Wireguard1" || st.HandshakeAgo != 12 || st.RemoteEndpoint != "203.0.113.9" {
		t.Errorf("ParseInterfaceStatus = %+v, %v\nrendered:\n%s", st, ok, text)
	}
}
