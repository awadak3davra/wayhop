package keenetic

import (
	"slices"
	"testing"
)

// KeeneticOS routes the whole prefix of an interface's address into it (util.TunnelAddr).
func TestWireguardCommands_AnAddressRoutesNoOtherNetwork(t *testing.T) {
	e := slotreuse_endpoint("a", "198.51.100.10")
	e.Params["local_address"] = []string{"1.1.1.1/1", "10.8.9.2/24", "2001:db8::2/3"}
	block, err := WireguardCommands(e, WireguardOpts{Index: 10, Metric: 100})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ip address 1.1.1.1 255.255.255.255", "ip address 10.8.9.2 255.255.255.0", "ipv6 address 2001:db8::2/128"} {
		if !slices.Contains(block, want) {
			t.Errorf("no %q in %q", want, block)
		}
	}
}
