package importer

import "testing"

// TestKeepaliveRange: "15-25" read as nothing left an idle tunnel behind NAT without its mapping.
func TestKeepaliveRange(t *testing.T) {
	for in, want := range map[string]int{"25": 25, "15-25": 15, " 25 - 15 ": 15, "0-20": 20, "off": 0, "": 0, "-5": 5, "70000": 0, "x-y": 0} {
		if got := keepaliveSeconds(in); got != want {
			t.Errorf("%q gave %d, want %d", in, got, want)
		}
	}
	e, err := Parse("[Interface]\nPrivateKey = AAAA\nAddress = 10.77.0.2/32\n[Peer]\nPublicKey = BBBB\nEndpoint = 192.0.2.1:51820\nPersistentKeepalive = 15-25\n")
	if err != nil || e.Params["persistent_keepalive"] != 15 {
		t.Errorf("a .conf with a range gave %v, %v", e, err)
	}
}
