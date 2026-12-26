package model

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func peeredTunnel(peers any) Endpoint {
	return Endpoint{ID: "wg", Protocol: ProtoAmneziaWG, Server: "192.0.2.9", Port: 51821, PersistentKeepalive: 15,
		Params: map[string]any{"peer_public_key": "new", "peers": peers}}
}

// The first peer follows the tunnel's own fields, the others and what only the list holds stay, and nothing
// is written into the maps given: a published profile shares them.
func TestSettleFirstPeer(t *testing.T) {
	stale := map[string]any{"server": "192.0.2.1", "port": float64(51820), "public_key": "old", "pre_shared_key": "gone",
		"allowed_ips": []any{"0.0.0.0/0"}, "persistent_keepalive": float64(25)}
	second := map[string]any{"server": "192.0.2.2", "port": float64(1), "public_key": "second"}
	want := map[string]any{"server": "192.0.2.9", "port": 51821, "public_key": "new", "allowed_ips": []any{"0.0.0.0/0"},
		"persistent_keepalive": 15}
	was, _ := json.Marshal([]any{stale, second})

	fromJSON, imported := peeredTunnel([]any{stale, second}), peeredTunnel([]map[string]any{stale, second})
	params := fromJSON.Params
	SettleFirstPeer(&fromJSON)
	SettleFirstPeer(&imported)
	if got := fromJSON.Params["peers"]; !reflect.DeepEqual(got, []any{want, second}) {
		t.Errorf("stored form: %v", got)
	}
	if got := imported.Params["peers"]; !reflect.DeepEqual(got, []map[string]any{want, second}) {
		t.Errorf("imported form: %v", got)
	}
	if now, _ := json.Marshal(params["peers"]); string(now) != string(was) {
		t.Errorf("the shared list was written into: %s", now)
	}

	again := fromJSON
	SettleFirstPeer(&again)
	if reflect.ValueOf(again.Params).Pointer() != reflect.ValueOf(fromJSON.Params).Pointer() {
		t.Error("a settled tunnel was copied")
	}
	for name, e := range map[string]Endpoint{
		"no server":        {Protocol: ProtoWireGuard, Params: map[string]any{"peer_public_key": "new", "peers": []any{stale}}},
		"another protocol": {Protocol: ProtoVLESS, Server: "192.0.2.9", Params: map[string]any{"peer_public_key": "new", "peers": []any{stale}}},
		"a broken list":    {Protocol: ProtoWireGuard, Server: "192.0.2.9", Params: map[string]any{"peer_public_key": "new", "peers": []any{"x"}}},
		"no list":          {Protocol: ProtoWireGuard, Server: "192.0.2.9", Params: map[string]any{"peer_public_key": "new"}},
	} {
		before := e.Params["peers"]
		SettleFirstPeer(&e)
		if !reflect.DeepEqual(e.Params["peers"], before) {
			t.Errorf("%s: %v", name, e.Params["peers"])
		}
	}
}

// A tunnel whose keys are in the list alone keeps them: only where it calls is its own.
func TestSettleFirstPeerKeepsKeysOfItsOwn(t *testing.T) {
	e := Endpoint{Protocol: ProtoWireGuard, Server: "192.0.2.9", Port: 51821, Params: map[string]any{
		"peers": []any{map[string]any{"server": "192.0.2.1", "port": float64(51820), "public_key": "k", "pre_shared_key": "p",
			"persistent_keepalive": float64(25)}}}}
	SettleFirstPeer(&e)
	want := []any{map[string]any{"server": "192.0.2.9", "port": 51821, "public_key": "k", "pre_shared_key": "p",
		"persistent_keepalive": float64(25)}}
	if !reflect.DeepEqual(e.Params["peers"], want) {
		t.Errorf("%v", e.Params["peers"])
	}
}

func TestPeersBeside(t *testing.T) {
	peer := func(ips string) []any { return []any{map[string]any{"allowed_ips": []any{ips}}} }
	settled := func(server, ips string) Endpoint {
		e := peeredTunnel(peer(ips))
		e.Server = server
		SettleFirstPeer(&e)
		return e
	}
	a, b, c := settled("192.0.2.1", "0.0.0.0/0"), settled("192.0.2.2", "0.0.0.0/0"), settled("192.0.2.1", "10.0.0.0/8")
	if !reflect.DeepEqual(PeersBeside(a, "peers"), PeersBeside(b, "peers")) {
		t.Error("another server alone changed what the list adds")
	}
	if reflect.DeepEqual(PeersBeside(a, "peers"), PeersBeside(c, "peers")) {
		t.Error("other allowed addresses were not told apart")
	}
	keysInListOnly := a
	keysInListOnly.Params = map[string]any{"peers": a.Params["peers"]}
	if got, _ := json.Marshal(PeersBeside(keysInListOnly, "peers")); !strings.Contains(string(got), "public_key") {
		t.Errorf("a key that only the list has was left out: %s", got)
	}
	a.Server = "192.0.2.3" // the copies now differ from the tunnel's own
	if !reflect.DeepEqual(PeersBeside(a, "peers"), a.Params["peers"]) {
		t.Error("a list that contradicts the tunnel was shortened")
	}
}

// An OpenVPN profile with several remotes lists its first server too, with the transport.
func TestSettleFirstServerOfOpenVPN(t *testing.T) {
	second := map[string]any{"server": "192.0.2.2", "port": float64(443), "network": "tcp"}
	e := Endpoint{Protocol: ProtoOpenVPN, Server: "192.0.2.9", Port: 1195, Params: map[string]any{"network": "tcp",
		"servers": []any{map[string]any{"server": "192.0.2.1", "port": float64(1194), "network": "udp"}, second}}}
	SettleFirstPeer(&e)
	if want := []any{map[string]any{"server": "192.0.2.9", "port": 1195, "network": "tcp"}, second}; !reflect.DeepEqual(e.Params["servers"], want) {
		t.Errorf("%v", e.Params["servers"])
	}
	if got := PeersBeside(e, "servers"); !reflect.DeepEqual(got, []any{map[string]any{}, second}) {
		t.Errorf("beside the server's own fields: %v", got)
	}
	if got := PeersBeside(e, "network"); got != "tcp" {
		t.Errorf("another param: %v", got)
	}
}

// Whatever keeps a connection out of its own tunnel has to know every server it calls, not the first alone.
func TestServerAddresses(t *testing.T) {
	peers := []any{map[string]any{"server": "192.0.2.1"}, map[string]any{"public_key": "no address"}, map[string]any{"server": " office.example.test "}}
	e := Endpoint{Protocol: ProtoAmneziaWG, Server: "192.0.2.1", Params: map[string]any{"peers": peers}}
	if got := strings.Join(e.ServerAddresses(), " "); got != "192.0.2.1 office.example.test" {
		t.Errorf("a tunnel with several peers calls %q", got)
	}
	e = Endpoint{Protocol: ProtoOpenVPN, Server: "192.0.2.1", Params: map[string]any{"servers": peers}}
	if got := strings.Join(e.ServerAddresses(), " "); got != "192.0.2.1" {
		t.Errorf("an OpenVPN profile calls %q; its other servers are not peers", got)
	}
}
