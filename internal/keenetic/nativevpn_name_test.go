package keenetic

import (
	"strings"
	"testing"

	"wayhop/internal/model"
)

// A connection's name is free text (typed, or taken from a subscription), and it becomes the
// `description` of its interface. Whatever it holds, the argument is one balanced, non-empty value:
// an open quote or an empty description makes the router or WayHop's own check refuse the whole
// Apply, and nothing in the refusal names the connection's name.
func TestWireguardCommands_NameIsAlwaysOneArgument(t *testing.T) {
	const key = "AAAAAAA+AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	for name, want := range map[string]string{
		"MY_VPS":        "MY_VPS",
		"My VPN":        `"My VPN"`,
		`My "fast" VPN`: `"My fast VPN"`,
		`My"VPN`:        "MyVPN",
		"My\tVPN":       `"My VPN"`,
		"My VPN\nx":     `"My VPN"`,
		`My VPN\`:       `"My VPN"`,
		"Нидерланды":    "Нидерланды",
		"\nVPN":         "wg-1",
		`"`:             "wg-1",
		"\t":            "wg-1",
	} {
		cmds, err := WireguardCommands(model.Endpoint{
			ID: "wg-1", Name: name, Engine: model.EngineSingBox, Protocol: model.ProtoWireGuard,
			Server: "192.0.2.1", Port: 51820,
			Params: map[string]any{
				"private_key": key, "peer_public_key": key, "local_address": []string{"10.77.0.2/32"},
			},
		}, WireguardOpts{})
		if err != nil {
			t.Fatalf("%q: %v", name, err)
		}
		got := ""
		for _, c := range cmds {
			if d, ok := strings.CutPrefix(c, "description "); ok {
				got = d
			}
		}
		if got != want {
			t.Errorf("name %q: description %q, want %q", name, got, want)
		}
	}
}
