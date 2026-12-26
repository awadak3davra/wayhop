package server

import "testing"

// A wildcard certificate (*.<label>.<zone>, the name service) lets in only the names that spell one
// of this router's own private addresses, not every name under the zone.
func TestHostGuardWildcardAllowsOnlyOwnAddressNames(t *testing.T) {
	old := localAddrs
	localAddrs = func() map[string]struct{} {
		return map[string]struct{}{"10.77.0.1": {}, "127.0.0.1": {}, "203.0.113.5": {}}
	}
	t.Cleanup(func() { localAddrs = old })
	d := newHostDecider(func() []string { return []string{"*.abcdefgh2345.names.example"} }, nil)
	for host, want := range map[string]bool{
		"10-77-0-1.abcdefgh2345.names.example":      true,
		"10-77-0-1.abcdefgh2345.names.example:8088": true,
		"10-77-0-1.ABCDEFGH2345.names.example.":     true,
		"10-77-0-2.abcdefgh2345.names.example":      false, // not this router's
		"203-0-113-5.abcdefgh2345.names.example":    false, // its own, but public
		"127-0-0-1.abcdefgh2345.names.example":      false,
		"panel.abcdefgh2345.names.example":          false,
		"x.10-77-0-1.abcdefgh2345.names.example":    false,
		"10-77-0-1.otherlabel23.names.example":      false,
		"010-77-0-1.abcdefgh2345.names.example":     false,
		"abcdefgh2345.names.example":                false,
	} {
		if got := d.allow(host); got != want {
			t.Errorf("allow(%q) = %v, want %v", host, got, want)
		}
	}
}
