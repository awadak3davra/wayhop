package pbr

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestOverlapping(t *testing.T) {
	from := []string{"10.0.0.0/8", "192.0.2.0/25", "192.0.2.200", "198.51.100.0/24", "2001:db8:1::/48", "2001:db8:2::/48", "not an address"}
	for _, c := range []struct {
		name      string
		dst, want []string
	}{
		{"every destination", nil, []string{"10.0.0.0/8", "192.0.2.0/25", "192.0.2.200/32", "198.51.100.0/24", "2001:db8:1::/48", "2001:db8:2::/48"}},
		{"wider, narrower, equal", []string{"192.0.2.0/24", "10.200.0.0/16", "10.1.0.0/16", "198.51.100.0/24"}, []string{"10.0.0.0/8", "192.0.2.0/25", "192.0.2.200/32", "198.51.100.0/24"}},
		// The nested one sorts last and must not hide the wide one from an address after it.
		{"nested", []string{"192.0.0.0/16", "192.0.2.0/30"}, []string{"192.0.2.0/25", "192.0.2.200/32"}},
		{"IPv6", []string{"2001:db8:2:5::/64"}, []string{"2001:db8:2::/48"}},
		{"neither", []string{"203.0.113.0/24", "192.0.2.128/26"}, nil},
	} {
		if got := overlapping(from, c.dst); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	var a, b []string
	for i := range 60000 {
		a = append(a, fmt.Sprintf("10.%d.%d.0/25", i/256, i%256))
		b = append(b, fmt.Sprintf("10.%d.%d.128/25", i/256, i%256))
	}
	if at := time.Now(); len(overlapping(a, b)) != 0 || time.Since(at) > 5*time.Second {
		t.Errorf("two feeds of 60000 that share nothing: %v", time.Since(at))
	}
}
