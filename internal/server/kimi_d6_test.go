package server

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"wayhop/internal/fakeip"
	"wayhop/internal/pbr"
)

func newD6FakeIPServer(t *testing.T, max int) (*Server, *recordingFakeIPOps) {
	t.Helper()
	oldState, oldSnapshot := fakeIPState, fakeIPSnapshot
	dir := t.TempDir()
	fakeIPState, fakeIPSnapshot = dir+"/fakeip", dir+"/fakeip.map"
	t.Cleanup(func() { fakeIPState, fakeIPSnapshot = oldState, oldSnapshot })

	s := &Server{}
	r := &s.fakeIP
	ops := &recordingFakeIPOps{}
	r.ops = ops
	r.zones = map[string]fakeIPZone{
		"list": {name: "list", set4: "d6_set", mark: "0x00020000", mask: "0x00ff0000"},
	}
	r.suffixes = []fakeIPSuffix{{suffix: "example.com", zone: "list"}}
	r.realAt = map[string]time.Time{}
	r.rules = map[netip.Addr]fakeIPRule{}
	pool, err := fakeip.New(fakeip.Config{
		Prefix:  netip.MustParsePrefix(pbr.FakeIPPrefix),
		Max:     max,
		OnEvict: r.evictLater,
	})
	if err != nil {
		t.Fatal(err)
	}
	r.pool = pool
	return s, ops
}

func TestBugD6_SVCBAndANYDropResponse(t *testing.T) {
	s, _ := newD6FakeIPServer(t, 1)
	for _, qtype := range []uint16{64, 255} {
		query, err := fakeip.Query("www.example.com", 0x4242, qtype)
		if err != nil {
			t.Fatal(err)
		}
		reply, handled := s.fakeIPHandle(context.Background(), query)
		if !handled {
			t.Errorf("qtype %d was not handled", qtype)
			continue
		}
		if len(reply) < 12 {
			t.Errorf("qtype %d received no DNS response", qtype)
			continue
		}
		if rcode := reply[3] & 0x0f; rcode != 0 {
			t.Errorf("qtype %d rcode = %d, want NODATA", qtype, rcode)
		}
	}
}
