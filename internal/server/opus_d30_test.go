package server

import (
	"math/rand"
	"net/netip"
	"testing"

	"wayhop/internal/fakeip"
)

// OPUS-D30 probe: the FakeIP resolver parses raw queries from LAN clients with no recover() in the
// serving path, so a panic on a malformed packet would stop the daemon.
func TestOpusD30FakeIPParsersNoPanic(t *testing.T) {
	seed, err := fakeip.Query("www.example.com", 0x1234, 1)
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(30))
	fake := netip.MustParseAddr("198.18.0.1")
	try := func(b []byte) {
		defer func() {
			if p := recover(); p != nil {
				t.Fatalf("panic on %x: %v", b, p)
			}
		}()
		_, _, _ = fakeip.Question(b)
		_, _, _ = fakeip.Answer(b, fake, 60)
		_, _, _ = fakeip.Answer(b, netip.Addr{}, 60)
		_, _, _, _ = fakeip.AnswerAddrs(b)
		_ = rcodeReply(b, 2)
	}
	for i := 0; i < 200000; i++ {
		var b []byte
		if i%2 == 0 {
			b = append([]byte(nil), seed...)
			for k := rng.Intn(4) + 1; k > 0; k-- {
				b[rng.Intn(len(b))] = byte(rng.Intn(256))
			}
			if rng.Intn(3) == 0 {
				b = b[:rng.Intn(len(b)+1)]
			}
		} else {
			b = make([]byte, rng.Intn(64))
			rng.Read(b)
		}
		try(b)
	}
}
