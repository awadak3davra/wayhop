package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"wayhop/internal/ctflush"
	"wayhop/internal/pbr"
)

// opusD8FailingTable fails its dump the way a busy netlink socket does (SO_RCVTIMEO, ENOBUFS).
type opusD8FailingTable struct{}

func (opusD8FailingTable) Dump(uint8, func(ctflush.Entry)) error {
	return errors.New("read dump: resource temporarily unavailable")
}
func (opusD8FailingTable) Delete(ctflush.Entry) error { return nil }
func (opusD8FailingTable) Close() error               { return nil }

// OPUS-D8 #4: sweep clears pending and stamps last before it opens or dumps the table. A sweep that
// then fails (open error, dump error, delete error) is neither done nor owed: the hook's stamp was
// consumed, so the flows of that rebuild stay on the provider until the next rebuild.
func TestOpusD8FailedSweepStaysOwed(t *testing.T) {
	prof := overlapLANProfile()
	plan, _, err := pbr.Compile(&prof, pbr.Options{CollectDomainZones: true})
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Unix(1_800_000_000, 0)
	for name, open := range map[string]func() (ctflush.Table, error){
		"dump error": func() (ctflush.Table, error) { return opusD8FailingTable{}, nil },
		"open error": func() (ctflush.Table, error) { return nil, errors.New("netlink socket: no buffer space available") },
	} {
		l := &leakSweeper{open: open, now: func() time.Time { return clock }}
		l.sweep(context.Background(), plan, nil, nil, false, "a firewall rebuild")
		clock = clock.Add(leakSweepGap)
		if !l.owed() {
			t.Errorf("%s: the failed sweep is not owed", name)
		}
	}
}
