package nativedns

import (
	"context"
	"reflect"
	"testing"
)

// Rows reads back exactly the chain Apply wrote, so the routing switch can put it back after a
// Restore; a file this path did not write is nothing of its own to keep.
func TestChainRowsRoundTrip(t *testing.T) {
	f := newFakeHost(t, mainConfFixture, nil)
	f.Probe = func(context.Context, string) error { return nil }
	if rows, err := f.Rows(); rows != nil || err != nil {
		t.Fatalf("no upstream file: %+v, %v", rows, err)
	}
	chain := append([]ChainRow{{Address: "127.0.0.1", Port: 5353}, {Address: "2606:4700:4700::1111", Iface: "nwg2"}}, tunnelChain...)
	if rep := f.Apply(context.Background(), chain); !rep.OK {
		t.Fatalf("apply: %+v", rep)
	}
	rows, err := f.Rows()
	if err != nil || !reflect.DeepEqual(rows, chain) {
		t.Fatalf("rows = %+v, %v; want %+v", rows, err, chain)
	}
	if rep := f.Restore(context.Background()); !rep.OK {
		t.Fatalf("restore: %+v", rep)
	}
	if rows, err := f.Rows(); rows != nil || err != nil {
		t.Fatalf("after restore: %+v, %v", rows, err)
	}
	// The rows kept are what a later Apply takes, onto the router's own files again.
	if rep := f.Apply(context.Background(), chain); !rep.OK {
		t.Fatalf("re-apply: %+v", rep)
	}
	if rows, _ := f.Rows(); !reflect.DeepEqual(rows, chain) {
		t.Fatalf("re-applied rows = %+v", rows)
	}
}

func TestChainRowsForeignAndBroken(t *testing.T) {
	foreign := "server=9.9.9.9\n"
	f := newFakeHost(t, mainConfFixture, &foreign)
	if rows, err := f.Rows(); rows != nil || err != nil {
		t.Fatalf("an operator's file read as WayHop's chain: %+v, %v", rows, err)
	}
	broken := chainHeader + "\nserver=127.0.0.1\n"
	g := newFakeHost(t, mainConfFixture, &broken)
	if _, err := g.Rows(); err == nil {
		t.Fatal("a chain Apply would refuse was read back as one")
	}
}
