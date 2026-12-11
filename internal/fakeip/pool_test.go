package fakeip

import (
	"bytes"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAssignSequentialWrapAndSkipInUse(t *testing.T) {
	p := newTestPool(t, Config{
		Prefix: netip.MustParsePrefix("192.0.2.0/29"),
		Max:    6,
	})
	want := []string{
		"192.0.2.1",
		"192.0.2.2",
		"192.0.2.3",
		"192.0.2.4",
		"192.0.2.5",
		"192.0.2.6",
	}
	for i, address := range want {
		e, created, changed := p.Assign(fmt.Sprintf("n%d", i), "test")
		if !created || changed {
			t.Fatalf("Assign(n%d) flags = %v, %v; want true, false", i, created, changed)
		}
		if e.Fake.String() != address {
			t.Fatalf("Assign(n%d) fake = %s; want %s", i, e.Fake, address)
		}
	}

	if _, ok := p.Remove("n0"); !ok {
		t.Fatal("Remove(n0) failed")
	}
	e, _, _ := p.Assign("n6", "test")
	if e.Fake.String() != want[0] {
		t.Fatalf("wrapped allocation = %s; want %s", e.Fake, want[0])
	}
	if _, ok := p.Remove("n2"); !ok {
		t.Fatal("Remove(n2) failed")
	}
	e, _, _ = p.Assign("n7", "test")
	if e.Fake.String() != want[2] {
		t.Fatalf("allocation skipping in-use address = %s; want %s", e.Fake, want[2])
	}
}

func TestAssignNormalizesAndUpdatesGroup(t *testing.T) {
	now := time.Unix(1000, 0)
	p := newTestPool(t, Config{
		Prefix: netip.MustParsePrefix("192.0.2.0/24"),
		Max:    4,
		Now:    func() time.Time { return now },
	})
	first, created, changed := p.Assign("Example.COM.", "one")
	if !created || changed {
		t.Fatalf("first Assign flags = %v, %v; want true, false", created, changed)
	}
	if first.Name != "example.com" {
		t.Fatalf("normalized name = %q; want example.com", first.Name)
	}

	now = now.Add(time.Minute)
	second, created, changed := p.Assign("example.com", "one")
	if created || changed || second.Fake != first.Fake {
		t.Fatalf("same-name Assign = %+v, %v, %v", second, created, changed)
	}
	if !second.LastUsed.After(first.LastUsed) {
		t.Fatal("same-name Assign did not refresh LastUsed")
	}
	third, created, changed := p.Assign("EXAMPLE.COM.", "two")
	if created || !changed || third.Group != "two" || third.Fake != first.Fake {
		t.Fatalf("group-change Assign = %+v, %v, %v", third, created, changed)
	}
	byName, ok := p.ByName("Example.Com.")
	if !ok || byName.Group != "two" {
		t.Fatalf("ByName normalized lookup = %+v, %v", byName, ok)
	}
	byFake, ok := p.ByFake(first.Fake)
	if !ok || byFake.Name != first.Name {
		t.Fatalf("ByFake lookup = %+v, %v", byFake, ok)
	}

	for _, name := range []string{"", ".", strings.Repeat("a", 254)} {
		e, created, changed := p.Assign(name, "bad")
		if e.Fake.IsValid() || created || changed {
			t.Errorf("invalid name %q returned %+v, %v, %v", name, e, created, changed)
		}
	}
}

func TestAssignEvictsLRUAndOnEvictOutsideLock(t *testing.T) {
	now := time.Unix(2000, 0)
	var p *Pool
	var evicted []Entry
	p = newTestPool(t, Config{
		Prefix: netip.MustParsePrefix("192.0.2.0/24"),
		Max:    2,
		Now:    func() time.Time { return now },
		OnEvict: func(e Entry) {
			evicted = append(evicted, e)
			if _, exists := p.ByName(e.Name); exists {
				t.Errorf("evicted entry %q still present during callback", e.Name)
			}
		},
	})
	a, _, _ := p.Assign("a.example", "test")
	now = now.Add(time.Second)
	b, _, _ := p.Assign("b.example", "test")
	now = now.Add(time.Second)
	if !p.Touch(a.Fake) {
		t.Fatal("Touch(a) failed")
	}
	touched, _ := p.ByName(a.Name)
	if !touched.LastUsed.Equal(now) {
		t.Fatalf("Touch LastUsed = %s; want %s", touched.LastUsed, now)
	}

	now = now.Add(time.Second)
	p.Assign("c.example", "test")
	if len(evicted) != 1 || evicted[0].Name != b.Name {
		t.Fatalf("evicted entries = %+v; want only %q", evicted, b.Name)
	}
	if _, ok := p.ByName(a.Name); !ok {
		t.Fatal("recently touched entry was evicted")
	}
	if p.Len() != 2 {
		t.Fatalf("Len = %d; want 2", p.Len())
	}
}

func TestExpireAndRemove(t *testing.T) {
	now := time.Unix(3000, 0)
	var evicted []Entry
	p := newTestPool(t, Config{
		Prefix:  netip.MustParsePrefix("192.0.2.0/24"),
		Max:     3,
		IdleTTL: 6 * time.Hour,
		Now:     func() time.Time { return now },
		OnEvict: func(e Entry) { evicted = append(evicted, e) },
	})
	a, _, _ := p.Assign("a.example", "test")
	now = now.Add(time.Hour)
	b, _, _ := p.Assign("b.example", "test")
	now = a.LastUsed.Add(6 * time.Hour)

	expired := p.Expire()
	if len(expired) != 1 || expired[0].Name != a.Name {
		t.Fatalf("Expire = %+v; want only %q", expired, a.Name)
	}
	if len(evicted) != 1 || evicted[0].Name != a.Name {
		t.Fatalf("expiry callbacks = %+v; want only %q", evicted, a.Name)
	}
	removed, ok := p.Remove("B.EXAMPLE.")
	if !ok || removed.Name != b.Name {
		t.Fatalf("Remove = %+v, %v", removed, ok)
	}
	if len(evicted) != 1 {
		t.Fatal("Remove invoked OnEvict")
	}
	if p.Len() != 0 {
		t.Fatalf("Len after removals = %d; want 0", p.Len())
	}
}

func TestSetRealOrderInsensitive(t *testing.T) {
	p := newTestPool(t, Config{
		Prefix: netip.MustParsePrefix("192.0.2.0/24"),
		Max:    2,
	})
	p.Assign("a.example", "test")
	a1 := netip.MustParseAddr("203.0.113.1")
	a2 := netip.MustParseAddr("203.0.113.2")
	a3 := netip.MustParseAddr("203.0.113.3")

	e, changed := p.SetReal("A.EXAMPLE.", []netip.Addr{a1, a2})
	if !changed || !reflect.DeepEqual(e.Real, []netip.Addr{a1, a2}) {
		t.Fatalf("initial SetReal = %+v, %v", e, changed)
	}
	if _, changed = p.SetReal("a.example", []netip.Addr{a2, a1}); changed {
		t.Fatal("reordering real addresses reported a change")
	}
	if _, changed = p.SetReal("a.example", []netip.Addr{a1, a2, a1}); changed {
		t.Fatal("duplicating an existing set member reported a change")
	}
	if _, changed = p.SetReal("a.example", []netip.Addr{a1, a3}); !changed {
		t.Fatal("different real address set did not report a change")
	}
	if _, changed = p.SetReal("a.example", []netip.Addr{a1}); !changed {
		t.Fatal("smaller real address set did not report a change")
	}
	if e, changed = p.SetReal("missing.example", []netip.Addr{a1}); changed || e.Fake.IsValid() {
		t.Fatalf("SetReal on missing name = %+v, %v", e, changed)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	now := time.Unix(100000, 0)
	cfg := Config{
		Prefix:  netip.MustParsePrefix("192.0.2.0/24"),
		Max:     8,
		IdleTTL: time.Hour,
		Now:     func() time.Time { return now },
	}
	source := newTestPool(t, cfg)
	beta, _, _ := source.Assign("Beta.EXAMPLE.", "")
	source.SetReal(beta.Name, []netip.Addr{
		netip.MustParseAddr("203.0.113.1"),
		netip.MustParseAddr("203.0.113.2"),
	})
	now = now.Add(time.Second)
	source.Assign("alpha.example", "zone")

	var snapshot bytes.Buffer
	if err := source.Save(&snapshot); err != nil {
		t.Fatalf("Save: %v", err)
	}
	restored := newTestPool(t, cfg)
	loaded, skipped, err := restored.Load(&snapshot)
	if err != nil || loaded != 2 || skipped != 0 {
		t.Fatalf("Load = %d, %d, %v; want 2, 0, nil", loaded, skipped, err)
	}
	if got, want := restored.Entries(), source.Entries(); !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip entries = %+v; want %+v", got, want)
	}
}

func TestLoadSkipsInvalidLines(t *testing.T) {
	p := newTestPool(t, Config{
		Prefix:  netip.MustParsePrefix("192.0.2.0/24"),
		Max:     8,
		IdleTTL: time.Hour,
		Now:     func() time.Time { return time.Unix(100000, 0) },
	})
	snapshot := strings.Join([]string{
		"192.0.2.10 good.example - - 99000 99999",
		"bad line",
		"198.18.0.1 outside.example - - 99000 99999",
		"192.0.2.10 duplicate-fake.example - - 99000 99999",
		"192.0.2.11 GOOD.EXAMPLE. - - 99000 99999",
		"192.0.2.12 idle.example - - 99000 96000",
	}, "\n")
	loaded, skipped, err := p.Load(strings.NewReader(snapshot))
	if err != nil || loaded != 1 || skipped != 5 {
		t.Fatalf("Load = %d, %d, %v; want 1, 5, nil", loaded, skipped, err)
	}
	if p.Len() != 1 {
		t.Fatalf("Len = %d; want 1", p.Len())
	}
	if _, ok := p.ByName("good.example"); !ok {
		t.Fatal("valid snapshot line was not loaded")
	}

	loaded, skipped, err = p.Load(strings.NewReader("192.0.2.20 good.example - - 99000 99999\n"))
	if err != nil || loaded != 0 || skipped != 1 {
		t.Fatalf("duplicate against existing pool = %d, %d, %v; want 0, 1, nil", loaded, skipped, err)
	}
}

func TestConcurrentAssignTouchExpire(t *testing.T) {
	const max = 16
	var ticks atomic.Int64
	p := newTestPool(t, Config{
		Prefix:  netip.MustParsePrefix("192.0.2.0/24"),
		Max:     max,
		IdleTTL: 100 * time.Microsecond,
		Now: func() time.Time {
			return time.Unix(0, ticks.Add(int64(time.Microsecond)))
		},
	})

	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				name := fmt.Sprintf("host-%d.example", (i+worker*7)%64)
				e, _, _ := p.Assign(name, "concurrent")
				if !e.Fake.IsValid() {
					t.Errorf("Assign(%q) returned an invalid fake", name)
					return
				}
				p.Touch(e.Fake)
				if i%5 == 0 {
					p.Expire()
				}
				if i%3 == 0 {
					checkPoolInvariants(t, p, max)
				}
			}
		}(worker)
	}
	wg.Wait()
	checkPoolInvariants(t, p, max)
}

func TestConfigValidationAndDefaults(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
	}{
		{name: "zero prefix", cfg: Config{}},
		{name: "IPv6 prefix", cfg: Config{Prefix: netip.MustParsePrefix("2001:db8::/64")}},
		{name: "Max larger than pool", cfg: Config{
			Prefix: netip.MustParsePrefix("192.0.2.0/29"),
			Max:    7,
		}},
		{name: "no usable addresses", cfg: Config{
			Prefix: netip.MustParsePrefix("192.0.2.0/31"),
			Max:    1,
		}},
		{name: "negative Max", cfg: Config{
			Prefix: netip.MustParsePrefix("192.0.2.0/24"),
			Max:    -1,
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := New(test.cfg); err == nil {
				t.Fatal("New succeeded; want validation error")
			}
		})
	}

	p, err := New(Config{Prefix: netip.MustParsePrefix("198.18.0.0/15")})
	if err != nil {
		t.Fatalf("New with defaults: %v", err)
	}
	if p.max != 4096 {
		t.Fatalf("default Max = %d; want 4096", p.max)
	}
	if p.idleTTL != 6*time.Hour {
		t.Fatalf("default IdleTTL = %s; want 6h", p.idleTTL)
	}
	if p.now == nil {
		t.Fatal("default Now is nil")
	}
}

func newTestPool(t *testing.T, cfg Config) *Pool {
	t.Helper()
	p, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return p
}

func checkPoolInvariants(t *testing.T, p *Pool, max int) {
	t.Helper()
	entries := p.Entries()
	if len(entries) > max || p.Len() > max {
		t.Errorf("pool size exceeded Max: entries=%d Len=%d Max=%d", len(entries), p.Len(), max)
		return
	}
	fakes := make(map[netip.Addr]struct{}, len(entries))
	names := make(map[string]struct{}, len(entries))
	for _, e := range entries {
		if _, exists := fakes[e.Fake]; exists {
			t.Errorf("duplicate fake %s in Entries", e.Fake)
		}
		fakes[e.Fake] = struct{}{}
		if _, exists := names[e.Name]; exists {
			t.Errorf("duplicate name %q in Entries", e.Name)
		}
		names[e.Name] = struct{}{}
	}
}

func TestNamesOutsideHostCharactersAreRefused(t *testing.T) {
	p, err := New(Config{Prefix: netip.MustParsePrefix("198.18.0.0/24"), Max: 16})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a b.example", "x\ny.example", "q/w.example"} {
		if e, created, _ := p.Assign(name, "g"); created || e.Fake.IsValid() {
			t.Fatalf("%q was assigned %v", name, e.Fake)
		}
	}
}

// parentAfterFirstLabel is a test Parent: "r1.wild.example" counts in "wild.example".
func parentAfterFirstLabel(name string) string {
	_, rest, _ := strings.Cut(name, ".")
	return rest
}

// A full pool whose mappings are all fresh does not evict the oldest: one client asking random names
// must not push out what others use. Without a Parent it refuses the new name, whoever filled it.
func TestFullFreshPoolRefusesWithoutAParent(t *testing.T) {
	now := time.Unix(5000, 0)
	p := newTestPool(t, Config{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Max: 4, MinEvictAge: 10 * time.Minute,
		Now: func() time.Time { return now }})
	for _, n := range []string{"r1.wild.example", "r2.wild.example", "r3.wild.example", "a.quiet.example"} {
		p.Assign(n, "g")
		now = now.Add(time.Second)
	}
	if e, created, _ := p.Assign("b.quiet.example", "g"); created || e.Fake.IsValid() {
		t.Fatalf("a full fresh pool took a new name: %+v", e)
	}
	now = now.Add(10 * time.Minute) // the oldest is no longer fresh: it goes, as before
	if e, created, _ := p.Assign("b.quiet.example", "g"); !created || !e.Fake.IsValid() {
		t.Fatal("a full pool whose oldest mapping is stale refused a new name")
	}
	if _, ok := p.ByName("r1.wild.example"); ok {
		t.Fatal("the stale oldest mapping was kept")
	}
}

// With a Parent, the room is made where the pool is crowded: the parent that holds the most gives up
// its own oldest. The client that filled the pool with one suffix's names and keeps them fresh by
// asking again no longer shuts every other name out, and nobody else's mapping is touched.
func TestFullFreshPoolMakesRoomInTheCrowdedParent(t *testing.T) {
	now := time.Unix(5000, 0)
	var evicted []string
	p := newTestPool(t, Config{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Max: 6, MinEvictAge: 10 * time.Minute,
		Now: func() time.Time { return now }, Parent: parentAfterFirstLabel,
		OnEvict: func(e Entry) { evicted = append(evicted, e.Name) }})
	for _, n := range []string{"a.quiet.example", "r1.wild.example", "r2.wild.example", "r3.wild.example", "r4.wild.example", "b.quiet.example"} {
		p.Assign(n, "g")
		now = now.Add(time.Second)
	}
	p.Assign("r1.wild.example", "g") // asked again: r2 is now the crowd's oldest
	now = now.Add(time.Second)
	if e, created, _ := p.Assign("c.other.example", "g"); !created || !e.Fake.IsValid() {
		t.Fatal("a new name was refused although one parent holds most of the pool")
	}
	if len(evicted) != 1 || evicted[0] != "r2.wild.example" {
		t.Fatalf("evicted %v, want the crowded parent's own oldest, r2.wild.example", evicted)
	}
	for _, n := range []string{"a.quiet.example", "b.quiet.example", "r1.wild.example"} {
		if _, ok := p.ByName(n); !ok {
			t.Fatalf("%s was pushed out", n)
		}
	}
	// The crowd's own new names are still refused: a flood under one suffix costs nothing once the
	// pool is full, instead of its names pushing each other out for as long as it runs.
	if e, created, _ := p.Assign("r5.wild.example", "g"); created || e.Fake.IsValid() || len(evicted) != 1 {
		t.Fatalf("the crowd's own new name got a mapping (evicted %v)", evicted)
	}
	if p.Len() != 6 {
		t.Fatalf("Len = %d; want 6", p.Len())
	}
}

// A pool filled evenly by many small parents has no crowd to make room in: it refuses, as without a
// Parent. And the count per parent follows every way a mapping leaves.
func TestFullFreshPoolWithoutACrowdRefuses(t *testing.T) {
	now := time.Unix(5000, 0)
	p := newTestPool(t, Config{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Max: 4, MinEvictAge: 10 * time.Minute,
		IdleTTL: time.Hour, Now: func() time.Time { return now }, Parent: parentAfterFirstLabel})
	for _, n := range []string{"a.one.example", "a.two.example", "a.three.example", "a.four.example"} {
		p.Assign(n, "g")
	}
	if e, created, _ := p.Assign("a.five.example", "g"); created || e.Fake.IsValid() {
		t.Fatalf("no parent holds a share, yet a mapping was pushed out for %+v", e)
	}
	p.Remove("a.one.example")
	p.Assign("b.two.example", "g") // "two.example" holds two of four now
	if _, created, _ := p.Assign("a.five.example", "g"); !created {
		t.Fatal("a parent holding half the pool is a crowd")
	}
	if _, ok := p.ByName("a.two.example"); ok {
		t.Fatal("the crowd's oldest was kept")
	}
	now = now.Add(2 * time.Hour)
	p.Expire()
	p.mu.Lock()
	left := len(p.parents)
	p.mu.Unlock()
	if left != 0 || p.Len() != 0 {
		t.Fatalf("%d parents still counted in an empty pool (%d mappings)", left, p.Len())
	}
}

// A restored pool counts its parents too.
func TestLoadCountsParents(t *testing.T) {
	now := time.Unix(5000, 0)
	cfg := Config{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Max: 3, MinEvictAge: 10 * time.Minute,
		Now: func() time.Time { return now }, Parent: parentAfterFirstLabel}
	p := newTestPool(t, cfg)
	for _, n := range []string{"r1.wild.example", "r2.wild.example", "a.quiet.example"} {
		p.Assign(n, "g")
		p.SetReal(n, []netip.Addr{netip.MustParseAddr("203.0.113.9")})
	}
	var buf bytes.Buffer
	if err := p.Save(&buf); err != nil {
		t.Fatal(err)
	}
	q := newTestPool(t, cfg)
	if n, _, err := q.Load(&buf); err != nil || n != 3 {
		t.Fatalf("Load = %d, %v", n, err)
	}
	if _, created, _ := q.Assign("b.quiet.example", "g"); !created {
		t.Fatal("a restored pool does not know which parent holds the most")
	}
	if _, ok := q.ByName("a.quiet.example"); !ok {
		t.Fatal("the quiet parent's mapping was pushed out of the restored pool")
	}
	// "quiet.example" holds two of the three now: it is the crowd, and its own new name waits.
	if _, created, _ := q.Assign("c.quiet.example", "g"); created {
		t.Fatal("the crowd's own new name got a mapping")
	}
}
