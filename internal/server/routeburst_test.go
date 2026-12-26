package server

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"wayhop/internal/pbr"
	"wayhop/internal/rtblackhole"
)

// stampTable is a backstop table that remembers when each change was made.
type stampTable struct {
	*fakeRouteTable
	at []time.Time
}

func (s *stampTable) Add(p netip.Prefix) error {
	s.at = append(s.at, time.Now())
	return s.fakeRouteTable.Add(p)
}

func (s *stampTable) Del(p netip.Prefix) error {
	s.at = append(s.at, time.Now())
	return s.fakeRouteTable.Del(p)
}

// tooFast is the first change that came less than a gap after the one a burst earlier, -1 for none.
func (s *stampTable) tooFast() int {
	for i := rtblackhole.Burst; i < len(s.at); i++ {
		if s.at[i].Sub(s.at[i-rtblackhole.Burst]) < rtblackhole.BurstGap {
			return i
		}
	}
	return -1
}

func burstMembers(from, n int) []netip.Prefix {
	out := make([]netip.Prefix, 0, n)
	for i := from; i < from+n; i++ {
		out = append(out, netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 18, byte(i / 128), byte(i % 128 * 2)}), 32))
	}
	return out
}

// A kill-switched list's update reaches the backstop while the core keeps running (feedauto.go), and
// sing-box 1.13 stalls on some hundred route changes in one go. Only the difference is written, in bursts
// with a pause between, the new routes before any old one goes; an unchanged list writes nothing.
func TestKillSwitchBackstopSpreadsRouteChangesUnderARunningCore(t *testing.T) {
	pl := ksPlan(t, nil)
	table := &stampTable{fakeRouteTable: &fakeRouteTable{routes: map[netip.Prefix]bool{}}}
	b := &ksBackstop{
		open:   func(int) (rtblackhole.Table, error) { return table, nil },
		coreUp: func() bool { return true },
	}
	var members []netip.Prefix
	read := func(_ context.Context, set string) ([]netip.Prefix, error) {
		if set == "wr_list_dom_4" {
			return members, nil
		}
		return nil, nil
	}
	sync := func(ctx context.Context) {
		t.Helper()
		table.at, table.ops = nil, nil
		if err := b.sync(ctx, pl, pbr.IpsetOptions{}, read, 5000, false, true); err != nil {
			t.Fatal(err)
		}
	}
	members = burstMembers(0, 400)
	sync(context.Background())
	if i := table.tooFast(); i >= 0 {
		t.Fatalf("change %d of %d came with no pause in the burst before it", i, len(table.at))
	}
	changes := func() (adds, dels int) {
		for _, op := range table.ops {
			switch {
			case strings.HasSuffix(op, "/0"): // the boot hold, which is not there: no route changes
			case strings.HasPrefix(op, "add "):
				if adds++; dels > 0 {
					t.Fatal("a route was removed before every new one was in")
				}
			default:
				dels++
			}
		}
		return adds, dels
	}
	sync(context.Background())
	if a, d := changes(); a+d != 0 {
		t.Fatalf("an unchanged list wrote %d routes and removed %d", a, d)
	}
	members = burstMembers(120, 400) // 120 left the list, 120 came
	expired, cancel := context.WithTimeout(context.Background(), 0)
	defer cancel()
	sync(expired) // a caller's deadline does not turn the rest into one burst
	if a, d := changes(); a != 120 || d != 120 {
		t.Fatalf("an update of 120 entries wrote %d and removed %d", a, d)
	}
	if i := table.tooFast(); i >= 0 {
		t.Fatalf("the update: change %d of %d came with no pause in the burst before it", i, len(table.at))
	}
}

// The large lists' tables on OpenWrt take the same care: bursts while the core runs, one batch while it
// does not, every change made either way, and a failed burst does not keep the next ones back.
func TestRouteBatchIsSpreadOutUnderARunningCore(t *testing.T) {
	old := routedIP
	defer func() { routedIP = old }()
	var lines []string
	for i := range 2*rtblackhole.Burst + 5 {
		lines = append(lines, fmt.Sprintf("route replace blackhole 198.51.100.%d table 411\n", i))
	}
	for _, core := range []bool{true, false} {
		var got []string
		routedIP = func(_ context.Context, stdin string, _ ...string) (string, error) {
			got = append(got, stdin)
			if len(got) == 1 {
				return "", fmt.Errorf("refused")
			}
			return "", nil
		}
		s := &Server{ownCoreOf: func() bool { return core }}
		if err := s.runRouteBatch(context.Background(), "-4", lines); err == nil {
			t.Fatal("a refused route was not reported")
		}
		if strings.Join(got, "") != strings.Join(lines, "") {
			t.Fatalf("core %v: not every change was made, or not in order", core)
		}
		want := 1
		if core {
			want = 3
		}
		if len(got) != want || core && strings.Count(got[0], "\n") != rtblackhole.Burst {
			t.Fatalf("core %v: %d batches, want %d", core, len(got), want)
		}
	}
}

// The boot fill spreads its routes out once a core runs, and looks for one at most once a second.
func TestFillPaceStartsWithTheCore(t *testing.T) {
	asks, up := 0, false
	pace := fillPace(func() bool { asks++; return up })
	if first, second := pace(), pace(); first || second || asks != 1 {
		t.Fatalf("asked %d times", asks)
	}
	up = true
	time.Sleep(1010 * time.Millisecond)
	if first, second := pace(), pace(); !first || !second || asks != 2 {
		t.Fatalf("asked %d times", asks)
	}
}
