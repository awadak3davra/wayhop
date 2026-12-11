package underlay

import (
	"context"
	"slices"
	"testing"
)

// fakePinger answers sizes up to maxSize (payload) with loss lossPct on the loss run.
type fakePinger struct {
	maxSize int
	lost    int // of the loss run
	calls   []string
}

func (f *fakePinger) Ping(_ context.Context, dev, target string, size, count int, rapid bool) PingStats {
	f.calls = append(f.calls, dev+" "+target)
	if size > f.maxSize {
		return PingStats{Sent: count, Ran: true}
	}
	recv := count
	if size == 56 && count > diagStepCount {
		recv -= f.lost
	}
	return PingStats{Sent: count, Recv: recv, RTTMin: 184.3, RTTAvg: 186.9, RTTMax: 205.2, Ran: true}
}

func TestDiagSizes(t *testing.T) {
	if got := DiagSizes(1160); !slices.Equal(got, []int{56, 1000, 1100, 1132, 1200}) {
		t.Fatalf("1160: %v", got)
	}
	if got := DiagSizes(1000); !slices.Equal(got, []int{56, 972, 1040}) {
		t.Fatalf("1000: %v", got)
	}
}

func TestRunDiagVerdicts(t *testing.T) {
	counters := map[string]int64{}
	read := func(dev, name string) (int64, bool) {
		v := counters[dev+"/"+name]
		counters[dev+"/"+name] = v + 2 // grows by 2 over the test
		return v, true
	}
	in := DiagInput{Dev: "nwg20", CarrierDev: "nwg0", Carrier: "Wireguard0", Probe: "10.0.0.1", MTU: 1160, Count: 50}
	cases := []struct {
		name    string
		p       *fakePinger
		verdict string
		maxOK   int
	}{
		{"ok", &fakePinger{maxSize: 1132}, VerdictOK, 1132},
		{"fragmented size lost is still ok", &fakePinger{maxSize: 1150}, VerdictOK, 1132},
		{"mtu", &fakePinger{maxSize: 1100}, VerdictMTU, 1100},
		{"loss", &fakePinger{maxSize: 2000, lost: 5}, VerdictLoss, 1132},
		{"down", &fakePinger{maxSize: 0}, VerdictDown, 0},
	}
	for _, c := range cases {
		r := RunDiag(context.Background(), in, c.p, read)
		if r.Verdict != c.verdict || r.MaxOKSize != c.maxOK || r.Note == "" {
			t.Errorf("%s: verdict %s max %d note %q", c.name, r.Verdict, r.MaxOKSize, r.Note)
		}
		if len(r.Steps) != 5 || !r.Steps[4].Fragmented || r.Steps[3].Fragmented || r.Carrier != "Wireguard0" || r.MTU != 1160 {
			t.Errorf("%s: steps %+v", c.name, r.Steps)
		}
	}
	r := RunDiag(context.Background(), in, &fakePinger{maxSize: 2000, lost: 1}, read)
	if r.Loss.Sent != 50 || r.Loss.Recv != 49 || r.Loss.Pct != 2 || r.Loss.RTTAvg != 186.9 {
		t.Fatalf("loss %+v", r.Loss)
	}
	if r.Counters.TunnelTxDropped != 2 || r.Counters.CarrierTxDropped != 2 {
		t.Fatalf("counters %+v", r.Counters)
	}
}

func TestParsePing(t *testing.T) {
	busybox := "PING 10.0.0.1 (10.0.0.1): 56 data bytes\n\n--- 10.0.0.1 ping statistics ---\n" +
		"30 packets transmitted, 29 packets received, 3% packet loss\nround-trip min/avg/max = 184.312/186.900/205.201 ms\n"
	st := ParsePing(busybox)
	if !st.Ran || st.Sent != 30 || st.Recv != 29 || st.RTTAvg != 186.9 || st.RTTMax != 205.201 {
		t.Fatalf("%+v", st)
	}
	none := "--- 10.0.0.1 ping statistics ---\n5 packets transmitted, 0 packets received, 100% packet loss\n"
	if st := ParsePing(none); !st.Ran || st.Recv != 0 || st.RTTAvg != 0 {
		t.Fatalf("%+v", st)
	}
	if st := ParsePing("ping: bad address"); st.Ran {
		t.Fatal("no summary read as a run")
	}
}

// overPinger reports one echo more than asked, as busybox did on the router (51 for -c 50).
type overPinger struct{ lost int }

func (o overPinger) Ping(_ context.Context, _, _ string, size, count int, _ bool) PingStats {
	recv := count + 1
	if size == 56 && count > diagStepCount {
		recv = count + 1 - o.lost
	}
	return PingStats{Sent: count + 1, Recv: recv, RTTAvg: 180, Ran: true}
}

func TestRunDiagExactCountAndLossThresholds(t *testing.T) {
	in := DiagInput{Dev: "nwg20", Probe: "10.0.0.1", MTU: 1160}
	cases := []struct {
		count, lost int
		verdict     string
		pct         int
		note        bool
	}{
		{50, 0, VerdictOK, 0, false},
		{60, 2, VerdictOK, 1, true},    // 1 of 60 lost (one extra echo counted, then clamped): 1%
		{50, 2, VerdictLoss, 2, false}, // 1 of 50: 2%
		{50, 6, VerdictLoss, 10, false},
	}
	for _, c := range cases {
		in.Count = c.count
		r := RunDiag(context.Background(), in, overPinger{lost: c.lost}, nil)
		if r.Loss.Sent != c.count || r.Verdict != c.verdict || r.Loss.Pct != c.pct || r.LossNote != c.note {
			t.Errorf("count %d lost %d: %+v verdict %s note %v", c.count, c.lost, r.Loss, r.Verdict, r.LossNote)
		}
		for _, s := range r.Steps {
			if s.Sent != 5 || s.Recv > 5 {
				t.Errorf("step %+v", s)
			}
		}
	}
}
