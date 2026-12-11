package underlay

import (
	"context"
	"regexp"
	"sort"
	"strconv"
)

// The on-demand tunnel test (POST /api/underlay/{id}/diag): ICMP through the tunnel's own interface,
// first a ladder of sizes around the tunnel MTU, then a run of back-to-back pings for loss and RTT,
// with the interfaces' drop counters read before and after. It needs nothing busybox ping lacks: no DF
// flag (-M), so a size above the tunnel MTU is not "lost" but "fragmented" (it leaves in pieces), and a
// size at or under it that gets no reply is what points at an MTU problem on the carrier.

// DiagStep is one size of the ladder.
type DiagStep struct {
	Size       int  `json:"size"` // ICMP payload bytes (ping -s)
	Sent       int  `json:"sent"`
	Recv       int  `json:"recv"`
	Fragmented bool `json:"fragmented,omitempty"` // size+28 is above the tunnel MTU
}

// DiagLoss is the loss run.
type DiagLoss struct {
	Sent   int     `json:"sent"`
	Recv   int     `json:"recv"`
	Pct    int     `json:"pct"`
	RTTMin float64 `json:"rtt_min"`
	RTTAvg float64 `json:"rtt_avg"`
	RTTMax float64 `json:"rtt_max"`
}

// DiagCounters are the interface counter deltas over the test ("" device: 0).
type DiagCounters struct {
	TunnelTxDropped  int64 `json:"tunnel_tx_dropped"`
	TunnelTxErrors   int64 `json:"tunnel_tx_errors"`
	CarrierTxDropped int64 `json:"carrier_tx_dropped"`
}

// DiagResult is the test's answer (API.md v2).
type DiagResult struct {
	Carrier   string       `json:"carrier"` // NDM name of the carrier, or "direct"
	MTU       int          `json:"mtu"`
	Steps     []DiagStep   `json:"steps"`
	Loss      DiagLoss     `json:"loss"`
	Counters  DiagCounters `json:"counters"`
	Verdict   string       `json:"verdict"` // ok | mtu | loss | down
	MaxOKSize int          `json:"max_ok_size"`
	// LossNote marks an "ok" run that still lost some pings (under 2%): worth a word, not a verdict.
	LossNote bool `json:"loss_note"`
	// Note is a machine-neutral code for the UI to phrase: no_reply | mtu_too_small | loss | ok |
	// ok_with_drops (the interfaces dropped packets during the test).
	Note string `json:"note"`
}

// Diag notes.
const (
	NoteNoReply     = "no_reply"
	NoteMTU         = "mtu_too_small"
	NoteLoss        = "loss"
	NoteOK          = "ok"
	NoteOKWithDrops = "ok_with_drops"
)

// Diag verdicts.
const (
	VerdictOK   = "ok"
	VerdictMTU  = "mtu"
	VerdictLoss = "loss"
	VerdictDown = "down"
)

// PingStats is one ping run's summary.
type PingStats struct {
	Sent, Recv             int
	RTTMin, RTTAvg, RTTMax float64
	Ran                    bool // false: ping could not run or printed no summary
}

// Pinger runs `ping -c count -s size -I dev [-A] target`.
type Pinger interface {
	Ping(ctx context.Context, dev, target string, size, count int, rapid bool) PingStats
}

// DiagInput is what one test needs.
type DiagInput struct {
	Dev        string // the tunnel's kernel device
	CarrierDev string // the carrier's kernel device, "" on the direct path
	Carrier    string // NDM name or "direct", reported as is
	Probe      string // the address inside the tunnel
	MTU        int    // the tunnel's MTU; 0 = 1420
	Count      int    // pings in the loss run (5..60)
}

// Counter reads one interface statistic (/sys/class/net/<dev>/statistics/<name>).
type Counter func(dev, name string) (int64, bool)

const diagStepCount = 5

// DiagSizes is the ladder for a tunnel MTU: 56, 1000, 1100, MTU-28 (the largest that fits) and MTU+40
// (one that must be fragmented), in order, without repeats or sizes the MTU makes meaningless.
func DiagSizes(mtu int) []int {
	if mtu <= 0 {
		mtu = 1420
	}
	seen := map[int]bool{}
	var out []int
	for _, s := range []int{56, 1000, 1100, mtu - 28, mtu + 40} {
		if s <= 0 || seen[s] || (s != mtu+40 && s+28 > mtu) {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Ints(out)
	return out
}

// lossBad is the loss percentage from which the run is a "loss" verdict; below it, any loss is an
// "ok" with LossNote.
const lossBad = 2

// RunDiag runs the test. It blocks for the length of the pings.
func RunDiag(ctx context.Context, in DiagInput, p Pinger, read Counter) DiagResult {
	if in.MTU <= 0 {
		in.MTU = 1420
	}
	if in.Count < 5 {
		in.Count = 5
	}
	if in.Count > 60 {
		in.Count = 60
	}
	res := DiagResult{Carrier: in.Carrier, MTU: in.MTU, Steps: []DiagStep{}}
	snap := func() (a, b, c int64) {
		if read == nil {
			return
		}
		a, _ = read(in.Dev, "tx_dropped")
		b, _ = read(in.Dev, "tx_errors")
		if in.CarrierDev != "" {
			c, _ = read(in.CarrierDev, "tx_dropped")
		}
		return
	}
	d0, e0, c0 := snap()
	for _, size := range DiagSizes(in.MTU) {
		if ctx.Err() != nil {
			break
		}
		st := p.Ping(ctx, in.Dev, in.Probe, size, diagStepCount, true)
		// Reported against what was asked: busybox may count one echo more than -c in its summary.
		step := DiagStep{Size: size, Sent: diagStepCount, Recv: min(st.Recv, diagStepCount), Fragmented: size+28 > in.MTU}
		res.Steps = append(res.Steps, step)
		if !step.Fragmented && step.Recv > 0 && size > res.MaxOKSize {
			res.MaxOKSize = size
		}
	}
	if ctx.Err() == nil {
		st := p.Ping(ctx, in.Dev, in.Probe, 56, in.Count, true)
		res.Loss = DiagLoss{Sent: in.Count, Recv: min(st.Recv, in.Count), RTTMin: st.RTTMin, RTTAvg: st.RTTAvg, RTTMax: st.RTTMax}
		res.Loss.Pct = (res.Loss.Sent - res.Loss.Recv) * 100 / res.Loss.Sent
	}
	d1, e1, c1 := snap()
	res.Counters = DiagCounters{TunnelTxDropped: nonNeg(d1 - d0), TunnelTxErrors: nonNeg(e1 - e0), CarrierTxDropped: nonNeg(c1 - c0)}
	res.Verdict, res.Note = diagVerdict(res)
	res.LossNote = res.Verdict == VerdictOK && res.Loss.Recv < res.Loss.Sent
	return res
}

func nonNeg(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

func diagVerdict(r DiagResult) (string, string) {
	anyReply := r.Loss.Recv > 0
	small, fits := -1, -1
	for i, s := range r.Steps {
		anyReply = anyReply || s.Recv > 0
		if s.Size == 56 {
			small = i
		}
		if !s.Fragmented && s.Size == r.MTU-28 {
			fits = i
		}
	}
	switch {
	case !anyReply:
		return VerdictDown, NoteNoReply
	case small >= 0 && r.Steps[small].Recv > 0 && fits >= 0 && r.Steps[fits].Recv == 0:
		return VerdictMTU, NoteMTU
	case r.Loss.Pct >= lossBad:
		return VerdictLoss, NoteLoss
	case r.Counters.TunnelTxDropped > 0 || r.Counters.CarrierTxDropped > 0:
		return VerdictOK, NoteOKWithDrops
	}
	return VerdictOK, NoteOK
}

var (
	reBusyboxSent = regexp.MustCompile(`(\d+) packets transmitted, (\d+) (?:packets )?received`)
	reBusyboxRTT  = regexp.MustCompile(`min/avg/max = ([\d.]+)/([\d.]+)/([\d.]+)`)
)

// ParsePing reads the summary busybox (and iputils) ping prints.
func ParsePing(out string) PingStats {
	var st PingStats
	m := reBusyboxSent.FindStringSubmatch(out)
	if m == nil {
		return st
	}
	st.Ran = true
	st.Sent, _ = strconv.Atoi(m[1])
	st.Recv, _ = strconv.Atoi(m[2])
	if r := reBusyboxRTT.FindStringSubmatch(out); r != nil {
		st.RTTMin, _ = strconv.ParseFloat(r[1], 64)
		st.RTTAvg, _ = strconv.ParseFloat(r[2], 64)
		st.RTTMax, _ = strconv.ParseFloat(r[3], 64)
	}
	return st
}
