package server

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"wayhop/internal/failover"
	"wayhop/internal/health"
	"wayhop/internal/model"
	"wayhop/internal/speedtest"
)

// datacheck.go: does a tunnel carry data, for a group that asks (model.Health.DataCheck). The probes are
// handshakes of a few hundred bytes. A tunnel that answers them and stops after the first kilobytes
// passes for working forever, and the group stays on it.
//
// Traffic is spent only when little else can tell. What the link received within an hour on its own
// proves it, for free. A download of dataCheckBytes is asked of the member IN USE when an hour brought no
// proof, when much was sent and little came back, and every dataTestEvery whatever its own traffic says:
// a megabyte made of many connections that each stop after the first kilobytes looks like any other. A
// failure is judged only after a second one, and only if another member passes the same download just
// then: when none does, the download address is at fault, or the line, nobody is judged, and the next
// question waits an hour or more. A source that refuses (an HTTP error) or cannot be reached through the
// tunnel is no failure either: only a transfer that stops is. Once judged, a member is cleared by a
// passed download alone; its handshakes add up to a megabyte too. The bytes count against the month's
// budget of the speed measurements, and with that spent only the free proof is left.

const (
	dataCheckBytes  = int64(64 << 10)
	dataCheckLook   = time.Minute      // how often the counters are read
	dataProofBytes  = int64(1 << 20)   // received on its own: above an idle tunnel's hour of handshakes
	dataProofFor    = time.Hour        // how long a proof holds for the member in use, and gathers for
	dataTestEvery   = 3 * time.Hour    // between downloads through a member its own traffic proves
	dataAskedBytes  = int64(32 << 10)  // sent within one look, with less than that back: asking, not answered
	dataAgainAfter  = 10 * time.Minute // between downloads through one member
	dataAgainMax    = time.Hour        // the same for one that keeps failing
	dataUnjudgedMax = 4 * time.Hour    // the same while nobody passes, doubling from dataAgainMax
	dataCheckWithin = 30 * time.Second // one member's download, over every source
)

// dataCheck is what is known about one connection's link.
type dataCheck struct {
	link   string
	rx, tx int64     // the counters at the last look
	base   int64     // rx at the start of the hour a proof is gathered in
	since  time.Time // that start
	proof  time.Time // it carried data then
	asked  time.Time // the last download
	fails  int
	noData bool
	wait   time.Duration // before the next download, once it has failed
}

// dataResult is what one download says about the tunnel.
type dataResult int

const (
	dataNotRun  dataResult = iota // no budget, a speed test, an Apply
	dataUnclear                   // no source could be used: refused, or out of the tunnel's reach
	dataCarried
	dataStalled
)

type dataChecks struct {
	mu   sync.Mutex
	by   map[string]*dataCheck // endpoint id
	last time.Time

	// Test seams; nil = the real thing.
	count func(link string) (rx, tx int64, ok bool)
	fetch func(ctx context.Context, link string) (got dataResult, spent int64)
	now   func() time.Time
}

// dataCheckGroup reports whether g asks for the check: a manual group does not, nothing moves it.
func dataCheckGroup(g *model.Group) bool {
	return g != nil && g.Test != nil && g.Test.DataCheck && g.Type != model.GroupSelector
}

// markNoData hands each unit of a group that asks for the check the members that carry no data.
func (s *Server) markNoData(units []failover.TableUnit, p *model.Profile) {
	s.dataChecks.mu.Lock()
	defer s.dataChecks.mu.Unlock()
	for i := range units {
		if !dataCheckGroup(p.GroupByID(units[i].Group)) {
			continue
		}
		for c, link := range units[i].Iface {
			if d := s.dataChecks.by[c]; d != nil && d.noData && d.link == link {
				if units[i].NoData == nil {
					units[i].NoData = map[string]bool{}
				}
				units[i].NoData[c] = true
			}
		}
	}
}

// noDataMembers is the connections found to carry no data, for the panel.
func (s *Server) noDataMembers() []string {
	s.dataChecks.mu.Lock()
	defer s.dataChecks.mu.Unlock()
	out := []string{}
	for id, d := range s.dataChecks.by {
		if d.noData {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// dataCheckTick is one look at every group that asks for the check, at most once a dataCheckLook.
func (s *Server) dataCheckTick(ctx context.Context) {
	if s.store == nil || s.config().Demo || s.applyInProgress.Load() || s.routingIsOff() || !s.kernelElectionPlatform() {
		return
	}
	now := s.dataNow()
	if now.Sub(s.dataChecks.last) < dataCheckLook-dataCheckLook/10 {
		return
	}
	s.dataChecks.last = now
	plan, profile := s.supervisedKernelPlan()
	if plan == nil {
		return
	}
	current := map[failover.UnitKey]string{}
	for _, st := range s.kernelElector().States() {
		current[st.Key] = st.Current
	}
	// Read once per connection: a second read in one look would see nothing sent.
	asking, seen := map[string]bool{}, map[string]bool{}
	var units []failover.TableUnit
	for _, u := range kernelUnitsFrom(plan, profile, kernelIfaceByEndpoint(profile, s.appliedKernelDevices())) {
		if !dataCheckGroup(profile.GroupByID(u.Group)) {
			continue
		}
		units = append(units, u)
		for _, c := range u.Candidates {
			if link := u.Iface[c]; link != "" && !seen[c] {
				seen[c] = true
				asking[c] = s.dataLook(c, link, now)
			}
		}
	}
	s.dataChecks.mu.Lock()
	for id := range s.dataChecks.by {
		if !seen[id] {
			delete(s.dataChecks.by, id)
		}
	}
	s.dataChecks.mu.Unlock()
	for _, u := range units {
		s.dataCheckUnit(ctx, u, current[u.Key], asking)
	}
}

func (s *Server) dataNow() time.Time {
	if s.dataChecks.now != nil {
		return s.dataChecks.now()
	}
	return time.Now()
}

// dataLook reads a link's counters: enough received is a proof. It reports whether much was sent since
// the last look with little back. A link made anew (counters back to zero) starts with a clean record.
func (s *Server) dataLook(id, link string, now time.Time) (asking bool) {
	count := s.dataChecks.count
	if count == nil {
		count = health.IfaceBytes
	}
	rx, tx, ok := count(link)
	s.dataChecks.mu.Lock()
	defer s.dataChecks.mu.Unlock()
	if s.dataChecks.by == nil {
		s.dataChecks.by = map[string]*dataCheck{}
	}
	d := s.dataChecks.by[id]
	if d == nil || d.link != link || ok && (rx < d.rx || tx < d.tx) {
		// Unproven, with a few minutes for its own traffic to prove it before a download is spent.
		s.dataChecks.by[id] = &dataCheck{link: link, rx: rx, tx: tx, base: rx, since: now, asked: now, proof: now.Add(dataAgainAfter - dataProofFor)}
		return false
	}
	if !ok {
		return false
	}
	sent, got := tx-d.tx, rx-d.rx
	d.rx, d.tx = rx, tx
	if now.Sub(d.since) >= dataProofFor {
		d.base, d.since = rx, now
	}
	if rx-d.base >= dataProofBytes && d.fails == 0 && !d.noData {
		d.base, d.since, d.proof = rx, now, now
		return false
	}
	return sent >= dataAskedBytes && got < sent
}

// doubled is twice wait, at most limit.
func doubled(wait, limit time.Duration) time.Duration {
	if wait *= 2; wait > limit {
		return limit
	}
	return wait
}

// passed is a download that came through.
func (d *dataCheck) passed(now time.Time) {
	d.base, d.since, d.proof, d.fails, d.noData, d.wait = d.rx, now, now, 0, false, 0
}

// dataCheckUnit asks the member in use when its record calls for it, and again those found to carry no
// data, so one that recovered comes back.
func (s *Server) dataCheckUnit(ctx context.Context, u failover.TableUnit, current string, asking map[string]bool) {
	for _, c := range u.Candidates {
		s.dataChecks.mu.Lock()
		d := s.dataChecks.by[c]
		var due, second bool
		if d != nil {
			idle := s.dataNow().Sub(d.asked)
			switch {
			case d.noData:
				due = idle >= d.wait
			case c != current:
			case d.fails > 0:
				due, second = true, true
			case idle >= max(dataAgainAfter, d.wait):
				due = asking[c] || idle >= dataTestEvery || s.dataNow().Sub(d.proof) >= dataProofFor
			}
		}
		s.dataChecks.mu.Unlock()
		if !due {
			continue
		}
		if got := s.dataAsk(ctx, c); got != dataStalled || !second {
			continue
		}
		// Twice in a row. Whose fault is it: one member that passes now says it is this one's.
		failed, other := []string{c}, ""
		for _, o := range u.Candidates {
			if o == c || u.Iface[o] == "" || s.dataKnownBad(o) {
				continue
			}
			got := s.dataAsk(ctx, o)
			if got == dataNotRun {
				return // no budget, or an Apply: judged another time
			}
			if got == dataCarried {
				other = o
				break
			}
			if got == dataStalled {
				failed = append(failed, o)
			}
		}
		s.dataJudge(u, failed, other)
	}
}

func (s *Server) dataKnownBad(id string) bool {
	s.dataChecks.mu.Lock()
	defer s.dataChecks.mu.Unlock()
	d := s.dataChecks.by[id]
	return d == nil || d.noData
}

// dataJudge closes a round in which failed did not carry the download: with another member that did,
// they carry no data; with none, nobody is judged and the record starts over.
func (s *Server) dataJudge(u failover.TableUnit, failed []string, other string) {
	s.dataChecks.mu.Lock()
	defer s.dataChecks.mu.Unlock()
	for _, id := range failed {
		d := s.dataChecks.by[id]
		switch {
		case d == nil:
		case other != "":
			d.fails, d.noData, d.wait = 0, true, dataAgainAfter
		default:
			d.fails, d.wait = 0, doubled(max(d.wait, dataAgainMax/2), dataUnjudgedMax)
		}
	}
	if other == "" {
		log.Printf("data check: %s: no connection of the group carried the test download, so none is judged", u.Name)
		return
	}
	log.Printf("data check: %s: %v answered the checks and carried no data, %s did", u.Name, failed, other)
}

// dataAsk downloads through one member and keeps the result.
func (s *Server) dataAsk(ctx context.Context, id string) dataResult {
	s.dataChecks.mu.Lock()
	link := ""
	if d := s.dataChecks.by[id]; d != nil {
		link = d.link
	}
	s.dataChecks.mu.Unlock()
	cfg := throughputSettings(s.config())
	if _, _, left := s.throughputUsage(s.throughputNow(), cfg); link == "" || left < 4*dataCheckBytes {
		return dataNotRun
	}
	// A speed test fills the line: a slow download then says nothing about the tunnel.
	if !s.speedMu.TryLock() {
		return dataNotRun
	}
	defer s.speedMu.Unlock()
	fetch := s.dataChecks.fetch
	if fetch == nil {
		fetch = s.dataFetch
	}
	actx, cancel := context.WithTimeout(ctx, dataCheckWithin)
	defer cancel()
	// An Apply cancels it like a speed measurement, however short that Apply is (cancelThroughput). It
	// raises applyInProgress first, so one that began before the line below is seen by the next.
	s.throughput.mu.Lock()
	s.throughput.cancel = cancel
	s.throughput.mu.Unlock()
	var got dataResult
	var spent int64
	if !s.applyInProgress.Load() {
		got, spent = fetch(actx, link)
	}
	s.throughput.mu.Lock()
	s.throughput.cancel = nil
	s.throughput.chargeLocked(s.throughputNow(), spent)
	s.throughput.mu.Unlock()
	if got == dataNotRun || errors.Is(actx.Err(), context.Canceled) || s.applyInProgress.Load() {
		return dataNotRun // shutting down, or the tunnels were being changed under it
	}
	s.dataChecks.mu.Lock()
	defer s.dataChecks.mu.Unlock()
	d := s.dataChecks.by[id]
	if d == nil || d.link != link {
		return dataNotRun
	}
	d.asked = s.dataNow()
	switch got {
	case dataCarried:
		if d.noData {
			log.Printf("data check: %s carries data again", id)
		}
		d.passed(d.asked)
	case dataUnclear: // asked less and less often while no source can be used
		d.fails, d.wait = 0, doubled(max(d.wait, dataAgainAfter/2), dataAgainMax)
	default:
		d.fails++
		if d.noData {
			d.wait = doubled(d.wait, dataAgainMax)
		}
	}
	return got
}

// dataFetch downloads dataCheckBytes bound to link from the speed measurements' own sources, in turn.
func (s *Server) dataFetch(ctx context.Context, link string) (dataResult, int64) {
	dial := boundSpeedDial(link)
	if dial == nil {
		return dataNotRun, 0
	}
	var connected atomic.Int32
	res, err := speedtest.MeasureDownload(ctx, speedtest.DownloadOptions{
		MaxBytes: dataCheckBytes, MaxTotalBytes: 4 * dataCheckBytes, MaxDuration: dataCheckWithin / 3,
		SourceTimeout: dataCheckWithin / 5, Sources: throughputSources(s.config().Throughput, false), Network: "tcp4",
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dial(ctx, network, addr)
			if err == nil {
				connected.Add(1)
			}
			return conn, err
		},
	})
	return dataVerdict(res, err, int(connected.Load())), res.TotalBytes
}

// dataVerdict reads one download. A body that stopped is a stall, and so is a source that took the
// connection and never said a word (big packets lost). A refusal, a dead address and a source the
// tunnel does not reach are the source's own.
func dataVerdict(res speedtest.DownloadResult, err error, connected int) dataResult {
	if err == nil {
		if res.Bytes >= dataCheckBytes {
			return dataCarried
		}
		return dataStalled
	}
	answered, silent := 0, false
	for _, a := range res.Attempts {
		switch {
		case a.Status == http.StatusOK && a.Error != "" && !a.TooSmall():
			return dataStalled
		case a.Status != 0:
			answered++
		case a.TimedOut():
			silent = true
		}
	}
	if silent && connected > answered {
		return dataStalled
	}
	return dataUnclear
}
