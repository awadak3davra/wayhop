package server

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/speedtest"
)

// dataRig is a router whose group AWG31 asks for the data check: carries says which links pass a
// download, and every look moves the clock a minute.
type dataRig struct {
	s       *Server
	tables  *fakeTables
	table   string
	now     time.Time
	rx, tx  map[string]int64
	carries map[string]bool
	refused bool // the sources answer with an HTTP error
	asked   []string
}

func newDataRig(t *testing.T, want bool) *dataRig {
	t.Helper()
	p := awg31Profile()
	p.Groups[0].Test = &model.Health{DataCheck: want}
	d := &dataRig{tables: &fakeTables{up: map[string]bool{"awg1": true, "nwg1": true, "nwg4": true, "nwg5": true}}, now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC), rx: map[string]int64{}, tx: map[string]int64{},
		carries: map[string]bool{"awg1": true, "nwg1": true, "nwg4": true, "nwg5": true}}
	s, plan := appliedFailoverServer(t, p, p, d.tables)
	keeneticPlane(s)
	d.s, d.table = s, itoa(egressTable(t, plan, "grp-awg31"))
	s.monitor = healthWith(t, []string{"ca", "nl1", "nl4", "nl5"}, "spare")
	s.dataChecks.now = func() time.Time { return d.now }
	s.dataChecks.count = func(link string) (int64, int64, bool) { return d.rx[link], d.tx[link], true }
	s.dataChecks.fetch = func(_ context.Context, link string) (dataResult, int64) {
		d.asked = append(d.asked, link)
		if d.refused {
			return dataUnclear, 0
		}
		if d.carries[link] {
			return dataCarried, dataCheckBytes
		}
		return dataStalled, 16 << 10
	}
	d.tables.probes = handshakes("cp.cloudflare.com:80", map[string]int{"awg1": 40, "nwg1": 60, "nwg4": 61, "nwg5": 62})
	d.holds("awg1")
	return d
}

// holds puts link into the group's table and lets the elector see it.
func (d *dataRig) holds(link string) {
	d.tables.show = map[bool]string{false: "default dev " + link + " table " + d.table + " scope link \n"}
	d.s.listFailoverTick(context.Background())
}

func (d *dataRig) look(minutes int) {
	for range minutes {
		d.now = d.now.Add(time.Minute)
		d.s.dataCheckTick(context.Background())
	}
}

func TestDataCheckSpendsLittle(t *testing.T) {
	d := newDataRig(t, true)
	d.look(8)
	if len(d.asked) != 0 {
		t.Fatalf("asked before its own traffic had a chance: %v", d.asked)
	}
	d.look(180)
	if len(d.asked) < 3 || len(d.asked) > 4 || d.asked[0] != "awg1" || d.asked[2] != "awg1" {
		t.Errorf("an idle tunnel in use: %v in three hours", d.asked)
	}
	// Its own traffic proves it: one download in three hours, no more.
	for i := range 195 {
		if i == 15 {
			d.asked = nil // the idle hour's own check may have come due before the first megabyte did
		}
		d.rx["awg1"] += 100 << 10
		d.tx["awg1"] += 10 << 10
		d.look(1)
	}
	if len(d.asked) != 1 {
		t.Errorf("a tunnel in use was asked: %v", d.asked)
	}
	if _, used, _ := d.s.throughputUsage(d.s.throughputNow(), config.Throughput{}); used == 0 || used > 5*dataCheckBytes {
		t.Errorf("charged %d bytes to the month", used)
	}
}

func TestDataCheckLeavesAFrozenTunnel(t *testing.T) {
	d := newDataRig(t, true)
	d.look(12)
	d.asked, d.tables.writes = nil, nil
	// It froze: requests go out, nothing comes back, the handshakes still pass.
	d.carries["awg1"], d.carries["nwg1"] = false, false
	for range 12 {
		d.tx["awg1"] += 50 << 10
		d.look(1)
	}
	if want := []string{"ca", "nl1"}; !reflect.DeepEqual(d.s.noDataMembers(), want) {
		t.Fatalf("judged %v, want %v (asked %v)", d.s.noDataMembers(), want, d.asked)
	}
	if want := []string{"awg1", "awg1", "nwg1", "nwg4"}; !reflect.DeepEqual(d.asked[:4], want) {
		t.Errorf("asked %v, want %v", d.asked, want)
	}
	d.s.listFailoverTick(context.Background())
	if want := []string{"v4 nwg4 " + d.table}; !reflect.DeepEqual(d.tables.writes, want) {
		t.Fatalf("writes %v, want %v", d.tables.writes, want)
	}
	d.holds("nwg4")
	// What its handshakes and probes receive adds up to megabytes and clears nobody.
	for range 60 {
		d.rx["nwg1"] += 200 << 10
		d.look(1)
	}
	if want := []string{"ca", "nl1"}; !reflect.DeepEqual(d.s.noDataMembers(), want) {
		t.Fatalf("cleared by its own bytes: %v", d.s.noDataMembers())
	}
	d.carries["awg1"] = true
	d.look(65)
	if want := []string{"nl1"}; !reflect.DeepEqual(d.s.noDataMembers(), want) {
		t.Errorf("after awg1 came back: %v, want %v", d.s.noDataMembers(), want)
	}
	// A tunnel made anew starts clean.
	d.rx["nwg1"], d.tx["nwg1"] = 500, 500
	d.look(1)
	d.rx["nwg1"], d.tx["nwg1"] = 0, 0
	d.look(1)
	if got := d.s.noDataMembers(); len(got) != 0 {
		t.Errorf("a link made anew keeps the verdict: %v", got)
	}
}

func TestDataCheckJudgesNobodyByABrokenAddress(t *testing.T) {
	d := newDataRig(t, true)
	d.carries = map[string]bool{}
	d.look(120)
	if got := d.s.noDataMembers(); len(got) != 0 || len(d.asked) == 0 {
		t.Fatalf("judged %v by an address nobody reaches (asked %d times)", got, len(d.asked))
	}
	// Each such round costs a download per member and one more: they come further and further apart.
	d.asked = nil
	d.look(22 * 60)
	if len(d.asked) > 7*5 {
		t.Errorf("%d downloads in a day that judge nobody", len(d.asked))
	}
}

// Many connections that each stop after the first kilobytes add up to the megabyte of the free proof.
func TestDataCheckFindsManySmallStalls(t *testing.T) {
	d := newDataRig(t, true)
	d.look(15)
	d.carries["awg1"] = false
	for range 200 {
		d.rx["awg1"] += 160 << 10
		d.tx["awg1"] += 20 << 10
		d.look(1)
	}
	if want := []string{"ca"}; !reflect.DeepEqual(d.s.noDataMembers(), want) {
		t.Errorf("judged %v, want %v", d.s.noDataMembers(), want)
	}
}

// A megabyte gathered over days by the probes alone is no proof.
func TestDataCheckProofHasAnHour(t *testing.T) {
	d := newDataRig(t, true)
	d.look(15)
	d.asked = nil
	for range 240 {
		d.rx["awg1"] += 10 << 10
		d.look(1)
	}
	if len(d.asked) < 3 {
		t.Errorf("an idle tunnel passed for proven by its probes: asked %v in four hours", d.asked)
	}
}

// A source that refuses says nothing about the tunnel.
func TestDataCheckIgnoresARefusal(t *testing.T) {
	d := newDataRig(t, true)
	d.refused = true
	d.look(24 * 60)
	if got := d.s.noDataMembers(); len(got) != 0 {
		t.Fatalf("judged %v by a refusal", got)
	}
	if len(d.asked) == 0 || len(d.asked) > 30 {
		t.Errorf("asked %d times in a day", len(d.asked))
	}
}

// An Apply cancels the download and nothing is kept of it, however short the Apply.
func TestDataCheckIsCancelledByAnApply(t *testing.T) {
	d := newDataRig(t, true)
	d.look(5)
	asked := d.s.dataChecks.by["ca"].asked
	d.s.dataChecks.fetch = func(ctx context.Context, _ string) (dataResult, int64) {
		d.s.cancelThroughput() // what an Apply does first
		<-ctx.Done()
		return dataStalled, 100
	}
	if got := d.s.dataAsk(context.Background(), "ca"); got != dataNotRun {
		t.Fatalf("result %v, want none", got)
	}
	if c := d.s.dataChecks.by["ca"]; c.fails != 0 || c.asked != asked {
		t.Errorf("kept a failure of an interrupted download: %+v", c)
	}
	if d.s.throughput.cancel != nil {
		t.Error("the cancel of a finished download was left behind")
	}
}

func TestDataVerdict(t *testing.T) {
	failed := errors.New("download failed")
	big := speedtest.DownloadResult{Bytes: dataCheckBytes}
	short := speedtest.DownloadResult{Bytes: 16 << 10, Attempts: []speedtest.SourceAttempt{{Status: 200}}}
	of := func(a ...speedtest.SourceAttempt) speedtest.DownloadResult {
		return speedtest.DownloadResult{Attempts: a}
	}
	silent := speedtest.SourceAttempt{Error: "source did not answer in time"}
	for _, tc := range []struct {
		name      string
		res       speedtest.DownloadResult
		err       error
		connected int
		want      dataResult
	}{
		{"all of it", big, nil, 1, dataCarried},
		{"stopped at 16 KB, time ran out", short, nil, 1, dataStalled},
		{"body broken off", of(speedtest.SourceAttempt{Status: 200, Error: "unexpected EOF"}), failed, 1, dataStalled},
		{"403 and 429", of(speedtest.SourceAttempt{Status: 403, Error: "unexpected HTTP status 403"}, speedtest.SourceAttempt{Status: 429, Error: "unexpected HTTP status 429"}), failed, 2, dataUnclear},
		{"object too small", of(speedtest.SourceAttempt{Status: 200, Error: speedtest.ErrObjectTooSmall.Error() + " (10 bytes)"}), failed, 1, dataUnclear},
		{"a channel page without media", of(speedtest.SourceAttempt{Status: 200}, speedtest.SourceAttempt{Error: "no media"}), failed, 1, dataUnclear},
		{"connected, then silence", of(silent), failed, 1, dataStalled},
		{"TLS cut", of(speedtest.SourceAttempt{Error: "net/http: TLS handshake timeout"}), failed, 1, dataStalled},
		{"never connected", of(silent), failed, 0, dataUnclear},
		{"one refused, one not reached", of(speedtest.SourceAttempt{Status: 403, Error: "unexpected HTTP status 403"}, silent), failed, 1, dataUnclear},
		{"nothing asked", of(), failed, 0, dataUnclear},
	} {
		if got := dataVerdict(tc.res, tc.err, tc.connected); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestDataCheckKeepsToTheBudgetAndTheSwitch(t *testing.T) {
	d := newDataRig(t, true)
	d.s.throughput.mu.Lock()
	d.s.throughput.chargeLocked(d.s.throughputNow(), throughputBudgetBytes(config.Throughput{}))
	d.s.throughput.mu.Unlock()
	d.look(120)
	if len(d.asked) != 0 {
		t.Errorf("asked %d times with the month's budget spent", len(d.asked))
	}
	d = newDataRig(t, false)
	d.look(120)
	if len(d.asked) != 0 {
		t.Errorf("asked %d times for a group that does not want it", len(d.asked))
	}
}
