package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"wayhop/internal/keenetic"
	"wayhop/internal/netdiag"
	"wayhop/internal/platform"
	"wayhop/internal/underlay"
)

// underlay_diag.go: what the router does with a WG-family tunnel now (GET /api/underlay/observe), an
// on-demand tunnel test (POST /api/underlay/{id}/diag), and the cascade rows of the Diagnostics battery.

// underlayObservation is GET /api/underlay/observe (API.md v2).
type underlayObservation struct {
	Endpoint    string `json:"endpoint"`
	NDM         string `json:"ndm"`
	Via         string `json:"via"`          // the carrier interface `show interface` names, "" = direct
	ViaEndpoint string `json:"via_endpoint"` // the endpoint that is that interface, "" when none is
	ViaName     string `json:"via_name"`
	RouteDev    string `json:"route_dev"` // the interface the host route to the server names, "" = none
	Agree       bool   `json:"agree"`     // via and the host route name the same interface (both none on direct)
	Probe       string `json:"probe"`
	ProbeSource string `json:"probe_source"` // configured | allow-ips | prefix | ""
}

// cascadeCheck is the structured part of a Diagnostics cascade row (healthRow.Cascade).
type cascadeCheck struct {
	Endpoint string               `json:"endpoint"`
	Name     string               `json:"name"`
	Observe  underlayObservation  `json:"observe"`
	ProbeOK  bool                 `json:"probe_ok"` // the probe address answered through the tunnel
	Diag     *underlay.DiagResult `json:"diag,omitempty"`
}

var (
	errUnderlayNotWG   = errors.New("not a WireGuard/AmneziaWG tunnel")
	errUnderlayNoRun   = errors.New("tunnel observation runs on KeeneticOS only")
	errUnderlayDiagRun = errors.New("a tunnel test is already running")
)

const (
	underlayDiagCountDefault = 30
	underlayCascadeBudget    = 45 * time.Second
)

func (s *Server) underlayLive() bool {
	return !s.config().Demo && s.detectedPlatform() == platform.Keenetic
}

// underlayObserve reads what the router does with tunnel id now.
func (s *Server) underlayObserve(ctx context.Context, id string) (underlayObservation, *underlayFacts, error) {
	if s.config().Demo {
		o, ok := underlayDemoObserve(id)
		if !ok {
			return o, nil, errUnderlayNotWG
		}
		return o, nil, nil
	}
	if s.store == nil {
		return underlayObservation{}, nil, errUnderlayNotWG
	}
	p := s.store.Profile()
	e := p.EndpointByID(id)
	if e == nil || !e.IsWGFamily() {
		return underlayObservation{}, nil, errUnderlayNotWG
	}
	if !s.underlayLive() {
		return underlayObservation{}, nil, errUnderlayNoRun
	}
	k := &keeneticUnderlay{s: s, tunnel: id, showInterface: s.underlay.show}
	f, err := k.readFacts(ctx)
	if err != nil {
		return underlayObservation{}, nil, err
	}
	via, _ := keenetic.ParseInterfaceVia(k.show(ctx, f.ndm))
	o := underlayObservation{Endpoint: id, NDM: f.ndm, Via: via, RouteDev: f.st.RouteVia,
		Agree: via == f.st.RouteVia, Probe: f.probe, ProbeSource: f.probeSource}
	if via != "" {
		o.ViaName = via
		for i := range p.Endpoints {
			pe := &p.Endpoints[i]
			if pe.ID != id && pe.IsWGFamily() && k.ndmName(pe) == via {
				o.ViaEndpoint, o.ViaName = pe.ID, pe.Name
				break
			}
		}
	}
	return o, f, nil
}

func (s *Server) handleUnderlayObserve(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("endpoint")
	o, _, err := s.underlayObserve(r.Context(), id)
	switch {
	case errors.Is(err, errUnderlayNotWG):
		writeErr(w, http.StatusNotFound, fmt.Sprintf("%q is not a WireGuard/AmneziaWG tunnel", id))
	case errors.Is(err, errUnderlayNoRun):
		writeErr(w, http.StatusNotImplemented, err.Error())
	case err != nil:
		writeErr(w, http.StatusBadGateway, err.Error())
	default:
		writeJSON(w, http.StatusOK, o)
	}
}

// underlayDiag runs the tunnel test, one at a time.
func (s *Server) underlayDiag(ctx context.Context, id string, count int) (underlay.DiagResult, error) {
	if !s.underlay.diagBusy.CompareAndSwap(false, true) {
		return underlay.DiagResult{}, errUnderlayDiagRun
	}
	defer s.underlay.diagBusy.Store(false)
	if s.config().Demo {
		r, ok := underlayDemoDiag(ctx, id, count)
		if !ok {
			return r, errUnderlayNotWG
		}
		return r, nil
	}
	o, f, err := s.underlayObserve(ctx, id)
	if err != nil {
		return underlay.DiagResult{}, err
	}
	if f.probe == "" || f.dev == "" {
		return underlay.DiagResult{}, errors.New("no probe address inside the tunnel (set one in the tunnel's cascade settings)")
	}
	in := underlay.DiagInput{Dev: f.dev, Carrier: underlay.Direct, Probe: f.probe, MTU: f.mtu, Count: count}
	if o.Via != "" {
		in.Carrier, in.CarrierDev = o.Via, keeneticKernelName(o.Via)
	}
	if in.MTU == 0 {
		in.MTU = sysNetInt(f.dev, "mtu")
	}
	return underlay.RunDiag(ctx, in, busyboxPinger{}, sysNetCounter), nil
}

func (s *Server) handleUnderlayDiag(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Count int `json:"count"`
	}
	if r.ContentLength != 0 {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, "body must be {\"count\": 5-60}")
			return
		}
	}
	if body.Count == 0 {
		body.Count = underlayDiagCountDefault
	}
	if body.Count < 5 || body.Count > 60 {
		writeErr(w, http.StatusBadRequest, "count must be 5-60")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	res, err := s.underlayDiag(ctx, id, body.Count)
	switch {
	case errors.Is(err, errUnderlayDiagRun):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, errUnderlayNotWG):
		writeErr(w, http.StatusNotFound, fmt.Sprintf("%q is not a WireGuard/AmneziaWG tunnel", id))
	case errors.Is(err, errUnderlayNoRun):
		writeErr(w, http.StatusNotImplemented, err.Error())
	case err != nil:
		writeErr(w, http.StatusBadGateway, err.Error())
	default:
		writeJSON(w, http.StatusOK, res)
	}
}

// cascadeRows are the Diagnostics battery's rows for carried tunnels: per tunnel, what the router does
// now (carrier, host route, whether they agree) and a 30-ping tunnel test with its verdict.
func (s *Server) cascadeRows(parent context.Context) []healthRow {
	var ids, names []string
	if s.config().Demo {
		for _, t := range s.underlayDemo().views() {
			ids, names = append(ids, t.ID), append(names, t.Name)
		}
	} else if s.underlayLive() && s.store != nil {
		p := s.store.Profile()
		for _, c := range underlayWanted(&p, false) {
			ids, names = append(ids, c.ID), append(names, c.Name)
		}
	}
	rows := []healthRow{}
	for i, id := range ids {
		ctx, cancel := context.WithTimeout(parent, underlayCascadeBudget)
		rows = append(rows, s.cascadeRow(ctx, id, names[i]))
		cancel()
	}
	return rows
}

func (s *Server) cascadeRow(ctx context.Context, id, name string) healthRow {
	row := healthRow{ID: "cascade:" + id, Label: "Cascade: " + name}
	c := &cascadeCheck{Endpoint: id, Name: name}
	row.Cascade = c
	o, _, err := s.underlayObserve(ctx, id)
	if err != nil {
		row.Status, row.Summary = "na", "could not read the tunnel on the router: "+err.Error()
		return row
	}
	c.Observe = o
	carrier := o.ViaName
	if o.Via == "" {
		carrier = "the direct path"
	}
	d, err := s.underlayDiag(ctx, id, underlayDiagCountDefault)
	if err != nil {
		row.Status, row.Summary = "na", fmt.Sprintf("carried by %s; tunnel test not run: %v", carrier, err)
		return row
	}
	c.Diag = &d
	c.ProbeOK = d.Loss.Recv > 0
	row.Detail = cascadeNoteText[d.Note]
	switch d.Verdict {
	case underlay.VerdictDown:
		row.Status = "fail"
		row.Summary = fmt.Sprintf("carried by %s, but %s does not answer through the tunnel", carrier, o.Probe)
		row.Fix = "Check the carrier tunnel, or pick another one with Set up path on the Connections page."
	case underlay.VerdictMTU:
		row.Status, row.Summary = "warn", fmt.Sprintf("carried by %s; large packets are lost (MTU)", carrier)
		row.Fix = fmt.Sprintf("Lower the tunnel MTU to about %d.", d.MaxOKSize+28)
	case underlay.VerdictLoss:
		row.Status, row.Summary = "warn", fmt.Sprintf("carried by %s; %d%% loss, %.0f ms", carrier, d.Loss.Pct, d.Loss.RTTAvg)
	default:
		row.Status, row.Summary = "pass", fmt.Sprintf("carried by %s; %.0f ms, no loss", carrier, d.Loss.RTTAvg)
		if d.Loss.Pct > 0 {
			row.Summary = fmt.Sprintf("carried by %s; %.0f ms, %d%% loss", carrier, d.Loss.RTTAvg, d.Loss.Pct)
		}
	}
	if !o.Agree && row.Status != "fail" {
		row.Status = "warn"
		row.Summary += fmt.Sprintf("; the host route names %s, not the carrier", orDash(o.RouteDev))
		row.Fix = "WayHop realigns the route within a minute; if it does not, check the tunnel's cascade settings."
	}
	return row
}

// cascadeNoteText phrases a diag note code for the battery row's detail (the panel phrases it itself).
var cascadeNoteText = map[string]string{
	underlay.NoteNoReply:     "Nothing answered through the tunnel: the carrier does not pass it, or the server's tunnel address does not answer ping.",
	underlay.NoteMTU:         "Small packets pass but full-size ones do not: the carrier's MTU is too small for this tunnel.",
	underlay.NoteLoss:        "Pings were lost through the tunnel.",
	underlay.NoteOK:          "The tunnel answered.",
	underlay.NoteOKWithDrops: "The tunnel answered; the interfaces dropped packets during the test.",
}

// busyboxPinger runs the router's ping with only what busybox has: -c -s -I -W -A -q. wait is -W in
// whole seconds (0 = 1).
type busyboxPinger struct{ wait int }

// pingCandidates are where KeeneticOS (Entware's busybox in /opt/bin), OpenWrt and ordinary Linux keep
// ping. The daemon may run with a PATH that lacks /opt/bin (started by start-stop-daemon from a
// shell), so the binary is looked for here first and on PATH last.
var pingCandidates = []string{"/opt/bin/ping", "/bin/ping", "/usr/bin/ping", "/sbin/ping", "/usr/sbin/ping"}

var (
	pingOnce sync.Once
	pingPath string
)

// pingBinary is the ping to run.
func pingBinary() string {
	pingOnce.Do(func() {
		pingPath = resolvePing(pingCandidates, exec.LookPath)
	})
	return pingPath
}

func resolvePing(candidates []string, look func(string) (string, error)) string {
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	if p, err := look("ping"); err == nil {
		return p
	}
	return "ping"
}

func (b busyboxPinger) Ping(ctx context.Context, dev, target string, size, count int, rapid bool) underlay.PingStats {
	if !netdiag.ValidIface(dev) || size < 0 || size > 65000 || count < 1 || count > 100 {
		return underlay.PingStats{}
	}
	if _, err := netip.ParseAddr(target); err != nil {
		return underlay.PingStats{}
	}
	wait := b.wait
	if wait < 1 {
		wait = 1
	}
	args := []string{"-c", strconv.Itoa(count), "-s", strconv.Itoa(size), "-I", dev, "-W", strconv.Itoa(wait)}
	if rapid {
		args = append(args, "-A")
	}
	args = append(args, "-q", target)
	// Each lost reply waits out -W; the summary is printed only when ping ends by itself.
	cctx, cancel := context.WithTimeout(ctx, time.Duration(count*(wait+1))*time.Second+3*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(cctx, pingBinary(), args...).CombinedOutput() // a non-zero exit is loss
	return underlay.ParsePing(string(out))
}

func sysNetInt(dev, file string) int {
	if !netdiag.ValidIface(dev) {
		return 0
	}
	b, err := os.ReadFile(filepath.Join("/sys/class/net", dev, file))
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

func sysNetCounter(dev, name string) (int64, bool) {
	if !netdiag.ValidIface(dev) {
		return 0, false
	}
	b, err := os.ReadFile(filepath.Join("/sys/class/net", dev, "statistics", name))
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	return n, err == nil
}

// --- demo ---

func underlayDemoObserve(id string) (underlayObservation, bool) {
	switch id {
	case "ep_ca_house":
		return underlayObservation{Endpoint: id, NDM: "Wireguard20", Via: "Wireguard0", ViaEndpoint: "ep_ru1", ViaName: "RU 1",
			RouteDev: "Wireguard0", Agree: true, Probe: "10.0.0.1", ProbeSource: "allow-ips"}, true
	case "ep_ax_cascade":
		return underlayObservation{Endpoint: id, NDM: "Wireguard6", Via: "Wireguard1", ViaEndpoint: "ep_nl", ViaName: "NL-AWG",
			RouteDev: "Wireguard0", Agree: false, Probe: "10.0.0.1", ProbeSource: "configured"}, true
	case "ep_branch_wg":
		return underlayObservation{Endpoint: id, NDM: "Wireguard3", Agree: true, Probe: "10.7.0.1", ProbeSource: "prefix"}, true
	case "ep_ru1", "ep_ru2", "ep_nl":
		return underlayObservation{Endpoint: id, NDM: map[string]string{"ep_ru1": "Wireguard0", "ep_ru2": "Wireguard2", "ep_nl": "Wireguard1"}[id],
			Agree: true, Probe: "10.66.0.1", ProbeSource: "prefix"}, true
	}
	return underlayObservation{}, false
}

// demoPinger answers sizes up to maxSize and loses lost pings of the loss run, or nothing when dead.
type demoPinger struct {
	maxSize, lost int
	rtt           float64
}

func (d demoPinger) Ping(_ context.Context, _, _ string, size, count int, _ bool) underlay.PingStats {
	if size > d.maxSize {
		return underlay.PingStats{Sent: count, Ran: true}
	}
	recv := count
	if size == 56 && count > 5 {
		recv -= d.lost
	}
	return underlay.PingStats{Sent: count, Recv: recv, RTTMin: d.rtt - 2.1, RTTAvg: d.rtt, RTTMax: d.rtt + 18.3, Ran: true}
}

// underlayDemoDiag is a canned result per verdict: ok, mtu, loss and (for any other WG tunnel) down.
func underlayDemoDiag(ctx context.Context, id string, count int) (underlay.DiagResult, bool) {
	o, ok := underlayDemoObserve(id)
	if !ok {
		return underlay.DiagResult{}, false
	}
	p := demoPinger{maxSize: 0}
	mtu := 1160
	switch id {
	case "ep_ca_house":
		p = demoPinger{maxSize: 1132, rtt: 186.9}
	case "ep_ax_cascade":
		p, mtu = demoPinger{maxSize: 1100, rtt: 201.4}, 1280
	case "ep_branch_wg":
		p, mtu = demoPinger{maxSize: 1392, lost: count / 6, rtt: 97.2}, 1420
	}
	carrier := o.Via
	if carrier == "" {
		carrier = underlay.Direct
	}
	counter := func(string, string) (int64, bool) { return 0, true }
	return underlay.RunDiag(ctx, underlay.DiagInput{Dev: "nwg", Carrier: carrier, Probe: o.Probe, MTU: mtu, Count: count}, p, counter), true
}
