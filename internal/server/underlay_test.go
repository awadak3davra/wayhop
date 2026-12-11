package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/health"
	"wayhop/internal/keenetic"
	"wayhop/internal/model"
	"wayhop/internal/store"
	"wayhop/internal/underlay"
)

func underlayDemoServer() *Server { return &Server{cfg: &config.Config{Demo: true}} }

func underlayCall(t *testing.T, h http.HandlerFunc, method, id, body string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	r := httptest.NewRequest(method, "/api/underlay", strings.NewReader(body))
	if id != "" {
		r.SetPathValue("id", id)
	}
	w := httptest.NewRecorder()
	h(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w, out
}

// The demo shows the three states API.md names, with the fields the panel reads.
func TestUnderlayDemoGet(t *testing.T) {
	s := underlayDemoServer()
	w, out := underlayCall(t, s.handleUnderlay, http.MethodGet, "", "")
	if w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	tunnels, _ := out["tunnels"].([]any)
	if len(tunnels) != 3 {
		t.Fatalf("tunnels: %s", w.Body)
	}
	var states []string
	for _, x := range tunnels {
		tv := x.(map[string]any)
		states = append(states, tv["state"].(string))
		for _, k := range []string{"id", "name", "active", "active_name", "since", "pinned", "tunnel_ms", "beats", "paths", "direct", "exit", "next_retry", "history"} {
			if _, ok := tv[k]; !ok {
				t.Fatalf("tunnel %v lacks %q", tv["id"], k)
			}
		}
	}
	if !slices.Equal(states, []string{"ok", "fallback", "direct"}) {
		t.Fatalf("states %v", states)
	}
	if !strings.Contains(w.Body.String(), `"state":"quarantine"`) || !strings.Contains(w.Body.String(), `"took_s":71`) {
		t.Fatalf("no quarantine or took_s in %s", w.Body)
	}
}

func TestUnderlayDemoSelectAndRetry(t *testing.T) {
	s := underlayDemoServer()
	w, out := underlayCall(t, s.handleUnderlaySelect, http.MethodPost, "ep_ca_house", `{"path":"ep_nl"}`)
	if w.Code != http.StatusOK || out["active"] != "ep_nl" || out["state"] != "fallback" || out["pinned"] != true {
		t.Fatalf("select: %d %s", w.Code, w.Body)
	}
	if h := out["history"].([]any)[0].(map[string]any); h["kind"] != "manual" || h["from"] != "RU 1" || h["to"] != "NL-AWG" {
		t.Fatalf("history %v", h)
	}
	// A down path is a 409 with an error.
	w, out = underlayCall(t, s.handleUnderlaySelect, http.MethodPost, "ep_branch_wg", `{"path":"ep_nl"}`)
	if w.Code != http.StatusConflict || out["error"] == nil {
		t.Fatalf("down path: %d %s", w.Code, w.Body)
	}
	w, _ = underlayCall(t, s.handleUnderlaySelect, http.MethodPost, "ep_ca_house", `{"path":"ghost"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("unknown path: %d", w.Code)
	}
	w, _ = underlayCall(t, s.handleUnderlaySelect, http.MethodPost, "nope", `{"path":"ep_nl"}`)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown tunnel: %d", w.Code)
	}
	w, out = underlayCall(t, s.handleUnderlayRetry, http.MethodPost, "ep_ax_cascade", "")
	if w.Code != http.StatusOK || out["state"] != "ok" || out["active"] != "ep_ru1" || out["next_retry"].(float64) != 0 {
		t.Fatalf("retry: %d %s", w.Code, w.Body)
	}
	// The change is in the state GET serves.
	_, all := underlayCall(t, s.handleUnderlay, http.MethodGet, "", "")
	if all["tunnels"].([]any)[1].(map[string]any)["state"] != "ok" {
		t.Fatal("retry did not stick")
	}
}

// A tunnel behind a kill switch never gets the direct path; only enabled carried tunnels run.
func TestUnderlayConfigs(t *testing.T) {
	tun := func(id string) model.Endpoint {
		return model.Endpoint{ID: id, Name: "N-" + id, Engine: model.EngineExternal, Protocol: model.ProtoAmneziaWG,
			Params: map[string]any{"interface": "nwg1", "ndm_name": "Wireguard1"}, Enabled: true}
	}
	ca, off := tun("ca"), tun("off")
	ca.Carrier = &model.Carrier{Paths: []string{"ru1"}, Direct: true}
	off.Carrier = &model.Carrier{Paths: []string{"ru1"}}
	off.Enabled = false
	p := &model.Profile{Endpoints: []model.Endpoint{ca, off, tun("ru1")},
		Groups: []model.Group{{ID: "g", Members: []string{"ca"}, KillSwitch: true}}}
	got := underlayConfigs(p)
	if len(got) != 1 || got[0].ID != "ca" || !got[0].Direct || !got[0].DirectBlocked ||
		got[0].Paths[0].Name != "N-ru1" || got[0].Retry != 30*time.Minute || got[0].Quarantine != 15*time.Minute {
		t.Fatalf("configs %+v", got)
	}
}

// Events land in the health log in a form its readers know; a repeat inside 10 minutes is quiet.
func TestRecordUnderlayEvent(t *testing.T) {
	mon := health.NewMonitor(nil, nil, nil, true)
	s := &Server{cfg: &config.Config{}, monitor: mon}
	at := time.Now()
	sw := underlay.Event{At: at, Kind: underlay.KindSwitch, From: "ru1", To: "nl", FromName: "RU 1", ToName: "NL-AWG", TookS: 71}
	s.recordUnderlayEvent("ca", "CA-house", sw)
	sw.At = at.Add(time.Minute)
	s.recordUnderlayEvent("ca", "CA-house", sw)
	s.recordUnderlayEvent("ca", "CA-house", underlay.Event{At: at.Add(2 * time.Minute), Kind: underlay.KindDown, FromName: "NL-AWG"})
	s.recordUnderlayEvent("ca", "CA-house", underlay.Event{At: at.Add(3 * time.Minute), Kind: underlay.KindSwitch, ToName: "RU 2", Recovered: true})
	ev := mon.Events(0) // newest first
	if len(ev) != 4 {
		t.Fatalf("events %+v", ev)
	}
	if e := ev[3]; e.Kind != "switch" || e.ID != "underlay:ca" || e.Underlay != "switch" || e.From != "RU 1" || e.To != "NL-AWG" || e.TookS != 71 || e.Quiet {
		t.Fatalf("first %+v", e)
	}
	if !ev[2].Quiet {
		t.Fatal("repeat inside 10 min not quiet")
	}
	if ev[1].Kind != "down" || ev[0].Kind != "up" || ev[0].Underlay != "switch" {
		t.Fatalf("down/up %+v %+v", ev[1], ev[0])
	}
	// The bot's backend passes the carrier fields through.
	log := tgBackend{s: s}.Events(10)
	if len(log.Events) != 3 || log.Events[0].Underlay != "switch" {
		t.Fatalf("bot log %+v", log.Events)
	}
}

func TestUnderlayHoldArgs(t *testing.T) {
	got := strings.Join(underlayHoldArgs(true, "nwg0", "203.0.113.10", 8443), " ")
	if got != "-I INPUT ! -i nwg0 -p udp -s 203.0.113.10 --sport 8443 -j DROP" {
		t.Fatalf("on: %s", got)
	}
	if off := underlayHoldArgs(false, "nwg0", "203.0.113.10", 8443); off[0] != "-D" {
		t.Fatalf("off: %v", off)
	}
}

// On KeeneticOS 5.x the carrier comes from `show interface` (absent via = direct), the probe defaults
// to the peer's single-host allowed address, and the mask-less host route is the one to remove.
func TestKeeneticUnderlayFacts5x(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "p.json"))
	if err != nil {
		t.Fatal(err)
	}
	adopt := func(id, ndm string) model.Endpoint {
		return model.Endpoint{ID: id, Name: id, Engine: model.EngineExternal, Protocol: model.ProtoAmneziaWG, Owner: model.OwnerExternal,
			Params: map[string]any{"interface": "nwg" + strings.TrimPrefix(ndm, "Wireguard"), "ndm_name": ndm}, Enabled: true}
	}
	for _, e := range []model.Endpoint{adopt("ru1", "Wireguard0"), adopt("nl", "Wireguard1")} {
		if err := st.UpsertEndpoint(e); err != nil {
			t.Fatal(err)
		}
	}
	ca := adopt("ca", "Wireguard20")
	ca.Carrier = &model.Carrier{Paths: []string{"ru1", "nl"}, Direct: true}
	if err := st.UpsertEndpoint(ca); err != nil {
		t.Fatal(err)
	}
	running := "interface Wireguard20\n    ip address 10.0.1.2 255.255.255.255\n" +
		"    wireguard peer AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n        endpoint 203.0.113.10:8443\n" +
		"        allow-ips 10.0.0.1 255.255.255.255\n        allow-ips 0.0.0.0 0.0.0.0\n!\nip route 203.0.113.10 Wireguard0 auto\n"
	s := &Server{cfg: &config.Config{}, store: st,
		keeneticConfigReader: func(context.Context) (string, error) { return running, nil }}
	show := "interface-name: Wireguard20\n    peer:\n        via: Wireguard0\n"
	k := &keeneticUnderlay{s: s, tunnel: "ca", showInterface: func(_ context.Context, name string) (string, error) {
		if name != "Wireguard20" {
			return "", nil // the paths' own status is not what this test reads
		}
		return show, nil
	}}
	f, err := k.facts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if f.probe != "10.0.0.1" || f.server != "203.0.113.10" || f.port != 8443 || f.dev != "nwg20" ||
		f.st.RouteVia != "Wireguard0" || f.pathNDM["nl"] != "Wireguard1" {
		t.Fatalf("facts %+v", f)
	}
	if cur, ok := k.Current(context.Background()); !ok || cur != "ru1" {
		t.Fatalf("current %q %v", cur, ok)
	}
	show = "interface-name: Wireguard20\n    peer:\n        last-handshake: 3\n"
	if cur, ok := k.Current(context.Background()); !ok || cur != underlay.Direct {
		t.Fatalf("no via: %q %v, want direct", cur, ok)
	}
	show = ""
	if _, ok := k.Current(context.Background()); ok {
		t.Fatal("an empty read is not a reading")
	}
}

// #1: the hold is recorded before it is inserted and deleted with exactly those arguments; any other
// hold of this server (an earlier run's) is swept; v3's own `-i <wan>` rule is left alone.
func TestUnderlayHoldReleaseAndSweep(t *testing.T) {
	var calls []string
	rules := map[string]bool{}
	fake := func(_ context.Context, args ...string) (string, error) {
		line := strings.Join(args, " ")
		calls = append(calls, line)
		switch args[0] {
		case "-I":
			rules[strings.Join(args[2:], " ")] = true
			return "", errors.New("timed out") // landed anyway
		case "-D":
			key := strings.Join(args[2:], " ")
			if !rules[key] {
				return "", errors.New("Bad rule")
			}
			delete(rules, key)
		case "-S":
			out := "-P INPUT ACCEPT\n"
			for r := range rules {
				out += "-A INPUT " + r + "\n"
			}
			return out, nil
		}
		return "", nil
	}
	rules["! -i nwg4 -s 203.0.113.10/32 -p udp -m udp --sport 8443 -j DROP"] = true // stale, as iptables -S prints it
	rules["-i eth3 -s 203.0.113.10/32 -p udp -m udp --sport 8443 -j DROP"] = true   // v3's, not ours
	k := &keeneticUnderlay{iptables: fake,
		cached:   &underlayFacts{server: "203.0.113.10", port: 8443, pathDev: map[string]string{"ru1": "nwg0"}},
		cachedAt: time.Now()}
	if err := k.HoldWAN(context.Background(), "ru1"); err == nil || k.hold == nil {
		t.Fatalf("hold not recorded on a timed-out insert: %v", k.hold)
	}
	k.cached = nil // the profile changed: the release must not depend on it
	if err := k.ReleaseWAN(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(rules) != 1 || !rules["-i eth3 -s 203.0.113.10/32 -p udp -m udp --sport 8443 -j DROP"] {
		t.Fatalf("rules left: %v (calls %v)", rules, calls)
	}
	if !slices.Contains(calls, "-D INPUT ! -i nwg0 -p udp -s 203.0.113.10 --sport 8443 -j DROP") || k.hold != nil {
		t.Fatalf("exact delete not used: %v", calls)
	}
	// A listing that fails is an error, so the machine releases again.
	k.hold = &underlayHold{del: []string{"-D", "INPUT"}, server: "203.0.113.10", port: 8443}
	k.iptables = func(_ context.Context, args ...string) (string, error) { return "", errors.New("locked") }
	if err := k.ReleaseWAN(context.Background()); err == nil || k.hold == nil {
		t.Fatal("a failed release reported success")
	}
}

// With no hold on record, a router that cannot be read yet is not "nothing to release": the machine
// must ask again, or a hold a killed daemon left would stay for good. A tunnel that left the profile
// is the one case with nothing to wait for.
func TestUnderlayReleaseWaitsForAReadableRouter(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "p.json"))
	if err != nil {
		t.Fatal(err)
	}
	ca := model.Endpoint{ID: "ca", Name: "ca", Engine: model.EngineExternal, Protocol: model.ProtoAmneziaWG, Owner: model.OwnerExternal,
		Params: map[string]any{"interface": "nwg20", "ndm_name": "Wireguard20"}, Enabled: true}
	if err := st.UpsertEndpoint(ca); err != nil {
		t.Fatal(err)
	}
	running := "interface Wireguard20\n    wireguard peer AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n" +
		"        endpoint 203.0.113.10:8443\n!\n"
	readable := false
	s := &Server{cfg: &config.Config{}, store: st, keeneticConfigReader: func(context.Context) (string, error) {
		if !readable {
			return "", errors.New("timed out")
		}
		return running, nil
	}}
	rules := map[string]bool{"! -i nwg4 -s 203.0.113.10/32 -p udp -m udp --sport 8443 -j DROP": true} // a killed run's
	k := &keeneticUnderlay{s: s, tunnel: "ca",
		showInterface: func(context.Context, string) (string, error) { return "", nil },
		iptables: func(_ context.Context, args ...string) (string, error) {
			switch args[0] {
			case "-S":
				out := "-P INPUT ACCEPT\n"
				for r := range rules {
					out += "-A INPUT " + r + "\n"
				}
				return out, nil
			case "-D":
				clear(rules)
			}
			return "", nil
		}}
	if err := k.ReleaseWAN(context.Background()); err == nil {
		t.Fatal("an unreadable router was reported as nothing to release")
	}
	readable = true
	if err := k.ReleaseWAN(context.Background()); err != nil || len(rules) != 0 {
		t.Fatalf("readable router: err %v, rules left %v", err, rules)
	}
	gone := &keeneticUnderlay{s: s, tunnel: "no-such-tunnel"}
	if err := gone.ReleaseWAN(context.Background()); err != nil {
		t.Fatalf("a tunnel that left the profile keeps the machine waiting: %v", err)
	}
}

// #9: a path that dials a private or unknown address, or is itself set to connect via the carried
// tunnel, is measured as unusable without a ping.
func TestUnderlayUnsafePaths(t *testing.T) {
	k := &keeneticUnderlay{
		showInterface: func(_ context.Context, name string) (string, error) {
			if name == "Wireguard5" {
				return "interface-name: Wireguard5\n    via: Wireguard20\n", nil
			}
			return "interface-name: " + name + "\n", nil
		},
		cached: &underlayFacts{ndm: "Wireguard20", server: "203.0.113.10",
			pathNDM:    map[string]string{"priv": "Wireguard6", "none": "Wireguard7", "loop": "Wireguard5"},
			pathDev:    map[string]string{"priv": "nwg6", "none": "nwg7", "loop": "nwg5"},
			pathServer: map[string]string{"priv": "10.0.0.6", "none": "", "loop": "198.51.100.5"},
			pathStatus: map[string]keenetic.InterfaceStatus{"loop": {Underlay: "Wireguard20", Via: "Wireguard20", Link: "up"}}},
		pinger:   routerPinger{}, // never a real ping
		cachedAt: time.Now()}
	for _, id := range []string{"priv", "none", "loop"} {
		if p := k.ProbePath(context.Background(), id); !p.Ran || p.OK {
			t.Errorf("%s: %+v, want measured unusable", id, p)
		}
	}
}

// #8: a tunnel whose previous controller has not exited yet gets no second one.
func TestUnderlayNoSecondControllerWhileStopping(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "p.json"))
	if err != nil {
		t.Fatal(err)
	}
	ca := model.Endpoint{ID: "ca", Name: "ca", Engine: model.EngineExternal, Protocol: model.ProtoAmneziaWG,
		Params: map[string]any{"interface": "nwg20", "ndm_name": "Wireguard20"}, Enabled: true}
	ru := ca
	ru.ID, ru.Params = "ru1", map[string]any{"interface": "nwg0", "ndm_name": "Wireguard0"}
	ca.Carrier = &model.Carrier{Paths: []string{"ru1"}}
	if err := st.UpsertEndpoint(ru); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertEndpoint(ca); err != nil {
		t.Fatal(err)
	}
	s := &Server{cfg: &config.Config{}, store: st}
	s.underlay.stopping = map[string]*underlayRun{"ca": {done: make(chan struct{}), cancel: func() {}}}
	s.underlayReconcile(context.Background())
	if len(s.underlay.runs) != 0 {
		t.Fatal("a second controller started while the first is still releasing")
	}
}

// The direct path goes into the health log as the reserved name the panel and the bot translate.
func TestRecordUnderlayDirectToken(t *testing.T) {
	mon := health.NewMonitor(nil, nil, nil, true)
	s := &Server{cfg: &config.Config{}, monitor: mon}
	s.recordUnderlayEvent("ca", "CA", underlay.Event{At: time.Now(), Kind: underlay.KindDirect, From: "ru1", To: underlay.Direct,
		FromName: "RU 1", ToName: "direct"})
	if e := mon.Events(1)[0]; e.To != "@direct" || e.From != "RU 1" {
		t.Fatalf("%+v", e)
	}
}

// A kill switch turned on after the host route was written with `auto` (also through a nested group)
// has the route rewritten without it; one that already agrees is left alone.
func TestKeeneticUnderlayAlignFollowsKillSwitch(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "p.json"))
	if err != nil {
		t.Fatal(err)
	}
	adopt := func(id, ndm string) model.Endpoint {
		return model.Endpoint{ID: id, Name: id, Engine: model.EngineExternal, Protocol: model.ProtoAmneziaWG, Owner: model.OwnerExternal,
			Params: map[string]any{"interface": "nwg" + strings.TrimPrefix(ndm, "Wireguard"), "ndm_name": ndm}, Enabled: true}
	}
	if err := st.UpsertEndpoint(adopt("ru1", "Wireguard0")); err != nil {
		t.Fatal(err)
	}
	ca := adopt("ca", "Wireguard20")
	ca.Carrier = &model.Carrier{Paths: []string{"ru1"}, Direct: true}
	if err := st.UpsertEndpoint(ca); err != nil {
		t.Fatal(err)
	}
	route := "ip route 203.0.113.10 Wireguard0 auto"
	running := func() string {
		return "interface Wireguard20\n    ip address 10.0.1.2 255.255.255.255\n" +
			"    wireguard peer AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n        endpoint 203.0.113.10:8443\n" +
			"        allow-ips 0.0.0.0 0.0.0.0\n!\n" + route + "\n"
	}
	s := &Server{cfg: &config.Config{}, store: st,
		keeneticConfigReader: func(context.Context) (string, error) { return running(), nil }}
	var sent [][]string
	k := &keeneticUnderlay{s: s, tunnel: "ca",
		showInterface: func(context.Context, string) (string, error) { return "", nil },
		sendCmds:      func(_ context.Context, cmds []string) error { sent = append(sent, cmds); return nil }}
	ctx := context.Background()
	if err := k.Align(ctx, "ru1"); err != nil || len(sent) != 0 {
		t.Fatalf("no kill switch, auto route: err %v sent %v", err, sent)
	}
	if err := st.UpsertGroup(model.Group{ID: "inner", Name: "inner", Members: []string{"ca"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertGroup(model.Group{ID: "outer", Name: "outer", KillSwitch: true, Members: []string{"inner"}}); err != nil {
		t.Fatal(err)
	}
	if err := k.Align(ctx, "ru1"); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 1 || len(sent[0]) != 1 || !strings.Contains(sent[0][0], "Wireguard0") || strings.Contains(sent[0][0], "auto") {
		t.Fatalf("kill switch on: want the route rewritten without auto, sent %v", sent)
	}
	// The router kept `auto`: the next pass takes the old route out first.
	if err := k.Align(ctx, "ru1"); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 3 || !strings.HasPrefix(sent[1][0], "no ") || strings.HasPrefix(sent[2][0], "no ") {
		t.Fatalf("second pass: want removal then the route, sent %v", sent)
	}
	route = "ip route 203.0.113.10 Wireguard0"
	if err := k.Align(ctx, "ru1"); err != nil || len(sent) != 3 {
		t.Fatalf("agreeing route: err %v sent %v", err, sent)
	}
}

// NDM keeps one host route per destination: the add through the new carrier replaces the old route and
// the removal that follows is refused. With the old route provably gone the move goes on to `connect
// via`; with it still in the config the refusal stands.
func TestKeeneticUnderlayCarryToleratesReplacedRoute(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "p.json"))
	if err != nil {
		t.Fatal(err)
	}
	adopt := func(id, ndm string) model.Endpoint {
		return model.Endpoint{ID: id, Name: id, Engine: model.EngineExternal, Protocol: model.ProtoAmneziaWG, Owner: model.OwnerExternal,
			Params: map[string]any{"interface": "nwg" + strings.TrimPrefix(ndm, "Wireguard"), "ndm_name": ndm}, Enabled: true}
	}
	for _, e := range []model.Endpoint{adopt("cz", "Wireguard1"), adopt("nl", "Wireguard5")} {
		if err := st.UpsertEndpoint(e); err != nil {
			t.Fatal(err)
		}
	}
	ca := adopt("ca", "Wireguard20")
	ca.Carrier = &model.Carrier{Paths: []string{"cz", "nl"}, Direct: true}
	if err := st.UpsertEndpoint(ca); err != nil {
		t.Fatal(err)
	}
	routes := []string{"ip route 203.0.113.10 Wireguard5 auto"}
	running := func() string {
		return "interface Wireguard20\n    ip address 10.0.1.2 255.255.255.255\n" +
			"    wireguard peer AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n        endpoint 203.0.113.10:8443\n" +
			"        allow-ips 0.0.0.0 0.0.0.0\n!\n" + strings.Join(routes, "\n") + "\n"
	}
	s := &Server{cfg: &config.Config{}, store: st,
		keeneticConfigReader: func(context.Context) (string, error) { return running(), nil }}
	replace := true
	var sent []string
	k := &keeneticUnderlay{s: s, tunnel: "ca",
		showInterface: func(context.Context, string) (string, error) { return "", nil },
		sendCmds: func(_ context.Context, cmds []string) error {
			c := cmds[0]
			sent = append(sent, c)
			switch {
			case strings.HasPrefix(c, "ip route "):
				add := "ip route 203.0.113.10 Wireguard1 auto"
				if replace {
					routes = []string{add}
				} else {
					routes = append(routes, add)
				}
			case strings.HasPrefix(c, "no ip route "):
				return errors.New("refused")
			}
			return nil
		}}
	ctx := context.Background()
	if err := k.Carry(ctx, "cz"); err != nil {
		t.Fatalf("replaced route: %v (sent %v)", err, sent)
	}
	if len(sent) != 3 || !strings.Contains(sent[2], "connect via Wireguard1") {
		t.Fatalf("want the route, its old one's removal and connect via, sent %v", sent)
	}
	// The old route is still there: the refusal is real.
	routes, replace, sent = []string{"ip route 203.0.113.10 Wireguard5 auto"}, false, nil
	k.cached = nil
	if err := k.Carry(ctx, "cz"); err == nil || len(sent) != 2 {
		t.Fatalf("kept route: err %v sent %v", err, sent)
	}
}
