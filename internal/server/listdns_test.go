package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"wayhop/internal/clash"
	"wayhop/internal/config"
	"wayhop/internal/generator"
	"wayhop/internal/keenetic"
	"wayhop/internal/model"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// ownDNSProfile is failoverProfile with a list of names through the group that looks them up there.
func ownDNSProfile() model.Profile {
	p := failoverProfile()
	p.RoutingLists = append(p.RoutingLists, model.RoutingList{ID: "vid", Name: "Video", Outbound: "grp", Enabled: true, OwnDNS: true, Manual: []string{"video.example"}})
	p.DNS = &model.DNSSettings{Enabled: true, ServeClients: true, Final: "doh",
		Servers: []model.DNSServer{{Tag: "doh", Type: "https", Server: "192.0.2.53", Enabled: true}}}
	return p
}

func TestListDNSOnSave(t *testing.T) {
	s, _ := sharehandlers_server(t)
	s.cfg.Demo = true // a synthetic router with a core
	p := ownDNSProfile()
	p.RoutingLists = nil
	if err := s.store.Replace(p); err != nil {
		t.Fatal(err)
	}
	post := func(more string) (int, string) {
		w := httptest.NewRecorder()
		s.handleUpsertRoutingList(w, httptest.NewRequest(http.MethodPost, "/api/routing", strings.NewReader(`{"id":"l","name":"L","enabled":true,`+more+`}`)))
		return w.Code, w.Body.String()
	}
	stored := func() bool { q := s.store.Profile(); rl := q.RoutingListByID("l"); return rl != nil && rl.OwnDNS }
	const names = `"manual":["video.example"],"outbound":"grp"`
	if code, body := post(names + `,"own_dns":true`); code != http.StatusOK || !stored() {
		t.Fatalf("a list that can have it = %d %s", code, body)
	}
	if code, body := post(names + `,"own_dns":true,"tls_fragment":"record"`); code != http.StatusOK {
		t.Errorf("a list that has the tick must stay editable: %d %s", code, body)
	}
	// A client that does not know the field sends the whole list without it, as with FakeIP.
	if code, _ := post(names); code != http.StatusOK || stored() {
		t.Errorf("a save without the field = %d, tick kept %v", code, stored())
	}
	if code, body := post(`"manual":["video.example"],"outbound":"direct","own_dns":true`); code != http.StatusOK {
		t.Errorf("direct: %d %s", code, body)
	}
	_, _ = post(names)
	refused := func(name, more, why string) {
		t.Helper()
		code, body := post(more + `,"own_dns":true`)
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal([]byte(body), &e)
		if code != http.StatusBadRequest || listDNSRefusals[why] == "" || e.Error != listDNSRefusals[why] || stored() {
			t.Errorf("%s = %d %s, want the %s refusal", name, code, body, why)
		}
	}
	refused("some devices", names+`,"scope_mode":"only"`, model.ListDNSScoped)
	refused("addresses", `"manual":["198.51.100.0/24"],"outbound":"grp"`, model.ListDNSNoNames)
	refused("text list", `"source":"https://example.com/a.lst","outbound":"grp"`, model.ListDNSTextSource)
	set := func(change func(*model.DNSSettings)) {
		q := ownDNSProfile()
		q.RoutingLists = nil
		change(q.DNS)
		if err := s.store.Replace(q); err != nil {
			t.Fatal(err)
		}
	}
	set(func(d *model.DNSSettings) { d.ServeClients = false })
	refused("not answering clients", names, model.ListDNSNotServing)
	set(func(d *model.DNSSettings) { d.Enabled = false })
	refused("DNS off", names, model.ListDNSOff)
	set(func(d *model.DNSSettings) { d.Servers[0].Server = "10.77.0.1" })
	refused("a resolver at home", names, model.ListDNSNoResolver)
	set(func(*model.DNSSettings) {})
	s.caps.set = platform.CapabilitySet{ProbedAt: time.Now()}
	refused("no core", names, listDNSNoCore)
}

func TestGetDNSShowsListLookups(t *testing.T) {
	s, _ := sharehandlers_server(t)
	s.cfg.Demo = true
	p := ownDNSProfile()
	addrs := p.RoutingLists[2]
	addrs.ID, addrs.Name, addrs.Manual = "nets", "Nets", []string{"198.51.100.0/24"}
	p.RoutingLists = append(p.RoutingLists, addrs)
	if err := s.store.Replace(p); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.handleGetDNS(w, httptest.NewRequest(http.MethodGet, "/api/dns", nil))
	var got struct {
		DNS   model.DNSSettings `json:"dns"`
		Lists []dnsListView     `json:"lists"`
		Exits map[string]string `json:"list_exits"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	want := []dnsListView{{ID: "vid", Name: "Video", Exit: "grp", Server: "doh"}, {ID: "nets", Name: "Nets", Exit: "grp", Problem: listDNSRefusals[model.ListDNSNoNames]}}
	if !reflect.DeepEqual(got.Lists, want) {
		t.Errorf("lists = %+v, want %+v", got.Lists, want)
	}
	if why, ok := got.Exits["grp"]; !ok || why != "" {
		t.Errorf("exits = %v", got.Exits)
	}
	// What the page edits and sends back is the user's own: nothing derived reaches the store.
	if len(got.DNS.Servers) != 1 || len(got.DNS.Rules) != 0 {
		t.Errorf("the page was given derived settings: %+v", got.DNS)
	}
	// The same words wait on the panel: a sentence without its row would be shown in English to everybody.
	rows, err := os.ReadFile("../../web/dist/page-errors.js")
	if err != nil {
		t.Fatal(err)
	}
	for why, text := range listDNSRefusals {
		if strings.Count(string(rows), strconv.Quote(text)) != 2 {
			t.Errorf("page-errors.js has no row for %s: %s", why, text)
		}
	}
}

func TestListDNSReview(t *testing.T) {
	p := ownDNSProfile()
	if got := foundItems(t, listDNSFindings(&p), "dns.list_own.idle"); got != "" {
		t.Errorf("a list that works: %q", got)
	}
	p.DNS.ServeClients = false
	if got := foundItems(t, listDNSFindings(&p), "dns.list_own.idle"); got != "Video" {
		t.Errorf("not answering clients: %q", got)
	}
	p.RoutingLists[2].Outbound = "direct"
	if got := foundItems(t, listDNSFindings(&p), "dns.list_own.idle"); got != "" {
		t.Errorf("a direct list has no exit of its own: %q", got)
	}
}

// Only the core asks for some names elsewhere, so a tick brings it in on a plane that ran without one.
func TestListDNSNeedsTheCore(t *testing.T) {
	p := ownDNSProfile()
	planes := keenetic.RoutePlanes{NativeResolver: true}
	if got := keenetic.DNSPlaneCoreReasons(&p, planes); len(got) != 1 {
		t.Errorf("ticked: %v", got)
	}
	p.RoutingLists[2].OwnDNS = false
	if got := keenetic.DNSPlaneCoreReasons(&p, planes); len(got) != 0 {
		t.Errorf("without the tick: %v", got)
	}
}

func ownDNSPlan(t *testing.T, s *Server, p *model.Profile, names bool) *pbr.Plan {
	t.Helper()
	opts := s.pbrCompileOptions(*s.cfg)
	opts.FastDNS = names
	plan, _, err := pbr.Compile(p, opts)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func TestListDNSFollowsTheKernel(t *testing.T) {
	p := ownDNSProfile()
	tables := &fakeTables{up: map[string]bool{"nwg3": true, "nwg5": true, "awg0": true}}
	s, _ := appliedFailoverServer(t, p, p, tables)
	if got := kernelNamedLists(&p, ownDNSPlan(t, s, &p, false)); got != nil {
		t.Errorf("a plan without names routes %v", got)
	}
	plan := ownDNSPlan(t, s, &p, true)
	grp := egressTable(t, plan, "grp")
	if got := kernelLists(&p, plan); !reflect.DeepEqual(got, map[string]bool{"vid": true}) {
		t.Fatalf("kernel lists = %v", got)
	}
	// The selector the generator makes for it is the one moved here.
	res, err := generator.Generate(&p, generator.Options{MixedPort: 1080, DNSPort: 5354, Hybrid: true, FastDNS: true, KernelLists: kernelLists(&p, plan)})
	if err != nil {
		t.Fatal(err)
	}
	const tag = "list-dns:vid"
	var members []string
	for _, o := range res.Config["outbounds"].([]map[string]any) {
		if o["tag"] == tag {
			members, _ = o["outbounds"].([]string)
		}
	}
	if !slices.Equal(members, []string{"m1", "m2", "direct"}) {
		t.Fatalf("exits = %v", members)
	}
	core := &fakeCoreProxies{proxies: map[string]clash.Proxy{tag: {Name: tag, Type: "Selector", Now: "m1", All: members}}}
	s.coreOrderSel = core
	step := func(name string, live map[int]string, want string) {
		t.Helper()
		core.selects = nil
		s.followListExits(context.Background(), plan, &p, live)
		if got := strings.Join(core.selects, " "); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	step("in place", map[int]string{grp: "nwg3"}, "")
	step("moved", map[int]string{grp: "nwg5"}, tag+"=m2")
	step("a device of nobody's", map[int]string{grp: "eth9"}, "")
	step("no tunnel", map[int]string{}, tag+"=direct")
	// Behind a kill switch "direct" is no member: the lookups stay on a dead tunnel and get no answer.
	core.proxies[tag] = clash.Proxy{Name: tag, Type: "Selector", Now: "m2", All: []string{"m1", "m2"}}
	step("no tunnel, kill switch", map[int]string{}, "")

	// And the pass that moves the table takes the lookups along.
	s.applyState.rec.Committed.Materialization.Kernel.Plan = plan
	tables.show = map[bool]string{false: "default dev nwg3 scope link table " + itoa(grp) + "\n"}
	core.selects, core.proxies[tag] = nil, clash.Proxy{Name: tag, Type: "Selector", Now: "m1", All: members}
	s.monitor = healthWith(t, []string{"m2"}, "m1")
	s.listFailoverTick(context.Background())
	s.listFailoverTick(context.Background())
	if got := core.proxies[tag].Now; got != "m2" || len(tables.writes) == 0 {
		t.Errorf("the table moved (%v), the lookups are on %s (%v)", tables.writes, got, core.selects)
	}
}

// Without the core the names a kill switch kept in the tunnel do not go to the router's resolver.
func TestListDNSCoreFreeRefusesHeldNames(t *testing.T) {
	refused := func(change func(*model.Profile)) string {
		t.Helper()
		src := ownDNSProfile()
		change(&src)
		form, _, _, err := coreFreeProfile(src, *config.Default(), nil, false)
		if err != nil {
			t.Fatal(err)
		}
		if form.WithListDNS().DNS.ListDNS() != nil {
			t.Error("the form without the core derives lookups")
		}
		got, err := coreFreeRefusals(*src.WithListDNS(), form, nil)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(got.Names, " ")
	}
	if got := refused(func(*model.Profile) {}); got != "" {
		t.Errorf("without a kill switch: %q", got)
	}
	if got := refused(func(p *model.Profile) { p.Groups[0].KillSwitch = true }); got != "video.example" {
		t.Errorf("group with a kill switch: %q", got)
	}
	if got := refused(func(p *model.Profile) {
		p.RoutingLists[2].Fastest = &model.FastestPolicy{Enabled: true, OnAllDown: model.OnAllDownBlock}
	}); got != "video.example" {
		t.Errorf("a list that blocks: %q", got)
	}
}

// A list the core routes is not taken for the kernel's because another list's id begins with its own.
func TestKernelListsTellsSimilarIDsApart(t *testing.T) {
	p := &model.Profile{
		Endpoints: []model.Endpoint{{ID: "nl", Engine: model.EngineExternal, Params: map[string]any{"interface": "awg0"}, Enabled: true}},
		DNS: &model.DNSSettings{Enabled: true, ServeClients: true, Servers: []model.DNSServer{
			{Tag: "doh", Type: "https", Server: "192.0.2.53", Enabled: true}}},
	}
	for _, id := range []string{"tv", "tv_kids", "tv_2", "a.b", "a-b"} {
		p.RoutingLists = append(p.RoutingLists, model.RoutingList{ID: id, Manual: []string{"video.example"}, Outbound: "nl", Enabled: true, OwnDNS: true})
	}
	zone := func(name string) pbr.Zone {
		return pbr.Zone{Name: name, EgressTag: "nl", Domains: []string{"video.example"}}
	}
	plan := &pbr.Plan{Egresses: []pbr.Egress{{Tag: "nl", Kind: pbr.EgressInterface}},
		Zones: []pbr.Zone{zone(pbr.ListZoneName("tv_kids")), zone(pbr.ListZoneName("tv_2")), zone(pbr.ListZoneName("a.b")), zone(pbr.ListZoneName("a-b") + "_2")}}
	got := kernelLists(p, plan)
	if got["tv"] || !got["tv_kids"] || !got["tv_2"] || !got["a.b"] || !got["a-b"] {
		t.Errorf("taken for the kernel's: %v", got)
	}
}
