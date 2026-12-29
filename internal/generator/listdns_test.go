package generator

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"wayhop/internal/model"
)

// listDNSGenProfile has one ticked list of each kind of source and one that is not ticked.
func listDNSGenProfile() *model.Profile {
	return &model.Profile{
		Endpoints: []model.Endpoint{
			{ID: "nl", Engine: model.EngineExternal, Params: map[string]any{"interface": "awg0"}, Enabled: true},
			{ID: "de", Engine: model.EngineExternal, Params: map[string]any{"interface": "awg1"}, Enabled: true},
		},
		Groups: []model.Group{{ID: "grp", Type: model.GroupURLTest, Members: []string{"nl", "de"}}},
		RoutingLists: []model.RoutingList{
			{ID: "video", Manual: []string{"video.example", "198.51.100.0/24"}, Outbound: "grp", Enabled: true, OwnDNS: true},
			{ID: "set", Source: "https://example.com/set.srs", DownloadVia: "de", Outbound: "nl", Enabled: true, OwnDNS: true},
			{ID: "feed", DomainSource: "https://example.com/names.txt", DomainCache: []string{"feed.example"}, Outbound: "nl", Enabled: true, OwnDNS: true},
			{ID: "other", Manual: []string{"other.example"}, Outbound: "nl", Enabled: true},
		},
		DNS: &model.DNSSettings{
			Enabled: true, ServeClients: true, Strategy: "ipv4_only", Final: "doh",
			Servers: []model.DNSServer{{Tag: "doh", Type: "https", Server: "192.0.2.53", Enabled: true}},
		},
	}
}

func byTag(list any) map[string]map[string]any {
	out := map[string]map[string]any{}
	items, _ := list.([]map[string]any)
	for _, m := range items {
		tag, _ := m["tag"].(string)
		out[tag] = m
	}
	return out
}

// listDNSModes are the shapes the generator is asked for: the core routes the lists by itself, together with
// the kernel, or leaves them to the kernel altogether.
var listDNSModes = map[string]Options{
	"mixed":  {MixedPort: 1080, DNSPort: 5354, ClashAddr: "127.0.0.1:9090"},
	"tun":    {MixedPort: 1080, DNSPort: 5354, ClashAddr: "127.0.0.1:9090", TunEnabled: true},
	"hybrid": {MixedPort: 1080, DNSPort: 5354, ClashAddr: "127.0.0.1:9090", TunEnabled: true, Hybrid: true},
	"fast": {MixedPort: 1080, DNSPort: 5354, ClashAddr: "127.0.0.1:9090", Hybrid: true, FastDNS: true,
		KernelLists: map[string]bool{"video": true, "set": true, "feed": true, "other": true}},
}

func TestListDNSInEachMode(t *testing.T) {
	for mode, opts := range listDNSModes {
		p := listDNSGenProfile()
		res, err := Generate(p, opts)
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		dns := res.Config["dns"].(map[string]any)
		servers, outbounds := byTag(dns["servers"]), byTag(res.Config["outbounds"])
		sets := byTag(res.Config["route"].(map[string]any)["rule_set"])
		via := map[string]string{"video": "grp", "set": "nl", "feed": "nl"}
		if mode == "fast" {
			via = map[string]string{"video": "list-dns:video", "set": "list-dns:set", "feed": "list-dns:feed"}
		}
		rules, _ := dns["rules"].([]map[string]any)
		var order []string
		for _, r := range rules {
			server, _ := r["server"].(string)
			order = append(order, server)
			for _, tag := range strs(r["rule_set"]) {
				if sets[tag] == nil {
					t.Errorf("%s: rule for %s names the missing set %s", mode, server, tag)
				}
			}
			if hasRemote := slices.Contains(strs(r["rule_set"]), "rs-set"); hasRemote != (server == "list-dns:set") || hasRemote != (r["rule_set_ip_cidr_match_source"] == true) {
				t.Errorf("%s: rule %v", mode, r)
			}
			for _, tag := range strs(r["rule_set"]) {
				if s := fmt.Sprint(sets[tag]["rules"]); strings.Contains(s, "ip_cidr") {
					t.Errorf("%s: the lookups of %s read addresses: %s", mode, server, s)
				}
			}
		}
		if !reflect.DeepEqual(order, []string{"list-dns:video", "list-dns:set", "list-dns:feed"}) {
			t.Errorf("%s: rules go to %v", mode, order)
		}
		for list, detour := range via {
			s := servers["list-dns:"+list]
			if s == nil || s["server"] != "192.0.2.53" || s["detour"] != detour || outbounds[detour] == nil {
				t.Errorf("%s: %s is asked by %v (exit present: %v)", mode, list, s, outbounds[detour] != nil)
			}
		}
		if mode == "fast" {
			for list, want := range map[string][]string{"video": {"nl", "de", "direct"}, "set": {"nl", "direct"}} {
				if o := outbounds["list-dns:"+list]; o["type"] != "selector" || !reflect.DeepEqual(strs(o["outbounds"]), want) {
					t.Errorf("fast: the exits of %s = %v, want %v", list, o, want)
				}
			}
			if s := sets["rs-set"]; s["download_detour"] != "de" || outbounds["de"] == nil {
				t.Errorf("fast: the set is downloaded by %v", s)
			}
		}
		if dns["final"] != "doh" || servers["doh"]["detour"] != nil {
			t.Errorf("%s: the default resolver changed: %v", mode, servers["doh"])
		}
		if got := DNSRemoteLists(p.WithListDNS(), opts); len(got) != 0 {
			t.Errorf("%s: reported as taking every name: %s", mode, got[0].ID)
		}
	}
}

// Behind a kill switch the provider is not among the exits, in the core's own group or in the selector.
func TestListDNSKillSwitchHasNoDirect(t *testing.T) {
	for mode, opts := range listDNSModes {
		for name, change := range map[string]func(*model.Profile){
			"list": func(p *model.Profile) {
				rl := &p.RoutingLists[0]
				rl.Outbound, rl.Candidates = "nl", []string{"nl", "de"}
				rl.Fastest = &model.FastestPolicy{Enabled: true, OnAllDown: model.OnAllDownBlock}
			},
			"group": func(p *model.Profile) {
				p.Groups[0].KillSwitch, p.Groups[0].Members = true, []string{"nl", "de", "direct"}
			},
		} {
			p := listDNSGenProfile()
			change(p)
			res, err := Generate(p, opts)
			if err != nil {
				t.Fatalf("%s/%s: %v", mode, name, err)
			}
			outbounds := byTag(res.Config["outbounds"])
			detour, _ := byTag(res.Config["dns"].(map[string]any)["servers"])["list-dns:video"]["detour"].(string)
			exits := strs(outbounds[detour]["outbounds"])
			if len(exits) == 0 {
				exits = []string{detour}
			}
			if outbounds[detour] == nil || slices.Contains(exits, "direct") || mode == "fast" && len(exits) != 2 {
				t.Errorf("%s/%s: asked through %s = %v", mode, name, detour, exits)
			}
		}
	}
}

// A list whose tick means nothing, and a profile without one, render byte for byte as they did without the field.
func TestListDNSAbsentRendersIdentically(t *testing.T) {
	render := func(p *model.Profile, o Options) string {
		res, err := Generate(p, o)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(res)
		return string(b)
	}
	for mode, opts := range listDNSModes {
		plain, idle := listDNSGenProfile(), listDNSGenProfile()
		for i := range plain.RoutingLists {
			plain.RoutingLists[i].OwnDNS = false
		}
		for i := range idle.RoutingLists {
			idle.RoutingLists[i].OwnDNS = true
		}
		plain.DNS.ServeClients, idle.DNS.ServeClients = false, false
		want := render(plain, opts)
		if strings.Contains(want, model.ListDNSPrefix) {
			t.Fatalf("%s: derived without a tick", mode)
		}
		if render(idle, opts) != want {
			t.Errorf("%s: an idle tick changed the config", mode)
		}
		opts.KernelLists = nil
		if render(plain, opts) != want {
			t.Errorf("%s: naming the kernel's lists changed a config without a tick", mode)
		}
	}
}

// A list may hold the very name its tunnel is dialled by: asked through that tunnel it would never come up. The
// router's resolver, which looks such names up for the kernel's tunnels, gets them from a direct server.
func TestListDNSNeverAsksForTheTunnelThroughItself(t *testing.T) {
	for _, detour := range []string{"", "px"} {
		p := listDNSGenProfile()
		p.Endpoints = append(p.Endpoints, model.Endpoint{ID: "px", Engine: model.EngineSingBox, Protocol: model.ProtoTrojan,
			Server: "gw.video.example", Port: 443, Params: map[string]any{"password": "dummy"}, Enabled: true})
		p.RoutingLists[0].Outbound = "px"
		p.DNS.Servers[0].Detour = detour
		res, err := Generate(p, listDNSModes["mixed"])
		if err != nil {
			t.Fatal(err)
		}
		dns := res.Config["dns"].(map[string]any)
		first := dns["rules"].([]map[string]any)[0]
		server, _ := first["server"].(string)
		if !slices.Contains(strs(first["domain"]), "gw.video.example") || byTag(dns["servers"])[server] == nil || byTag(dns["servers"])[server]["detour"] != nil {
			t.Errorf("default through %q: the first rule is %v", detour, first)
		}
		r := res.Config["route"].(map[string]any)["default_domain_resolver"].(map[string]any)["server"].(string)
		if byTag(dns["servers"])[r]["detour"] != nil {
			t.Errorf("default through %q: the core looks its servers up through a tunnel (%s)", detour, r)
		}
		singboxCheckDNS(t, res.Config)
	}
}

// An access policy of KeeneticOS is an exit like any other: its outbound carries the lookups too.
func TestListDNSThroughAnAccessPolicy(t *testing.T) {
	p := listDNSGenProfile()
	p.RoutingLists[0].Outbound = "ndm-policy:Policy0"
	opts := listDNSModes["mixed"]
	opts.NDMPolicies = map[string]uint32{"Policy0": 0x0ffffaaa}
	res, err := Generate(p, opts)
	if err != nil {
		t.Fatal(err)
	}
	s := byTag(res.Config["dns"].(map[string]any)["servers"])["list-dns:video"]
	if d, _ := s["detour"].(string); d == "" || byTag(res.Config["outbounds"])[d]["routing_mark"] == nil {
		t.Errorf("asked by %v", s)
	}
	singboxCheckDNS(t, res.Config)
}

func TestListDNSSingBoxCheck(t *testing.T) {
	for _, mode := range []string{"mixed", "fast"} {
		res, err := Generate(listDNSGenProfile(), listDNSModes[mode])
		if err != nil {
			t.Fatal(err)
		}
		singboxCheckDNS(t, res.Config)
	}
}

func TestListDNSTunSingBoxCheck(t *testing.T) {
	for _, mode := range []string{"tun", "hybrid"} {
		res, err := Generate(listDNSGenProfile(), listDNSModes[mode])
		if err != nil {
			t.Fatal(err)
		}
		singboxCheckDNS(t, res.Config)
	}
}

// fakeDNS answers every A question with addr and keeps the names it was asked for.
func fakeDNS(t *testing.T, addr [4]byte) (port int, asked *sync.Map) {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	asked = &sync.Map{}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			end, name := 12, ""
			for end < n && buf[end] != 0 {
				name += string(buf[end+1:min(n, end+1+int(buf[end]))]) + "."
				end += int(buf[end]) + 1
			}
			asked.Store(name, true)
			if end += 5; end > n {
				continue
			}
			msg := append([]byte{buf[0], buf[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}, buf[12:end]...)
			msg = append(append(msg, 0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4), addr[:]...)
			_, _ = c.WriteTo(msg, from)
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).Port, asked
}

// dnsAnswer is the address the resolver at addr gives for name, "" for none.
func dnsAnswer(addr, name string) (string, error) {
	msg := []byte{0x47, 0x22, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		msg = append(append(msg, byte(len(label))), label...)
	}
	msg = append(msg, 0, 0, 1, 0, 1)
	c, err := net.Dial("udp", addr)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(msg); err != nil {
		return "", err
	}
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		return "", err
	}
	if n < 16 || binary.BigEndian.Uint16(buf[6:8]) == 0 {
		return "", nil
	}
	return net.IP(buf[n-4 : n]).String(), nil
}

// TestListDNSSingBoxRuntime runs the real core with a downloaded list that has a rule of addresses alone: the
// list's names are asked at its own resolver and every other name at the default one, and with the exit's
// interface gone its names are asked nowhere while the others still resolve.
func TestListDNSSingBoxRuntime(t *testing.T) {
	bin := os.Getenv("WR_SINGBOX")
	if bin == "" {
		t.Skip("WR_SINGBOX not set")
	}
	ver := singboxVersionOf(t, bin)
	names, addrs := `{"domain_suffix":["set.example"]}`, `{"ip_cidr":["198.51.100.0/24"]}`
	shapes := map[string]string{"/after.json": names + "," + addrs, "/before.json": addrs + "," + names, "/names.json": names,
		"/one.json": `{"domain_suffix":["set.example"],"ip_cidr":["198.51.100.0/24"]}`}
	// 1.12 stops at the set's first rule, and one of addresses alone fits every question there: the daemon
	// gives it the names of such a set (NamesNeeded), and every later version goes without.
	held := map[string][]string{"set": {"set.example"}}
	heldNamesOf := map[string]map[string][]string{"before": held, "after": held}
	set := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"version":1,"rules":[` + shapes[r.URL.Path] + "]}"))
	}))
	defer set.Close()
	def, _ := fakeDNS(t, [4]byte{192, 0, 2, 1})
	own, ownAsked := fakeDNS(t, [4]byte{192, 0, 2, 2})
	for _, c := range []struct {
		shape, want string
		fast        bool
	}{
		{"names", "192.0.2.2", false}, {"after", "192.0.2.2", false}, {"before", "192.0.2.2", false}, {"one", "192.0.2.2", false},
		{"after", "192.0.2.2", true}, {"after", "", false}, {"after", "", true},
	} {
		p := listDNSGenProfile()
		p.Endpoints[0].Params["interface"] = "lo"
		p.RoutingLists = []model.RoutingList{
			{ID: "set", Source: set.URL + "/" + c.shape + ".json", Outbound: "nl", Enabled: true, OwnDNS: true},
			{ID: "man", Manual: []string{"man.example"}, Outbound: "nl", Enabled: true, OwnDNS: true},
		}
		for i := range p.RoutingLists {
			if c.want != "" {
				break // no kill switch: the provider's link is among the exits
			}
			p.RoutingLists[i].Fastest = &model.FastestPolicy{Enabled: true, OnAllDown: model.OnAllDownBlock}
		}
		ports := [3]int{}
		for i := range ports {
			// Below the range outgoing connections take theirs from: one of those had the port by the time
			// the core asked for it.
			for ports[i] == 0 {
				p := 10000 + rand.IntN(20000)
				if l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p)); err == nil {
					_ = l.Close()
					ports[i] = p
				}
			}
		}
		dir := t.TempDir()
		res, err := Generate(p, Options{MixedPort: ports[0], DNSPort: ports[1], CoreVersion: ver, CacheFile: filepath.Join(dir, "cache.db"),
			ClashAddr: fmt.Sprintf("127.0.0.1:%d", ports[2]), Hybrid: c.fast, FastDNS: c.fast, KernelLists: map[string]bool{"set": true, "man": true},
			ListNames: heldNamesOf[c.shape]})
		if err != nil {
			t.Fatal(err)
		}
		for tag, s := range byTag(res.Config["dns"].(map[string]any)["servers"]) {
			s["type"], s["server"], s["server_port"] = "udp", "127.0.0.1", def
			delete(s, "tls")
			if strings.HasPrefix(tag, model.ListDNSPrefix) {
				s["server_port"] = own
			}
		}
		if c.want == "" { // a tunnel that is down (the core does not hold loopback to an interface)
			nl := byTag(res.Config["outbounds"])["nl"]
			clear(nl)
			nl["type"], nl["tag"], nl["server"], nl["server_port"] = "socks", "nl", "127.0.0.1", ports[2]+1
		}
		b, _ := json.Marshal(res.Config)
		file := filepath.Join(dir, "run.json")
		if err := os.WriteFile(file, b, 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		var log bytes.Buffer
		cmd := exec.CommandContext(ctx, bin, "run", "-c", file)
		cmd.Stdout, cmd.Stderr = &log, &log
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		addr := fmt.Sprintf("127.0.0.1:%d", ports[1])
		for i := 0; i < 200; i++ { // it answers once the set is in
			if got, err := dnsAnswer(addr, "up.example"); err == nil && got != "" {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		for name, want := range map[string]string{"a.set.example": c.want, "man.example": c.want, "else.example": "192.0.2.1"} {
			if got, err := dnsAnswer(addr, name); got != want || want != "" && err != nil {
				t.Errorf("%s, set %s, fast %v: %s = %q (%v), want %q", strings.SplitN(ver, "\n", 2)[0], c.shape, c.fast, name, got, err, want)
			}
		}
		cancel()
		_ = cmd.Wait()
		if _, seen := ownAsked.Load("else.example."); seen {
			t.Errorf("%s, set %s: a name of no list was asked through the list's exit", ver[:min(len(ver), 24)], c.shape)
		}
		ownAsked.Clear()
		if t.Failed() {
			t.Log(log.String())
		}
	}
}

// The names of a list go to sing-box 1.12 in a set of their own, and to no later version.
func TestListNamesAreForOldCoresAlone(t *testing.T) {
	p := listDNSGenProfile()
	p.RoutingLists = []model.RoutingList{{ID: "set", Source: "https://lists.example/a.srs", Outbound: "nl", Enabled: true, OwnDNS: true}}
	tag := HeldNamesTag(&p.RoutingLists[0])
	for ver, want := range map[string]string{"1.12.17": tag, "1.13.21": "rs-set", "1.14.3": "rs-set", "1.15.0-alpha.12": "rs-set", "": "rs-set"} {
		for names, want := range map[string]string{"set.example": want, "": "rs-set"} {
			o := Options{MixedPort: 1080, DNSPort: 5353, CoreVersion: ver, ListNames: map[string][]string{"set": strings.Fields(names)}}
			res, err := Generate(p, o)
			if err != nil {
				t.Fatal(err)
			}
			dns, _ := json.Marshal(res.Config["dns"].(map[string]any)["rules"])
			sets, _ := json.Marshal(res.Config["route"].(map[string]any)["rule_set"])
			if !strings.Contains(string(dns), `"rule_set":["`+want+`"]`) {
				t.Errorf("%s, names %q: rules %s, want %s", ver, names, dns, want)
			}
			if got := strings.Contains(string(sets), `"domain_suffix":["set.example"]`); got != (want == tag) {
				t.Errorf("%s, names %q: sets %s", ver, names, sets)
			}
			if want == tag && strings.Contains(string(dns), listDNSNoName) {
				t.Errorf("%s: a set of names alone needs no more: %s", ver, dns)
			}
		}
	}
}
