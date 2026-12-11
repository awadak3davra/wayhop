package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"wayhop/internal/binstore"
	"wayhop/internal/ctflush"
	"wayhop/internal/model"
	"wayhop/internal/pbr"
)

// fastestGroupProfile is the owner's router: a urltest group, Czech first in the configured order,
// Netherlands the fastest by a few ms.
func fastestGroupProfile(groupType model.GroupType) model.Profile {
	return model.Profile{
		Endpoints: []model.Endpoint{nativeEndpoint("cz", "nwg1"), nativeEndpoint("se", "nwg2"),
			nativeEndpoint("nl", "nwg3"), nativeEndpoint("awg", "awg0")},
		Groups: []model.Group{{ID: "awg31", Name: "AWG31", Type: groupType, Members: []string{"cz", "se", "nl", "awg"}}},
		RoutingLists: []model.RoutingList{
			{ID: "tg", Name: "Telegram", Outbound: "awg31", Enabled: true, Manual: []string{"149.154.160.0/20"}},
		},
	}
}

func tableHolding(iface string, table int) map[bool]string {
	return map[bool]string{false: "default dev " + iface + " table " + itoa(table) + " scope link \n" +
		"default via 192.168.50.1 dev eth3 \n"}
}

func allUp() map[string]bool {
	return map[string]bool{"nwg1": true, "nwg2": true, "nwg3": true, "awg0": true}
}

func stickyServer(t *testing.T, mem string, groupType model.GroupType) (*Server, *fakeTables, *pbr.Plan, int) {
	t.Helper()
	profile := fastestGroupProfile(groupType)
	tables := &fakeTables{up: allUp()}
	s, plan := appliedFailoverServer(t, profile, profile, tables)
	keeneticPlane(s)
	s.electedMemPath = mem
	return s, tables, plan, egressTable(t, plan, "awg31")
}

func probesCZNL(cz, nl int) map[string]int {
	return map[string]int{"nwg1": cz, "nwg2": 120, "nwg3": nl, "awg0": 150}
}

// An Apply after the elector moved the table from the pin (Czech) to Netherlands seeds Netherlands,
// re-seeds nothing, cuts no flows; a restart then adopts Netherlands with zero writes.
func TestApplyAndRestartKeepTheElectedMember(t *testing.T) {
	mem := filepath.Join(t.TempDir(), "run", "elected.json")
	s, tables, plan, table := stickyServer(t, mem, model.GroupURLTest)
	profile := fastestGroupProfile(model.GroupURLTest)
	if e := plan.Egresses; egressIface(plan, "awg31") != "nwg1" {
		t.Fatalf("the plan pins %q, want the first member nwg1: %+v", egressIface(plan, "awg31"), e)
	}
	// The elector's first choice: Czech is beyond the deadband of Netherlands, one write.
	tables.show = tableHolding("nwg1", table)
	tables.probes = handshakes("cp.cloudflare.com:80", probesCZNL(140, 73))
	s.listFailoverTick(context.Background())
	if len(tables.writes) != 1 || tables.writes[0] != "v4 nwg3 "+itoa(table) {
		t.Fatalf("first election: %v", tables.writes)
	}
	b, err := os.ReadFile(mem)
	var saved map[string]string
	if err != nil || json.Unmarshal(b, &saved) != nil || saved["group:awg31"] != "nl" {
		t.Fatalf("memory %s: %v %v", b, err, saved)
	}
	tables.show = tableHolding("nwg3", table)

	// Apply: the plan seeds the elected member.
	opts := s.pbrCompileOptions(*s.cfg)
	opts.ElectedMembers = s.electedPins(&profile)
	next, _, err := pbr.Compile(&profile, opts)
	if err != nil {
		t.Fatal(err)
	}
	if got := egressIface(next, "awg31"); got != "nwg3" {
		t.Fatalf("Apply seeds %q, want the elected nwg3 (pins %v)", got, opts.ElectedMembers)
	}
	// Keenetic: the seed's device changed, but the table the elector holds is not reflushed.
	prevScript, nextScript := plan.RenderIPScript(pbr.Options{}), next.RenderIPScript(pbr.Options{})
	if len(pbr.ReflushTables(prevScript, nextScript)) == 0 {
		t.Fatal("test premise: the seed change alone reflushes the table")
	}
	if got := pbr.ReflushTablesHeld(prevScript, nextScript, s.electedHeldTables(next)); len(got) != 0 {
		t.Fatalf("an elected table is reflushed: %v", got)
	}
	// ctflush: the table held nwg3 before and after; no move, no flow cut.
	if ctflush.Changed(s.asElectedPlan(plan, next), next) {
		t.Fatal("seeding the elected member reads as a move to ctflush")
	}
	if !ctflush.Changed(plan, next) {
		t.Fatal("test premise: by the compile-time devices it is a move")
	}
	// The ticks after the Apply: nothing moves.
	tables.probes = handshakes("cp.cloudflare.com:80", probesCZNL(76, 73))
	s.listFailoverTick(context.Background())
	if len(tables.writes) != 1 {
		t.Fatalf("after the Apply: %v", tables.writes)
	}

	// Restart: a new daemon, the same RAM file, the table as the kernel kept it. Even Czech measured
	// beyond the deadband on the first tick does not move it: that waits for the failback hold.
	s2, tables2, _, table2 := stickyServer(t, mem, model.GroupURLTest)
	if table2 != table {
		t.Fatalf("tables %d %d", table, table2)
	}
	tables2.show = tableHolding("nwg3", table)
	tables2.probes = handshakes("cp.cloudflare.com:80", probesCZNL(10, 73))
	s2.listFailoverTick(context.Background())
	if len(tables2.writes) != 0 {
		t.Fatalf("restart moved the table: %v", tables2.writes)
	}
	if elected, _, _ := s2.kernelElected(); elected["awg31"] != "nl" {
		t.Fatalf("elected %v", elected)
	}
}

// Fall hysteresis through the tick: the table moves on the group's fail_cycles-th consecutive dead
// cycle of the incumbent (default 3), not before; a link that is down moves it at once.
func TestListFailoverFallHysteresis(t *testing.T) {
	dead := probesCZNL(76, -1)
	for _, tc := range []struct {
		name       string
		failCycles int // the group's test.fail_cycles; 0 = default
		want       int
	}{{"default three", 0, 3}, {"fail_cycles 2", 2, 2}} {
		t.Run(tc.name, func(t *testing.T) {
			profile := fastestGroupProfile(model.GroupURLTest)
			if tc.failCycles > 0 {
				profile.Groups[0].Test = &model.Health{FailCycles: tc.failCycles}
			}
			if err := profile.Validate(); err != nil {
				t.Fatal(err)
			}
			tables := &fakeTables{up: allUp()}
			s, plan := appliedFailoverServer(t, profile, profile, tables)
			keeneticPlane(s)
			s.electedMemPath = filepath.Join(t.TempDir(), "e.json")
			table := egressTable(t, plan, "awg31")
			tables.show = tableHolding("nwg3", table)
			tables.probes = handshakes("cp.cloudflare.com:80", probesCZNL(76, 73))
			s.listFailoverTick(context.Background())
			tables.probes = handshakes("cp.cloudflare.com:80", dead)
			for i := 1; i < tc.want; i++ {
				s.listFailoverTick(context.Background())
				if len(tables.writes) != 0 {
					t.Fatalf("dead cycle %d moved the table: %v", i, tables.writes)
				}
			}
			s.listFailoverTick(context.Background())
			if len(tables.writes) != 1 || !strings.HasPrefix(tables.writes[0], "v4 nwg1 ") {
				t.Fatalf("dead cycle %d: %v", tc.want, tables.writes)
			}
		})
	}
	t.Run("link down", func(t *testing.T) {
		s, tables, _, table := stickyServer(t, filepath.Join(t.TempDir(), "e.json"), model.GroupURLTest)
		tables.show = tableHolding("nwg3", table)
		tables.probes = handshakes("cp.cloudflare.com:80", probesCZNL(76, 73))
		s.listFailoverTick(context.Background())
		tables.up["nwg3"] = false
		tables.probes = handshakes("cp.cloudflare.com:80", dead)
		s.listFailoverTick(context.Background())
		if len(tables.writes) != 1 || !strings.HasPrefix(tables.writes[0], "v4 nwg1 ") {
			t.Fatalf("link down: %v", tables.writes)
		}
	})
}

// Fallback and selector groups keep their compile-time member: their order and their pick are the
// rule, and the selector's pick is read from that member.
func TestElectedPinsOnlyForURLTestGroups(t *testing.T) {
	for _, gt := range []model.GroupType{model.GroupFallback, model.GroupSelector} {
		s, tables, plan, table := stickyServer(t, filepath.Join(t.TempDir(), "e.json"), gt)
		tables.show = tableHolding("nwg3", table)
		tables.probes = handshakes("cp.cloudflare.com:80", probesCZNL(-1, 73))
		s.listFailoverTick(context.Background())
		profile := fastestGroupProfile(gt)
		if pins := s.electedPins(&profile); pins != nil {
			t.Fatalf("%s: pins %v", gt, pins)
		}
		if egressIface(plan, "awg31") != "nwg1" {
			t.Fatalf("%s: plan pin %q", gt, egressIface(plan, "awg31"))
		}
	}
}

// After a restart, before the first tick, the remembered member is the Apply's pin while the monitor
// calls it alive.
func TestElectedPinsFromMemoryBeforeTheFirstTick(t *testing.T) {
	mem := filepath.Join(t.TempDir(), "elected.json")
	if err := os.WriteFile(mem, []byte(`{"group:awg31":"nl"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, _, _, _ := stickyServer(t, mem, model.GroupURLTest)
	s.monitor = healthWith(t, []string{"nl"}, "spare")
	profile := fastestGroupProfile(model.GroupURLTest)
	if pins := s.electedPins(&profile); pins["awg31"] != "nl" {
		t.Fatalf("pins %v", pins)
	}
	s.monitor = healthWith(t, []string{"cz"}, "nl")
	s2, _, _, _ := stickyServer(t, mem, model.GroupURLTest)
	s2.monitor = s.monitor
	if pins := s2.electedPins(&profile); pins != nil {
		t.Fatalf("a dead remembered member pinned: %v", pins)
	}
}

// The memory never goes to flash: by default it is the run directory on tmpfs, and nowhere on a box
// that is not a Linux router.
func TestElectedMemoryIsRAMOnly(t *testing.T) {
	s := &Server{}
	got := s.electedMemoryPath()
	if runtime.GOOS != "linux" {
		if got != "" {
			t.Fatalf("a dev box writes the memory to %q", got)
		}
		return
	}
	if got != electedMemoryFile || !strings.HasPrefix(got, binstore.DefaultRunDir+"/") || !strings.HasPrefix(got, "/tmp/") {
		t.Fatalf("memory at %q", got)
	}
}

func egressIface(plan *pbr.Plan, tag string) string {
	for _, e := range plan.Egresses {
		if e.Tag == tag {
			return e.Iface
		}
	}
	return ""
}
