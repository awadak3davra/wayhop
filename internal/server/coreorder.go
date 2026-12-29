package server

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"wayhop/internal/atomicfile"
	"wayhop/internal/binstore"
	"wayhop/internal/clash"
	"wayhop/internal/failover"
	"wayhop/internal/model"
)

// coreorder.go is the owner of the "in order" and "fastest" groups the proxy core carries (OpenWrt,
// KeeneticOS in compatibility mode). The generator emits such a group as a sing-box `selector`; nothing in sing-box
// moves a selector, so this loop does, through the Clash API, with failover.CoreElector deciding. In
// order: the first member that works, the next one after the group's fall hysteresis, back to an
// earlier one after its failback time. Fastest: the lowest delay that works, within the group's
// tolerance. Member health is the health monitor's (its probes of each member through
// the core). A group the kernel plane elects keeps its kernel unit for the tables (kernelelect.go);
// the core's copy of it, which carries everything else, is moved here.

const (
	coreOrderInterval = 10 * time.Second // the health monitor's cadence: one decision per probe round
	coreOrderTimeout  = 4 * time.Second
)

// coreOrderProxies is the part of the Clash API this loop uses (*clash.Client).
type coreOrderProxies interface {
	Proxies(ctx context.Context) (map[string]clash.Proxy, error)
	Select(ctx context.Context, group, name string) error
}

func (s *Server) coreOrderAPI() coreOrderProxies {
	if s.coreOrderSel != nil {
		return s.coreOrderSel
	}
	if s.clash == nil {
		return nil
	}
	return s.clash
}

// coreOrderMemoryFile is the RAM file the elector remembers its members in, beside the kernel
// elector's (electedsticky.go); "" where that one is kept in the process only.
func (s *Server) coreOrderMemoryFile() string {
	p := s.electedMemoryPath()
	if p == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(p), "elected-core.json")
}

func (s *Server) coreOrderElector() *failover.CoreElector {
	s.coreOrderOnce.Do(func() {
		s.coreOrder = failover.NewCoreElector()
		path := s.coreOrderMemoryFile()
		if path == "" {
			return
		}
		var seed map[string]string
		if b, err := os.ReadFile(path); err == nil {
			if json.Unmarshal(b, &seed) != nil {
				seed = nil
			}
		}
		s.coreOrder.SetMemory(seed, func(m map[string]string) {
			b, err := json.Marshal(m)
			if err != nil {
				return
			}
			dir := filepath.Dir(path)
			if dir == binstore.DefaultRunDir {
				err = binstore.EnsureRunDir(dir)
			} else {
				err = os.MkdirAll(dir, 0o700)
			}
			if err == nil {
				err = atomicfile.Write(path, b, 0o600)
			}
			if err != nil {
				log.Printf("groups of the core: elected members not remembered across a restart: %v", err)
			}
		})
	})
	return s.coreOrder
}

// coreOrderLoop runs coreOrderTick after every round of the monitor's checks, and on its own timer for
// a core that came back on another member meanwhile.
func (s *Server) coreOrderLoop(ctx context.Context) {
	round := make(chan struct{}, 1)
	if s.monitor != nil {
		s.monitor.SetRoundDone(func() {
			select {
			case round <- struct{}{}:
			default:
			}
		})
	}
	t := time.NewTicker(coreOrderInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-round:
		}
		s.coreOrderTick(ctx)
	}
}

// coreOrderProfiles are the profiles a group's settings are looked up in, first match wins: the one
// the running core was generated from (the applied one), then the saved one (a router that has not
// applied through this daemon, or an applied record that does not carry its profile).
func (s *Server) coreOrderProfiles() []*model.Profile {
	var out []*model.Profile
	if base := s.appliedBaseline(); base != nil && base.Desired != nil {
		out = append(out, &base.Desired.Profile)
	}
	p := s.store.Profile()
	return append(out, &p)
}

// coreOrderGroups is every in-order or fastest group the core holds as a selector. Its members are the
// selector's own, in the core's order (the order of the config the core runs: an edit not applied yet
// does not reorder a running group); the settings are the group's in the first profile that has it.
// A group the core runs as urltest (a profile not applied since this change, or a fastest group the
// generator leaves to the core, coreMeasures) is not one: nothing here can move it. A manual selector is
// not one either: its type in the profile says so.
func coreOrderGroups(profiles []*model.Profile, proxies map[string]clash.Proxy) []failover.CoreGroup {
	seen := map[string]bool{}
	var out []failover.CoreGroup
	for _, p := range profiles {
		if p == nil {
			continue
		}
		for _, g := range p.Groups {
			if seen[g.ID] {
				continue
			}
			seen[g.ID] = true
			if g.Type != model.GroupFallback && g.Type != model.GroupURLTest {
				continue
			}
			px, ok := proxies[g.ID]
			if !ok || !strings.EqualFold(px.Type, "selector") {
				continue
			}
			members := append([]string(nil), px.All...)
			if len(members) == 0 {
				members = append(members, g.Members...)
			}
			if len(members) == 0 {
				continue
			}
			cg := failover.CoreGroup{ID: g.ID, Name: g.Name, Members: members}
			if g.Type == model.GroupURLTest {
				cg.Policy = failover.PolicyLatency
				if g.Test != nil && g.Test.Tolerance > 0 {
					cg.Cfg.ToleranceMs = g.Test.Tolerance
				}
			} else {
				cg.Cfg.FailbackHoldMS = int64(g.Test.FailbackMinutes()) * 60_000
			}
			if g.Test != nil && g.Test.FailCycles > 0 && g.Test.FailCycles <= model.MaxFailCycles {
				cg.Cfg.FailCycles = g.Test.FailCycles
			}
			out = append(out, cg)
		}
	}
	return out
}

// coreOrderLive is the CoreSelector over one tick's /proxies reading.
type coreOrderLive struct {
	ctx     context.Context
	api     coreOrderProxies
	proxies map[string]clash.Proxy
}

func (l *coreOrderLive) Now(group string) (string, bool) {
	px, ok := l.proxies[group]
	if !ok {
		return "", false
	}
	return px.Now, true
}

func (l *coreOrderLive) Select(group, member string) error {
	return l.api.Select(l.ctx, group, member)
}

// coreOrderTick is one decision over every group of those the core holds. Silent when nothing moves.
func (s *Server) coreOrderTick(ctx context.Context) {
	if s == nil || s.store == nil || s.monitor == nil || s.config().Demo {
		return
	}
	api := s.coreOrderAPI()
	if api == nil {
		return
	}
	// An Apply restarts the core under its own lock; a Select into a core that is going away fails and
	// is retried, but one into the core the Apply is testing would be made against a profile this tick
	// did not read. Stand aside, as the list failover does.
	if s.applyInProgress.Load() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, coreOrderTimeout)
	defer cancel()
	proxies, err := api.Proxies(ctx)
	if err != nil {
		return // no core, or not answering: nothing to move, and nothing known to report
	}
	groups := coreOrderGroups(s.coreOrderProfiles(), proxies)
	evs := s.coreOrderElector().Tick(groups, s.monitor, &coreOrderLive{ctx: ctx, api: api, proxies: proxies}, time.Now().UnixMilli())
	if len(evs) == 0 {
		return
	}
	kernel := map[string]bool{}
	for _, g := range s.kernelSwitchingGroups() {
		kernel[g] = true
	}
	for _, ev := range evs {
		if ev.Restore {
			log.Printf("group %s: the core was on %s, put back on %s", ev.Name, orNone(ev.From), ev.To)
			continue
		}
		log.Printf("group %s: %s -> %s: %s (%s)", ev.Name, orNone(ev.From), ev.To, ev.Reason, ev.Detail)
		// The failover log and the bot's switch alerts. A group the kernel plane also elects logs its
		// table's switches under the same id (listfailover.go); two streams under one group would read
		// as the group flapping, so the core's half is only written to the system log there.
		if !kernel[ev.Group] {
			s.monitor.RecordSwitch(ev.Group, ev.Name, ev.From, ev.To)
		}
	}
}

// coreSwitchingGroups is the groups the core-side elector drove on its last tick.
func (s *Server) coreSwitchingGroups() []string {
	if s == nil || s.cfg == nil || s.config().Demo {
		return nil
	}
	return s.coreOrderElector().Owned()
}
