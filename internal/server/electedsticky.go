package server

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"runtime"

	"wayhop/internal/atomicfile"
	"wayhop/internal/binstore"
	"wayhop/internal/failover"
	"wayhop/internal/model"
	"wayhop/internal/pbr"
)

// electedsticky.go keeps a group's elected member through the events that used to move it: an Apply
// and a daemon restart. A "fastest" group whose members are a few ms apart (NL 73, CZ 76) was flipped
// on each of them, every flip breaking the group's flows:
//
//   - the plan seeds the group's table with its FIRST member, and a table that Apply re-seeds (a new
//     number, a reflush) lost the elected member to it, then the elector moved it back;
//   - after a restart (or whenever the elector met a table it had not written itself) it re-elected
//     from scratch with no tolerance, a coin flip between near-equal members.
//
// The elector now remembers its choice per group (RAM only, /tmp: the flash is not written on every
// switch), adopts what the table holds when that is the remembered member or one the policy would keep
// anyway (failover.TableElector), and an Apply seeds the table with the member the elector holds
// (pbr.Options.ElectedMembers), with the two places that compare plans told it is no move.

// electedMemoryFile is where the memory lives: the run directory on tmpfs, never the flash.
const electedMemoryFile = binstore.DefaultRunDir + "/elected.json"

// electedMemoryPath is the memory's file, "" when it is kept in the process only (a dev box, demo).
func (s *Server) electedMemoryPath() string {
	if s.electedMemPath != "" {
		return s.electedMemPath
	}
	if runtime.GOOS != "linux" || (s.cfg != nil && s.config().Demo) {
		return ""
	}
	return electedMemoryFile
}

// initElectedMemory reads the memory back and has the elector write it on every change of an elected
// member (never on a tick that changed nothing).
func (s *Server) initElectedMemory(e *failover.TableElector) {
	path := s.electedMemoryPath()
	if path == "" {
		return
	}
	var seed map[string]string
	if b, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(b, &seed); err != nil {
			seed = nil
		}
	}
	e.SetMemory(seed, func(m map[string]string) {
		b, err := json.Marshal(m)
		if err != nil {
			return
		}
		dir := filepath.Dir(path)
		if path == electedMemoryFile {
			err = binstore.EnsureRunDir(dir)
		} else {
			err = os.MkdirAll(dir, 0o700)
		}
		if err == nil {
			err = atomicfile.Write(path, b, 0o600)
		}
		if err != nil {
			log.Printf("list failover: elected members not remembered across a restart: %v", err)
		}
	})
}

// markDownLinks tells each unit which candidates' links are down: such an incumbent is dead at once,
// any other gets the fall hysteresis. Without a link check nothing is marked.
func markDownLinks(units []failover.TableUnit, up func(string) bool) {
	if up == nil {
		return
	}
	for i := range units {
		for c, iface := range units[i].Iface {
			if iface == "" || up(iface) {
				continue
			}
			if units[i].LinkDown == nil {
				units[i].LinkDown = map[string]bool{}
			}
			units[i].LinkDown[c] = true
		}
	}
}

// electedPins is, per urltest group of p whose table the elector holds on an alive member, that member:
// the device an Apply seeds the group's table with (pbr.Options.ElectedMembers). Before the elector has
// read the table after a restart, the remembered member stands in while the monitor calls it alive.
// Fallback and selector groups keep their first member and their pick: there the order is the rule.
func (s *Server) electedPins(p *model.Profile) map[string]string {
	if p == nil || !s.kernelElectionPlatform() {
		return nil
	}
	e := s.kernelElector()
	held := map[string]string{}
	seen := map[string]bool{}
	for _, st := range e.States() {
		if st.Group == "" || st.List != nil {
			continue
		}
		seen[st.Group] = true
		m, ok := st.Measurements[st.Current]
		if st.Current != "" && ok && (m.Alive || m.Grace) {
			held[st.Group] = st.Current
		}
	}
	out := map[string]string{}
	for _, g := range p.Groups {
		if g.Type != model.GroupURLTest {
			continue
		}
		if m := held[g.ID]; m != "" {
			out[g.ID] = m
			continue
		}
		if seen[g.ID] || s.monitor == nil {
			continue
		}
		if m := e.Remembered("group:" + g.ID); m != "" {
			for _, h := range s.monitor.MemberHealth([]string{m}) {
				if h.ID == m && h.Alive {
					out[g.ID] = m
				}
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// electedHeldTables is the tables of plan the elector holds on one of their candidates: a change of
// their seed device alone does not reflush them (pbr.ReflushTablesHeld).
func (s *Server) electedHeldTables(plan *pbr.Plan) map[int]bool {
	out := map[int]bool{}
	for table, h := range s.electedHolds(plan) {
		if h.iface != "" {
			out[table] = true
		}
	}
	return out
}

// asElectedPlan is prev with the device of each egress the elector held set to that device, where cur
// seeds the same egress with it: the table held it before the change and holds it after, so its
// flows did not move. Read by the compile-time device, an Apply that seeds the elected member instead
// of the first one looked like a move and had ctflush cut every flow of the group.
func (s *Server) asElectedPlan(prev, cur *pbr.Plan) *pbr.Plan {
	if prev == nil || cur == nil {
		return prev
	}
	held := s.electedHolds(prev)
	if len(held) == 0 {
		return prev
	}
	seeds := map[string]string{}
	for _, e := range cur.Egresses {
		if e.Kind == pbr.EgressInterface {
			seeds[e.Tag] = e.Iface
		}
	}
	var out *pbr.Plan
	for i, e := range prev.Egresses {
		h, ok := held[e.Table]
		if !ok || h.iface == "" || e.Kind != pbr.EgressInterface || e.Iface == h.iface || seeds[e.Tag] != h.iface {
			continue
		}
		if out == nil {
			cp := *prev
			cp.Egresses = append([]pbr.Egress(nil), prev.Egresses...)
			out = &cp
		}
		out.Egresses[i].Iface = h.iface
	}
	if out == nil {
		return prev
	}
	return out
}
