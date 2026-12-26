package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"wayhop/internal/generator"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// corefirewall.go installs what pbr.KeepFirewall reads out of the router's firewall: while the proxy
// core captures the LAN's traffic, a connection the firewall blocks goes past the core and is refused
// by the firewall itself, and TCP of a network that may not talk to the router still reaches the core.
//
// fw4 throws its table away at every reload (a saved rule, an interface that came up), and the accept
// rule with it, so a loop looks at the file fw4 writes at each start and follows a change within
// seconds. The table is loaded before the core starts and stays over a restart of the daemon: without a
// core it does nothing, the firewall sees all traffic anyway.

const (
	// coreFirewallTick is how often fw4's state file is looked at, coreFirewallEvery how often the
	// kernel is read when that file did not change.
	coreFirewallTick  = 3 * time.Second
	coreFirewallEvery = 30 * time.Second
	// coreFirewallSettle is how many ticks after a change the kernel is read again: fw4 writes the file
	// first and loads the rules after it.
	coreFirewallSettle = 5
)

// fw4StateFile is written by fw4 at every start and reload; a variable for tests.
var fw4StateFile = "/var/run/fw4.state"

type coreFirewall struct {
	mu       sync.Mutex
	config   *byte // the config redirect was read from
	redirect bool
	stamp    string // fw4's state file as last seen
	settle   int
	at       time.Time
	on       bool   // the table is wanted, and was looked after at the last pass
	swept    bool   // what an earlier daemon left was looked for
	program  string // the program the table was loaded for
	refused  string // the last program nft refused, and how often
	tries    int
	said     string
	// nft runs the tool; nil: the router's own. Tests replace it.
	nft func(ctx context.Context, stdin string, args ...string) (string, error)
}

func runFirewallNFT(ctx context.Context, stdin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", args...)
	cmd.WaitDelay = time.Second
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	out, err := cmd.Output()
	return string(out), err
}

// capturesByRedirect reports whether a core config takes the LAN's traffic with the TUN's auto_redirect.
func capturesByRedirect(config []byte) bool {
	var c struct {
		Inbounds []struct {
			Type         string `json:"type"`
			AutoRedirect bool   `json:"auto_redirect"`
		} `json:"inbounds"`
	}
	if json.Unmarshal(config, &c) != nil {
		return false
	}
	for _, in := range c.Inbounds {
		if in.Type == "tun" && in.AutoRedirect {
			return true
		}
	}
	return false
}

func (s *Server) coreFirewallLoop(ctx context.Context) {
	t := time.NewTicker(coreFirewallTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s.coreFirewallPass(ctx)
	}
}

// coreFirewallPass is one tick. Taking the table away needs applyMu: switching routing on starts the core
// before the record says routing is on, and a tick in between left it without the table. Following the
// firewall does not: whatever holds the lock for long (the boot's converge does) must not leave a new
// blocking rule without effect meanwhile.
func (s *Server) coreFirewallPass(ctx context.Context) {
	if s.applyInProgress.Load() {
		return // the Apply's core step looks after it
	}
	config, known := s.capturingCore()
	if known && config == nil {
		if !s.applyMu.TryLock() {
			return
		}
		defer s.applyMu.Unlock()
		config, known = s.capturingCore()
	}
	if known {
		s.keepFirewall(ctx, config, false)
	}
}

// capturingCore is the config of the core that should run, nil when none should. known is false when
// nothing says, or a rollback stopped half way: then everything is left as it is.
func (s *Server) capturingCore() (config []byte, known bool) {
	if s.routingIsOff() {
		return nil, true
	}
	base := s.supervisedBaseline()
	if base == nil {
		// Nothing was ever applied, and a first Apply that failed took its core back: its table goes too.
		return nil, s.appliedBaseline() == nil && (s.singbox == nil || !s.singbox.Running())
	}
	if !base.Materialization.known() {
		return nil, false
	}
	if core := base.Materialization.Core; core.Action == ExecutionEnsurePresent && len(core.Config) > 0 {
		return core.Config, true
	}
	return nil, true
}

// keepFirewall brings the table in step with the firewall for a core that runs config (nil: none runs).
// now asks for a reading whatever fw4's state file says. A failure is logged and tried again; it never
// stops the core from starting.
func (s *Server) keepFirewall(ctx context.Context, config []byte, now bool) {
	if s == nil || s.cfg == nil || s.config().Demo || s.detectedPlatform() != platform.OpenWrt {
		return
	}
	f := &s.coreFW
	f.mu.Lock()
	defer f.mu.Unlock()
	run := f.nft
	if run == nil {
		run = runFirewallNFT
	}
	wanted := false
	if len(config) > 0 {
		if f.config != &config[0] {
			f.config, f.redirect = &config[0], capturesByRedirect(config)
		}
		wanted = f.redirect
	}
	if !wanted {
		if f.on || !f.swept {
			if err := removeFirewallKeep(ctx, run); err != nil {
				if state := "WayHop's own firewall table could not be removed, trying again: " + err.Error(); state != f.said {
					log.Printf("firewall: %s", state)
					f.said = state
				}
				return
			}
		}
		f.on, f.swept, f.program, f.said = false, true, "", ""
		return
	}
	stamp := ""
	if st, err := os.Stat(fw4StateFile); err == nil {
		stamp = fmt.Sprint(st.ModTime().UnixNano(), st.Size())
	}
	if stamp != f.stamp || !f.on {
		f.settle = coreFirewallSettle
	}
	if !now && f.settle == 0 && time.Since(f.at) < coreFirewallEvery {
		return
	}
	f.settle = max(f.settle-1, 0)
	f.stamp, f.at, f.on, f.swept = stamp, time.Now(), true, true

	keep, err := s.readFirewallKeep(ctx, run)
	if err != nil {
		return // no fw4 on this router, or it is being reloaded: what stands, stands
	}
	loaded := keep.Program == f.program
	if loaded && keep.Program != "" {
		_, err := run(ctx, "", "list", "chain", "inet", pbr.FirewallTable, "wf_prerouting")
		loaded = err == nil
	}
	partly := ""
	switch {
	case loaded:
	case keep.Program == "":
		if err := dropFirewallTable(ctx, run); err == nil {
			f.program = ""
		}
	default:
		f.program = keep.Program
		if out, err := run(ctx, keep.Program, "-f", "-"); err != nil {
			if f.refused != keep.Program {
				f.refused, f.tries = keep.Program, 0
			}
			if f.tries++; f.tries < 3 {
				f.program = "" // a busy router refuses once, too: the next reading tries again
			}
			partly = outputTail(strings.TrimSpace(out+" "+err.Error()), 300)
			if keep.ZonesOnly != "" {
				if _, err := run(ctx, keep.ZonesOnly, "-f", "-"); err != nil {
					partly += "; and the networks with no way out: " + err.Error()
				}
			}
		}
	}
	if open := keep.RenderFirewallOpen(); open != "" {
		if out, err := run(ctx, open, "-f", "-"); err != nil {
			log.Printf("firewall: a network that may not talk to the router has no TCP while the proxy core runs, the accept rule was refused: %s",
				outputTail(strings.TrimSpace(out), 300))
		}
	}
	if slices.ContainsFunc(keep.Opened, func(c string) bool { return !slices.Contains(keep.Open, c) }) {
		if listing, err := run(ctx, "", "-a", "list", "table", "inet", "fw4"); err == nil {
			if del := pbr.RenderFirewallClose(listing, keep.Open); del != "" {
				if _, err := run(ctx, del, "-f", "-"); err != nil {
					f.settle = max(f.settle, 1) // read again at the next tick
				}
			}
		}
	}
	f.say(keep, partly)
}

// say logs what the core leaves to the firewall, once per state.
func (f *coreFirewall) say(k pbr.FirewallKeep, refused string) {
	var parts []string
	if len(k.Blocks) > 0 {
		parts = append(parts, "blocking rules "+strings.Join(k.Blocks, ", "))
	}
	if len(k.Zones) > 0 {
		parts = append(parts, "networks with no way out "+strings.Join(k.Zones, ", "))
	}
	state := strings.Join(parts, "; ")
	if state != "" {
		state = "the proxy core leaves to the router's firewall what it refuses: " + state
	}
	if refused != "" {
		state = "the router's nft refused the copied blocking rules, so the proxy core carries what they block: " + refused
	}
	if len(k.Uncopied) > 0 {
		state = strings.TrimPrefix(state+"; ", "; ") + "not kept, the proxy core carries what they block: " + strings.Join(k.Uncopied, ", ")
	}
	if state != f.said && state != "" {
		log.Printf("firewall: %s", state)
	}
	f.said = state
}

// readFirewallKeep reads fw4's table and judges its zones as the kill switch does.
func (s *Server) readFirewallKeep(ctx context.Context, run func(context.Context, string, ...string) (string, error)) (pbr.FirewallKeep, error) {
	listing, err := run(ctx, "", "-s", "-t", "list", "table", "inet", "fw4")
	if err != nil {
		return pbr.FirewallKeep{}, err
	}
	provider := map[string]bool{}
	s.ksLocal.mu.Lock()
	sides, tunnels := s.ksLocal.sides, s.ksLocal.tunnels
	s.ksLocal.mu.Unlock()
	read := s.uciReader
	if read == nil {
		read = readUCI
	}
	if network, firewall, err := read(); err == nil {
		sides = parseSides(network, firewall)
	}
	judge := sides.judge(s.everUplink(ksReadLocalRoutes().Uplink), tunnels)
	for i, z := range sides.zones {
		if judge.kind[i] != zoneInward {
			provider[z.name] = true
		}
	}
	mask, marks := uint32(0), []uint32(nil)
	if plan := s.installedKernelPlan(); plan != nil {
		mask = plan.Mask
		for _, e := range plan.Egresses {
			if e.Kind == pbr.EgressInterface && !slices.Contains(marks, e.Mark) {
				marks = append(marks, e.Mark)
			}
		}
		slices.Sort(marks)
	}
	return pbr.KeepFirewall(listing, provider, generator.AutoRedirectOutputMark, mask, marks), nil
}

func removeFirewallKeep(ctx context.Context, run func(context.Context, string, ...string) (string, error)) error {
	err := dropFirewallTable(ctx, run)
	if listing, lerr := run(ctx, "", "-a", "list", "table", "inet", "fw4"); lerr == nil {
		if del := pbr.RenderFirewallClose(listing, nil); del != "" {
			_, derr := run(ctx, del, "-f", "-")
			err = errors.Join(err, derr)
		}
	}
	return err
}

// dropFirewallTable removes the table; one that is not there, or a router without nft, is no error.
func dropFirewallTable(ctx context.Context, run func(context.Context, string, ...string) (string, error)) error {
	_, err := run(ctx, "", "delete", "table", "inet", pbr.FirewallTable)
	if err == nil {
		return nil
	}
	if _, gone := run(ctx, "", "list", "table", "inet", pbr.FirewallTable); gone != nil {
		return nil
	}
	return err
}

const (
	// findingFirewallUncopied: a blocking rule of the firewall's the core does not follow.
	findingFirewallUncopied = "firewall.rule_not_kept"
	// findingFirewallNoWay: a trusted network the firewall does not forward to the provider.
	findingFirewallNoWay = "firewall.no_way_out"
)

// coreFirewallFindings is what Review says of the firewall's blocks the core does not follow.
func (s *Server) coreFirewallFindings(ctx context.Context, mode string) []PlanFinding {
	if s == nil || s.cfg == nil || s.config().Demo || s.detectedPlatform() != platform.OpenWrt || mode != "hybrid" && mode != "tun" {
		return nil
	}
	run := s.coreFW.nft
	if run == nil {
		run = runFirewallNFT
	}
	keep, err := s.readFirewallKeep(ctx, run)
	if err != nil {
		return nil
	}
	return firewallKeepFindings(keep)
}

func firewallKeepFindings(keep pbr.FirewallKeep) []PlanFinding {
	var out []PlanFinding
	add := func(id, item string) {
		out = append(out, PlanFinding{
			ID: id, Setting: "router firewall", Item: item,
			Severity: platform.SeverityDegraded, Reason: platform.ReasonModeConflict, Blocks: platform.BlocksNothing,
		})
	}
	for _, name := range keep.Uncopied {
		add(findingFirewallUncopied, name)
	}
	for _, zone := range keep.Unforwarded {
		add(findingFirewallNoWay, zone)
	}
	return out
}
