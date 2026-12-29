package server

import (
	"context"
	"encoding/json"
	"log"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// coreRulesWatch notices that sing-box's own `ip rule`s were taken away while it runs. netifd drops every
// rule on the router when it starts, so `/etc/init.d/network restart` left the TUN with nothing leading
// into it: TCP still arrived by the redirect, and every UDP packet of the LAN, listed or not, was lost until
// something restarted the core. sing-box adds its rules at its start and does not look at them again, so a
// restart is what brings them back. Used under applyMu.
type coreRulesWatch struct {
	config *byte // the config table was read from
	table  int   // the table the TUN's rules lead to; 0: the core adds none
	seen   int   // the core process whose rules were seen in place
	tried  bool  // a restart was made and no rules have been seen since
	last   time.Time
	core   ruledCore                                 // tests; nil: Server.singbox
	rules  func(ctx context.Context) (string, error) // tests; nil: the router's own
}

// ruledCore is what the watch needs of *core.SingBox.
type ruledCore interface {
	Desired() bool
	Running() bool
	PID() int
	StartedAt() time.Time
	Reload() error
}

const (
	// coreRulesGrace is how long a core whose rules were never seen has to add them: on a small router the
	// TUN is up many seconds after the process.
	coreRulesGrace = 30 * time.Second
	// coreRulesPause is the least time between two restarts for this reason. Each one stops the LAN for a
	// few seconds, and something may be taking the rules away again and again.
	coreRulesPause = 2 * time.Minute
)

// reconcileCoreRules is the reconcile pass's part in the core's own rules; settle is the pass's.
func (s *Server) reconcileCoreRules(ctx context.Context, artifact executionCoreArtifactV1, settle time.Duration) {
	w := &s.coreRules
	c := w.core
	if c == nil {
		if s.singbox == nil {
			return
		}
		c = s.singbox
	}
	if artifact.Action != ExecutionEnsurePresent || len(artifact.Config) == 0 || !c.Desired() || !c.Running() {
		return
	}
	if w.config != &artifact.Config[0] {
		w.config, w.table = &artifact.Config[0], tunRuleTable(artifact.Config)
	}
	pid := c.PID()
	if w.table == 0 || !w.lost(ctx, pid) {
		return
	}
	if w.seen != pid && (w.tried || time.Since(c.StartedAt()) < coreRulesGrace) {
		return
	}
	if !w.last.IsZero() && time.Since(w.last) < coreRulesPause {
		return
	}
	select {
	case <-ctx.Done():
		return
	case <-time.After(settle):
	}
	if !c.Running() || c.PID() != pid || !w.lost(ctx, pid) {
		return
	}
	log.Printf("core: something on the router (a restart of its network service does) removed the core's routing rules - restarting the core to put them back")
	w.tried, w.last = true, time.Now()
	if err := c.Reload(); err != nil {
		log.Printf("core: that restart failed: %v (the watchdog keeps trying to bring it up)", err)
	}
}

// lost reports that no rule leads to the TUN's table. A listing that cannot be read is not a loss.
func (w *coreRulesWatch) lost(ctx context.Context, pid int) bool {
	read := w.rules
	if read == nil {
		read = func(ctx context.Context) (string, error) {
			out, err := exec.CommandContext(ctx, "ip", "rule", "show").Output()
			return string(out), err
		}
	}
	listing, err := read(ctx)
	if err != nil || !strings.Contains(listing, "lookup") {
		return false
	}
	want := strconv.Itoa(w.table)
	for _, line := range strings.Split(listing, "\n") {
		if f := strings.Fields(line); len(f) > 1 && f[len(f)-2] == "lookup" && f[len(f)-1] == want {
			w.seen, w.tried = pid, false
			return false
		}
	}
	return true
}

// tunRuleTable is the routing table sing-box's rules for its TUN lead to: 0 when the config has no TUN that
// routes by itself (auto_route off, as on KeeneticOS).
func tunRuleTable(config []byte) int {
	var c struct {
		Inbounds []struct {
			Type      string `json:"type"`
			AutoRoute bool   `json:"auto_route"`
			Table     int    `json:"iproute2_table_index"`
		} `json:"inbounds"`
	}
	if json.Unmarshal(config, &c) != nil {
		return 0
	}
	for _, in := range c.Inbounds {
		if in.Type == "tun" && in.AutoRoute {
			if in.Table != 0 {
				return in.Table
			}
			return 2022 // sing-box's default
		}
	}
	return 0
}
