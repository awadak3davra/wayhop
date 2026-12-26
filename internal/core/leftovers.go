package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"wayhop/internal/atomicfile"
)

// leftovers.go removes the kernel state a sing-box left behind when it did not shut down cleanly and
// nothing is going to start it again (the core was retired, or its binary removed).
//
// The generated TUN inbound runs sing-tun with auto_route + auto_redirect (generator.go, "tun-in"). On
// Linux with nftables that installs:
//   - one nftables table, family inet (covers IPv4 and IPv6), named "sing-box" (plus a transient
//     "sing-box_probe" while it probes the kernel's nft support);
//   - the redirect rule: priority 1, `from all lookup <random table>`, that table holding a
//     `local 127.0.0.1 dev <iface>` (IPv6: `local ::1 dev <iface>`) route per interface;
//   - the auto_route rules in mark mode: priorities IPRoute2RuleIndex+0..+2 (sing-box default 9000)
//     and the fallback at IPRoute2AutoRedirectFallbackRuleIndex (default 32768), looking up
//     IPRoute2TableIndex (default 2022), whose routes die with the TUN device.
//
// Each family gets its rules when the TUN has an address of that family. A clean exit removes all of
// it; a SIGKILLed core leaves it, and the nft table then redirects every TCP connection to a dead port
// and DNATs DNS to a dead address. Rules are identified by recording: when WayHop starts the core it
// diffs `ip rule show` (v4 and v6) before and after, keeps the new rules of sing-tun's shape in a small
// state file, and deletes exactly those later. Without a record only rules of priority < 100 whose
// table holds nothing but loopback `local` routes, and is not one of WayHop's own routing tables, are
// taken. Nothing is touched while any sing-box process is alive.

// singTunNFTTables are the nftables tables sing-tun's auto_redirect creates (family inet).
var singTunNFTTables = []string{"sing-box", "sing-box_probe"}

// leftoverRun runs a command (ip or nft) and returns its stdout. A seam for tests.
var leftoverRun = func(ctx context.Context, name string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, name, args...).Output()
	return string(out), err
}

// leftoverProcAlive reports whether a process whose argv[0] base is binBase exists. A seam for tests.
var leftoverProcAlive = anyCoreProcess

// leftoverSupported gates the kernel work to Linux. A var so tests can turn it on elsewhere.
var leftoverSupported = runtime.GOOS == "linux"

// recordPolls are the delays (from the spawn) at which the rules a starting core installed are
// sampled. sing-tun installs them once the box has started, which on a slow router with large rule
// sets takes a while.
var recordPolls = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second,
	15 * time.Second, 30 * time.Second, 60 * time.Second}

// ruleFamilies are the ip families sing-tun installs rules in.
var ruleFamilies = []string{"-4", "-6"}

// kernelRule is one `ip rule show` line, normalized.
type kernelRule struct {
	Family string `json:"family"` // "-4" or "-6"
	Pref   int    `json:"pref"`
	Spec   string `json:"spec"` // the selector and action, space-joined, as `ip rule show` prints them
}

func (r kernelRule) key() string { return r.Family + " " + strconv.Itoa(r.Pref) + " " + r.Spec }

func (r kernelRule) String() string {
	v := "ipv4"
	if r.Family == "-6" {
		v = "ipv6"
	}
	return fmt.Sprintf("%s rule %d: %s", v, r.Pref, r.Spec)
}

// table is the numeric table the rule looks up, 0 when it looks up none or a named one.
func (r kernelRule) table() int {
	f := strings.Fields(r.Spec)
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "lookup" || f[i] == "table" {
			n, err := strconv.Atoi(f[i+1])
			if err != nil || n <= 0 {
				return 0
			}
			return n
		}
	}
	return 0
}

// leftoverRecord is the state file: the rules the core installed, as seen after its last start(s).
type leftoverRecord struct {
	Rules []kernelRule `json:"rules"`
}

// parseRules reads `ip rule show` output. Flags iproute2 appends in brackets are dropped.
func parseRules(family, out string) []kernelRule {
	var rules []kernelRule
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || !strings.HasSuffix(f[0], ":") {
			continue
		}
		pref, err := strconv.Atoi(strings.TrimSuffix(f[0], ":"))
		if err != nil {
			continue
		}
		spec := make([]string, 0, len(f)-1)
		for _, tok := range f[1:] {
			if strings.HasPrefix(tok, "[") {
				continue // [detached], [unresolved]: state, not selector
			}
			spec = append(spec, tok)
		}
		rules = append(rules, kernelRule{Family: family, Pref: pref, Spec: strings.Join(spec, " ")})
	}
	return rules
}

// singTunPref reports whether a rule priority is one sing-tun uses with the options the generator
// writes (sing-box defaults: rule index 9000, its +0..+10, the redirect rule at 1 and the
// auto_redirect fallback at 32768). A rule some other program added at the same moment, such as an
// awg-quick plugin's, is not recorded.
func singTunPref(pref int) bool {
	return pref == 1 || (pref >= 9000 && pref <= 9010) || pref == 32768
}

// ruleSnapshot is the rules of the families that could be read.
type ruleSnapshot struct {
	rules map[string]kernelRule
	fams  map[string]bool
}

// snapshotRules lists the rules of both families. A family that cannot be read (IPv6 off in the
// kernel) is left out of fams.
func snapshotRules(ctx context.Context) ruleSnapshot {
	set := make(map[string]kernelRule)
	fams := make(map[string]bool)
	for _, fam := range ruleFamilies {
		out, err := leftoverRun(ctx, "ip", fam, "rule", "show")
		if err != nil {
			continue
		}
		fams[fam] = true
		for _, r := range parseRules(fam, out) {
			set[r.key()] = r
		}
	}
	return ruleSnapshot{rules: set, fams: fams}
}

// SetLeftoverStateFile names the file the rules a started core installed are recorded in ("" turns
// recording off). Call it before the first start.
func (s *SingBox) SetLeftoverStateFile(path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stateFile = path
}

func loadRecord(path string) (*leftoverRecord, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rec leftoverRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &rec, nil
}

func saveRecord(path string, rec *leftoverRecord) error {
	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("encode leftover record: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create %s: %w", filepath.Dir(path), err)
	}
	if err := atomicfile.Write(path, data, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// beginRecordLocked takes the "before" snapshot of a spawn. The caller holds s.mu. It returns nil
// when recording is off. A recorded rule that is no longer in the kernel is dropped from the record
// here: a clean exit removed it.
func (s *SingBox) beginRecordLocked() *ruleSnapshot {
	if s.stateFile == "" || !leftoverSupported {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	before := snapshotRules(ctx)
	if len(before.fams) == 0 {
		return nil // no ip, or no rule support: nothing to diff against
	}
	s.recMu.Lock()
	defer s.recMu.Unlock()
	if rec, err := loadRecord(s.stateFile); err == nil {
		kept := rec.Rules[:0]
		for _, r := range rec.Rules {
			if _, ok := before.rules[r.key()]; ok || !before.fams[r.Family] {
				kept = append(kept, r)
			}
		}
		if len(kept) != len(rec.Rules) {
			rec.Rules = kept
			if err := saveRecord(s.stateFile, rec); err != nil {
				log.Printf("core: leftover record: %v", err)
			}
		}
	}
	return &before
}

// recordStarted samples the rules while the spawned core (done) runs and adds the new ones of
// sing-tun's shape to the record. It returns when the polls are over or the core has exited.
func (s *SingBox) recordStarted(path string, before *ruleSnapshot, done <-chan struct{}) {
	start := time.Now()
	for _, at := range recordPolls {
		select {
		case <-done:
			return
		case <-time.After(time.Until(start.Add(at))):
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		now := snapshotRules(ctx)
		cancel()
		s.mergeRecord(path, before, now.rules, done)
	}
}

// mergeRecord adds the rules in now that were not in before. Only a family whose "before" was read
// is diffed: without it every rule of that family would look new.
func (s *SingBox) mergeRecord(path string, before *ruleSnapshot, now map[string]kernelRule, done <-chan struct{}) {
	s.recMu.Lock()
	defer s.recMu.Unlock()
	select {
	case <-done:
		return // the core is gone: its clean exit removed what it added, or a cleanup owns it now
	default:
	}
	rec, err := loadRecord(path)
	if err != nil {
		rec = &leftoverRecord{}
	}
	have := make(map[string]bool, len(rec.Rules))
	for _, r := range rec.Rules {
		have[r.key()] = true
	}
	added := false
	for k, r := range now {
		if _, old := before.rules[k]; old || !before.fams[r.Family] || have[k] || !singTunPref(r.Pref) {
			continue
		}
		rec.Rules = append(rec.Rules, r)
		have[k] = true
		added = true
	}
	if !added {
		if _, err := os.Stat(path); err == nil {
			return
		}
	}
	if err := saveRecord(path, rec); err != nil {
		log.Printf("core: leftover record: %v", err)
	}
}

// LeftoverReport lists what CleanupLeftovers removed (or why it did nothing).
type LeftoverReport struct {
	NFTTables []string // "inet sing-box"
	Rules     []string // kernelRule.String()
	Tables    []string // "ipv4 table 1910314524"
	// FromRecord is true when the rules came from the start record, false for the fallback match.
	FromRecord bool
	// Skipped says why nothing was examined ("" when the cleanup ran).
	Skipped string
}

// Empty reports whether nothing was removed.
func (r LeftoverReport) Empty() bool {
	return len(r.NFTTables) == 0 && len(r.Rules) == 0 && len(r.Tables) == 0
}

func (r LeftoverReport) String() string {
	var parts []string
	if len(r.NFTTables) > 0 {
		parts = append(parts, "nft table "+strings.Join(r.NFTTables, ", "))
	}
	if len(r.Rules) > 0 {
		how := "matched as sing-box's redirect rule"
		if r.FromRecord {
			how = "recorded at the core's start"
		}
		parts = append(parts, fmt.Sprintf("%d ip rule(s) %s (%s)", len(r.Rules), how, strings.Join(r.Rules, "; ")))
	}
	if len(r.Tables) > 0 {
		parts = append(parts, "route "+strings.Join(r.Tables, ", "))
	}
	return strings.Join(parts, "; ")
}

// CleanupLeftovers removes the kernel state a dead sing-box left behind: its nftables table and the
// ip rules it installed (with their loopback-only tables). protected holds the routing tables WayHop's
// own kernel plane uses; a rule looking one of them up is never removed. It does nothing when a
// sing-box process is alive, this supervisor's or any other, and holds the supervisor's lock
// throughout so no start can interleave. Every removal is logged.
func (s *SingBox) CleanupLeftovers(ctx context.Context, protected map[int]bool) (LeftoverReport, error) {
	var rep LeftoverReport
	if !leftoverSupported {
		rep.Skipped = "not Linux"
		return rep, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.aliveLocked() || leftoverProcAlive(filepath.Base(s.bin)) || leftoverProcAlive("sing-box") {
		rep.Skipped = "a sing-box process is running"
		return rep, nil
	}
	s.recMu.Lock()
	defer s.recMu.Unlock()
	var errs []error

	// 1. The nftables table: the redirect to the dead port and the DNS DNAT.
	if out, err := leftoverRun(ctx, "nft", "list", "tables"); err == nil {
		present := make(map[string]bool)
		for _, line := range strings.Split(out, "\n") {
			if f := strings.Fields(line); len(f) == 3 && f[0] == "table" && f[1] == "inet" {
				present[f[2]] = true
			}
		}
		for _, name := range singTunNFTTables {
			if !present[name] {
				continue
			}
			if _, err := leftoverRun(ctx, "nft", "delete", "table", "inet", name); err != nil {
				errs = append(errs, fmt.Errorf("nft delete table inet %s: %w", name, err))
				continue
			}
			log.Printf("core: removed nft table inet %s that a dead sing-box left behind", name)
			rep.NFTTables = append(rep.NFTTables, "inet "+name)
		}
	}

	// 2. The ip rules.
	current := snapshotRules(ctx).rules
	var victims []kernelRule
	var remaining []kernelRule
	rec, recErr := loadRecord(s.stateFile)
	if s.stateFile != "" && recErr == nil {
		rep.FromRecord = true
		for _, r := range rec.Rules {
			if _, live := current[r.key()]; !live {
				continue // already gone
			}
			if protected[r.table()] {
				log.Printf("core: recorded %s looks up WayHop's own routing table; left in place", r)
				continue
			}
			victims = append(victims, r)
		}
	} else {
		if recErr != nil && !errors.Is(recErr, os.ErrNotExist) {
			log.Printf("core: leftover record unreadable, using the strict match: %v", recErr)
		}
		for _, r := range current {
			t := r.table()
			if r.Pref >= 100 || t == 0 || t >= 253 && t <= 255 || protected[t] {
				continue
			}
			routes, err := leftoverRun(ctx, "ip", r.Family, "route", "show", "table", strconv.Itoa(t))
			if err != nil || !loopbackLocalsOnly(routes) {
				continue
			}
			victims = append(victims, r)
		}
	}
	// others is how many rules of a priority are not the core's.
	others := make(map[string]int, len(current))
	for _, r := range current {
		others[r.Family+" "+strconv.Itoa(r.Pref)]++
	}
	for _, r := range victims {
		others[r.Family+" "+strconv.Itoa(r.Pref)]--
	}
	flush := make(map[string]kernelRule)
	for _, r := range victims {
		args := append([]string{r.Family, "rule", "del", "priority", strconv.Itoa(r.Pref)}, strings.Fields(r.Spec)...)
		_, err := leftoverRun(ctx, "ip", args...)
		if err != nil && others[r.Family+" "+strconv.Itoa(r.Pref)] == 0 {
			// BusyBox's ip takes no table number above 1023 (the core's is 2022). The priority names the
			// rule as well while every rule there is the core's: each of its starts that ended in a kill
			// leaves one at priority 1, with a table number of its own.
			_, err = leftoverRun(ctx, "ip", args[:5]...)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("delete %s: %w", r, err))
			remaining = append(remaining, r)
			continue
		}
		log.Printf("core: removed %s that a dead sing-box left behind", r)
		rep.Rules = append(rep.Rules, r.String())
		if t := r.table(); t != 0 && !(t >= 253 && t <= 255) {
			flush[r.Family+" "+strconv.Itoa(t)] = r
		}
	}

	// 3. The tables those rules looked up, when they hold only loopback local routes (an emptied
	// table, such as the TUN's once its device is gone, needs nothing).
	for _, r := range flush {
		t := strconv.Itoa(r.table())
		routes, err := leftoverRun(ctx, "ip", r.Family, "route", "show", "table", t)
		if err != nil || !loopbackLocalsOnly(routes) {
			continue
		}
		if _, err := leftoverRun(ctx, "ip", r.Family, "route", "flush", "table", t); err != nil {
			errs = append(errs, fmt.Errorf("flush table %s: %w", t, err))
			continue
		}
		v := "ipv4"
		if r.Family == "-6" {
			v = "ipv6"
		}
		log.Printf("core: flushed %s table %s that a dead sing-box left behind", v, t)
		rep.Tables = append(rep.Tables, v+" table "+t)
	}

	// 4. The record now holds only what could not be removed.
	if s.stateFile != "" && recErr == nil {
		if len(remaining) == 0 {
			if err := os.Remove(s.stateFile); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, fmt.Errorf("remove %s: %w", s.stateFile, err))
			}
		} else if err := saveRecord(s.stateFile, &leftoverRecord{Rules: remaining}); err != nil {
			errs = append(errs, err)
		}
	}
	return rep, errors.Join(errs...)
}

// loopbackLocalsOnly reports whether a route listing holds nothing but `local <loopback> dev <iface>`
// routes, IPv4 or IPv6, and at least one.
func loopbackLocalsOnly(routes string) bool {
	n := 0
	for _, line := range strings.Split(routes, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < 4 || f[0] != "local" || f[2] != "dev" {
			return false
		}
		addr := strings.TrimSuffix(strings.TrimSuffix(f[1], "/32"), "/128")
		if addr != "::1" && !strings.HasPrefix(addr, "127.") {
			return false
		}
		n++
	}
	return n > 0
}
