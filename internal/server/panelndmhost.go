package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// panelndmhost.go is panelhosts.go for KeeneticOS: the panel's names answered by the router's own
// resolver. NDM has no hosts directory; its static DNS records are `ip host <name> <address>` lines
// of its running configuration. WayHop keeps one such line per name, at the home bridge's address,
// sends the changes through the same path as a native Apply (runExactKeeneticCommand: ndmc, or the
// router's local RCI when ndmc cannot start), and saves the configuration only when a line changed,
// so a router writes its flash once, not on every round.
//
// Only lines for the names WayHop manages are touched: the panel's public name and wayhop.lan, and
// after a rename or a switch-off the names it managed before. A line the operator wrote for any other
// name is never read as ours.
//
// The lines are saved in the router's configuration, so they outlive the daemon: HTTPS switched off
// while it was stopped, or WayHop removed (`wayhop routing-off`). The names WayHop wrote lines for are
// therefore kept in a small file beside the certificate (panelNDMNamesFile), written only when that
// set changes, and read back by the next run, which removes what is no longer wanted.

// panelNDMNamesFile lists, one per line, the names WayHop keeps NDM lines for.
const panelNDMNamesFile = "ndm-host-names"

// panelNDMHost is the KeeneticOS side of the panel's DNS record; its functions are variables for tests.
type panelNDMHost struct {
	run  func(ctx context.Context, command string) (string, error) // one NDM command
	read func(ctx context.Context) (string, error)                 // the running configuration
	// dir is where panelNDMNamesFile lives ("" keeps the names in memory only).
	dir func() string
	// managed is the names WayHop has written lines for, kept so a renamed or switched-off name's
	// line is removed; loaded from the file on first use.
	managed []string
	loaded  bool
	// unsaved says a changed line is in the running configuration only: its save failed and is owed.
	unsaved bool
	// dnsmasq keeps the same names in Entware's dnsmasq, which a LAN asking it never sees NDM's lines
	// through (paneldnsmasq.go). nil: NDM only.
	dnsmasq *panelDnsmasq
}

func newPanelNDMHost(dir func() string) *panelNDMHost {
	return &panelNDMHost{
		run: func(ctx context.Context, command string) (string, error) {
			return runExactKeeneticCommand(ctx, "", exactKeeneticNDMCPath, "-c", command)
		},
		read: readKeeneticRunningConfig,
		dir:  dir,
	}
}

// namesPath is the file of managed names, "" where there is none.
func (k *panelNDMHost) namesPath() string {
	if k.dir == nil {
		return ""
	}
	if d := k.dir(); d != "" {
		return filepath.Join(d, panelNDMNamesFile)
	}
	return ""
}

// load adds the names a previous run wrote lines for. Only well-formed host names are taken, so a
// damaged file cannot turn into an NDM command.
func (k *panelNDMHost) load() {
	if k.loaded {
		return
	}
	k.loaded = true
	p := k.namesPath()
	if p == "" {
		return
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return
	}
	for _, n := range strings.Fields(string(b)) {
		n = strings.ToLower(n)
		if panelNDMHostName(n) && !slices.Contains(k.managed, n) {
			k.managed = append(k.managed, n)
		}
	}
}

// store writes the managed names when they changed; an empty set removes the file.
func (k *panelNDMHost) store(before []string) error {
	p := k.namesPath()
	if p == "" || slices.Equal(before, k.managed) {
		return nil
	}
	if len(k.managed) == 0 {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return writeFileAtomic(p, []byte(strings.Join(k.managed, "\n")+"\n"), 0o600)
}

// panelNDMHostName reports a name safe to put in an `ip host` command: lowercase letters, digits,
// hyphens and dots, at least one dot.
func panelNDMHostName(n string) bool {
	if len(n) == 0 || len(n) > 253 || !strings.Contains(n, ".") {
		return false
	}
	for _, r := range n {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

// panelNDMHostLines are the running configuration's `ip host` lines, name -> addresses.
func panelNDMHostLines(running string) map[string][]string {
	out := map[string][]string{}
	for _, ln := range strings.Split(running, "\n") {
		f := strings.Fields(ln)
		if len(f) == 4 && f[0] == "ip" && f[1] == "host" {
			name := strings.ToLower(strings.TrimSuffix(f[2], "."))
			out[name] = append(out[name], f[3])
		}
	}
	return out
}

// panelNDMHomeAddr is the address NDM answers the names with: the home bridge's (br0 is NDM's
// Bridge0, the home segment), else the first LAN address. nil: none, or a home bridge that is down or
// has no address yet: another segment's must not be saved for every device meanwhile.
func panelNDMHomeAddr(ifaces []panelIface) net.IP {
	for _, i := range ifaces {
		if i.name != "br0" {
			continue
		}
		has := false
		for _, ip := range i.addrs {
			if v4 := ip.To4(); v4 != nil {
				if i.up && v4.IsPrivate() {
					return v4
				}
				has = true
			}
		}
		if !i.up || !has {
			return nil
		}
	}
	if lan := panelLANAddrs(ifaces); len(lan) > 0 {
		return lan[0]
	}
	return nil
}

// sync makes NDM answer names with addr (or nothing, for empty names) and reports whether it changed
// anything. A failed command stops the round; the next round starts again from what NDM holds. Names
// without an address leave everything as it is: the LAN is not up, or could not be read. Taken for a
// switch-off, that removed the lines, and the next round saved the configuration again to put them back.
func (k *panelNDMHost) sync(ctx context.Context, names []string, addr net.IP) (changed bool, err error) {
	if k == nil || len(names) > 0 && addr == nil {
		return false, nil
	}
	k.load()
	want := map[string]string{}
	for _, n := range names {
		want[n] = addr.String()
	}
	// dnsmasq first and on its own: a refused NDM command must not keep the names from the resolver
	// the LAN actually asks.
	if dm, err := k.dnsmasq.sync(ctx, want); err != nil {
		log.Printf("panel DNS record (dnsmasq): %v", err)
	} else if dm {
		log.Printf("panel DNS record (dnsmasq): %s now answers %d name(s)", k.dnsmasq.path, len(want))
	}
	running, err := k.read(ctx)
	if err != nil {
		return false, fmt.Errorf("panel DNS record (NDM): reading the configuration: %w", err)
	}
	have := panelNDMHostLines(running)
	var cmds []string
	// Lines of names managed before, or of a managed name at another address, go first; each name
	// once, though it is usually both managed before and managed now.
	check := append(slices.Clone(k.managed), names...)
	slices.Sort(check)
	for _, n := range slices.Compact(check) {
		for _, a := range have[n] {
			if want[n] != a {
				cmds = append(cmds, "no ip host "+n+" "+a)
			}
		}
	}
	for _, n := range names {
		if w := want[n]; w != "" && !slices.Contains(have[n], w) {
			cmds = append(cmds, "ip host "+n+" "+w)
		}
	}
	cmds = slices.Compact(cmds)
	if len(cmds) > 0 {
		// The names are noted before the first command: NDM may take one line and refuse the next (it
		// holds 64), and a line nobody noted would outlive the switch-off.
		before := slices.Clone(k.managed)
		for _, n := range names {
			if !slices.Contains(k.managed, n) {
				k.managed = append(k.managed, n)
			}
		}
		k.keep(before)
	}
	for _, c := range cmds {
		out, err := k.run(ctx, c)
		if err != nil {
			return changed, fmt.Errorf("panel DNS record (NDM): %q: %w", c, err)
		}
		if exactKeeneticSemanticFailure(out) {
			return changed, fmt.Errorf("panel DNS record (NDM): %q was refused", c)
		}
		changed, k.unsaved = true, true
	}
	if k.unsaved {
		out, err := k.run(ctx, exactKeeneticSaveCommand)
		if err == nil && exactKeeneticSemanticFailure(out) {
			err = fmt.Errorf("%q was refused", exactKeeneticSaveCommand)
		}
		if err != nil {
			// The names stay noted: a removed line comes back with a reboot until the save is made.
			return changed, fmt.Errorf("panel DNS record (NDM) set, but the configuration was not saved (it holds until a reboot): %w", err)
		}
		k.unsaved = false
	}
	before := slices.Clone(k.managed)
	k.managed = slices.Clone(names)
	k.keep(before)
	return changed, nil
}

// keep is store with its failure logged: the records themselves are in place either way.
func (k *panelNDMHost) keep(before []string) {
	if err := k.store(before); err != nil {
		log.Printf("panel DNS record (NDM): keeping the list of its names: %v", err)
	}
}

// idle reports a switched-off state with nothing of ours left in NDM, where a round needs no read.
func (k *panelNDMHost) idle() bool {
	if k == nil {
		return true
	}
	k.load()
	return len(k.managed) == 0 && !k.unsaved && !k.dnsmasq.has()
}
