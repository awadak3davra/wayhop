package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"wayhop/internal/atomicfile"
)

// paneldnsmasq.go keeps the panel's names in Entware's dnsmasq on KeeneticOS too. A Keenetic whose
// LAN asks Entware's dnsmasq (NDM's "dns-proxy filter engine opkg", the setup WayHop's own policy file
// works with) never consults NDM's `ip host` lines: on such a KN-3812 (19.12) wayhop.lan did not
// resolve for any device although panelndmhost.go had written its line, so a browser could not reach
// the certificate's name and stayed on plain HTTP. The same names are therefore kept as host-record
// lines in a drop-in of dnsmasq's conf-dir, written only when they change. dnsmasq reads its
// configuration only when it starts, so a change restarts it: checked first with --test, and put back
// (with a second restart) when dnsmasq does not answer afterwards.

// keeneticPanelHostsConf is the drop-in that holds the panel's names.
const keeneticPanelHostsConf = keeneticConfDir + "/wayhop-panel.conf"

// panelDnsmasq is that drop-in; its functions are variables for tests.
type panelDnsmasq struct {
	path    string
	confDir func() bool                     // dnsmasq's configuration reads the drop-in's directory
	running func() bool                     // a dnsmasq process is up (none: the file waits for its start)
	test    func(ctx context.Context) error // dnsmasq --test over the whole configuration
	restart func(ctx context.Context) error
	alive   func(ctx context.Context) error // dnsmasq answers on 127.0.0.1:53
	// lock keeps the restart out of an Apply's own dnsmasq restart and its checks. nil: no lock.
	lock func(ctx context.Context) (unlock func(), ok bool)
	// refused is the content dnsmasq did not take at refusedAt: not tried again for panelDnsmasqAgain.
	refused   string
	refusedAt time.Time
	now       func() time.Time // nil: time.Now
}

func newPanelDnsmasq(lock func(ctx context.Context) (func(), bool)) *panelDnsmasq {
	return &panelDnsmasq{
		path:    keeneticPanelHostsConf,
		confDir: func() bool { return dnsmasqReadsDir(keeneticMainConf, keeneticConfDir) },
		running: func() bool { return processRunning("dnsmasq") },
		test: func(ctx context.Context) error {
			out, err := keeneticDnsmasqTest(ctx)
			if err != nil {
				return fmt.Errorf("%w: %s", err, strings.TrimSpace(out))
			}
			return nil
		},
		restart: keeneticDnsmasqServiceRestart,
		alive:   waitKeeneticAlive,
		lock:    lock,
	}
}

// dnsmasqReadsDir reports whether the dnsmasq configuration at conf has a conf-dir line for dir.
func dnsmasqReadsDir(conf, dir string) bool {
	b, err := os.ReadFile(conf)
	if err != nil {
		return false
	}
	for _, ln := range strings.Split(string(b), "\n") {
		v, ok := strings.CutPrefix(strings.TrimSpace(ln), "conf-dir=")
		if !ok {
			continue
		}
		v, _, _ = strings.Cut(v, ",")
		if filepath.Clean(strings.TrimSpace(v)) == filepath.Clean(dir) {
			return true
		}
	}
	return false
}

// processRunning reports whether a process named comm runs (Linux /proc; false elsewhere).
func processRunning(comm string) bool {
	comms, _ := filepath.Glob("/proc/[0-9]*/comm")
	for _, c := range comms {
		if b, err := os.ReadFile(c); err == nil && strings.TrimSpace(string(b)) == comm {
			return true
		}
	}
	return false
}

// panelDnsmasqContent is the drop-in for want (name -> address); "" when there is nothing to answer.
// Only well-formed names and addresses are written, so nothing else can become a dnsmasq option.
func panelDnsmasqContent(want map[string]string) string {
	names := make([]string, 0, len(want))
	for n, a := range want {
		if panelNDMHostName(n) && net.ParseIP(a) != nil {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return ""
	}
	slices.Sort(names)
	var b strings.Builder
	b.WriteString("# WayHop: the panel's names (Settings > Panel HTTPS). Rewritten by WayHop; edits are lost.\n")
	for _, n := range names {
		fmt.Fprintf(&b, "host-record=%s,%s\n", n, net.ParseIP(want[n]))
	}
	return b.String()
}

// has reports whether the drop-in is on disk (a switched-off state still owes its removal).
func (d *panelDnsmasq) has() bool {
	if d == nil {
		return false
	}
	_, err := os.Stat(d.path)
	return err == nil
}

// panelDnsmasqWait bounds one sync's restart and checks. panelDnsmasqAgain is how long content dnsmasq
// did not take is left alone: a round comes every hour, and each try is two writes to the flash and,
// for a dnsmasq that takes the file but does not answer, two restarts of the home's DNS.
const (
	panelDnsmasqWait  = 30 * time.Second
	panelDnsmasqAgain = 24 * time.Hour
)

// sync makes the drop-in answer want and reports whether dnsmasq was restarted with a change.
func (d *panelDnsmasq) sync(ctx context.Context, want map[string]string) (changed bool, err error) {
	if d == nil {
		return false, nil
	}
	content := panelDnsmasqContent(want)
	if content == "" {
		d.refused = "" // HTTPS was switched off: switching it on again tries at once
	}
	old, err := os.ReadFile(d.path)
	existed := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if content == "" && !existed || existed && string(old) == content {
		return false, nil
	}
	clock := d.now
	if clock == nil {
		clock = time.Now
	}
	if content != "" && content == d.refused && clock().Sub(d.refusedAt) < panelDnsmasqAgain {
		return false, nil
	}
	put := func(b []byte, present bool) error {
		if !present {
			if err := os.Remove(d.path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			return nil
		}
		return atomicfile.WriteOutsideDir(d.path, b, 0o644) // dnsmasq reads every file of this directory
	}
	// A dnsmasq that does not read the directory would never see the file: write none (and take
	// ours away), and leave the names to NDM.
	if !d.confDir() {
		if existed {
			return false, put(nil, false)
		}
		return false, nil
	}
	if d.lock != nil {
		unlock, ok := d.lock(ctx)
		if !ok {
			return false, errors.New("an Apply is running: the names go to dnsmasq on the next round")
		}
		defer unlock()
	}
	if err := put([]byte(content), content != ""); err != nil {
		return false, err
	}
	// Not running: the file is read when it starts, and nothing is started here.
	if !d.running() {
		return true, nil
	}
	restore := func() error { return put(old, existed) }
	ctx, cancel := context.WithTimeout(ctx, panelDnsmasqWait)
	defer cancel()
	if err := d.test(ctx); err != nil {
		if content == "" {
			// Taking the names out broke nothing: another file is refused. Ours stays away, and the
			// running dnsmasq is left alone, as its restart would end the home's DNS.
			return true, fmt.Errorf("the panel's names are removed, but dnsmasq refuses its configuration and was not restarted: %v", err)
		}
		d.refused, d.refusedAt = content, clock()
		return false, errors.Join(fmt.Errorf("dnsmasq refused the panel's names (tried again in a day): %v", err), restore())
	}
	err = d.restart(ctx)
	if err == nil {
		err = d.alive(ctx)
	}
	if err != nil {
		d.refused, d.refusedAt = content, clock()
		errs := errors.Join(fmt.Errorf("dnsmasq did not come back with the panel's names (tried again in a day): %v", err), restore(), d.restart(ctx))
		if aerr := d.alive(ctx); aerr != nil {
			errs = errors.Join(errs, fmt.Errorf("dnsmasq did not answer after the previous file was put back: %v", aerr))
		}
		return false, errs
	}
	return true, nil
}
