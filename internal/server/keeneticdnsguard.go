package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"wayhop/internal/atomicfile"
	"wayhop/internal/pbr"
)

// keeneticdnsguard.go guards the restart of Entware dnsmasq that a Keenetic fast-mode Apply makes for
// its wayhop-policy.conf: the real configuration is tested first, and after the restart dnsmasq has to
// run and resolve a real name through 127.0.0.1:53 within keeneticDNSGuardWait, or the previous
// policy file is put back, dnsmasq restarted with it, and the step fails.

var (
	keeneticDNSGuardWait = 10 * time.Second
	keeneticDNSGuardPoll = 200 * time.Millisecond
	// keeneticDnsmasqServicePresent is a variable so fake-runner tests need no router filesystem.
	keeneticDnsmasqServicePresent = func() bool {
		_, err := os.Stat(keeneticDnsmasqInitScript)
		return err == nil
	}
)

// reloadKeeneticDnsmasqWith is reloadKeeneticDnsmasq with a function-shaped runner for tests.
func reloadKeeneticDnsmasqWith(ctx context.Context, run keeneticToolRun) error {
	if !keeneticDnsmasqServicePresent() {
		return fmt.Errorf("%w: dnsmasq service script is absent", errExactProductionKernelApply)
	}
	// To its end, as restartKeeneticService: the runner has its own limit.
	if _, err := run(context.WithoutCancel(ctx), "", executionToolShell, keeneticDnsmasqInitScript, "restart"); err != nil {
		return fmt.Errorf("%w: dnsmasq restart: %v", errExactProductionKernelApply, err)
	}
	return nil
}

// keeneticDNSHealthy is dnsmasq running and answering the policy file's canary on 127.0.0.1:53, and, when upstream is set (it
// resolved a real name before the install), a fresh external name resolved through it.
func keeneticDNSHealthy(ctx context.Context, upstream bool) error {
	// The canary: the answer only a dnsmasq that loaded the policy file gives (HUNT-K #10, #11).
	if err := fastDNSAlive(ctx, true); err != nil {
		return err
	}
	if !upstream {
		return nil
	}
	return fastDNSUpstream(ctx)
}

// waitKeeneticAlive polls for any answer of dnsmasq on 127.0.0.1:53 for keeneticDNSGuardWait.
func waitKeeneticAlive(ctx context.Context) error {
	deadline := time.Now().Add(keeneticDNSGuardWait)
	for {
		err := fastDNSAlive(ctx, false)
		if err == nil || !time.Now().Before(deadline) || ctx.Err() != nil {
			return err
		}
		select {
		case <-ctx.Done():
		case <-time.After(keeneticDNSGuardPoll):
		}
	}
}

// waitKeeneticDNS polls keeneticDNSHealthy until it passes or keeneticDNSGuardWait is over.
func waitKeeneticDNS(ctx context.Context, upstream bool) error {
	deadline := time.Now().Add(keeneticDNSGuardWait)
	for {
		err := keeneticDNSHealthy(ctx, upstream)
		if err == nil {
			return nil
		}
		if !time.Now().Before(deadline) || ctx.Err() != nil {
			return fmt.Errorf("dnsmasq did not answer through 127.0.0.1:53 within %s of its restart: %v", keeneticDNSGuardWait, err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(keeneticDNSGuardPoll):
		}
	}
}

// keeneticPolicyFile is the policy file as it was before an install: its content, or that there was none.
type keeneticPolicyFile struct {
	content []byte
	existed bool
}

// readKeeneticPolicy reads the policy file the next install replaces. A read error other than absence
// is returned: the rollback must not believe there was nothing.
var readKeeneticPolicy = func() (keeneticPolicyFile, error) {
	b, err := os.ReadFile(keeneticPBRDnsmasqConfPath)
	switch {
	case err == nil:
		return keeneticPolicyFile{content: b, existed: true}, nil
	case os.IsNotExist(err):
		return keeneticPolicyFile{}, nil
	default:
		return keeneticPolicyFile{}, err
	}
}

// writeKeeneticPolicy puts a policy file in place (Apply's rollback writes "none" by removing it).
var writeKeeneticPolicy = func(p keeneticPolicyFile) error {
	if !p.existed {
		if err := os.Remove(keeneticPBRDnsmasqConfPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return atomicfile.WriteOutsideDir(keeneticPBRDnsmasqConfPath, p.content, keeneticPBRConfPerm)
}

// keeneticBackoutPolicy is what the post-install watch writes when dnsmasq stalls: the previous working
// file's name mappings with the INSTALLED plan's fail-closed server= pins (HUNT-K #4: the kernel plane
// stays the new one, so a newly kill-switched name must not resolve by an ordinary upstream; a pin
// only the previous plan had is dropped with it). With no previous file, the installed file without
// its other names' ipset= lines. Never no file: removing it would drop every pin.
//
// A pinned name keeps the INSTALLED plan's ipset= line, whatever the previous file said of it or of a
// name under it: the pin alone still answers the name, and an address that enters no kill-switched set
// is marked by nothing and leaves by the provider, after the last back-out until the next Apply.
func keeneticBackoutPolicy(previous keeneticPolicyFile, installed []byte) []byte {
	var b strings.Builder
	lines := strings.SplitAfter(string(installed), "\n")
	pinned := keeneticPinnedNames(lines)
	if previous.existed {
		for _, line := range strings.SplitAfter(string(previous.content), "\n") {
			if !keeneticPinLine(line) {
				b.WriteString(keeneticIpsetLine(line, func(name string) bool { return !underName(name, pinned) }))
			}
		}
		if s := b.String(); s != "" && !strings.HasSuffix(s, "\n") {
			b.WriteString("\n")
		}
	}
	for _, line := range lines {
		if strings.HasPrefix(line, "ipset=") {
			line = keeneticIpsetLine(line, func(name string) bool { return pinned[name] })
		} else if previous.existed && !keeneticPinLine(line) {
			continue
		}
		b.WriteString(line)
	}
	return []byte(b.String())
}

// keeneticPinnedNames is the names of the policy file's kill-switch pins. The file's other server=
// lines (FakeIP's, and the usual servers for names under them) come under headers of their own.
func keeneticPinnedNames(lines []string) map[string]bool {
	pinned := map[string]bool{}
	section := false
	for _, line := range lines {
		if strings.HasPrefix(line, "#") {
			section = strings.HasPrefix(line, "# Kill switch:")
			continue
		}
		names, _, ok := keeneticNamesLine(line, "server=/")
		if !section || !ok {
			continue
		}
		for _, name := range names {
			pinned[name] = true
		}
	}
	return pinned
}

// keeneticNamesLine splits a "<head>a/b/<rest>" line into its names and "/<rest>".
func keeneticNamesLine(line, head string) (names []string, rest string, ok bool) {
	body, ok := strings.CutPrefix(line, head)
	i := strings.LastIndexByte(body, '/')
	if !ok || i < 0 {
		return nil, "", false
	}
	return strings.Split(body[:i], "/"), body[i:], true
}

// keeneticIpsetLine is an ipset= line with only the names keep takes, "" when none is left. Any other
// line is returned as it is.
func keeneticIpsetLine(line string, keep func(string) bool) string {
	names, rest, ok := keeneticNamesLine(line, "ipset=/")
	if !ok {
		return line
	}
	var kept []string
	for _, name := range names {
		if keep(name) {
			kept = append(kept, name)
		}
	}
	if len(kept) == 0 {
		return ""
	}
	return "ipset=/" + strings.Join(kept, "/") + rest
}

// underName reports a name that is one of names or a name under one, as dnsmasq matches them.
func underName(name string, names map[string]bool) bool {
	for {
		if names[name] {
			return true
		}
		_, parent, ok := strings.Cut(name, ".")
		if !ok {
			return false
		}
		name = parent
	}
}

// keeneticPinLine is a line of the policy file's kill-switch sections (pbr DnsmasqIpsetConfig): a
// header, a server= pin, or a refusal (an address= line without an address, pbr refuse.go: the core
// guard's form refuses the names of kill-switched lists it blocks). The file has no other server=
// lines, and its only other address= line is the canary, which carries an address.
func keeneticPinLine(line string) bool {
	return strings.HasPrefix(line, "server=") || strings.HasPrefix(line, "# Kill switch:") || pbr.IsRefusalLine(line)
}

// keeneticPolicyReload restarts dnsmasq for the policy file an Apply outside fast mode has just written,
// after dnsmasq has checked it. A dnsmasq built without ipset, or one that refuses a line, does not start
// again, and the LAN is left without DNS: then the file it replaced (before) goes back, the running
// dnsmasq is not touched and the step fails, so the Apply rolls back. A refused file that was there
// already is not this Apply's doing: dnsmasq keeps running with what it has read. Without the service
// script nothing is restarted, so there is nothing to check.
func (s *Server) keeneticPolicyReload(ctx context.Context, run keeneticToolRun, before keeneticPolicyFile, conf []byte) error {
	if !s.config().Demo && keeneticDnsmasqServicePresent() {
		if _, err := run(ctx, "", executionToolDnsmasq, "--test", "-C", keeneticMainConf); err != nil {
			if before.existed && bytes.Equal(before.content, conf) {
				log.Printf("apply: dnsmasq refuses its configuration, so it was not restarted: %v", err)
				return nil
			}
			return errors.Join(fmt.Errorf("dnsmasq rejected the new policy and was not restarted (a dnsmasq without ipset support refuses it: install dnsmasq-full): %v", err),
				writeKeeneticPolicy(before))
		}
	}
	if err := reloadKeeneticDnsmasqWith(ctx, run); err != nil {
		s.keeneticNamesUnread.Store(true)
		log.Printf("apply: domain sets will fill only after the resolver restarts: %v", err)
	}
	return nil
}

// reloadKeeneticDnsmasqGuarded checks the real Entware configuration with the new policy file, restarts
// dnsmasq and waits for it to answer. A refused test puts the previous file back without a restart
// (the running dnsmasq never read the new one); a failed restart or no answer puts it back and
// restarts again. Every failure is returned, so the Apply step fails and rolls back.
func reloadKeeneticDnsmasqGuarded(ctx context.Context, run keeneticToolRun, restore func() error, upstream bool) error {
	if restore == nil {
		restore = func() error { return errors.New("no previous dnsmasq policy was saved") }
	}
	if _, err := run(ctx, "", executionToolDnsmasq, "--test", "-C", keeneticMainConf); err != nil {
		return errors.Join(fmt.Errorf("dnsmasq rejected the new policy: %v", err), restore())
	}
	back := func(cause error) error {
		err := errors.Join(cause, restore(), reloadKeeneticDnsmasqWith(ctx, run))
		// The rollback's restart is checked too: dnsmasq answering at all, whatever file;
		// a caller that finds it silent owes the loop a restart.
		if aliveErr := waitKeeneticAlive(ctx); aliveErr != nil {
			err = errors.Join(err, fmt.Errorf("dnsmasq did not answer after the previous policy was put back: %v", aliveErr))
		}
		return err
	}
	if err := reloadKeeneticDnsmasqWith(ctx, run); err != nil {
		return back(err)
	}
	if err := waitKeeneticDNS(ctx, upstream); err != nil {
		return back(err)
	}
	return nil
}
