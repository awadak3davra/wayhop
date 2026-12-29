package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"time"

	"wayhop/internal/atomicfile"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// Fast mode puts the lists' names into the kernel through dnsmasq, which the plain package OpenWrt comes
// with cannot do; dnsmasq-full can. The panel used to give two commands for it, remove and install. Between
// the two the router has no DNS, and one whose own resolver was dnsmasq alone could not download the second.
// So the panel does it: downloads first, swaps, looks whether DNS answers, and puts the old one back if not.

const (
	dnsFull     = "dnsmasq-full"
	dnsProgram  = "/usr/sbin/dnsmasq"
	dnsFullRoom = 3 << 20 // with the libraries it brings, some 1.5 MB unpacked

	// fixDnsmasqFull is what the panel offers beside a list or a finding that needs it.
	fixDnsmasqFull = "install_dnsmasq_full"
)

// How the swap failed. After all but the last the router's DNS is as it was.
const (
	dnsFailedRoom    = "room"
	dnsFailedInstall = "install" // not downloaded
	dnsFailedBusy    = "busy"    // an Apply holds the router's settings
	dnsFailedBack    = "back"    // the new one was refused or did not serve, and the old one is there
	dnsFailedLost    = "lost"    // neither answers
)

// dnsFullJob is the swap under way, or how the last one ended, and whose package the dnsmasq program is.
type dnsFullJob struct {
	nativeWG
	of, owner string // owner of the program dnsmasqIdentity calls of

	closing  bool          // the daemon is stopping
	swapping chan struct{} // closed when the swap under way is over
}

// dnsFullInstead names the package WayHop can put dnsmasq-full in the place of: OpenWrt's dnsmasq, or its
// build with DHCPv6. "" when there is nothing to do, or nothing WayHop could do.
func (s *Server) dnsFullInstead(ctx context.Context) string {
	if s.config().Demo || s.detectedPlatform() != platform.OpenWrt || s.updater == nil ||
		len(s.updater.PMRefreshArgv()) == 0 || s.dnsmasqNftset(ctx) >= 0 {
		return ""
	}
	switch from := s.dnsmasqPackage(ctx); from {
	case "dnsmasq", "dnsmasq-dhcpv6":
		return from
	}
	return ""
}

// dnsFullOffered says the panel is to offer the swap: it can be done, and is not being done.
func (s *Server) dnsFullOffered(ctx context.Context) bool {
	busy, _ := s.dnsFull.state()
	return !busy && s.dnsFullInstead(ctx) != ""
}

// dnsmasqPackage is the package that owns the dnsmasq program, "" when none does or the package manager did
// not say. The answer is kept for as long as the program stays: asking takes a router a second.
func (s *Server) dnsmasqPackage(ctx context.Context) string {
	j, of := &s.dnsFull, dnsmasqIdentity()
	j.mu.Lock()
	defer j.mu.Unlock()
	if of == "" || j.of != of {
		owner, known := s.updater.PackageOf(ctx, dnsProgram)
		if !known {
			return ""
		}
		j.of, j.owner = of, owner
	}
	return j.owner
}

// handleDnsmasqFullState answers GET /api/native/dnsmasq: whether the swap is offered, runs, and how the last
// one ended.
func (s *Server) handleDnsmasqFullState(w http.ResponseWriter, r *http.Request) {
	busy, failed := s.dnsFull.state()
	writeJSON(w, http.StatusOK, map[string]any{
		"offer": s.dnsFullOffered(r.Context()), "busy": busy, "failed": failed,
	})
}

// handleDnsmasqFull answers POST /api/native/dnsmasq. The answer comes before the work: a browser that opened
// the panel by name may not reach it while DNS is away, so it asks the state until the end.
func (s *Server) handleDnsmasqFull(w http.ResponseWriter, r *http.Request) {
	if !pmMu.TryLock() {
		writeErr(w, http.StatusConflict, "another package operation is running; try again when it finishes")
		return
	}
	from := s.dnsFullInstead(r.Context())
	if from == "" {
		pmMu.Unlock()
		writeErr(w, http.StatusConflict, "dnsmasq-full is here already, or WayHop cannot install it on this router")
		return
	}
	j := &s.dnsFull
	j.mu.Lock()
	j.busy, j.failed = true, ""
	j.mu.Unlock()
	// A daemon told to stop half way finishes the swap (AwaitDNSSwap): a router without dnsmasq is worse than a
	// late stop. After one that could not, the next start puts the former dnsmasq back (dnsswap.go).
	ctx := context.WithoutCancel(s.bgContext())
	s.goBackground(func() {
		defer pmMu.Unlock()
		failed := s.bringDnsmasqFull(ctx, from)
		if failed != "" {
			log.Printf("dnsmasq-full: not installed (%s)", failed)
		} else {
			s.awaitNames(ctx)
		}
		j.mu.Lock()
		j.busy, j.failed = false, failed
		j.mu.Unlock()
	})
	writeJSON(w, http.StatusAccepted, map[string]any{"started": dnsFull})
}

// bringDnsmasqFull puts dnsmasq-full in the place of the package from and returns how it failed, "" when it did not.
func (s *Server) bringDnsmasqFull(ctx context.Context, from string) (failed string) {
	if free, known := wgFreeBytes("/usr/sbin"); known && free < dnsFullRoom {
		log.Printf("dnsmasq-full: no room: %d bytes free", free)
		return dnsFailedRoom
	}
	// The downloads go to RAM.
	if err := os.MkdirAll(fastDNSRunDir, 0o700); err != nil {
		log.Printf("dnsmasq-full: %v", err)
		return dnsFailedInstall
	}
	dir, err := os.MkdirTemp(fastDNSRunDir, dnsDownloads)
	if err != nil {
		log.Printf("dnsmasq-full: %v", err)
		return dnsFailedInstall
	}
	defer func() { _ = os.RemoveAll(dir) }()
	swap, err := s.updater.ReplacePackage(dir, from, dnsFull)
	if err != nil {
		log.Printf("dnsmasq-full: %v", err)
		return dnsFailedInstall
	}
	fctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	err = swap.Fetch(fctx)
	cancel()
	if err != nil {
		log.Printf("dnsmasq-full: the packages were not downloaded: %v", err)
		return dnsFailedInstall
	}
	// No Apply, converge or list reload meanwhile: each writes the snippet with the names, and the plain
	// dnsmasq does not start with one.
	if !s.lockApply(ctx) {
		return dnsFailedBusy
	}
	defer s.applyMu.Unlock()
	// Whether names from outside resolve now is what the new one is held to: with the WAN down it cannot.
	outside := fastDNSUpstream(ctx) == nil
	settings := keepDNSSettings()
	if !s.dnsFull.begin() {
		return dnsFailedBusy
	}
	defer s.dnsFull.end()
	if err := s.keepDNSSwap(swap, from, settings); err != nil {
		log.Printf("dnsmasq-full: no copy of %s could be kept: %v", from, err)
		return dnsFailedRoom
	}
	defer func() {
		if failed != dnsFailedLost { // the next start tries once more
			s.dropDNSSwap()
		}
	}()
	serves := func(ctx context.Context) error {
		if err := settings.restore(); err != nil {
			log.Printf("dnsmasq-full: the DNS and DHCP settings: %v", err)
		}
		return fastDNSRestartVerified(ctx, false, outside)
	}

	dctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	if err = swap.Do(dctx); err != nil && swap.Untouched(ctx) {
		log.Printf("dnsmasq-full: %v", err)
		return dnsFailedBack
	}
	if err == nil {
		err = serves(dctx)
	}
	if err == nil {
		if out, verr := fastDNSVersion(dctx); !pbr.DnsmasqHasNftset(out) {
			err = errors.Join(errors.New("the new dnsmasq has no nftset either"), verr)
		}
	}
	if err == nil {
		log.Printf("dnsmasq-full: installed in place of %s", from)
		return ""
	}

	log.Printf("dnsmasq-full: %v; putting %s back", err, from)
	bctx, cancelBack := context.WithTimeout(ctx, 3*time.Minute)
	defer cancelBack()
	err = swap.Back(bctx)
	if answers := serves(bctx); answers != nil {
		log.Printf("dnsmasq-full: %s is not back: %v", from, errors.Join(err, answers))
		return dnsFailedLost
	}
	return dnsFailedBack
}

// awaitNames waits until the lists' names the plain dnsmasq could not carry are back (waitConverge brings
// them), so that the page's next look finds them in place.
func (s *Server) awaitNames(ctx context.Context) {
	end := time.Now().Add(dnsNamesWait)
	for time.Now().Before(end) {
		s.fastDNS.mu.Lock()
		missed := s.fastDNS.err == errNoNftset
		s.fastDNS.mu.Unlock()
		if !missed {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wgWaitStep):
		}
	}
}

// dnsNamesWait is longer than waitConverge's look and the restart of dnsmasq that follows it.
var dnsNamesWait = 40 * time.Second

// dnsSettingsFiles are the settings both packages bring a copy of. A package manager keeps the ones that were
// changed; one that was not, or a file it lost, is written back.
var dnsSettingsFiles = []string{"/etc/config/dhcp", "/etc/dnsmasq.conf"}

type dnsSettings struct {
	Was    map[string][]byte
	Mode   map[string]fs.FileMode
	Strays []string // copies of the package's own settings the swap would leave beside them
}

func keepDNSSettings() dnsSettings {
	k := dnsSettings{Was: map[string][]byte{}, Mode: map[string]fs.FileMode{}}
	for _, file := range dnsSettingsFiles {
		if b, err := os.ReadFile(file); err == nil {
			k.Was[file], k.Mode[file] = b, 0o644
			if st, err := os.Stat(file); err == nil {
				k.Mode[file] = st.Mode().Perm()
			}
		}
		for _, end := range []string{"-opkg", ".apk-new"} {
			if _, err := os.Lstat(file + end); errors.Is(err, fs.ErrNotExist) {
				k.Strays = append(k.Strays, file+end)
			}
		}
	}
	return k
}

func (k dnsSettings) restore() error {
	var errs []error
	for file, want := range k.Was {
		if have, err := os.ReadFile(file); err == nil && bytes.Equal(have, want) {
			continue
		}
		if err := atomicfile.Write(file, want, k.Mode[file]); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", file, err))
		}
	}
	for _, file := range k.Strays {
		if err := os.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
