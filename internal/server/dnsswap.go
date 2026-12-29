package server

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"wayhop/internal/atomicfile"
	"wayhop/internal/platform"
	"wayhop/internal/pm"
)

// The swap for dnsmasq-full takes dnsmasq away before the new one is there. Cut off between the two (a power
// cut, a reboot, a killed daemon) it left the home without DNS and DHCP, and nothing put them back: the
// downloads were in RAM, and without DNS there are no others. So the first package and the settings lie on the
// flash for as long as the swap runs, and a start that finds them there puts them back, whatever came of it.

const (
	dnsSwapDirName = "dnsmasq-swap"
	dnsSwapNote    = "swap.json"
	dnsDownloads   = "pkg-" // begins the folder of the downloads in fastDNSRunDir
	dnsSwapTries   = 12     // opkg of the killed daemon may still hold the lock
)

// dnsSwapCopy is the note beside the kept package. It is written last: without it nothing was touched.
type dnsSwapCopy struct {
	From     string      `json:"from"`
	File     string      `json:"file"`
	Release  string      `json:"release"` // the firmware the package is for
	Settings dnsSettings `json:"settings"`
}

// Variables for tests.
var (
	dnsSwapRetry   = 5 * time.Second
	dnsReleaseFile = "/etc/openwrt_release"
	// dnsEnable makes the router start dnsmasq at boot: the removal ended that.
	dnsEnable = func(ctx context.Context) error {
		return exec.CommandContext(ctx, "/etc/init.d/dnsmasq", "enable").Run()
	}
)

func (s *Server) dnsSwapDir() string {
	dir := s.stateDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, dnsSwapDirName)
}

func (s *Server) keepDNSSwap(swap *pm.Replacement, from string, settings dnsSettings) (err error) {
	dir := s.dnsSwapDir()
	if dir == "" {
		return errors.New("no settings folder")
	}
	s.dropDNSSwap()
	defer func() {
		if err != nil {
			s.dropDNSSwap()
		}
	}()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	file, err := swap.Keep(dir)
	if err != nil {
		return err
	}
	release, _ := os.ReadFile(dnsReleaseFile)
	note, err := json.Marshal(dnsSwapCopy{From: from, File: file, Release: string(release), Settings: settings})
	if err != nil {
		return err
	}
	if err := atomicfile.Write(filepath.Join(dir, dnsSwapNote), note, 0o600); err != nil {
		return err
	}
	atomicfile.SyncDir(dir)
	atomicfile.SyncDir(filepath.Dir(dir))
	return nil
}

// dropDNSSwap is for a swap that is over. The note goes first: half a removal must not look like a cut.
func (s *Server) dropDNSSwap() {
	dir := s.dnsSwapDir()
	if dir == "" {
		return
	}
	if err := os.Remove(filepath.Join(dir, dnsSwapNote)); err == nil {
		atomicfile.SyncDir(dir)
	} else if !errors.Is(err, fs.ErrNotExist) {
		log.Printf("dnsmasq-full: %v", err)
		return
	}
	if err := os.RemoveAll(dir); err != nil {
		log.Printf("dnsmasq-full: %v", err)
	}
}

// settleDNSSwap puts the first dnsmasq back after a swap that was cut off. It runs at start, before the lists'
// names are written for dnsmasq.
func (s *Server) settleDNSSwap(ctx context.Context) {
	dir := s.dnsSwapDir()
	if dir == "" || s.config().Demo || s.updater == nil || s.detectedPlatform() != platform.OpenWrt {
		return
	}
	b, err := os.ReadFile(filepath.Join(dir, dnsSwapNote))
	if errors.Is(err, fs.ErrNotExist) {
		if pmMu.TryLock() { // else a swap of this daemon's own has begun
			s.dropDNSSwap()
			dropDNSDownloads()
			pmMu.Unlock()
		}
		return
	}
	if err != nil {
		log.Printf("dnsmasq-full: %v", err)
		return
	}
	var left dnsSwapCopy
	release, _ := os.ReadFile(dnsReleaseFile)
	if err := json.Unmarshal(b, &left); err != nil || left.Release != string(release) {
		log.Printf("dnsmasq-full: a copy of dnsmasq for another firmware is dropped (%v)", err)
		s.dropDNSSwap()
		return
	}
	pmMu.Lock()
	defer pmMu.Unlock()
	for !s.lockApply(ctx) {
		if ctx.Err() != nil {
			return
		}
	}
	defer s.applyMu.Unlock()
	dropDNSDownloads()
	log.Printf("dnsmasq-full: its installation was cut off; putting %s back", left.From)
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	for n := 1; ; n++ {
		if err = s.updater.PutPackageBack(ctx, left.From, dnsFull, filepath.Join(dir, filepath.Base(left.File))); err == nil {
			break
		}
		if n == dnsSwapTries || ctx.Err() != nil {
			log.Printf("dnsmasq-full: %s is not back, the next start tries again: %v", left.From, err)
			return
		}
		select {
		case <-ctx.Done():
		case <-time.After(dnsSwapRetry):
		}
	}
	if err := errors.Join(left.Settings.restore(), dnsEnable(ctx)); err != nil {
		log.Printf("dnsmasq-full: the DNS and DHCP settings: %v", err)
	}
	if err := fastDNSRestartVerified(ctx, false, false); err != nil {
		log.Printf("dnsmasq-full: %s is back and does not answer: %v", left.From, err)
	} else {
		log.Printf("dnsmasq-full: %s is back", left.From)
	}
	s.dropDNSSwap()
}

// dropDNSDownloads removes what a killed daemon had downloaded: /tmp is RAM.
func dropDNSDownloads() {
	left, _ := filepath.Glob(filepath.Join(fastDNSRunDir, dnsDownloads+"*"))
	for _, dir := range left {
		if err := os.RemoveAll(dir); err != nil {
			log.Printf("dnsmasq-full: %v", err)
		}
	}
}

// begin says that dnsmasq is about to go. false: the daemon is stopping, and the swap has to wait.
func (j *dnsFullJob) begin() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closing {
		return false
	}
	j.swapping = make(chan struct{})
	return true
}

func (j *dnsFullJob) end() {
	j.mu.Lock()
	defer j.mu.Unlock()
	close(j.swapping)
	j.swapping = nil
}

// AwaitDNSSwap holds a daemon that is stopping until the router has a dnsmasq again, for limit at most, and
// lets no swap begin after it.
func (s *Server) AwaitDNSSwap(limit time.Duration) {
	j := &s.dnsFull
	j.mu.Lock()
	j.closing = true
	done := j.swapping
	j.mu.Unlock()
	if done == nil {
		return
	}
	log.Printf("dnsmasq-full: waiting for its installation to end")
	select {
	case <-done:
	case <-time.After(limit):
		log.Printf("dnsmasq-full: stopping in the middle of its installation; the next start puts the former dnsmasq back")
	}
}
