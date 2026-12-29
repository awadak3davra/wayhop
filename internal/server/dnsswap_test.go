package server

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

const dnsKept = "dnsmasq_2.90-r4_x86_64.ipk"

// A swap that was cut off is undone by the next start, without a network and whatever is left of the packages.
func TestDnsmasqFullCutOffIsUndoneAtStart(t *testing.T) {
	const again, away = "--force-reinstall install " + dnsKept, "--force-depends remove dnsmasq-full"
	for _, c := range []struct {
		name    string
		pkg     string // what the package manager finds after the cut
		fail    string
		other   bool // another firmware since
		did     []string
		has     string
		settled bool
	}{
		{"neither is there", "", "", false, []string{again}, "dnsmasq", true},
		{"the first one is, by name only", "dnsmasq", "", false, []string{again}, "dnsmasq", true},
		{"the new one is", "dnsmasq-full", "", false, []string{away, again}, "dnsmasq", true},
		{"another firmware", "", "", true, nil, "", true},
		{"the package manager is locked", "", again, false, slices.Repeat([]string{again}, dnsSwapTries), "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := &dnsRouter{pkg: "dnsmasq"}
			s := dnsFullServer(t, r)
			flash := filepath.Join(t.TempDir(), dnsSwapDirName)
			r.onRemove = func() { // the power goes: this is what the flash holds
				if err := os.CopyFS(flash, os.DirFS(s.dnsSwapDir())); err != nil {
					t.Error(err)
				}
			}
			if w := dnsFullPost(s); w.Code != http.StatusAccepted {
				t.Fatal(w.Body)
			}
			s.bg.wg.Wait()
			if _, err := os.Stat(s.dnsSwapDir()); !os.IsNotExist(err) {
				t.Fatalf("a finished swap left its copy: %v", err)
			}

			r.onRemove, r.did, r.pkg, r.fail, r.restartedWith = nil, nil, c.pkg, c.fail, nil
			if err := os.WriteFile(r.settings, []byte("half"), 0o600); err != nil {
				t.Fatal(err)
			}
			enabled := 0
			dnsEnable = func(context.Context) error { enabled++; return nil }
			s.applyStateDir = filepath.Dir(flash)
			left := filepath.Join(fastDNSRunDir, dnsDownloads+"1")
			if err := os.MkdirAll(left, 0o700); err != nil {
				t.Fatal(err)
			}
			if c.other {
				if err := os.WriteFile(dnsReleaseFile, []byte("another"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			s.settleDNSSwap(t.Context())
			if !slices.Equal(r.did, c.did) || r.pkg != c.has {
				t.Fatalf("did %q, has %q", r.did, r.pkg)
			}
			if _, err := os.Stat(flash); os.IsNotExist(err) != c.settled {
				t.Errorf("the copy: %v", err)
			}
			if c.has == "dnsmasq" && (enabled != 1 || !slices.Equal(r.restartedWith, []string{"dnsmasq"}) || r.settingsServed != "the user's") {
				t.Errorf("enabled %d times, runs %q with %q", enabled, r.restartedWith, r.settingsServed)
			}
			r.did = nil
			if s.settleDNSSwap(t.Context()); c.settled && len(r.did) != 0 {
				t.Errorf("the start after it did %q", r.did)
			}
			if _, err := os.Stat(left); !os.IsNotExist(err) {
				t.Errorf("the downloads stay in RAM: %v", err)
			}
			if !s.applyMu.TryLock() || !pmMu.TryLock() {
				t.Fatal("a lock is held after the end")
			}
			s.applyMu.Unlock()
			pmMu.Unlock()
		})
	}
}

// Without a copy the first package is not touched; after a swap that left neither the copy stays for the next start.
func TestDnsmasqFullKeepsTheFirstOneUntilItIsOver(t *testing.T) {
	r := &dnsRouter{pkg: "dnsmasq"}
	s := dnsFullServer(t, r)
	s.applyStateDir = filepath.Join(r.settings, "no-folder")
	dnsFullPost(s)
	s.bg.wg.Wait()
	if _, _, failed := dnsFullState(t, s); failed != dnsFailedRoom || r.pkg != "dnsmasq" || slices.Contains(r.did, "--force-depends remove dnsmasq") {
		t.Fatalf("failed %q, has %q, did %q", failed, r.pkg, r.did)
	}
	r = &dnsRouter{pkg: "dnsmasq", fail: "install dnsmasq-full|install " + dnsKept}
	s = dnsFullServer(t, r)
	dnsFullPost(s)
	s.bg.wg.Wait()
	if _, _, failed := dnsFullState(t, s); failed != dnsFailedLost {
		t.Fatalf("failed %q", failed)
	}
	enabled := false
	dnsEnable = func(context.Context) error { enabled = true; return nil }
	if s.settleDNSSwap(t.Context()); r.pkg != "dnsmasq" || !enabled {
		t.Fatalf("the next start: has %q, did %q", r.pkg, r.did)
	}
}

// A start that finds nothing cut off clears the downloads and touches no package; while a swap runs it touches neither.
func TestDnsmasqFullStartWithNothingCutOff(t *testing.T) {
	r := &dnsRouter{pkg: "dnsmasq"}
	s := dnsFullServer(t, r)
	left := filepath.Join(fastDNSRunDir, dnsDownloads+"1")
	if err := os.MkdirAll(left, 0o700); err != nil {
		t.Fatal(err)
	}
	pmMu.Lock()
	s.settleDNSSwap(t.Context())
	pmMu.Unlock()
	if _, err := os.Stat(left); err != nil {
		t.Errorf("the downloads of a running swap: %v", err)
	}
	s.settleDNSSwap(t.Context())
	if _, err := os.Stat(left); !os.IsNotExist(err) || len(r.did) != 0 {
		t.Errorf("the downloads: %v, did %q", err, r.did)
	}
}

// A daemon that stops waits for the swap under way, for a while, and begins none.
func TestStoppingWaitsForTheDnsmasqSwap(t *testing.T) {
	r := &dnsRouter{pkg: "dnsmasq"}
	s := dnsFullServer(t, r)
	inSwap, goOn := make(chan struct{}), make(chan struct{})
	r.onRemove = func() { close(inSwap); <-goOn }
	dnsFullPost(s)
	<-inSwap
	at := time.Now()
	if s.AwaitDNSSwap(20 * time.Millisecond); time.Since(at) < 20*time.Millisecond {
		t.Error("did not wait")
	}
	over := make(chan struct{})
	go func() { s.AwaitDNSSwap(time.Minute); close(over) }()
	select {
	case <-over:
		t.Error("stopped in the middle")
	case <-time.After(20 * time.Millisecond):
	}
	close(goOn)
	<-over
	if r.pkg != "dnsmasq-full" {
		t.Errorf("has %q", r.pkg)
	}
	s.bg.wg.Wait()

	r = &dnsRouter{pkg: "dnsmasq"}
	s = dnsFullServer(t, r)
	s.AwaitDNSSwap(time.Minute)
	dnsFullPost(s)
	s.bg.wg.Wait()
	if _, _, failed := dnsFullState(t, s); failed != dnsFailedBusy || r.pkg != "dnsmasq" {
		t.Errorf("a swap began while stopping: failed %q, has %q", failed, r.pkg)
	}
}
