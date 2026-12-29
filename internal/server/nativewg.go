package server

import (
	"context"
	"errors"
	"log"
	"net/http"
	"sync"
	"time"

	"wayhop/internal/model"
	"wayhop/internal/platform"
	"wayhop/internal/updater"
)

// OpenWrt comes without WireGuard, and what brings it is one small package, but it takes three steps by hand:
// refresh the package lists, install, and restart the network service, because netifd reads its protocol
// handlers only when it starts. Without the last one an Apply said it had succeeded and the tunnel never
// appeared. So where the router could run WireGuard itself but for these steps, the panel offers to take them.

const (
	wgNeedInstall = "install" // the packages are missing
	wgNeedRestart = "restart" // they are there, and netifd has not read them

	wgTools     = "wireguard-tools" // brings kmod-wireguard with it
	wgToolsRoom = 1 << 20           // the two take some 300 kB
)

// nativeWG is the installation under way, or how the last one ended.
type nativeWG struct {
	mu     sync.Mutex
	busy   bool
	failed string // "room", "install", "restart", "wait"; "" when it did not fail
}

func (n *nativeWG) state() (busy bool, failed string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.busy, n.failed
}

// wgNeed is what the router lacks to run WireGuard itself: "" when nothing, or nothing WayHop could do.
func (s *Server) wgNeed(set platform.CapabilitySet) string {
	if routerCouldRun(set, model.ProtoWireGuard) || s.config().Demo || s.detectedPlatform() != platform.OpenWrt {
		return ""
	}
	switch set.Get(platform.NativeOperationCapabilityID(string(model.ProtoWireGuard), platform.NativeCreate)).Reason {
	case platform.ReasonServiceNotRestarted:
		return wgNeedRestart
	case platform.ReasonMissingService:
		if s.updater != nil && len(s.updater.PMRefreshArgv()) != 0 {
			return wgNeedInstall
		}
	}
	return ""
}

// handleNativeWireGuard answers POST /api/native/wireguard: do what wgNeed names. The answer comes before the
// work: the restart may cut the connection it goes over, so the panel asks GET /api/native/zones how it went.
func (s *Server) handleNativeWireGuard(w http.ResponseWriter, r *http.Request) {
	need := s.wgNeed(s.capabilitySet(r.Context(), true))
	if need == "" {
		writeErr(w, http.StatusConflict, "there is nothing to install: this router runs WireGuard itself already, or cannot")
		return
	}
	if !pmMu.TryLock() {
		writeErr(w, http.StatusConflict, "another package operation is running; try again when it finishes")
		return
	}
	n := &s.nativeWG
	n.mu.Lock()
	n.busy, n.failed = true, ""
	n.mu.Unlock()
	ctx := s.bgContext()
	s.goBackground(func() {
		defer pmMu.Unlock()
		failed := s.bringWireGuard(ctx, need)
		n.mu.Lock()
		n.busy, n.failed = false, failed
		n.mu.Unlock()
	})
	writeJSON(w, http.StatusAccepted, map[string]any{"started": need})
}

// bringWireGuard installs the packages where they are missing, restarts the network service and waits until
// netifd knows WireGuard. It returns what failed, "" when nothing did.
func (s *Server) bringWireGuard(ctx context.Context, need string) string {
	if need == wgNeedInstall {
		if free, known := wgFreeBytes("/usr/bin"); known && free < wgToolsRoom {
			log.Printf("native: no room for %s: %d bytes free", wgTools, free)
			return "room"
		}
		ictx, cancel := context.WithTimeout(ctx, 4*time.Minute)
		defer cancel()
		// A list that could not be read is not the end: the one that holds the package may have been.
		if _, err := s.updater.RefreshPM(ictx); err != nil {
			log.Printf("native: refresh of the package lists: %v", err)
		}
		if err := s.updater.InstallPackage(ictx, wgTools); err != nil {
			log.Printf("native: %v", err)
			return "install"
		}
		log.Printf("native: installed %s", wgTools)
	}
	if set := s.capabilitySet(ctx, true); routerCouldRun(set, model.ProtoWireGuard) {
		return ""
	}
	log.Printf("native: restarting the network service, so that it reads WireGuard's handler")
	err := s.restartNetwork(ctx)
	for n := 1; n < 4 && errors.Is(err, errApplyRuns); n++ {
		err = s.restartNetwork(ctx)
	}
	if err != nil {
		log.Printf("native: restart of the network service: %v", err)
		return "restart"
	}
	for range 30 {
		select {
		case <-ctx.Done():
			return "wait"
		case <-time.After(wgWaitStep):
		}
		if routerCouldRun(s.capabilitySet(ctx, true), model.ProtoWireGuard) {
			return ""
		}
	}
	return "wait"
}

// Variables for tests.
var (
	wgFreeBytes = updater.AvailBytes
	wgWaitStep  = 2 * time.Second
)
