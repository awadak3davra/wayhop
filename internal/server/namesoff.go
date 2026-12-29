package server

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"time"

	"wayhop/internal/pbr"
)

// In fast mode the names of a list reach the kernel only through the router's dnsmasq. When dnsmasq
// does not take them (a firmware update put the plain one back in place of dnsmasq-full, or it was
// backed out because the LAN's DNS failed), the rest of the plane stands and is verified, and every
// site such a list names takes the route of whatever no list matches. The panel said "the router is
// verified to be running this configuration" and showed those lists as working.

// errNoNftset is why a dnsmasq without nftset cannot carry the names (fastDNS.err, the log and the
// Apply's own error).
const errNoNftset = "the router's dnsmasq is built without nftset (install dnsmasq-full)"

// What the panel says of it, in the state and under each such list (page-errors.js has the reader's
// words for both).
const (
	saidNoNftset = "The lists' sites go past their exits now: the router's dnsmasq cannot tell them. " +
		"Install dnsmasq-full in its place (a firmware update puts the plain one back)."
	saidNamesOff = "The lists' sites go past their exits now: the router's resolver did not take their names. " +
		"Diagnostics says more."
)

// namesOff is why the applied plan's names are in no kernel set now ("" while they are, or when it
// has none) and the zones they belong to.
func (s *Server) namesOff() (why string, zones map[string]bool) {
	if s.config().Demo || s.routingIsOff() {
		return "", nil
	}
	s.fastDNS.mu.Lock()
	err, backedOut, snippet := s.fastDNS.err, s.fastDNS.backedOut, s.fastDNS.snippet
	s.fastDNS.mu.Unlock()
	// With a snippet still in place the error is about a newer one: the last that worked goes on.
	if !backedOut && (err == "" || snippet != "") {
		return "", nil
	}
	zones = s.installedKernelPlan().NameZones()
	if len(zones) == 0 {
		return "", nil
	}
	if err == errNoNftset {
		return saidNoNftset, zones
	}
	return saidNamesOff, zones
}

// listNamesOff is namesOff for one list: "" for one that names no site, which works as before.
func listNamesOff(why string, zones map[string]bool, listID string) string {
	for _, name := range pbr.ListZoneNames(listID) {
		if why != "" && zones[name] {
			return why
		}
	}
	return ""
}

// dnsmasqIdentity tells one dnsmasq program from another, so that the answer kept about its build
// does not outlive it: with ten minutes of an old answer, a dnsmasq-full just installed was refused.
var dnsmasqIdentity = func() string {
	path, err := exec.LookPath("dnsmasq")
	if err != nil {
		return ""
	}
	st, err := os.Stat(path)
	if err != nil {
		return ""
	}
	return path + " " + strconv.FormatInt(st.Size(), 10) + " " + strconv.FormatInt(st.ModTime().UnixNano(), 10)
}

// nftsetLook is how often a converge that waits for its next attempt looks whether the dnsmasq it
// missed is there.
var nftsetLook = 5 * time.Second

// waitConverge waits before the next attempt to restore the applied configuration, and cuts the wait
// short once a dnsmasq that can carry the names has replaced the one that could not. false: ctx ended.
func (s *Server) waitConverge(ctx context.Context, wait time.Duration) bool {
	end := time.NewTimer(wait)
	defer end.Stop()
	look := time.NewTicker(nftsetLook)
	defer look.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-end.C:
			return true
		case <-look.C:
			s.fastDNS.mu.Lock()
			missed := s.fastDNS.err == errNoNftset
			s.fastDNS.mu.Unlock()
			if missed && s.dnsmasqNftset(ctx) > 0 {
				return true
			}
		}
	}
}
