package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"wayhop/internal/model"
	"wayhop/internal/nativeplan"
)

func keeneticrollback_endpoint(id string, n byte) model.Endpoint {
	ep := applytest_wireguardEndpoint(id)
	ep.Server = fmt.Sprintf("198.51.100.%d", n)
	ep.Params = map[string]any{
		"private_key":     base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{n}, 32)),
		"peer_public_key": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{n + 100}, 32)),
		"local_address":   []string{fmt.Sprintf("10.9.0.%d/32", n)},
	}
	return ep
}

// keeneticrollback_edits change one of the three tunnels keeneticrollback_server applied and saved.
var keeneticrollback_edits = map[string]func(*Server) error{
	"delete": func(s *Server) error { return s.store.DeleteEndpoint("wg2") },
	"add":    func(s *Server) error { return s.store.UpsertEndpoint(keeneticrollback_endpoint("wg4", 14)) },
	"edit its server": func(s *Server) error {
		ep := keeneticrollback_endpoint("wg2", 12)
		ep.Server = "198.51.100.99"
		return s.store.UpsertEndpoint(ep)
	},
	"edit its address": func(s *Server) error {
		ep := keeneticrollback_endpoint("wg2", 12)
		ep.Params["local_address"] = []string{"10.9.0.99/32"}
		return s.store.UpsertEndpoint(ep)
	},
}

// keeneticrollback_server has three WayHop-created tunnels applied and saved, on a router that refuses
// an address another interface holds, as NDM does. was is what its interfaces look like.
func keeneticrollback_server(t *testing.T) (s *Server, ndm *fakeNDM, was string) {
	t.Helper()
	retry := applyConvergeRetry
	applyConvergeRetry = 0
	t.Cleanup(func() { applyConvergeRetry = retry })
	s, _, ndm, _ = keeneticslot_server(t)
	native, _ := newExactNativePlatformAdapter(nil, ndm.adapter())
	s.execOps.nativeRoutingOff, s.execOps.nativeRoutingSave = native.routingOff, native.routingSave
	ndm.refuse = func(line string) bool {
		f := strings.Fields(line)
		if len(f) < 5 || f[0] != "interface" || f[2] != "ip" || f[3] != "address" {
			return false
		}
		for name, iface := range ndm.ifaces {
			if name != f[1] && slices.Contains(iface.lines, strings.Join(f[2:], " ")) {
				return true
			}
		}
		return false
	}
	for i, id := range []string{"wg1", "wg2", "wg3"} {
		if err := s.store.UpsertEndpoint(keeneticrollback_endpoint(id, byte(11+i))); err != nil {
			t.Fatal(err)
		}
	}
	if _, aerr := s.runApply(context.Background(), applyRequest{Save: true}); aerr != nil {
		t.Fatalf("apply: %v", aerr.body())
	}
	return s, ndm, keeneticrollback_ifaces(ndm)
}

func keeneticrollback_ifaces(ndm *fakeNDM) string {
	var out []string
	for name, iface := range ndm.ifaces {
		lines := slices.Clone(iface.lines)
		for peer, settings := range iface.peers {
			lines = append(lines, peer+" "+strings.Join(settings, " "))
		}
		sort.Strings(lines)
		out = append(out, name+": "+strings.Join(lines, " | "))
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

func keeneticrollback_boot(t *testing.T, s *Server, ndm *fakeNDM, was, when string) {
	t.Helper()
	s.bootLive = nil // a new process has none
	applycut_restart(t, s)
	s.convergeOnBoot(context.Background())
	if got := keeneticrollback_ifaces(ndm); got != was {
		t.Errorf("%s the router has\n%s\nwant the saved configuration\n%s", when, got, was)
	}
	if rec, _ := s.applyStateSnapshot(); rec.Live != nil || rec.InFlight != nil || rec.RollbackOutstanding != nil {
		t.Errorf("%s: record %+v", when, rec)
	}
}

// A Test that changes one tunnel, rolled back, brings exactly that tunnel back and leaves the others
// up all the while. An edit that kept the tunnel's address was refused before anything else: the
// connection's own old slot held the address its new slot needs.
func TestKeeneticRollbackTouchesOnlyTheChangedTunnel(t *testing.T) {
	for name, edit := range keeneticrollback_edits {
		for _, mode := range []string{"in the window", "after it", "at a restart"} {
			t.Run(name+" "+mode, func(t *testing.T) {
				s, ndm, was := keeneticrollback_server(t)
				from := len(ndm.calls)
				if err := edit(s); err != nil {
					t.Fatal(err)
				}
				if _, aerr := s.runApply(context.Background(), applyRequest{}); aerr != nil {
					t.Fatalf("test: %v", aerr.body())
				}
				if keeneticrollback_ifaces(ndm) == was {
					t.Fatal("the Test changed nothing; this case lost its trigger")
				}
				if mode == "at a restart" {
					keeneticrollback_boot(t, s, ndm, was, mode)
				} else {
					if mode == "after it" {
						s.failsafe.Confirm()
					}
					if code, resp := s.applyRollback(context.Background(), ""); code != http.StatusOK {
						t.Fatalf("Roll back = %d %v", code, resp)
					}
				}
				if got := keeneticrollback_ifaces(ndm); got != was {
					t.Errorf("after the rollback:\n%s\nwant\n%s", got, was)
				}
				slots := s.committedRevision().Materialization.nativeTarget().Keenetic.IfaceFor
				for _, call := range ndm.calls[from:] {
					if call == "no interface "+slots["wg1"] || call == "no interface "+slots["wg3"] {
						t.Errorf("%q: a tunnel the Test did not change was taken down", call)
					}
				}
			})
		}
	}
}

// Any change made in the KeeneticOS web interface saves the router's configuration, a running Test's
// tunnels with it. Rolled back but still saved, they came back with the next reboot, where nothing knew
// them; one with the committed tunnel's address then kept boot from restoring the VPN.
func TestKeeneticRollbackIsWhatARebootStartsFrom(t *testing.T) {
	for name, edit := range keeneticrollback_edits {
		t.Run(name, func(t *testing.T) {
			s, ndm, was := keeneticrollback_server(t)
			if err := edit(s); err != nil {
				t.Fatal(err)
			}
			if _, aerr := s.runApply(context.Background(), applyRequest{}); aerr != nil {
				t.Fatalf("test: %v", aerr.body())
			}
			ndm.apply(exactKeeneticSaveCommand)
			if code, resp := s.applyRollback(context.Background(), ""); code != http.StatusOK {
				t.Fatalf("Roll back = %d %v", code, resp)
			}
			ndm.load(ndm.startup)
			keeneticrollback_boot(t, s, ndm, was, "after a reboot")
		})
	}
}

// The first Test on a router with nothing committed: its rollback leaves nothing to come back either.
func TestKeeneticRollbackToNothingIsSaved(t *testing.T) {
	s, ndm, _ := keeneticrollback_server(t)
	first := s.committedRevision()
	s.applyState.mu.Lock()
	s.stateLocked().Committed, s.stateLocked().Live = nil, first
	s.applyState.mu.Unlock()
	if code, resp := s.applyRollback(context.Background(), ""); code != http.StatusOK {
		t.Fatalf("Roll back = %d %v", code, resp)
	}
	if len(ndm.startup.ifaces) != 0 || len(ndm.startup.routes) != 0 {
		t.Fatalf("a reboot brings back %v %v", keeneticrollback_ifaces(ndm.startup), ndm.startup.routes)
	}
}

// keeneticrollback_cutEverywhere runs req and cuts it short before any of its router commands, and between
// the router's save and the record's write, by a power loss or by the daemon alone. check looks at the
// router after the next start and after the one after it.
func keeneticrollback_cutEverywhere(t *testing.T, s *Server, ndm *fakeNDM, req applyRequest, check func(when string)) {
	t.Helper()
	type cut struct {
		at           string
		record       string
		run, startup *fakeNDM
	}
	{
		{
			state := func(from, to string) {
				for _, name := range []string{applyStateFileName, applyBlobDirName} {
					if err := os.RemoveAll(filepath.Join(to, name)); err != nil {
						t.Fatal(err)
					}
				}
				record, err := os.ReadFile(filepath.Join(from, applyStateFileName))
				if err == nil {
					err = os.WriteFile(filepath.Join(to, applyStateFileName), record, 0o600)
				}
				if err == nil {
					err = os.CopyFS(filepath.Join(to, applyBlobDirName), os.DirFS(filepath.Join(from, applyBlobDirName)))
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			var cuts []cut
			note := func(at string) bool {
				c := cut{at: at, record: t.TempDir(), run: ndm.snapshot(), startup: ndm.startup}
				state(s.applyStateDir, c.record)
				cuts = append(cuts, c)
				return false
			}
			ops, whole := *s.execOps, *s.execOps
			ops.persistNative = func(ctx context.Context, r nativeplan.Reconciliation) error {
				err := whole.persistNative(ctx, r)
				note("the record")
				return err
			}
			s.execOps, ndm.ignore = &ops, note
			if _, aerr := s.runApply(context.Background(), req); aerr != nil {
				t.Fatalf("apply: %v", aerr.body())
			}
			s.execOps, ndm.ignore = &whole, nil
			if len(cuts) < 3 {
				t.Fatalf("only %d places to cut it", len(cuts))
			}
			for _, c := range cuts {
				for _, power := range []bool{true, false} {
					state(c.record, s.applyStateDir)
					ndm.startup = c.startup
					ndm.load(c.run)
					if power {
						ndm.load(c.startup)
					}
					when := fmt.Sprintf("cut before %q (power loss %v)", c.at, power)
					check(when)
					ndm.load(ndm.startup)
					check(when + ", after one more reboot,")
					if t.Failed() {
						return
					}
				}
			}
		}
	}
}

// Wherever an Apply & Save is cut short, the router ends with the saved configuration.
func TestKeeneticApplyCutShortAnywhereIsUndone(t *testing.T) {
	for name, edit := range keeneticrollback_edits {
		t.Run(name, func(t *testing.T) {
			s, ndm, was := keeneticrollback_server(t)
			if err := edit(s); err != nil {
				t.Fatal(err)
			}
			keeneticrollback_cutEverywhere(t, s, ndm, applyRequest{Save: true}, func(when string) {
				keeneticrollback_boot(t, s, ndm, was, when)
			})
		})
	}
}

// The same for an Apply that was to switch routing on: routing stays off, with nothing of that Apply on
// the router. Its routes and tunnels used to stay, in force, with routing reported off.
func TestKeeneticSwitchOnCutShortAnywhereEndsOff(t *testing.T) {
	for name, edit := range keeneticrollback_edits {
		t.Run(name, func(t *testing.T) {
			s, ndm, _ := keeneticrollback_server(t)
			if _, err := s.setRouting(context.Background(), false, routingByPanel); err != nil {
				t.Fatalf("switch off: %v", err)
			}
			off := func() string { return keeneticrollback_ifaces(ndm) + "\nroutes " + strings.Join(ndm.routes, ", ") }
			was := off()
			if err := edit(s); err != nil {
				t.Fatal(err)
			}
			keeneticrollback_cutEverywhere(t, s, ndm, applyRequest{Save: true, SwitchOn: true}, func(when string) {
				applycut_restart(t, s)
				s.convergeOnBoot(context.Background())
				if got := off(); got != was {
					t.Errorf("%s the router has\n%s\nwant routing off as before\n%s", when, got, was)
				}
				rec, _ := s.applyStateSnapshot()
				if rec.RoutingOff == nil || rec.RoutingOff.Error != "" || rec.InFlight != nil || rec.Live != nil {
					t.Errorf("%s: record %+v, off %+v", when, rec, rec.RoutingOff)
				}
			})
		})
	}
}

// The first Test gives an edited tunnel a new slot and frees the old one, and the second Test adds a
// tunnel. In the freed slot it would stand where Roll back has to put the saved tunnel.
func TestKeeneticRollbackAfterTwoTests(t *testing.T) {
	s, ndm, was := keeneticrollback_server(t)
	for _, name := range []string{"edit its server", "add"} {
		if err := keeneticrollback_edits[name](s); err != nil {
			t.Fatal(err)
		}
		if _, aerr := s.runApply(context.Background(), applyRequest{}); aerr != nil {
			t.Fatalf("%s: %v", name, aerr.body())
		}
	}
	if code, resp := s.applyRollback(context.Background(), ""); code != http.StatusOK {
		t.Fatalf("Roll back = %d %v", code, resp)
	}
	if got := keeneticrollback_ifaces(ndm); got != was {
		t.Errorf("after the rollback:\n%s\nwant\n%s", got, was)
	}
}

// Boot could not undo an Apply that was cut short over a Test, and Apply is pressed again without the
// tunnel that Apply had added: whether the new one works or is refused, that tunnel is not forgotten.
func TestKeeneticNewApplyRetiresWhatACutOneLeft(t *testing.T) {
	for _, refused := range []bool{false, true} {
		t.Run(fmt.Sprintf("refused %v", refused), func(t *testing.T) {
			s, ndm, was := keeneticrollback_server(t)
			if err := keeneticrollback_edits["edit its server"](s); err != nil {
				t.Fatal(err)
			}
			if _, aerr := s.runApply(context.Background(), applyRequest{}); aerr != nil {
				t.Fatalf("test: %v", aerr.body())
			}
			tested := s.liveRevision()
			if err := keeneticrollback_edits["add"](s); err != nil {
				t.Fatal(err)
			}
			if _, aerr := s.runApply(context.Background(), applyRequest{}); aerr != nil {
				t.Fatalf("apply: %v", aerr.body())
			}
			cut := s.liveRevision()
			added := cut.Materialization.nativeTarget().Keenetic.IfaceFor["wg4"]
			s.recordApplied(false, tested)
			s.setInFlightTarget(true, cut.Rev, cut) // as if power had gone before its record

			ndm.unreadableConfig = true
			s.failsafe.MarkRolledBack() // a new process has no window open
			applycut_restart(t, s)
			s.convergeOnBoot(context.Background())
			if !ndm.has(added) || s.cutApply() == nil {
				t.Fatal("boot undid the Apply; this test lost its trigger")
			}
			if err := s.store.DeleteEndpoint("wg4"); err != nil {
				t.Fatal(err)
			}
			if refused {
				if _, aerr := s.runApply(context.Background(), applyRequest{}); aerr == nil {
					t.Fatal("an Apply on an unreadable router worked")
				}
			}
			ndm.unreadableConfig = false
			if refused {
				if code, resp := s.applyRollback(context.Background(), ""); code != http.StatusOK {
					t.Fatalf("Roll back = %d %v", code, resp)
				}
				if got := keeneticrollback_ifaces(ndm); got != was {
					t.Errorf("after the rollback:\n%s\nwant\n%s", got, was)
				}
				return
			}
			if _, aerr := s.runApply(context.Background(), applyRequest{Save: true}); aerr != nil {
				t.Fatalf("apply: %v", aerr.body())
			}
			if ndm.has(added) {
				t.Errorf("%s, which only the Apply that was cut short had, is still on the router", added)
			}
		})
	}
}
