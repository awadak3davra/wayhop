package server

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"

	"wayhop/internal/pbr"
)

// Routing is off with the kill switch held, and a Test without the kill switch switches it on. Undone, by
// the window with nobody at the panel, by Roll back or at boot, it leaves what was there before: routing
// off and the saved configuration's lists held, at the next start too. A Test that ran when routing was
// switched off by hand is still what decides.
func TestUndoneTestFromOff_KeepsTheSavedKillSwitchHeld(t *testing.T) {
	for _, how := range []string{"window", "roll back", "boot", "switched off by hand"} {
		t.Run(how, func(t *testing.T) {
			s, fake, _ := routingtest_server(t)
			committed := *s.committedRevision()
			held := &pbr.Plan{}
			committed.Materialization.Kernel.Plan = held
			s.recordApplied(true, &committed)
			apply_seedVLESS(t, s)
			ops := *s.execOps
			ops.killSwitchOffHold = func(k executionKernelArtifactV1) *killSwitchOffHold {
				if k.Plan != held {
					return nil // the tested configuration has no kill switch
				}
				return &killSwitchOffHold{
					teardown: func(context.Context, executionKernelArtifactV1) error { return nil },
					install:  func(context.Context) error { fake.record("hold:install"); return nil },
				}
			}
			s.execOps = &ops
			if view, err := s.setRouting(context.Background(), false, routingByPanel); err != nil || !view.KillSwitchHeld {
				t.Fatalf("switch off: %+v %v", view, err)
			}
			if _, aerr := s.runApply(context.Background(), applyRequest{SwitchOn: true}); aerr != nil {
				t.Fatalf("test: %v", aerr.body())
			}
			live := s.liveRevision()
			fake.reset()
			want := true
			switch how {
			case "window":
				if err := s.failsafe.RollbackNow(); err != nil {
					t.Fatal(err)
				}
			case "roll back":
				s.failsafe.Disarm()
				if code, resp := s.applyRollback(context.Background(), ""); code != http.StatusOK {
					t.Fatalf("Roll back = %d %v", code, resp)
				}
			case "boot":
				s.failsafe.Disarm()
				if done, err := s.rollbackLiveOnBootOnce(context.Background(), live); !done || err != nil {
					t.Fatalf("boot rollback = %v %v", done, err)
				}
			default:
				want = false
				if _, err := s.setRouting(context.Background(), false, routingByPanel); err != nil {
					t.Fatalf("switch off: %v", err.body())
				}
			}
			check := func(when string) {
				t.Helper()
				off := s.routingOffRecord()
				if off == nil || off.Leftover == nil || off.Leftover.Rev != live.Rev {
					t.Fatalf("%s: off record %+v", when, off)
				}
				if got := strings.Contains(strings.Join(fake.snapshot(), " "), "hold:install"); got != want || off.KillSwitchHeld != want {
					t.Errorf("%s: held %v (record %v), want %v", when, got, off.KillSwitchHeld, want)
				}
				fake.reset()
			}
			check("undone")
			if err := s.reassertRoutingOff(context.Background()); err != nil {
				t.Fatal(err)
			}
			check("the next start")
			if _, err := s.setRouting(context.Background(), false, routingByPanel); err != nil {
				t.Fatalf("switching off again: %v", err.body())
			}
			check("switched off again")
			if src := s.offKeepSource(); want && (src == nil || src.Rev != committed.Rev) {
				t.Errorf("the hold is kept current for %+v, want the saved configuration", src)
			}
		})
	}
}

// Switching off what is already off is how a removal is retried. The lists stay held, and the record says
// so: from it the panel tells the owner, the hold follows new policies, and switching on releases it.
func TestRoutingOffTwiceStillSaysTheKillSwitchIsHeld(t *testing.T) {
	s, _, _ := routingtest_server(t)
	committed := *s.committedRevision()
	committed.Materialization.Kernel.Plan = &pbr.Plan{}
	s.recordApplied(true, &committed)
	ops := *s.execOps
	ops.killSwitchOffHold = func(executionKernelArtifactV1) *killSwitchOffHold {
		return &killSwitchOffHold{
			teardown: func(context.Context, executionKernelArtifactV1) error { return nil },
			install:  func(context.Context) error { return nil },
		}
	}
	s.execOps = &ops
	for i := 1; i <= 3; i++ {
		view, err := s.setRouting(context.Background(), false, routingByPanel)
		if err != nil {
			t.Fatalf("switch off %d: %v", i, err.body())
		}
		fresh := &Server{cfg: s.cfg, applyStateDir: s.applyStateDir}
		if !view.KillSwitchHeld || !fresh.routingOffRecord().KillSwitchHeld || s.offKeepSource() == nil {
			t.Fatalf("switch off %d: the answer says held %v, the record on disk %v", i, view.KillSwitchHeld, fresh.routingOffRecord().KillSwitchHeld)
		}
	}
}

// The hold stood, and at a later start it could not be put in again (the saved plan's `ip` has moved), so
// the record says "not held" with its hook still on flash. Routing on again without a KeeneticOS plane
// has to take the hook and the routes away: NDM runs it at every firewall build, and nothing else would.
func TestKeeneticAHoldThatFailedLaterIsStillReleased(t *testing.T) {
	s, rev, table, ops := keeneticOffServer(t)
	if held, err := removeRouting(context.Background(), ops, rev); err != nil || !held {
		t.Fatalf("held=%v err=%v", held, err)
	}
	s.ksb.runRules = func(context.Context, executionKernelIpsetArtifactV1, string) error {
		return errors.New("/opt/sbin/ip: no such file or directory")
	}
	held, err := removeRouting(context.Background(), ops, rev)
	if err == nil || held {
		t.Fatalf("held=%v err=%v", held, err)
	}
	if !isOffHoldHook(s.ksb.hookPath) || len(table.routes) == 0 {
		t.Fatal("setup: the first hold is not there any more")
	}
	s.releaseKillSwitchOffHold(context.Background(), &routingOffRecord{KillSwitchHeld: held, Error: err.Error()}, rev)
	if _, err := os.Stat(s.ksb.hookPath); !os.IsNotExist(err) {
		t.Errorf("the hold's hook outlived it: %v", err)
	}
	if len(table.routes) != 0 {
		t.Errorf("still blocked: %v", table.routes)
	}
}
