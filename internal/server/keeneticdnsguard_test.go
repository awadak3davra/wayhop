package server

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"wayhop/internal/model"
	"wayhop/internal/platform"
)

type keeneticDNSGuardFake struct {
	calls       []string
	testErr     error
	restartErr  error
	restartSeen int
}

func (f *keeneticDNSGuardFake) run(_ context.Context, _ string, name string, args ...string) (string, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	if name == executionToolDnsmasq {
		return "", f.testErr
	}
	if name == executionToolShell {
		f.restartSeen++
		if f.restartSeen == 1 {
			return "", f.restartErr
		}
	}
	return "", nil
}

func useKeeneticDNSGuardFakes(t *testing.T, healthy bool) {
	t.Helper()
	oldPresent, oldAlive, oldUpstream := keeneticDnsmasqServicePresent, fastDNSAlive, fastDNSUpstream
	oldWait, oldPoll := keeneticDNSGuardWait, keeneticDNSGuardPoll
	t.Cleanup(func() {
		keeneticDnsmasqServicePresent, fastDNSAlive, fastDNSUpstream = oldPresent, oldAlive, oldUpstream
		keeneticDNSGuardWait, keeneticDNSGuardPoll = oldWait, oldPoll
	})
	keeneticDnsmasqServicePresent = func() bool { return true }
	keeneticDNSGuardWait, keeneticDNSGuardPoll = 0, time.Millisecond
	fastDNSAlive = func(context.Context, bool) error {
		if healthy {
			return nil
		}
		return errors.New("dnsmasq pid or local answer missing")
	}
	fastDNSUpstream = func(context.Context) error {
		if healthy {
			return nil
		}
		return errors.New("external name did not resolve")
	}
}

func TestKeeneticDNSGuardSuccess(t *testing.T) {
	useKeeneticDNSGuardFakes(t, true)
	fake := &keeneticDNSGuardFake{}
	restored := 0
	if err := reloadKeeneticDnsmasqGuarded(context.Background(), fake.run, func() error { restored++; return nil }, true); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"dnsmasq --test -C /opt/etc/dnsmasq.conf",
		"sh /opt/etc/init.d/S56dnsmasq restart",
	}
	if !reflect.DeepEqual(fake.calls, want) || restored != 0 {
		t.Fatalf("calls = %v, restored = %d", fake.calls, restored)
	}
}

func TestKeeneticDNSGuardTestFailureRestoresWithoutRestart(t *testing.T) {
	useKeeneticDNSGuardFakes(t, true)
	fake := &keeneticDNSGuardFake{testErr: errors.New("bad ipset line")}
	restored := 0
	err := reloadKeeneticDnsmasqGuarded(context.Background(), fake.run, func() error { restored++; return nil }, true)
	if err == nil || restored != 1 || fake.restartSeen != 0 {
		t.Fatalf("err = %v, restored = %d, calls = %v", err, restored, fake.calls)
	}
}

func TestKeeneticDNSGuardRestartFailureRestartsPreviousPolicy(t *testing.T) {
	useKeeneticDNSGuardFakes(t, true)
	fake := &keeneticDNSGuardFake{restartErr: errors.New("restart failed")}
	restored := 0
	err := reloadKeeneticDnsmasqGuarded(context.Background(), fake.run, func() error { restored++; return nil }, true)
	if err == nil || restored != 1 || fake.restartSeen != 2 {
		t.Fatalf("err = %v, restored = %d, calls = %v", err, restored, fake.calls)
	}
}

func TestKeeneticDNSGuardHealthFailureRestartsPreviousPolicy(t *testing.T) {
	useKeeneticDNSGuardFakes(t, false)
	fake := &keeneticDNSGuardFake{}
	restored := 0
	err := reloadKeeneticDnsmasqGuarded(context.Background(), fake.run, func() error { restored++; return nil }, true)
	if err == nil || !strings.Contains(err.Error(), "127.0.0.1:53") || restored != 1 || fake.restartSeen != 2 {
		t.Fatalf("err = %v, restored = %d, calls = %v", err, restored, fake.calls)
	}
}

// Outside fast mode dnsmasq was restarted with a new policy file nobody had checked: one without ipset
// support did not start again, and the LAN was without DNS behind an Apply reported as done.
func TestKeeneticPolicyIsCheckedBeforeTheRestart(t *testing.T) {
	s, _, _ := fastSyncServer(t)
	useKeeneticDNSGuardFakes(t, true)
	var wrote []keeneticPolicyFile
	oldWrite := writeKeeneticPolicy
	writeKeeneticPolicy = func(p keeneticPolicyFile) error { wrote = append(wrote, p); return nil }
	t.Cleanup(func() { writeKeeneticPolicy = oldWrite })
	before, conf := keeneticPolicyFile{content: []byte("ipset=/a.example/wr_a_4\n"), existed: true}, []byte("ipset=/b.example/wr_b_4\n")

	refuse := &keeneticDNSGuardFake{testErr: errors.New("recompile with HAVE_IPSET defined")}
	err := s.keeneticPolicyReload(context.Background(), refuse.run, before, conf)
	if err == nil || !strings.Contains(err.Error(), "dnsmasq-full") || refuse.restartSeen != 0 || len(wrote) != 1 || string(wrote[0].content) != string(before.content) {
		t.Fatalf("a refused policy: err=%v restarts=%d wrote=%v", err, refuse.restartSeen, wrote)
	}
	// The file was there already (a start of the daemon): dnsmasq keeps running, the plane stays.
	wrote, refuse = nil, &keeneticDNSGuardFake{testErr: errors.New("bad option")}
	if err := s.keeneticPolicyReload(context.Background(), refuse.run, keeneticPolicyFile{content: conf, existed: true}, conf); err != nil || refuse.restartSeen != 0 || len(wrote) != 0 {
		t.Fatalf("an old policy: err=%v restarts=%d wrote=%v", err, refuse.restartSeen, wrote)
	}
	keeneticDnsmasqServicePresent = func() bool { return false } // useKeeneticDNSGuardFakes puts it back
	if err := s.keeneticPolicyReload(context.Background(), refuse.run, before, conf); err != nil || refuse.restartSeen != 0 || len(wrote) != 0 {
		t.Fatalf("no dnsmasq service: err=%v restarts=%d wrote=%v", err, refuse.restartSeen, wrote)
	}
	keeneticDnsmasqServicePresent = func() bool { return true }
	take := &keeneticDNSGuardFake{}
	if err := s.keeneticPolicyReload(context.Background(), take.run, before, conf); err != nil || take.restartSeen != 1 || len(wrote) != 0 {
		t.Fatalf("an accepted policy: err=%v restarts=%d wrote=%v", err, take.restartSeen, wrote)
	}
}

// Outside fast mode a dnsmasq that did not restart does not fail the Apply, so Diagnostics says that
// the lists' names do not work: only the log did.
func TestKeeneticNamesNotReadAreReported(t *testing.T) {
	s := applyhealth_server(t)
	s.cfg.Demo = false
	useKeeneticDNSGuardFakes(t, true)
	s.platformOf = func() platform.Platform { return platform.Keenetic }
	p := s.store.Profile()
	p.RoutingLists = []model.RoutingList{{ID: "sites", Name: "Sites", Enabled: true, Outbound: model.OutboundDirect, Manual: []string{"a.example"}}}
	if err := s.store.Replace(p); err != nil {
		t.Fatal(err)
	}
	conf := []byte("ipset=/a.example/wr_a_4\n")
	stuck := &keeneticDNSGuardFake{restartErr: errors.New("address already in use")}
	if err := s.keeneticPolicyReload(context.Background(), stuck.run, keeneticPolicyFile{}, conf); err != nil {
		t.Fatalf("a failed restart fails no Apply here: %v", err)
	}
	if row := s.listsInForceCheck(context.Background()); row.Status != "warn" || !strings.Contains(row.Summary, "DNS did not restart") {
		t.Fatalf("Diagnostics after a failed restart: %+v", row)
	}
	s.keeneticNamesUnread.Store(false) // what the next Apply does first
	if row := s.listsInForceCheck(context.Background()); strings.Contains(row.Summary, "DNS did not restart") {
		t.Fatalf("the warning outlived the next Apply: %+v", row)
	}
}
