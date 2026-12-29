package server

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"wayhop/internal/model"
	"wayhop/internal/salvage"
)

// keptState is a server whose record holds rev, written the way an Apply writes it.
func keptState(t *testing.T, dir, rev string) *Server {
	t.Helper()
	s := &Server{applyStateDir: dir}
	recordRevision(s, rev, nil)
	return s
}

func recordRevision(s *Server, rev string, under *applyInFlight) {
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	rec := s.stateLocked()
	rec.InFlight = under
	if under == nil {
		rec.Committed = &appliedRevision{Rev: rev, At: 1700,
			Desired:         &appliedDesired{Profile: model.Profile{Endpoints: []model.Endpoint{{ID: "de-" + rev, Enabled: true}}}},
			Materialization: executionMaterializationV1{SchemaVersion: ExecutionSnapshotSchemaV1, Backend: "m-" + rev}}
	}
	s.persistLocked()
}

// started is the record a daemon started on dir works from, "" for none.
func started(dir string) (*Server, string) {
	s := &Server{applyStateDir: dir}
	c := s.committedRevision()
	if c == nil {
		return s, ""
	}
	if c.Desired == nil || len(c.Desired.Profile.Endpoints) != 1 || c.Desired.Profile.Endpoints[0].ID != "de-"+c.Rev || c.Materialization.Backend != "m-"+c.Rev {
		return s, "another content under " + c.Rev
	}
	return s, c.Rev
}

func TestADamagedApplyRecordComesBack(t *testing.T) {
	zero := func(p string) error {
		fi, err := os.Stat(p)
		if err != nil {
			return err
		}
		return os.WriteFile(p, make([]byte, fi.Size()), 0o600)
	}
	empty := func(p string) error { return os.WriteFile(p, nil, 0o600) }
	for name, hurt := range map[string]func(string) error{"zeros": zero, "empty": empty, "missing": os.Remove} {
		for _, what := range []string{"record", "desired", "materialization", "all three"} {
			dir := t.TempDir()
			keptState(t, dir, "r1")
			record := filepath.Join(dir, applyStateFileName)
			var disk applyStateDisk
			if raw, err := os.ReadFile(record); err != nil || json.Unmarshal(raw, &disk) != nil {
				t.Fatal(err)
			}
			blobs := filepath.Join(dir, applyBlobDirName)
			files := map[string]string{"record": record, "desired": blobPath(blobs, disk.Committed.Desired), "materialization": blobPath(blobs, disk.Committed.Materialization)}
			for k, p := range files {
				if what == k || what == "all three" {
					if err := hurt(p); err != nil {
						t.Fatal(err)
					}
				}
			}
			s, rev := started(dir)
			if rev != "r1" {
				t.Fatalf("%s of %s: the start works from %q", name, what, rev)
			}
			if s.restoredNow() != nil || len(salvage.Events(dir)) != 0 {
				t.Fatalf("%s of %s: nothing was lost, and the panel says %+v", name, what, salvage.Events(dir))
			}
			// The first copy is whole again: the second may go next.
			for _, p := range files {
				if err := os.Remove(p + safeCopyExt); err != nil {
					t.Fatal(err)
				}
			}
			if _, rev := started(dir); rev != "r1" {
				t.Fatalf("%s of %s: not put back, the next start works from %q", name, what, rev)
			}
		}
	}
}

func TestTheSecondCopyFollowsTheRecord(t *testing.T) {
	dir := t.TempDir()
	s := keptState(t, dir, "r1")
	good := filepath.Join(dir, applyStateFileName+safeCopyExt)
	before, _ := os.ReadFile(good)
	recordRevision(s, "", &applyInFlight{At: 5, Rev: "r2"})
	if now, _ := os.ReadFile(good); len(before) == 0 || string(now) != string(before) {
		t.Fatalf("while an Apply is under way the copy says %s", now)
	}
	s.recordApplied(false, &appliedRevision{Rev: "tested", At: 6, Materialization: applyboot_kernelMaterialization()})
	if now, _ := os.ReadFile(good); string(now) != string(before) {
		t.Fatalf("while a Test waits for its Keep the copy says %s", now)
	}
	s.recordRollback()
	recordRevision(s, "r2", nil)
	_ = os.Remove(filepath.Join(dir, applyStateFileName))
	if _, rev := started(dir); rev != "r2" {
		t.Fatalf("back to %q", rev)
	}
	files, err := os.ReadDir(filepath.Join(dir, applyBlobDirName))
	if err != nil || len(files) != 4 {
		t.Fatalf("two blobs and their copies, got %v, %v", files, err)
	}
	for _, f := range files {
		if fi, err := f.Info(); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v, %v", f.Name(), fi.Mode(), err)
		}
	}
}

// The record of an earlier build has no second copy, and none is made of one an update rewrote for it.
func TestAStartMakesTheSecondCopy(t *testing.T) {
	dir := t.TempDir()
	keptState(t, dir, "r1")
	record := filepath.Join(dir, applyStateFileName)
	drop := func() {
		_ = os.Remove(record + safeCopyExt)
		copies, _ := filepath.Glob(filepath.Join(dir, applyBlobDirName, "*"+safeCopyExt))
		for _, p := range copies {
			_ = os.Remove(p)
		}
	}
	start := func() {
		s := applystate_server(t)
		ctx, stop := context.WithCancel(context.Background())
		stop()
		s.StartApply(ctx, filepath.Join(dir, "config.json"))
		s.stopBackground()
	}
	drop()
	start()
	_ = os.Remove(record)
	if _, rev := started(dir); rev != "r1" {
		t.Fatalf("back to %q", rev)
	}
	drop()
	if err := WriteLegacyApplyState(record); err != nil {
		t.Fatal(err)
	}
	was, _ := os.ReadFile(record)
	start()
	if now, _ := os.ReadFile(record); string(now) != string(was) {
		t.Fatalf("the record for the build before was rewritten: %.200s", now)
	}
}

func TestALostApplyRecordIsTold(t *testing.T) {
	dir := t.TempDir()
	keptState(t, dir, "r1")
	for _, p := range []string{applyStateFileName, applyStateFileName + safeCopyExt} {
		if err := os.WriteFile(filepath.Join(dir, p), make([]byte, 50), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s, rev := started(dir)
	if ev := s.restoredNow(); rev != "" || len(ev) != 1 || ev[0].File != applyStateFileName || ev[0].Why != salvage.Damaged || ev[0].From != 0 {
		t.Fatalf("%q, %+v", rev, ev)
	}
	// A Test's write makes the record whole again and the notice may be dismissed: what is known of the
	// loss stays, for undoing the Test after a restart too.
	recordRevision(s, "", &applyInFlight{Rev: "test"})
	lost := func(s *Server) bool {
		s.applyState.mu.Lock()
		defer s.applyState.mu.Unlock()
		return s.stateLocked().RecordLost
	}
	if s, _ := started(dir); !lost(s) {
		t.Fatal("the start after a Test does not know that the record was lost")
	}
	recordRevision(s, "r2", nil)
	if ev := s.restoredNow(); len(ev) != 0 {
		t.Fatalf("applied again, and still %+v", ev)
	}
	if again, _ := started(dir); lost(s) || lost(again) {
		t.Fatal("applied again, and the record still counts as lost")
	}
	// A router nothing was ever applied on has lost nothing.
	if s, rev := started(t.TempDir()); rev != "" || s.restoredNow() != nil {
		t.Fatalf("%q, %+v", rev, s.restoredNow())
	}
}

func TestTheSecondCopyLeavesRoom(t *testing.T) {
	was := availBytes
	defer func() { availBytes = was }()
	availBytes = func(string) (uint64, bool) { return 100, true }
	dir := t.TempDir()
	keptState(t, dir, "r1")
	files, _ := os.ReadDir(filepath.Join(dir, applyBlobDirName))
	if len(files) != 2 {
		t.Fatalf("copies on a full flash: %v", files)
	}
	availBytes = func(string) (uint64, bool) { return 0, false }
	if !roomForCopy(dir, 1000) || roomForCopy(dir, safeCopyMax+1) {
		t.Fatal("unknown room, or a copy past the limit")
	}
}

func TestALostProfileComesBackFromTheSecondCopy(t *testing.T) {
	dir := t.TempDir()
	keptState(t, dir, "r1")
	if err := os.WriteFile(filepath.Join(dir, applyStateFileName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if p, at := AppliedProfile(dir); p == nil || at != 1700 || p.Endpoints[0].ID != "de-r1" {
		t.Fatalf("%+v, %d", p, at)
	}
}

// The loader of the kill switch guard, run by sh with nft in its place: a damaged guard is not the end of it.
func TestTheBootGuardLoadsItsSecondCopy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs sh")
	}
	dir := t.TempDir()
	etc := filepath.Join(dir, "etc")
	if err := os.MkdirAll(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	write("nft", "#!/bin/sh\ngrep -q '^table' \"$2\" || { echo \"$2: syntax error\" >&2; exit 1; }\necho \"${2##*/}\" >> "+dir+"/loaded\n", 0o755)
	write("logger", "#!/bin/sh\ncat >> "+dir+"/log\n", 0o755)
	write("on", "", 0o755)
	script := strings.NewReplacer("/etc/wayhop/", etc+"/", "/usr/sbin/wayhop", dir+"/on", "/etc/rc.d/S95wayhop", dir+"/on").Replace(ksBootGuardScript)
	write("run", script+"\nstart\n", 0o755)
	for _, tc := range []struct {
		name, guard, good string
		loaded            []string
	}{
		{"whole", "table a", "table a", []string{"ks-guard.nft", "ks-learned.nft"}},
		{"zeros", "\x00\x00\x00", "table a", []string{"ks-guard.nft.good", "ks-learned.nft"}},
		{"empty", "", "table a", []string{"ks-guard.nft.good", "ks-learned.nft"}},
		{"both", "\x00", "\x00", nil},
		{"none", "", "", nil},
	} {
		_ = os.Remove(filepath.Join(dir, "loaded"))
		write("etc/ks-guard.nft", tc.guard, 0o600)
		write("etc/ks-guard.nft.good", tc.good, 0o600)
		write("etc/ks-learned.nft", "table l", 0o600)
		cmd := exec.Command("sh", filepath.Join(dir, "run"))
		cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", tc.name, err, out)
		}
		got, _ := os.ReadFile(filepath.Join(dir, "loaded"))
		if l := strings.Fields(string(got)); !slices.Equal(l, tc.loaded) {
			t.Errorf("%s: loaded %v, want %v", tc.name, l, tc.loaded)
		}
	}
}
