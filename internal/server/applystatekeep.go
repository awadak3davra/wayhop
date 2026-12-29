package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"

	"wayhop/internal/atomicfile"
	"wayhop/internal/salvage"
	"wayhop/internal/updater"
)

// applystatekeep.go: the second copy of what a start brings the router back from. An apply-state.json, or a
// blob it names, that a power cut emptied left the daemon with "nothing applied yet": no tunnel and no list
// after that boot until somebody opened the panel and pressed Apply, and with a kill switch no site of those
// lists either.

// safeCopyExt is a file's second copy, beside it.
const safeCopyExt = ".good"

// safeCopyMax bounds a copy; the routers that hold more have a disk for it, and a restart reads it whole.
const safeCopyMax = 4 << 20

// roomForCopy lets a second copy take a sixteenth of what is free: the next Apply writes there too.
func roomForCopy(dir string, size int64) bool {
	if size > safeCopyMax {
		return false
	}
	free, known := availBytes(dir)
	return !known || uint64(size) <= free/16
}

var availBytes = updater.AvailBytes

// keepStateCopyLocked keeps the record just written, and the blobs it names, a second time. Not while an
// Apply is under way or a Test waits for its Keep: until then the copy says what ran before. Caller holds
// applyState.mu.
func (s *Server) keepStateCopyLocked(record []byte, named map[string]bool) {
	st := &s.applyState
	if st.rec.InFlight != nil || st.rec.Live != nil {
		return
	}
	dir := s.applyBlobDir()
	for sum := range named {
		p := blobPath(dir, sum)
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		if have, err := os.Stat(p + safeCopyExt); err == nil && have.Size() == fi.Size() || !roomForCopy(dir, fi.Size()) {
			continue
		}
		data, err := os.ReadFile(p)
		if err == nil {
			err = atomicfile.Write(p+safeCopyExt, data, 0o600)
		}
		if err != nil {
			log.Printf("apply-state: no second copy of %s: %v", filepath.Base(p), err)
		}
	}
	if err := atomicfile.Write(st.path+safeCopyExt, record, 0o600); err != nil {
		log.Printf("apply-state: no second copy of the record: %v", err)
	}
}

// keepStateCopyAtStart makes the second copy of a record an earlier build left without one, or changed since.
// A schema-2 record is left as it is: an update wrote it for the build before this one, which may come back.
func (s *Server) keepStateCopyAtStart() {
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	s.stateLocked()
	path := s.applyState.path
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var head struct {
		Schema int `json:"schema"`
	}
	have, _ := os.ReadFile(path + safeCopyExt)
	if bytes.Equal(raw, have) || json.Unmarshal(raw, &head) != nil || head.Schema != applyStateSchema {
		return
	}
	s.persistLocked()
}

// blobFromCopy reads sum from its second copy into v and puts the blob back.
func blobFromCopy(dir, sum string, v any) error {
	p := blobPath(dir, sum)
	if err := readBlobFile(p+safeCopyExt, sum, v); err != nil {
		return err
	}
	data, err := os.ReadFile(p + safeCopyExt)
	if err == nil {
		err = atomicfile.Write(p, data, 0o600)
	}
	if err != nil {
		log.Printf("apply-state: %s could not be put back from its copy: %v", filepath.Base(p), err)
	}
	return nil
}

// stateFromCopyLocked takes the record from its second copy, why being what is wrong with the first. False
// when there is none that can be read. Caller holds applyState.mu.
func (s *Server) stateFromCopyLocked(why error) bool {
	st := &s.applyState
	raw, err := os.ReadFile(st.path + safeCopyExt)
	if err != nil {
		return false
	}
	rec, err := s.decodeApplyState(raw)
	if err != nil {
		log.Printf("apply-state: the second copy cannot be used either: %v", err)
		return false
	}
	st.rec = rec
	s.settleLoadedLocked()
	if errors.Is(why, fs.ErrNotExist) {
		why = errors.New("missing")
	}
	log.Printf("apply-state: %s: %v. Its second copy took its place", st.path, why)
	s.persistLocked()
	return true
}

// noteStateLostLocked leaves word for the Dashboard that what ran before cannot be brought back.
func (s *Server) noteStateLostLocked(raw []byte, err error) {
	st := &s.applyState
	st.rec.RecordLost = true
	d := &salvage.Damage{Why: salvage.Damaged, Err: err}
	if len(bytes.TrimSpace(raw)) == 0 {
		d.Why = salvage.Empty
	}
	salvage.Note(st.path, d, "", 0)
	ev := salvage.Events(filepath.Dir(st.path))
	s.restored.Store(&ev)
}

// lostRecordHold is how undoing failed keeps its kill switch when the record of what ran before it is lost;
// nil otherwise. The start after the loss leaves that kill switch closed (the guard's boot copy, the
// backstop's hook), so a Test that is cancelled, or whose window ends with nobody there, must not open it:
// with no baseline to go back to, the plane was taken down with its guard and the lists went to the provider.
// A first Test on a router nothing was applied on goes back to that router.
func (s *Server) lostRecordHold(ops applyExecOps, failed *executionMaterializationV1) *killSwitchOffHold {
	if failed == nil || !failed.known() || materializationIsDemo(failed) || ops.killSwitchOffHold == nil {
		return nil
	}
	s.applyState.mu.Lock()
	rec := s.stateLocked()
	lost := rec.RecordLost && rec.Committed == nil
	s.applyState.mu.Unlock()
	if !lost {
		return nil
	}
	return ops.killSwitchOffHold(failed.Kernel)
}

// restoredNow is what the Dashboard tells: a lost record is old news once something has been applied again.
func (s *Server) restoredNow() []salvage.Event {
	all := s.restored.Load()
	if all == nil {
		return nil
	}
	applied := s.committedRevision() != nil
	out := make([]salvage.Event, 0, len(*all))
	for _, e := range *all {
		if e.File != applyStateFileName || !applied {
			out = append(out, e)
		}
	}
	return out
}
