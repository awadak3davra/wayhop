package server

// remotepersist.go keeps the remote lists' last good content on flash, so a reboot does not leave the
// kernel without them until the first fetch: LoadFastDNSRemoteCache reads it at daemon start, before
// the boot converge installs the plane. With that copy a remote list is no reason for the core pin
// (pbr RemoteSet.Durable) nor, when WayHop read it natively and all of it is expressible, for the core
// (generator.FastPlaneCoreFreeHeld).
//
// Flash wear: one gzip file beside apply-state.json (remote-lists.json.gz). It is written only when
// the content changed (a hash of it is compared first), at once when a list gains its first copy of
// the source it now names (that is what makes it durable), otherwise at most once per
// remotePersistEvery. Nothing here depends on the fetch time: a refresh that brings the same content
// writes nothing.

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"time"

	"wayhop/internal/atomicfile"
	"wayhop/internal/model"
	"wayhop/internal/pbr"
)

const (
	// remoteListsFile is the copy's name in the state directory.
	remoteListsFile = "remote-lists.json.gz"
	// remotePersistEvery is the shortest gap between two writes that only refresh content every list
	// already has a copy of (the refresh interval itself is at least 6h, model.MinCIDRRefreshHours).
	remotePersistEvery = 6 * time.Hour
	// remotePersistMax bounds the copy (compressed file and its JSON), read back at boot before the
	// HTTP listen under the daemon's 64 MiB soft memory limit. It is twice what one list's own copy may
	// be (fastRemoteMaxJSON): the names fast mode carries are bounded across every list (fastNamesMax,
	// about 1.5 MiB of JSON at typical lengths), and a list at its prefix bound (fastRemoteMaxCIDRs) is
	// about 2.5 MiB, so a setup of several large lists fits. A larger copy is not written, and one
	// found on flash is not read: those lists are fetched again.
	remotePersistMax    = 2 * fastRemoteMaxJSON
	remotePersistSchema = 1
)

// remotePersistState is what the copy on flash holds. Guarded by fastDNSRuntime.mu.
type remotePersistState struct {
	has bool
	sum [32]byte          // sha256 of the copy's JSON
	at  time.Time         // when it was written
	src map[string]string // list id -> the source its content is of
}

// holds reports a copy of list id's content of source on flash.
func (p *remotePersistState) holds(id, source string) bool {
	return source != "" && p.src[id] == source
}

type remoteListsDoc struct {
	Schema int              `json:"schema"`
	Lists  []remoteListCopy `json:"lists"`
}

type remoteListCopy struct {
	ID  string        `json:"id"`
	Set pbr.RemoteSet `json:"set"`
}

// remoteListsPath is the copy's path: beside apply-state.json, on the flash that survives a reboot
// (DataDir is RAM on OpenWrt). "" when the state directory is not known.
func (s *Server) remoteListsPath() string {
	dir := s.stateDir()
	if dir == "" {
		return ""
	}
	return statePath(filepath.Join(dir, remoteListsFile))
}

// readRemoteLists reads the copy on flash: the content by list id, the hash of its JSON and when it
// was written. A missing or unreadable copy is empty, never fatal (the lists are fetched again).
func readRemoteLists(path string) (sets map[string]pbr.RemoteSet, sum [32]byte, mod time.Time, ok bool) {
	if path == "" {
		return nil, sum, mod, false
	}
	st, err := os.Stat(path)
	if err != nil || st.Size() > remotePersistMax {
		return nil, sum, mod, false
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, sum, mod, false
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		log.Printf("fast path: %s is unreadable (%v); the remote lists will be fetched again", path, err)
		return nil, sum, mod, false
	}
	// Decoded as it is read, never held whole: the JSON and the sets built from it at once would be
	// twice the copy at the boot's memory peak. The hash is taken over the same bytes as they pass.
	h := sha256.New()
	n := &countingReader{r: io.LimitReader(zr, remotePersistMax+1)}
	dec := json.NewDecoder(io.TeeReader(n, h))
	var doc remoteListsDoc
	err = dec.Decode(&doc)
	if err == nil {
		// One JSON document and nothing after it, as json.Unmarshal required; this also reads the
		// rest through the hash.
		if _, terr := dec.Token(); terr != io.EOF {
			err = errors.New("data after the JSON document")
		}
	}
	if n.n > remotePersistMax {
		err = errTooLargeCopy
	}
	if err != nil || doc.Schema != remotePersistSchema {
		if errors.Is(err, errTooLargeCopy) {
			doc = remoteListsDoc{} // a partly decoded document says nothing about the copy
		}
		log.Printf("fast path: %s is unreadable (%v, schema %d); the remote lists will be fetched again", path, err, doc.Schema)
		return nil, sum, mod, false
	}
	sets = map[string]pbr.RemoteSet{}
	for _, c := range doc.Lists {
		if c.ID != "" && c.Set.Source != "" {
			sets[c.ID] = c.Set
		}
	}
	copy(sum[:], h.Sum(nil))
	return sets, sum, st.ModTime(), true
}

var errTooLargeCopy = errors.New("larger than the copy may be")

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	k, err := c.r.Read(p)
	c.n += int64(k)
	return k, err
}

// persistRemoteLists writes the loaded content of the profile's enabled remote lists to flash when it
// differs from the copy there: at once when a list's copy is missing or of another source, otherwise
// once remotePersistEvery has passed since the last write.
func (s *Server) persistRemoteLists(now time.Time) {
	if s == nil || s.store == nil {
		return
	}
	path := s.remoteListsPath()
	if path == "" {
		return
	}
	s.fastDNS.persistMu.Lock()
	defer s.fastDNS.persistMu.Unlock()
	p := s.store.Profile()
	doc := remoteListsDoc{Schema: remotePersistSchema, Lists: []remoteListCopy{}}
	src := map[string]string{}
	urgent := false
	s.fastDNS.mu.Lock()
	for _, rl := range p.RoutingLists {
		if !rl.Enabled || rl.Source == "" {
			continue
		}
		e, ok := s.fastDNS.remote[rl.ID]
		if !ok || e.fetched.IsZero() || e.set.Source != rl.Source {
			continue
		}
		doc.Lists = append(doc.Lists, remoteListCopy{ID: rl.ID, Set: e.set})
		src[rl.ID] = rl.Source
		urgent = urgent || !s.fastDNS.persist.holds(rl.ID, rl.Source)
	}
	prev := s.fastDNS.persist
	s.fastDNS.mu.Unlock()
	sort.Slice(doc.Lists, func(i, j int) bool { return doc.Lists[i].ID < doc.Lists[j].ID })
	// The sets are never changed in place (a refresh replaces them), so they are read unlocked.
	raw, err := json.Marshal(doc)
	if err != nil {
		return
	}
	if len(raw) > remotePersistMax {
		// It could not be read back at boot (readRemoteLists): a copy kept would only cost flash.
		log.Printf("fast path: the remote lists (%d MiB) exceed the copy kept on flash (%d MiB); they are fetched again after a reboot", len(raw)>>20, remotePersistMax>>20)
		return
	}
	sum := sha256.Sum256(raw)
	if prev.has && sum == prev.sum {
		atomicfile.NoteSkip(path, len(raw))
		return
	}
	if prev.has && !urgent && now.Sub(prev.at) < remotePersistEvery {
		return // a later refresh writes it
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	_, _ = zw.Write(raw)
	if err := zw.Close(); err != nil {
		return
	}
	if err := atomicfile.Write(path, buf.Bytes(), 0o600); err != nil {
		log.Printf("fast path: keeping the remote lists on flash: %v", err)
		return
	}
	s.fastDNS.mu.Lock()
	s.fastDNS.persist = remotePersistState{has: true, sum: sum, at: now, src: src}
	s.fastDNS.mu.Unlock()
}

// remoteHeld says which enabled remote lists the kernel holds by itself, from the content a compile
// was given (pbr Options.RemoteSets, as fastRemoteSets fills it): read natively (not ViaCore), all of
// it expressible (fastRemoteSets already cleared what a direct list cannot express), and with a copy
// on flash (Durable). Everything else keeps the core (generator.FastPlaneCoreFreeHeld).
func remoteHeld(prof *model.Profile, sets map[string]pbr.RemoteSet) func(string) bool {
	held := map[string]bool{}
	for i := range prof.RoutingLists {
		rl := &prof.RoutingLists[i]
		if !rl.Enabled || rl.Source == "" {
			continue
		}
		set, ok := sets[rl.ID]
		if ok && set.Source == rl.Source && set.Durable && !set.ViaCore && len(set.Unrepresentable) == 0 {
			held[rl.ID] = true
		}
	}
	return func(id string) bool { return held[id] }
}
