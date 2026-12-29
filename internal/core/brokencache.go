package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sync/atomic"
)

// A power cut can leave the core's own cache.db damaged. sing-box before 1.14 then ends on every start: its
// database panics on a page that is not there, or a downloaded rule-set kept in the file does not read. No
// restart cures that, so the file is removed before the next one and the core makes a new one, which is
// what 1.14 does by itself. Lost with it: the rule-sets (downloaded again), the pick of a group and the
// FakeIP addresses handed out.

// cacheMarks are what such a run says before it ends: the database's package in the panic's trace, and
// the rule-set that did not read.
var cacheMarks = [][]byte{[]byte("/bbolt."), []byte("/bbolt/"), []byte("restore cached rule-set")}

// cacheWatch reads one run's output for cacheMarks.
type cacheWatch struct {
	tail []byte // the end of the last write: a mark may be cut in two
	seen atomic.Bool
}

func (c *cacheWatch) Write(p []byte) (int, error) {
	if c.seen.Load() {
		return len(p), nil
	}
	b := append(c.tail, p...)
	for _, m := range cacheMarks {
		if bytes.Contains(b, m) {
			c.seen.Store(true)
		}
	}
	c.tail = append([]byte(nil), b[max(0, len(b)-32):]...)
	return len(p), nil
}

// CacheBroken reports that the last run ended over a damaged cache.db, which the next start removes.
func (s *SingBox) CacheBroken() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cacheBroken
}

// dropCacheLocked removes the cache file the config names. The caller holds s.mu, and no core runs.
func (s *SingBox) dropCacheLocked() {
	s.cacheBroken = false
	raw, err := os.ReadFile(s.config)
	if err != nil {
		return
	}
	var cfg struct {
		Experimental struct {
			CacheFile struct {
				Path string `json:"path"`
			} `json:"cache_file"`
		} `json:"experimental"`
	}
	if json.Unmarshal(raw, &cfg) != nil {
		return
	}
	path := cfg.Experimental.CacheFile.Path
	if filepath.Base(path) != "cache.db" { // the name the generator gives it: nothing else is removed
		return
	}
	switch err := os.Remove(path); {
	case err == nil:
		log.Printf("core: sing-box could not read its cache (damaged by a power cut?): removed %s, the core makes a new one", path)
	case !errors.Is(err, fs.ErrNotExist):
		log.Printf("core: sing-box could not read its cache %s, and it cannot be removed: %v", path, err)
	}
}
