package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"wayhop/internal/atomicfile"
	"wayhop/internal/config"
	"wayhop/internal/core"
	"wayhop/internal/updater"
)

// The generator renders the sing-box 1.12 schema unless it is told the core is 1.14 or newer
// (generator.Options.CoreVersion). On 1.15 that schema no longer starts: dns.independent_cache stops
// the core at startup and a remote rule-set's download_detour stops it at the first fetch. So every
// config WayHop writes for the router has to say which sing-box will read it.
//
// The Apply pipeline already has that answer: its host snapshot runs the configured binary's
// `version` and pins it to the binary's digest, and materialize passes it on. Generate, the preview
// and the plugin sync build their options here instead, from the same configured binary.

// coreVersionProbeTimeout bounds one `sing-box version` run. A cold start of a 45-65 MB core from a
// compressed UBIFS overlay on a router with little free RAM was measured at 2.3 s on aarch64, and
// a slower one passes 4 s: the old budget then read as "unknown core", which held every XHTTP
// endpoint off and rendered the 1.12 schema. The updater's own version probe (the Components page)
// uses the same budget: one binary, one answer about whether it reports a version.
const coreVersionProbeTimeout = updater.VersionProbeTimeout

// coreVersionFile keeps the last good answer, with the binary identity it came from, across
// restarts (in Config.DataDir): the first probe after a boot is the cold one.
const coreVersionFile = "core-version.json"

// coreVersionRetry is how long a failed probe of an unchanged binary is remembered before it is
// tried again: long enough that a broken binary is not run on every preview, short enough that a
// transient failure (the binary busy while the updater writes it) does not pin the old schema.
const coreVersionRetry = time.Minute

// coreVersionCache holds the last `sing-box version` answer and the binary identity it came from.
type coreVersionCache struct {
	mu       sync.Mutex
	key      string
	version  string
	failedAt time.Time
	// good is the last version a probe answered, for goodKey; loaded is whether coreVersionFile has
	// been read since the daemon started.
	good, goodKey string
	loaded        bool
	// retrying: a background retry of a binary that failed is running (coreVersion).
	retrying bool
	// startErr is why the binary does not start here, nil when it does or that is not certain. Read
	// without mu: a health request must not wait for a probe.
	startErr atomic.Pointer[string]
}

// coreVersionRecord is coreVersionFile's content.
type coreVersionRecord struct {
	Key     string `json:"key"`
	Version string `json:"version"`
}

// coreVersion returns the configured sing-box's raw `version` output for the generator, or "" when
// it is unknown, which keeps the 1.12 schema every supported core accepts. A demo daemon answers ""
// so its config stays the same on every host: the sing-box on a developer's machine is not the
// router's. The binary is run again only when its path, size or modification time changes, which
// is what an engine update changes.
func (s *Server) coreVersion(c config.Config) string {
	if c.Demo {
		return ""
	}
	bin := strings.TrimSpace(c.SingBox.Bin)
	if bin == "" {
		return ""
	}
	bin = core.Located(bin)
	if found, err := exec.LookPath(bin); err == nil {
		bin = found
	}
	st, err := os.Stat(bin)
	if err != nil || st.IsDir() {
		s.coreVer.startErr.Store(nil)
		return ""
	}
	key := fmt.Sprintf("%s|%d|%d", bin, st.Size(), st.ModTime().UnixNano())

	s.coreVer.mu.Lock()
	defer s.coreVer.mu.Unlock()
	if s.coreVer.key == key && s.coreVer.version != "" {
		return s.coreVer.version
	}
	if s.coreVer.key == key && !s.coreVer.failedAt.IsZero() {
		// This binary failed before. Its retry runs in the background: run here, under the lock, every
		// save, preview and Apply waited out the probe's whole budget once a minute for as long as the
		// binary kept failing. Until it answers, the answer is the last good one, or unknown.
		if time.Since(s.coreVer.failedAt) >= coreVersionRetry && !s.coreVer.retrying {
			s.coreVer.retrying = true
			go func() {
				out, err := s.runCoreVersionProbe(c, bin)
				s.coreVer.mu.Lock()
				defer s.coreVer.mu.Unlock()
				s.coreVer.retrying = false
				if s.coreVer.key == key { // not a binary replaced since
					s.recordCoreVersion(c, key, out, err)
				}
			}()
		}
		if s.coreVer.goodKey == key {
			return s.coreVer.good
		}
		return ""
	}
	// The first probe of a binary waits for its answer: the config being built needs it.
	out, err := s.runCoreVersionProbe(c, bin)
	return s.recordCoreVersion(c, key, out, err)
}

// runCoreVersionProbe runs the configured binary's `version` within coreVersionProbeTimeout.
func (s *Server) runCoreVersionProbe(c config.Config, bin string) (string, error) {
	probe := s.coreVersionOf
	if probe == nil {
		probe = func(ctx context.Context, bin string) (string, error) {
			return core.New(bin, c.SingBox.Config).Version(ctx)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), coreVersionProbeTimeout)
	defer cancel()
	return probe(ctx, bin)
}

// recordCoreVersion keeps a probe's answer for binary identity key and returns the version to use.
// The caller holds s.coreVer.mu.
func (s *Server) recordCoreVersion(c config.Config, key, out string, err error) string {
	s.coreVer.key = key
	path := ""
	if dir := strings.TrimSpace(c.DataDir); dir != "" {
		if st, serr := os.Stat(dir); serr == nil && st.IsDir() { // never created here: not this daemon's to make
			path = filepath.Join(dir, coreVersionFile)
		}
	}
	if !s.coreVer.loaded && path != "" {
		s.coreVer.loaded = true
		var rec coreVersionRecord
		if b, rerr := os.ReadFile(path); rerr == nil && json.Unmarshal(b, &rec) == nil {
			s.coreVer.good, s.coreVer.goodKey = strings.TrimSpace(rec.Version), rec.Key
		}
	}
	if err != nil || strings.TrimSpace(out) == "" {
		// The same binary answered before (this run or an earlier one): a slow or busy start is not a
		// different core. Retried after coreVersionRetry all the same.
		s.coreVer.version, s.coreVer.failedAt = "", time.Now()
		if s.coreVer.goodKey == key && s.coreVer.good != "" {
			s.coreVer.startErr.Store(nil)
			return s.coreVer.good
		}
		if why := coreStartCause(out, err); why != "" {
			s.coreVer.startErr.Store(&why)
		} else {
			s.coreVer.startErr.Store(nil)
		}
		return ""
	}
	s.coreVer.startErr.Store(nil)
	s.coreVer.version, s.coreVer.failedAt = strings.TrimSpace(out), time.Time{}
	if s.coreVer.goodKey != key || s.coreVer.good != s.coreVer.version {
		s.coreVer.good, s.coreVer.goodKey = s.coreVer.version, key
		if path != "" {
			if b, merr := json.Marshal(coreVersionRecord{Key: key, Version: s.coreVer.version}); merr == nil {
				if werr := atomicfile.Write(path, b, 0o600); werr != nil {
					log.Printf("core version: could not keep the answer for the next start: %v", werr)
				}
			}
		}
	}
	return s.coreVer.version
}

// The causes the panel has in the reader's language; anything else is the core's own last line.
const (
	coreCauseLibc = "it was built for another C library"
	coreCauseCPU  = "it was built for another processor"
	coreCauseMode = "its file is not executable"
)

// coreStartCause says why a core that was run for its version did not start, or "" when that is not
// certain: no answer in time, killed for memory, a file still being written. The caller then keeps
// asking instead of telling the operator that the core is broken.
func coreStartCause(out string, err error) string {
	switch {
	case err == nil, errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return ""
	case errors.Is(err, fs.ErrNotExist): // the file is there: what is missing is its program loader
		return coreCauseLibc
	case errors.Is(err, syscall.ENOEXEC):
		return coreCauseCPU
	case errors.Is(err, fs.ErrPermission):
		return coreCauseMode
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return ""
	}
	how := exit.String()
	switch {
	case strings.Contains(how, "illegal instruction"):
		return coreCauseCPU
	case strings.Contains(how, "killed"):
		return ""
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	if last == "" {
		return how
	}
	if r := []rune(last); len(r) > 200 {
		last = string(r[:200])
	}
	return last
}

// coreStartError is why the configured core does not start on this router, "" when it does, is absent
// or has not been asked yet. It runs nothing.
func (s *Server) coreStartError() string {
	if why := s.coreVer.startErr.Load(); why != nil {
		return *why
	}
	return ""
}

// executionCoreVersion is the version an Apply's host snapshot read from the configured binary,
// pinned to that binary's digest, so the config is rendered for the core that will run it. "" unless
// the identity probe completed.
func executionCoreVersion(h HostSnapshotV1) string {
	if h.Core.State != coreStateReady || !h.Core.Runnable {
		return ""
	}
	return h.Core.Version
}
