package core

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// brokenCacheCore is a core that says what sing-box said and ends while its cache.db holds "bad".
func brokenCacheCore(t *testing.T, says string) (s *SingBox, cache string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake core is a shell script")
	}
	dir := t.TempDir()
	cache = filepath.Join(dir, "cache.db")
	bin, config := filepath.Join(dir, "sing-box"), filepath.Join(dir, "singbox.json")
	script := fmt.Sprintf("#!/bin/sh\nif grep -q bad %q 2>/dev/null; then\ncat <<'X' >&2\n%s\nX\nexit 2\nfi\n[ -e %q ] || echo new > %q\nexec sleep 60\n", cache, says, cache, cache)
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, []byte(fmt.Sprintf(`{"experimental":{"cache_file":{"enabled":true,"path":%q}}}`, cache)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cache, []byte("bad\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s = New(bin, config)
	t.Cleanup(func() { _ = s.Shutdown() })
	return s, cache
}

func ended(t *testing.T, s *SingBox) {
	t.Helper()
	for i := 0; i < 500 && s.Alive(); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if s.Alive() {
		t.Fatal("the core runs on")
	}
}

func holds(path string) string { b, _ := os.ReadFile(path); return string(b) }

func TestADamagedCacheIsRemovedBeforeTheNextStart(t *testing.T) {
	for name, says := range map[string]string{
		"a page of the database": "panic: assertion failed: Page expected to be: 12, but self identifies as 0\n\ngoroutine 1 [running]:\n" + "github.com/sagernet/bbolt/internal/common.Assert(...)",
		"its own frames":         "panic: invalid freelist page: 0, page type is unknown<00>\n\ngoroutine 1 [running]:\n" + "github.com/sagernet/bbolt.(*DB).loadFreelist(0x1)",
		"a rule-set in it":       "\x1b[31mFATAL\x1b[0m[0000] start service: initialize rule-set[0]: restore cached rule-set: invalid character '\\x00' in string literal",
	} {
		t.Run(name, func(t *testing.T) {
			s, cache := brokenCacheCore(t, says)
			if err := s.Start(); err != nil {
				t.Fatal(err)
			}
			ended(t, s)
			if got := holds(cache); got != "bad\n" {
				t.Fatalf("the file was touched before a start: %q", got)
			}
			if started, err := s.StartIfDesiredDead(); err != nil || !started {
				t.Fatalf("the watchdog's start: %v, %v", started, err)
			}
			for i := 0; i < 500 && holds(cache) != "new\n"; i++ {
				time.Sleep(10 * time.Millisecond)
			}
			if got := holds(cache); got != "new\n" || !s.Alive() {
				t.Fatalf("the core has %q, alive %v", got, s.Alive())
			}
		})
	}
}

// Every other end of the core leaves the file: it holds the pick of a group.
func TestACrashForAnotherReasonKeepsTheCache(t *testing.T) {
	s, cache := brokenCacheCore(t, "panic: runtime error: index out of range [3] with length 3\n\ngoroutine 41 [running]:\n"+"github.com/sagernet/sing-box/dns.(*Router).Exchange(0x1)")
	for i := 0; i < 2; i++ {
		if err := s.Start(); err != nil {
			t.Fatal(err)
		}
		ended(t, s)
	}
	if got := holds(cache); got != "bad\n" {
		t.Fatalf("the cache: %q", got)
	}
}

// Only a file of the generator's name is removed, whatever the config says.
func TestOnlyTheCoresCacheIsRemoved(t *testing.T) {
	s, cache := brokenCacheCore(t, "")
	other := filepath.Join(filepath.Dir(cache), "profile.json")
	if err := os.WriteFile(other, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{fmt.Sprintf(`{"experimental":{"cache_file":{"path":%q}}}`, other), `{}`, `{`} {
		if err := os.WriteFile(s.config, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
		s.cacheBroken = true
		s.dropCacheLocked()
		if s.cacheBroken || holds(other) != "{}" || holds(cache) != "bad\n" {
			t.Fatalf("%s: %v %q %q", c, s.cacheBroken, holds(other), holds(cache))
		}
	}
}

func TestAMarkCutInTwoIsSeen(t *testing.T) {
	for _, m := range cacheMarks {
		for cut := 1; cut < len(m); cut++ {
			w := &cacheWatch{}
			_, _ = w.Write(append([]byte("some output before it, longer than what is kept: x"), m[:cut]...))
			_, _ = w.Write(append(append([]byte(nil), m[cut:]...), " and after"...))
			if !w.seen.Load() {
				t.Fatalf("%s cut at %d", m, cut)
			}
		}
	}
}
