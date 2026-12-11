//go:build linux

package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCachedCoreDigestReusesAndSeesInPlaceRewrite(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sing-box")
	if err := os.WriteFile(p, []byte("first-contents"), 0o755); err != nil {
		t.Fatal(err)
	}
	stat := func() os.FileInfo {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		return fi
	}
	ctx := context.Background()
	d1, err := cachedCoreDigest(ctx, p, stat())
	if err != nil {
		t.Fatal(err)
	}
	if want, _ := sha256FileContext(ctx, p); d1 != want {
		t.Fatalf("digest %s, want %s", d1, want)
	}
	key, _ := coreDigestKeyFor(p, stat())
	coreDigestCache.mu.Lock()
	// Poison the cached value: a hit must return it, proving the file was not read again.
	coreDigestCache.digest = "cached"
	hit := coreDigestCache.ok && coreDigestCache.key == key
	coreDigestCache.mu.Unlock()
	if !hit {
		t.Fatal("unchanged file did not produce a cache entry for its identity")
	}
	if d, _ := cachedCoreDigest(ctx, p, stat()); d != "cached" {
		t.Fatalf("unchanged file was hashed again: %s", d)
	}

	// Same size, new bytes, mtime restored: only ctime moves, and that must defeat the cache.
	before := stat()
	time.Sleep(20 * time.Millisecond)
	if err := os.WriteFile(p, []byte("other-contents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, before.ModTime(), before.ModTime()); err != nil {
		t.Fatal(err)
	}
	d2, err := cachedCoreDigest(ctx, p, stat())
	if err != nil {
		t.Fatal(err)
	}
	if want, _ := sha256FileContext(ctx, p); d2 != want || d2 == "cached" {
		t.Fatalf("in-place rewrite returned %s, want fresh %s", d2, want)
	}
}
