package server

import (
	"context"
	"os"
	"sync"
	"time"
)

// coreDigestTimeout bounds one full read of the configured core. It is separate from the version
// run's budget because reading a large binary from flash on a router with little free memory is
// the slow part, and it only happens when the file's identity changes.
const coreDigestTimeout = 60 * time.Second

// coreDigestKey is the identity a cached digest is valid for. ctime is in it because no write,
// including one that restores mtime afterwards, can preserve it.
type coreDigestKey struct {
	path         string
	dev, ino     uint64
	size         int64
	mtime, ctime int64
}

var coreDigestCache struct {
	mu     sync.Mutex
	key    coreDigestKey
	digest string
	ok     bool
}

// cachedCoreDigest returns the SHA-256 of path, reusing the last result while the file's identity
// (device, inode, size, mtime, ctime) is unchanged. fi must be a fresh Stat of path. On platforms
// without a change time the file is hashed every time.
func cachedCoreDigest(ctx context.Context, path string, fi os.FileInfo) (string, error) {
	key, cacheable := coreDigestKeyFor(path, fi)
	if cacheable {
		coreDigestCache.mu.Lock()
		if coreDigestCache.ok && coreDigestCache.key == key {
			d := coreDigestCache.digest
			coreDigestCache.mu.Unlock()
			return d, nil
		}
		coreDigestCache.mu.Unlock()
	}
	hashCtx, cancel := context.WithTimeout(ctx, coreDigestTimeout)
	defer cancel()
	digest, err := sha256FileContext(hashCtx, path)
	if err != nil {
		return "", err
	}
	if cacheable {
		coreDigestCache.mu.Lock()
		coreDigestCache.key, coreDigestCache.digest, coreDigestCache.ok = key, digest, true
		coreDigestCache.mu.Unlock()
	}
	return digest, nil
}

func coreDigestKeyFor(path string, fi os.FileInfo) (coreDigestKey, bool) {
	if fi == nil {
		return coreDigestKey{}, false
	}
	dev, ino, ctime, ok := fileChangeIdentity(fi)
	if !ok {
		return coreDigestKey{}, false
	}
	return coreDigestKey{path: path, dev: dev, ino: ino, size: fi.Size(),
		mtime: fi.ModTime().UnixNano(), ctime: ctime}, true
}
