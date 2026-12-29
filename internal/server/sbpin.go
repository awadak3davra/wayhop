package server

import (
	"context"
	"time"

	"wayhop/internal/initserver"
	"wayhop/internal/updater"
)

// singBoxPin resolves a sing-box release over api.github.com directly, never through a mirror, and
// returns its version and tarball digests for the server script. The server downloads the tarball
// through the same mirrors, so a mirror that answered this question too would supply both the binary
// and the checksum it is checked against. version "" means the newest stable release. nil on any
// failure or in demo: the server script then asks api.github.com itself and still refuses a tarball it
// cannot check (SEC-02).
func (s *Server) singBoxPin(ctx context.Context, version string) *initserver.SingBoxPin {
	if s.updater == nil || s.config().Demo {
		return nil
	}
	e := updater.EngineByID("sing-box")
	if e == nil {
		return nil
	}
	want := updater.ParseVersion(version)
	if version != "" && want == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	rel, err := s.updater.ReleaseDirect(updater.ForServer(ctx), *e, want)
	if err != nil {
		return nil
	}
	digests := make(map[string]string, len(rel.Assets))
	for _, a := range rel.Assets {
		digests[a.Name] = a.Digest
	}
	return initserver.PinFromAssets(rel.Tag, digests)
}
