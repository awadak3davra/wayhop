package server

import (
	"context"
	"strings"
	"sync"
	"time"

	"wayhop/internal/health"
	"wayhop/internal/keenetic"
	"wayhop/internal/model"
	"wayhop/internal/netvpn"
	"wayhop/internal/platform"
)

// handshakeReads keeps what the tunnels that are down last said of their servers (health.SetHandshakes). The
// health answer goes out every few seconds and must not wait for a router's tool, so a reading is made beside
// it and the next answer has it.
type handshakeReads struct {
	mu sync.Mutex
	by map[string]*handshakeRead
}

type handshakeRead struct {
	got  health.Handshake
	rx   int64     // bytes received by then
	at   time.Time // when it was read
	busy bool
}

const (
	handshakeEvery = 10 * time.Second // a reading older than this is made again
	handshakeKept  = time.Minute      // and one older than this is no answer
)

// forget drops what was read of a tunnel that was started since.
func (h *handshakeReads) forget(id, iface string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.by, id+"\n"+iface)
}

// tunnelHandshake answers for one tunnel at once, from the last reading.
func (s *Server) tunnelHandshake(id, iface string) health.Handshake {
	if iface == "" || s.config().Demo {
		return health.Handshake{}
	}
	read := s.readHandshake
	if read == nil {
		read = s.askHandshake
	}
	h := &s.handshakes
	h.mu.Lock()
	defer h.mu.Unlock()
	key := id + "\n" + iface
	r := h.by[key]
	if r == nil {
		for k, old := range h.by { // tunnels renamed or removed since
			if !old.busy && time.Since(old.at) > handshakeKept {
				delete(h.by, k)
			}
		}
		if h.by == nil {
			h.by = map[string]*handshakeRead{}
		}
		r = &handshakeRead{}
		h.by[key] = r
	}
	if !r.busy && time.Since(r.at) > handshakeEvery {
		r.busy = true
		ctx := s.bgContext()
		s.goBackground(func() {
			ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			got, rx := read(ctx, id, iface)
			h.mu.Lock()
			defer h.mu.Unlock()
			if got.Heard = r.got.Heard; r.got.Known && rx > r.rx {
				got.Heard = r.at
			}
			r.got, r.rx, r.at, r.busy = got, rx, time.Now(), false
		})
	}
	if time.Since(r.at) > handshakeKept {
		return health.Handshake{}
	}
	return r.got
}

// askHandshake asks whoever runs the tunnel: KeeneticOS, WayHop's own AmneziaWG engine, or the kernel. The
// second answer is the bytes received; KeeneticOS is asked for the handshake alone.
func (s *Server) askHandshake(ctx context.Context, id, iface string) (health.Handshake, int64) {
	if n := strings.TrimPrefix(iface, "nwg"); n != iface && s.detectedPlatform() == platform.Keenetic {
		show := s.underlay.show
		if show == nil {
			show = showKeeneticInterface
		}
		out, err := show(ctx, "Wireguard"+n)
		st, ok := keenetic.ParseInterfaceStatus(out)
		if err != nil || !ok || st.HandshakeAgo < 0 {
			return health.Handshake{}, 0
		}
		return health.Handshake{Known: true, At: time.Now().Add(-time.Duration(st.HandshakeAgo) * time.Second)}, 0
	}
	if s.plugins != nil {
		if at, rx, ok := s.plugins.LastHandshake(ctx, id); ok {
			return health.Handshake{Known: true, At: at}, rx
		}
	}
	at, rx, ok := netvpn.LastHandshake(ctx, iface)
	if !ok && strings.HasPrefix(iface, "wr_") {
		lacks, up := s.routerLacks(ctx, id), s.tableIO().up
		made, _ := s.madeTunnel(id)
		return health.Handshake{Lacks: lacks, Stopped: lacks == "" && made != nil && up != nil && !up(iface)}, 0
	}
	return health.Handshake{Known: ok, At: at}, rx
}

// routerLacks names the protocol of a tunnel the router was to run itself and has no packages for, "" when it
// has them or that is not known.
func (s *Server) routerLacks(ctx context.Context, id string) string {
	for _, e := range s.store.Profile().Endpoints {
		name := map[model.Protocol]string{model.ProtoWireGuard: "WireGuard", model.ProtoAmneziaWG: "AmneziaWG"}[e.Protocol]
		if e.ID != id || name == "" {
			continue
		}
		set := s.capabilitySet(ctx, false)
		switch set.Get(platform.NativeOperationCapabilityID(string(e.Protocol), platform.NativeCreate)).Reason {
		case platform.ReasonMissingService, platform.ReasonServiceNotRestarted:
			return name
		}
		return ""
	}
	return ""
}
