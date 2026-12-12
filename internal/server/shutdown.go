package server

import (
	"context"
	"net/http"
	"sync"
)

// streamStop is closed once the daemon starts shutting down. http.Server.Shutdown waits for every
// active request to finish but does not cancel their contexts, and a streaming response (the
// dashboard's /api/traffic/stream SSE) only ends when its client goes away. One open dashboard
// therefore held Shutdown for its whole deadline, and procd's stop timeout then SIGKILLed the
// daemon before it saved the fast DNS cache, stopped the plugins and flushed the write-behind caches.
// The zero value is ready to use.
type streamStop struct {
	once  sync.Once
	ch    chan struct{}
	close sync.Once
}

func (st *streamStop) done() <-chan struct{} {
	st.once.Do(func() { st.ch = make(chan struct{}) })
	return st.ch
}

func (st *streamStop) stop() {
	st.done()
	st.close.Do(func() { close(st.ch) })
}

// BeginShutdown ends every streaming response. Register it with http.Server.RegisterOnShutdown so
// the HTTP drain does not wait on a client that never disconnects. Safe to call more than once.
func (s *Server) BeginShutdown() { s.streams.stop() }

// streamsDone is closed once BeginShutdown has run.
func (s *Server) streamsDone() <-chan struct{} { return s.streams.done() }

// streamContext is r's context, also cancelled when the daemon begins to shut down. The caller must
// call the returned cancel.
func (s *Server) streamContext(r *http.Request) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(r.Context())
	done := s.streamsDone()
	go func() {
		select {
		case <-done:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}
