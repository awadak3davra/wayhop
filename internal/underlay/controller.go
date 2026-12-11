package underlay

import (
	"context"
	"errors"
	"sync"
	"time"
)

// closeWait bounds the release of the router state when a controller stops.
const closeWait = 15 * time.Second

// ErrPathDown is a manual choice of a carrier that cannot take the tunnel now.
var ErrPathDown = errors.New("underlay: that path is down")

// ErrUnknownPath is a choice of something that is not one of the tunnel's carriers.
var ErrUnknownPath = errors.New("underlay: not a path of this tunnel")

// Controller runs one Machine on its own goroutine and serves its state to other goroutines: the
// machine blocks on pings and router commands, so readers get the view published after each step.
type Controller struct {
	now func() time.Time

	mu      sync.Mutex
	m       *Machine
	view    TunnelView
	waiters []chan struct{}
	reqs    []request
	cfgNext *Config
	check   bool
	wake    chan struct{}
}

// NewController wraps m. now nil is time.Now.
func NewController(m *Machine, now func() time.Time) *Controller {
	if now == nil {
		now = time.Now
	}
	c := &Controller{now: now, m: m, wake: make(chan struct{}, 1)}
	c.view = m.View(now())
	return c
}

// View is the state published after the last step.
func (c *Controller) View() TunnelView {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.view
}

// Update hands the machine a new configuration; it is applied at the next step.
func (c *Controller) Update(cfg Config) {
	c.mu.Lock()
	c.cfgNext = &cfg
	c.mu.Unlock()
	c.poke()
}

// CheckNow asks the machine to look at the router at its next step, which runs at once.
func (c *Controller) CheckNow() {
	c.mu.Lock()
	c.check = true
	c.mu.Unlock()
	c.poke()
}

func (c *Controller) poke() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// Select asks for a carrier by hand and waits up to wait for the machine to take the request. The
// check uses the published view: a path the last measurement found down, or a direct path that is not
// allowed or is blocked, is refused (quarantine does not stop a person).
func (c *Controller) Select(target string, wait time.Duration) (TunnelView, error) {
	c.mu.Lock()
	v := c.view
	if err := selectable(v, target); err != nil {
		c.mu.Unlock()
		return v, err
	}
	done := make(chan struct{})
	c.reqs = append(c.reqs, request{target: target})
	c.waiters = append(c.waiters, done)
	c.mu.Unlock()
	return c.await(done, wait), nil
}

func selectable(v TunnelView, target string) error {
	if target == Direct {
		if !v.Direct.Allowed || v.Direct.State == "blocked" {
			return ErrPathDown
		}
		return nil
	}
	for _, p := range v.Paths {
		if p.ID == target {
			if p.State == PathDown {
				return ErrPathDown
			}
			return nil
		}
	}
	return ErrUnknownPath
}

// Retry asks for a try of Paths[0] now and waits up to wait for the machine to take it.
func (c *Controller) Retry(wait time.Duration) TunnelView {
	c.mu.Lock()
	done := make(chan struct{})
	c.reqs = append(c.reqs, request{retry: true})
	c.waiters = append(c.waiters, done)
	c.mu.Unlock()
	return c.await(done, wait)
}

func (c *Controller) await(done chan struct{}, wait time.Duration) TunnelView {
	c.poke()
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
	}
	return c.View()
}

// step runs one machine step and publishes its view. Only this goroutine touches the machine; other
// goroutines hand it requests and a configuration through the fields under mu.
func (c *Controller) step(ctx context.Context) time.Time {
	c.mu.Lock()
	cfg := c.cfgNext
	c.cfgNext = nil
	check := c.check
	c.check = false
	reqs := c.reqs
	c.reqs = nil
	waiters := c.waiters
	c.waiters = nil
	c.mu.Unlock()

	if cfg != nil {
		c.m.SetConfig(*cfg)
	}
	if check {
		c.m.CheckNow()
	}
	c.m.pending = append(c.m.pending, reqs...)
	next := c.m.Step(ctx, c.now())
	view := c.m.View(c.now())
	taken := len(c.m.pending) == 0 // a verifying machine takes requests when the proof ends

	c.mu.Lock()
	c.view = view
	if taken {
		for _, w := range waiters {
			close(w)
		}
	} else {
		c.waiters = append(waiters, c.waiters...)
	}
	c.mu.Unlock()
	return next
}

// Run drives the machine until ctx ends, then releases what it holds on the router (also after a
// panic in a step, which is re-raised once the release ran).
func (c *Controller) Run(ctx context.Context) {
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), closeWait)
		defer cancel()
		for i := 0; i < 3; i++ {
			if c.m.Close(cctx) == nil || cctx.Err() != nil {
				break
			}
		}
	}()
	for ctx.Err() == nil {
		next := c.step(ctx)
		d := next.Sub(c.now())
		if d < 0 {
			d = 0
		}
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-c.wake:
		case <-t.C:
		}
		t.Stop()
	}
}
