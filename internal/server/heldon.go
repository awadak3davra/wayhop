package server

import (
	"context"
	"log"
	"slices"
	"strings"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/model"
)

// A connection this router could not run when it was saved (sing-box missing, a protocol the core lacks) is
// stored switched off and marked (model.Endpoint.Held). Once the router can run it, it goes on here, into the
// group it was imported for. Nothing is applied by that: it waits for Review & Apply like any other change.

// heldInterval is how often the marked connections are looked at again: for sing-box installed by hand. The
// panel's own installs, and a change of who runs the tunnels, ask at once.
const heldInterval = 5 * time.Minute

func (s *Server) heldLoop(ctx context.Context) {
	t := time.NewTimer(20 * time.Second) // installed while the daemon was down
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.switchOnHeld(ctx, false)
			t.Reset(heldInterval)
		}
	}
}

// switchOnHeld switches on the held connections the router can run now and returns their names. fresh looks at
// the router again first: something was installed or set a moment ago.
func (s *Server) switchOnHeld(ctx context.Context, fresh bool) []string {
	if s.store == nil {
		return nil
	}
	p := s.store.Profile()
	if !slices.ContainsFunc(p.Endpoints, func(e model.Endpoint) bool { return e.Held != nil && !e.Enabled }) {
		return nil
	}
	if fresh {
		s.forgetCapabilities()
	}
	ready := map[string]string{} // id -> the revision it was checked at
	for _, e := range p.Endpoints {
		if e.Held != nil && !e.Enabled && s.canGoOn(ctx, &p, e) {
			ready[e.ID] = model.EndpointRev(e)
		}
	}
	if len(ready) == 0 {
		return nil
	}
	c := s.config()
	var names []string
	err := s.store.Reconcile(func(p *model.Profile) bool {
		names = nil
		for i := range p.Endpoints {
			e := &p.Endpoints[i]
			if rev, ok := ready[e.ID]; !ok || rev != model.EndpointRev(*e) {
				continue // edited, switched or deleted since it was checked
			}
			hold := *e.Held
			e.Enabled = true
			e.SettleHolds()
			names = append(names, nameOrID(e.Name, e.ID))
			joinHeldGroup(p, *e, hold)
			if target := subscriptionTarget(c, e.Origin); target != "" {
				addToTargetGroup(p, target, []model.Endpoint{*e}, &subRefreshResult{})
			}
		}
		return len(names) > 0
	})
	if err != nil {
		log.Printf("connections: %d saved switched off can run here now, but switching them on failed: %v", len(ready), err)
		return nil
	}
	if len(names) > 0 {
		log.Printf("connections: %d saved switched off for want of something on this router can run now and are switched on; Review & Apply starts them", len(names))
	}
	return names
}

// canGoOn reports whether e, switched on, would be saved.
func (s *Server) canGoOn(ctx context.Context, p *model.Profile, e model.Endpoint) bool {
	e.Enabled = true
	code, _ := s.endpointSaveProblem(ctx, p, e)
	return code == 0
}

// joinHeldGroup puts e, just switched on, into the group its import asked for, making the group with the first.
func joinHeldGroup(p *model.Profile, e model.Endpoint, hold model.Hold) {
	if hold.Group == "" {
		return
	}
	for i := range p.Groups {
		if g := &p.Groups[i]; strings.EqualFold(strings.TrimSpace(g.Name), hold.Group) {
			if !slices.Contains(g.Members, e.ID) {
				g.Members = append(slices.Clone(g.Members), e.ID)
			}
			return
		}
	}
	// As the import dialog makes one.
	g := model.Group{Name: hold.Group, Type: hold.Type, InterruptOnSwitch: hold.Type != model.GroupSelector,
		Test: &model.Health{URL: model.DefaultHealthURL, Interval: 60, Tolerance: 50}}
	if importGroupProblem(*p, g) != "" {
		return
	}
	if g, ok := importGroup(*p, nil, []string{e.ID}, g); ok {
		p.Groups = append(p.Groups, g)
	}
}

// subscriptionTarget is the group the subscription of this origin adds its servers to, or "".
func subscriptionTarget(c config.Config, origin string) string {
	if origin == "" {
		return ""
	}
	for _, sub := range append([]config.Subscription{c.Subscription}, c.MoreSubscriptions...) {
		if sub.URL != "" && subscriptionOrigin(sub.URL) == origin {
			return sub.TargetGroup
		}
	}
	return ""
}
