package model

import (
	"errors"
	"slices"
)

// maxStoredRefs bounds how many missing or switched-off exits ValidateStored steps over.
const maxStoredRefs = 64

// ValidateStored is Validate for a whole profile that comes back from a backup. The store takes what is
// merely unfinished one save at a time (a group with no members yet, a list whose exit was deleted or
// switched off in another tab) and the review before an Apply says what is missing. Validate refuses the
// same thing as a whole, so a backup taken in that state could never be restored, and the person learned
// it on the day they needed it. Everything else Validate refuses is refused here too: the unfinished
// parts are completed in a copy, and the copy has to be valid.
func (p *Profile) ValidateStored() error {
	c := *p
	c.Endpoints, c.Groups = slices.Clone(p.Endpoints), slices.Clone(p.Groups)
	for i := range c.Groups {
		if len(c.Groups[i].Members) == 0 {
			c.Groups[i].Members = []string{OutboundDirect}
		}
	}
	c.RoutingLists = slices.Clone(p.RoutingLists)
	for i := range c.RoutingLists {
		if c.RoutingLists[i].empty() {
			c.RoutingLists[i].Manual = []string{"unfinished.invalid"}
		}
	}
	for range maxStoredRefs {
		err := c.Validate()
		var gone *UnresolvedRefError
		var off *DisabledRefError
		switch {
		case errors.As(err, &gone):
			c.Endpoints = append(c.Endpoints, stoodIn(gone.Target))
		case errors.As(err, &off):
			i := slices.IndexFunc(c.Endpoints, func(e Endpoint) bool { return e.ID == off.Target })
			if i < 0 {
				return err
			}
			c.Endpoints[i] = stoodIn(off.Target) // its own checks passed: Validate looks at references last
		default:
			return err
		}
	}
	return c.Validate()
}

// empty reports whether the list has nothing to match yet: no source, no entries, nothing fetched.
func (rl *RoutingList) empty() bool {
	return rl.Source == "" && len(rl.Manual) == 0 && rl.CIDRSource == "" && len(rl.CIDRCache) == 0 &&
		rl.DomainSource == "" && len(rl.DomainCache) == 0
}

// stoodIn is a plain connection under the id a reference names.
func stoodIn(id string) Endpoint {
	return Endpoint{ID: id, Name: id, Engine: EngineSingBox, Protocol: ProtoTrojan, Server: "192.0.2.1", Port: 443,
		Enabled: true, Params: map[string]any{"password": "x"}}
}
