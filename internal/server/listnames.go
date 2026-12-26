package server

import (
	"encoding/json"
	"log"
	"os"

	"wayhop/internal/config"
	"wayhop/internal/generator"
	"wayhop/internal/model"
	"wayhop/internal/pbr"
)

// listnames.go gives sing-box 1.12 the names of the lists it cannot read by itself (generator.NamesNeeded).
// They come from the copy the fast plane keeps, from what opening a Review read, or, after a restart of the
// daemon, from the config the router runs: without the last the boot would send them to the default resolver
// again. A list no source knows goes to the core as before.

// listNamesMax bounds the names put into the config, which is on flash.
const listNamesMax = 20000

// namesToHold is a content's names where the core needs them given and they say all there is to it; never
// nil, so that a content read is told from one that was not.
func namesToHold(set pbr.RemoteSet) []string {
	if !set.AddressRule || len(set.Unrepresentable) > 0 || len(set.Domains) > listNamesMax {
		return []string{}
	}
	return append([]string{}, set.Domains...)
}

// listNames is generator.Options.ListNames for prof on the installed core.
func (s *Server) listNames(cfg config.Config, prof *model.Profile) map[string][]string {
	lists := generator.NamesNeeded(prof, s.coreVersion(cfg))
	if len(lists) == 0 {
		return nil
	}
	out := map[string][]string{}
	var unknown []*model.RoutingList
	for _, rl := range lists {
		names, known := s.heldListNames(rl)
		switch {
		case !known:
			unknown = append(unknown, rl)
		case len(names) > 0:
			out[rl.ID] = names
		}
	}
	if len(unknown) == 0 {
		return out
	}
	core, err := os.ReadFile(cfg.SingBox.Config)
	if err != nil {
		return out
	}
	running := configInlineNames(core)
	for _, rl := range unknown {
		if names := running[generator.HeldNamesTag(rl)]; len(names) > 0 {
			out[rl.ID] = names
		}
	}
	return out
}

// committedListNames are the names the applied config was given. What is built from it without an Apply (a
// feed's swap, the check after an update) takes them: a list downloaded anew since would read as a change
// of the core's config, and hold every other list's update until an Apply.
func committedListNames(applied *executionMaterializationV1, prof *model.Profile) map[string][]string {
	out := map[string][]string{}
	running := configInlineNames(applied.Core.Config)
	for i := range prof.RoutingLists {
		if rl := &prof.RoutingLists[i]; len(running[generator.HeldNamesTag(rl)]) > 0 {
			out[rl.ID] = running[generator.HeldNamesTag(rl)]
		}
	}
	return out
}

// heldListNames are rl's names as the daemon has them; known is false when it has not read the list.
func (s *Server) heldListNames(rl *model.RoutingList) (names []string, known bool) {
	s.fastDNS.mu.Lock()
	e, ok := s.fastDNS.remote[rl.ID]
	s.fastDNS.mu.Unlock()
	// A copy an earlier version kept does not say whether a rule is addresses alone: then the others are asked.
	if ok && !e.fetched.IsZero() && e.set.Source == rl.Source && (e.set.AddressRule || len(e.set.CIDRs) == 0 || len(e.set.Domains) == 0) {
		return namesToHold(e.set), true
	}
	s.dnsLists.mu.Lock()
	defer s.dnsLists.mu.Unlock()
	if l, ok := s.dnsLists.m[rl.ID]; ok && l.source == rl.Source && !l.read.IsZero() && (!l.everyone || l.names != nil) {
		return l.names, true
	}
	return nil, false
}

// configInlineNames are the names of the inline sets of a core config, by tag.
func configInlineNames(config []byte) map[string][]string {
	if len(config) == 0 {
		return nil
	}
	var c struct {
		Route struct {
			RuleSet []struct {
				Tag, Type string
				Rules     []struct {
					DomainSuffix json.RawMessage `json:"domain_suffix"`
				}
			} `json:"rule_set"`
		}
	}
	if err := json.Unmarshal(config, &c); err != nil {
		log.Printf("list names: the running core config was not read: %v", err)
		return nil
	}
	out := map[string][]string{}
	for _, set := range c.Route.RuleSet {
		var names []string
		if set.Type == "inline" && len(set.Rules) == 1 && json.Unmarshal(set.Rules[0].DomainSuffix, &names) == nil {
			out[set.Tag] = names
		}
	}
	return out
}
