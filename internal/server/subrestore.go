package server

import (
	"fmt"
	"log"
	"net/http"
	"net/url"

	"wayhop/internal/config"
)

// A settings file saved with its secrets holds the subscription links, and an import leaves them out: a
// link lets whoever runs it change this router's connections from then on, so a file must not bring one
// in unasked. Left out without a word, though, a router back from a reflash had its connections and never
// refreshed them again. So the import names the links it found, the page asks, and a yes sends them here.

// fileSubs is the part of a settings file that holds the subscriptions.
type fileSubs struct {
	Subscription      config.Subscription   `json:"subscription"`
	MoreSubscriptions []config.Subscription `json:"more_subscriptions"`
}

// list is every subscription of the file, the first one first.
func (f fileSubs) list() []config.Subscription {
	return append([]config.Subscription{f.Subscription}, f.MoreSubscriptions...)
}

// linksMasked reports a file saved without its secrets by a router that had a subscription link.
func (f fileSubs) linksMasked() bool {
	for _, sub := range f.list() {
		if sub.URL == config.RedactedMark {
			return true
		}
	}
	return false
}

// offeredSub is one link of the file as the page names it: never the link, which is a credential.
type offeredSub struct {
	Name   string `json:"name,omitempty"`
	Source string `json:"source"`
}

// offered lists the links of the file this router does not have and could keep.
func (f fileSubs) offered(cur config.Config) []offeredSub {
	var out []offeredSub
	for _, sub := range f.list() {
		if sub.URL == "" || checkFileSub(sub) != nil || subWithURL(&cur, sub.URL, "") != nil {
			continue
		}
		out = append(out, offeredSub{Name: cleanSubName(sub.Name), Source: redactSubscriptionSource(sub.URL)})
	}
	return out
}

// checkFileSub holds a subscription from a file to what the import dialog and its settings accept.
func checkFileSub(sub config.Subscription) error {
	u, err := url.Parse(sub.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("its link is not an http(s) URL") // the link itself is not repeated
	}
	if sub.RefreshHours < 0 || sub.RefreshHours > 168 {
		return fmt.Errorf("hours must be between 0 (off) and 168 (one week)")
	}
	if !validSubscriptionUserAgent(sub.UserAgent) {
		return fmt.Errorf("user_agent must be printable ASCII, at most 256 characters")
	}
	if _, err := restoredHWID(sub.HWID, ""); err != nil {
		return err
	}
	_, err = compileSubFilter(sub)
	return err
}

// handleRestoreSubscriptions (POST /api/subscription/restore) adds the subscription links of a settings
// file, sent after the operator said yes. It fetches nothing and replaces no link this router has.
func (s *Server) handleRestoreSubscriptions(w http.ResponseWriter, r *http.Request) {
	var in fileSubs
	if err := decodeJSONBody(r.Body, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	s.subStatus.run.Lock() // not while a refresh runs, like the import dialog and the delete
	defer s.subStatus.run.Unlock()
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	prevSub, prevMore := s.cfg.Subscription, s.cfg.MoreSubscriptions
	s.cfg.MoreSubscriptions = append([]config.Subscription(nil), prevMore...) // config() copies share the old one
	added, skipped := 0, 0
	for i, sub := range in.list() {
		if sub.URL == "" || sub.URL == config.RedactedMark || subWithURL(s.cfg, sub.URL, "") != nil {
			continue
		}
		err := checkFileSub(sub)
		if err == nil {
			err = addFileSub(s.cfg, sub, i == 0)
		}
		if err != nil {
			skipped++
			log.Printf("settings file: subscription %.60q left out: %v", cleanSubName(sub.Name), err)
			continue
		}
		added++
	}
	if added > 0 {
		if err := s.cfg.Save(); err != nil {
			s.cfg.Subscription, s.cfg.MoreSubscriptions = prevSub, prevMore // keep memory == disk
			writeErr(w, http.StatusInternalServerError, "save failed: "+err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"added": added, "skipped": skipped})
}

// addFileSub puts one checked subscription where it belongs: on the entry with its ID that waits for its
// link (a restored full backup leaves one per HWID), on the first while that has no link, or on a new one.
func addFileSub(c *config.Config, sub config.Subscription, first bool) error {
	id := sub.ID
	if !validSubID(id) {
		id = ""
	}
	var at *config.Subscription
	if id != "" {
		at = c.SubByID(id)
	}
	switch {
	case at != nil && at.URL == "":
	case first && c.Subscription.URL == "":
		if at != nil {
			id = "" // another subscription's here
		}
		at = &c.Subscription
	case 1+len(c.MoreSubscriptions) >= config.MaxSubscriptions:
		return fmt.Errorf("this router keeps at most %d subscriptions; delete one in Settings first", config.MaxSubscriptions)
	default:
		if at != nil || id == "" {
			var err error
			if id, err = newSubID(c); err != nil {
				return err
			}
		}
		c.MoreSubscriptions = append(c.MoreSubscriptions, config.Subscription{})
		at = &c.MoreSubscriptions[len(c.MoreSubscriptions)-1]
	}
	if id == "" {
		id = at.ID
	}
	hwid, err := restoredHWID(sub.HWID, at.HWID)
	if err != nil {
		return err
	}
	next := config.Subscription{ID: id, Name: cleanSubName(sub.Name), URL: sub.URL, RefreshHours: sub.RefreshHours,
		UserAgent: sub.UserAgent, HWID: hwid, GeneratedHWID: at.GeneratedHWID, Include: sub.Include, Exclude: sub.Exclude,
		MatchServer: sub.MatchServer, TargetGroup: sub.TargetGroup}
	if sub.Prune != nil {
		v := *sub.Prune
		next.Prune = &v
	}
	*at = next
	return nil
}
