package server

import (
	"net/http"
	"testing"

	"wayhop/internal/model"
)

// minGroupProbeInterval is checked where groups are written; the panel's field says the same.
func TestGroupProbeIntervalHasAFloor(t *testing.T) {
	s := bindTestServer(t, feedProfile(), "")
	cases := map[string]int{
		`{"id":"g-1s","name":"one","type":"urltest","members":["direct"],"test":{"interval":1}}`:         http.StatusBadRequest,
		`{"id":"g-neg","name":"neg","type":"urltest","members":["direct"],"test":{"interval":-5}}`:       http.StatusBadRequest,
		`{"id":"g-5s","name":"five","type":"urltest","members":["direct"],"test":{"interval":5}}`:        http.StatusOK,
		`{"id":"g-1h","name":"hour","type":"urltest","members":["direct"],"test":{"interval":3600}}`:     http.StatusOK,
		`{"id":"g-big","name":"big","type":"urltest","members":["direct"],"test":{"interval":99999999}}`: http.StatusBadRequest,
		`{"id":"g-def","name":"default","type":"urltest","members":["direct"]}`:                          http.StatusOK,
	}
	for body, want := range cases {
		if w := tgDo(t, s, http.MethodPost, "/api/groups", body); w.Code != want {
			t.Errorf("%s: status %d, want %d: %s", body, w.Code, want, w.Body.String())
		}
	}
}

// The bounds judge what a save changes. A group stored before the upper bound existed keeps saving
// with the interval it has (a rename, a member added); only a new out-of-range value is refused.
func TestGroupStoredWithAnOldIntervalStaysEditable(t *testing.T) {
	p := feedProfile()
	p.Groups = append(p.Groups, model.Group{ID: "old", Name: "Old", Type: model.GroupFallback,
		Members: []string{"fin", "cyp"}, Test: &model.Health{Interval: 7200}})
	s := bindTestServer(t, p, "")
	cases := []struct {
		body string
		want int
	}{
		{`{"id":"old","name":"Renamed","type":"fallback","members":["fin","cyp"],"test":{"interval":7200}}`, http.StatusOK},
		{`{"id":"old","name":"Renamed","type":"fallback","members":["fin"],"test":{"interval":7200}}`, http.StatusOK},
		{`{"id":"old","name":"Renamed","type":"fallback","members":["fin"],"test":{"interval":9000}}`, http.StatusBadRequest},
		{`{"id":"other","name":"Other","type":"fallback","members":["fin"],"test":{"interval":7200}}`, http.StatusBadRequest},
		{`{"id":"old","name":"Renamed","type":"fallback","members":["fin"],"test":{"interval":600}}`, http.StatusOK},
	}
	for _, c := range cases {
		if w := tgDo(t, s, http.MethodPost, "/api/groups", c.body); w.Code != c.want {
			t.Errorf("%s: status %d, want %d: %s", c.body, w.Code, c.want, w.Body.String())
		}
	}
}
