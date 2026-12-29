package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"wayhop/internal/config"
)

// A 200 whose body yields no connections used to return (0, nil), and the panel rendered
// "Last refreshed 2m ago (+0 new)" — exactly what an up-to-date subscription looks like. A captive
// portal, an HTML error page, or a provider outage serving an empty payload all read as success.
func TestSubrefresh_BodyWithNothingUsableIsAFailure(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"captive portal", "<html><body>Sign in to continue</body></html>"},
		{"provider error page", "<!DOCTYPE html><h1>502 Bad Gateway</h1>"},
		{"empty body", ""},
		{"whitespace only", "   \n\n\t "},
		{"plain prose", "your subscription has expired, please renew"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(c.body))
			}))
			defer ts.Close()
			s := subrefresh_server(t, ts.URL)

			added, err := s.refreshSubscriptionOnce(context.Background())
			if err == nil {
				t.Fatalf("a body with no connections reported success (+%d new) — indistinguishable from being up to date", added)
			}
			if added != 0 {
				t.Errorf("nothing was added, got %d", added)
			}
			if !strings.Contains(err.Error(), "subscription") {
				t.Errorf("the error should say the subscription is the problem, got %q", err)
			}
		})
	}
}

// A body that DOES carry connections but none that are new is the genuine "you are up to date"
// case, and must stay a success — otherwise every steady-state refresh would report a failure.
func TestSubrefresh_NothingNewIsStillSuccess(t *testing.T) {
	body := subrefresh_sub(subrefresh_link1, subrefresh_link2)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer ts.Close()
	s := subrefresh_server(t, ts.URL)

	if _, err := s.refreshSubscriptionOnce(context.Background()); err != nil {
		t.Fatalf("first refresh: %v", err)
	}
	added, err := s.refreshSubscriptionOnce(context.Background())
	if err != nil {
		t.Fatalf("a refresh that finds nothing new is not a failure: %v", err)
	}
	if added != 0 {
		t.Errorf("the same body twice should add nothing the second time, got %d", added)
	}
}

// What is not a subscription is not stored: neither as a new one nor over the working one.
func TestAnAnswerWithNoServersIsNotStored(t *testing.T) {
	body, kind := "", ""
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", kind)
		_, _ = w.Write([]byte(body))
	}))
	defer ts.Close()
	for _, c := range []struct {
		body, kind, stored string
		code               int
	}{
		{"<!DOCTYPE html>\n<a href=\"happ://add/https://sub.example/s\">Happ</a>", "text/plain", "", 502},
		{"<p>expired</p>", "text/html; charset=utf-8", "", 502},
		{"{\"detail\":\"Not Found\"}", "application/json", "", 200},
		{"", "text/plain", "", 200},
		{subrefresh_sub(subrefresh_link1), "text/html", ts.URL + "/new", 200},
		{"vless://11111111-2222-3333-4444-555555555555@:0#Traffic left: 5 GB", "text/plain", ts.URL + "/new", 200}, // an expired account
	} {
		body, kind = c.body, c.kind
		for _, old := range []string{"", "https://sub.example/old"} {
			s := cfgFileServer(t)
			s.allowInternalFetch = true
			s.cfg.Subscription.URL = old
			sub := "new"
			if old != "" {
				sub = config.SubIDOf(s.cfg.Subscription)
			}
			w := opshandlers_post(s.handleSubscription, "/api/subscription", `{"url":"`+ts.URL+`/new","sub":"`+sub+`"}`)
			want := c.stored
			if want == "" {
				want = old
			}
			if got := s.config().Subscription.URL; w.Code != c.code || got != want {
				t.Errorf("%.30q over %q: %d %.120s, stored %q", c.body, old, w.Code, w.Body, got)
			}
			if c.code == 200 && !strings.Contains(w.Body.String(), `"errors":[`) {
				t.Errorf("%.30q: %s", c.body, w.Body)
			}
			if c.code != 200 && !strings.Contains(w.Body.String(), errSubWebPage.Error()) {
				t.Errorf("%.30q: %s", c.body, w.Body)
			}
		}
	}
	body, kind = "<html></html>", ""
	if _, err := subrefresh_server(t, ts.URL).refreshSubscriptionOnce(context.Background()); err == nil || !strings.Contains(err.Error(), errSubWebPage.Error()) {
		t.Error(err)
	}
}
