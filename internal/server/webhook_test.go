package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"wayhop/internal/config"
)

// An address on the home network is where a home server's webhook lives. It was saved, every alert to it
// was refused by the guard meant for downloads, and nothing said so.
func TestWebhookReachesHomeButNotTheRouter(t *testing.T) {
	old := localAddrs
	localAddrs = func() map[string]struct{} { return map[string]struct{}{"10.77.0.1": {}, "203.0.113.9": {}} }
	defer func() { localAddrs = old }()
	for _, c := range []struct {
		host, dialed string
		want         error
	}{
		{"10.77.0.20", "10.77.0.20:8123", nil},
		{"homeassistant.lan", "10.77.0.20:8123", nil},
		{"nas", "[fd00::5]:443", nil},
		{"hook.example.com", "198.51.100.7:443", nil},
		{"198.51.100.7", "198.51.100.7:443", nil},
		{"hook.example.com", "10.77.0.20:8123", errWebhookInside}, // a public name that leads inside
		{"hook.example.com", "127.0.0.1:80", errWebhookInside},
		{"10.77.0.1", "10.77.0.1:8088", errWebhookSelf},     // the router's LAN address
		{"203.0.113.9", "203.0.113.9:8088", errWebhookSelf}, // and its WAN address
		{"localhost", "127.0.0.1:8088", errWebhookSelf},
		{"localhost", "[::1]:8088", errWebhookSelf},
		{"router.lan", "169.254.169.254:80", errWebhookSelf},
		{"nas", "[64:ff9b::7f00:1]:80", errWebhookSelf},
		{"nas", "0.0.0.0:80", errWebhookSelf},
	} {
		if err := webhookDial(homeName(c.host))("tcp", c.dialed, nil); !errors.Is(err, c.want) {
			t.Errorf("%s at %s: %v, want %v", c.host, c.dialed, err, c.want)
		}
	}
	// What can never work is refused at the save, not found out on the day of the alert.
	for u, want := range map[string]error{"http://10.77.0.1:8088/x": errWebhookSelf, "http://[::1]/x": errWebhookSelf,
		"http://10.77.0.20:8123/api/webhook/x": nil, "https://hook.example.com/x": nil} {
		if err := webhookProblem(u); !errors.Is(err, want) {
			t.Errorf("saving %s: %v, want %v", u, err, want)
		}
	}
}

func TestWebhookSaysWhyItWasNotDelivered(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, r.Method+" "+r.URL.Path+" "+string(b))
		switch r.URL.Path {
		case "/gone-SECRET":
			w.WriteHeader(http.StatusNotFound)
		case "/moved-SECRET":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/kept-SECRET":
			http.Redirect(w, r, "/ok", http.StatusPermanentRedirect)
		case "/away-SECRET":
			http.Redirect(w, r, "http://198.51.100.7/", http.StatusTemporaryRedirect)
		}
	}))
	defer srv.Close()
	s := &Server{allowInternalFetch: true}
	for path, want := range map[string]string{"/ok": "", "/kept-SECRET": "", "/gone-SECRET": "HTTP 404", "/moved-SECRET": "redirects", "/away-SECRET": "redirects"} {
		err := s.deliverWebhook(context.Background(), srv.URL+path, "rolled back")
		if (err == nil) != (want == "") || err != nil && (!strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "SECRET")) {
			t.Errorf("%s: %v, want %q", path, err, want)
		}
	}
	for _, g := range got {
		if strings.HasPrefix(g, "GET") || !strings.Contains(g, `{"text":"rolled back"}`) {
			t.Errorf("a request without the message: %s", g)
		}
	}
	srv.Close()
	if err := s.deliverWebhook(context.Background(), srv.URL+"/SECRET", "x"); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("a closed port: %v", err)
	}
	// The guard is on in production, and the refusal keeps the address to itself too.
	if err := (&Server{}).deliverWebhook(context.Background(), srv.URL+"/SECRET", "x"); !errors.Is(err, errWebhookSelf) {
		t.Errorf("loopback: %v", err)
	}
}

func TestAFailedAlertIsLogged(t *testing.T) {
	var out lockedBuffer
	prev := log.Writer()
	log.SetOutput(&out)
	defer log.SetOutput(prev)
	s := serverjobs_newServer(t)
	s.cfg.Watchdog.NotifyURL = "http://127.0.0.1:9/SECRET"
	s.alert("rolled back")
	for range 100 {
		if strings.Contains(out.String(), "not delivered") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if l := out.String(); !strings.Contains(l, "not delivered") || strings.Contains(l, "SECRET") {
		t.Fatalf("the log says %q", l)
	}
}

func TestWebhookTestButton(t *testing.T) {
	hits := make(chan string, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits <- r.URL.Path }))
	defer srv.Close()
	s := serverjobs_newServer(t)
	s.allowInternalFetch = true
	s.cfg.Watchdog.NotifyURL = srv.URL + "/saved"
	post := func(u string) (int, map[string]any) {
		b, _ := json.Marshal(map[string]string{"notify_url": u})
		w := httptest.NewRecorder()
		s.handleWebhookTest(w, httptest.NewRequest(http.MethodPost, "/api/watchdog/test", bytes.NewReader(b)))
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	for u, path := range map[string]string{srv.URL + "/typed": "/typed", config.RedactedMark: "/saved"} {
		if code, out := post(u); code != http.StatusOK || out["ok"] != true || <-hits != path {
			t.Errorf("%s = %d %v", u, code, out)
		}
	}
	for _, u := range []string{"", "https://", "ftp://x/y"} {
		if code, _ := post(u); code != http.StatusBadRequest {
			t.Errorf("%q = %d, want 400", u, code)
		}
	}
	if s.config().Watchdog.NotifyURL != srv.URL+"/saved" {
		t.Error("the test changed the saved address")
	}
}
