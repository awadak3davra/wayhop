package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"

	"wayhop/internal/config"
)

// webhook.go sends the daemon's alerts to the address in Settings (config Watchdog.NotifyURL).

// webhookWait bounds one delivery.
const webhookWait = 10 * time.Second

// The panel knows these texts (app.js ERR_KINDS) and says them in the reader's language.
var (
	errWebhookSelf     = errors.New("the webhook cannot point at the router itself or at a service address")
	errWebhookInside   = errors.New("the webhook's name leads inside the local network: enter the device's IP address instead of the name")
	errWebhookRedirect = errors.New("the webhook redirects elsewhere, and a redirect loses the message: enter the final address")
)

// homeName reports whether host can only mean a device at home: an IP address, or a name no public
// DNS serves. Such an address was typed for that device, so the webhook may go there. A public name
// that turns out to lead inside was not, and is refused as every other fetch refuses it.
func homeName(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if net.ParseIP(host) != nil || !strings.Contains(host, ".") {
		return true
	}
	for _, zone := range []string{".lan", ".local", ".home", ".internal", ".home.arpa", ".localdomain"} {
		if strings.HasSuffix(host, zone) {
			return true
		}
	}
	return false
}

// webhookDial is the dial guard for a webhook: any public address, and a private one when home is
// set. Never the router itself, whose own panel and services answer there, nor loopback, link-local
// (cloud metadata) or carrier addresses.
func webhookDial(home bool) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		if !home {
			if blockInternalDial(network, address, c) != nil {
				return errWebhookInside
			}
			return nil
		}
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		ip := net.ParseIP(host)
		if ip == nil || ip.IsMulticast() || isInternalDialIP(ip) && !ip.IsPrivate() {
			return errWebhookSelf
		}
		if _, own := localAddrs()[normalizeHost(ip.String())]; own {
			return errWebhookSelf
		}
		return nil
	}
}

// webhookProblem says why an address typed into Settings can never be delivered to, or nil. A name is
// judged when it is dialed.
func webhookProblem(target string) error {
	u, err := url.Parse(target)
	if err != nil {
		return nil // the caller has said it already
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil {
		return webhookDial(true)("tcp", net.JoinHostPort(ip.String(), "0"), nil)
	}
	return nil
}

// deliverWebhook POSTs {"text": msg} to target and says why it did not get there. The error never
// repeats the address, which usually carries a token.
func (s *Server) deliverWebhook(ctx context.Context, target, msg string) error {
	body, err := json.Marshal(map[string]string{"text": msg})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, webhookWait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return errors.New("the webhook address is not a valid one")
	}
	req.Header.Set("Content-Type", "application/json")
	dialer := &net.Dialer{Timeout: webhookWait}
	if !s.allowInternalFetch {
		dialer.Control = webhookDial(homeName(req.URL.Hostname()))
	}
	client := &http.Client{
		// One message now and then: a connection kept for the next one would only sit there.
		Transport: &http.Transport{DialContext: dialer.DialContext, DisableKeepAlives: true},
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			// After a 301, 302 or 303 the request goes on as a GET with no message in it, and the answer
			// to that read as delivered. And a device at home may not send the router to another one.
			if next.Method != http.MethodPost || len(via) >= 5 ||
				homeName(via[0].URL.Hostname()) && !strings.EqualFold(next.URL.Hostname(), via[0].URL.Hostname()) {
				return errWebhookRedirect
			}
			next.Header.Del("Referer")
			return nil
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		for _, known := range []error{errWebhookSelf, errWebhookInside, errWebhookRedirect} {
			if errors.Is(err, known) {
				return known
			}
		}
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // its own text repeats the address
		}
		return errors.New(redactSubscriptionError(err.Error()))
	}
	defer resp.Body.Close()
	_, _ = io.CopyN(io.Discard, resp.Body, 64<<10)
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("the webhook answered HTTP %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	return nil
}

// alert sends a notification about an operational event (a core crash, a fail-safe rollback, the kill
// switch or routing changing state) when a webhook is configured. It reads the CURRENT config, so a
// Settings change is honored, and runs async: the fail-safe rollback path holds applyMu, and a slow
// webhook must not stall it. A failure is written to the log, or nobody would know.
func (s *Server) alert(msg string) {
	if u := s.config().Watchdog.NotifyURL; u != "" {
		go func() {
			if err := s.deliverWebhook(context.Background(), u, msg); err != nil {
				log.Printf("webhook: a notification was not delivered: %v", err)
			}
		}()
	}
}

// handleWebhookTest sends a test message to the address typed in Settings, or to the saved one when
// the field was not touched, and says how it went. Nothing is saved.
func (s *Server) handleWebhookTest(w http.ResponseWriter, r *http.Request) {
	var in struct {
		NotifyURL string `json:"notify_url"`
	}
	if err := decodeJSONBody(r.Body, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	target := strings.TrimSpace(in.NotifyURL)
	if target == config.RedactedMark {
		target = s.config().Watchdog.NotifyURL
	}
	if !config.HTTPURLWithHost(target) {
		writeErr(w, http.StatusBadRequest, "watchdog notify_url: enter a full address such as https://hook.example.com/path, with no spaces")
		return
	}
	if err := s.deliverWebhook(r.Context(), target, "WayHop: this is a test of the webhook."); err != nil {
		writeJSONNoStore(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSONNoStore(w, http.StatusOK, map[string]any{"ok": true})
}
