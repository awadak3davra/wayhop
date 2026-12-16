// Package warp registers a free Cloudflare WARP device and turns it into a WireGuard or AmneziaWG
// .conf (PLAN 4.2).
//
// The registration API is the one the 1.1.1.1 app uses; it is not documented, and wgcf
// (github.com/ViRb3/wgcf, cloudflare/api.go and openapi-spec.yml) is the reference this follows: the
// API version, the app's User-Agent and CF-Client-Version, the request body and the response shape.
// Cloudflare answers 429 to a client that does not look like the app, so a 429 is reported as that
// and not as "try again later".
package warp

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultBase is the registration API. Tests point a Client at their own server instead.
	DefaultBase   = "https://api.cloudflareclient.com"
	apiVersion    = "v0a5641"
	userAgent     = "1.1.1.1/6.38.9-5641 (Android 16.0.0)"
	clientVersion = "a-6.38.9-5641"
	// TermsURL is Cloudflare's terms, which registering a device accepts.
	TermsURL = "https://www.cloudflare.com/application/terms/"
	// The API's own default when a peer lists no ports (openapi-spec.yml, Endpoint.ports).
	defaultPort = 2408
	maxBody     = 256 << 10
)

// DefaultPorts are the ports a WARP peer listens on when the registration names none.
var DefaultPorts = []int{2408, 500, 1701, 4500}

var (
	// ErrRateLimited is Cloudflare's 429: too many registrations from this address, or a client it
	// does not take for the app.
	ErrRateLimited = errors.New("WARP: Cloudflare refused the request (429 Too Many Requests): it limits registrations per address and turns away clients it does not recognise; wait an hour and try again")
	// ErrGone is a registration Cloudflare no longer knows (deleted, or the token is wrong).
	ErrGone = errors.New("WARP: Cloudflare no longer knows this WARP registration")
)

// Device is what a registration (or a read of one) says about the device.
type Device struct {
	ID       string
	Token    string // only in the answer to Register
	ClientID [3]byte
	AddrV4   string
	AddrV6   string
	PeerKey  string
	Host     string // host:port, when the API names one
	PeerV4   string // an address without the port
	Ports    []int
	WarpPlus bool
}

// Client talks to the registration API.
type Client struct {
	HTTP *http.Client
	Base string
	Now  func() time.Time
}

// NewClient returns a Client for the real API. Its TLS hello is kept as close to the Android app's as
// the standard library allows (TLS 1.2 only, the app's two cipher suites, its curves, http/1.1).
func NewClient() *Client {
	tr := &http.Transport{
		Proxy:       nil, // the daemon's own traffic, never a proxy from the environment
		DialContext: (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			MaxVersion: tls.VersionTLS12,
			CipherSuites: []uint16{
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			},
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
			NextProtos:       []string{"http/1.1"},
		},
		ForceAttemptHTTP2:   false,
		TLSHandshakeTimeout: 15 * time.Second,
		MaxIdleConns:        2,
		IdleConnTimeout:     30 * time.Second,
	}
	return &Client{HTTP: &http.Client{Transport: tr, Timeout: 30 * time.Second}, Base: DefaultBase, Now: time.Now}
}

// NewKey returns a new X25519 private key and its public key, both base64 as WireGuard writes them.
func NewKey() (private, public string, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

// PublicKey derives the base64 public key of a base64 private key.
func PublicKey(private string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(private)
	if err != nil || len(raw) != 32 {
		return "", errors.New("the stored WARP key is not a WireGuard key")
	}
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

type regRequest struct {
	FcmToken     string `json:"fcm_token"`
	InstallID    string `json:"install_id"`
	Key          string `json:"key"`
	Locale       string `json:"locale"`
	Model        string `json:"model"`
	Tos          string `json:"tos"`
	SerialNumber string `json:"serial_number"`
	OsVersion    string `json:"os_version"`
	KeyType      string `json:"key_type"`
	TunnelType   string `json:"tunnel_type"`
}

type deviceJSON struct {
	ID      string `json:"id"`
	Token   string `json:"token"`
	Account struct {
		WarpPlus bool `json:"warp_plus"`
	} `json:"account"`
	Config struct {
		ClientID  string `json:"client_id"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
		Peers []struct {
			PublicKey string `json:"public_key"`
			Endpoint  struct {
				Host  string `json:"host"`
				V4    string `json:"v4"`
				V6    string `json:"v6"`
				Ports []int  `json:"ports"`
			} `json:"endpoint"`
		} `json:"peers"`
	} `json:"config"`
}

// Register registers a new device for the public key. It is one more WARP account at Cloudflare
// every time: the caller keeps the answer and reads it back with Get rather than registering again.
func (c *Client) Register(ctx context.Context, publicKey string) (Device, error) {
	body, _ := json.Marshal(regRequest{
		Key: publicKey, Locale: "en_US", Model: "PC", Tos: c.now().Format(time.RFC3339Nano),
		OsVersion: "16.0.0", KeyType: "curve25519", TunnelType: "wireguard",
	})
	d, err := c.do(ctx, http.MethodPost, "/"+apiVersion+"/reg", "", body)
	if err != nil {
		return Device{}, err
	}
	if d.Token == "" {
		return Device{}, errors.New("WARP: Cloudflare's answer carried no device token")
	}
	return d, nil
}

// Get reads a registered device back. ErrGone means Cloudflare no longer has it.
func (c *Client) Get(ctx context.Context, id, token string) (Device, error) {
	return c.do(ctx, http.MethodGet, "/"+apiVersion+"/reg/"+id, token, nil)
}

// Delete removes the registration at Cloudflare. A registration already gone is not an error.
func (c *Client) Delete(ctx context.Context, id, token string) error {
	_, err := c.do(ctx, http.MethodDelete, "/"+apiVersion+"/reg/"+id, token, nil)
	if errors.Is(err, ErrGone) {
		return nil
	}
	return err
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) do(ctx context.Context, method, path, token string, body []byte) (Device, error) {
	if strings.ContainsAny(path[1:], "?#") || strings.Contains(path, "..") {
		return Device{}, errors.New("bad WARP device id")
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.Base, "/")+path, rd)
	if err != nil {
		return Device{}, err
	}
	// The app's headers (wgcf's cloudflareResponseTransport): no Accept, Keep-Alive, JSON in UTF-8.
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("CF-Client-Version", clientVersion)
	req.Header.Set("Connection", "Keep-Alive")
	if body != nil {
		req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return Device{}, fmt.Errorf("WARP: Cloudflare could not be reached: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	switch {
	case resp.StatusCode == http.StatusTooManyRequests:
		return Device{}, ErrRateLimited
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound:
		if token != "" {
			return Device{}, ErrGone
		}
		return Device{}, fmt.Errorf("WARP: Cloudflare refused the registration (%s)", resp.Status)
	case resp.StatusCode == http.StatusNoContent && method == http.MethodDelete:
		return Device{}, nil
	case resp.StatusCode/100 != 2:
		return Device{}, fmt.Errorf("WARP: Cloudflare answered %s", resp.Status)
	}
	if method == http.MethodDelete {
		return Device{}, nil
	}
	return parseDevice(raw)
}

func parseDevice(raw []byte) (Device, error) {
	var j deviceJSON
	if err := json.Unmarshal(raw, &j); err != nil {
		return Device{}, errors.New("WARP: Cloudflare's answer is not the device it should be")
	}
	d := Device{ID: j.ID, Token: j.Token, WarpPlus: j.Account.WarpPlus,
		AddrV4: j.Config.Interface.Addresses.V4, AddrV6: j.Config.Interface.Addresses.V6}
	if d.ID == "" || d.AddrV4 == "" || len(j.Config.Peers) == 0 {
		return Device{}, errors.New("WARP: Cloudflare's answer has no device id, address or peer")
	}
	cid, err := base64.StdEncoding.DecodeString(j.Config.ClientID)
	if err == nil && len(cid) == 3 {
		copy(d.ClientID[:], cid)
	}
	p := j.Config.Peers[0]
	d.PeerKey = p.PublicKey
	if k, err := base64.StdEncoding.DecodeString(d.PeerKey); err != nil || len(k) != 32 {
		return Device{}, errors.New("WARP: Cloudflare's answer has no usable peer key")
	}
	d.Host = p.Endpoint.Host
	d.PeerV4 = p.Endpoint.V4
	if h, _, err := net.SplitHostPort(d.PeerV4); err == nil {
		d.PeerV4 = h
	}
	for _, port := range p.Endpoint.Ports {
		if port > 0 && port < 65536 {
			d.Ports = append(d.Ports, port)
		}
	}
	return d, nil
}

// Endpoint is the peer address the API names: its host if it gave one, else its IPv4 address on the
// first port.
func (d Device) Endpoint() string {
	if d.Host != "" {
		return d.Host
	}
	port := defaultPort
	if len(d.Ports) > 0 {
		port = d.Ports[0]
	}
	return net.JoinHostPort(d.PeerV4, strconv.Itoa(port))
}

// ConfOptions shape the .conf.
type ConfOptions struct {
	Endpoint string // host:port; empty = d.Endpoint()
	AWG      bool   // add AmneziaWG junk packets before the handshake (Cloudflare ignores them)
}

// Conf writes the device as a WireGuard .conf, the form the importer already reads.
func Conf(d Device, privateKey string, o ConfOptions) string {
	ep := o.Endpoint
	if ep == "" {
		ep = d.Endpoint()
	}
	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString("PrivateKey = " + privateKey + "\n")
	addr := withPrefix(d.AddrV4, "/32")
	if d.AddrV6 != "" {
		addr += ", " + withPrefix(d.AddrV6, "/128")
	}
	b.WriteString("Address = " + addr + "\n")
	b.WriteString("MTU = 1280\n")
	// No Reserved line: measured 14.12 from two networks, a WARP server answers a handshake whose
	// reserved bytes are zero and none carrying the client id; wgcf's profiles carry none either,
	// and the kernel WireGuard and AmneziaWG modules cannot send them.
	if o.AWG {
		// Junk packets only: Cloudflare's server is plain WireGuard, so the header and size
		// fields must keep their WireGuard values (H1-H4 1-4, S1/S2 0), which is what leaving them
		// out means.
		b.WriteString("Jc = 4\nJmin = 40\nJmax = 70\n")
	}
	b.WriteString("\n[Peer]\n")
	b.WriteString("PublicKey = " + d.PeerKey + "\n")
	b.WriteString("AllowedIPs = 0.0.0.0/0, ::/0\n")
	b.WriteString("Endpoint = " + ep + "\n")
	b.WriteString("PersistentKeepalive = 25\n")
	return b.String()
}

func withPrefix(a, p string) string {
	if strings.Contains(a, "/") {
		return a
	}
	return a + p
}
