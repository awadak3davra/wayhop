package warp

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"

	"wayhop/internal/importer"
	"wayhop/internal/model"
)

func peerKeyPair(t *testing.T) (*ecdh.PrivateKey, string) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k, base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

// fakeAPI answers like api.cloudflareclient.com for the three calls this package makes.
func fakeAPI(t *testing.T, peerKey string, status *atomic.Int32) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var regs atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("CF-Client-Version") != clientVersion || r.Header.Get("User-Agent") != userAgent {
			http.Error(w, "not the app", http.StatusTooManyRequests)
			return
		}
		if s := status.Load(); s != 0 {
			w.WriteHeader(int(s))
			return
		}
		dev := map[string]any{
			"id": "dev-1", "account": map[string]any{"warp_plus": false},
			"config": map[string]any{
				"client_id": base64.StdEncoding.EncodeToString([]byte{7, 8, 9}),
				"interface": map[string]any{"addresses": map[string]any{"v4": "172.16.0.2", "v6": "2001:db8::1"}},
				"peers": []any{map[string]any{"public_key": peerKey,
					"endpoint": map[string]any{"host": "engage.cloudflareclient.com:2408", "v4": "192.0.2.7:0", "v6": "[2001:db8::7]:0"}}},
			},
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/"+apiVersion+"/reg":
			var body regRequest
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Key == "" || body.Tos == "" || body.TunnelType != "wireguard" {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				http.Error(w, "bad type", http.StatusBadRequest)
				return
			}
			regs.Add(1)
			dev["token"] = "tok-1"
		case r.URL.Path == "/"+apiVersion+"/reg/dev-1" && r.Header.Get("Authorization") == "Bearer tok-1":
			if r.Method == http.MethodDelete {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		default:
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(dev)
	}))
	t.Cleanup(srv.Close)
	return srv, &regs
}

func TestRegisterGetDelete(t *testing.T) {
	_, peer := peerKeyPair(t)
	var status atomic.Int32
	srv, regs := fakeAPI(t, peer, &status)
	c := &Client{HTTP: srv.Client(), Base: srv.URL}
	priv, pub, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := PublicKey(priv); again != pub {
		t.Fatalf("PublicKey(%q) does not give back the generated public key", "<priv>")
	}
	ctx := context.Background()
	d, err := c.Register(ctx, pub)
	if err != nil {
		t.Fatal(err)
	}
	if d.ID != "dev-1" || d.Token != "tok-1" || d.ClientID != [3]byte{7, 8, 9} || d.PeerV4 != "192.0.2.7" ||
		d.Endpoint() != "engage.cloudflareclient.com:2408" {
		t.Fatalf("device read wrong: %+v", d)
	}
	if _, err := c.Get(ctx, "dev-1", "tok-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(ctx, "dev-1", "wrong"); !errors.Is(err, ErrGone) {
		t.Fatalf("a token Cloudflare refuses must read as gone, got %v", err)
	}
	if err := c.Delete(ctx, "dev-1", "tok-1"); err != nil {
		t.Fatal(err)
	}
	if err := c.Delete(ctx, "dev-1", "wrong"); err != nil {
		t.Fatalf("deleting a registration already gone is no error, got %v", err)
	}
	if _, err := c.Get(ctx, "../x", "tok-1"); err == nil {
		t.Fatal("a device id with a path in it was sent")
	}
	status.Store(http.StatusTooManyRequests)
	if _, err := c.Register(ctx, pub); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("429 must read as ErrRateLimited, got %v", err)
	}
	if regs.Load() != 1 {
		t.Fatalf("registrations = %d, want 1", regs.Load())
	}
}

func TestConfImports(t *testing.T) {
	_, peer := peerKeyPair(t)
	priv, _, _ := NewKey()
	d := Device{ID: "x", AddrV4: "172.16.0.2", AddrV6: "2001:db8::1", PeerKey: peer, ClientID: [3]byte{1, 2, 3}, PeerV4: "192.0.2.7"}
	for _, awg := range []bool{false, true} {
		conf := Conf(d, priv, ConfOptions{Endpoint: "198.51.100.1:4500", AWG: awg})
		e, err := importer.Parse(conf)
		if err != nil {
			t.Fatalf("awg=%v: %v\n%s", awg, err, conf)
		}
		want := model.ProtoWireGuard
		if awg {
			want = model.ProtoAmneziaWG
		}
		if e.Protocol != want || e.Server != "198.51.100.1" || e.Port != 4500 {
			t.Fatalf("awg=%v: got %s %s:%d", awg, e.Protocol, e.Server, e.Port)
		}
		if _, ok := e.Params["reserved"]; ok || strings.Contains(conf, "Reserved") {
			t.Fatalf("awg=%v: a WARP server does not answer a handshake carrying reserved bytes:\n%s", awg, conf)
		}
		e.Enabled = true
		prof := model.Profile{Endpoints: []model.Endpoint{*e}}
		if err := prof.Validate(); err != nil {
			t.Fatalf("awg=%v: the imported WARP connection does not validate: %v", awg, err)
		}
	}
	if got := Conf(Device{AddrV4: "1.2.3.4", PeerKey: peer, PeerV4: "5.6.7.8", Ports: []int{500}}, priv, ConfOptions{}); !strings.Contains(got, "Endpoint = 5.6.7.8:500\n") {
		t.Fatalf("without a host the first port of the v4 address is the endpoint:\n%s", got)
	}
}

// responder checks an initiation the way a WireGuard server does and answers it.
func responder(t *testing.T, server *ecdh.PrivateKey, wantClient string, reserved [3]byte, seen *atomic.Int32) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if err := checkInitiation(buf[:n], server, wantClient, reserved); err != nil {
				t.Logf("initiation refused: %v", err) // a server stays silent, and so does this one
				continue
			}
			seen.Add(1)
			resp := make([]byte, responseSize)
			resp[0] = 2
			_, _ = pc.WriteTo(resp, from)
		}
	}()
	return pc.LocalAddr().String()
}

func checkInitiation(msg []byte, server *ecdh.PrivateKey, wantClient string, reserved [3]byte) error {
	if len(msg) != initiationSize || msg[0] != 1 {
		return errors.New("not an initiation")
	}
	if [3]byte(msg[1:4]) != reserved {
		return errors.New("reserved bytes are not the client id")
	}
	spub := server.PublicKey().Bytes()
	mk := blakeHash([]byte(wgLabelMAC1), spub)
	mac, _ := blake2s.New128(mk[:])
	mac.Write(msg[:116])
	if string(mac.Sum(nil)) != string(msg[116:132]) {
		return errors.New("mac1 does not match")
	}
	ck := blakeHash([]byte(noiseConstruction))
	h := blakeHash(ck[:], []byte(wgIdentifier))
	h = blakeHash(h[:], spub)
	eph := msg[8:40]
	ck = kdf1(ck[:], eph)
	h = blakeHash(h[:], eph)
	ephKey, err := ecdh.X25519().NewPublicKey(eph)
	if err != nil {
		return err
	}
	ss, _ := server.ECDH(ephKey)
	var key [32]byte
	ck, key = kdf2(ck[:], ss)
	aead, _ := chacha20poly1305.New(key[:])
	var nonce [12]byte
	static, err := aead.Open(nil, nonce[:], msg[40:88], h[:])
	if err != nil {
		return errors.New("static key does not open")
	}
	if base64.StdEncoding.EncodeToString(static) != wantClient {
		return errors.New("static key is not the client's")
	}
	h = blakeHash(h[:], msg[40:88])
	clientKey, _ := ecdh.X25519().NewPublicKey(static)
	ss, _ = server.ECDH(clientKey)
	_, key = kdf2(ck[:], ss)
	aead, _ = chacha20poly1305.New(key[:])
	ts, err := aead.Open(nil, nonce[:], msg[88:116], h[:])
	if err != nil || len(ts) != 12 {
		return errors.New("timestamp does not open")
	}
	return nil
}

func TestProbeHandshake(t *testing.T) {
	server, serverPub := peerKeyPair(t)
	priv, pub, _ := NewKey()
	reserved := [3]byte{0xaa, 0xbb, 0xcc}
	var seen atomic.Int32
	live := responder(t, server, pub, reserved, &seen)
	liveHost, livePort, _ := net.SplitHostPort(live)
	// A closed port: nothing answers there.
	dead, _ := net.ListenPacket("udp", "127.0.0.1:0")
	_, deadPort, _ := net.SplitHostPort(dead.LocalAddr().String())
	dead.Close()

	p := Prober{PrivateKey: priv, PeerKey: serverPub, Reserved: reserved, Timeout: 300 * time.Millisecond, Gap: time.Millisecond}
	port := func(s string) int { n, _ := strconv.Atoi(s); return n }
	// The dead port first: Probe must go on to the next port, then stop there.
	res := p.Probe(context.Background(), []string{liveHost}, []int{port(deadPort), port(livePort), 9})
	if len(res) != 2 {
		t.Fatalf("probed %d addresses, want 2 (stop after the first port that answered): %+v", len(res), res)
	}
	if !res[0].OK || res[0].Addr != live || res[0].MS < 1 || res[1].OK {
		t.Fatalf("results wrong: %+v", res)
	}
	if seen.Load() != 1 {
		t.Fatalf("server saw %d valid initiations, want 1", seen.Load())
	}
	// A wrong peer key: the server cannot open it, so it does not answer.
	_, otherPub := peerKeyPair(t)
	p.PeerKey = otherPub
	if r := p.Probe(context.Background(), []string{liveHost}, []int{port(livePort)}); r[0].OK {
		t.Fatal("an initiation to the wrong key was answered")
	}
}
