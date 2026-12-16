package warp

import (
	"context"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"hash"
	"net"
	"sort"
	"strconv"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
)

// A WARP address is chosen by a real WireGuard handshake: the first message of the Noise IK
// exchange (WireGuard whitepaper section 5.4.2) is sent to each candidate, and the time to the
// server's response message is that address's delay. An ICMP ping would answer from addresses whose
// UDP port the network blocks, which is the one failure that matters here.

const (
	noiseConstruction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
	wgIdentifier      = "WireGuard v1 zx2c4 Jason@zx2c4.com"
	wgLabelMAC1       = "mac1----"
	initiationSize    = 148
	responseSize      = 92
)

// Candidates are addresses WARP peers answer on beside the one the registration names. They are
// tried, never trusted: one that does not answer the handshake is not chosen.
var Candidates = []string{
	"162.159.192.1", "162.159.193.1", "162.159.195.1",
	"188.114.96.1", "188.114.97.1", "188.114.98.1", "188.114.99.1",
}

// ProbeResult is one address's answer.
type ProbeResult struct {
	Addr string        `json:"addr"`
	RTT  time.Duration `json:"-"`
	MS   int64         `json:"ms"` // RTT in milliseconds; 0 with OK false = no answer
	OK   bool          `json:"ok"`
}

// Prober sends the handshakes. Dial is replaceable for tests.
type Prober struct {
	PrivateKey string // base64, the device's key
	PeerKey    string // base64
	// Reserved fills the three reserved header bytes. WARP answers only when they are zero (measured
	// 14.12: the client id there gets no answer from any address), so the daemon leaves it zero.
	Reserved [3]byte
	Timeout  time.Duration
	// Gap is the pause after an answered handshake. WARP stays silent to a key that sends
	// handshakes back to back (measured 14.12: of three addresses tried in a row one or two
	// answered, a different one each round), so the next address waits. Zero = 250 ms.
	Gap  time.Duration
	Dial func(ctx context.Context, addr string) (net.Conn, error)
	Now  func() time.Time
}

// Probe tries hosts on each port in turn and stops after the first port on which any host answered:
// a network that blocks WARP blocks it by port, and every further port tried costs Timeout per host.
// On that port the hosts that stayed silent are tried once more, since the silence may have been
// the server's flood limit and not the address. The handshakes go one at a time, so each carries a
// later timestamp than the last (a WireGuard server drops an initiation whose timestamp is not newer
// than the one it saw before). The results are sorted, answering addresses first by delay.
func (p Prober) Probe(ctx context.Context, hosts []string, ports []int) []ProbeResult {
	gap := p.Gap
	if gap <= 0 {
		gap = 250 * time.Millisecond
	}
	try := func(addr string) ProbeResult {
		rtt, err := p.handshake(ctx, addr)
		r := ProbeResult{Addr: addr, OK: err == nil}
		if err == nil {
			r.RTT, r.MS = rtt, max(1, rtt.Milliseconds())
			sleepCtx(ctx, gap)
		}
		return r
	}
	var out []ProbeResult
	for _, port := range ports {
		start := len(out)
		answered := false
		for _, h := range hosts {
			if ctx.Err() != nil {
				return sortResults(out)
			}
			r := try(net.JoinHostPort(h, strconv.Itoa(port)))
			answered = answered || r.OK
			out = append(out, r)
		}
		if answered {
			for i := start; i < len(out) && ctx.Err() == nil; i++ {
				if !out[i].OK {
					out[i] = try(out[i].Addr)
				}
			}
			break
		}
	}
	return sortResults(out)
}

func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func sortResults(rs []ProbeResult) []ProbeResult {
	sort.SliceStable(rs, func(i, j int) bool {
		if rs[i].OK != rs[j].OK {
			return rs[i].OK
		}
		return rs[i].RTT < rs[j].RTT
	})
	return rs
}

func (p Prober) handshake(ctx context.Context, addr string) (time.Duration, error) {
	msg, err := p.initiation()
	if err != nil {
		return 0, err
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = time.Second
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dial := p.Dial
	if dial == nil {
		dial = func(ctx context.Context, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "udp", addr)
		}
	}
	conn, err := dial(dctx, addr)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	deadline, _ := dctx.Deadline()
	_ = conn.SetDeadline(deadline)
	start := time.Now()
	if _, err := conn.Write(msg); err != nil {
		return 0, err
	}
	buf := make([]byte, 256)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return 0, err
		}
		if n == responseSize && buf[0] == 2 {
			return time.Since(start), nil
		}
	}
}

func (p Prober) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// initiation builds a handshake initiation message (whitepaper 5.4.2), p.Reserved in its three
// reserved bytes. Checked 14.12 against the Linux kernel's WireGuard, which answered it.
func (p Prober) initiation() ([]byte, error) {
	privRaw, err := base64.StdEncoding.DecodeString(p.PrivateKey)
	if err != nil || len(privRaw) != 32 {
		return nil, errors.New("bad private key")
	}
	peerRaw, err := base64.StdEncoding.DecodeString(p.PeerKey)
	if err != nil || len(peerRaw) != 32 {
		return nil, errors.New("bad peer key")
	}
	x := ecdh.X25519()
	static, err := x.NewPrivateKey(privRaw)
	if err != nil {
		return nil, err
	}
	peer, err := x.NewPublicKey(peerRaw)
	if err != nil {
		return nil, err
	}
	eph, err := x.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	msg := make([]byte, initiationSize)
	msg[0] = 1
	copy(msg[1:4], p.Reserved[:])
	if _, err := rand.Read(msg[4:8]); err != nil { // sender index
		return nil, err
	}

	ck := blakeHash([]byte(noiseConstruction))
	h := blakeHash(ck[:], []byte(wgIdentifier))
	h = blakeHash(h[:], peerRaw)

	ephPub := eph.PublicKey().Bytes()
	copy(msg[8:40], ephPub)
	ck = kdf1(ck[:], ephPub)
	h = blakeHash(h[:], ephPub)

	ss, err := eph.ECDH(peer)
	if err != nil {
		return nil, err
	}
	var key [32]byte
	ck, key = kdf2(ck[:], ss)
	sealed := seal(key[:], static.PublicKey().Bytes(), h[:])
	copy(msg[40:88], sealed)
	h = blakeHash(h[:], sealed)

	ss, err = static.ECDH(peer)
	if err != nil {
		return nil, err
	}
	_, key = kdf2(ck[:], ss)
	sealed = seal(key[:], tai64n(p.now()), h[:])
	copy(msg[88:116], sealed)

	mk := blakeHash([]byte(wgLabelMAC1), peerRaw)
	mac, _ := blake2s.New128(mk[:])
	mac.Write(msg[:116])
	copy(msg[116:132], mac.Sum(nil))
	// mac2 stays zero: it is only needed when the server is under load and sent a cookie.
	return msg, nil
}

func blakeHash(parts ...[]byte) [32]byte {
	h, _ := blake2s.New256(nil)
	for _, p := range parts {
		h.Write(p)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func newBlake() hash.Hash { h, _ := blake2s.New256(nil); return h }

func hmacBlake(key []byte, parts ...[]byte) [32]byte {
	m := hmac.New(newBlake, key)
	for _, p := range parts {
		m.Write(p)
	}
	var out [32]byte
	copy(out[:], m.Sum(nil))
	return out
}

func kdf1(ck, input []byte) [32]byte {
	t0 := hmacBlake(ck, input)
	return hmacBlake(t0[:], []byte{1})
}

func kdf2(ck, input []byte) (a, b [32]byte) {
	t0 := hmacBlake(ck, input)
	a = hmacBlake(t0[:], []byte{1})
	b = hmacBlake(t0[:], a[:], []byte{2})
	return a, b
}

func seal(key, plain, ad []byte) []byte {
	aead, _ := chacha20poly1305.New(key)
	var nonce [chacha20poly1305.NonceSize]byte // counter 0
	return aead.Seal(nil, nonce[:], plain, ad)
}

// tai64n is the WireGuard timestamp: TAI64 seconds and nanoseconds, big-endian.
func tai64n(t time.Time) []byte {
	out := make([]byte, 12)
	binary.BigEndian.PutUint64(out[:8], 0x400000000000000a+uint64(t.Unix()))
	binary.BigEndian.PutUint32(out[8:], uint32(t.Nanosecond()))
	return out
}
