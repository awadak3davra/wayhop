package server

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"wayhop/internal/config"
)

// splitFixture serves one handler on a split port: the plain side and the TLS side each through an
// http.Server, the TLS side with whatever certificate s has in service.
type splitFixture struct {
	addr          string
	plain, secure *http.Server
	root          net.Listener
}

func newSplitFixture(t *testing.T, s *Server) *splitFixture {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			io.WriteString(w, "tls")
			return
		}
		io.WriteString(w, "plain")
	})
	f := &splitFixture{addr: ln.Addr().String(), root: ln,
		plain: &http.Server{Handler: h}, secure: &http.Server{Handler: h, TLSConfig: s.PanelTLSConfig(), ErrorLog: log.New(io.Discard, "", 0)}}
	pl, sl := SplitTLS(ln, f.secure.TLSConfig)
	go f.plain.Serve(pl)
	go f.secure.Serve(sl)
	t.Cleanup(func() { f.plain.Close(); f.secure.Close() })
	return f
}

func splitServerWithCert(t *testing.T, name string) (*Server, *x509.Certificate) {
	t.Helper()
	dir := t.TempDir()
	cp, kp := filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "key.pem")
	leaf := writePanelPair(t, cp, kp, name)
	pc, err := LoadPanelCert(cp, kp)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{cfg: &config.Config{}}
	s.SetPanelCert(pc)
	return s, leaf
}

func getBody(t *testing.T, cl *http.Client, url string) string {
	t.Helper()
	resp, err := cl.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

// One port, two protocols: a plain request reaches the plain server with its first byte intact, a TLS
// one reaches the TLS server with r.TLS set, and both keep working side by side.
func TestSplitTLSServesPlainAndTLSOnOnePort(t *testing.T) {
	s, leaf := splitServerWithCert(t, "panel.example.org")
	f := newSplitFixture(t, s)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	tlsClient := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "panel.example.org"}}}
	plainClient := &http.Client{Timeout: 5 * time.Second}
	for i := 0; i < 3; i++ {
		if got := getBody(t, plainClient, "http://"+f.addr+"/"); got != "plain" {
			t.Fatalf("plain request answered %q", got)
		}
		if got := getBody(t, tlsClient, "https://"+f.addr+"/"); got != "tls" {
			t.Fatalf("TLS request answered %q", got)
		}
	}
}

// While no certificate is in service the handshake fails, and plain HTTP on the same port does not
// notice. A certificate put in service afterwards is served from the next handshake, with no restart.
func TestSplitTLSWithoutACertificateLeavesPlainHTTPWorking(t *testing.T) {
	s := &Server{cfg: &config.Config{}}
	f := newSplitFixture(t, s)
	insecure := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // test: the handshake itself is what fails
	if _, err := insecure.Get("https://" + f.addr + "/"); err == nil {
		t.Fatal("a handshake with no certificate in service succeeded")
	}
	if got := getBody(t, &http.Client{Timeout: 5 * time.Second}, "http://"+f.addr+"/"); got != "plain" {
		t.Fatalf("plain request answered %q", got)
	}
	s2, leaf := splitServerWithCert(t, "panel.example.org")
	s.SetPanelCert(s2.currentPanelCert())
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	tlsClient := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "panel.example.org"}}}
	if got := getBody(t, tlsClient, "https://"+f.addr+"/"); got != "tls" {
		t.Fatalf("TLS after the certificate arrived answered %q", got)
	}
}

// A connection that never sends a byte is closed after splitPeekTimeout, not held.
func TestSplitTLSClosesASilentConnection(t *testing.T) {
	old := splitPeekTimeout
	splitPeekTimeout = 150 * time.Millisecond
	t.Cleanup(func() { splitPeekTimeout = old })
	f := newSplitFixture(t, &Server{cfg: &config.Config{}})
	c, err := net.Dial("tcp", f.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("a silent connection was answered")
	} else if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("a silent connection was still open after 5 s")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("closed after %v", d)
	}
}

// Closing both sides closes the port and every connection still waiting to be routed; a side closed
// twice (Shutdown, then Close) is fine.
func TestSplitTLSClosingBothSidesClosesThePort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pl, sl := SplitTLS(ln, (&Server{cfg: &config.Config{}}).PanelTLSConfig())
	waiting, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer waiting.Close()
	time.Sleep(50 * time.Millisecond) // let the accept loop take it
	_ = pl.Close()
	if _, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second); err != nil {
		t.Fatalf("the port closed with one side still open: %v", err)
	}
	_ = sl.Close()
	_ = sl.Close()
	if _, err := pl.Accept(); err == nil {
		t.Fatal("a closed side accepted")
	}
	_ = waiting.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := waiting.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("a connection waiting to be routed was not closed: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", ln.Addr().String(), 200*time.Millisecond)
		if err != nil {
			break
		}
		c.Close()
		if time.Now().After(deadline) {
			t.Fatal("the port still accepts after both sides closed")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// flakyListener fails its first Accepts with an error that is no timeout (out of descriptors).
type flakyListener struct {
	net.Listener
	fails int
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.fails > 0 {
		l.fails--
		return nil, errors.New("accept tcp: too many open files")
	}
	return l.Listener.Accept()
}

// Running out of descriptors is waited out, not taken as the end of the listener (and the daemon).
func TestSplitTLSRetriesAnAcceptErrorThatIsNoTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pl, sl := SplitTLS(&flakyListener{Listener: ln, fails: 3}, (&Server{cfg: &config.Config{}}).PanelTLSConfig())
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "plain") })}
	go srv.Serve(pl)
	t.Cleanup(func() { srv.Close(); sl.Close() })
	if got := getBody(t, &http.Client{Timeout: 5 * time.Second}, "http://"+ln.Addr().String()+"/"); got != "plain" {
		t.Fatalf("after accept errors: %q", got)
	}
}

// A certificate taken out of service ends resumed sessions too: a session ticket needs no certificate.
func TestSplitTLSResumesNothingWithoutACertificate(t *testing.T) {
	s, leaf := splitServerWithCert(t, "panel.example.com")
	f := newSplitFixture(t, s)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	conf := &tls.Config{RootCAs: pool, ServerName: "panel.example.com", ClientSessionCache: tls.NewLRUClientSessionCache(4)}
	open := func() (resumed bool, err error) {
		tr := &http.Transport{TLSClientConfig: conf, DisableKeepAlives: true}
		resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get("https://" + f.addr + "/")
		if err != nil {
			return false, err
		}
		defer resp.Body.Close()
		return resp.TLS.DidResume, nil
	}
	if _, err := open(); err != nil {
		t.Fatal(err)
	}
	if r, err := open(); err != nil || !r {
		t.Fatalf("no resumption to test with: %v %v", r, err)
	}
	s.SetPanelCert(nil)
	if _, err := open(); err == nil {
		t.Fatal("HTTPS is off and a session ticket still opens it")
	}
}
