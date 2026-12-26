package initserver

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"wayhop/internal/sshtest"
)

func testCreds(t *testing.T, srv *sshtest.Server) Creds {
	t.Helper()
	srv.Set(func(s *sshtest.Config) { s.Password = "right" })
	return Creds{Host: "127.0.0.1", Port: srv.Port, User: "root", Password: "right", KnownHostsFile: filepath.Join(t.TempDir(), "state", "ssh_known_hosts")}
}

// Whoever answers at the address gets the root password once it is sent, so nothing is sent to a
// server whose host key the operator has not confirmed.
func TestNothingIsSentToAnUnconfirmedServer(t *testing.T) {
	srv := sshtest.Start(t)
	c := testCreds(t, srv)
	for name, confirmed := range map[string]string{"nothing confirmed": "", "another key confirmed": "SHA256:AAAA"} {
		c.HostKey = confirmed
		out, ran, err := Provision(context.Background(), c, "echo hi")
		var hk *HostKeyError
		if !ran || !errors.As(err, &hk) || hk.Seen.Fingerprint != srv.Fingerprint() || hk.Seen.Type != ssh.KeyAlgoED25519 || len(hk.Known) != 0 {
			t.Errorf("%s: %q %v %v", name, out, ran, err)
		}
	}
	if m, ok := AuthMethods(context.Background(), c); ok {
		t.Errorf("asked an unconfirmed server for its ways in: %v", m)
	}
	if seen, known, err := ScanHostKey(context.Background(), c); err != nil || seen.Fingerprint != srv.Fingerprint() || known != nil {
		t.Errorf("scan: %v %v %v", seen, known, err)
	}
	if got := srv.Seen(); len(got) != 0 {
		t.Errorf("the server was told %v", got)
	}
	if _, err := os.Stat(c.KnownHostsFile); err == nil {
		t.Error("an unconfirmed key was written down")
	}
}

func TestAConfirmedServerIsAskedOnce(t *testing.T) {
	srv := sshtest.Start(t)
	srv.Set(func(s *sshtest.Config) { s.Answer = "WR_KEY_OK\n" })
	c := testCreds(t, srv)
	c.HostKey = srv.Fingerprint()
	for range 2 {
		if out, ran, err := Provision(context.Background(), c, "echo hi"); !ran || err != nil || out != "WR_KEY_OK\n" {
			t.Fatalf("%q %v %v", out, ran, err)
		}
		c.HostKey = "" // on file from here on
	}
	if got := srv.Scripts(); !slices.Equal(got, []string{"echo hi", "echo hi"}) {
		t.Errorf("scripts: %q", got)
	}
	if fi, err := os.Stat(c.KnownHostsFile); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("the file: %v %v", fi, err)
	}
	if seen, known, err := ScanHostKey(context.Background(), c); err != nil || !slices.Equal(known, []HostKey{seen}) {
		t.Errorf("scan: %v %v %v", seen, known, err)
	}
}

// Another key than before is a reinstalled server or someone in between: only the operator knows.
func TestAChangedHostKeyStopsTheSignIn(t *testing.T) {
	srv := sshtest.Start(t)
	c := testCreds(t, srv)
	other := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshtest.Ed25519(t).PublicKey())))
	before := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshtest.Ed25519(t).PublicKey())))
	name := c.knownHostsName()
	if err := os.MkdirAll(filepath.Dir(c.KnownHostsFile), 0o700); err != nil {
		t.Fatal(err)
	}
	keep := "# kept\n127.0.0.1 " + other + "\nvpn.example.net " + other + "\n|1|aGFzaGVk|aGFzaGVk " + other + "\n"
	if err := os.WriteFile(c.KnownHostsFile, []byte(keep+name+",alias.example "+before+"\n"+name+" broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := Provision(context.Background(), c, "x")
	var hk *HostKeyError
	if !errors.As(err, &hk) || len(hk.Known) != 1 || hk.Known[0] == hk.Seen {
		t.Fatalf("err = %v", err)
	}
	if got := srv.Seen(); len(got) != 0 {
		t.Fatalf("the server was told %v", got)
	}
	c.HostKey = srv.Fingerprint()
	if _, _, err := Provision(context.Background(), c, "x"); err != nil {
		t.Fatal(err)
	}
	c.HostKey = ""
	if _, _, err := Provision(context.Background(), c, "x"); err != nil {
		t.Fatalf("the confirmed key was not kept: %v", err)
	}
	b, _ := os.ReadFile(c.KnownHostsFile)
	if !strings.HasPrefix(string(b), keep+"alias.example "+before+"\n") {
		t.Errorf("other lines changed:\n%s", b)
	}
}

// A server has several host keys. The kind on file is asked for first, or every sign-in after an
// earlier client's would read as a changed key.
func TestTheKnownKindOfHostKeyIsAskedFor(t *testing.T) {
	rsa := sshtest.RSA(t)
	srv := sshtest.Start(t, sshtest.Ed25519(t), rsa)
	c := testCreds(t, srv)
	if seen, _, err := ScanHostKey(context.Background(), c); err != nil || seen.Type != ssh.KeyAlgoED25519 {
		t.Fatalf("a new server: %v %v", seen, err)
	}
	if err := c.rememberHostKey(rsa.PublicKey()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Provision(context.Background(), c, "x"); err != nil {
		t.Errorf("a server known by its RSA key: %v", err)
	}
}

func TestSignInWays(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	locked, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("pass"))
	if err != nil {
		t.Fatal(err)
	}
	user, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pemText := string(pem.EncodeToMemory(block))
	for name, tc := range map[string]struct {
		srv  func(*sshtest.Config)
		c    func(*Creds)
		want error
	}{
		"password":              {},
		"password as question":  {srv: func(s *sshtest.Config) { s.Question = true }},
		"a question with echo":  {srv: func(s *sshtest.Config) { s.Question, s.Echo = true, true }, want: ErrSignInRefused},
		"wrong password":        {c: func(c *Creds) { c.Password = "wrong" }, want: ErrSignInRefused},
		"key":                   {c: func(c *Creds) { c.Key = pemText }},
		"key pasted on Windows": {c: func(c *Creds) { c.Key = "\r\n" + strings.ReplaceAll(strings.TrimSpace(pemText), "\n", "\r\n") }},
		"another key":           {srv: func(s *sshtest.Config) { s.Key = sshtest.Ed25519(t).PublicKey() }, c: func(c *Creds) { c.Key = pemText }, want: ErrSignInRefused},
		"locked key":            {c: func(c *Creds) { c.Key = string(pem.EncodeToMemory(locked)) }, want: ErrKeyLocked},
		"not a key":             {c: func(c *Creds) { c.Key = "secretsecret" }, want: ErrKeyUnreadable},
	} {
		t.Run(name, func(t *testing.T) {
			srv := sshtest.Start(t)
			c := testCreds(t, srv)
			c.HostKey = srv.Fingerprint()
			srv.Set(func(s *sshtest.Config) { s.Key = user.PublicKey() })
			if tc.srv != nil {
				srv.Set(tc.srv)
			}
			if tc.c != nil {
				tc.c(&c)
			}
			out, ran, err := Provision(context.Background(), c, "x")
			if !ran || !errors.Is(err, tc.want) {
				t.Errorf("%q %v %v, want %v", out, ran, err, tc.want)
			}
			if strings.Contains(out, "secret") || strings.Contains(out, "right") || strings.Contains(out, "BEGIN") {
				t.Errorf("the output names the credentials: %q", out)
			}
			if name == "a question with echo" && slices.Contains(srv.Seen(), "answer right") {
				t.Error("the password answered a question that shows it")
			}
		})
	}
	if _, ran, err := Provision(context.Background(), Creds{Host: "127.0.0.1", User: "root"}, "x"); ran || err != nil {
		t.Errorf("nothing to sign in with: %v %v", ran, err)
	}
}

// What the server offers is asked without giving anything away.
func TestAuthMethodsSendsNoCredential(t *testing.T) {
	for want, set := range map[string]func(*sshtest.Config){
		"publickey":                      func(s *sshtest.Config) { s.Password = "" },
		"publickey password":             func(*sshtest.Config) {},
		"publickey keyboard-interactive": func(s *sshtest.Config) { s.Question = true },
	} {
		srv := sshtest.Start(t)
		c := testCreds(t, srv)
		c.HostKey = srv.Fingerprint()
		srv.Set(func(s *sshtest.Config) { s.Key = sshtest.Ed25519(t).PublicKey() })
		srv.Set(set)
		if m, ok := AuthMethods(context.Background(), c); !ok || strings.Join(m, " ") != want {
			t.Errorf("methods %v %v, want %s", m, ok, want)
		}
		if got := strings.Join(srv.Seen(), ", "); strings.Contains(got, "password ") || strings.Contains(got, "answer") || strings.Contains(got, "key ") {
			t.Errorf("%s: the server was told %s", want, got)
		}
	}
}

func TestAScriptThatFailsOrHangs(t *testing.T) {
	srv := sshtest.Start(t)
	c := testCreds(t, srv)
	c.HostKey = srv.Fingerprint()
	srv.Set(func(s *sshtest.Config) { s.Answer, s.Exit = "no space left\n", 3 })
	var exit *ssh.ExitError
	if out, ran, err := Provision(context.Background(), c, "x"); !ran || !errors.As(err, &exit) || out != "no space left\n" {
		t.Errorf("a failed script: %q %v %v", out, ran, err)
	}

	hung := sshtest.Start(t)
	c = testCreds(t, hung)
	c.HostKey = hung.Fingerprint()
	wait := make(chan struct{})
	defer close(wait)
	hung.Set(func(s *sshtest.Config) { s.Wait = wait })
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, ran, err := Provision(ctx, c, "x"); !ran || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a script that hangs: %v %v", ran, err)
	}
}

func TestNoSSHAnswer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			_ = c.Close()
		}
		_ = ln.Close()
	}()
	for _, what := range []string{"another service", "a closed port"} {
		if _, _, err := ScanHostKey(context.Background(), Creds{Host: "127.0.0.1", Port: port, User: "root"}); !errors.Is(err, ErrNoAnswer) {
			t.Errorf("%s: %v", what, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// The names OpenSSH wrote into the file before are found again.
func TestKnownHostsNames(t *testing.T) {
	for want, c := range map[string]Creds{
		"vps.example.net":        {Host: "VPS.example.net"},
		"[vps.example.net]:2200": {Host: "vps.example.net", Port: 2200},
		"2001:db8::1":            {Host: "[2001:db8::1]", Port: 22},
		"[2001:db8::1]:2200":     {Host: "2001:db8::1", Port: 2200},
	} {
		if got := c.knownHostsName(); got != want {
			t.Errorf("%+v: %q, want %q", c, got, want)
		}
	}
}
