// Package sshtest is an SSH server for tests: it answers one script and writes down what the client
// gave away on the way in.
package sshtest

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Config is how the server behaves.
type Config struct {
	// Password lets in; Question makes the server ask for it as a question of its own (PAM), Echo as
	// one whose answer is shown.
	Password string
	Question bool
	Echo     bool
	// Key lets in.
	Key ssh.PublicKey
	// Answer is what the script gets back, and Exit how it ends. Wait holds the answer until it closes.
	Answer string
	Exit   uint32
	Wait   chan struct{}
	// Run answers in place of Answer and Exit, for the command that came and its input.
	Run func(command string, stdin []byte) (string, uint32)
	// Cut ends the connection without saying how the script ended; Mute leaves the client's questions whether
	// the server is there unanswered.
	Cut, Mute bool
	// HostKeys are what it identifies itself with.
	HostKeys []ssh.Signer
}

// Server is a running server.
type Server struct {
	Port int

	mu      sync.Mutex
	cfg     Config
	seen    []string
	scripts []string
}

// Start listens on a free loopback port with the given host keys, one new ed25519 key without any.
func Start(t testing.TB, hostKeys ...ssh.Signer) *Server {
	t.Helper()
	if len(hostKeys) == 0 {
		hostKeys = []ssh.Signer{Ed25519(t)}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	s := &Server{Port: ln.Addr().(*net.TCPAddr).Port, cfg: Config{HostKeys: hostKeys}}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

// Ed25519 is a new host or user key.
func Ed25519(t testing.TB) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	return signer(t, priv, err)
}

// RSA is a new RSA key.
func RSA(t testing.TB) ssh.Signer {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	return signer(t, priv, err)
}

func signer(t testing.TB, priv any, err error) ssh.Signer {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// Set changes how the server behaves from the next connection on.
func (s *Server) Set(change func(*Config)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change(&s.cfg)
}

func (s *Server) config() Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg
}

// Fingerprint is the first host key's.
func (s *Server) Fingerprint() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return ssh.FingerprintSHA256(s.cfg.HostKeys[0].PublicKey())
}

// Seen is everything the clients gave away: user names, passwords, keys, answers.
func (s *Server) Seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.seen)
}

// Scripts are the scripts that were run.
func (s *Server) Scripts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.scripts)
}

func (s *Server) saw(v string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seen = append(s.seen, v)
}

var errNo = errors.New("no")

func (s *Server) sshConfig(c Config) *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{AuthLogCallback: func(m ssh.ConnMetadata, _ string, _ error) { s.saw("user " + m.User()) }}
	if c.Password != "" && !c.Question {
		cfg.PasswordCallback = func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			s.saw("password " + string(pw))
			if string(pw) != c.Password {
				return nil, errNo
			}
			return nil, nil
		}
	}
	if c.Question {
		cfg.KeyboardInteractiveCallback = func(_ ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			a, err := ask("", "", []string{"Password: "}, []bool{c.Echo})
			if err != nil {
				return nil, err
			}
			s.saw("answer " + a[0])
			if a[0] != c.Password {
				return nil, errNo
			}
			return nil, nil
		}
	}
	if c.Key != nil {
		cfg.PublicKeyCallback = func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			s.saw("key " + ssh.FingerprintSHA256(k))
			if string(k.Marshal()) != string(c.Key.Marshal()) {
				return nil, errNo
			}
			return nil, nil
		}
	}
	for _, k := range c.HostKeys {
		cfg.AddHostKey(k)
	}
	return cfg
}

func (s *Server) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	c := s.config()
	sc, chans, reqs, err := ssh.NewServerConn(conn, s.sshConfig(c))
	if err != nil {
		return
	}
	go func() {
		for r := range reqs {
			s.saw("request " + r.Type)
			if r.WantReply && !c.Mute {
				_ = r.Reply(false, nil)
			}
		}
	}()
	for nc := range chans {
		ch, creqs, err := nc.Accept()
		if err != nil {
			return
		}
		for r := range creqs {
			_ = r.Reply(r.Type == "exec", nil)
			if r.Type != "exec" {
				continue
			}
			script, _ := io.ReadAll(ch)
			s.mu.Lock()
			s.scripts = append(s.scripts, string(script))
			s.mu.Unlock()
			if c.Wait != nil {
				<-c.Wait
			}
			if c.Run != nil {
				var cmd struct{ Line string }
				_ = ssh.Unmarshal(r.Payload, &cmd)
				c.Answer, c.Exit = c.Run(cmd.Line, script)
			}
			_, _ = io.WriteString(ch, c.Answer)
			if c.Cut {
				_ = sc.Close()
				return
			}
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{c.Exit}))
			_ = ch.Close()
		}
	}
}
