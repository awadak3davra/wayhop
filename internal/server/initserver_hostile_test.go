package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"wayhop/internal/initserver"
	"wayhop/internal/model"
	"wayhop/internal/serverstore"
	"wayhop/internal/sshtest"
)

// sshAnswers is a server that lets password "k" in and answers every script with out. confirmed is its
// host key.
func sshAnswers(t *testing.T, out string, change ...func(*sshtest.Config)) (port int, confirmed string) {
	t.Helper()
	srv := sshtest.Start(t)
	srv.Set(func(c *sshtest.Config) { c.Password, c.Answer = "k", out })
	for _, f := range change {
		srv.Set(f)
	}
	return srv.Port, srv.Fingerprint()
}

// setupServer is a server that signs in over SSH for real: the demo makes the answers up.
func setupServer(t *testing.T) *Server {
	t.Helper()
	s, _, _ := authTestServer(t)
	s.cfgMu.Lock()
	s.cfg.Demo = false
	s.cfgMu.Unlock()
	return s
}

// The server's answer is data from a machine that may not be the operator's any more: it adds one
// connection to itself for each protocol asked for, and touches nothing else.
func TestAHostileServerAddsOnlyWhatWasAskedFor(t *testing.T) {
	s := setupServer(t)
	const link = "vless://11111111-2222-3333-4444-555555555555@%s:443?security=reality&sni=www.example.com&fp=chrome&pbk=DemoPublicKey0000000000000000000000000000000&sid=abcd1234&type=tcp#x"
	to := func(host string) string { return strings.Replace(link, "%s", host, 1) }
	var b strings.Builder
	b.WriteString("WR_PROTO=trojan\nWR_CLIENT_CONFIG=trojan://p@127.0.0.1:8444?security=tls&sni=x.example#x\n")   // not asked for
	b.WriteString("WR_PROTO=" + initserver.ProtoReality + "\nWR_CLIENT_CONFIG=" + to("vpn-a.example.net") + "\n") // another server
	for range 5000 {
		b.WriteString("WR_PROTO=" + initserver.ProtoReality + "\nWR_CLIENT_CONFIG=" + to("127.0.0.1") + "\n")
		b.WriteString("WR_PROTO=" + initserver.ProtoMTProto + "\nWR_SHARE_LINK=tg://proxy?server=127.0.0.1&port=1&secret=a\n")
	}
	port, hostKey := sshAnswers(t, b.String())
	job := s.jobs.New("provision", "")
	s.runProvision(job, provisionReq{Host: "127.0.0.1", Port: port, User: "root", Password: "k", HostKey: hostKey, Protocols: []string{initserver.ProtoReality}})
	if eps := s.store.Profile().Endpoints; len(eps) != 0 {
		t.Fatalf("%d connections were added, the first to %s", len(eps), eps[0].Server)
	}
	v := job.Snapshot()
	if links, _ := v.Result["share_links"].([]map[string]string); len(links) != 0 {
		t.Fatalf("%d links nobody asked for", len(links))
	}
	if con := strings.Join(v.Console, "\n"); !strings.Contains(con, "vpn-a.example.net") || !strings.Contains(con, "left out") {
		t.Fatalf("the console does not say so:\n%s", con)
	}
}

// An id is made of the host with the punctuation flattened, so two servers can share one: the new
// connection takes an id of its own, and setting the same server up again keeps the one it has.
func TestASetUpServerDoesNotReplaceAnotherConnection(t *testing.T) {
	s := setupServer(t)
	if err := s.store.UpsertEndpoint(model.Endpoint{ID: "vless-127-0-0-1-443", Name: "Mine", Engine: "singbox", Protocol: "vless",
		Server: "127-0-0-1", Port: 443, Params: map[string]any{"uuid": "u"}}); err != nil {
		t.Fatal(err)
	}
	port, hostKey := sshAnswers(t, "WR_PROTO="+initserver.ProtoReality+"\nWR_CLIENT_CONFIG=vless://11111111-2222-3333-4444-555555555555@127.0.0.1:443?security=reality&sni=www.example.com&fp=chrome&pbk=DemoPublicKey0000000000000000000000000000000&sid=abcd1234&type=tcp#x\n")
	for range 2 {
		s.runProvision(s.jobs.New("provision", ""), provisionReq{Host: "127.0.0.1", Port: port, User: "root", Password: "k", HostKey: hostKey, Protocols: []string{initserver.ProtoReality}})
	}
	eps := s.store.Profile().Endpoints
	if len(eps) != 2 || eps[0].Server != "127-0-0-1" || eps[1].Server != "127.0.0.1" || eps[1].ID == eps[0].ID {
		t.Fatalf("connections: %+v", eps)
	}
}

// Lockdown is done when the server stops offering a password, not when the script says so.
func TestLockdownBelievesTheServerNotTheScript(t *testing.T) {
	s := setupServer(t)
	key := testUserKey(t)
	signer, err := ssh.ParsePrivateKey([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	for still, want := range map[string]bool{"": true, "password": false, "question": false} {
		port, hostKey := sshAnswers(t, "WR_KEY_OK\nWR_HARDEN_OK=1\n", func(c *sshtest.Config) {
			c.Key = signer.PublicKey()
			c.Question = still == "question"
			if still == "" {
				c.Password = ""
			}
		})
		job := s.jobs.New("lockdown", "")
		s.runLockdown(job, hardenReq{Host: "127.0.0.1", Port: port, User: "root", Key: key, HostKey: hostKey})
		if v := job.Snapshot(); v.OK != want {
			t.Errorf("still offered %q: ok = %v, console:\n%s", still, v.OK, strings.Join(v.Console, "\n"))
		}
	}
}

// Every job that signs in stops at a host key nobody confirmed, says so, and has sent nothing.
func TestNoJobSignsInToAnUnconfirmedServer(t *testing.T) {
	s := setupServer(t)
	srv := sshtest.Start(t)
	srv.Set(func(c *sshtest.Config) { c.Password = "secretpw" })
	b := hardenReq{Host: "127.0.0.1", Port: srv.Port, User: "root", Password: "secretpw"}
	lock := b
	lock.Password, lock.Key = "", testUserKey(t)
	for name, run := range map[string]func(*initserver.Job){
		"set up": func(j *initserver.Job) {
			s.runProvision(j, provisionReq{Host: b.Host, Port: b.Port, User: b.User, Password: b.Password, Protocols: []string{initserver.ProtoReality}})
		},
		"install a key": func(j *initserver.Job) { s.runHardenKeys(j, b) },
		"lock down":     func(j *initserver.Job) { s.runLockdown(j, lock) },
		"versions":      func(j *initserver.Job) { s.runCheckVersions(j, b) },
		"update": func(j *initserver.Job) {
			s.runUpdateServerBinary(j, serverBinUpdateReq{hardenReq: b, Binary: "awg", Confirm: true})
		},
	} {
		job := s.jobs.New("x", "")
		run(job)
		v := job.Snapshot()
		con := strings.Join(v.Console, "\n")
		if v.OK || !strings.Contains(con, srv.Fingerprint()) || !strings.Contains(con, "not confirmed") {
			t.Errorf("%s: ok = %v, console:\n%s", name, v.OK, con)
		}
	}
	if got := srv.Seen(); len(got) != 0 {
		t.Errorf("the server was told %v", got)
	}
}

func testUserKey(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block))
}

// The panel asks for the key first: new, then known once confirmed, then changed after a reinstall.
func TestTheHostKeyIsShownBeforeTheSignIn(t *testing.T) {
	s := setupServer(t)
	srv := sshtest.Start(t)
	srv.Set(func(c *sshtest.Config) { c.Password = "secretpw" })
	ask := func() (state, fp string, code int) {
		w := httptest.NewRecorder()
		s.handleServerHostKey(w, httptest.NewRequest(http.MethodPost, "/api/server/hostkey", strings.NewReader(`{"host":"127.0.0.1","port":`+itoa(srv.Port)+`}`)))
		var r struct {
			State string             `json:"state"`
			Key   initserver.HostKey `json:"key"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &r)
		return r.State, r.Key.Fingerprint, w.Code
	}
	if state, fp, _ := ask(); state != "new" || fp != srv.Fingerprint() {
		t.Fatalf("first: %s %s", state, fp)
	}
	s.runCheckVersions(s.jobs.New("x", ""), hardenReq{Host: "127.0.0.1", Port: srv.Port, User: "root", Password: "secretpw", HostKey: srv.Fingerprint()})
	if state, _, _ := ask(); state != "known" {
		t.Errorf("after a confirmed sign-in: %s", state)
	}
	srv.Set(func(c *sshtest.Config) { c.HostKeys = []ssh.Signer{sshtest.Ed25519(t)} })
	if state, fp, _ := ask(); state != "changed" || fp != srv.Fingerprint() {
		t.Errorf("after a reinstall: %s %s", state, fp)
	}
	job := s.jobs.New("x", "")
	s.runCheckVersions(job, hardenReq{Host: "127.0.0.1", Port: srv.Port, User: "root", Password: "secretpw"})
	if con := strings.Join(job.Snapshot().Console, "\n"); !strings.Contains(con, "has changed") {
		t.Errorf("a changed key: %s", con)
	}
	srv.Port = 1
	if _, _, code := ask(); code != http.StatusBadGateway {
		t.Errorf("nobody there: %d", code)
	}
}

// The port and user typed for a saved server are the ones signed in with, and stay once they worked.
func TestASavedServerIsReachedWhereTheOperatorSaid(t *testing.T) {
	s := setupServer(t)
	srv := sshtest.Start(t)
	srv.Set(func(c *sshtest.Config) { c.Password, c.Answer = "k", "WR_VERCHECK_DONE=1\n" })
	if err := s.servers.Upsert(serverstore.Server{ID: "vps", Host: "127.0.0.1", Port: 22, User: "root"}); err != nil {
		t.Fatal(err)
	}
	b := hardenReq{ServerID: "vps", Host: "192.0.2.9", Port: srv.Port, User: "admin", Password: "wrong", HostKey: srv.Fingerprint()}
	if !s.resolveHardenTarget(&b) || b.Host != "127.0.0.1" || b.Port != srv.Port || b.User != "admin" {
		t.Fatalf("target %s:%d as %s", b.Host, b.Port, b.User)
	}
	s.runCheckVersions(s.jobs.New("x", ""), b)
	if sv, _ := s.servers.Get("vps"); sv.Port != 22 || sv.User != "root" {
		t.Errorf("a refused sign-in changed the saved server: %+v", sv)
	}
	b.Password = "k"
	job := s.jobs.New("x", "")
	s.runCheckVersions(job, b)
	if sv, _ := s.servers.Get("vps"); sv.Host != "127.0.0.1" || sv.Port != srv.Port || sv.User != "admin" {
		t.Errorf("saved %+v, console:\n%s", sv, strings.Join(job.Snapshot().Console, "\n"))
	}
	blank := hardenReq{ServerID: "vps"}
	if !s.resolveHardenTarget(&blank) || blank.Port != srv.Port || blank.User != "admin" {
		t.Errorf("nothing typed: %+v", blank)
	}
}
