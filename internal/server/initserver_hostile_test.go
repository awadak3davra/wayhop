package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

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

// A user who cannot become root is told so, before anything is changed and whichever button was pressed. With a
// key the password for sudo comes beside it: a server that no longer takes passwords could not be set up,
// locked down or updated without.
func TestAUserWithoutRootIsToldSo(t *testing.T) {
	key := testUserKey(t)
	signer, err := ssh.ParsePrivateKey([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	for name, run := range map[string]func(*Server, *initserver.Job, hardenReq){
		"set up": func(s *Server, j *initserver.Job, b hardenReq) {
			s.runProvision(j, provisionReq{Host: b.Host, Port: b.Port, User: b.User, Key: b.Key, Sudo: b.Sudo, HostKey: b.HostKey, Protocols: []string{initserver.ProtoVMess}})
		},
		"lock down": func(s *Server, j *initserver.Job, b hardenReq) { s.runLockdown(j, b) },
		"update": func(s *Server, j *initserver.Job, b hardenReq) {
			s.runUpdateServerBinary(j, serverBinUpdateReq{hardenReq: b, Binary: "awg", Confirm: true})
		},
	} {
		s := setupServer(t)
		port, hostKey := sshAnswers(t, "", func(c *sshtest.Config) {
			c.Key = signer.PublicKey()
			c.Run = func(command string, stdin []byte) (string, uint32) {
				if command == "sh -s" {
					return "WR_KEY_OK\n", 0
				}
				if !strings.HasPrefix(string(stdin), "for sudo\n#!/bin/sh\n") {
					t.Errorf("%s: the input begins with %.40q", name, stdin)
				}
				return "WR_NOT_ROOT\n", 77
			}
		})
		job := s.jobs.New("x", "")
		run(s, job, hardenReq{Host: "127.0.0.1", Port: port, User: "ubuntu", Key: key, Sudo: "for sudo", HostKey: hostKey})
		v := job.Snapshot()
		if last := v.Steps[len(v.Steps)-1]; v.OK || !v.Done || last.Detail != "this user may not act as root on the server" || !strings.Contains(last.Hint, "sudo") {
			t.Errorf("%s: %+v", name, last)
		}
		if raw, _ := json.Marshal(v); strings.Contains(string(raw), "for sudo") {
			t.Errorf("%s: the password is in what the panel shows: %s", name, raw)
		}
	}
}

// One job at a time changes a server: a second set-up, started from a window opened again, wrote the same files
// beside the first. The panel gets the one at work, to show it.
func TestOneJobAtATimeChangesAServer(t *testing.T) {
	s := setupServer(t)
	wait := make(chan struct{})
	port, hostKey := sshAnswers(t, "", func(c *sshtest.Config) { c.Wait = wait })
	post := func(h http.HandlerFunc, host string, more map[string]any) (int, map[string]any) {
		b := map[string]any{"host": host, "port": port, "user": "root", "password": "k", "host_key": hostKey}
		maps.Copy(b, more)
		raw, _ := json.Marshal(b)
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest(http.MethodPost, "/x", bytes.NewReader(raw)))
		var got map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &got)
		return w.Code, got
	}
	vmess := map[string]any{"protocols": []string{initserver.ProtoVMess}}
	code, first := post(s.handleServerProvision, "LOCALHOST", vmess)
	if code != http.StatusOK {
		t.Fatal(code, first)
	}
	for name, h := range map[string]http.HandlerFunc{"set up": s.handleServerProvision, "key": s.handleServerHardenKeys, "lock down": s.handleServerLockdown, "update": s.handleServerUpdateBinary} {
		code, got := post(h, "localhost.", map[string]any{"protocols": []string{initserver.ProtoVMess}, "key": "x", "binary": "awg", "confirm": true})
		if code != http.StatusConflict || got["job_id"] != first["job_id"] || got["kind"] != "provision" {
			j, _ := s.jobs.Get(first["job_id"].(string))
			t.Errorf("%s beside a set-up: %d %v; the set-up says %q", name, code, got, j.Snapshot().Console)
		}
	}
	if code, got := post(s.handleServerProvision, "127.0.0.1", vmess); code != http.StatusOK {
		t.Errorf("another server: %d %v", code, got)
	}
	close(wait)
	j, _ := s.jobs.Get(first["job_id"].(string))
	for i := 0; !j.Snapshot().Done; i++ {
		if i > 500 {
			t.Fatal("the job does not end")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if code, got := post(s.handleServerProvision, "localhost", vmess); code != http.StatusOK {
		t.Errorf("after it: %d %v", code, got)
	}
}

// A set-up whose connection breaks off says that, and not that the installer reported an error.
func TestAScriptCutShortSaysSo(t *testing.T) {
	for name, run := range map[string]func(*Server, *initserver.Job, hardenReq){
		"set up": func(s *Server, j *initserver.Job, b hardenReq) {
			s.runProvision(j, provisionReq{Host: b.Host, Port: b.Port, User: b.User, Password: b.Password, HostKey: b.HostKey, Protocols: []string{initserver.ProtoVMess}})
		},
		"update": func(s *Server, j *initserver.Job, b hardenReq) {
			s.runUpdateServerBinary(j, serverBinUpdateReq{hardenReq: b, Binary: "awg", Confirm: true})
		},
	} {
		s := setupServer(t)
		port, hostKey := sshAnswers(t, "[wayhop-init] installing\n", func(c *sshtest.Config) { c.Cut = true })
		job := s.jobs.New("x", "")
		run(s, job, hardenReq{Host: "127.0.0.1", Port: port, User: "root", Password: "k", HostKey: hostKey})
		if v := job.Snapshot(); v.OK || !v.Done || !slices.ContainsFunc(v.Steps, func(st initserver.Step) bool {
			return st.Detail == "the connection to the server broke off" && strings.Contains(st.Hint, "run it again")
		}) {
			t.Errorf("%s: %+v", name, v.Steps)
		}
	}
	if detail, _ := cutShort(context.DeadlineExceeded); detail != "the server did not finish in time" {
		t.Error(detail)
	}
}

// When the installer stops, the panel gives the reason it stopped for and not a list of usual causes.
func TestSetUpSaysWhyTheInstallerStopped(t *testing.T) {
	for out, want := range map[string]string{
		"[wayhop-init] installing sing-box (VMess)...\n[wayhop-init] port 8443/tcp on this server is taken by nginx\n": "port 8443/tcp on this server is taken by nginx",
		"[wayhop-init] installing sing-box (VMess)...\nE: Unable to locate package\n":                                  "Common causes",
	} {
		s := setupServer(t)
		port, hostKey := sshAnswers(t, out, func(c *sshtest.Config) { c.Exit = 1 })
		job := s.jobs.New("provision", "")
		s.runProvision(job, provisionReq{Host: "127.0.0.1", Port: port, User: "root", Password: "k", HostKey: hostKey, Protocols: []string{initserver.ProtoVMess}})
		hint := ""
		for _, st := range job.Snapshot().Steps {
			if st.Detail == "the installer reported an error" {
				hint = st.Hint
			}
		}
		if !strings.Contains(hint, want) {
			t.Errorf("the hint is %q, want %q in it", hint, want)
		}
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
