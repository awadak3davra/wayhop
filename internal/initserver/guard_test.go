package initserver

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// testServer is a server of the test's own: the installer finds every /etc path under etc, and the programs
// of a server are stand-ins that say a clean machine is behind them.
type testServer struct{ etc, bin string }

func newTestServer(t *testing.T, core, ver string) *testServer {
	t.Helper()
	s := &testServer{etc: filepath.ToSlash(t.TempDir()) + "/etc", bin: t.TempDir()}
	for _, d := range []string{"systemd/system", "sysctl.d"} {
		if err := os.MkdirAll(filepath.Join(filepath.FromSlash(s.etc), d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	keys := "case \"$1\" in genkey) echo key-of-$$;; pubkey) cat >/dev/null; echo public;; esac\n"
	for name, body := range map[string]string{
		"apt-get": "", "sysctl": "", "awg-quick": "", "wg-quick": "", "iptables": "", "add-apt-repository": "", "ss": "", "sleep": "", "journalctl": "",
		"systemctl": "case \"$1\" in is-*|cat) exit 1;; show) echo MainPID=77;; esac\n",
		"ip":        "case \"$1\" in link) exit 1;; esac; echo 'default via 192.0.2.1 dev ens3'\n",
		"awg":       keys, "wg": keys, "sing-box": standSingBox(ver),
	} {
		s.stand(t, name, body)
	}
	if core != "" {
		s.stand(t, "sing-box", "exec '"+core+"' \"$@\"\n")
	}
	return s
}

func standSingBox(ver string) string {
	return "case \"$1 $2\" in version*) echo 'sing-box version " + ver + "';; *keypair) echo 'PrivateKey: a'; echo 'PublicKey: b';; *) echo 0123456789abcdef;; esac\n"
}

func (s *testServer) stand(t *testing.T, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(s.bin, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
}

// run runs the whole installer for protos on this server.
func (s *testServer) run(t *testing.T, protos ...string) (string, error) {
	t.Helper()
	return s.script(t, BuildScript(protos, "198.51.100.7"))
}

func (s *testServer) script(t *testing.T, script string) (string, error) {
	t.Helper()
	cmd := exec.Command(pinShell(t))
	cmd.Stdin = strings.NewReader(strings.ReplaceAll(script, "/etc/", s.etc+"/"))
	cmd.Env = append(os.Environ(), "PATH="+s.bin+string(os.PathListSeparator)+os.Getenv("PATH"), "WR_PUBLIC_IP=198.51.100.7", "MSYS_NO_PATHCONV=1", "MSYS2_ARG_CONV_EXCL=*")
	b, err := cmd.CombinedOutput()
	return string(b), err
}

// runInstaller runs the installer for protos on a clean server; core is the sing-box it finds, "" for one of
// version ver.
func runInstaller(t *testing.T, protos []string, core, ver string) (etc, out string) {
	t.Helper()
	s := newTestServer(t, core, ver)
	out, err := s.run(t, protos...)
	if err != nil {
		t.Fatalf("installer for %v: %v\n%s", protos, err, out)
	}
	return s.etc, out
}

// coreProtos are the options served by sing-box, with the inbound each one makes.
var coreProtos = map[string]string{ProtoReality: "wr-reality-in", ProtoVMess: "wr-vmess-in", ProtoTrojan: "wr-trojan-in", ProtoShadowsocks: "wr-ss-in",
	ProtoHysteria2: "wr-hy2-in", ProtoTUIC: "wr-tuic-in", ProtoAnyTLS: "wr-anytls-in", ProtoSnell: "wr-snell-in"}

// serverFiles reads the configs the installer wrote, but for the log fragment.
func serverFiles(t *testing.T, etc string) (files []map[string]any) {
	t.Helper()
	names, _ := filepath.Glob(filepath.Join(filepath.FromSlash(etc), "sing-box", "conf.d", "*.json"))
	for _, f := range append(names, filepath.Join(filepath.FromSlash(etc), "sing-box", "config.json")) {
		b, err := os.ReadFile(f)
		if err != nil || filepath.Base(f) == "wr-log.json" {
			continue
		}
		var c map[string]any
		if err := json.Unmarshal(b, &c); err != nil {
			t.Fatalf("%s: %v\n%s", f, err, b)
		}
		files = append(files, c)
	}
	return files
}

// Every inbound the installer makes comes with rules that keep its clients from the server itself, and
// names no other inbound in them.
func TestServerInboundsKeepClientsFromTheServerItself(t *testing.T) {
	for _, o := range Options() {
		if strings.Contains(o.Script, `"inbounds"`) && coreProtos[o.ID] == "" {
			t.Errorf("%s makes an inbound this test does not know", o.ID)
		}
	}
	for proto, tag := range coreProtos {
		etc, _ := runInstaller(t, []string{proto}, "", "1.14.3")
		files := serverFiles(t, etc)
		if len(files) != 1 {
			t.Fatalf("%s: %d configs", proto, len(files))
		}
		in := files[0]["inbounds"].([]any)[0].(map[string]any)
		route, _ := files[0]["route"].(map[string]any)
		rules, _ := route["rules"].([]any)
		if in["tag"] != tag || len(route) != 1 || len(rules) != 2 {
			t.Fatalf("%s: inbound %v, route %v", proto, in["tag"], route)
		}
		look, refuse := rules[0].(map[string]any), rules[1].(map[string]any)
		only := []any{tag}
		if !reflect.DeepEqual(look, map[string]any{"inbound": only, "action": "resolve"}) || !reflect.DeepEqual(refuse["inbound"], only) || refuse["action"] != "reject" {
			t.Errorf("%s: %v", proto, rules)
		}
		for _, a := range []string{"127.0.0.0/8", "0.0.0.0/8", "::1/128", "169.254.0.0/16", "fe80::/10"} {
			if !slices.Contains(refuse["ip_cidr"].([]any), any(a)) {
				t.Errorf("%s does not refuse %s", proto, a)
			}
		}
		if len(refuse) != 3 {
			t.Errorf("%s: the refusal asks for more: %v", proto, refuse)
		}
	}
	// A core from before rule actions would not start with them.
	etc, out := runInstaller(t, []string{ProtoTrojan}, "", "1.10.7")
	if files := serverFiles(t, etc); files[0]["route"] != nil || !strings.Contains(out, "older than 1.11") {
		t.Errorf("sing-box 1.10: route %v, log:\n%s", files[0]["route"], out)
	}
}

// A WireGuard-family tunnel brings its firewall rules up with itself: made once by the installer, they were
// gone after a reboot of the server, and the tunnel came up with no internet behind it.
func TestServerTunnelCarriesItsFirewallRules(t *testing.T) {
	for proto, c := range map[string]struct{ conf, net, port string }{
		ProtoAmneziaWG: {"amnezia/amneziawg/awg0.conf", "10.13.13.0/24", "51820"}, ProtoWireGuard: {"wireguard/wg0.conf", "10.14.14.0/24", "51821"},
	} {
		etc, out := runInstaller(t, []string{proto}, "", "1.14.3")
		b, err := os.ReadFile(filepath.Join(filepath.FromSlash(etc), filepath.FromSlash(c.conf)))
		if err != nil {
			t.Fatal(err)
		}
		iface, peer, _ := strings.Cut(string(b), "[Peer]")
		for _, want := range []string{
			"|| iptables -t nat -A POSTROUTING -s " + c.net + " -o ens3 -j MASQUERADE\n",
			"|| iptables -I INPUT -p udp --dport " + c.port + " -j ACCEPT || true\n",
			"PostUp = iptables -I FORWARD -i %i -j ACCEPT || true\nPostUp = iptables -I FORWARD -i %i -d 169.254.0.0/16,", // inserted last, so asked first
		} {
			if !strings.Contains(iface, want) {
				t.Errorf("%s: no %q in\n%s", proto, want, iface)
			}
		}
		if strings.Contains(peer, "iptables") || strings.Contains(out, "iptables") {
			t.Errorf("%s: the hooks are out of their place:\n%s\n%s", proto, peer, out)
		}
		for _, tc := range ExtractTagged(out) {
			if strings.Contains(tc.Config, "Post") {
				t.Errorf("%s: the client's config runs commands: %s", proto, tc.Config)
			}
		}
	}
}

// TestServerGuardSingBoxRuntime runs the config the installer writes on a real core and asks for the
// server's own services through it, as a client that holds the link may.
func TestServerGuardSingBoxRuntime(t *testing.T) {
	bin := os.Getenv("WR_SINGBOX")
	if bin == "" {
		t.Skip("WR_SINGBOX not set")
	}
	v, _ := exec.Command(bin, "version").Output()
	var minor int
	if _, err := fmt.Sscanf(string(v), "sing-box version 1.%d", &minor); err != nil {
		t.Fatalf("version %q", v)
	}
	// All of them in one sing-box, as on a server that offers every protocol.
	var all []string
	for proto := range coreProtos {
		if proto != ProtoSnell || minor >= 14 {
			all = append(all, proto)
		}
	}
	etc, _ := runInstaller(t, all, bin, "")
	if out, err := exec.Command(bin, "check", "-c", etc+"/sing-box/config.json", "-C", etc+"/sing-box/conf.d").CombinedOutput(); err != nil {
		t.Fatalf("the core refuses the server's configs: %v\n%s", err, out)
	}

	inside, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "inside") })}
	go func() { _ = srv.Serve(inside) }()
	defer srv.Close()
	port := func() int {
		for { // below the range outgoing connections take theirs from
			p := 10000 + rand.IntN(20000)
			if l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p)); err == nil {
				_ = l.Close()
				return p
			}
		}
	}
	etc, _ = runInstaller(t, []string{ProtoShadowsocks}, bin, "")
	file := filepath.Join(filepath.FromSlash(etc), "sing-box", "conf.d", "wr-shadowsocks.json")
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	serve, in := port(), port()
	if err := os.WriteFile(file, []byte(strings.Replace(string(b), `"listen":"::","listen_port":8388`, fmt.Sprintf(`"listen":"127.0.0.1","listen_port":%d`, serve), 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	_ = json.Unmarshal(b, &c)
	ss := c["inbounds"].([]any)[0].(map[string]any)
	client, _ := json.Marshal(map[string]any{
		"inbounds": []any{map[string]any{"type": "mixed", "listen": "127.0.0.1", "listen_port": in}},
		"outbounds": []any{map[string]any{"type": "shadowsocks", "server": "127.0.0.1", "server_port": serve,
			"method": ss["method"], "password": ss["password"], "multiplex": map[string]any{"enabled": true}}},
	})
	cfile := filepath.Join(t.TempDir(), "client.json")
	if err := os.WriteFile(cfile, client, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, args := range [][]string{{"run", "-C", filepath.Dir(file)}, {"run", "-c", cfile}} {
		cmd := exec.CommandContext(ctx, bin, args...)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { cancel(); _ = cmd.Wait() }()
	}
	proxy := fmt.Sprintf("127.0.0.1:%d", in)
	for _, p := range []int{serve, in} {
		for range 100 {
			if l, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", p)); err == nil {
				_ = l.Close()
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	at := inside.Addr().(*net.TCPAddr).Port
	for _, host := range []string{"127.0.0.1", "localhost", "0.0.0.0", "127.8.8.8", "[::ffff:127.0.0.1]"} {
		if got := askThrough(proxy, fmt.Sprintf("%s:%d", host, at)); strings.Contains(got, "inside") {
			t.Errorf("%s: a client reached the server's own service", host)
		}
	}
	// Any other address is let through, this machine's own among them.
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsGlobalUnicast() {
			if got := askThrough(proxy, fmt.Sprintf("%s:%d", n.IP, at)); !strings.Contains(got, "inside") {
				t.Errorf("%s: %q", n.IP, got)
			}
			break
		}
	}
}

// askThrough asks an HTTP proxy for host:port and returns what came back.
func askThrough(proxy, target string) string {
	c, err := net.Dial("tcp", proxy)
	if err != nil {
		return err.Error()
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	r := bufio.NewReader(c)
	resp, err := http.ReadResponse(r, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		return fmt.Sprint(err)
	}
	_, _ = fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target)
	b, _ := io.ReadAll(r)
	return string(b)
}
