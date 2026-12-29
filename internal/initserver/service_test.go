package initserver

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// files are this server's, by their path under /etc.
func (s *testServer) read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(filepath.FromSlash(s.etc), filepath.FromSlash(name)))
	if err != nil {
		return ""
	}
	return string(b)
}

func (s *testServer) write(t *testing.T, name, body string) {
	t.Helper()
	p := filepath.Join(filepath.FromSlash(s.etc), filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// refuse makes the sing-box service die at every start while a config of it has text in it. As systemd does,
// it then refuses to start the service at all until its count of failures is reset.
func (s *testServer) refuse(t *testing.T, text string) {
	t.Helper()
	s.stand(t, "journalctl", "echo 'INFO starting'; echo 'FATAL[0000] start service: address already in use'; echo 'INFO bye'\n")
	s.stand(t, "systemctl", "echo \"$*\" >> "+s.etc+"/calls\n"+
		"dies() { grep -rqs '"+text+"' "+s.etc+"/sing-box --include=*.json; }\n"+
		"case \"$1\" in is-*|cat) exit 1;; show) if dies; then echo MainPID=$$; else echo MainPID=77; fi;;\n"+
		"reset-failed) rm -f "+s.etc+"/limit;; restart) [ ! -e "+s.etc+"/limit ] || exit 1; if dies; then : > "+s.etc+"/limit; fi;; esac\n")
}

// All protocols live in one sing-box, so one that cannot start used to take every connection of the server
// down with it, and the installer printed its link and said it was done.
func TestFailedSetUpLeavesTheOthersRunning(t *testing.T) {
	s := newTestServer(t, "", "1.14.3")
	if out, err := s.run(t, ProtoTrojan); err != nil || !strings.Contains(out, "WR_CLIENT_CONFIG=trojan://") {
		t.Fatalf("trojan: %v\n%s", err, out)
	}
	before := s.read(t, "sing-box/conf.d/wr-trojan.json")
	for _, c := range []struct{ proto, tag, file string }{{ProtoVMess, "wr-vmess-in", "conf.d/wr-vmess.json"}, {ProtoReality, "wr-reality-in", "config.json"}} {
		s.refuse(t, c.tag)
		out, err := s.run(t, c.proto)
		if err == nil || strings.Contains(out, "WR_CLIENT_CONFIG") || strings.Contains(out, "WR_PROTO") {
			t.Errorf("%s: a link for a server that does not run: %v\n%s", c.proto, err, out)
		}
		if why := StopReason(out); !strings.Contains(why, "the connections set up before work on") || !strings.HasSuffix(why, "address already in use") {
			t.Errorf("%s: the reason is %q", c.proto, why)
		}
		if s.read(t, "sing-box/"+c.file) != "" || s.read(t, "sing-box/conf.d/wr-trojan.json") != before {
			t.Errorf("%s was not taken back, or the other one was touched", c.proto)
		}
		if u := s.read(t, "systemd/system/sing-box.service"); !strings.Contains(u, "--dport 8444 ") || strings.Contains(u, "8443") || strings.Contains(u, "config.json") {
			t.Errorf("%s: the service's unit still counts on it:\n%s", c.proto, u)
		}
	}
	// With no room left the service's file stays as it was.
	kept := s.read(t, "systemd/system/sing-box.service")
	if err := os.Symlink("/dev/full", filepath.Join(s.etc, "systemd/system/sing-box.service.wr-new")); err != nil {
		t.Fatal(err)
	}
	said, _ := s.run(t, ProtoTrojan)
	if got := s.read(t, "systemd/system/sing-box.service"); got != kept || !strings.Contains(said, "is its disk full?") {
		t.Errorf("a full disk: the unit is\n%s\nand the script said\n%s", got, said)
	}
	// A set-up pressed once more, and failing, leaves what it was going to replace.
	s.write(t, "sing-box/conf.d/wr-trojan.json", strings.Replace(before, "wr-trojan-in", "as-it-was", 1))
	s.refuse(t, "wr-trojan-in")
	if out, err := s.run(t, ProtoTrojan); err == nil || !strings.Contains(s.read(t, "sing-box/conf.d/wr-trojan.json"), "as-it-was") {
		t.Errorf("the earlier config is gone: %v\n%s", err, out)
	}
	// It does not say the others work when they do not.
	s.refuse(t, "inbounds")
	if out, _ := s.run(t, ProtoTrojan); !strings.Contains(StopReason(out), "does not start without it either") {
		t.Errorf("reason: %q", StopReason(out))
	}
	// And with nothing else to run, the service is switched off.
	first := newTestServer(t, "", "1.14.3")
	first.refuse(t, "wr-trojan-in")
	out, _ := first.run(t, ProtoTrojan)
	if !strings.Contains(first.read(t, "calls"), "disable --now sing-box") || !strings.Contains(StopReason(out), "nothing else of WayHop's") {
		t.Errorf("a service with nothing to serve is left on: %q", StopReason(out))
	}
	if n, _ := filepath.Glob(filepath.Join(filepath.FromSlash(first.etc), "sing-box", "conf.d", "*trojan*")); len(n) != 0 {
		t.Errorf("left behind: %v", n)
	}
}

// A port some other program of the server holds is named before anything is changed.
func TestSetUpAsksForItsPortFirst(t *testing.T) {
	held := func(s *testServer, port, by string) {
		s.stand(t, "ss", "case \"$*\" in *\":"+port+"\"*) echo 'LISTEN 0 511 *:"+port+" *:*"+by+"';; esac\n")
	}
	const nginx = ` users:(("nginx",pid=7,fd=6),("nginx",pid=8,fd=6))`
	for proto, port := range map[string]string{ProtoReality: "443/tcp", ProtoVMess: "8443/tcp", ProtoTrojan: "8444/tcp", ProtoShadowsocks: "8388/tcp",
		ProtoHysteria2: "8445/udp", ProtoTUIC: "8446/udp", ProtoAnyTLS: "8447/tcp", ProtoSnell: "8448/tcp", ProtoMTProto: mtprotoPort + "/tcp"} {
		s := newTestServer(t, "", "1.14.3")
		num, _, _ := strings.Cut(port, "/")
		held(s, num, nginx)
		out, err := s.run(t, proto)
		if err == nil || !strings.HasPrefix(StopReason(out), "port "+port+" on this server is taken by nginx,") {
			t.Errorf("%s: %v, %q", proto, err, StopReason(out))
		}
		if e, _ := os.ReadDir(filepath.Join(filepath.FromSlash(s.etc), "sing-box")); len(e) != 0 {
			t.Errorf("%s: files were written first: %v", proto, e)
		}
	}
	// The kernel's own tunnels have no program to name.
	for _, proto := range []string{ProtoWireGuard, ProtoAmneziaWG} {
		s := newTestServer(t, "", "1.14.3")
		held(s, map[string]string{ProtoWireGuard: "51821", ProtoAmneziaWG: "51820"}[proto], "")
		if out, err := s.run(t, proto); err == nil || !strings.Contains(StopReason(out), "is taken by another program") {
			t.Errorf("%s: %v, %q", proto, err, StopReason(out))
		}
	}
	// Our own service holding it is a set-up pressed again.
	s := newTestServer(t, "", "1.14.3")
	held(s, "8444", ` users:(("sing-box",pid=7,fd=6))`)
	for range 2 {
		if out, err := s.run(t, ProtoTrojan); err != nil {
			t.Fatalf("again: %v\n%s", err, out)
		}
	}
	// One set up earlier whose port was taken since does not keep the next one from starting.
	held(s, "8444", nginx)
	out, err := s.run(t, ProtoShadowsocks)
	if err != nil || !strings.Contains(out, "port 8444/tcp is now taken by nginx") || s.read(t, "sing-box/conf.d/wr-trojan.json") != "" || s.read(t, "sing-box/conf.d/wr-trojan.json.off") == "" {
		t.Errorf("the earlier one still stands in the way: %v\n%s", err, out)
	}
	s.stand(t, "ss", "")
	if _, err := s.run(t, ProtoTrojan); err != nil || s.read(t, "sing-box/conf.d/wr-trojan.json") == "" || s.read(t, "sing-box/conf.d/wr-trojan.json.off") != "" {
		t.Errorf("it does not come back: %v", err)
	}
}

// What the server ran before WayHop came is not overwritten.
func TestSetUpLeavesOthersServersAlone(t *testing.T) {
	const theirs = `{"inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":19999}]}`
	for _, proto := range []string{ProtoReality, ProtoTrojan} {
		s := newTestServer(t, "", "1.14.3")
		s.write(t, "sing-box/config.json", theirs)
		out, err := s.run(t, proto)
		if err == nil || !strings.HasPrefix(StopReason(out), "a sing-box not set up by WayHop is already on this server") || s.read(t, "sing-box/config.json") != theirs || s.read(t, "systemd/system/sing-box.service") != "" {
			t.Errorf("%s over someone's config.json: %v\n%s", proto, err, out)
		}
	}
	for _, state := range []string{"is-active", "is-enabled"} {
		s := newTestServer(t, "", "1.14.3")
		s.stand(t, "systemctl", "case \"$1\" in "+state+") ;; is-*) exit 1;; show) echo MainPID=77;; esac\n")
		if out, err := s.run(t, ProtoTrojan); err == nil || !strings.Contains(StopReason(out), "switch that service off") || s.read(t, "systemd/system/sing-box.service") != "" {
			t.Errorf("over someone's service (%s): %v\n%s", state, err, out)
		}
	}
	// Ours, pressed again: the identity stays, for Reality as for the rest. A config.json the administrator
	// put beside our protocols is loaded with them, and Reality does not write over it.
	s := newTestServer(t, "", "1.14.3")
	s.stand(t, "sing-box", strings.Replace(standSingBox("1.14.3"), "echo 0123456789abcdef", "echo id-of-$$", 1))
	for _, proto := range []string{ProtoReality, ProtoTrojan} {
		one, err1 := s.run(t, proto)
		two, err2 := s.run(t, proto)
		if a, b := ExtractTagged(one), ExtractTagged(two); err1 != nil || err2 != nil || len(a) != 1 || len(b) != 1 || a[0].Config != b[0].Config {
			t.Errorf("%s again: %v, %v\n%s\n%s", proto, err1, err2, one, two)
		}
	}
	s.write(t, "sing-box/config.json", theirs)
	if out, err := s.run(t, ProtoTrojan); err != nil || !strings.Contains(s.read(t, "systemd/system/sing-box.service"), "run -c "+s.etc+"/sing-box/config.json -C") || strings.Contains(s.read(t, "systemd/system/sing-box.service"), "19999") {
		t.Errorf("beside the administrator's config.json: %v\n%s", err, out)
	}
	if out, err := s.run(t, ProtoReality); err == nil || s.read(t, "sing-box/config.json") != theirs {
		t.Errorf("Reality over the administrator's config.json: %v\n%s", err, out)
	}
}

func TestSetUpLeavesOthersTunnelsAlone(t *testing.T) {
	for _, c := range []struct{ proto, tool, dir, name, key, addr string }{
		{ProtoWireGuard, "wg-quick", "wireguard/", "wg0", "wg-server.key", "10.14.14.1/24"},
		{ProtoAmneziaWG, "awg-quick", "amnezia/amneziawg/", "awg0", "server.key", "10.13.13.1/24"},
	} {
		theirs := "[Interface]\nPrivateKey = theirs\nAddress = 10.44.0.1/24\n"
		record := func(s *testServer) { s.stand(t, c.tool, "echo \"$*\" >> "+s.etc+"/calls\n") }
		s := newTestServer(t, "", "1.14.3")
		record(s)
		s.write(t, c.dir+c.name+".conf", theirs)
		s.write(t, c.dir+c.key, "theirs") // the key file of many a guide has the very name ours has
		for range 2 {
			out, err := s.run(t, c.proto)
			if err != nil || len(ExtractTagged(out)) != 1 {
				t.Fatalf("%s: %v\n%s", c.proto, err, out)
			}
		}
		if s.read(t, c.dir+c.name+".conf") != theirs || strings.Contains(s.read(t, "calls"), " "+c.name+"\n") {
			t.Errorf("%s: someone's %s was touched:\n%s", c.proto, c.name, s.read(t, "calls"))
		}
		if !strings.Contains(s.read(t, c.dir+"wr-"+c.name+".conf"), "Address = "+c.addr) || !strings.Contains(s.read(t, "calls"), "up wr-"+c.name+"\n") {
			t.Errorf("%s: no tunnel of our own beside it", c.proto)
		}
		// A tunnel some other tool brought up has no file here.
		s = newTestServer(t, "", "1.14.3")
		record(s)
		s.stand(t, "ip", "echo 'default via 192.0.2.1 dev ens3'\n")
		if _, err := s.run(t, c.proto); err != nil || s.read(t, c.dir+c.name+".conf") != "" || s.read(t, c.dir+"wr-"+c.name+".conf") == "" {
			t.Errorf("%s: a %s with no file of its own: %v", c.proto, c.name, err)
		}
		// Ours, pressed again, keeps its name and its keys.
		s = newTestServer(t, "", "1.14.3")
		record(s)
		one, _ := s.run(t, c.proto)
		s.stand(t, "ip", "echo 'default via 192.0.2.1 dev ens3'\n") // it is up now
		two, err := s.run(t, c.proto)
		if a, b := ExtractTagged(one), ExtractTagged(two); err != nil || len(a) != 1 || len(b) != 1 || a[0].Config != b[0].Config || s.read(t, c.dir+"wr-"+c.name+".conf") != "" {
			t.Errorf("%s again: %v\n%s\n%s", c.proto, err, one, two)
		}
	}
}

// The services open their own ports: a rule the installer made once was gone after a reboot of the server,
// and the TCP ones were never opened.
func TestServerServicesOpenTheirPorts(t *testing.T) {
	s := newTestServer(t, "", "1.14.3")
	var all []string
	for proto := range coreProtos {
		all = append(all, proto)
	}
	s.stand(t, "iptables", "echo \"$*\" >> "+s.etc+"/calls\n")
	if out, err := s.run(t, all...); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	unit := s.read(t, "systemd/system/sing-box.service")
	var got []string
	for _, l := range strings.Split(unit, "\n") {
		if !strings.HasPrefix(l, "ExecStartPre=") {
			continue
		}
		f := strings.Fields(l)
		p := slices.Index(f, "-p")
		want := "ExecStartPre=-/bin/sh -c '" + strings.TrimPrefix(f[2], "'") + " -w 5 -C INPUT -p " + f[p+1] + " --dport " + f[p+3] + " -j ACCEPT 2>/dev/null || " +
			strings.TrimPrefix(f[2], "'") + " -w 5 -I INPUT -p " + f[p+1] + " --dport " + f[p+3] + " -j ACCEPT 2>/dev/null'"
		if l != want {
			t.Errorf("line %q", l)
		}
		got = append(got, strings.TrimPrefix(f[2], "'")+" "+f[p+1]+" "+f[p+3])
	}
	var want []string
	for _, tool := range []string{"iptables", "ip6tables"} {
		for _, p := range []string{"tcp 443", "tcp 8443", "tcp 8444", "tcp 8388", "udp 8388", "udp 8445", "udp 8446", "tcp 8447", "tcp 8448"} {
			want = append(want, tool+" "+p)
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("opened\n%v\nwant\n%v", got, want)
	}
	if strings.Index(unit, "ExecStartPre=") < strings.Index(unit, "[Service]") || strings.Index(unit, "ExecStart=") < strings.LastIndex(unit, "ExecStartPre=") || strings.Count(unit, "\nExecStart=") != 1 {
		t.Errorf("unit:\n%s", unit)
	}
	if s.read(t, "calls") != "" {
		t.Errorf("rules made by the installer itself: %s", s.read(t, "calls"))
	}
	// telemt runs as a user of its own, so its line asks for full rights.
	if m := BuildScript([]string{ProtoMTProto}, ""); !strings.Contains(m, "$(wr_open -+ tcp "+mtprotoPort+")\n") {
		t.Error("the MTProto service does not open its port")
	}
}

func TestStopReason(t *testing.T) {
	for out, want := range map[string]string{
		"[wayhop-init] installing X...\napt says no\n":                     "",
		"[wayhop-init] installing X...\n[wayhop-init] no build for mips\n": "no build for mips",
		"[wayhop-init] done\n": "",
		"nothing":              "",
		"[wayhop-init] " + strings.Repeat("é", 600): strings.Repeat("é", 400),
	} {
		if got := StopReason(out); got != want {
			t.Errorf("%q: %q", out[:min(len(out), 60)], got)
		}
	}
}
