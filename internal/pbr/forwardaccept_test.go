package pbr

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"wayhop/internal/model"
)

// iptablesShim is iptables over a text file, one "CHAIN SPEC" a line: enough of -S, -C, -A, -I and -D for
// the filter section. ip6tables is the same program under its own name and file.
const iptablesShim = `#!/bin/sh
f="$SHIM_DIR/$(basename "$0").rules"; touch "$f"
[ "$1" != -t ] || shift 2
op=$1 c=$2; shift 2
case $op in
-S) grep -q "^$c " "$f" || exit 1; sed -n "s/^$c /-A $c /p" "$f" ;;
-C) grep -Fxq -e "$c $*" "$f" ;;
-A) echo "$c $*" >> "$f" ;;
-I) { echo "$c $*"; cat "$f"; } > "$f.new" && mv "$f.new" "$f" ;;
-D) n=$(grep -Fxn -e "$c $*" "$f" | head -1 | cut -d: -f1); [ -n "$n" ] || exit 1; sed "${n}d" "$f" > "$f.new" && mv "$f.new" "$f" ;;
esac
`

// ndmFilter is what KeeneticOS leaves after it rebuilt its filter table: the home and guest segments and
// a VPN server's client are let out, the uplink is not.
const ndmFilter = `FORWARD -m state --state RELATED,ESTABLISHED -j ACCEPT
FORWARD -j _NDM_SL_FORWARD
FORWARD -i br0 -o br0 -j ACCEPT
_NDM_SL_FORWARD -o eth3 -m state --state NEW -j _NDM_SL_PROTECT
_NDM_SL_PROTECT -j _NDM_SL_PRIVATE
_NDM_SL_PROTECT -i br1 -m state --state NEW -j ACCEPT
_NDM_SL_PRIVATE -i br0 -m state --state NEW -j ACCEPT
_NDM_SL_PRIVATE -i vpn0 -m state --state NEW -j ACCEPT
_NDM_SL_PRIVATE -i vpn1 -m state --state NEW -j DROP
_NDM_SL_PRIVATE -i eth3 -m state --state NEW -j ACCEPT
_NDM_SL_PRIVATE -i vpn2 -s 192.0.2.0/24 -j ACCEPT
`

type filterShim struct {
	t   *testing.T
	sh  string
	dir string
}

func newFilterShim(t *testing.T) *filterShim {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh to run the program with")
	}
	s := &filterShim{t: t, sh: sh, dir: t.TempDir()}
	for _, n := range []string{"iptables", "ip6tables"} {
		if err := os.WriteFile(filepath.Join(s.dir, n), []byte(iptablesShim), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func (s *filterShim) rebuild() {
	for _, n := range []string{"iptables", "ip6tables"} {
		if err := os.WriteFile(filepath.Join(s.dir, n+".rules"), []byte(ndmFilter), 0o644); err != nil {
			s.t.Fatal(err)
		}
	}
}

func (s *filterShim) run(script string) {
	s.t.Helper()
	cmd := exec.Command(s.sh, "-c", script)
	cmd.Env = append(os.Environ(), "SHIM_DIR="+s.dir, "PATH="+s.dir+string(os.PathListSeparator)+os.Getenv("PATH"), "table=filter", "type=iptables")
	if out, err := cmd.CombinedOutput(); err != nil || len(out) != 0 {
		s.t.Fatalf("%v: %s\n%s", err, out, script)
	}
}

// forward is the tool's FORWARD chain without the firmware's own rules.
func (s *filterShim) forward(tool string) []string {
	b, err := os.ReadFile(filepath.Join(s.dir, tool+".rules"))
	if err != nil {
		s.t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if r, ok := strings.CutPrefix(l, "FORWARD "); ok && !strings.Contains(ndmFilter, l+"\n") {
			out = append(out, r)
		}
	}
	return out
}

// KeeneticOS drops what is forwarded to a device it does not know. Without these rules a list sent to a
// proxy or to WayHop's own AmneziaWG engine did not open at all on a real router.
func TestForwardIntoOwnDevices(t *testing.T) {
	s := newFilterShim(t)
	pl, _ := coreTunCompile(t, coreTunProfile([]model.RoutingList{
		listOf("a", "vless", "198.51.100.0/24"), listOf("b", "awg", "203.0.113.0/24", "2001:db8::/32")}))
	if len(pl.CoreTuns) == 0 {
		t.Fatal("no TUN of the core's in the plan")
	}
	io := IpsetOptions{WanIface: "eth3", MasqDevices: []string{"wr_a"}, DNSIntercept: true, DNSInterceptLAN: "br0", DNSRejectEncrypted: true}
	io.withDefaults()
	script := pl.RenderIptablesScript(io)
	if strings.Count(script, FastFilterSectionEnd) != 1 {
		t.Fatalf("a rebuild of ip6tables' filter table would not bring the IPv6 rule back:\n%s", script)
	}
	s.rebuild()
	s.run(script) // stops at the section's end, as the hook does
	devs := []string{"wr_a"}
	for _, c := range pl.CoreTuns {
		devs = append(devs, c.Iface)
	}
	slices.Sort(devs)
	var want []string
	for _, in := range []string{"br+", "vpn0"} {
		for _, d := range devs {
			want = append(want, "-i "+in+" -o "+d+" -j ACCEPT")
		}
	}
	got := s.forward("iptables")
	refusals := 1 + len(WellKnownDoHEndpoints)
	if len(got) != refusals+len(want) || !slices.Equal(got[refusals:], want) {
		t.Fatalf("FORWARD:\n%s\nwant the refusals of encrypted DNS, then:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if v6 := s.forward("ip6tables"); !slices.Equal(v6, []string{"-i br+ -o wr_a -j ACCEPT", "-i vpn0 -o wr_a -j ACCEPT"}) {
		t.Fatalf("ip6tables FORWARD: %q", v6)
	}
	s.run(script)
	if again := s.forward("iptables"); !slices.Equal(again, got) {
		t.Fatalf("a second run changed the chain:\n%s", strings.Join(again, "\n"))
	}
	// A plane without the refusals is replaced by one with them: they still go ahead of the accepts.
	s.rebuild()
	plain := io
	plain.DNSIntercept = false
	s.run(pl.RenderIptablesScript(plain))
	s.run(script)
	if got := s.forward("iptables"); !strings.HasSuffix(got[0], "tcp-reset") || !slices.Equal(got[refusals:], want) {
		t.Fatalf("a refusal is behind an accept:\n%s", strings.Join(got, "\n"))
	}
	// An Apply over a running plane puts the new program in first and then retires the old one: what both
	// have stays, a device only the old one had goes. Retired whole, every Apply after the first failed.
	retire := func(next string) string {
		var out []string
		for _, l := range strings.Split(RetireProgram(pl.RenderTeardownScript(Options{}, io), next, nil), "\n") {
			if strings.Contains(l, " FORWARD ") && strings.Contains(l, " ACCEPT") {
				out = append(out, l)
			}
		}
		return strings.Join(out, "\n")
	}
	if r := retire(script); r != "" {
		t.Fatalf("the retirement undoes the plane just installed:\n%s", r)
	}
	less := *pl
	less.CoreTuns = nil
	s.run(retire(less.RenderIptablesScript(io)))
	if got := s.forward("iptables"); len(got) != refusals+2 || got[refusals] != "-i br+ -o wr_a -j ACCEPT" || got[refusals+1] != "-i vpn0 -o wr_a -j ACCEPT" {
		t.Fatalf("after a plane without the core's TUNs:\n%s", strings.Join(got, "\n"))
	}
	s.run(script)
	var down strings.Builder
	pl.renderForwardAcceptTeardown(&down, io)
	if !strings.Contains(pl.RenderTeardownScript(Options{}, io), down.String()) {
		t.Fatal("the teardown leaves the rules")
	}
	f, err := os.OpenFile(filepath.Join(s.dir, "iptables.rules"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("FORWARD -i br0 -o wg9 -j ACCEPT\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	s.run(down.String())
	if got := s.forward("iptables"); len(got) != refusals+1 || got[refusals] != "-i br0 -o wg9 -j ACCEPT" {
		t.Fatalf("after the teardown:\n%s", strings.Join(got, "\n"))
	}
	if v6 := s.forward("ip6tables"); len(v6) != 0 {
		t.Fatalf("after the teardown, ip6tables: %q", v6)
	}
}

func TestForwardAcceptsScope(t *testing.T) {
	pl, _ := coreTunCompile(t, coreTunProfile([]model.RoutingList{listOf("a", "vless", "198.51.100.0/24")}))
	tun := pl.CoreTuns[0].Iface
	for name, c := range map[string]struct {
		io   IpsetOptions
		want string
	}{
		"an uplink on a bridge is not let in":       {IpsetOptions{WanIface: "br2", DNSInterceptLAN: "br0"}, "-i br0 -o " + tun + " -j ACCEPT"},
		"the only bridge known is the uplink":       {IpsetOptions{WanIface: "br0", DNSInterceptLAN: "br0"}, ""},
		"IPv4 only: the core's TUN carries no v6":   {IpsetOptions{WanIface: "ppp0", DNSInterceptLAN: "br0"}, "-i br+ -o " + tun + " -j ACCEPT"},
		"an engine tunnel with no IPv6 in the plan": {IpsetOptions{WanIface: "ppp0", MasqDevices: []string{tun}}, "-i br+ -o " + tun + " -j ACCEPT"},
	} {
		var got []string
		for _, a := range pl.forwardAccepts(c.io) {
			if a.dev == tun {
				got = append(got, map[bool]string{true: "v6 "}[a.v6]+a.rule().spec)
			}
		}
		if strings.Join(got, "|") != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	// A plane of the firmware's own tunnels needs none: its program is what it was.
	own, _ := coreTunCompile(t, coreTunProfile([]model.RoutingList{listOf("b", "awg", "203.0.113.0/24")}))
	own.CoreTuns = nil
	if s := own.RenderIptablesScript(IpsetOptions{WanIface: "eth3"}); strings.Contains(s, " FORWARD -i ") || strings.Contains(s, FilterSectionEnd) {
		t.Errorf("a filter section with nothing to say:\n%s", s)
	}
}
