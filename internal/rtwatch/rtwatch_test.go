package rtwatch

import (
	"context"
	"encoding/binary"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

func message(kind uint16, body int) []byte {
	b := make([]byte, (nlmsgHdrLen+body+3)&^3)
	binary.NativeEndian.PutUint32(b, uint32(nlmsgHdrLen+body))
	binary.NativeEndian.PutUint16(b[4:], kind)
	return b
}

func TestRemovesRule(t *testing.T) {
	const newRule = 32
	join := func(parts ...[]byte) (b []byte) {
		for _, p := range parts {
			b = append(b, p...)
		}
		return b
	}
	long := message(rtmDelRule, 12)
	binary.NativeEndian.PutUint32(long, 4096)
	short := message(newRule, 12)
	binary.NativeEndian.PutUint32(short, 3)
	for _, c := range []struct {
		name string
		b    []byte
		want bool
	}{
		{"nothing", nil, false},
		{"a rule added", message(newRule, 12), false},
		{"a rule taken away", message(rtmDelRule, 12), true},
		{"the second of two, after an odd length", join(message(newRule, 13), message(rtmDelRule, 12)), true},
		{"a length past the end", long, false},
		{"a length below the header's", join(short, message(rtmDelRule, 12)), false},
		{"a cut header", message(rtmDelRule, 0)[:10], false},
		{"no padding after the last", message(newRule, 13)[:nlmsgHdrLen+13], false},
	} {
		if got := removesRule(c.b); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// The real kernel, in a network namespace of the test's own where the host lets a user make one.
func TestHearsTheKernel(t *testing.T) {
	if runtime.GOOS != "linux" {
		return
	}
	if os.Getenv("WR_RTWATCH_CHILD") == "" {
		cmd := exec.Command("unshare", "-rn", os.Args[0], "-test.run=^TestHearsTheKernel$", "-test.v")
		cmd.Env = append(os.Environ(), "WR_RTWATCH_CHILD=1")
		if exec.Command("unshare", "-rn", "ip", "rule", "show").Run() != nil {
			t.Log("this host does not let a user make a network namespace: only the messages are tested")
			return
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	links := LinksTurned(ctx, func(name string) bool { return name != "other" })
	removed := RulesRemoved(ctx)
	if removed == nil {
		t.Fatal("no socket")
	}
	heard := func(wait time.Duration) bool {
		select {
		case <-removed:
			return true
		case <-time.After(wait):
			return false
		}
	}
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	ip("rule", "add", "fwmark", "7", "lookup", "main", "pref", "100")
	if heard(300 * time.Millisecond) {
		t.Fatal("a rule added was taken for one removed")
	}
	ip("rule", "add", "fwmark", "8", "lookup", "main", "pref", "101")
	ip("rule", "del", "pref", "100")
	ip("rule", "del", "pref", "101")
	if !heard(5 * time.Second) {
		t.Fatal("a removed rule was not heard of")
	}
	ip("-6", "rule", "add", "fwmark", "7", "lookup", "main", "pref", "100")
	for heard(300 * time.Millisecond) {
	}
	ip("-6", "rule", "del", "pref", "100")
	if !heard(5 * time.Second) {
		t.Fatal("a removed IPv6 rule was not heard of")
	}

	if links == nil {
		t.Fatal("no socket for the devices")
	}
	turned := func() string {
		select {
		case name := <-links:
			return name
		case <-time.After(500 * time.Millisecond):
			return ""
		}
	}
	for _, c := range []struct {
		want string
		args []string
	}{
		{"tun7", []string{"link", "add", "tun7", "type", "dummy"}},
		{"tun7", []string{"link", "set", "tun7", "up"}},
		{"", []string{"link", "set", "tun7", "mtu", "1400"}},
		{"tun7", []string{"link", "set", "tun7", "down"}},
		{"tun7", []string{"link", "del", "tun7"}},
		{"", []string{"link", "add", "other", "up", "type", "dummy"}},
	} {
		ip(c.args...)
		if got := turned(); got != c.want {
			t.Errorf("ip %v: heard of %q, want %q", c.args, got, c.want)
		}
		for turned() != "" {
		}
	}
}

func link(kind uint16, changed uint32, attrs ...[]byte) []byte {
	b := message(kind, ifinfomsgLen)
	binary.NativeEndian.PutUint32(b[nlmsgHdrLen+12:], changed)
	for _, a := range attrs {
		b = append(b, a...)
	}
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	return b
}

func attr(kind uint16, value string) []byte {
	b := make([]byte, (4+len(value)+3)&^3)
	binary.NativeEndian.PutUint16(b, uint16(4+len(value)))
	binary.NativeEndian.PutUint16(b[2:], kind)
	copy(b[4:], value)
	return b
}

func TestTurnedLinks(t *testing.T) {
	name, address := attr(iflaIfname, "wg0\x00"), attr(1, "abcdef")
	bad := append([]byte(nil), address...)
	binary.NativeEndian.PutUint16(bad, 2)
	for _, c := range []struct {
		what string
		b    []byte
		want string
	}{
		{"nothing", nil, ""},
		{"up or down", link(rtmNewLink, iffUp, address, name), "wg0"},
		{"announced for something else", link(rtmNewLink, 0, name), ""},
		{"another flag", link(rtmNewLink, 1<<8, name), ""},
		{"gone", link(rtmDelLink, 0, name), "wg0"},
		{"two of them", append(link(rtmDelLink, 0, name), link(rtmNewLink, iffUp, attr(iflaIfname, "wg11\x00"))...), "wg0 wg11"},
		{"no name", link(rtmNewLink, iffUp, address), ""},
		{"an attribute too short", link(rtmNewLink, iffUp, bad, name), ""},
		{"a cut message", message(rtmNewLink, 8), ""},
		{"a rule", message(rtmDelRule, 32), ""},
	} {
		var got []string
		turnedLinks(c.b, func(n string) { got = append(got, n) })
		if strings.Join(got, " ") != c.want {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
	}
}
