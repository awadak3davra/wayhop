package server

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// A firmware upgrade drops the sing-box package and keeps dnsmasq's forward to it: no name resolves in
// the house, and before this row no self-check said so.
func TestDNSForwardCheckNamesADeadForward(t *testing.T) {
	const wired = "dhcp.lan_dns=dnsmasq\ndhcp.lan_dns.server='127.0.0.1#5353'\ndhcp.lan_dns.noresolv='1'\n"
	const core = "udp  0  0 127.0.0.1:5353  0.0.0.0:*  812/sing-box\n"
	for _, tc := range []struct {
		name, platform, dhcp, netstat string
		probe                         error
		status                        string
	}{
		{"nothing listens", "openwrt", wired, "", errors.New("refused"), "fail"},
		{"another program holds the port", "openwrt", wired, "udp  0  0 127.0.0.1:5353  0.0.0.0:*  70/avahi-daemon\n", nil, "fail"},
		{"the core listens, its resolver silent", "openwrt", wired, core, errors.New("timeout"), "pass"},
		{"the native resolver listens", "openwrt", wired, "udp  0  0 127.0.0.1:5353  0.0.0.0:*  9/wayhop\n", errors.New("timeout"), "pass"},
		{"the resolv file still answers", "openwrt", "dhcp.lan_dns=dnsmasq\ndhcp.lan_dns.server='127.0.0.1#5353'\n", "", errors.New("refused"), "na"},
		{"another upstream still answers", "openwrt", strings.Replace(wired, "'127.0.0.1#5353'", "'127.0.0.1#5353' '192.0.2.53'", 1), "", errors.New("refused"), "na"},
		{"not forwarded", "openwrt", "dhcp.lan_dns=dnsmasq\n", "", errors.New("refused"), "na"},
		{"not OpenWrt", "keenetic", wired, "", errors.New("refused"), "na"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := bindTestServer(t, feedProfile(), "")
			s.cfgMu.Lock()
			s.cfg.Demo, s.cfg.Ports.DNS = false, 5353
			s.cfgMu.Unlock()
			s.dnsPlatformOf = func() string { return tc.platform }
			s.dnsRunnerOf = func(name string, args ...string) (string, error) {
				switch name + " " + strings.Join(args, " ") {
				case "uci show dhcp":
					return tc.dhcp, nil
				case "netstat -lnup":
					return tc.netstat, nil
				}
				return "", errors.New("unexpected command " + name)
			}
			row := s.dnsForwardCheckOf(context.Background(), func(context.Context, string) error { return tc.probe })
			if row.Status != tc.status {
				t.Fatalf("status %q, want %q (%+v)", row.Status, tc.status, row)
			}
			if tc.status == "fail" && (row.Fix == "" || !strings.Contains(row.Detail, "127.0.0.1:5353")) {
				t.Fatalf("a dead forward names neither the port nor the way out: %+v", row)
			}
		})
	}
}
