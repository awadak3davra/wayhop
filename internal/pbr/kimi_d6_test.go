package pbr

import (
	"strings"
	"testing"
)

func TestBugD6_ResizeWhitespaceCorruptsCommands(t *testing.T) {
	live := map[string]IpsetShape{
		"set": {typ: "hash:ip", family: "inet", maxelem: "1024"},
	}
	stream := "create  set hash:ip family inet maxelem 2048 -exist\n" +
		"add\tset\t192.0.2.1 -exist\n"
	out, temps := IpsetResizeRestore(stream, live)
	if len(temps) != 1 {
		t.Fatalf("temporary names = %v, want one", temps)
	}
	if !strings.Contains(out, "create wh_rsz_0 hash:ip family inet maxelem 2048 -exist\n") {
		t.Errorf("create with extra spaces was corrupted:\n%s", out)
	}
	if !strings.Contains(out, "add wh_rsz_0 192.0.2.1 -exist\n") { // a rewritten line is space-separated
		t.Errorf("add with a tab separator was corrupted:\n%s", out)
	}
}

func TestD6ResizeHeaderVariantsAndPrefixNames(t *testing.T) {
	headers := `Name: wr_set_4
Type: hash:ip
Header: family inet hashsize 1024 maxelem 65536 timeout 0 bucketsize 12 initval 0x1234 counters comment

Name: wr_set_4_extra
Type: hash:net
Header: family inet6 maxelem 2048
`
	live := ParseIpsetHeaders(headers)
	stream := "create wr_set_4 hash:ip family inet timeout 0 counters comment -exist\n" +
		"add wr_set_4 192.0.2.1 -exist\n" +
		"create wr_set_4_extra hash:net family inet6 maxelem 1024 -exist\n" +
		"add wr_set_4_extra 2001:db8::1 -exist\n"
	out, temps := IpsetResizeRestore(stream, live)
	if len(temps) != 1 || temps[0] != "wh_rsz_0" {
		t.Fatalf("temporary names = %v, want only the second set resized", temps)
	}
	for _, unchanged := range []string{
		"create wr_set_4 hash:ip family inet timeout 0 counters comment -exist\n",
		"add wr_set_4 192.0.2.1 -exist\n",
	} {
		if !strings.Contains(out, unchanged) {
			t.Errorf("matching set or prefix-named member changed:\n%s", out)
		}
	}
	if !strings.Contains(out, "create wh_rsz_0 hash:net family inet6 maxelem 1024 -exist\n") {
		t.Errorf("inet6 set was not resized correctly:\n%s", out)
	}
}
