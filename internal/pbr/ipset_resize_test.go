package pbr

import (
	"strings"
	"testing"
)

const resizeHeaders = `Name: wr_list_cidr_antifilter_4
Type: hash:net
Revision: 7
Header: family inet hashsize 8192 maxelem 32768 bucketsize 12 initval 0x1f2e3d4c
Size in memory: 512000
References: 2
Number of entries: 12532

Name: wr_list_rl_dns_4
Type: hash:net
Revision: 7
Header: family inet hashsize 1024 maxelem 65536 timeout 3600
References: 1
Number of entries: 40

Name: wr_list_same_4
Type: hash:net
Revision: 7
Header: family inet hashsize 4096 maxelem 1024
References: 1
Number of entries: 3

Name: wr_list_v6_6
Type: hash:net
Revision: 7
Header: family inet6 hashsize 1024 maxelem 2048
References: 1
Number of entries: 3
`

func TestIpsetResizeRestore(t *testing.T) {
	stream := "# wayhop drain 3\n" +
		"create wr_list_cidr_antifilter_4 hash:net family inet hashsize 2048 maxelem 16384 -exist\n" +
		"add wr_list_cidr_antifilter_4 192.0.2.0/24 -exist\n" +
		"add wr_list_cidr_antifilter_4 198.51.100.0/24 -exist\n" +
		"create wr_list_rl_dns_4 hash:net family inet hashsize 1024 maxelem 65536 timeout 3600 -exist\n" +
		"create wr_list_same_4 hash:net family inet hashsize 128 maxelem 1024 -exist\n" +
		"add wr_list_same_4 203.0.113.0/24 -exist\n" +
		"create wr_list_v6_6 hash:ip family inet6 hashsize 128 maxelem 1024 -exist\n" +
		"create wr_list_new_4 hash:net family inet hashsize 128 maxelem 1024 -exist\n"
	out, temps := IpsetResizeRestore(stream, ParseIpsetHeaders(resizeHeaders))
	if len(temps) != 1 || temps[0] != "wh_rsz_0" {
		t.Fatalf("temps = %v, want only the resized antifilter set", temps)
	}
	for _, want := range []string{
		"# wayhop drain 3\n",
		"create wh_rsz_0 hash:net family inet hashsize 2048 maxelem 16384 -exist\n",
		"add wh_rsz_0 192.0.2.0/24 -exist\n",
		"add wh_rsz_0 198.51.100.0/24 -exist\n",
		"create wr_list_same_4 hash:net family inet hashsize 128 maxelem 1024 -exist\n",
		"add wr_list_same_4 203.0.113.0/24 -exist\n",
		"create wr_list_v6_6 hash:ip family inet6",
		"create wr_list_new_4 ",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "add wr_list_cidr_antifilter_4") || strings.Contains(out, "create wr_list_cidr_antifilter_4") {
		t.Errorf("the resized set is still written in place:\n%s", out)
	}
	if !strings.HasSuffix(out, "swap wr_list_cidr_antifilter_4 wh_rsz_0\ndestroy wh_rsz_0\n") {
		t.Errorf("stream does not end with the swap:\n%s", out)
	}
}

func TestIpsetResizeRestoreTimeoutChange(t *testing.T) {
	stream := "create wr_list_rl_dns_4 hash:net family inet hashsize 1024 maxelem 65536 timeout 600 -exist\n"
	out, temps := IpsetResizeRestore(stream, ParseIpsetHeaders(resizeHeaders))
	if len(temps) != 1 || !strings.Contains(out, "swap wr_list_rl_dns_4 wh_rsz_0") {
		t.Fatalf("a timeout change must be swapped: %v\n%s", temps, out)
	}
}

func TestIpsetResizeRestoreNothingToDo(t *testing.T) {
	stream := "create wr_list_same_4 hash:net family inet hashsize 128 maxelem 1024 -exist\nadd wr_list_same_4 203.0.113.0/24 -exist\n"
	for _, live := range []map[string]IpsetShape{nil, ParseIpsetHeaders(""), ParseIpsetHeaders(resizeHeaders)} {
		out, temps := IpsetResizeRestore(stream, live)
		if out != stream || len(temps) != 0 {
			t.Errorf("stream changed with nothing to resize: %v\n%s", temps, out)
		}
	}
}
