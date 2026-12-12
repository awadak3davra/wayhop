package nativedns

import (
	"errors"
	"reflect"
	"testing"
)

func TestForwarderUpstreams(t *testing.T) {
	run := func(name string, args ...string) (string, error) {
		switch {
		case name == "uci":
			return "dhcp.@dnsmasq[0]=dnsmasq\ndhcp.@dnsmasq[0].server='/lan/192.168.1.2' '127.0.0.1#5053'\n", nil
		case name == "cat" && args[0] == openwrtResolvFile:
			return "# Interface wan\nnameserver 203.0.113.53\n", nil
		}
		return "", errors.New("no such command")
	}
	if got, want := ForwarderUpstreams(run), []string{"127.0.0.1#5053", "203.0.113.53"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("upstreams = %v, want %v", got, want)
	}
	none := func(string, ...string) (string, error) { return "", errors.New("no") }
	if got := ForwarderUpstreams(none); got != nil {
		t.Fatalf("unreadable configuration: %v", got)
	}
}
