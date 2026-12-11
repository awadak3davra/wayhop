package server

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func kimiD7PostcheckRun(t *testing.T, sets, v4, v6 string) keeneticToolRun {
	t.Helper()
	return func(_ context.Context, _ string, name string, args ...string) (string, error) {
		switch name + " " + strings.Join(args, " ") {
		case "ipset list -n":
			return sets, nil
		case "iptables -w -t mangle -S":
			return v4, nil
		case "ip6tables -w -t mangle -S":
			return v6, nil
		default:
			return "", fmt.Errorf("unexpected fake call: %s %s", name, strings.Join(args, " "))
		}
	}
}

func TestKimiD7PostcheckAcceptsV6SourceSet(t *testing.T) {
	const name = "wr_rule_dev_s6"
	art := executionKernelIpsetArtifactV1{SetNames: []string{name}, Script: []byte("# source-only plane\n")}
	v6 := "-A WR_PREROUTING -m set --match-set " + name + " src -j MARK --set-xmark 0x20000/0xff0000\n"
	run := kimiD7PostcheckRun(t, name+"\n", "", v6)
	if err := keeneticPlanePostcheck(context.Background(), art, run); err != nil {
		t.Fatalf("a healthy IPv6 source-set plane failed postcheck: %v", err)
	}
}

func TestKimiD7PostcheckMatchesWholeSetName(t *testing.T) {
	const missing = "wr_list_a_4"
	const other = "wr_list_a_4x_4"
	art := executionKernelIpsetArtifactV1{SetNames: []string{missing, other}, Script: []byte("# two sets\n")}
	v4 := "-A WR_PREROUTING -m set --match-set " + other + " dst -j MARK --set-xmark 0x20000/0xff0000\n"
	run := kimiD7PostcheckRun(t, missing+"\n"+other+"\n", v4, "")
	if err := keeneticPlanePostcheck(context.Background(), art, run); err == nil {
		t.Fatal("postcheck passed although the owned set has no mangle rule")
	}
}
