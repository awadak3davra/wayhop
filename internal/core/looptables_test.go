package core

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestLeakedLoopRuleTables(t *testing.T) {
	rules := "0:\tfrom all lookup local\n" +
		"1:\tfrom all lookup 2013422062\n" +
		"1:\tfrom all lookup 487217349\n" +
		"1:\tfrom all lookup main\n" + // named: not ours
		"1:\tfrom all lookup 160\n" + // low: somebody's configuration
		"1:\tfrom 192.168.33.0/24 lookup 2013422063\n" +
		"1:\tfrom all fwmark 0x1 lookup 2013422064\n" +
		"30:\tfrom all lookup 2013422065\n" +
		"32766:\tfrom all lookup main\n"
	if got := leakedLoopRuleTables(rules); !slices.Equal(got, []string{"2013422062", "487217349"}) {
		t.Fatalf("got %v", got)
	}
}

func TestOnlyLoopbackLocals(t *testing.T) {
	if !onlyLoopbackLocals("local 127.0.0.1 dev br-lan scope host \nlocal 127.0.0.1 dev wan scope host \n") || !onlyLoopbackLocals("") {
		t.Fatal("a loopback-only or empty table must qualify")
	}
	for _, bad := range []string{
		"default dev awg2 scope link\n",
		"local 127.0.0.1 dev br-lan scope host \n10.0.0.0/8 dev br-lan\n",
		"local 10.0.0.1 dev br-lan scope host\n",
	} {
		if onlyLoopbackLocals(bad) {
			t.Fatalf("%q must not qualify", bad)
		}
	}
}

// Only a rule whose table holds nothing but the loopback routes is removed; a table with a real route
// and a table that cannot be read are left alone.
func TestSweepLoopTables(t *testing.T) {
	tables := map[string]string{
		"2000000001": "local 127.0.0.1 dev br-lan scope host \n",
		"2000000002": "default dev awg2 scope link\n",
	}
	var cmds []string
	old := loopSweepRun
	defer func() { loopSweepRun = old }()
	loopSweepRun = func(_ context.Context, args ...string) (string, error) {
		c := strings.Join(args, " ")
		switch {
		case c == "-4 rule show":
			return "1:\tfrom all lookup 2000000001\n1:\tfrom all lookup 2000000002\n1:\tfrom all lookup 2000000003\n", nil
		case strings.HasPrefix(c, "-4 route show table "):
			r, ok := tables[args[len(args)-1]]
			if !ok {
				return "", errors.New("unreadable")
			}
			return r, nil
		}
		cmds = append(cmds, c)
		return "", nil
	}
	if n := sweepLoopTables(context.Background()); n != 1 {
		t.Fatalf("removed %d, want 1 (%v)", n, cmds)
	}
	want := []string{"-4 rule del priority 1 from all lookup 2000000001", "-4 route flush table 2000000001"}
	if !slices.Equal(cmds, want) {
		t.Fatalf("cmds %v want %v", cmds, want)
	}
}
