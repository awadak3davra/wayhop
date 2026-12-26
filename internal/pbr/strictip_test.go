package pbr

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// strictIP is `ip rule` and `ip route` over a state file, with the kernel's own answers: a delete that
// names no destination, interface or mark takes any rule at that priority, a zero mark counts as
// unnamed from 4.18 on, an IPv4 route delete compares the type and an IPv6 one does not, and what
// matches nothing is an error. A shim that lets every command succeed hides exactly those cases.
type strictIP struct {
	OldKernel bool // before 4.18: a zero mark is compared
	Rules     []strictRule
	Routes    []strictRoute
}

type strictRule struct {
	V6              bool
	Pref            int
	To, Iif, Action string
	Mark, Mask      uint32
	Suppress        bool
}

type strictRoute struct {
	V6                    bool
	Table, Dst, Type, Dev string
	Metric                int
}

const strictIPState = "WAYHOP_TEST_STRICT_IP"

// The shim is this test binary again: it answers before the testing package starts.
func init() {
	file := os.Getenv(strictIPState)
	if file == "" {
		return
	}
	var st strictIP
	raw, err := os.ReadFile(file)
	if err == nil {
		err = json.Unmarshal(raw, &st)
	}
	if err == nil {
		err = st.run(os.Args[1:])
	}
	if err == nil {
		raw, _ = json.Marshal(st)
		err = os.WriteFile(file, raw, 0o600)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	os.Exit(0)
}

func (st *strictIP) run(args []string) error {
	v6 := false
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		v6 = v6 || args[0] == "-6"
		args = args[1:]
	}
	if len(args) < 2 {
		return fmt.Errorf("strict ip: %q is not modelled", args)
	}
	switch args[0] {
	case "rule":
		return st.rule(v6, args[1], args[2:])
	case "route":
		return st.route(v6, args[1], args[2:])
	}
	return fmt.Errorf("strict ip: %q is not modelled", args)
}

func (st *strictIP) rule(v6 bool, verb string, args []string) error {
	if verb == "show" {
		for _, r := range st.Rules {
			if r.V6 == v6 {
				fmt.Println(r)
			}
		}
		return nil
	}
	want := strictRule{V6: v6}
	marked := false
	for len(args) > 0 {
		if args[0] == "blackhole" || args[0] == "unreachable" {
			want.Action, args = args[0], args[1:]
			continue
		}
		if len(args) < 2 {
			return fmt.Errorf("strict ip: %q has no value", args[0])
		}
		value := args[1]
		switch args[0] {
		case "to":
			want.To = value
		case "iif":
			want.Iif = value
		case "priority", "pref":
			want.Pref, _ = strconv.Atoi(value)
		case "table", "lookup":
			want.Action = "lookup " + value
		case "type":
			want.Action = value
		case "suppress_prefixlength":
			want.Suppress = true
		case "fwmark":
			mark, mask, _ := strings.Cut(value, "/")
			m, err := strconv.ParseUint(mark, 0, 32)
			k, err2 := strconv.ParseUint(mask, 0, 32)
			if err != nil || err2 != nil {
				return fmt.Errorf("strict ip: fwmark %q", value)
			}
			want.Mark, want.Mask, marked = uint32(m), uint32(k), true
		default:
			return fmt.Errorf("strict ip: rule selector %q is not modelled", args[0])
		}
		args = args[2:]
	}
	if want.Pref == 0 || want.Action == "" {
		return fmt.Errorf("strict ip: a rule without a priority or an action")
	}
	for i, r := range st.Rules {
		if verb == "add" {
			if want.To == "" {
				r.To = "" // rule_exists compares an address only when the new rule names one
			}
			if r == want {
				return fmt.Errorf("RTNETLINK answers: File exists")
			}
			continue
		}
		markFits := (want.Mark == 0 || r.Mark == want.Mark) && (want.Mask == 0 || r.Mask == want.Mask)
		if st.OldKernel && marked {
			markFits = r.Mark == want.Mark && r.Mask == want.Mask
		}
		if r.V6 == v6 && r.Pref == want.Pref && r.Action == want.Action && markFits &&
			(want.To == "" || r.To == want.To) && (want.Iif == "" || r.Iif == want.Iif) && (!want.Suppress || r.Suppress) {
			st.Rules = slices.Delete(st.Rules, i, i+1)
			return nil
		}
	}
	if verb == "add" {
		st.Rules = append(st.Rules, want)
		return nil
	}
	return fmt.Errorf("RTNETLINK answers: No such file or directory")
}

// String is the rule as iproute2 prints it, as far as WayHop reads it.
func (r strictRule) String() string {
	s := fmt.Sprintf("%d:\tfrom all", r.Pref)
	if r.To != "" {
		s += " to " + strings.TrimSuffix(strings.TrimSuffix(r.To, "/32"), "/128")
	}
	if r.Mark != 0 {
		s += fmt.Sprintf(" fwmark %#x/%#x", r.Mark, r.Mask)
	} else if r.Mask != 0 {
		s += fmt.Sprintf(" fwmark 0/%#x", r.Mask)
	}
	if r.Iif != "" {
		s += " iif " + r.Iif
	}
	s += " " + r.Action
	if r.Suppress {
		s += " suppress_prefixlength 0"
	}
	return s
}

func (st *strictIP) route(v6 bool, verb string, args []string) error {
	want := strictRoute{V6: v6, Table: "main"}
	for len(args) > 0 {
		switch args[0] {
		case "blackhole", "throw", "unreachable":
			want.Type, args = args[0], args[1:]
			continue
		case "dev", "table", "metric":
			if len(args) < 2 {
				return fmt.Errorf("strict ip: %q has no value", args[0])
			}
			switch args[0] {
			case "dev":
				want.Dev = args[1]
			case "table":
				want.Table = args[1]
			case "metric":
				want.Metric, _ = strconv.Atoi(args[1])
			}
			args = args[2:]
			continue
		}
		if want.Dst != "" {
			return fmt.Errorf("strict ip: route argument %q is not modelled", args[0])
		}
		want.Dst, args = args[0], args[1:]
	}
	if verb == "add" || verb == "replace" {
		if v6 && want.Metric == 0 {
			want.Metric = 1024
		}
	}
	inTable := func(r strictRoute) bool { return r.V6 == v6 && r.Table == want.Table }
	switch verb {
	case "show":
		for _, r := range st.Routes {
			if inTable(r) || r.V6 == v6 && want.Table == "all" {
				fmt.Println(r)
			}
		}
		return nil
	case "flush":
		st.Routes = slices.DeleteFunc(st.Routes, inTable)
		return nil
	case "add", "replace":
		for i, r := range st.Routes {
			if inTable(r) && r.Dst == want.Dst && r.Metric == want.Metric {
				if verb == "add" {
					return fmt.Errorf("RTNETLINK answers: File exists")
				}
				st.Routes[i] = want
				return nil
			}
		}
		st.Routes = append(st.Routes, want)
		return nil
	case "del":
		for i, r := range st.Routes {
			if inTable(r) && r.Dst == want.Dst && (want.Metric == 0 || r.Metric == want.Metric) &&
				(want.Dev == "" || r.Dev == want.Dev) && (v6 || want.Type == "" || r.Type == want.Type) {
				st.Routes = slices.Delete(st.Routes, i, i+1)
				return nil
			}
		}
		return fmt.Errorf("RTNETLINK answers: No such process")
	}
	return fmt.Errorf("strict ip: route %s is not modelled", verb)
}

func (r strictRoute) String() string {
	s := strings.TrimSpace(r.Type + " " + r.Dst)
	if r.Dev != "" {
		s += " dev " + r.Dev
	}
	return fmt.Sprintf("%s table %s metric %d", s, r.Table, r.Metric)
}

// dump is what the kernel holds, in no order: rules at one priority and routes have none that counts.
func (st strictIP) dump() string {
	var out []string
	for _, r := range st.Rules {
		out = append(out, fmt.Sprintf("v6=%v rule %s", r.V6, r))
	}
	for _, r := range st.Routes {
		out = append(out, fmt.Sprintf("v6=%v route %s", r.V6, r))
	}
	slices.Sort(out)
	return strings.Join(out, "\n")
}

// A KeeneticOS plane replaced by another leaves what the other alone installs, one run twice leaves
// what it left the first time, and its teardown leaves nothing: against an `ip` that refuses and
// matches as the kernel does, before and after 4.18.
func TestKeeneticPlanesReplaceEachOtherOnAStrictKernel(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil || runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	shims := map[string]string{"ip": "#!" + sh + "\nexec '" + self + "' \"$@\"\n"}
	// The firewall side is not modelled: a check or a delete finds nothing, the rest succeeds.
	for _, name := range []string{"iptables", "ip6tables", "iptables-restore", "ip6tables-restore", "ipset"} {
		shims[name] = "#!" + sh + "\ncase \" $* \" in *' -C '*|*' -D '*) exit 1;; esac\nexit 0\n"
	}
	for name, body := range shims {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	state := filepath.Join(dir, "state.json")
	run := func(st strictIP, script string) strictIP {
		t.Helper()
		raw, _ := json.Marshal(st)
		if err := os.WriteFile(state, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(sh, "-s")
		cmd.Stdin = strings.NewReader(script)
		// A race build sleeps a second whenever it exits, and each `ip` here is one run of this binary.
		cmd.Env = append(os.Environ(), "GORACE=atexit_sleep_ms=0", strictIPState+"="+state, "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
		if out, _ := cmd.CombinedOutput(); strings.Contains(string(out), "strict ip:") {
			t.Fatalf("the shim does not know a command: %s", out)
		}
		raw, err := os.ReadFile(state)
		if err != nil {
			t.Fatal(err)
		}
		var after strictIP
		if err := json.Unmarshal(raw, &after); err != nil {
			t.Fatal(err)
		}
		return after
	}
	plans, io := orderPlans(t), orderOptions()
	for _, old := range []bool{true, false} {
		alone := map[string]strictIP{}
		for name, pl := range plans {
			script := pl.RenderKeeneticScript(Options{}, io)
			alone[name] = run(strictIP{OldKernel: old}, script)
			if len(alone[name].Rules) == 0 || len(alone[name].Routes) == 0 {
				t.Fatalf("%s: the plane installed %+v", name, alone[name])
			}
			if got, want := run(alone[name], script).dump(), alone[name].dump(); got != want {
				t.Errorf("old kernel %v, %s run twice:\n%s\nwant\n%s", old, name, got, want)
			}
			if left := run(alone[name], pl.RenderTeardownScript(Options{}, io)).dump(); left != "" {
				t.Errorf("old kernel %v, %s: the teardown left\n%s", old, name, left)
			}
		}
		for from, a := range plans {
			for to, b := range plans {
				if from == to {
					continue
				}
				script := b.RenderKeeneticScript(Options{}, io)
				// The Apply's order (server/applyexec.go kernelStep).
				st := run(alone[from], strings.Join(ReflushTables(a.RenderKeeneticScript(Options{}, io), script), "\n")+"\n")
				st = run(st, script)
				st = run(st, RetireProgram(a.RenderTeardownScript(Options{}, io), script, b.IpsetNames(io)))
				if got, want := st.dump(), alone[to].dump(); got != want {
					t.Errorf("old kernel %v, %s replaced by %s:\n%s\nwant\n%s", old, from, to, got, want)
				}
			}
		}
	}
}
