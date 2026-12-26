package pbr

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// ruleKernelShim is an `ip` that keeps rules in $RULES the way a kernel from 4.18 on does: a delete with a
// zero mark takes any mark under the same mask, a second identical add is refused. It lists them as
// iproute2 and BusyBox print them (a zero mark is a bare 0) and logs every change.
const ruleKernelShim = `#!/bin/sh
fam=4; [ "$1" = -6 ] && { fam=6; shift; }
[ "$1" = rule ] || exit 0
f=$RULES$fam; touch "$f"; op=$2; shift 2
if [ "$op" = show ]; then sort -s -n -t: -k1,1 "$f"; exit 0; fi
while [ $# -gt 1 ]; do case $1 in iif) i=$2;; fwmark) m=${2%/*}; k=${2#*/};; table) t=$2;; priority) p=$2;; esac; shift 2; done
echo "$op $fam $p $m" >> "$RULES.log"
hex() { [ $(($1)) = 0 ] && echo 0 || printf '0x%x' $(($1)); }
k=$(hex $k); z=$(hex $m)
line=$(printf '%s:\tfrom all fwmark %s/%s iif %s lookup %s' "$p" "$z" "$k" "$i" "$t")
n=$(grep -nxF "$line" "$f" | head -1 | cut -d: -f1)
if [ "$op" = add ]; then [ -z "$n" ] || exit 2; echo "$line" >> "$f"; exit 0; fi
[ "$z" != 0 ] || n=$(grep -n "^$p:.from all fwmark [0-9a-fx]*/$k iif $i lookup $t\$" "$f" | head -1 | cut -d: -f1)
[ -n "$n" ] || exit 2
sed "${n}d" "$f" > "$f.new" && mv "$f.new" "$f"
`

// The hook runs after every firewall rebuild. A second run changes no rule, and one that finds the
// unmarked backstop rule gone puts it back without losing the marked one beside it.
func TestBackstopRulesSurviveARerun(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh to run the program with")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte(ruleKernelShim), 0o755); err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(dir, "rules")
	pl := compileGuard(t, guardProfile())
	opt := Options{}
	opt.withDefaults()
	io := IpsetOptions{LANIfaces: []string{"br0", "br1"}}
	io.withDefaults()
	specs := pl.backstopRuleSpecs(opt, io.LANIfaces)
	bs := pl.KillSwitchBackstop(io)
	if len(specs) != 4 || !bs.Active() {
		t.Fatalf("no backstop to test: %q", specs)
	}
	run := func() (rules, log []string) {
		_ = os.Remove(store + ".log")
		var b strings.Builder
		writeRuleDump(&b, len(bs.families()) > 1)
		pl.writeBackstopRules(&b, opt, io, bs, specs)
		cmd := exec.Command(sh, "-c", b.String())
		cmd.Env = append(os.Environ(), "RULES="+store, "PATH="+dir+":"+os.Getenv("PATH"))
		if out, err := cmd.CombinedOutput(); err != nil || len(out) != 0 {
			t.Fatalf("%v: %s\n%s", err, out, b.String())
		}
		raw, _ := os.ReadFile(store + "4")
		logged, _ := os.ReadFile(store + ".log")
		rules = strings.Split(strings.TrimSpace(string(raw)), "\n")
		slices.Sort(rules)
		return rules, strings.Fields(string(logged))
	}
	first, _ := run()
	if len(first) != 4 {
		t.Fatalf("the first run left %q", first)
	}
	second, log := run()
	if !slices.Equal(first, second) || len(log) != 0 {
		t.Fatalf("a second run is to change nothing: %q\nran %q", second, log)
	}
	gone := fmt.Sprintf("%d:\tfrom all fwmark 0/%#x iif br0 lookup %d", backstopRulePref(opt, io), pl.Mask, BackstopTable(opt))
	if !slices.Contains(first, gone) {
		t.Fatalf("%q is not in %q", gone, first)
	}
	left := slices.DeleteFunc(slices.Clone(first), func(l string) bool { return l == gone })
	if err := os.WriteFile(store+"4", []byte(strings.Join(left, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if back, _ := run(); !slices.Equal(first, back) {
		t.Fatalf("a missing rule was put back as %q, want %q", back, first)
	}
}
