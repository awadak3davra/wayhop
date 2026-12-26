#!/bin/sh
# uninstall_harness.sh - offline test of packaging/uninstall.sh (Entware / KeeneticOS).
#
# The script runs against a temporary root (WAYHOP_TEST_ROOT) with stateful stubs of `ip`, `nft`,
# `iptables`, `ip6tables`, `ipset`, the WayHop binary and the init scripts on PATH or in the root. The
# `ip` stub holds one rule list per family and deletes a rule only when every selector given to
# `rule del` matches it (like the kernel); the iptables stub holds `-S` listings per tool and table.
# The checks see exactly what the script removed:
#   - `wayhop routing-off` runs after the service stopped, with the installed config; a failure is
#     reported and the shell cleanup still runs;
#   - the NDM hook goes first, and the rules its check-then-add lines put in NDM's chains go with it
#     (the jumps, the DNS redirect and DoT refusals in both families), never a foreign rule beside them;
#   - WayHop's chains (WR_PREROUTING, its _S copy, WH_FAKEIP) go with every jump to them;
#   - its sets (the boot restore file's and wr_/wd_ ones named as internal/pbr names them) go, foreign
#     sets stay; the restore and learned files and wayhop-policy.conf go, and dnsmasq restarts once;
#   - every WayHop ip rule goes, in both families: egress tables, the backstop's `fwmark 0/0xff0000`
#     form, the private excludes at 147..149, the unpin carve-out, the NDM policy backstop
#     `fwmark <mark> type blackhole` at 146, the fail-closed blackhole at 450, the stage copy at 449, a
#     duplicate; no foreign rule goes (NDM's policies and their blackhole at other priorities, a
#     non-"from all" rule, a WayHop table at a foreign priority); only tables of deleted rules flush;
#   - a second run changes nothing.
# Then the router-DNS cases: the dnsmasq upstream chain the DNS page writes is put back.
# Run: sh packaging/test/uninstall_harness.sh
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
UNINST="$HERE/../uninstall.sh"
[ -f "$UNINST" ] || { echo "uninstall.sh not found at $UNINST" >&2; exit 1; }

# The shell under test, by absolute path: a busybox built to prefer its applets would run its own `ip`
# for a bare `sh`, past the stubs. Set TEST_SH to run it under another shell.
TEST_SH="${TEST_SH:-/bin/sh}"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  PASS %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  FAIL %s\n' "$1"; [ -n "${2:-}" ] && printf '       %s\n' "$2"; return 0; }

WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
MOCKS="$WORK/bin"; mkdir -p "$MOCKS"
export IP_STATE="$WORK/state" STUB_LOG="$WORK/log"
mkdir -p "$IP_STATE"

cat > "$MOCKS/ip" <<'EOF'
#!/bin/sh
fam="$1"; shift
rules="$IP_STATE/rules$fam"
[ -f "$rules" ] || : > "$rules"
case "$1 $2" in
  "rule show") cat "$rules" ;;
  "rule del")
    shift 2
    printf 'ip %s rule del %s\n' "$fam" "$*" >> "$STUB_LOG"
    # Delete the first rule every given selector matches (`table main` is printed `lookup main`, a
    # blackhole rule `lookup main blackhole` by BusyBox, and taken back as `type blackhole`).
    awk -v want="$*" '
      function sel(s, out,   n, a, i, t) {
        n = split(s, a, " "); out["pref"] = ""
        for (i = 1; i <= n; i++) {
          t = a[i]
          if (t ~ /^[0-9]+:$/) out["pref"] = substr(t, 1, length(t) - 1)
          else if (t == "priority") out["pref"] = a[++i]
          else if (t == "iif" || t == "to" || t == "fwmark" || t == "suppress_prefixlength") { out[t] = a[i + 1]; i++ }
          else if (t == "lookup" || t == "table") out["table"] = a[++i]
          else if (t == "blackhole") out["table"] = "blackhole"
        }
      }
      BEGIN { sel(want, w) }
      {
        if (done) { print; next }
        delete l; sel($0, l); m = 1
        for (k in w) if (w[k] != l[k]) m = 0
        if (m) { done = 1; next }
        print
      }
      END { exit done ? 0 : 2 }' "$rules" > "$rules.n"
    rc=$?
    mv "$rules.n" "$rules"
    exit "$rc" ;;
  "route flush") printf 'ip %s route flush %s\n' "$fam" "$4" >> "$STUB_LOG" ;;
esac
EOF
cat > "$MOCKS/nft" <<'EOF'
#!/bin/sh
printf 'nft %s\n' "$*" >> "$STUB_LOG"
case "$1 $2 $3" in
  "list table inet") [ -f "$IP_STATE/nft-$4" ] ;;
  "delete table inet") [ -f "$IP_STATE/nft-$4" ] && rm -f "$IP_STATE/nft-$4" ;;
  *) exit 0 ;;
esac
EOF
# iptables/ip6tables: one `-S` listing per tool and table. -D deletes the first identical rule, -F
# empties a chain that exists, -X removes a chain nothing jumps to.
cat > "$MOCKS/iptables" <<'EOF'
#!/bin/sh
tool="$(basename "$0")"; table=filter
if [ "$1" = -t ]; then table="$2"; shift 2; fi
f="$IP_STATE/ipt-$tool-$table"
[ -f "$f" ] || : > "$f"
printf '%s -t %s %s\n' "$tool" "$table" "$*" >> "$STUB_LOG"
op="$1"; shift
case "$op" in
  -S) cat "$f" ;;
  -D) want="-A $*"
      awk -v w="$want" '!d && $0 == w { d = 1; next } { print } END { exit d ? 0 : 1 }' "$f" > "$f.n"; rc=$?
      mv "$f.n" "$f"; exit "$rc" ;;
  -F) grep -qxF -- "-N $1" "$f" || exit 1
      awk -v c="-A $1 " 'index($0, c) != 1' "$f" > "$f.n"; mv "$f.n" "$f" ;;
  -X) grep -qxF -- "-N $1" "$f" || exit 1
      if grep -qE -- "-j $1( |\$)" "$f"; then exit 1; fi
      grep -vxF -- "-N $1" "$f" > "$f.n" || :; mv "$f.n" "$f" ;;
  *) exit 1 ;;
esac
EOF
cp "$MOCKS/iptables" "$MOCKS/ip6tables"
cat > "$MOCKS/ipset" <<'EOF'
#!/bin/sh
f="$IP_STATE/sets"
[ -f "$f" ] || : > "$f"
case "$1" in
  list) cat "$f" ;;
  destroy) printf 'ipset destroy %s\n' "$2" >> "$STUB_LOG"
           grep -qxF -- "$2" "$f" || exit 1
           grep -vxF -- "$2" "$f" > "$f.n" || :; mv "$f.n" "$f" ;;
  *) exit 1 ;;
esac
EOF
chmod +x "$MOCKS/ip" "$MOCKS/nft" "$MOCKS/iptables" "$MOCKS/ip6tables" "$MOCKS/ipset"
export PATH="$MOCKS:$PATH"

# A root with what a policy plane leaves on a Keenetic: the hook, the restore and learned files, the
# dnsmasq policy file, the init scripts, an installed binary and config (with_binary), and the kernel
# state: rules in NDM's chains and WayHop's own, sets, ip rules (BusyBox's format) in both families.
mkroot() { # NAME [with_binary]
  ROOT="$WORK/$1"
  mkdir -p "$ROOT/opt/etc/ndm/netfilter.d" "$ROOT/opt/etc/dnsmasq.d" "$ROOT/opt/etc/init.d" \
    "$ROOT/opt/etc/wayhop" "$ROOT/opt/sbin" "$ROOT/opt/var/wayhop"
  cat > "$ROOT/opt/etc/ndm/netfilter.d/50-wayhop-policy.sh" <<'EOF'
#!/opt/bin/sh
case "$table:$type" in
	mangle:iptables|nat:iptables|mangle:ip6tables|filter:iptables|filter:ip6tables) ;;
	*) exit 0 ;;
esac
iptables -t mangle -N WR_PREROUTING 2>/dev/null || iptables -t mangle -F WR_PREROUTING
iptables -t mangle -C PREROUTING -j WR_PREROUTING 2>/dev/null || iptables -t mangle -A PREROUTING -j WR_PREROUTING
ip6tables -t mangle -C PREROUTING -j WR_PREROUTING 2>/dev/null || ip6tables -t mangle -A PREROUTING -j WR_PREROUTING
iptables -t nat -C PREROUTING -i br0 -p udp --dport 53 -j REDIRECT --to-ports 53 2>/dev/null || iptables -t nat -A PREROUTING -i br0 -p udp --dport 53 -j REDIRECT --to-ports 53
if [ ! -e /tmp/wayhop-dns-open ]; then
	iptables -C FORWARD -i br0 -p tcp --dport 853 -j REJECT --reject-with tcp-reset 2>/dev/null || iptables -I FORWARD -i br0 -p tcp --dport 853 -j REJECT --reject-with tcp-reset
	ip6tables -C FORWARD -i br0 -p udp --dport 53 -j REJECT --reject-with icmp6-port-unreachable 2>/dev/null || ip6tables -I FORWARD -i br0 -p udp --dport 53 -j REJECT --reject-with icmp6-port-unreachable
fi
iptables -t nat -C POSTROUTING -o "$wr_dev" -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -o "$wr_dev" -j MASQUERADE
exit 0
EOF
  chmod +x "$ROOT/opt/etc/ndm/netfilter.d/50-wayhop-policy.sh"
  printf '# wayhop-restore key=1 count=2\ncreate wr_bypass_4 hash:net family inet\nadd wr_bypass_4 203.0.113.0/24\ncreate wr_ru_4 hash:net family inet\n' \
    > "$ROOT/opt/etc/ndm/wayhop-policy.ipset"
  printf 'create wr_ks_4 hash:ip family inet timeout 86400\n' > "$ROOT/opt/etc/ndm/wayhop-learned.ipset"
  mkdir -p "$ROOT/tmp/wayhop"
  for _s in wayhop/rules.srs wayhop-policy-hook.stamp wayhop-backstop.ready wayhop-backstop.ready.due wayhop-update.log other.stamp; do : > "$ROOT/tmp/$_s"; done
  printf 'ipset=/example.com/wr_ru_4,wr_ru_6\nserver=/example.org/127.0.0.1#5353\n' > "$ROOT/opt/etc/dnsmasq.d/wayhop-policy.conf"
  printf 'server=192.0.2.53\n' > "$ROOT/opt/etc/dnsmasq.d/other.conf"
  printf '#!/bin/sh\necho "S56dnsmasq $*" >> "$STUB_LOG"\n' > "$ROOT/opt/etc/init.d/S56dnsmasq"
  printf '#!/bin/sh\necho "S99wayhop $*" >> "$STUB_LOG"\n' > "$ROOT/opt/etc/init.d/S99wayhop"
  chmod +x "$ROOT/opt/etc/init.d/S56dnsmasq" "$ROOT/opt/etc/init.d/S99wayhop"
  if [ "${2:-}" = with_binary ]; then
    printf '#!/bin/sh\necho "wayhop $*" >> "$STUB_LOG"\n[ "${WAYHOP_RC:-0}" = 0 ] || echo "routing-off: the running configuration could not be read" >&2\nexit "${WAYHOP_RC:-0}"\n' > "$ROOT/opt/sbin/wayhop"
    chmod +x "$ROOT/opt/sbin/wayhop"
    printf '{}\n' > "$ROOT/opt/etc/wayhop/config.json"
  fi
  printf '%s\n' '-P PREROUTING ACCEPT' '-N WR_PREROUTING' '-N WR_PREROUTING_S' '-N NDM_MARK' \
    '-A PREROUTING -j NDM_MARK' '-A PREROUTING -j WR_PREROUTING' '-A PREROUTING -j WR_PREROUTING' \
    '-A PREROUTING -j WR_PREROUTING_S' '-A WR_PREROUTING -m set --match-set wr_ru_4 dst -j MARK --set-xmark 0x10000/0xff0000' \
    > "$IP_STATE/ipt-iptables-mangle"
  printf '%s\n' '-N WR_PREROUTING' '-A PREROUTING -j WR_PREROUTING' > "$IP_STATE/ipt-ip6tables-mangle"
  printf '%s\n' '-N WH_FAKEIP' '-A PREROUTING -i br0 -p udp --dport 53 -j REDIRECT --to-ports 53' \
    '-A PREROUTING -i br1 -p udp --dport 53 -j REDIRECT --to-ports 53' \
    '-A PREROUTING -i br+ -d 198.18.0.0/15 -j WH_FAKEIP' '-A WH_FAKEIP -j DNAT --to-destination 192.0.2.1' \
    > "$IP_STATE/ipt-iptables-nat"
  printf '%s\n' '-A FORWARD -i br0 -p tcp --dport 853 -j REJECT --reject-with tcp-reset' '-A FORWARD -i br0 -j ACCEPT' \
    > "$IP_STATE/ipt-iptables-filter"
  printf '%s\n' '-A FORWARD -i br0 -p udp --dport 53 -j REJECT --reject-with icmp6-port-unreachable' \
    > "$IP_STATE/ipt-ip6tables-filter"
  printf '%s\n' wr_bypass_4 wr_ru_4 wr_ru_6 wd_ru_4 wr_dev_s4 wr_ks_4 _NDM_BFD wr_notours mylist_4 > "$IP_STATE/sets"
  printf '%s\n' \
    '0:	from all lookup local' \
    '2:	from all iif br0 fwmark 0/0xff0000 lookup 407' \
    '3:	from all iif br0 fwmark 0xff0000/0xff0000 lookup 407' \
    '100:	from all fwmark 0xffffd00 lookup 42' \
    '101:	from all fwmark 0xffffd00 lookup main blackhole' \
    '144:	from all to 10.0.0.0/8 fwmark 0x20000/0xff0000 lookup main' \
    '146:	from all fwmark 0xffffd00 lookup main blackhole' \
    '147:	from all to 10.0.0.0/8 lookup main' \
    '148:	from all to 172.16.0.0/12 lookup main' \
    '149:	from all to 192.168.0.0/16 lookup main' \
    '150:	from all fwmark 0x10000/0xff0000 lookup 151' \
    '150:	from all fwmark 0x10000/0xff0000 lookup 151' \
    '151:	from all fwmark 0x20000/0xff0000 lookup 152' \
    '151:	from 192.0.2.5 lookup 151' \
    '160:	from all fwmark 0x5/0xff lookup 160' \
    '449:	from all fwmark 0x10000/0xff0000 lookup 151' \
    '450:	from all fwmark 0x10000/0xff0000 lookup main blackhole' \
    '1000:	from all fwmark 0x10000/0xff0000 lookup 152' \
    '32766:	from all lookup main' \
    '32767:	from all lookup default' > "$IP_STATE/rules-4"
  printf '%s\n' \
    '0:	from all lookup local' \
    '2:	from all iif br0 fwmark 0/0xff0000 lookup 407' \
    '146:	from all fwmark 0xffffd00 lookup main blackhole' \
    '150:	from all fwmark 0x10000/0xff0000 lookup 151' \
    '30000:	from all fwmark 0x10000/0xff0000 lookup 30000' \
    '32766:	from all lookup main' > "$IP_STATE/rules-6"
  rm -f "$IP_STATE"/nft-*
  : > "$STUB_LOG"
}

run_uninstall() { # runs the script against $ROOT with the stubs first on PATH
  WAYHOP_TEST_ROOT="$ROOT" "$TEST_SH" "$UNINST" </dev/null > "$WORK/out" 2>&1
}

want4='0:	from all lookup local
100:	from all fwmark 0xffffd00 lookup 42
101:	from all fwmark 0xffffd00 lookup main blackhole
151:	from 192.0.2.5 lookup 151
160:	from all fwmark 0x5/0xff lookup 160
1000:	from all fwmark 0x10000/0xff0000 lookup 152
32766:	from all lookup main
32767:	from all lookup default'
want6='0:	from all lookup local
30000:	from all fwmark 0x10000/0xff0000 lookup 30000
32766:	from all lookup main'

echo "== no binary: the shell removes the kernel side by name =="
mkroot k1
run_uninstall || bad "uninstall exits 0" "$(cat "$WORK/out")"
H="$ROOT/opt/etc/ndm/netfilter.d/50-wayhop-policy.sh"
if [ -e "$H" ]; then bad "the NDM hook removed"; else ok "the NDM hook removed"; fi
first="$(grep -n -m1 -E '^(iptables|ip6tables|ipset|ip -[46]) ' "$STUB_LOG" | cut -d: -f1)"
[ -n "$first" ] && ok "the hook goes before any rule is touched" || bad "no kernel command ran" "$(cat "$STUB_LOG")"
if [ "$(cat "$IP_STATE/rules-4")" = "$want4" ]; then ok "IPv4: every WayHop rule removed, every foreign rule kept"
else bad "IPv4 rules left" "$(cat "$IP_STATE/rules-4")"; fi
if [ "$(cat "$IP_STATE/rules-6")" = "$want6" ]; then ok "IPv6: every WayHop rule removed, every foreign rule kept"
else bad "IPv6 rules left" "$(cat "$IP_STATE/rules-6")"; fi
flushed="$(grep 'route flush' "$STUB_LOG" | sort | tr '\n' ' ')"
if [ "$flushed" = "ip -4 route flush 151 ip -4 route flush 152 ip -4 route flush 407 ip -6 route flush 151 ip -6 route flush 407 " ]; then
  ok "only the tables of deleted rules are flushed"
else bad "flushed tables" "$flushed"; fi
if grep -q 'rule del.*fwmark 0xffffd00 type blackhole' "$STUB_LOG"; then ok "the NDM policy backstop is taken back as BusyBox takes it (type blackhole)"
else bad "NDM policy backstop delete" "$(grep 'rule del' "$STUB_LOG")"; fi
want_m='-P PREROUTING ACCEPT
-N NDM_MARK
-A PREROUTING -j NDM_MARK'
if [ "$(cat "$IP_STATE/ipt-iptables-mangle")" = "$want_m" ]; then ok "mangle: WayHop's chains and every jump to them gone, NDM's kept"
else bad "iptables mangle left" "$(cat "$IP_STATE/ipt-iptables-mangle")"; fi
if [ ! -s "$IP_STATE/ipt-ip6tables-mangle" ]; then ok "ip6tables mangle: WayHop's chain and jump gone"
else bad "ip6tables mangle left" "$(cat "$IP_STATE/ipt-ip6tables-mangle")"; fi
if [ "$(cat "$IP_STATE/ipt-iptables-nat")" = '-A PREROUTING -i br1 -p udp --dport 53 -j REDIRECT --to-ports 53' ]; then
  ok "nat: the DNS redirect on WayHop's LAN and WH_FAKEIP gone, a foreign redirect kept"
else bad "iptables nat left" "$(cat "$IP_STATE/ipt-iptables-nat")"; fi
if [ "$(cat "$IP_STATE/ipt-iptables-filter")" = '-A FORWARD -i br0 -j ACCEPT' ] && [ ! -s "$IP_STATE/ipt-ip6tables-filter" ]; then
  ok "filter: the DoT and IPv6 DNS refusals gone in both families, a foreign rule kept"
else bad "filter left" "$(cat "$IP_STATE/ipt-iptables-filter" "$IP_STATE/ipt-ip6tables-filter")"; fi
if grep -q 'MASQUERADE' "$STUB_LOG"; then bad "a hook line with a variable was run"; else ok "a hook line with a variable is not run"; fi
if [ "$(cat "$IP_STATE/sets")" = "$(printf '%s\n' _NDM_BFD wr_notours mylist_4)" ]; then ok "WayHop's sets destroyed, foreign sets kept"
else bad "sets left" "$(cat "$IP_STATE/sets")"; fi
left=""
for f in opt/etc/ndm/wayhop-policy.ipset opt/etc/ndm/wayhop-learned.ipset opt/etc/dnsmasq.d/wayhop-policy.conf; do
  [ -e "$ROOT/$f" ] && left="$left $f"
done
if [ -z "$left" ]; then ok "the restore, learned and dnsmasq policy files removed"; else bad "files left:$left"; fi
if [ -f "$ROOT/opt/etc/dnsmasq.d/other.conf" ]; then ok "a foreign dnsmasq file kept"; else bad "a foreign dnsmasq file kept"; fi
if [ "$(grep -c '^S56dnsmasq restart' "$STUB_LOG")" = 1 ]; then ok "dnsmasq restarted once"; else bad "dnsmasq restarted once" "$(cat "$STUB_LOG")"; fi
grep -q 'no WayHop binary or config' "$WORK/out" && ok "says the routing switch was not available" || bad "no word on the missing binary" "$(cat "$WORK/out")"

echo "== idempotent =="
: > "$STUB_LOG"
[ "$(ls "$ROOT/tmp" | tr '\n' ' ')" = "other.stamp wayhop-update.log " ] && ok "the stamps in RAM are gone, the update log and foreign files stay" || bad "stamps in RAM left" "$(ls "$ROOT/tmp")"
run_uninstall || bad "second run exits 0"
if grep -qE 'rule del|ipset destroy| -D ' "$STUB_LOG"; then bad "second run deletes nothing" "$(cat "$STUB_LOG")"; else ok "second run deletes nothing"; fi
if [ "$(cat "$IP_STATE/rules-4")" = "$want4" ]; then ok "second run leaves the foreign rules"; else bad "second run changed rules"; fi
if grep -q '^S56dnsmasq restart' "$STUB_LOG"; then bad "second run leaves dnsmasq alone"; else ok "second run leaves dnsmasq alone"; fi

echo "== the binary switches routing off first =="
mkroot k2 with_binary
for f in wayhop.new wayhop.bak.new wayhop.bak.gz.new wayhop.bak.tmp wayhop.rb .wayhop.new; do echo half > "$ROOT/opt/sbin/$f"; done
echo half > "$ROOT/opt/etc/init.d/S99wayhop.new"
run_uninstall || bad "uninstall exits 0" "$(cat "$WORK/out")"
order="$(grep -E '^(S99wayhop|wayhop) ' "$STUB_LOG" | tr '\n' '|')"
if [ "$order" = "S99wayhop stop|wayhop --config $ROOT/opt/etc/wayhop/config.json routing-off|" ]; then
  ok "routing-off runs once, after the service stopped, with the installed config"
else bad "routing-off call" "$order"; fi
grep -q 'routing switched off' "$WORK/out" && ok "reports routing switched off" || bad "no report" "$(cat "$WORK/out")"
if [ "$(cat "$IP_STATE/rules-4")" = "$want4" ] && [ ! -e "$ROOT/opt/etc/ndm/netfilter.d/50-wayhop-policy.sh" ]; then
  ok "the shell cleanup still runs after it"
else bad "shell cleanup after routing-off"; fi
if [ ! -e "$ROOT/opt/sbin/wayhop" ]; then ok "the binary removed after it ran"; else bad "the binary removed"; fi
left="$(find "$ROOT/opt/sbin" "$ROOT/opt/etc/init.d" -name '*wayhop*')"
if [ -z "$left" ]; then ok "what an interrupted update left beside it removed too"; else bad "staging files left" "$left"; fi

echo "== routing-off fails =="
mkroot k3 with_binary
WAYHOP_RC=1 run_uninstall || bad "uninstall exits 0 when routing-off fails" "$(cat "$WORK/out")"
grep -q 'could not switch its routing off: routing-off: the running configuration could not be read' "$WORK/out" && ok "the failure is reported with its reason" || bad "failure report" "$(cat "$WORK/out")"
if [ "$(cat "$IP_STATE/rules-4")" = "$want4" ] && [ ! -e "$ROOT/opt/etc/ndm/netfilter.d/50-wayhop-policy.sh" ]; then
  ok "the kernel side is still removed by name"
else bad "kernel cleanup after a failed routing-off"; fi

clear_rules() { : > "$IP_STATE/rules-4"; : > "$IP_STATE/rules-6"; rm -f "$IP_STATE"/ipt-* "$IP_STATE/sets"; }

# ---------------------------------------------------------------------------------------------
# Router DNS: the dnsmasq upstream chain the DNS page writes is put back at uninstall. These runs
# use the temporary root, a stub dnsmasq and a stub init script.
# ---------------------------------------------------------------------------------------------
echo "== uninstall.sh router-DNS harness =="
ROOT="$WORK/root"
export DNS_LOG="$WORK/dns.log"
MAIN="$ROOT/opt/etc/dnsmasq.conf"; UP="$ROOT/opt/etc/dnsmasq.d/00-upstream.conf"; KEPT="$ROOT/opt/var/wayhop/native-dns"

CHAIN="# Set on WayHop's DNS page. Lines marked \`wayhop-moved\` in the main config were the upstreams before it.
strict-order
no-resolv
server=10.9.0.1@nwg1
"
MAIN_BEFORE="no-resolv
server=192.0.2.53
addn-hosts=/opt/etc/hosts.extra
"
MAIN_CHAINED="# wayhop-moved: no-resolv
# wayhop-moved: server=192.0.2.53
addn-hosts=/opt/etc/hosts.extra
# wayhop-added: the upstream chain lives in this directory
conf-dir=/opt/etc/dnsmasq.d,*.conf
"
dns_reset() {
  rm -rf "$ROOT"; mkdir -p "$ROOT/opt/etc/dnsmasq.d" "$ROOT/opt/etc/init.d" "$ROOT/opt/sbin" "$ROOT/opt/var/wayhop"
  : > "$DNS_LOG"
  printf '#!/bin/sh\nprintf "dnsmasq %%s\\n" "$*" >> "$DNS_LOG"\nexit "${DNSMASQ_TEST_RC:-0}"\n' > "$ROOT/opt/sbin/dnsmasq"
  printf '#!/bin/sh\nprintf "init %%s\\n" "$*" >> "$DNS_LOG"\nexit 0\n' > "$ROOT/opt/etc/init.d/S56dnsmasq"
  chmod +x "$ROOT/opt/sbin/dnsmasq" "$ROOT/opt/etc/init.d/S56dnsmasq"
}
dns_run() { WAYHOP_TEST_ROOT="$ROOT" "$TEST_SH" "$UNINST" "$@" </dev/null >"$WORK/dns-out.txt" 2>&1 || true; }

# --- D1: chain written, files from before kept -> main as before, the operator's upstream file back ---
dns_reset; clear_rules
printf '%s' "$MAIN_CHAINED" > "$MAIN"; printf '%s' "$CHAIN" > "$UP"
mkdir -p "$KEPT"; printf '%s' "$MAIN_BEFORE" > "$KEPT/dnsmasq.conf.orig"; printf '# by hand\nserver=198.51.100.53\n' > "$KEPT/00-upstream.conf.orig"
dns_run
[ "$(cat "$MAIN")" = "$(printf '%s' "$MAIN_BEFORE")" ] && ok "main config is as it was before the chain" || bad "main config not restored" "$(cat "$MAIN")"
[ "$(cat "$UP")" = "$(printf '# by hand\nserver=198.51.100.53\n')" ] && ok "the upstream file from before the chain is back" || bad "upstream file not restored" "$(cat "$UP" 2>&1)"
grep -q "dnsmasq --test -C $MAIN" "$DNS_LOG" && ok "dnsmasq checked the restored files" || bad "no syntax check" "$(cat "$DNS_LOG")"
grep -q 'init restart' "$DNS_LOG" && ok "dnsmasq restarted on them" || bad "no restart" "$(cat "$DNS_LOG")"
[ ! -e "$KEPT/dnsmasq.conf.orig" ] && [ ! -e "$KEPT/00-upstream.conf.orig" ] && ok "kept originals cleared (nothing left to restore)" || bad "kept originals still there"
[ "$(cat "$KEPT/00-upstream.conf.at-uninstall" 2>/dev/null)" = "$(printf '%s' "$CHAIN")" ] && ok "config kept: the chain as it was is saved beside it" || bad "chain copy missing on a keep-config uninstall"

# --- D2: --purge after the kept files were lost -> the chain still goes, main restored ---
dns_reset; clear_rules
printf '%s' "$MAIN_CHAINED" > "$MAIN"; printf '%s' "$CHAIN" > "$UP"
dns_run --purge --yes
[ ! -e "$UP" ] && ok "WayHop's chain file removed with nothing kept" || bad "chain file left behind" "$(cat "$UP")"
[ "$(cat "$MAIN")" = "$(printf '%s' "$MAIN_BEFORE")" ] && ok "main config restored from its own marks" || bad "main config not restored" "$(cat "$MAIN")"
[ ! -e "$ROOT/opt/var/wayhop" ] && ok "purge still removed the data directory" || bad "data directory survived --purge"

# --- D3: dnsmasq refuses the restored files -> both files exactly as they were, no restart ---
dns_reset; clear_rules
printf '%s' "$MAIN_CHAINED" > "$MAIN"; printf '%s' "$CHAIN" > "$UP"
export DNSMASQ_TEST_RC=1; dns_run; unset DNSMASQ_TEST_RC
[ "$(cat "$MAIN")" = "$(printf '%s' "$MAIN_CHAINED")" ] && [ "$(cat "$UP")" = "$(printf '%s' "$CHAIN")" ] && ok "a refused restore leaves both files as they were" || bad "files changed after a refused restore" "$(cat "$MAIN"; cat "$UP" 2>&1)"
if grep -q 'init restart' "$DNS_LOG"; then bad "restarted dnsmasq after a refused restore"; else ok "no restart after a refused restore"; fi
grep -q 'could not be put back' "$WORK/dns-out.txt" && ok "the operator is told the chain was left" || bad "no warning" "$(cat "$WORK/dns-out.txt")"

# --- D3b: the same refusal under --purge -> the files from before the chain are NOT purged with the rest ---
dns_reset; clear_rules
printf '%s' "$MAIN_CHAINED" > "$MAIN"; printf '%s' "$CHAIN" > "$UP"
mkdir -p "$KEPT"; printf '%s' "$MAIN_BEFORE" > "$KEPT/dnsmasq.conf.orig"; printf '# by hand\nserver=198.51.100.53\n' > "$KEPT/00-upstream.conf.orig"
printf '{}' > "$ROOT/opt/var/wayhop/profile.json"; printf 'x' > "$ROOT/opt/var/wayhop/.hidden"
export DNSMASQ_TEST_RC=1; dns_run --purge --yes; unset DNSMASQ_TEST_RC
[ "$(cat "$KEPT/00-upstream.conf.orig" 2>/dev/null)" = "$(printf '# by hand\nserver=198.51.100.53\n')" ] && [ -f "$KEPT/dnsmasq.conf.orig" ] && ok "a refused restore keeps the files from before the chain through --purge" || bad "--purge deleted the only copy of the pre-WayHop files" "$(ls -la "$ROOT/opt/var" 2>&1)"
[ ! -e "$ROOT/opt/var/wayhop/profile.json" ] && [ ! -e "$ROOT/opt/var/wayhop/.hidden" ] && ok "the rest of the data directory is still purged" || bad "data survived --purge" "$(ls -la "$ROOT/opt/var/wayhop" 2>&1)"
[ "$(cat "$UP")" = "$(printf '%s' "$CHAIN")" ] && grep -q "kept $KEPT" "$WORK/dns-out.txt" && grep -q 'dnsmasq still runs the upstream chain' "$WORK/dns-out.txt" && ok "the chain is left and the operator is told what was kept" || bad "no word about the kept files" "$(cat "$WORK/dns-out.txt")"

grep -q 'except dnsmasq' "$WORK/dns-out.txt" && ! grep -q 'fully removed' "$WORK/dns-out.txt" && ok "the last line does not say fully removed" || bad "summary claims a full removal" "$(tail -5 "$WORK/dns-out.txt")"

# --- D3c: the same, with the data directory a link -> the link and all behind it stay ---
dns_reset; clear_rules
mv "$ROOT/opt/var/wayhop" "$ROOT/opt/var/wayhop-real"; ln -s "$ROOT/opt/var/wayhop-real" "$ROOT/opt/var/wayhop"
printf '%s' "$MAIN_CHAINED" > "$MAIN"; printf '%s' "$CHAIN" > "$UP"
mkdir -p "$KEPT"; printf '%s' "$MAIN_BEFORE" > "$KEPT/dnsmasq.conf.orig"; printf '{}' > "$ROOT/opt/var/wayhop-real/profile.json"
export DNSMASQ_TEST_RC=1; dns_run --purge --yes; unset DNSMASQ_TEST_RC
[ -L "$ROOT/opt/var/wayhop" ] && [ -f "$ROOT/opt/var/wayhop-real/native-dns/dnsmasq.conf.orig" ] && [ -f "$ROOT/opt/var/wayhop-real/profile.json" ] && ok "a linked data directory is kept whole when the restore was refused" || bad "emptied the target of a linked data directory" "$(ls -la "$ROOT/opt/var" "$ROOT/opt/var/wayhop-real" 2>&1)"

# --- D4: a dnsmasq WayHop never wrote -> untouched, nothing run ---
dns_reset; clear_rules
printf '%s' "$MAIN_BEFORE" > "$MAIN"; printf '# by hand\nserver=198.51.100.53\n' > "$UP"
dns_run
[ "$(cat "$MAIN")" = "$(printf '%s' "$MAIN_BEFORE")" ] && [ "$(cat "$UP")" = "$(printf '# by hand\nserver=198.51.100.53\n')" ] && ok "a dnsmasq WayHop never wrote is left alone" || bad "touched foreign dnsmasq files"
[ ! -s "$DNS_LOG" ] && ok "no dnsmasq check or restart for it" || bad "ran dnsmasq for a foreign config" "$(cat "$DNS_LOG")"

# --- D5: the kept "file from before" is itself a WayHop chain -> not put back ---
dns_reset; clear_rules
printf '%s' "$MAIN_CHAINED" > "$MAIN"; printf '%s' "$CHAIN" > "$UP"
mkdir -p "$KEPT"; printf '%s' "$MAIN_CHAINED" > "$KEPT/dnsmasq.conf.orig"; printf '%s' "$CHAIN" > "$KEPT/00-upstream.conf.orig"
dns_run
[ ! -e "$UP" ] && ok "a kept file that is WayHop's own chain is not put back" || bad "WayHop's chain restored as the original" "$(cat "$UP")"

# --- D6: marks in the main config, the upstream file replaced by hand since -> that file stays ---
dns_reset; clear_rules
printf '%s' "$MAIN_CHAINED" > "$MAIN"; printf '# by hand\nserver=198.51.100.53\n' > "$UP"
dns_run
[ "$(cat "$UP")" = "$(printf '# by hand\nserver=198.51.100.53\n')" ] && ok "an upstream file written by hand since stays" || bad "removed a file WayHop did not write" "$(cat "$UP" 2>&1)"
[ "$(cat "$MAIN")" = "$(printf '%s' "$MAIN_BEFORE")" ] && ok "its main config is still restored" || bad "main config not restored" "$(cat "$MAIN")"

# The package's own pre-remove script, its /opt moved under the work directory.
echo "== opkg pre-remove =="
P="$WORK/pkg"
prerm() { # <what> <PKG_UPGRADE> <args...>: runs prerm.entware against a fresh tree
  _w="$1"; _u="$2"; shift 2
  rm -rf "$P"; mkdir -p "$P/opt/etc/init.d" "$P/opt/etc/wayhop" "$P/opt/etc/dnsmasq.d" "$P/opt/etc/ndm/netfilter.d" "$P/opt/sbin"
  echo '{}' > "$P/opt/etc/wayhop/config.json"
  : > "$P/opt/etc/dnsmasq.d/wayhop-policy.conf"; : > "$P/opt/etc/dnsmasq.d/wayhop-panel.conf"
  : > "$P/opt/etc/ndm/netfilter.d/50-wayhop-policy.sh"
  for _n in opt/etc/init.d/S99wayhop opt/etc/init.d/S56dnsmasq opt/sbin/wayhop; do
    printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\n' "${_n##*/}" "$P" > "$P/$_n"; chmod +x "$P/$_n"
  done
  sed "s#/opt/#$P/opt/#g" "$HERE/../feed/prerm.entware" > "$P/prerm"
  PKG_UPGRADE="$_u" "$TEST_SH" "$P/prerm" "$@" || bad "$_w: exits 0"
}
for _case in "the upgrade argument|0|upgrade 0.6.8-1" "PKG_UPGRADE=1|1|remove"; do
  _rest="${_case#*|}"
  # shellcheck disable=SC2086  # the arguments are split on purpose
  prerm "$_case" "${_rest%%|*}" ${_rest#*|}
  if grep -q 'routing-off' "$P/calls" || [ ! -e "$P/opt/etc/dnsmasq.d/wayhop-policy.conf" ] || [ ! -e "$P/opt/etc/ndm/netfilter.d/50-wayhop-policy.sh" ]; then
    bad "an upgrade told by ${_case%%|*} keeps the routing and the tunnels up" "$(cat "$P/calls")"
  else ok "an upgrade told by ${_case%%|*} keeps the routing and the tunnels up"; fi
done
prerm "removal" 0 remove
if grep -q 'routing-off' "$P/calls" && [ ! -e "$P/opt/etc/dnsmasq.d/wayhop-policy.conf" ] && [ ! -e "$P/opt/etc/dnsmasq.d/wayhop-panel.conf" ] && grep -q '^S56dnsmasq restart' "$P/calls"; then
  ok "a removal switches the routing off and takes both dnsmasq files along"
else bad "a removal switches the routing off and takes both dnsmasq files along" "$(cat "$P/calls"; ls "$P/opt/etc/dnsmasq.d")"; fi

echo
echo "keenetic uninstall: $PASS checks passed, $FAIL failed"
[ "$FAIL" = 0 ]
