#!/bin/sh
# openwrt_uninstall_harness.sh - offline test of packaging/openwrt/uninstall.sh's network cleanup.
#
# The script runs against a temporary root (WAYHOP_TEST_ROOT) with stateful stubs of `ip`, `nft`,
# `uci` and the dnsmasq init script on PATH. The `ip` stub holds one rule list per family and
# deletes a rule only when every selector given to `rule del` matches it (like the kernel), so the
# checks see exactly which rules the script removed:
#   - every WayHop rule goes, in both families: egress tables, the backstop's `fwmark 0/0xff0000`
#     form, the private pin at 146, the unpin carve-out, the large lists' tables, a duplicate copy;
#   - no foreign rule goes: OpenWrt's pbr package (same 0xff0000 mask, named tables), a foreign
#     rule at a WayHop priority, a WayHop table at a foreign priority, a non-"from all" rule;
#   - only the tables of deleted rules are flushed.
# and of its DNS cleanup: WayHop's three nft tables (never fw4), the fast-path snippet in each
# conf-dir and its RAM copy (never a foreign file), the dnsmasq forward to a loopback
# address on ports.dns with noresolv switched off only when no other upstream is left, and one
# dnsmasq restart (none when nothing of WayHop's DNS was there).
# Run: sh packaging/test/openwrt_uninstall_harness.sh
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
UNINST="$HERE/../openwrt/uninstall.sh"
[ -f "$UNINST" ] || { echo "uninstall.sh not found at $UNINST" >&2; exit 1; }

# The shell under test, by absolute path: a busybox built to prefer its applets would run its own `ip`
# for a bare `sh`, past the stubs. Set TEST_SH to run it under another shell.
TEST_SH="${TEST_SH:-/bin/sh}"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  PASS %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  FAIL %s\n' "$1"; [ -n "${2:-}" ] && printf '       %s\n' "$2"; return 0; }

WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
STUBS="$WORK/bin"; mkdir -p "$STUBS"
export IP_STATE="$WORK/ip" STUB_LOG="$WORK/log"
mkdir -p "$IP_STATE"

cat > "$STUBS/ip" <<'EOF'
#!/bin/sh
fam="$1"; shift
rules="$IP_STATE/rules$fam"
case "$1 $2" in
  "rule show") cat "$rules" ;;
  "rule del")
    shift 2
    printf 'ip %s rule del %s\n' "$fam" "$*" >> "$STUB_LOG"
    # Delete the first rule every given selector matches (`table main` is printed `lookup main`).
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
cat > "$STUBS/nft" <<'EOF'
#!/bin/sh
printf 'nft %s\n' "$*" >> "$STUB_LOG"
case "$1 $2 $3" in
  "list table inet") [ -f "$IP_STATE/nft-$4" ] ;;
  "delete table inet") [ -f "$IP_STATE/nft-$4" ] && rm -f "$IP_STATE/nft-$4" ;;
  *) exit 0 ;;
esac
EOF
# uci: the first dnsmasq section's server list (one per line) and noresolv, in files.
cat > "$STUBS/uci" <<'EOF'
#!/bin/sh
[ "$1" = -q ] && shift
U="$IP_STATE/uci"
printf 'uci %s\n' "$*" >> "$STUB_LOG"
case "$1" in
  show) printf "dhcp.cfg01411c=dnsmasq\ndhcp.cfg01411c.domain='lan'\ndhcp.lan=dhcp\n" ;;
  get)
    case "$2" in
      dhcp.cfg01411c.server) [ -s "$U.server" ] || exit 1; tr '\n' ' ' < "$U.server"; echo ;;
      dhcp.cfg01411c.noresolv) [ -f "$U.noresolv" ] || exit 1; cat "$U.noresolv" ;;
      *) exit 1 ;;
    esac ;;
  del_list) v="${2#dhcp.cfg01411c.server=}"; grep -vxF "$v" "$U.server" > "$U.n" || :; mv "$U.n" "$U.server" ;;
  set) [ "$2" = dhcp.cfg01411c.noresolv=0 ] && echo 0 > "$U.noresolv" ;;
  commit) : ;;
esac
EOF
chmod +x "$STUBS/ip" "$STUBS/nft" "$STUBS/uci"

# A root with the DNS state a fast-path install leaves: snippets, the RAM copy, foreign dnsmasq
# files, dnsmasq's init script, config.json naming the resolver's port; WayHop's nft tables and fw4.
mkroot() {
  ROOT="$WORK/$1"
  mkdir -p "$ROOT/tmp/dnsmasq.d" "$ROOT/tmp/dnsmasq.guest.d" "$ROOT/etc/dnsmasq.d" "$ROOT/var/run/dnsmasq" \
    "$ROOT/var/etc" "$ROOT/etc/init.d" "$ROOT/etc/wayhop" "$ROOT/srv/cd" "$ROOT/lib/upgrade/keep.d" "$ROOT/etc/nftables.d"
  printf 'iifname "%s" counter accept\n' "${TUN:-whtun0}" > "$ROOT/etc/nftables.d/0-sing-box-auto-redirect.nft"
  printf '/etc/wayhop/\n' > "$ROOT/lib/upgrade/keep.d/wayhop"
  printf '/etc/other/\n' > "$ROOT/lib/upgrade/keep.d/other"
  printf '# WayHop\n' > "$ROOT/tmp/dnsmasq.d/wayhop-fastpath.conf"
  printf '# WayHop\n' > "$ROOT/tmp/dnsmasq.guest.d/wayhop-fastpath.conf"
  printf 'conf-dir=/var/run/dnsmasq,*.wayhop-fastpath\n' > "$ROOT/etc/dnsmasq.d/wayhop-fastpath.conf"
  printf 'nftset=/x/4#inet#wayhop_dns#dlist_a\n' > "$ROOT/var/run/dnsmasq/nftset.wayhop-fastpath"
  printf '# WayHop\n' > "$ROOT/srv/cd/wayhop-fastpath.conf"
  printf '# WayHop\nno-resolv\n' > "$ROOT/tmp/dnsmasq.d/wayhop-dns.conf"
  printf '# WayHop\nno-resolv\n' > "$ROOT/tmp/dnsmasq.guest.d/wayhop-dns.conf"
  printf 'conf-dir=/var/run/dnsmasq,*.wayhop-dns\n' > "$ROOT/etc/dnsmasq.d/wayhop-dns.conf"
  printf 'no-resolv\nserver=127.0.0.1#5353\n' > "$ROOT/var/run/dnsmasq/forward.wayhop-dns"
  printf 'conf-dir=/srv/cd\n' > "$ROOT/var/etc/dnsmasq.conf.cfg01411c"
  printf 'address=/foreign/192.0.2.1\n' > "$ROOT/tmp/dnsmasq.d/other.conf"
  printf '12345\n' > "$ROOT/var/run/dnsmasq/dnsmasq.cfg01411c.pid"
  printf '#!/bin/sh\necho "dnsmasq $*" >> "$STUB_LOG"\n' > "$ROOT/etc/init.d/dnsmasq"
  chmod +x "$ROOT/etc/init.d/dnsmasq"
  printf '{\n  "ports": {\n    "ui": 8088,\n    "dns": 5354\n  }\n}\n' > "$ROOT/etc/wayhop/config.json"
  for t in wayhop_pbr wayhop_dns wayhop_ks wayhop_fw sing-box fw4; do : > "$IP_STATE/nft-$t"; done
  rm -f "$IP_STATE/uci.server" "$IP_STATE/uci.noresolv"
  printf '#!/bin/sh\necho "init $*" >> "$STUB_LOG"\n' > "$ROOT/etc/init.d/wayhop"; chmod +x "$ROOT/etc/init.d/wayhop"
  if [ "${2:-}" = with_binary ]; then
    mkdir -p "$ROOT/usr/sbin"
    printf '#!/bin/sh\necho "wayhop $*" >> "$STUB_LOG"\n[ "${WAYHOP_RC:-0}" = 0 ] || echo "routing-off: remove the tunnels WayHop created: no" >&2\nexit "${WAYHOP_RC:-0}"\n' > "$ROOT/usr/sbin/wayhop"
    chmod +x "$ROOT/usr/sbin/wayhop"
  fi
}

seed() {
  printf '%s\n' \
    '0:	from all lookup local' \
    '2:	from all iif br-lan fwmark 0/0xff0000 lookup 407' \
    '2:	from all iif br-lan fwmark 0xff0000/0xff0000 lookup 407' \
    '100:	from all fwmark 0x10000/0xff0000 lookup pbr_wan' \
    '144:	from all to 10.0.0.0/8 lookup main suppress_prefixlength 0' \
    '145:	from all to 10.0.0.0/8 fwmark 0x20000/0xff0000 lookup 151' \
    '146:	from all to 192.168.0.0/16 fwmark 0/0xff0000 lookup main' \
    '149:	from all to 172.16.0.0/12 lookup main' \
    '150:	from all fwmark 0x20000/0xff0000 lookup 151' \
    '150:	from all fwmark 0x40000/0xff0000 lookup 30000' \
    '150:	from all fwmark 0x20000/0xff0000 lookup 151' \
    '151:	from all fwmark 0x30000/0xff0000 lookup 152' \
    '151:	from 192.168.1.5 lookup 151' \
    '152:	from all fwmark 0xfe0000/0xff0000 lookup main' \
    '153:	from all iif br-lan fwmark 0/0xff0000 lookup 411' \
    '160:	from all fwmark 0x5/0xff lookup 160' \
    '1000:	from all fwmark 0x10000/0xff0000 lookup 152' \
    '32766:	from all lookup main' \
    '32767:	from all lookup default' > "$IP_STATE/rules-4"
  printf '%s\n' \
    '0:	from all lookup local' \
    '2:	from all iif br-lan fwmark 0/0xff0000 lookup 407' \
    '150:	from all fwmark 0x20000/0xff0000 lookup 151' \
    '30000:	from all fwmark 0x10000/0xff0000 lookup pbr_wan6' \
    '32766:	from all lookup main' > "$IP_STATE/rules-6"
  : > "$STUB_LOG"
}

run_uninstall() { # runs the script against $ROOT with the stubs first on PATH
  WAYHOP_TEST_ROOT="$ROOT" PATH="$STUBS:$PATH" "$TEST_SH" "$UNINST" "$@" > "$WORK/out" 2>&1
}

echo "== ip rules =="
seed; mkroot root1
run_uninstall || bad "uninstall exits 0" "$(cat "$WORK/out")"
want4='0:	from all lookup local
100:	from all fwmark 0x10000/0xff0000 lookup pbr_wan
150:	from all fwmark 0x40000/0xff0000 lookup 30000
151:	from 192.168.1.5 lookup 151
160:	from all fwmark 0x5/0xff lookup 160
1000:	from all fwmark 0x10000/0xff0000 lookup 152
32766:	from all lookup main
32767:	from all lookup default'
want6='0:	from all lookup local
30000:	from all fwmark 0x10000/0xff0000 lookup pbr_wan6
32766:	from all lookup main'
if [ "$(cat "$IP_STATE/rules-4")" = "$want4" ]; then ok "IPv4: every WayHop rule removed, every foreign rule kept"
else bad "IPv4 rules left" "$(cat "$IP_STATE/rules-4")"; fi
if [ "$(cat "$IP_STATE/rules-6")" = "$want6" ]; then ok "IPv6: every WayHop rule removed, every foreign rule kept"
else bad "IPv6 rules left" "$(cat "$IP_STATE/rules-6")"; fi
flushed="$(grep 'route flush' "$STUB_LOG" | sort | tr '\n' ' ')"
if [ "$flushed" = "ip -4 route flush 151 ip -4 route flush 152 ip -4 route flush 407 ip -4 route flush 411 ip -6 route flush 151 ip -6 route flush 407 " ]; then
  ok "only the tables of deleted rules are flushed"
else bad "flushed tables" "$flushed"; fi
grep -q 'routing rules cleared' "$WORK/out" && ok "reports the cleanup" || bad "reports the cleanup" "$(cat "$WORK/out")"

echo "== the program switches routing off first =="
for rc in 0 1; do
  seed; mkroot "bin$rc" with_binary
  WAYHOP_RC=$rc run_uninstall --purge --yes || bad "uninstall exits 0" "$(cat "$WORK/out")"
  order="$(grep -E '^(init|wayhop) ' "$STUB_LOG" | tr '\n' '|')"
  if [ "$order" = "init stop|init disable|wayhop --config $ROOT/etc/wayhop/config.json routing-off|" ]; then
    ok "rc=$rc: once, after the service stopped, with the installed config"; else bad "rc=$rc: routing-off call" "$order"; fi
  if [ "$(cat "$IP_STATE/rules-4")" = "$want4" ] && [ ! -e "$ROOT/usr/sbin/wayhop" ] && [ ! -e "$ROOT/etc/wayhop" ]; then
    ok "rc=$rc: the rest goes as before"; else bad "rc=$rc: the rest goes as before"; fi
done
if grep -q 'could not switch its routing off: routing-off: remove the tunnels' "$WORK/out" && grep -q '/etc/config/network' "$WORK/out"; then
  ok "a failure is said, with where to look"; else bad "failure report" "$(cat "$WORK/out")"; fi
seed; mkroot root1; run_uninstall || bad "uninstall exits 0"

echo "== idempotent =="
: > "$STUB_LOG"
run_uninstall || bad "second run exits 0"
if grep -q 'rule del' "$STUB_LOG"; then bad "second run deletes nothing" "$(cat "$STUB_LOG")"; else ok "second run deletes nothing"; fi
if [ "$(cat "$IP_STATE/rules-4")" = "$want4" ]; then ok "second run leaves the foreign rules"; else bad "second run changed rules"; fi
if grep -q '^dnsmasq restart' "$STUB_LOG"; then bad "second run leaves dnsmasq alone"; else ok "second run leaves dnsmasq alone"; fi

echo "== DNS: the forward was the only upstream =="
seed; mkroot root2
printf '%s\n' '127.0.0.1#5354' '/lan.example/192.168.50.1' '127.0.0.2#5354' > "$IP_STATE/uci.server"
echo 1 > "$IP_STATE/uci.noresolv"
run_uninstall || bad "uninstall exits 0" "$(cat "$WORK/out")"
for t in wayhop_pbr wayhop_dns wayhop_ks wayhop_fw sing-box; do
  if [ -f "$IP_STATE/nft-$t" ]; then bad "nft table $t removed"; else ok "nft table $t removed"; fi
done
if [ -f "$IP_STATE/nft-fw4" ]; then ok "foreign nft table fw4 kept"; else bad "foreign nft table fw4 kept"; fi
if [ -e "$ROOT/etc/nftables.d/0-sing-box-auto-redirect.nft" ]; then bad "sing-box's firewall file for WayHop's TUN removed"; else ok "sing-box's firewall file for WayHop's TUN removed"; fi
left=""
for f in tmp/dnsmasq.d/wayhop-fastpath.conf tmp/dnsmasq.guest.d/wayhop-fastpath.conf \
         etc/dnsmasq.d/wayhop-fastpath.conf var/run/dnsmasq/nftset.wayhop-fastpath srv/cd/wayhop-fastpath.conf \
         tmp/dnsmasq.d/wayhop-dns.conf tmp/dnsmasq.guest.d/wayhop-dns.conf etc/dnsmasq.d/wayhop-dns.conf var/run/dnsmasq/forward.wayhop-dns; do
  [ -e "$ROOT/$f" ] && left="$left $f"
done
if [ -z "$left" ]; then ok "every fast-path snippet and the RAM copy removed"; else bad "snippets left:$left"; fi
if [ -f "$ROOT/tmp/dnsmasq.d/other.conf" ] && [ -f "$ROOT/var/run/dnsmasq/dnsmasq.cfg01411c.pid" ]; then
  ok "foreign dnsmasq files kept"; else bad "foreign dnsmasq files kept"; fi
if [ "$(tr '\n' ' ' < "$IP_STATE/uci.server")" = "/lan.example/192.168.50.1 " ]; then
  ok "both loopback forwards to WayHop's port removed, split DNS kept"; else bad "server list" "$(cat "$IP_STATE/uci.server")"; fi
if [ "$(cat "$IP_STATE/uci.noresolv")" = 0 ]; then ok "noresolv off: no other upstream"; else bad "noresolv off"; fi
if grep -q '^uci commit dhcp' "$STUB_LOG"; then ok "dhcp committed"; else bad "dhcp committed"; fi
if [ "$(grep -c '^dnsmasq restart' "$STUB_LOG")" = 1 ]; then ok "dnsmasq restarted once"; else bad "dnsmasq restarted once" "$(cat "$STUB_LOG")"; fi

echo "== DNS: another upstream remains, and a sing-box of the operator's own runs =="
seed; mkroot root3
mkdir -p "$ROOT/proc/77"; echo sing-box > "$ROOT/proc/77/comm"
printf '%s\n' '1.1.1.1' '::1#5354' '127.0.0.1#53' > "$IP_STATE/uci.server"
echo 1 > "$IP_STATE/uci.noresolv"
run_uninstall || bad "uninstall exits 0" "$(cat "$WORK/out")"
if [ "$(cat "$IP_STATE/uci.server")" = "$(printf '1.1.1.1\n127.0.0.1#53')" ]; then ok "the ::1 forward removed, 1.1.1.1 and 127.0.0.1#53 kept"; else bad "server list" "$(cat "$IP_STATE/uci.server")"; fi
if [ -f "$IP_STATE/nft-sing-box" ]; then ok "a running sing-box keeps its table"; else bad "a running sing-box keeps its table"; fi
if [ -f "$ROOT/etc/nftables.d/0-sing-box-auto-redirect.nft" ]; then ok "a running sing-box keeps its firewall file"; else bad "a running sing-box keeps its firewall file"; fi
if [ "$(cat "$IP_STATE/uci.noresolv")" = 1 ]; then ok "noresolv kept: another upstream"; else bad "noresolv kept"; fi
seed; TUN=tun7; mkroot root3b; TUN=
run_uninstall || bad "uninstall exits 0" "$(cat "$WORK/out")"
if [ -f "$ROOT/etc/nftables.d/0-sing-box-auto-redirect.nft" ]; then ok "another program's sing-box firewall file kept"; else bad "another program's sing-box firewall file kept"; fi

echo "== the service takes a while to stop, and its core with it =="
cat > "$STUBS/sleep" <<'EOS'
#!/bin/sh
printf 'sleep %s\n' "$*" >> "$STUB_LOG"
[ -n "${STOPS:-}" ] && [ "$(grep -c '^sleep' "$STUB_LOG")" -ge 2 ] && rm -rf "$STOPS"/proc/[0-9]*
exit 0
EOS
chmod +x "$STUBS/sleep"
seed; mkroot root3c
printf '#!/bin/sh\necho "wayhop $*" >> "$STUB_LOG"\n' > "$ROOT/etc/init.d/wayhop"; chmod +x "$ROOT/etc/init.d/wayhop"
mkdir -p "$ROOT/proc/77" "$ROOT/proc/78"; echo sing-box > "$ROOT/proc/77/comm"; echo wayhop > "$ROOT/proc/78/comm"
export STOPS="$ROOT"
run_uninstall || bad "uninstall exits 0" "$(cat "$WORK/out")"
if [ -f "$IP_STATE/nft-sing-box" ] || [ -f "$ROOT/etc/nftables.d/0-sing-box-auto-redirect.nft" ]; then
  bad "the core that was going with the service was taken for another's" "$(cat "$WORK/out")"; else ok "WayHop's own core is waited for, and its table and firewall file go"; fi
seed; mkroot root3d
printf '#!/bin/sh\necho "wayhop $*" >> "$STUB_LOG"\n' > "$ROOT/etc/init.d/wayhop"; chmod +x "$ROOT/etc/init.d/wayhop"
mkdir -p "$ROOT/proc/78"; echo wayhop > "$ROOT/proc/78/comm"
export STOPS=
run_uninstall || bad "uninstall exits 0" "$(cat "$WORK/out")"
if grep -q 'still running after 25s' "$WORK/out"; then ok "a service that does not stop is said, and the rest goes on"; else bad "a service that does not stop" "$(cat "$WORK/out")"; fi

echo "== DNS: nothing of WayHop's =="
seed; mkroot root4
rm -f "$IP_STATE/nft-wayhop_dns" "$ROOT/tmp/dnsmasq.d/wayhop-fastpath.conf" "$ROOT/tmp/dnsmasq.guest.d/wayhop-fastpath.conf" \
  "$ROOT/etc/dnsmasq.d/wayhop-fastpath.conf" "$ROOT/var/run/dnsmasq/nftset.wayhop-fastpath" \
  "$ROOT/srv/cd/wayhop-fastpath.conf" "$ROOT/etc/wayhop/config.json" "$ROOT"/tmp/dnsmasq*.d/wayhop-dns.conf \
  "$ROOT/etc/dnsmasq.d/wayhop-dns.conf" "$ROOT/var/run/dnsmasq/forward.wayhop-dns"
printf '%s\n' '127.0.0.1#5354' > "$IP_STATE/uci.server"   # without a config WayHop's port is 5353
echo 1 > "$IP_STATE/uci.noresolv"
run_uninstall || bad "uninstall exits 0" "$(cat "$WORK/out")"
if [ "$(cat "$IP_STATE/uci.server")" = '127.0.0.1#5354' ]; then ok "a forward to another port kept"; else bad "forward kept"; fi
if grep -q '^dnsmasq restart' "$STUB_LOG"; then bad "dnsmasq not restarted"; else ok "dnsmasq not restarted"; fi

if [ -f "$ROOT/lib/upgrade/keep.d/wayhop" ]; then ok "the config is kept, so its sysupgrade entry is too"; else bad "the kept config lost its sysupgrade entry"; fi

echo "== --purge leaves nothing of WayHop's =="
seed; mkroot root5
run_uninstall --purge --yes || bad "uninstall --purge exits 0" "$(cat "$WORK/out")"
left="$(find "$ROOT" -name '*wayhop*')"
if [ -z "$left" ]; then ok "no file of WayHop's left"; else bad "files left" "$left"; fi
if [ -f "$ROOT/lib/upgrade/keep.d/other" ]; then ok "another package's sysupgrade entry kept"; else bad "another package's sysupgrade entry removed"; fi

echo
echo "openwrt uninstall: $PASS checks passed, $FAIL failed"
[ "$FAIL" = 0 ]
