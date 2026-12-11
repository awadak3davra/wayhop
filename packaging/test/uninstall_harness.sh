#!/bin/sh
# uninstall_harness.sh — offline test for the WayHop network cleanup in uninstall.sh.
#
# The file-removal steps no-op here (the /opt paths don't exist off-router); mock `nft` + `ip` let us
# assert the network cleanup: it deletes ONLY `nft table inet wayhop_pbr` and EVERY WayHop fwmark ip
# rule (one per egress in a multi-tunnel setup), in BOTH families (ip -4 AND ip -6), plus the tables
# those rules point at — while never touching a foreign table/rule. Run: sh packaging/test/uninstall_harness.sh
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
UNINST="$HERE/../uninstall.sh"
[ -f "$UNINST" ] || { echo "uninstall.sh not found at $UNINST" >&2; exit 1; }

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  PASS %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  FAIL %s\n' "$1"; [ -n "${2:-}" ] && printf '       %s\n' "$2"; return 0; }

WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
MOCKS="$WORK/bin"; mkdir -p "$MOCKS"
export NFT_LOG="$WORK/nft.log" IP_LOG="$WORK/ip.log" IP_STATE="$WORK/state"
mkdir -p "$IP_STATE"

cat > "$MOCKS/nft" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$NFT_LOG"
case "$*" in
  "list table inet wayhop_pbr") [ "${NFT_HAS_WAYHOP:-1}" = 1 ] && exit 0 || exit 1 ;;
  *) exit 0 ;;
esac
EOF
# Family-aware, stateful `ip` mock: the script now calls `ip -4 …` and `ip -6 …`. First arg is the
# family flag; rules live in a per-family file (rules-4 / rules-6) seeded per run. `rule del fwmark M`
# removes the matching line; `route flush table N` is just logged (asserted separately).
cat > "$MOCKS/ip" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$IP_LOG"
FAM="$1"; shift
RULES="$IP_STATE/rules$FAM"
case "$1 $2" in
  "rule show")
    printf '0:\tfrom all lookup local\n'
    [ -f "$RULES" ] && cat "$RULES"
    printf '32766:\tfrom all lookup main\n'
    ;;
  "rule del")
    if [ "$2" = "del" ] && [ "$3" = "fwmark" ] && [ -f "$RULES" ]; then
      grep -v "fwmark $4 " "$RULES" > "$RULES.tmp" 2>/dev/null || : > "$RULES.tmp"
      mv "$RULES.tmp" "$RULES"
    fi ;;
  *) : ;;
esac
EOF
chmod +x "$MOCKS/nft" "$MOCKS/ip"
export PATH="$MOCKS:$PATH"

seed4() { printf '%b' "$1" > "$IP_STATE/rules-4"; }
seed6() { printf '%b' "$1" > "$IP_STATE/rules-6"; }
clear_rules() { : > "$IP_STATE/rules-4"; : > "$IP_STATE/rules-6"; }

echo "== uninstall.sh network-cleanup harness =="

# --- run 1: one WayHop v4 rule + a foreign rule -> WayHop removed, foreign left ---
: > "$NFT_LOG"; : > "$IP_LOG"; clear_rules
seed4 '100:\tfrom all fwmark 0x1234/0xffff lookup 42\n150:\tfrom all fwmark 0x20000/0xff0000 lookup 151\n'
NFT_HAS_WAYHOP=1 sh "$UNINST" </dev/null >"$WORK/out1.txt" 2>&1 || true

grep -q 'delete table inet wayhop_pbr' "$NFT_LOG" && ok "removes nft table inet wayhop_pbr" || bad "nft delete not issued" "$(cat "$NFT_LOG")"
grep -q 'rule del fwmark 0x20000/0xff0000' "$IP_LOG" && ok "removes the WayHop fwmark ip rule" || bad "ip rule del not issued" "$(cat "$IP_LOG")"
if grep -qE 'delete table inet (foreign|[^w]|w[^a])' "$NFT_LOG" || grep -q 'rule del fwmark 0x1234' "$IP_LOG"; then bad "touched a FOREIGN table/rule"; else ok "foreign table/rule untouched"; fi
if grep -E 'delete table' "$NFT_LOG" | grep -qv 'wayhop_pbr'; then bad "deleted a non-wayhop nft table"; else ok "only wayhop_pbr deleted"; fi

# --- run 2: nothing present -> idempotent, no deletes/flushes ---
: > "$NFT_LOG"; : > "$IP_LOG"; clear_rules
NFT_HAS_WAYHOP=0 sh "$UNINST" </dev/null >"$WORK/out2.txt" 2>&1 || true
if grep -q 'delete table' "$NFT_LOG" || grep -q 'rule del' "$IP_LOG" || grep -q 'route flush' "$IP_LOG"; then bad "not idempotent (acted when nothing present)" "$(cat "$NFT_LOG" "$IP_LOG")"; else ok "idempotent: no deletes/flushes when nothing is present"; fi

# --- run 3: THREE v4 egress marks + ONE v6 mark + foreign rules in both families -> ALL WayHop marks
#            removed in BOTH families, ALL their tables flushed, foreigns untouched ---
: > "$NFT_LOG"; : > "$IP_LOG"; clear_rules
seed4 '90:\tfrom all fwmark 0xffff/0xffff lookup 7\n150:\tfrom all fwmark 0x10000/0xff0000 lookup 151\n151:\tfrom all fwmark 0x20000/0xff0000 lookup 152\n152:\tfrom all fwmark 0x30000/0xff0000 lookup 153\n'
seed6 '95:\tfrom all fwmark 0xaaaa/0xffff lookup 9\n150:\tfrom all fwmark 0x10000/0xff0000 lookup 151\n'
NFT_HAS_WAYHOP=1 sh "$UNINST" </dev/null >"$WORK/out3.txt" 2>&1 || true
_miss=""
for m in 0x10000 0x20000 0x30000; do grep -q "rule del fwmark $m/0xff0000" "$IP_LOG" || _miss="$_miss $m"; done
[ -z "$_miss" ] && ok "removes EVERY v4 egress mark (0x10000/0x20000/0x30000)" || bad "missed v4 egress mark(s):$_miss" "$(cat "$IP_LOG")"
_tmiss=""
for t in 151 152 153; do grep -q "route flush table $t" "$IP_LOG" || _tmiss="$_tmiss $t"; done
[ -z "$_tmiss" ] && ok "flushes EVERY per-egress table (151/152/153)" || bad "missed table flush(es):$_tmiss" "$(cat "$IP_LOG")"
if grep -q '\-6 rule del fwmark 0x10000/0xff0000' "$IP_LOG" && grep -q '\-6 route flush table 151' "$IP_LOG"; then ok "tears down the IPv6 plane too (ip -6 rule del + route flush)"; else bad "IPv6 plane NOT torn down" "$(grep -- '-6' "$IP_LOG")"; fi
if grep -q 'rule del fwmark 0xffff/0xffff' "$IP_LOG" || grep -q 'rule del fwmark 0xaaaa/0xffff' "$IP_LOG"; then bad "touched a foreign (0xffff mask) rule"; else ok "foreign masks (v4 0xffff + v6 0xaaaa) left alone"; fi

# ---------------------------------------------------------------------------------------------
# Router DNS: the dnsmasq upstream chain the DNS page writes is put back at uninstall. These runs
# use a copy of the script with /opt moved under a sandbox, a stub dnsmasq and a stub init script.
# ---------------------------------------------------------------------------------------------
echo "== uninstall.sh router-DNS harness =="
ROOT="$WORK/root"
SANDBOXED="$WORK/uninstall-sandboxed.sh"
sed "s#/opt/#$ROOT/opt/#g" "$UNINST" > "$SANDBOXED"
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
dns_run() { NFT_HAS_WAYHOP=0 sh "$SANDBOXED" "$@" </dev/null >"$WORK/dns-out.txt" 2>&1 || true; }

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

printf '\n%s passed, %s failed\n' "$PASS" "$FAIL"
[ "$FAIL" = 0 ]
