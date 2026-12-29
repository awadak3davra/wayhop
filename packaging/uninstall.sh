#!/bin/sh
# WayHop (wayhop) uninstaller for Entware / Keenetic.
#
# Stops the service, switches WayHop's routing off and removes it from the router, then removes
# the binary, init script and the single rolling backup. By DEFAULT it KEEPS your config + runtime state (/opt/etc/wayhop,
# /opt/var/wayhop); pass --purge to delete those too.
#
#   sh ./uninstall.sh              # remove binary + service, keep config/data
#   sh ./uninstall.sh --purge      # also remove config + runtime state
#   sh ./uninstall.sh --keep-config  # explicitly keep config (the default)
#
# Idempotent + safe to re-run (every removal is guarded; never errors if a path
# is already gone). Only WayHop's own paths are touched -- shared deps
# (ip/ipset/iptables/sing-box) are NEVER removed. POSIX sh / busybox-safe.

# --- paths -----------------------------------------------------------------
# WAYHOP_TEST_ROOT prefixes every file path (packaging/test/uninstall_harness.sh runs the script
# against a temporary tree); unset on a router, so every path is the real one.
R="${WAYHOP_TEST_ROOT:-}"
INITD="$R/opt/etc/init.d"
SBIN="$R/opt/sbin"
ETC="$R/opt/etc/wayhop"
VAR="$R/opt/var/wayhop"
INIT="$INITD/S99wayhop"
BINARY="$SBIN/wayhop"
BACKUP="$SBIN/wayhop.bak"
# Entware dnsmasq, whose upstream chain the DNS page can write (internal/nativedns/chain.go).
DNS_MAIN="$R/opt/etc/dnsmasq.conf"
DNS_UP="$R/opt/etc/dnsmasq.d/00-upstream.conf"
DNS_BIN="$R/opt/sbin/dnsmasq"
DNS_INIT="$R/opt/etc/init.d/S56dnsmasq"
DNS_KEPT="$VAR/native-dns"
# The policy plane's files (internal/server/applykeeneticpbrhook.go): the hook NDM runs after every
# firewall rebuild, the sets it restores at boot, the learned kill-switch members, the dnsmasq file.
NDM_HOOK="$R/opt/etc/ndm/netfilter.d/50-wayhop-policy.sh"
NDM_SETS="$R/opt/etc/ndm/wayhop-policy.ipset"
NDM_LEARNED="$R/opt/etc/ndm/wayhop-learned.ipset"
POLICY_CONF="$R/opt/etc/dnsmasq.d/wayhop-policy.conf"

# --- output helpers (colour only on a TTY) ---------------------------------
if [ -t 1 ]; then
  C_R='\033[31m'; C_G='\033[32m'; C_Y='\033[33m'; C_B='\033[36m'; C_D='\033[2m'; C_0='\033[0m'
else
  C_R=''; C_G=''; C_Y=''; C_B=''; C_D=''; C_0=''
fi
say()  { printf '%b[wayhop]%b %s\n' "$C_B" "$C_0" "$*"; }
ok()   { printf '  %b+%b %s\n' "$C_G" "$C_0" "$*"; }
info() { printf '  %b·%b %s\n' "$C_D" "$C_0" "$*"; }
warn() { printf '  %b!%b %s\n' "$C_Y" "$C_0" "$*"; }
hdr()  { printf '\n%b== %s ==%b\n' "$C_B" "$*" "$C_0"; }
die()  { printf '%b[wayhop] ERROR:%b %s\n' "$C_R" "$C_0" "$*" >&2; exit 1; }

usage() {
  cat <<'USAGE'
WayHop uninstaller for Entware / Keenetic.

Usage: sh ./uninstall.sh [options]

Options:
      --purge        also delete config + runtime state (/opt/etc/wayhop,
                     /opt/var/wayhop) -- this removes your saved connections
      --keep-config  keep config + runtime state (this is the default)
  -y, --yes          assume "yes" to the purge confirmation (non-interactive)
  -h, --help         show this help and exit

By default config/data are KEPT so you can reinstall without losing your setup.
WayHop's routing is switched off first (`wayhop routing-off`), which also removes the
tunnels WayHop created in the router's configuration; its kernel rules are then removed by name.
If the DNS page set dnsmasq's upstream chain, dnsmasq is put back as it was before.
Shared dependencies (ip/ipset/iptables/sing-box) are never removed.
USAGE
  exit 0
}

# --- argument parsing ------------------------------------------------------
PURGE=0
ASSUME=""
while [ $# -gt 0 ]; do
  case "$1" in
    --purge)        PURGE=1 ;;
    --keep-config)  PURGE=0 ;;
    -y|--yes)       ASSUME=yes ;;
    -h|--help)      usage ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
  shift
done

# confirm "question" -> 0 = yes, 1 = no (honours -y and no-TTY: default NO)
confirm() {
  q="$1"
  if [ "$ASSUME" = yes ]; then printf '%s %b[auto-yes]%b\n' "$q" "$C_D" "$C_0"; return 0; fi
  if [ ! -t 0 ]; then printf '%s %b[no TTY, default no]%b\n' "$q" "$C_D" "$C_0"; return 1; fi
  printf '%s [y/N] ' "$q"; read -r ans
  case "$ans" in [Yy]*) return 0 ;; *) return 1 ;; esac
}

say "WayHop uninstaller (Entware / Keenetic)"

# When purging interactively, confirm first so the run is predictable.
if [ "$PURGE" = 1 ]; then
  if [ -d "$ETC" ] || [ -d "$VAR" ]; then
    warn "--purge will DELETE your config + saved connections:"
    [ -d "$ETC" ] && info "$ETC"
    [ -d "$VAR" ] && info "$VAR"
    if ! confirm "Really delete config + runtime state?"; then
      PURGE=0
      info "purge cancelled -- config will be kept"
    fi
  fi
fi

# ===========================================================================
# 1. STOP the service BEFORE removing anything
# ===========================================================================
hdr "Service"
if [ -x "$INIT" ]; then
  say "stopping service"
  "$INIT" stop 2>/dev/null || true
  ok "service stopped"
else
  info "no init script at $INIT (already removed?)"
fi

# ===========================================================================
# 1a. ROUTING OFF: the panel's own routing switch, run by the binary with the daemon stopped
#     (`wayhop routing-off`, internal/server/uninstallrouting.go). It is the only part that knows
#     what WayHop applied: the policy plane's teardown program, the NDM routes and `ip global`
#     ladder, the DNS page's chain, and the NDM interfaces WayHop created, which it removes and
#     saves. Interfaces it did not create are never touched. The shell steps below run either way:
#     after it they find nothing, and without it (no binary, no config, a failure) they remove the
#     kernel side by name.
# ===========================================================================
hdr "Routing"
if [ -x "$BINARY" ] && { [ -f "$ETC/config.json" ] || [ -s "$ETC/config.json.good" ]; }; then
  say "switching WayHop's routing off"
  if _ro_out="$("$BINARY" --config "$ETC/config.json" routing-off 2>&1)"; then
    ok "routing switched off; the tunnels WayHop created were removed from the router's configuration"
  else
    warn "WayHop could not switch its routing off: $(printf '%s\n' "$_ro_out" | tail -n 1)"
    warn "the kernel side is removed below; tunnels and routes WayHop added in the router's configuration may remain"
  fi
else
  info "no WayHop binary or config to switch routing off with: removing the kernel side by name"
fi

# ===========================================================================
# 1b. NETWORK RULES: tear down ONLY WayHop's own kernel routing (the NDM hook first, so a firewall
#     rebuild cannot put anything back, then its iptables rules and chains, its ipsets, its fwmark ip
#     rules in both families and the tables they used, and its dnsmasq file). Never touches a
#     foreign table/rule. Idempotent.
#     (The daemon deliberately LEAVES its kernel plane up across a service restart/upgrade so
#     routing never drops while the panel binary is swapped — uninstall is where it is removed.)
# ===========================================================================
hdr "Network rules"
CLEANED=0
if command -v nft >/dev/null 2>&1 && nft list table inet wayhop_pbr >/dev/null 2>&1; then
  if nft delete table inet wayhop_pbr 2>/dev/null; then ok "removed nft table inet wayhop_pbr"; CLEANED=1; fi
fi
# The hook first: NDM runs it after every firewall rebuild, and it would put back all of the rest.
# Its check-then-add lines (`T -C CHAIN SPEC 2>/dev/null || T -A CHAIN SPEC`) are exactly the rules it
# adds to chains NDM owns (the jumps to WayHop's chains, the DNS redirect and refusals, NAT, MSS
# clamping): each is deleted below, every copy, before the file goes. Lines with a variable are skipped.
HOOK_DELS=""
if [ -f "$NDM_HOOK" ]; then
  HOOK_DELS="$(sed -n 's/^[[:space:]]*\(ip6\{0,1\}tables \(-t [a-z]* \)\{0,1\}\)-C \([A-Za-z0-9_]* [^$]*\) 2>\/dev\/null || .*/\1-D \3/p' "$NDM_HOOK")"
  if rm -f "$NDM_HOOK"; then ok "removed the NDM firewall hook $NDM_HOOK"; CLEANED=1
  else warn "could not remove $NDM_HOOK: NDM's next firewall rebuild will put WayHop's routing back"; fi
fi
if [ -n "$HOOK_DELS" ]; then
  while IFS= read -r _d; do
    [ -n "$_d" ] || continue
    _n=0
    # shellcheck disable=SC2086  # the rule is split into the tool's arguments on purpose
    while [ "$_n" -lt 16 ] && $_d 2>/dev/null; do _n=$((_n+1)); CLEANED=1; done
  done <<EOF_HOOK
$HOOK_DELS
EOF_HOOK
fi
# WayHop's own chains (internal/pbr: WR_PREROUTING and the restore fallback's _S staging copy, the
# hand-off's _HO pair, FakeIP's WH_FAKEIP in nat): any jump left to one goes, then the chain.
wh_drop_chain() { # TOOL TABLE CHAIN
  command -v "$1" >/dev/null 2>&1 || return 0
  "$1" -t "$2" -S 2>/dev/null | grep -E -- "-j $3( |\$)" | sed 's/^-A /-D /' | while IFS= read -r _j; do
    # shellcheck disable=SC2086
    "$1" -t "$2" $_j 2>/dev/null
  done
  if "$1" -t "$2" -F "$3" 2>/dev/null; then
    "$1" -t "$2" -X "$3" 2>/dev/null && CLEANED=1
  fi
  return 0
}
for _t in iptables ip6tables; do
  for _c in WR_PREROUTING WR_PREROUTING_S WR_PREROUTING_HO WR_PREROUTING_HO_S; do wh_drop_chain "$_t" mangle "$_c"; done
done
wh_drop_chain iptables nat WH_FAKEIP
# The sets: the names the boot restore file and the learned file create, and the live sets named as
# internal/pbr names them (wr_/wd_ + zone + _4, _6, _s4, _s6). After the rules: a set still referenced
# cannot be destroyed.
if command -v ipset >/dev/null 2>&1; then
  _sets="$(cat "$NDM_SETS" "$NDM_LEARNED" 2>/dev/null | sed -n 's/^create \([^ ]*\) .*/\1/p')
$(ipset list -n 2>/dev/null | grep -E '^w[rd]_[A-Za-z0-9_.-]+_s?[46]$')"
  for _s in $(printf '%s\n' "$_sets" | sort -u); do
    ipset destroy "$_s" 2>/dev/null && CLEANED=1
  done
fi
for _f in "$NDM_SETS" "$NDM_LEARNED"; do
  [ -e "$_f" ] && rm -f "$_f" && CLEANED=1
done
# The dnsmasq file that fills those sets and sends kill-switched names to WayHop's resolver: left in
# place, dnsmasq keeps forwarding those names to a port nothing answers on.
POLICY_DNS=0
if [ -e "$POLICY_CONF" ]; then
  if rm -f "$POLICY_CONF"; then ok "removed $POLICY_CONF"; CLEANED=1; POLICY_DNS=1
  else warn "could not remove $POLICY_CONF"; fi
fi
# The panel's own name (wayhop.lan) in Entware's dnsmasq: routing-off removes it, and this does when
# there was no binary to run.
if [ -e "${POLICY_CONF%/*}/wayhop-panel.conf" ]; then
  if rm -f "${POLICY_CONF%/*}/wayhop-panel.conf"; then ok "removed the panel's name from dnsmasq"; CLEANED=1; POLICY_DNS=1
  else warn "could not remove ${POLICY_CONF%/*}/wayhop-panel.conf"; fi
fi
# WayHop's ip rules, told apart the way the daemon's own sweep tells them (internal/pbr:
# sweep.go SweepStrandedRules, backstop.go foreignRulePrefs) with its fixed defaults (pbr.go
# withDefaults: RulePref 150, TableBase 151, mark mask 0x00ff0000; the server never overrides them):
#   - a fwmark rule whose mask is WayHop's (0xff0000, optionally with the hand-off bits 0x10000000 /
#     0x20000000) and whose numeric table is WayHop's: egress tables 151.., backstop 407 (base+256),
#     hand-off 408/409, the large lists' tables 411..442 (base+260, at most 32), at priority 2..450
#     (the backstop is placed ahead of NDM's policy rules, down to 2; the stage copies end at
#     RulePref+299);
#   - in the band below RulePref (86..149): a `to <cidr> lookup main` pin with or without WayHop's
#     mask (the private excludes 147..149, the unpin carve-out) and the hand-off return blackhole;
#   - the kill switch's fail-closed rule, `fwmark <mark>/0xff0000 type blackhole` at RulePref+300;
#   - the NDM policy backstop, `fwmark <NDM's mark> type blackhole` (no mask) at RulePref-4 (146);
#   - the device-scoped direct mark 0xfe0000/0xff0000 -> main at RulePref and above.
# A rule must start "from all" and carry no selector WayHop never writes. BusyBox prints a blackhole
# rule as `lookup main blackhole` and takes it back only as `type blackhole`. Each rule is deleted by
# its full selector AND priority, so a foreign rule at the same priority (NDM's access policies sit at
# 100-109 with marks of their own) is never the one removed; only tables a deleted rule pointed at
# are flushed.
WH_RULE_PREF=150; WH_TABLE_BASE=151; WH_TABLE_MAX=442; WH_PREF_MAX=450
wayhop_rules() { # FAMILY -> "R <ip rule del args>" per WayHop rule, "T <table>" per table it used
  ip "$1" rule show 2>/dev/null | awk -v rp="$WH_RULE_PREF" -v tb="$WH_TABLE_BASE" -v tmax="$WH_TABLE_MAX" -v pmax="$WH_PREF_MAX" '
    function num(s,   n, i, c) {
      s = tolower(s)
      if (s ~ /^[0-9]+$/) return s + 0
      if (s !~ /^0x[0-9a-f]+$/) return -1
      n = 0
      for (i = 3; i <= length(s); i++) { c = index("0123456789abcdef", substr(s, i, 1)); n = n * 16 + c - 1 }
      return n
    }
    {
      if ($1 !~ /^[0-9]+:$/) next
      p = substr($1, 1, length($1) - 1) + 0
      if ($2 != "from" || $3 != "all") next
      iif = ""; to = ""; fw = ""; tbl = ""; bh = 0; sup = ""; bad = 0
      for (i = 4; i <= NF; i++) {
        t = $i
        if (t == "iif" || t == "dev") iif = $(++i)
        else if (t == "to") to = $(++i)
        else if (t == "fwmark") fw = $(++i)
        else if (t == "lookup" || t == "table") tbl = $(++i)
        else if (t == "blackhole") bh = 1
        else if (t == "suppress_prefixlength") sup = $(++i)
        else if (t == "proto") i++
        else if (t ~ /^\[.*\]$/) continue
        else bad = 1
      }
      if (bad || p < 2 || p > pmax) next
      # a blackhole names no table to iproute2 and "main" to BusyBox
      if (bh && tbl != "" && tbl != "main") next
      mark = -1; mask = -1; lo = -1; hi = -1; bare = 0
      if (fw != "") {
        nf = split(fw, mm, "/")
        if (nf == 1) {
          mark = num(fw); bare = 1
          if (mark < 0) next
        } else if (nf == 2) {
          mark = num(mm[1]); mask = num(mm[2])
          if (mark < 0 || mask <= 0) next
          lo = mask % 16777216; hi = int(mask / 16777216)
          # only WayHop mask bits: the egress byte whole or not at all, plus the hand-off bits
          if (mask % 65536 != 0 || (lo != 0 && lo != 16711680) || (hi != 0 && hi != 16 && hi != 32 && hi != 48)) next
        } else next
      }
      band = (p >= rp - 64 && p < rp)
      ours = 0; flush = ""
      if (bare) {
        if (bh && p == rp - 4 && to == "" && iif == "" && sup == "") ours = 1
      } else if (tbl ~ /^[0-9]+$/ && fw != "" && !bh && sup == "") {
        n = tbl + 0
        if (n >= tb && n <= tmax && (n < 253 || n > 255)) { ours = 1; flush = n }
      } else if (tbl == "main" && to != "" && band && !bh && iif == "") {
        ours = 1
      } else if (tbl == "main" && fw != "" && to == "" && !bh && iif == "" && sup == "" && mark == 16646144 && lo == 16711680 && p >= rp) {
        ours = 1
      } else if (bh && fw != "" && band && to == "" && iif == "" && (hi == 16 || hi == 48)) {
        ours = 1
      } else if (bh && fw != "" && p == rp + 300 && to == "" && iif == "" && lo == 16711680 && hi == 0) {
        ours = 1
      }
      if (!ours) next
      a = "priority " p
      if (iif != "") a = a " iif " iif
      if (to != "") a = a " to " to
      if (fw != "") a = a " fwmark " fw
      if (bh) a = a " type blackhole"; else a = a " table " tbl
      if (sup != "") a = a " suppress_prefixlength " sup
      print "R " a
      if (flush != "") print "T " flush
    }'
}
if command -v ip >/dev/null 2>&1; then
  # Both families: the daemon installs IPv4 AND IPv6 (ip -6) rules and routes.
  for _fam in -4 -6; do
    _tables=""; _pass=0
    # A rule can exist twice (a make-before-break copy left by a killed rewrite): re-read and delete
    # until a pass finds none, capped so a rule the kernel refuses to delete cannot loop forever.
    while [ "$_pass" -lt 4 ]; do
      _pass=$((_pass+1)); _found=0
      _list="$(wayhop_rules "$_fam")"
      [ -n "$_list" ] || break
      while IFS=' ' read -r _k _rest; do
        case "$_k" in
          R) # shellcheck disable=SC2086  # the selector is split into ip's arguments on purpose
             if ip "$_fam" rule del $_rest 2>/dev/null; then CLEANED=1; _found=1; fi ;;
          T) case " $_tables " in *" $_rest "*) ;; *) _tables="$_tables $_rest" ;; esac ;;
        esac
      done <<EOF_RULES
$_list
EOF_RULES
      [ "$_found" = 1 ] || break
    done
    for _t in $_tables; do
      ip "$_fam" route flush table "$_t" 2>/dev/null && CLEANED=1
    done
  done
fi
# What only RAM remembers: the kill switch's stamps (its hook writes them, so after the hook) and the
# work directory. The update log stays.
rm -rf "$R/tmp/wayhop" "$R/tmp/wayhop-policy-hook.stamp" "$R/tmp/wayhop-backstop.ready" "$R/tmp/wayhop-backstop.ready."*
if [ "$POLICY_DNS" = 1 ] && [ -x "$DNS_INIT" ]; then
  if "$DNS_INIT" restart >/dev/null 2>&1; then ok "dnsmasq restarted without WayHop's policy file"
  else warn "could not restart dnsmasq: run $DNS_INIT restart"; fi
fi
if [ "$CLEANED" = 1 ]; then ok "WayHop routing rules cleared"; else info "no WayHop routing rules present (already clean)"; fi

# ===========================================================================
# 1c. ROUTER DNS: if the DNS page wrote dnsmasq's upstream chain, put dnsmasq back as it was.
#     The chain can name WayHop's own resolver and tunnels WayHop ran, which stop answering once
#     the service is gone: left in place it leaves the LAN without DNS, and after --purge nothing
#     remembers what was there before. This is the page's own Restore (nativedns/chain.go) in sh:
#     the moved lines return to the main config as it is now, 00-upstream.conf returns to what it
#     held before the first write or goes, dnsmasq checks the result, and on a refusal both files
#     go back as they were and nothing is restarted. A dnsmasq WayHop never wrote is not touched.
# ===========================================================================
hdr "Router DNS"
DNS_LEFT=0   # 1 = the chain could not be put back and is still what dnsmasq runs
# dns_chain_ours FILE -> 0 when FILE is a chain the DNS page wrote (its first line says so)
dns_chain_ours() {
  [ -f "$1" ] || return 1
  _first=""
  IFS= read -r _first < "$1" 2>/dev/null || :
  case "$_first" in "# Set on WayHop's DNS page."*) return 0 ;; esac
  return 1
}
DNS_MARKED=0
if [ -f "$DNS_MAIN" ] && grep -q -e '^# wayhop-moved: ' -e '^# wayhop-added: the upstream chain lives in this directory$' "$DNS_MAIN" 2>/dev/null; then
  DNS_MARKED=1
fi
if [ "$DNS_MARKED" = 1 ] || dns_chain_ours "$DNS_UP"; then
  _dt="$(mktemp -d 2>/dev/null)" || _dt=""
  if [ -z "$_dt" ]; then
    _dt="${TMPDIR:-/tmp}/wayhop-dns.$$"
    mkdir "$_dt" 2>/dev/null || _dt=""
  fi
  if [ -z "$_dt" ] || [ ! -d "$_dt" ]; then
    warn "no temporary directory, so dnsmasq's upstream chain was left as WayHop set it ($DNS_UP)"
    DNS_LEFT=1
  else
    _had_main=0; _had_up=0; _dns_ok=1; _dns_changed=0
    if [ -f "$DNS_MAIN" ]; then cp -p "$DNS_MAIN" "$_dt/main" && _had_main=1 || _dns_ok=0; fi
    if [ -f "$DNS_UP" ]; then cp -p "$DNS_UP" "$_dt/up" && _had_up=1 || _dns_ok=0; fi
    if [ "$_dns_ok" = 1 ]; then
      _dns_changed=1
      # 00-upstream.conf: what it held before the first write; gone when the file there is WayHop's
      if [ -f "$DNS_KEPT/00-upstream.conf.orig" ] && ! dns_chain_ours "$DNS_KEPT/00-upstream.conf.orig"; then
        cat "$DNS_KEPT/00-upstream.conf.orig" > "$DNS_UP" || _dns_ok=0
      elif dns_chain_ours "$DNS_UP" || [ -f "$DNS_KEPT/dnsmasq.conf.orig" ]; then
        rm -f "$DNS_UP" || _dns_ok=0
      fi
    fi
    # main config: the moved lines return; the conf-dir WayHop added (its note and the line after) goes
    if [ "$_dns_ok" = 1 ] && [ "$_had_main" = 1 ]; then
      if sed -e '/^# wayhop-added: the upstream chain lives in this directory$/{$!N;d;}' \
             -e 's/^# wayhop-moved: //' "$_dt/main" > "$_dt/main.new"; then
        cat "$_dt/main.new" > "$DNS_MAIN" || _dns_ok=0
      else
        _dns_ok=0
      fi
    fi
    if [ "$_dns_ok" = 1 ] && [ -x "$DNS_BIN" ] && ! "$DNS_BIN" --test -C "$DNS_MAIN" >/dev/null 2>&1; then
      _dns_ok=0
    fi
    if [ "$_dns_ok" = 1 ]; then
      ok "dnsmasq's upstreams put back as they were before WayHop's DNS page"
      if [ "$PURGE" != 1 ] && [ "$_had_up" = 1 ] && [ -d "$VAR" ]; then
        mkdir -p "$DNS_KEPT" 2>/dev/null && cp "$_dt/up" "$DNS_KEPT/00-upstream.conf.at-uninstall" 2>/dev/null \
          && info "the chain as it was is kept in $DNS_KEPT/00-upstream.conf.at-uninstall"
      fi
      rm -f "$DNS_KEPT/dnsmasq.conf.orig" "$DNS_KEPT/00-upstream.conf.orig"
      if [ -x "$DNS_INIT" ]; then
        if "$DNS_INIT" restart >/dev/null 2>&1; then ok "dnsmasq restarted"
        else warn "could not restart dnsmasq: run $DNS_INIT restart"; fi
      fi
    else
      # Only what this step changed goes back: with no copy taken, nothing was touched.
      if [ "$_dns_changed" = 1 ]; then
        [ "$_had_main" = 1 ] && cat "$_dt/main" > "$DNS_MAIN"
        if [ "$_had_up" = 1 ]; then cat "$_dt/up" > "$DNS_UP"; else rm -f "$DNS_UP"; fi
      fi
      warn "dnsmasq's upstream chain could not be put back, so it was left as WayHop set it ($DNS_UP)"
      warn "its rows may stop answering now that WayHop is gone: check DNS on the LAN"
      DNS_LEFT=1
    fi
    rm -rf "$_dt"
  fi
else
  info "dnsmasq's upstreams were not set by WayHop"
fi

# ===========================================================================
# 2. REMOVE binary, init script (the 'S' autostart entry = the boot hook on
#    Entware) and the single rolling backup. Each removal is guarded.
# ===========================================================================
hdr "Remove"
REMOVED=""
for f in "$INIT" "$BINARY" "$BACKUP" "$BACKUP.gz"; do
  if [ -e "$f" ]; then
    if rm -f "$f"; then ok "removed $f"; REMOVED="$REMOVED $f"
    else warn "could not remove $f"; fi
  else
    info "$f already absent"
  fi
done
# stray staging artifacts from an interrupted install or panel self-update
for f in "$SBIN/wayhop.new" "$SBIN/wayhop.bak.new" "$SBIN/wayhop.bak.gz.new" "$SBIN/wayhop.bak.tmp" \
         "$SBIN/wayhop.rb" "$SBIN/.wayhop.new" "$INIT.new"; do
  if [ -e "$f" ]; then
    if rm -f "$f"; then ok "removed $f (stale staging file)"
    else warn "could not remove $f (stale staging file)"; fi
  fi
done
[ -z "$REMOVED" ] && info "nothing to remove (WayHop binary/service not present)"

# ===========================================================================
# 3. CONFIG + DATA: purge on request, otherwise keep
# ===========================================================================
hdr "Config + data"
if [ "$PURGE" = 1 ]; then
  for d in "$ETC" "$VAR"; do
    if [ "$d" = "$VAR" ] && [ "$DNS_LEFT" = 1 ] && [ -d "$DNS_KEPT" ]; then
      # dnsmasq still runs WayHop's chain, and this directory holds the only copy of the files
      # from before it. Purging it would leave nothing to put back, by hand or after a reinstall.
      DNS_KEPT_BACK=1
      if [ -L "$VAR" ]; then
        # A linked data directory is purged by removing the link; with the link kept, so is all of it.
        warn "kept $VAR (a link): it holds dnsmasq's files from before WayHop's DNS page, which could not be put back"
      else
        for _e in "$VAR"/* "$VAR"/.[!.]* "$VAR"/..?*; do
          if [ -e "$_e" ] || [ -L "$_e" ]; then
            [ "$_e" = "$DNS_KEPT" ] || rm -rf "$_e" || warn "could not purge $_e"
          fi
        done
        warn "kept $DNS_KEPT: dnsmasq's files from before WayHop's DNS page, which could not be put back"
        info "the rest of $VAR was purged"
      fi
      info "reinstall WayHop and use Restore on its DNS page, or put the files back by hand"
    elif [ -e "$d" ]; then
      if rm -rf "$d"; then ok "purged $d"
      else warn "could not purge $d"; fi
    else
      info "$d already absent"
    fi
  done
else
  KEPT=0
  for d in "$ETC" "$VAR"; do
    if [ -d "$d" ]; then ok "kept $d"; KEPT=1; fi
  done
  [ "$KEPT" = 1 ] && info "(re-run with --purge to delete config + saved connections)"
fi

# ===========================================================================
# 4. SUMMARY
# ===========================================================================
hdr "Done"
if [ "$PURGE" = 1 ] && [ "${DNS_KEPT_BACK:-0}" = 1 ]; then
  say "WayHop removed (binary, service, config + data), except dnsmasq's files from before its DNS page."
elif [ "$PURGE" = 1 ]; then
  say "WayHop fully removed (binary, service, config + data)."
else
  say "WayHop binary + service removed; config kept (use --purge to delete it)."
fi
if [ "$DNS_LEFT" = 1 ]; then
  warn "dnsmasq still runs the upstream chain WayHop wrote: see the Router DNS step above"
fi
info "shared dependencies (ip/ipset/iptables/sing-box) were left untouched."
