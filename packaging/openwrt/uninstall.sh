#!/bin/sh
# WayHop (wayhop) uninstaller for OpenWrt (procd).
#
# Stops + disables the procd service (removes the boot symlink) BEFORE removing
# the binary, init script and the single rolling backup. By DEFAULT it KEEPS
# your config + runtime state (/etc/wayhop, /var/lib/wayhop); pass --purge
# to delete those too.
#
#   sh ./uninstall.sh              # stop+disable service, remove binary, keep config
#   sh ./uninstall.sh --purge      # also remove config + runtime state
#   sh ./uninstall.sh --keep-config  # explicitly keep config (the default)
#
# Idempotent + safe to re-run (every removal is guarded; never errors if a path
# is already gone). Only WayHop's own paths are touched -- shared deps
# (ip/ipset/iptables/nft/sing-box) are NEVER removed. POSIX sh / busybox-safe.

# --- native OpenWrt paths --------------------------------------------------
# WAYHOP_TEST_ROOT prefixes every file path (packaging/test/openwrt_uninstall.sh runs the script
# against a temporary tree); unset on a router, so every path is the real one.
R="${WAYHOP_TEST_ROOT:-}"
SBIN="$R/usr/sbin"
INITD="$R/etc/init.d"
ETC="$R/etc/wayhop"
VAR="$R/var/lib/wayhop"
INIT="$INITD/wayhop"
BINARY="$SBIN/wayhop"
BACKUP="$SBIN/wayhop.bak"
BACKUP_GZ="$SBIN/wayhop.bak.gz"   # the rollback copy, where the overlay was too full for a plain one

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
WayHop uninstaller for OpenWrt (procd).

Usage: sh ./uninstall.sh [options]

Options:
      --purge        also delete config + runtime state (/etc/wayhop,
                     /var/lib/wayhop) -- this removes your saved connections
      --keep-config  keep config + runtime state (this is the default)
  -y, --yes          assume "yes" to the purge confirmation (non-interactive)
  -h, --help         show this help and exit

By default config/data are KEPT so you can reinstall without losing your setup.
Shared dependencies (ip/ipset/iptables/nft/sing-box) are never removed.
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
  printf '%s [y/N] ' "$q"; read -r a
  case "$a" in [Yy]*) return 0 ;; *) return 1 ;; esac
}

say "WayHop uninstaller (OpenWrt / procd)"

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
# 1. STOP + DISABLE the service BEFORE removing anything
# ===========================================================================
# proc_running PATTERN: a process whose name matches it runs.
proc_running() {
  for _c in "$R"/proc/[0-9]*/comm; do
    [ -r "$_c" ] && read -r _n < "$_c" 2>/dev/null || continue
    # shellcheck disable=SC2254 # a pattern on purpose
    case "$_n" in $1) return 0 ;; esac
  done
  return 1
}

hdr "Service"
if [ -x "$INIT" ]; then
  say "stopping service"
  "$INIT" stop 2>/dev/null || true
  say "disabling service (removing boot symlink)"
  "$INIT" disable 2>/dev/null || true
  # procd only sends the signal, and the daemon has 20 s to finish (term_timeout in the init script). Its
  # core goes with it: seen running below, it was taken for the operator's own and its files stayed.
  _i=0
  while proc_running wayhop && [ "$_i" -lt 25 ]; do sleep 1; _i=$((_i + 1)); done
  if proc_running wayhop; then warn "the service is still running after ${_i}s; going on without waiting"
  else ok "service stopped + disabled"; fi
else
  info "no init script at $INIT (already removed?)"
fi

# ===========================================================================
# 1a. ROUTING OFF: the panel's own routing switch, run by the binary with the daemon stopped
#     (`wayhop routing-off`, internal/server/uninstallrouting.go). It alone knows the tunnels WayHop made
#     in /etc/config/network: with `--purge` too they stayed there with their keys, up and connected. An
#     interface it did not make is never touched. The shell steps below run either way: after it they find
#     little, and without it (no binary, no config, a failure) they remove the kernel side by name.
# ===========================================================================
hdr "Routing"
if [ -x "$BINARY" ] && { [ -f "$ETC/config.json" ] || [ -s "$ETC/config.json.good" ]; }; then
  say "switching WayHop's routing off"
  if _ro_out="$("$BINARY" --config "$ETC/config.json" routing-off 2>&1)"; then
    ok "routing switched off; the tunnels WayHop made in the router's configuration were removed"
  else
    warn "WayHop could not switch its routing off: $(printf '%s\n' "$_ro_out" | tail -n 1)"
    warn "the kernel side is removed below; tunnels WayHop made (wr_... in /etc/config/network) may remain"
  fi
else
  info "no WayHop binary or config to switch routing off with: removing the kernel side by name"
fi

# ===========================================================================
# 1b. NETWORK RULES: tear down ONLY WayHop's own kernel routing (its nft table +
#     its fwmark ip rules, both IPv4 and IPv6). Never touches a foreign table/rule. Idempotent.
#     (The daemon deliberately leaves its plane up across a restart/upgrade so routing never
#     drops while the panel is swapped — uninstall is where it is removed.)
# ===========================================================================
hdr "Network rules"
CLEANED=0
DNS_CHANGED=0
# WayHop's nft tables, by exact name (internal/pbr: wayhop_pbr the routing plane, wayhop_dns the fast
# DNS plane's sets, Plan.DNSTable; wayhop_ks the kill switch guard, GuardTable). The guard goes after
# the routing table, so a kill-switched list is held until its marks are gone too; left behind it would
# go on dropping those lists' addresses with no WayHop to route them. wayhop_fw keeps the router's own
# blocks in force over the proxy core; its accept rule in fw4's input chains goes with it. dnsmasq
# fills wayhop_dns from the fast-path snippet, so its removal restarts dnsmasq.
if command -v nft >/dev/null 2>&1; then
  for _t in wayhop_pbr wayhop_dns wayhop_ks wayhop_fw; do
    nft list table inet "$_t" >/dev/null 2>&1 || continue
    if nft delete table inet "$_t" 2>/dev/null; then
      ok "removed nft table inet $_t"; CLEANED=1
      [ "$_t" = wayhop_dns ] && DNS_CHANGED=1
    else
      warn "could not remove nft table inet $_t"
    fi
  done
fi
if command -v nft >/dev/null 2>&1; then
  nft -a list table inet fw4 2>/dev/null | awk '$1=="chain"{c=$2} /comment "!wayhop: /{print "delete rule inet fw4 " c " handle " $NF}' | nft -f - 2>/dev/null || true
fi
# The core's own redirect table. A sing-box that was killed leaves it, and it then sends every TCP
# connection of the home network to a port nobody listens on, until a reboot. While any sing-box runs
# (one of the operator's own) the table is in use and stays.
_core=""
if proc_running 'sing-box*'; then _core=1; fi
if [ -z "$_core" ] && command -v nft >/dev/null 2>&1; then
  for _t in sing-box sing-box_probe; do
    nft list table inet "$_t" >/dev/null 2>&1 || continue
    if nft delete table inet "$_t" 2>/dev/null; then ok "removed nft table inet $_t, left by a sing-box that is gone"; CLEANED=1
    else warn "could not remove nft table inet $_t: it sends TCP connections to a sing-box that is gone"; fi
  done
fi
# The rules sing-box adds to the firewall for WayHop's TUN stay in /etc even after a clean stop.
_f="$R/etc/nftables.d/0-sing-box-auto-redirect.nft"
if [ -z "$_core" ] && grep -q '"whtun0"' "$_f" 2>/dev/null; then rm -f "$_f"; ok "removed the firewall file sing-box wrote for WayHop's TUN"; fi
# The guard's boot loader (S18, before the firewall) and its rule files.
rm -f "$R/etc/rc.d/S18wayhop-guard" "$INITD/wayhop-guard" "$ETC/ks-guard.nft" "$ETC/ks-guard.nft.good" "$ETC/ks-learned.nft"
# WayHop's ip rules, told apart the way the daemon's own sweep tells them (internal/pbr:
# sweep.go SweepStrandedRules, backstop.go foreignRulePrefs) with its fixed defaults (pbr.go
# withDefaults: RulePref 150, TableBase 151, mark mask 0x00ff0000; the server never overrides them):
#   - a fwmark rule whose mask is WayHop's (0xff0000, optionally with the hand-off bits 0x10000000 /
#     0x20000000) and whose numeric table is WayHop's: egress tables 151.., backstop 407 (base+256),
#     hand-off 408/409, the large lists' tables 411..442 (base+260, at most 32), at priority 2..450
#     (the backstop is placed ahead of foreign rules, down to 2; the fail-closed rules end at
#     RulePref+300);
#   - in the band below RulePref (86..149): a `to <cidr> lookup main` pin with or without WayHop's
#     mask (private pin 146, legacy excludes 147..149, unpin guard 144) and the hand-off return
#     blackhole (143);
#   - the device-scoped direct mark 0xfe0000/0xff0000 -> main at RulePref and above.
# A rule must start "from all" and carry no selector WayHop never writes. The backstop's zero mark
# prints as `fwmark 0/0xff0000`. Each rule is deleted by its full selector AND priority, so a foreign
# rule at the same priority (OpenWrt's pbr package marks with 0xff0000 too, at other priorities and
# named tables) is never the one removed; only tables a deleted rule pointed at are flushed.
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
      mark = -1; mask = -1
      if (fw != "") {
        if (split(fw, mm, "/") != 2) next
        mark = num(mm[1]); mask = num(mm[2])
        if (mark < 0 || mask <= 0) next
        lo = mask % 16777216; hi = int(mask / 16777216)
        # only WayHop mask bits: the egress byte whole or not at all, plus the hand-off bits
        if (mask % 65536 != 0 || (lo != 0 && lo != 16711680) || (hi != 0 && hi != 16 && hi != 32 && hi != 48)) next
      }
      band = (p >= rp - 64 && p < rp)
      ours = 0; flush = ""
      if (tbl ~ /^[0-9]+$/ && fw != "" && !bh && sup == "") {
        n = tbl + 0
        if (n >= tb && n <= tmax && (n < 253 || n > 255)) { ours = 1; flush = n }
      } else if (tbl == "main" && to != "" && band && !bh && iif == "") {
        ours = 1
      } else if (tbl == "main" && fw != "" && to == "" && !bh && iif == "" && sup == "" && mark == 16646144 && lo == 16711680 && p >= rp) {
        ours = 1
      } else if (bh && tbl == "" && fw != "" && band && to == "" && iif == "" && (hi == 16 || hi == 48)) {
        ours = 1
      }
      if (!ours) next
      a = "priority " p
      if (iif != "") a = a " iif " iif
      if (to != "") a = a " to " to
      if (fw != "") a = a " fwmark " fw
      if (bh) a = a " blackhole"; else a = a " table " tbl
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
if [ "$CLEANED" = 1 ]; then ok "WayHop routing rules cleared"; else info "no WayHop routing rules present (already clean)"; fi

# ===========================================================================
# 1c. DNS: WayHop's dnsmasq fast-path snippet and the forward to its resolver, then one dnsmasq
#     restart (SIGHUP does not drop nftset= lines). Only WayHop's own file names and its own
#     forward are removed.
# ===========================================================================
hdr "DNS"
# The snippet (internal/server/fastdns.go writeFastSnippet): wayhop-fastpath.conf in every dnsmasq
# conf-dir it was written to (the default /tmp/dnsmasq.d, an instance's /tmp/dnsmasq.<name>.d, a
# conf-dir named in a running /var/etc/dnsmasq.conf.*, /etc/dnsmasq.d on 25.12) and, where the
# conf-dir is on flash, the RAM copy /var/run/dnsmasq/*.wayhop-fastpath it points at. wayhop-dns.conf
# beside it is the forward to WayHop's resolver (internal/server/routerdns.go).
_dirs="$R/tmp/dnsmasq.d $R/etc/dnsmasq.d"
for _d in "$R"/tmp/dnsmasq.*.d; do [ -d "$_d" ] && _dirs="$_dirs $_d"; done
for _c in "$R"/var/etc/dnsmasq.conf.*; do
  [ -f "$_c" ] || continue
  for _d in $(sed -n 's/^conf-dir=\([^,]*\).*/\1/p' "$_c"); do
    case "$_d" in /*) _dirs="$_dirs $R$_d" ;; esac
  done
done
for _f in $(for _d in $_dirs; do printf '%s\n' "$_d/wayhop-fastpath.conf" "$_d/wayhop-dns.conf"; done | sort -u) \
          "$R"/var/run/dnsmasq/*.wayhop-fastpath "$R"/var/run/dnsmasq/*.wayhop-dns; do
  [ -f "$_f" ] || continue
  if rm -f "$_f"; then ok "removed ${_f#"$R"}"; DNS_CHANGED=1; else warn "could not remove ${_f#"$R"}"; fi
done
# The fast DNS plane's RAM work dir (decompiled rule-sets, the carry-over copy of the sets).
rm -rf "$R/tmp/wayhop"
# The panel's own name (wayhop.lan), which dnsmasq answers from this file until a reboot.
if [ -e "$R/tmp/hosts/wayhop-panel" ]; then
  rm -f "$R/tmp/hosts/wayhop-panel" && ok "removed the panel's name from dnsmasq" && DNS_CHANGED=1
fi

# The forward the DNS page asks for: dnsmasq -> 127.0.0.1#<ports.dns> (or ::1). Mirrors
# internal/nativedns/openwrt_aside.go SetAsideCmds: the first dnsmasq section's server entries that
# send every name to a loopback address on WayHop's port go; a split-DNS (/domain/...) or bound
# (...@iface) entry is the operator's and stays; noresolv is switched off only when it was on and no
# other upstream is left, so the router resolves through its WAN resolvers again.
_port=""
if [ -f "$ETC/config.json" ]; then
  if command -v jsonfilter >/dev/null 2>&1; then
    _port="$(jsonfilter -i "$ETC/config.json" -e '@.ports.dns' 2>/dev/null)"
  fi
  if [ -z "$_port" ]; then
    _port="$(tr -d '\n\r\t ' < "$ETC/config.json" | sed -n 's/.*"ports":{[^}]*"dns":\([0-9][0-9]*\).*/\1/p')"
  fi
fi
case "$_port" in ''|*[!0-9]*) _port=5353 ;; esac   # config.Default: Ports.DNS 5353
if command -v uci >/dev/null 2>&1; then
  _sec="$(uci -q show dhcp 2>/dev/null | sed -n 's/^dhcp\.\([A-Za-z0-9_]*\)=dnsmasq$/\1/p' | head -n1)"
  [ -n "$_sec" ] || _sec='@dnsmasq[0]'
  _ucichanged=0; _others=0
  for _v in $(uci -q get "dhcp.$_sec.server" 2>/dev/null); do
    case "$_v" in
      /*) continue ;;   # split DNS: neither WayHop's forward nor an upstream for every name
      *@*) _others=1; continue ;;
    esac
    _host="${_v%%#*}"; _p=""
    [ "$_host" != "$_v" ] && _p="${_v#*#}"
    _host="${_host#[}"; _host="${_host%]}"
    case "$_host" in
      127.*.*.*|::1|0:0:0:0:0:0:0:1) _lo=1 ;;
      *) _lo=0 ;;
    esac
    if [ "$_lo" = 1 ] && [ "$_p" = "$_port" ]; then
      if uci -q del_list "dhcp.$_sec.server=$_v"; then
        ok "removed the dnsmasq forward to WayHop's resolver ($_v)"; _ucichanged=1
      else
        warn "could not remove the dnsmasq forward $_v"
      fi
    else
      _others=1
    fi
  done
  if [ "$_ucichanged" = 1 ] && [ "$_others" = 0 ]; then
    case "$(uci -q get "dhcp.$_sec.noresolv" 2>/dev/null | tr 'A-Z' 'a-z')" in
      1|on|true|yes|enabled)
        uci -q set "dhcp.$_sec.noresolv=0" && ok "dnsmasq reads the resolv file again (noresolv=0)" ;;
    esac
  fi
  if [ "$_ucichanged" = 1 ]; then
    uci -q commit dhcp || warn "uci commit dhcp failed"
    DNS_CHANGED=1
  fi
fi
if [ "$DNS_CHANGED" = 1 ]; then
  if [ -x "$R/etc/init.d/dnsmasq" ]; then
    if "$R/etc/init.d/dnsmasq" restart >/dev/null 2>&1; then ok "dnsmasq restarted"
    else warn "dnsmasq restart failed -- run: /etc/init.d/dnsmasq restart"; fi
  else
    warn "no /etc/init.d/dnsmasq -- restart dnsmasq yourself"
  fi
else
  info "no WayHop DNS settings present"
fi

# ===========================================================================
# 2. REMOVE binary, procd init script and the single rolling backup.
#    Each removal is guarded so a partial/re-run never errors.
# ===========================================================================
hdr "Remove"
REMOVED=""
for f in "$INIT" "$BINARY" "$BACKUP" "$BACKUP_GZ"; do
  if [ -e "$f" ]; then
    if rm -f "$f"; then ok "removed $f"; REMOVED="$REMOVED $f"
    else warn "could not remove $f"; fi
  else
    info "$f already absent"
  fi
done
# stray staging artifacts from an interrupted install or panel self-update
for f in "$SBIN/wayhop.new" "$SBIN/wayhop.bak.new" "$SBIN/wayhop.bak.gz.new" "$SBIN/wayhop.bak.tmp" \
         "$SBIN/wayhop.rb" "$SBIN/.wayhop.new" "$INITD/wayhop.new"; do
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
    if [ -e "$d" ]; then
      if rm -rf "$d"; then ok "purged $d"
      else warn "could not purge $d"; fi
    else
      info "$d already absent"
    fi
  done
  # What sysupgrade keeps of WayHop. With the config kept it stays, so a firmware upgrade keeps that too.
  for f in "$R/lib/upgrade/keep.d/wayhop" "$R/lib/upgrade/keep.d/wayhop.new"; do
    [ -e "$f" ] || continue
    if rm -f "$f"; then ok "removed $f"
    else warn "could not remove $f"; fi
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
if [ "$PURGE" = 1 ]; then
  say "WayHop fully removed (binary, service, config + data)."
else
  say "WayHop binary + service removed; config kept (use --purge to delete it)."
fi
info "shared dependencies (ip/ipset/iptables/nft/sing-box) were left untouched."
