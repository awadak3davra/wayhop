#!/bin/sh
# WayHop (wayhop) uninstaller for Entware / Keenetic.
#
# Stops the service, then removes the binary, init script and the single rolling
# backup. By DEFAULT it KEEPS your config + runtime state (/opt/etc/wayhop,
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
INITD=/opt/etc/init.d
SBIN=/opt/sbin
ETC=/opt/etc/wayhop
VAR=/opt/var/wayhop
INIT="$INITD/S99wayhop"
BINARY="$SBIN/wayhop"
BACKUP="$SBIN/wayhop.bak"
# Entware dnsmasq, whose upstream chain the DNS page can write (internal/nativedns/chain.go).
DNS_MAIN=/opt/etc/dnsmasq.conf
DNS_UP=/opt/etc/dnsmasq.d/00-upstream.conf
DNS_BIN=/opt/sbin/dnsmasq
DNS_INIT=/opt/etc/init.d/S56dnsmasq
DNS_KEPT="$VAR/native-dns"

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
# 1b. NETWORK RULES: tear down ONLY WayHop's own kernel routing (its nft table
#     + its fwmark ip rules, both IPv4 and IPv6). Never touches a foreign table/rule. Idempotent.
#     (The daemon deliberately LEAVES its kernel plane up across a service restart/upgrade so
#     routing never drops while the panel binary is swapped — uninstall is where it is removed.)
# ===========================================================================
hdr "Network rules"
CLEANED=0
if command -v nft >/dev/null 2>&1 && nft list table inet wayhop_pbr >/dev/null 2>&1; then
  if nft delete table inet wayhop_pbr 2>/dev/null; then ok "removed nft table inet wayhop_pbr"; CLEANED=1; fi
fi
if command -v ip >/dev/null 2>&1; then
  # WayHop marks its traffic with fwmark <N>/0x00ff0000 — one mark PER egress, so a multi-tunnel
  # failover setup has several (0x10000, 0x20000, 0x30000, …), each routed via its OWN table. The
  # 0xff0000 mask is WayHop's signature: remove EVERY rule carrying it (not just 0x20000) and flush
  # the tables those rules pointed at, so no orphaned routes survive. Do BOTH families — the daemon
  # installs IPv4 AND IPv6 (ip -6) rules/routes, so a v4-only teardown would leave the v6 plane
  # behind. Parse-act one rule at a time, with a guard cap against any loop.
  for _fam in -4 -6; do
    _tables=""; _n=0
    while [ "$_n" -lt 64 ]; do
      _line="$(ip "$_fam" rule show 2>/dev/null | grep -m1 '/0xff0000')"
      [ -z "$_line" ] && break
      _mark="$(printf '%s\n' "$_line" | grep -oE '0x[0-9a-f]+/0xff0000' | head -n1)"
      [ -z "$_mark" ] && break
      _tbl="$(printf '%s\n' "$_line" | grep -oE 'lookup [0-9]+' | grep -oE '[0-9]+' | head -n1)"
      ip "$_fam" rule del fwmark "$_mark" 2>/dev/null || break
      CLEANED=1; _n=$((_n+1))
      case " $_tables " in *" $_tbl "*) ;; *) [ -n "$_tbl" ] && _tables="$_tables $_tbl" ;; esac
    done
    for _t in $_tables; do
      ip "$_fam" route flush table "$_t" 2>/dev/null && CLEANED=1
    done
  done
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
for f in "$INIT" "$BINARY" "$BACKUP"; do
  if [ -e "$f" ]; then
    if rm -f "$f"; then ok "removed $f"; REMOVED="$REMOVED $f"
    else warn "could not remove $f"; fi
  else
    info "$f already absent"
  fi
done
# stray staging artifact from an interrupted install
if [ -e "$SBIN/wayhop.new" ]; then
  rm -f "$SBIN/wayhop.new" && ok "removed $SBIN/wayhop.new (stale staging file)"
fi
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
