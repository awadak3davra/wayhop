package initserver

import "strings"

// serverServiceShell defines what the fragments share about the server they are run on: it may already
// have programs of its own, and what WayHop put there earlier must outlive a set-up that fails.
//
// All our sing-box protocols live in one service, so one inbound that cannot start (its port is a web
// server's, say) takes every other connection of this server down with it. wr_sb_begin therefore asks
// before anything is changed, and wr_sb_serve looks whether the service stays up, takes the new part back
// if it does not, and prints no link for it.
//
// The ports are opened by the services themselves (ExecStartPre), as the tunnels do it (wr_wg_hooks): a
// rule made once by the installer is gone after a reboot of the server.
const serverServiceShell = serverSteadyShell + `# wr_port_free tcp|udp PORT PROGRAM: stops the set-up when a program other than PROGRAM holds the port.
wr_port_free() {
  wr_port_held "$1" "$2" "$3" || return 0
  log "port $2/$1 on this server is taken by $WR_HELD, so nothing was set up on it; free the port and run Set up again"
  exit 1
}
wr_port_held() {
  __wrs=$(ss -H -lnp$(printf %.1s "$1") "sport = :$2" 2>/dev/null | grep -v "\"$3\"" | head -n1) || __wrs=""
  [ -n "$__wrs" ] || return 1
  WR_HELD=$(printf '%s\n' "$__wrs" | sed -n 's/.*users:(("\([^"]*\)".*/\1/p')
  WR_HELD=${WR_HELD:-another program}
}
# wr_open HOW tcp|udp PORT: the lines of a systemd unit that open a port in the server's firewall.
wr_open() {
  for __wrt in iptables ip6tables; do
    printf "ExecStartPre=%s/bin/sh -c '%s -w 5 -C INPUT -p %s --dport %s -j ACCEPT 2>/dev/null || %s -w 5 -I INPUT -p %s --dport %s -j ACCEPT 2>/dev/null'\n" "$1" $__wrt "$2" "$3" $__wrt "$2" "$3"
  done
}
wr_reality_ours() { [ -s /etc/sing-box/wr-reality-uuid ] && grep -qF "$(cat /etc/sing-box/wr-reality-uuid)" /etc/sing-box/config.json 2>/dev/null; }
# wr_sb_begin NAME FILE [tcp|udp PORT]...: before a protocol is set up. A sing-box of someone else's is left
# alone: every set-up of ours leaves a wr- file in /etc/sing-box, and its config.json is ours when it
# carries the identity made for it.
wr_sb_begin() {
  WR_SB_NAME=$1; WR_SB_FILE=$2; shift 2
  __wro=""
  for __wrf in /etc/sing-box/wr-*; do [ ! -e "$__wrf" ] || __wro=1; done
  __wrw=""
  if [ -e /etc/sing-box/config.json ] && ! wr_reality_ours; then
    if [ -z "$__wro" ] || [ "$WR_SB_FILE" = /etc/sing-box/config.json ]; then __wrw=" (/etc/sing-box/config.json); if nobody uses it, move that file away and run Set up again"; fi
  elif [ -z "$__wro" ] && { systemctl is-active --quiet sing-box || systemctl is-enabled --quiet sing-box; } 2>/dev/null; then
    __wrw="; if nobody uses it, switch that service off and run Set up again"
  fi
  if [ -n "$__wrw" ]; then log "a sing-box not set up by WayHop is already on this server, and it was left alone$__wrw"; exit 1; fi
  while [ $# -ge 2 ]; do wr_port_free "$1" "$2" sing-box; shift 2; done
  rm -f "$WR_SB_FILE.wr-old"
  [ ! -f "$WR_SB_FILE" ] || cp -p "$WR_SB_FILE" "$WR_SB_FILE.wr-old"
}
# wr_sb_ports FILE: "tcp PORT" and "udp PORT" for a config of ours.
wr_sb_ports() {
  __wrn=$(sed -n 's/.*"listen_port":\([0-9][0-9]*\).*/\1/p' "$1" | head -n1)
  [ -n "$__wrn" ] || return 0
  grep -qE '"type":"(hysteria2|tuic)"' "$1" || echo "tcp $__wrn"
  if grep -qE '"type":"(hysteria2|tuic|shadowsocks)"' "$1"; then echo "udp $__wrn"; fi
}
wr_sb_files() {
  if wr_reality_ours; then echo /etc/sing-box/config.json; fi
  for __wrf in /etc/sing-box/conf.d/wr-*.json; do
    case "$__wrf" in */wr-log.json) ;; *) [ ! -f "$__wrf" ] || echo "$__wrf";; esac
  done
}
wr_sb_unit() {
  mkdir -p /etc/sing-box/conf.d
  # sing-box with no log block logs at trace, and its info lines alone name every client's destination
  # - on a server that is a journal of where each user went. WayHop's servers log warnings only.
  cat > /etc/sing-box/conf.d/wr-log.json <<'WRLOG'
{"log":{"level":"warn","timestamp":true}}
WRLOG
  __wrc=""
  [ ! -f /etc/sing-box/config.json ] || __wrc="-c /etc/sing-box/config.json "
  # Beside it first: on a full disk the unit would be left empty, and every connection set up before with it.
  __wru=/etc/systemd/system/sing-box.service
  if {
    printf '[Unit]\nDescription=sing-box\nAfter=network.target\n[Service]\n'
    wr_sb_files | while read -r __wrf; do wr_sb_ports "$__wrf"; done | sort -u | while read -r __wrp __wrn; do wr_open - "$__wrp" "$__wrn"; done
    printf 'ExecStart=%s run %s-C /etc/sing-box/conf.d\nRestart=always\n[Install]\nWantedBy=multi-user.target\n' "$(command -v sing-box)" "$__wrc"
  } > "$__wru.wr-new"; then mv -f "$__wru.wr-new" "$__wru"
  else
    rm -f "$__wru.wr-new"
    log "sing-box's service file could not be written on this server (is its disk full?), so the one it had was kept"
  fi
  systemctl daemon-reload 2>/dev/null || true
}
wr_sb_serve() {
  # A protocol set up earlier whose port another program has taken since would keep the whole service down.
  for __wrq in $(wr_sb_files); do
    [ "$__wrq" != "$WR_SB_FILE" ] || continue
    for __wrk in $(wr_sb_ports "$__wrq" | tr ' ' /); do
      if wr_port_held "${__wrk%/*}" "${__wrk#*/}" sing-box; then
        mv -f "$__wrq" "$__wrq.off"
        log "port ${__wrk#*/}/${__wrk%/*} is now taken by $WR_HELD: the connection that used it is switched off, so that the others work"
        break
      fi
    done
  done
  wr_sb_unit
  systemctl enable sing-box 2>/dev/null || true
  if wr_steady sing-box; then rm -f "$WR_SB_FILE.wr-old" "$WR_SB_FILE.off"; return 0; fi
  __wry=$(journalctl -u sing-box -n 30 --no-pager -o cat 2>/dev/null | sed "s/$(printf '\033')\[[0-9;]*m//g" | grep -E 'FATAL|panic' | tail -n1 | cut -c1-300) || __wry=""
  if [ -f "$WR_SB_FILE.wr-old" ]; then mv -f "$WR_SB_FILE.wr-old" "$WR_SB_FILE"; else rm -f "$WR_SB_FILE"; fi
  wr_sb_unit
  __wra="nothing else of WayHop's runs on it"
  if [ -z "$(wr_sb_files)" ] && [ ! -f /etc/sing-box/config.json ]; then systemctl disable --now sing-box 2>/dev/null || true
  elif wr_steady sing-box; then __wra="the connections set up before work on"
  else __wra="it does not start without it either"; fi
  log "sing-box does not start with $WR_SB_NAME on this server, so that was taken back; $__wra. Its reason: ${__wry:-none in its journal}"
  exit 1
}
# wr_wg_name NAME KEYFILE ADDRESS sets WR_IF, the tunnel to set up in this directory: NAME, or wr-NAME where
# NAME is someone else's. Ours has the key made for it and our address.
wr_wg_name() {
  WR_IF=$1
  if [ -e "$1.conf" ]; then
    if [ -s "$2" ] && grep -qF "$(cat "$2")" "$1.conf" && grep -qF "$3" "$1.conf"; then return 0; fi
  elif ! ip link show "$1" >/dev/null 2>&1; then
    return 0
  fi
  WR_IF=wr-$1
  log "the tunnel $1 on this server is not WayHop's: it was left alone, and this one is $WR_IF"
}
`

// serverSteadyShell defines wr_steady UNIT: restarts the service and reports whether it stays up. A service
// that dies at once is "active" for the moment between two of its restarts, so its process is looked at
// twice; and after a few such restarts systemd refuses to start it at all until its count is reset.
const serverSteadyShell = `wr_steady() {
  systemctl reset-failed "$1" >/dev/null 2>&1 || true
  systemctl restart "$1" 2>/dev/null || return 1
  sleep 1; __wr1=$(systemctl show -p MainPID "$1" 2>/dev/null | cut -d= -f2)
  sleep 2; __wr2=$(systemctl show -p MainPID "$1" 2>/dev/null | cut -d= -f2)
  [ "${__wr1:-0}" != 0 ] && [ "$__wr1" = "$__wr2" ]
}
`

// aptShell defines wr_apt: apt-get that waits for its turn. A new server installs its own updates in its first
// minutes and holds apt's locks, and a run that was cut short leaves packages half installed.
const aptShell = `wr_apt() {
  while :; do
    if __wra=$(LC_ALL=C apt-get "$@" 2>&1 </dev/null); then printf '%s\n' "$__wra"; return 0; fi
    case "$__wra" in
      *"dpkg --configure -a"*)
        if [ -n "${WR_APT_MENDED:-}" ]; then printf '%s\n' "$__wra"; return 1; fi
        WR_APT_MENDED=1
        dpkg --configure -a </dev/null || true;;
      *"Could not get lock"*|*"is another process using it"*)
        WR_APT_WAITS=$((${WR_APT_WAITS:-0} + 1))
        [ "$WR_APT_WAITS" -le 40 ] || { log "another program is still installing packages on this server; wait until it is done and run Set up again"; exit 1; }
        [ "$WR_APT_WAITS" != 1 ] || log "another program is installing packages on this server, waiting for it..."
        sleep 10;;
      *) printf '%s\n' "$__wra"; return 1;;
    esac
  done
}
`

// StopReason is what the installer said last before it stopped, or "" when it stopped in the middle of a
// step (a line that ends in "...") and only the output above can tell why.
func StopReason(output string) string {
	last := ""
	for _, ln := range strings.Split(output, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(ln), "[wayhop-init] "); ok {
			last = strings.TrimSpace(v)
		}
	}
	if last == "done" || strings.HasSuffix(last, "...") {
		return ""
	}
	if r := []rune(last); len(r) > 400 {
		last = string(r[:400])
	}
	return last
}
