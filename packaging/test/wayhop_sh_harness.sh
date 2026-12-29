#!/bin/sh
# wayhop_sh_harness.sh - offline tests of packaging/wayhop.sh, the one script that installs, updates and
# removes WayHop on every supported router.
#
# No router, no network, no root. Every case gets a temporary root (WAYHOP_TEST_ROOT) and a PATH holding
# only the tools named below plus stateful stubs of apk, opkg, curl, wget, uci and the rest. The
# uninstallers it serves are the real ones. What matters most is what the script must NOT do: change
# anything before a refusal, ask github.com through the routers' wget, install past a bad signature, or
# touch settings without --all. Run under every shell found (sh, busybox ash).
#
# Run:  sh packaging/test/wayhop_sh_harness.sh        (SHELLS=sh for one shell, VERBOSE=1 for every check)
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="${SCRIPT:-$HERE/../wayhop.sh}"
[ -f "$SCRIPT" ] || { echo "wayhop.sh not found at $SCRIPT" >&2; exit 1; }
FEED="https://awadak3davra.github.io/wayhop-feed"

PASS=0; FAIL=0
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
export WORK
SYSTEM_PATH="$PATH"
REAL_SLEEP="$(command -v sleep)"; REAL_SH="$(command -v sh)"; export REAL_SLEEP

check() { # name command...
  ck_n="$1"; shift
  if "$@"; then PASS=$((PASS + 1)); [ -z "${VERBOSE:-}" ] || echo "  PASS [$SH_NAME] $ck_n"
  else FAIL=$((FAIL + 1)); echo "  FAIL [$SH_NAME] $ck_n (rc=$RC)"; sed 's/^/        | /' "$WORK/out" | tail -n 14; fi
}
not()      { ! "$@"; }
rc()       { [ "$RC" = "$1" ]; }
said()     { grep -qF -- "$1" "$WORK/out"; }
called()   { grep -qF -- "$1" "$CALLS"; }
has()      { [ -e "$ROOT$1" ]; }
line_in()  { grep -qxF -- "$2" "$ROOT$1" 2>/dev/null; }
snapshot() { ( cd "$ROOT" && find . -type f ! -path './tmp/*' -exec sha256sum {} + | sort -k2 ); }
unchanged() { [ "$(snapshot)" = "$BEFORE" ]; }

# --- tools: only these exist for the script ---
BASE="$WORK/base"; mkdir -p "$BASE"
for c in awk basename cat chmod cmp cp cut dd dirname env find grep head ln ls mkdir mktemp mv rm rmdir sed sha256sum sort tail touch tr wc xargs; do
  r="$(PATH="$SYSTEM_PATH" command -v "$c")" || { echo "required tool not found: $c" >&2; exit 2; }
  printf '#!/bin/sh\nexec "%s" "$@"\n' "$r" > "$BASE/$c"
done
cat > "$BASE/date" <<'EOF'
#!/bin/sh
if [ -n "${MOCK_DATE:-}" ]; then case "$1" in +%Y%m%d) echo "$MOCK_DATE" ;; *) echo "1970-01-01" ;; esac; exit 0; fi
case "$1" in +%Y%m%d) echo 20270115 ;; *) echo "2027-01-15" ;; esac
EOF
cat > "$BASE/id" <<'EOF'
#!/bin/sh
echo "${MOCK_UID:-0}"
EOF
cat > "$BASE/uname" <<'EOF'
#!/bin/sh
echo "$MOCK_M"
EOF
cat > "$BASE/df" <<'EOF'
#!/bin/sh
echo "Filesystem 1024-blocks Used Available Capacity Mounted on"
case "$*" in */tmp) echo "tmpfs 100000 1 ${MOCK_TMP:-60000} 1% /tmp" ;; *) echo "overlay 100000 1 ${MOCK_FREE:-60000} 1% /overlay" ;; esac
EOF
cat > "$BASE/sleep" <<'EOF'
#!/bin/sh
exec "$REAL_SLEEP" 0.02
EOF
cat > "$BASE/ping" <<'EOF'
#!/bin/sh
[ "${MOCK_PING:-ok}" = ok ]
EOF
cat > "$BASE/uci" <<'EOF'
#!/bin/sh
case "$*" in *luci.main.lang) [ -n "${MOCK_LANG:-}" ] && echo "$MOCK_LANG" ;; esac
exit 0
EOF
cat > "$BASE/ip" <<'EOF'
#!/bin/sh
case "$*" in "-4 addr show br-lan"|"-4 addr show br0") echo "    inet 192.0.2.1/24 brd 192.0.2.255 scope global" ;; esac
EOF
cat > "$BASE/netstat" <<'EOF'
#!/bin/sh
# MOCK_WHO: the listener's name; without one busybox shows "-" (no right to see it, or a kernel service)
for p in ${MOCK_BUSY:-}; do echo "tcp        0      0 0.0.0.0:$p            0.0.0.0:*               LISTEN      ${MOCK_WHO:--}"; done
EOF
cat > "$BASE/pidof" <<'EOF'
#!/bin/sh
[ "$1" = wayhop ] && [ -e "$ST/running" ] && echo 99999999   # no such process: the installers may kill it
EOF
printf '#!/bin/sh\nexit 0\n' > "$BASE/ipset"; cp "$BASE/ipset" "$BASE/iptables"

# What the network answers. $SRV holds the feed; MOCK_NET=down|hang|portal, MOCK_GITHUB=down.
cat > "$WORK/serve" <<'EOF'
#!/bin/sh
# serve TOOL URL -> the file on stdout, or a failure
echo "$1 $2" >> "$CALLS"
case "$2" in
  */api/health|http://127.0.0.1:*/)
    port="${2#http://*:}"; port="${port%%/*}"
    case " ${MOCK_BUSY:-} " in *" $port "*) echo "another program"; exit 0 ;; esac
    if [ -e "$ST/slow" ]; then   # still starting: it answers after so many questions
      read -r n < "$ST/slow"; if [ "$n" -gt 0 ]; then echo $((n - 1)) > "$ST/slow"; exit 1; fi
    fi
    [ -e "$ST/running" ] && [ "${MOCK_PANEL:-up}" = up ] && grep -q "\"listen\": \":$port\"" "$ROOT"/etc/wayhop/config.json "$ROOT"/opt/etc/wayhop/config.json 2>/dev/null || exit 1
    echo '{"ok":true,"commit":"abcdef1"}'; exit 0 ;;
esac
case "${MOCK_NET:-up}" in down) exit 4 ;; hang) exec "$REAL_SLEEP" 90 ;; portal) echo '<html>please log in</html>'; exit 0 ;; esac
case "$2" in
  https://github.com/*)
    # OpenWrt's wget before 25.12.7 waits for ever on github.com's long headers
    [ "$1" = wget ] && exec "$REAL_SLEEP" 90
    [ "${MOCK_GITHUB:-up}" = down ] && exit 7
    f="$SRV/github/${2##*/}" ;;
  https://api.github.com/*) f="$SRV/latest.json" ;;
  "$FEED"/*) f="$SRV/feed/${2#"$FEED"/}" ;;
  *) exit 4 ;;
esac
[ -f "$f" ] && cat "$f"
EOF
cat > "$WORK/curl.tool" <<'EOF'
#!/bin/sh
url=""; out=""; code=""
while [ $# -gt 0 ]; do case "$1" in -o) shift; out="$1" ;; -w) shift; code=1 ;; http://*|https://*) url="$1" ;; esac; shift; done
if [ -n "$code" ]; then if sh "$WORK/serve" curl "$url" > "$out"; then echo 200; else echo 000; fi; exit 0; fi
if [ -n "$out" ]; then exec sh "$WORK/serve" curl "$url" > "$out"; else exec sh "$WORK/serve" curl "$url"; fi
EOF
cat > "$WORK/wget.tool" <<'EOF'
#!/bin/sh
url=""; out=""
while [ $# -gt 0 ]; do case "$1" in --help) echo "${MOCK_WGET:-uclient-fetch} usage"; exit 1 ;; -O) shift; out="$1" ;; http://*|https://*) url="$1" ;; esac; shift; done
if [ -n "$out" ] && [ "$out" != - ]; then exec sh "$WORK/serve" wget "$url" > "$out"; else exec sh "$WORK/serve" wget "$url"; fi
EOF

chmod +x "$WORK/curl.tool" "$WORK/wget.tool"

# A WayHop on the router: put VERSION
cat > "$WORK/put" <<'EOF'
#!/bin/sh
if [ -d "$ROOT/opt/etc" ]; then b="$ROOT/opt/sbin/wayhop"; i="$ROOT/opt/etc/init.d/S99wayhop"; e="$ROOT/opt/etc/wayhop"; v="$ROOT/opt/var/wayhop"
else b="$ROOT/usr/sbin/wayhop"; i="$ROOT/etc/init.d/wayhop"; e="$ROOT/etc/wayhop"; v="$ROOT/var/lib/wayhop"; fi
mkdir -p "${b%/*}" "${i%/*}" "$e" "$v"
cat > "$b" <<B
#!/bin/sh
case "\$*" in *--version*) echo "wayhop $1 (abcdef1, 2027-01-01T00:00:00Z)" ;; *routing-off*) echo "routing-off" >> "\$CALLS" ;; esac
B
cat > "$i" <<'I'
#!/bin/sh
echo "init $1" >> "$CALLS"
case "$1" in start|restart) : > "$ST/running" ;; stop) rm -f "$ST/running" ;; esac
exit 0
I
chmod +x "$b" "$i"
[ -f "$e/config.json" ] || printf '{\n  "listen": ":8088",\n  "ports": { "ui": 8088, "dns": 5353 }\n}\n' > "$e/config.json"
[ -f "$v/connections" ] || echo "my keys" > "$v/connections"
: > "$ST/running"
EOF
cat > "$WORK/take" <<'EOF'
#!/bin/sh
rm -f "$ROOT/usr/sbin/wayhop" "$ROOT/etc/init.d/wayhop" "$ROOT/opt/sbin/wayhop" "$ROOT/opt/etc/init.d/S99wayhop" "$ST/running"
EOF

# apk and opkg over one package list ($ST/pkgs: "name version").
cat > "$WORK/pm" <<'EOF'
#!/bin/sh
# pm TOOL ARGS...
t="$1"; shift
echo "$t $*" >> "$CALLS"
ver() { awk -v n="$1" '$1 == n { print $2 }' "$ST/pkgs"; }
setv() { grep -v "^$1 " "$ST/pkgs" > "$ST/pkgs.n"; [ -z "$2" ] || echo "$1 $2" >> "$ST/pkgs.n"; mv "$ST/pkgs.n" "$ST/pkgs"; }
feed_line() { cat "$ROOT"/etc/apk/repositories.d/*.list "$ROOT"/etc/opkg/customfeeds.conf "$ROOT"/opt/etc/opkg/customfeeds.conf 2>/dev/null | grep -v '^#' | awk '{ print $NF }' | grep "^$FEED/[a-z]*/[^/]*" | grep -v /awg/ | head -n 1; }
key_ok() { [ -d "$ROOT/opt/etc" ] || cmp -s "$ROOT/etc/apk/keys/wayhop.pem" "$KEYS/wayhop-apk.pem.pub" || cmp -s "$ROOT/etc/opkg/keys/4f22205b1687318e" "$KEYS/wayhop.pub"; }
usable() { [ "${MOCK_SIG:-ok}" = ok ] && [ "${MOCK_LISTS:-ok}" = ok ] && [ -n "$(feed_line)" ] && key_ok; }
# /etc/apk/world: what apk was asked for, written before the package is there. A name in it that no feed has
# makes every later "apk add" fail.
W="$ROOT/etc/apk/world"
wish() { [ "$t" = apk ] || return 0; grep -v "^$1[=<>~]" "$W" > "$ST/world"; cat "$ST/world" > "$W"; grep -qx "$1" "$W" || echo "$1" >> "$W"; }
unwish() { [ "$t" = apk ] || return 0; grep -vx "$1" "$W" > "$ST/world"; cat "$ST/world" > "$W"; }
case "$1" in
  print-architecture) echo "arch all 1"; p=10; for a in $MOCK_ARCHS; do echo "arch $a $p"; p=$((p + 10)); done; exit 0 ;;
  status) v="$(ver "$2")"; [ -n "$v" ] && printf 'Package: %s\nVersion: %s\nStatus: install user installed\n' "$2" "$v"; exit 0 ;;
  update)
    l="$(feed_line)"
    if [ -n "$l" ] && [ "${MOCK_SIG:-ok}" = bad ]; then
      if [ "$t" = apk ]; then echo "WARNING: updating and opening $l: UNTRUSTED signature"
      else printf 'Downloading https://downloads.example.com/base/Packages.gz\nSignature check passed.\nDownloading %s/Packages.gz\nDownloading %s/Packages.sig\nSignature check failed.\nRemove wrong Signature file.\n' "$l" "$l"; fi
      exit 1
    fi
    if [ -n "$l" ] && [ "${MOCK_LISTS:-ok}" = bad ]; then echo "WARNING: updating and opening $l: Connection aborted"; exit 1; fi
    [ "${MOCK_LISTS:-ok}" = hang ] && exec "$REAL_SLEEP" 90
    if [ "${MOCK_OTHER:-ok}" = bad ]; then echo "WARNING: opening https://other.example.net/packages.adb: UNTRUSTED signature"; exit 1; fi
    echo "Signature check passed."; exit 0 ;;
  list)
    case "$*" in
      *--manifest*) v="$(ver "$4")"; [ -n "$v" ] && echo "$4 $v" ;;
      *sing-box) if [ "$t" = apk ]; then echo "sing-box-${MOCK_SB:-1.12.17}-r1 x86_64 {feeds} (GPL)"; else echo "sing-box - ${MOCK_SB:-1.12.17}-1 - core"; fi ;;
    esac; exit 0 ;;
  add|install|upgrade)
    verb="$1"; shift
    if [ "$t $verb" = "apk upgrade" ]; then
      case " $* " in *" --force-missing-repositories "*) ;; *) [ "${MOCK_OTHER:-ok}" = ok ] || { echo "ERROR: Not continuing due to stale/unavailable repositories. Use --force-missing-repositories to continue."; exit 1; } ;; esac
    fi
    if [ "$t" = apk ] && grep -qx wayhop "$W" && [ -z "$(ver wayhop)" ] && ! usable; then
      echo "ERROR: unable to select packages: wayhop (no such package): required by: world[wayhop]"; exit 1
    fi
    # the terminal is closed while the package manager works
    [ "${MOCK_HUP:-}" = 1 ] && kill -HUP $$ "$PPID"
    for p in "$@"; do
      case "$p" in
        --*) ;;
        wayhop)
          [ "$verb" = upgrade ] && [ "$(ver wayhop)" = "$(cat "$ST/feedver")" ] && exit 0
          # apk upgrades nothing that it was told to keep, and "add" leaves an installed build alone; both exit 0
          [ "$t $verb" = "apk upgrade" ] && grep -q '^wayhop[=<>~]' "$W" && exit 0
          [ "$t $verb" = "apk add" ] && [ -n "$(ver wayhop)" ] && usable && { wish wayhop; exit 0; }
          usable && wish wayhop
          [ "${MOCK_CUT:-}" = 1 ] && { echo "ERROR: wayhop: package file is truncated"; exit 1; }
          [ "${MOCK_INT:-}" = 1 ] && { kill -INT "$PPID"; exit 1; }
          if [ "${MOCK_FULL:-}" = 1 ] || { [ "${MOCK_FULL:-}" = old ] && [ -e "$ROOT/usr/sbin/wayhop" ]; }; then echo "ERROR: wayhop: No space left on device"; exit 1; fi
          if ! usable; then [ "$verb" = upgrade ] && exit 0; echo "ERROR: unable to select packages: wayhop (no such package)"; exit 1; fi
          setv wayhop "$(cat "$ST/feedver")"; f="$(cat "$ST/feedver")"; sh "$WORK/put" "${f%%-*}" ;;
        */wayhop_*.ipk) v="${p##*/wayhop_}"; v="${v%%_*}"; setv wayhop "$v"; sh "$WORK/put" "${v%%-*}" ;;
        curl) wish curl; [ "${MOCK_NOCURL:-}" = 1 ] && { echo "Unknown package 'curl'."; exit 1; }; cp "$WORK/curl.tool" "$MOCKS/curl"; setv curl 8 ;;
        sing-box) wish sing-box; [ "${MOCK_CUT:-}" = sing-box ] && { echo "ERROR: sing-box: package file is truncated"; exit 1; }; printf '#!/bin/sh\n' > "$MOCKS/sing-box"; chmod +x "$MOCKS/sing-box"; setv sing-box 1 ;;
        *) setv "$p" 1 ;;
      esac
    done; exit 0 ;;
  del|remove)
    [ "${MOCK_STUCK:-}" = 1 ] && { echo "ERROR: database is read-only"; exit 1; }
    unwish "$2"
    [ "$2" = wayhop ] && [ -n "$(ver wayhop)" ] && { sh "$WORK/take"; setv wayhop ""; }; exit 0 ;;
esac
exit 1
EOF

KEYS="$HERE/../feed/keys"
export FEED KEYS
unset SSH_CONNECTION LC_ALL WAYHOP_FEED 2>/dev/null
LANG=C; export LANG

# --- a router ---
router() { # openwrt-apk|openwrt-opkg|keenetic|entware
  SYSTEM="$1"; ROOT="$WORK/root"; ST="$WORK/state"; SRV="$WORK/srv"; MOCKS="$WORK/bin"; CALLS="$WORK/calls"
  rm -rf "$ROOT" "$ST" "$SRV" "$MOCKS"; mkdir -p "$ROOT/tmp" "$ROOT/proc" "$ROOT/bin" "$ST" "$SRV/feed" "$SRV/github" "$MOCKS"
  : > "$CALLS"; : > "$ST/pkgs"; echo "0.6.7-r1" > "$ST/feedver"
  cp "$BASE"/* "$MOCKS/"; cp "$WORK/wget.tool" "$MOCKS/wget"
  printf '#!/bin/sh\nexec "%s" "$@"\n' "$REAL_SH" > "$MOCKS/sh"
  printf '\177ELF\001\001' > "$MOCKS/busybox"; cp "$MOCKS/busybox" "$ROOT/bin/"   # a little-endian program
  export ROOT ST SRV MOCKS CALLS
  unset MOCK_UID MOCK_DATE MOCK_FREE MOCK_TMP MOCK_PING MOCK_LANG MOCK_BUSY MOCK_PANEL MOCK_NET MOCK_GITHUB MOCK_WGET MOCK_SIG MOCK_LISTS MOCK_OTHER MOCK_SB MOCK_FULL MOCK_NOCURL MOCK_STUCK MOCK_CUT MOCK_INT MOCK_WHO MOCK_SLOW STUB_RC STUB_SAY 2>/dev/null
  echo "MemTotal:         250000 kB" > "$ROOT/proc/meminfo"
  cp "$KEYS/wayhop.pub" "$SRV/feed/wayhop.pub"
  cp "$HERE/../openwrt/uninstall.sh" "$SRV/feed/uninstall-openwrt.sh"; cp "$HERE/../uninstall.sh" "$SRV/feed/uninstall-entware.sh"
  echo '{ "tag_name": "v0.6.7" }' > "$SRV/latest.json"
  # The release installer, reduced to what it leaves behind. It ends where bootstrap.sh ends.
  cat > "$SRV/github/bootstrap.sh" <<'B'
#!/bin/sh
echo "bootstrap $*" >> "$CALLS"
[ -z "${STUB_SAY:-}" ] || echo "$STUB_SAY"
[ "${STUB_RC:-0}" = 0 ] || exit "$STUB_RC"
sh "$WORK/put" 0.6.7
if [ -d "$ROOT/opt/etc" ]; then cp "$SRV/feed/uninstall-entware.sh" "$ROOT/opt/etc/wayhop/uninstall.sh"
else cp "$SRV/feed/uninstall-openwrt.sh" "$ROOT/etc/wayhop/uninstall.sh"; fi
B
  case "$1" in
    openwrt-apk|openwrt-opkg|keenetic|entware) ;;
    *) echo "no such router: $1" >&2; exit 2 ;;
  esac
  case "$1" in
    openwrt-*)
      mkdir -p "$ROOT/etc/init.d" "$ROOT/usr/sbin"
      printf "DISTRIB_RELEASE='25.12.2'\nDISTRIB_ARCH='aarch64_cortex-a53'\n" > "$ROOT/etc/openwrt_release"
      MOCK_M=aarch64; MOCK_ARCHS="aarch64_cortex-a53" ;;
    *) mkdir -p "$ROOT/opt/bin" "$ROOT/opt/sbin" "$ROOT/opt/etc/init.d" "$ROOT/opt/etc/opkg"
      MOCK_M=mips; MOCK_ARCHS="mipsel-3x mipsel-3.4"; MOCK_WGET=BusyBox
      printf 'src/gz entware http://bin.entware.net/mipselsf-k3.4\narch all 100\n' > "$ROOT/opt/etc/opkg.conf" ;;
  esac
  case "$1" in
    openwrt-apk) mkdir -p "$ROOT/etc/apk/keys" "$ROOT/etc/apk/repositories.d"; echo aarch64_cortex-a53 > "$ROOT/etc/apk/arch"; echo base-files > "$ROOT/etc/apk/world"
      echo "https://downloads.example.com/packages.adb" > "$ROOT/etc/apk/repositories.d/distfeeds.list"
      printf '#!/bin/sh\nexec sh "$WORK/pm" apk "$@"\n' > "$MOCKS/apk" ;;
    openwrt-opkg) mkdir -p "$ROOT/etc/opkg/keys"; echo "# add your custom package feeds here" > "$ROOT/etc/opkg/customfeeds.conf"
      echo "option check_signature" > "$ROOT/etc/opkg.conf" ;;
    keenetic) : > "$ROOT/bin/ndmc" ;;
  esac
  case "$1" in openwrt-apk) ;; *)
    if [ "$1" = openwrt-opkg ]; then ro_o="$MOCKS/opkg"; else ro_o="$ROOT/opt/bin/opkg"; fi
    printf '#!/bin/sh\nexec sh "$WORK/pm" opkg "$@"\n' > "$ro_o"; chmod +x "$ro_o" ;;
  esac
  chmod +x "$MOCKS"/*; chmod -x "$MOCKS/busybox"; chmod +x "$MOCKS/busybox"
  export MOCK_M MOCK_ARCHS MOCK_WGET
}
# The release installer itself, from this tree, over a stand-in for the program: its absolute paths lead into
# the root, and the start script is a small one with the real one's refusals. KILL_AT=N kills it before
# its Nth change, as a power cut does.
real_installer() {
  ri_d="$SRV/pkg"; mkdir -p "$ri_d" "$ROOT/etc"; ri_in="$HERE/.."; ri_i=S99wayhop
  case "$SYSTEM" in openwrt-*) ri_in="$HERE/../openwrt"; ri_i=wayhop.init; : > "$ROOT/etc/rc.common" ;; esac
  for ri_f in "$ri_in/install.sh" "$ri_in/uninstall.sh" "$HERE/../harden-state.sh" "$HERE/../identity-match.sh" "$HERE/../retire-iptv.sh"; do
    sed "s#\(^\|[^A-Za-z0-9_.}/-]\)/\(opt\|etc\|usr/sbin\|usr/bin\|var/lib\|tmp\|lib/upgrade\|lib/netifd\|proc/meminfo\|proc/version\|proc/uptime\|bin/ndmc\|sys\|overlay\)#\1$ROOT/\2#g" "$ri_f" > "$ri_d/${ri_f##*/}"
  done
  ri_k='echo $$ > "$ST/installer"; [ -z "${KILL_AT:-}" ] || echo "$KILL_AT" > "$ST/killat"'
  sed "s#^hdr \"Install\"\$#&; $(printf '%s' "$ri_k" | sed 's/[&#\\]/\\&/g')#" "$ri_d/install.sh" > "$ri_d/i"; grep -q killat "$ri_d/i" || { echo "real_installer: no Install step" >&2; exit 2; }
  { echo '#!/bin/sh'; cat "$WORK/prelude" "$ri_d/i"; } > "$ri_d/install.sh"; rm "$ri_d/i"
  cp "$HERE/../openwrt/wayhop.keep" "$ri_d/"
  cat > "$ri_d/wayhop" <<'B'
#!/bin/sh
case "$*" in *--version*) echo "wayhop 0.6.7 (abcdef1, 2027-01-01T00:00:00Z)" ;; esac
B
  cat > "$ri_d/$ri_i" <<'I'
#!/bin/sh
echo "init $1" >> "$CALLS"
e="$ROOT/etc"; b="$ROOT/usr/sbin/wayhop"
if [ -d "$ROOT/opt/etc" ]; then b="$ROOT/opt/sbin/wayhop"; elif [ ! -f "$e/wayhop/config.json" ]; then [ "$1" != start ] || exit 1; fi
case "$1" in
  enable) mkdir -p "$e/rc.d"; : > "$e/rc.d/S95wayhop" ;;
  stop) rm -f "$ST/running" ;;
  start|restart) [ -x "$b" ] || exit 1; if [ -n "${MOCK_SLOW:-}" ]; then echo "$MOCK_SLOW" > "$ST/slow"; fi; : > "$ST/running" ;;
esac
I
  chmod +x "$ri_d"/*
  for ri_c in chmod cp ln mkdir mv rm sync; do
    ri_r="$(PATH="$SYSTEM_PATH" command -v "$ri_c")"
    cat > "$MOCKS/$ri_c" <<K
#!/bin/sh
if [ -f "\$ST/killat" ]; then
  read -r n < "\$ST/killat"; read -r p < "\$ST/installer"; n=\$((n - 1)); echo "\$n" > "\$ST/killat"
  if [ "\$n" = 0 ]; then kill "-\${KILL_SIG:-9}" "\$p" 2>/dev/null; [ -z "\${KILL_SIG:-}" ] || kill "-\$KILL_SIG" \$\$; exit 1; fi
fi
exec "$ri_r" "\$@"
K
    chmod +x "$MOCKS/$ri_c"
  done
  printf '#!/bin/sh\necho "bootstrap $*" >> "$CALLS"\nexec %s "$SRV/pkg/install.sh" ${INSTALL_ARGS---arch arm64} </dev/null\n' "$SH" > "$SRV/github/bootstrap.sh"
}
with_curl() { cp "$WORK/curl.tool" "$MOCKS/curl"; chmod +x "$MOCKS/curl"; }
entware_feed() { # VERSION [bad]: the feed's Entware directory for this router
  ef_d="$SRV/feed/entware/mipsel-3.4"; mkdir -p "$ef_d"; ef_f="wayhop_$1_mipsel-3.4.ipk"; echo "package $1" > "$ef_d/$ef_f"
  ef_s="$(sha256sum "$ef_d/$ef_f" | cut -d' ' -f1)"; [ "${2:-}" = bad ] && ef_s="$(printf '%064d' 0)"
  printf 'Package: amneziawg-go\nVersion: 3\nFilename: amneziawg-go_3.ipk\nSHA256sum: %064d\n\nPackage: wayhop\nVersion: %s\nFilename: %s\nSize: 9\nSHA256sum: %s\n\n' 1 "$1" "$ef_f" "$ef_s" > "$ef_d/Packages"
}
installed() { # package|release VERSION
  sh "$WORK/put" "$2"
  case "$SYSTEM" in openwrt-*) in_e="$ROOT/etc/wayhop"; in_u=uninstall-openwrt.sh ;; *) in_e="$ROOT/opt/etc/wayhop"; in_u=uninstall-entware.sh ;; esac
  if [ "$1" = package ]; then
    echo "wayhop $2-r1" >> "$ST/pkgs"
    case "$SYSTEM" in
      openwrt-apk) cp "$KEYS/wayhop-apk.pem.pub" "$ROOT/etc/apk/keys/wayhop.pem"; echo wayhop >> "$ROOT/etc/apk/world"; echo "$FEED/apk/aarch64_cortex-a53/packages.adb" > "$ROOT/etc/apk/repositories.d/wayhop.list" ;;
      openwrt-opkg) cp "$KEYS/wayhop.pub" "$ROOT/etc/opkg/keys/4f22205b1687318e"; echo "src/gz wayhop $FEED/ipk/aarch64_cortex-a53" >> "$ROOT/etc/opkg/customfeeds.conf" ;;
      *) echo "src/gz wayhop $FEED/entware/mipsel-3.4" >> "$ROOT/opt/etc/opkg/customfeeds.conf" ;;
    esac
  else cp "$SRV/feed/$in_u" "$in_e/uninstall.sh"; fi
}
run() { # arguments; answers in $ANSWERS (unset = no terminal)
  if [ -n "${ANSWERS+x}" ]; then printf '%b' "$ANSWERS" > "$WORK/tty"; tty="$WORK/tty"; else tty="$WORK/no-terminal"; fi
  BEFORE="$(snapshot)"
  # as from "wget -qO- ... | sh": the script is the input
  RUNS=$((RUNS + 1)); cat "$WORK/prelude" "$SCRIPT" > "$WORK/input"; began="$(date +%s)"
  if PATH="$MOCKS" WAYHOP_TEST_ROOT="$ROOT" WAYHOP_TEST_TTY="$tty" $SH -s -- "$@" < "$WORK/input" > "$WORK/out" 2>&1; then RC=0; else RC=$?; fi
  TOOK=$(($(date +%s) - began))
  unset ANSWERS
}
no_github_by_wget() { ! grep -q '^wget https://github.com' "$CALLS"; }
RUNS=0; TOOK=0

suite() {
RC=-

# ---- install ----
router openwrt-apk; run
check "apk: installs with no arguments and no terminal" rc 0
check "apk: through the package manager" called "apk add wayhop"
check "apk: the panel's address" said "http://192.0.2.1:8088"
check "apk: the feed line" line_in /etc/apk/repositories.d/wayhop.list "$FEED/apk/aarch64_cortex-a53/packages.adb"
check "apk: the feed key is the published one" cmp -s "$ROOT/etc/apk/keys/wayhop.pem" "$KEYS/wayhop-apk.pem.pub"
check "apk: github.com is not needed" not grep -q 'github\.com' "$CALLS"
check "apk: no lock or temporary folder is left" not has /tmp/wayhop-sh.lock
check "an unknown language speaks both" said "Готово"
check "an unknown language speaks both (en)" said "Done, WayHop is installed"

router openwrt-opkg; echo "src/gz mine https://other.example.net/x" >> "$ROOT/etc/opkg/customfeeds.conf"; run
check "opkg: installs" rc 0
check "opkg: through the package manager" called "opkg install wayhop"
check "opkg: the feed line" line_in /etc/opkg/customfeeds.conf "src/gz wayhop $FEED/ipk/aarch64_cortex-a53"
check "opkg: the owner's own feed stays" line_in /etc/opkg/customfeeds.conf "src/gz mine https://other.example.net/x"
check "opkg: the key under its fingerprint" cmp -s "$ROOT/etc/opkg/keys/4f22205b1687318e" "$KEYS/wayhop.pub"
check "opkg: no warning where wget checks certificates" not said "came unchecked"
check "opkg: github.com is not needed" not grep -q 'github\.com' "$CALLS"

router keenetic; run
check "keenetic: installs" rc 0
check "keenetic: curl first, its wget does not check who answers" called "opkg install curl ca-bundle"
check "keenetic: the release archive for a little-endian MIPS" called "bootstrap --arch mipsle --entware"
check "keenetic: github.com is asked by curl alone" no_github_by_wget
check "keenetic: the address" said "http://192.0.2.1:8088"
check "keenetic: a script that came through a wget that checks nobody says so" said "came unchecked"
run
check "keenetic: with curl there, the printed lines use it" said "curl -fsSL $FEED/wayhop.sh | sh -s -- update"

router entware; MOCK_ARCHS=mips-3.4; printf '\177ELF\001\002' > "$MOCKS/busybox"; cp "$MOCKS/busybox" "$ROOT/bin/"; run
check "entware on a big-endian MIPS: the right archive" called "bootstrap --arch mips --entware"

router entware; MOCK_M=armv7l; MOCK_ARCHS=armv7-3.2; printf 'Features\t: half thumb vfp neon vfpv3 vfpv4\n' > "$ROOT/proc/cpuinfo"; with_curl; run
check "entware on ARMv7: installs" rc 0
check "entware on ARMv7: the right archive" called "bootstrap --arch arm --entware"
check "entware: a present curl is not installed again" not called "opkg install curl"

router keenetic; with_curl; MOCK_GITHUB=down; export MOCK_GITHUB; entware_feed 0.6.7-1; run
check "keenetic without github.com: the feed's package" rc 0
check "keenetic without github.com: its wget is not asked instead" no_github_by_wget
check "keenetic without github.com: opkg gets the checked file" called "wayhop_0.6.7-1_mipsel-3.4.ipk"
check "keenetic without github.com: the feed line has Entware's own name of the CPU" line_in /opt/etc/opkg/customfeeds.conf "src/gz wayhop $FEED/entware/mipsel-3.4"

router openwrt-apk; mkdir -p "$ROOT/etc/wayhop"; echo '{ "listen": ":9000" }' > "$ROOT/etc/wayhop/config.json"; run
check "earlier settings: installs" rc 0
check "earlier settings: kept and used" said ":9000"
check "earlier settings without a password: asks to make one up" said "make up a login"
router openwrt-apk; mkdir -p "$ROOT/etc/wayhop"; echo '{ "listen": ":9000", "auth": { "password_hash": "x" } }' > "$ROOT/etc/wayhop/config.json"; run
check "earlier settings with a password: the old one is named" said "sign in with the login and password you had"
router openwrt-apk; SSH_CONNECTION="198.51.100.7 50000 198.51.100.1 22"; export SSH_CONNECTION; run; unset SSH_CONNECTION
check "the address the ssh session came to is offered" said "http://198.51.100.1:8088"
router openwrt-apk; MOCK_BUSY="80 8088"; export MOCK_BUSY; run
check "port 8088 taken: installs on a free one" said "http://192.0.2.1:8089"
router openwrt-apk; echo mips64_octeonplus > "$ROOT/etc/apk/arch"; echo "DISTRIB_ARCH='other'" > "$ROOT/etc/openwrt_release"; run
check "a CPU the feed has no package for: installs" rc 0
check "a CPU the feed has no package for: the archive" called "bootstrap --arch arm64 --openwrt"
check "a CPU the feed has no package for: curl from the router's own feed" called "apk add curl"
check "a CPU the feed has no package for: the hanging wget is not used" no_github_by_wget
router openwrt-apk; echo mips64_octeonplus > "$ROOT/etc/apk/arch"; echo "DISTRIB_ARCH='other'" > "$ROOT/etc/openwrt_release"; MOCK_GITHUB=down; export MOCK_GITHUB; run
check "github.com down and no package in the feed: a failure" rc 1
check "github.com down and no package in the feed: named" said "github.com does not answer"
check "github.com down and no package in the feed: the hanging wget is not used" no_github_by_wget
router openwrt-apk; echo x86_64 > "$ROOT/etc/apk/arch"; echo "DISTRIB_ARCH='x86_64'" > "$ROOT/etc/openwrt_release"; run
check "x86_64 named on an ARM router: no package for another CPU" not called "apk add wayhop"
router openwrt-apk; echo "$FEED/apk/aarch64_cortex-a53" > "$ROOT/etc/apk/repositories.d/customfeeds.list"; echo "$FEED/awg/openwrt/25.12.2/x/y/packages.adb" >> "$ROOT/etc/apk/repositories.d/customfeeds.list"; run
check "an old form of the feed line is replaced" not line_in /etc/apk/repositories.d/customfeeds.list "$FEED/apk/aarch64_cortex-a53"
check "the AmneziaWG module's feed line stays" line_in /etc/apk/repositories.d/customfeeds.list "$FEED/awg/openwrt/25.12.2/x/y/packages.adb"
router openwrt-apk; MOCK_OTHER=bad; export MOCK_OTHER; run
check "another feed being broken does not stop the install" rc 0
for k in '><Q1cbaKRcyVfZzVWh5LPJhJOFEUZxw=' '=0.6.6-1'; do
  router openwrt-apk; installed package 0.6.6; sed "s/^wayhop\$/wayhop$k/" "$ROOT/etc/apk/world" > "$ST/w"; cat "$ST/w" > "$ROOT/etc/apk/world"; run update
  case "$k" in
    '><'*) check "apk, added from a file: updated all the same" test "$(cat "$ST/pkgs" | awk '$1 == "wayhop" { print $2 }')" = "$(cat "$ST/feedver")"
      check "apk, added from a file: follows the feed now" line_in /etc/apk/world wayhop ;;
    *) check "apk, a version somebody fixed: kept" line_in /etc/apk/world "wayhop$k"
      check "apk, a version somebody fixed: said so" said "fixed in the router's package settings"
      check "apk, a version somebody fixed: not called the newest" not said "already have the newest" ;;
  esac
done
router openwrt-apk; installed package 0.6.6; MOCK_OTHER=bad; export MOCK_OTHER; run update
check "another feed being broken does not stop the update" said "0.6.6 -> 0.6.7"
router openwrt-apk; installed package 0.6.6; MOCK_HUP=1; export MOCK_HUP; run update; unset MOCK_HUP
check "the terminal closed during the update: it is finished" said "0.6.6 -> 0.6.7"
check "the terminal closed during the update: nothing is left in /tmp" test ! -e "$ROOT/tmp/wayhop-sh.lock"
# A download cut short, at places all over the script and right before its end, runs nothing.
router openwrt-apk; cut_n="$(wc -c < "$SCRIPT")"; cut_i=0; cut_bad=""
for cut_at in $(awk -v n="$cut_n" 'BEGIN { for (i = 97; i < n - 12; i += int(n / 60)) print i; for (i = n - 12; i < n - 1; i++) print i }'); do
  head -c "$cut_at" "$SCRIPT" > "$WORK/input"
  if PATH="$MOCKS" WAYHOP_TEST_ROOT="$ROOT" WAYHOP_TEST_TTY="$WORK/no-terminal" $SH -s < "$WORK/input" > "$WORK/out" 2>&1; then
    grep -q '^{' "$WORK/input" && cut_bad="$cut_bad $cut_at"
  elif grep -q 'not found' "$WORK/out"; then cut_bad="$cut_bad $cut_at"; fi
  cut_i=$((cut_i + 1))
done
check "a cut download runs nothing ($cut_i places; bad:$cut_bad)" test -z "$cut_bad$(cat "$CALLS")"

# ---- sing-box ----
router openwrt-apk; MOCK_FREE=120000; export MOCK_FREE; ANSWERS='\n'; run
check "sing-box: offered with a terminal, Enter means yes" called "apk add sing-box"
router openwrt-apk; MOCK_FREE=120000; export MOCK_FREE; ANSWERS='n\n'; run
check "sing-box: no is no" not called "apk add sing-box"
router openwrt-apk; MOCK_FREE=120000; export MOCK_FREE; run
check "sing-box: not without a terminal" not called "apk add sing-box"
router openwrt-apk; MOCK_FREE=120000; MOCK_SB=1.11.4; export MOCK_FREE MOCK_SB; ANSWERS='\n'; run
check "sing-box: a version WayHop does not work with is not offered" not said "sing-box"
router openwrt-opkg; ANSWERS='\n'; run
check "sing-box: not offered where it does not fit" not said "sing-box"

# ---- present ----
for s in openwrt-apk openwrt-opkg keenetic entware; do
  for h in package release; do
    router "$s"; installed "$h" 0.6.6; run
    check "$s $h: present without a terminal succeeds" rc 0
    check "$s $h: present without a terminal changes nothing" unchanged
    check "$s $h: prints the update line" said "sh -s -- update"
    check "$s $h: prints the removal line" said "sh -s -- remove"
    router "$s"; installed "$h" 0.6.6; ANSWERS='4\n'; run
    check "$s $h: the menu's exit changes nothing" unchanged
    router "$s"; installed "$h" 0.6.6; ANSWERS=''; run
    check "$s $h: a closed terminal changes nothing" unchanged
    router "$s"; installed "$h" 0.6.6; run status
    check "$s $h: status names the version" said "WayHop 0.6.6"
    check "$s $h: status changes nothing" unchanged

    # ---- update ----
    router "$s"; with_curl; entware_feed 0.6.7-1; installed "$h" 0.6.6; run update
    check "$s $h: updates" rc 0
    check "$s $h: says from what to what" said "0.6.6 -> 0.6.7"
    if [ "$h" = package ]; then check "$s $h: stays with the package manager" not called "bootstrap "
    else check "$s $h: stays with the archive" called "bootstrap "; fi
    router "$s"; with_curl; entware_feed 0.6.7-1; installed "$h" 0.6.7; run update
    check "$s $h: the newest is left alone" said "already have the newest"
    check "$s $h: the newest is not installed again" not called "bootstrap "

    # ---- remove ----
    router "$s"; installed "$h" 0.6.6; case "$s" in openwrt-*) e=/etc/wayhop; v=/var/lib/wayhop; b=/usr/sbin/wayhop ;; *) e=/opt/etc/wayhop; v=/opt/var/wayhop; b=/opt/sbin/wayhop ;; esac
    run remove
    check "$s $h: remove succeeds" rc 0
    check "$s $h: remove takes the program" not has "$b"
    check "$s $h: remove keeps the settings" has "$e/config.json"
    check "$s $h: remove keeps the connections and keys" has "$v/connections"
    check "$s $h: remove takes the feed line" not grep -rqs "$FEED" "$ROOT/etc" "$ROOT/opt/etc/opkg"
    check "$s $h: remove takes the feed key" not has /etc/apk/keys/wayhop.pem
    router "$s"; installed "$h" 0.6.6; run remove --all
    check "$s $h: remove --all without a yes refuses" rc 2
    check "$s $h: remove --all without a yes changes nothing" unchanged
    router "$s"; installed "$h" 0.6.6; run remove --all --yes
    check "$s $h: remove --all --yes succeeds" rc 0
    check "$s $h: remove --all takes the settings" not has "$e"
    check "$s $h: remove --all takes the connections and keys" not has "$v"
    check "$s $h: remove --all takes the program" not has "$b"

    # ---- dry run ----
    for a in install update remove "remove --all"; do
      router "$s"; [ "$a" = install ] || installed "$h" 0.6.6
      # shellcheck disable=SC2086
      run $a --dry-run
      check "$s $h: $a --dry-run changes nothing" unchanged
      check "$s $h: $a --dry-run succeeds" rc 0
    done
  done
done
router openwrt-apk; installed package 0.6.6; ANSWERS='1\n'; run
check "menu: 1 updates" said "0.6.6 -> 0.6.7"
router openwrt-apk; installed package 0.6.6; ANSWERS='2\ny\nn\n'; run
check "menu: 2 removes" not has /usr/sbin/wayhop
check "menu: 2 keeps the settings unless told" has /etc/wayhop/config.json
router openwrt-apk; installed package 0.6.6; ANSWERS='2\nn\n'; run
check "menu: removal is asked about" unchanged
router openwrt-apk; installed package 0.6.6; ANSWERS='2\ny\ny\n'; run
check "menu: settings go after a second yes" not has /etc/wayhop
router openwrt-apk; installed package 0.6.6; ANSWERS='Нет\n'; run remove --all
check "remove --all: a Russian no is a no" unchanged
router openwrt-apk; installed package 0.6.6; ANSWERS='\n'; run remove --all
check "remove --all: Enter is a no" unchanged
router openwrt-apk; installed package 0.6.6; ANSWERS='да\n'; run remove --all
check "remove --all: a Russian yes is a yes" not has /etc/wayhop

# ---- removal: the harder ones ----
router openwrt-apk; installed package 0.6.6; cp "$SRV/feed/uninstall-openwrt.sh" "$ROOT/etc/wayhop/uninstall.sh"; echo old > "$ROOT/usr/sbin/wayhop.bak"; run remove
check "package and archive on one router: the package goes" called "apk del wayhop"
check "package and archive on one router: the archive's copy goes" not has /usr/sbin/wayhop.bak
check "package and archive on one router: settings stay" has /etc/wayhop/config.json
router openwrt-apk; installed package 0.6.6; echo "amneziawg-tools 3" >> "$ST/pkgs"; run remove
check "AmneziaWG from the same feed keeps the feed line" line_in /etc/apk/repositories.d/wayhop.list "$FEED/apk/aarch64_cortex-a53/packages.adb"
check "AmneziaWG from the same feed keeps the key" has /etc/apk/keys/wayhop.pem
router openwrt-apk; installed release 0.5.0; printf '#!/bin/sh\n# WayHop (wayhop) uninstaller, an old one\necho old-uninstaller >> "$CALLS"\n' > "$ROOT/etc/wayhop/uninstall.sh"; run remove
check "an old saved uninstaller is not the one used while the feed answers" not called old-uninstaller
router openwrt-apk; installed release 0.5.0; printf '#!/bin/sh\n# WayHop (wayhop) uninstaller, an old one\necho old-uninstaller >> "$CALLS"; sh "$WORK/take"\n' > "$ROOT/etc/wayhop/uninstall.sh"; MOCK_NET=down; export MOCK_NET; run remove
check "removal works without internet" rc 0
check "without internet the program switches its routing off, then the saved uninstaller runs" test "$(grep -n -m1 routing-off "$CALLS" | cut -d: -f1)" -lt "$(grep -n -m1 old-uninstaller "$CALLS" | cut -d: -f1)"
router openwrt-apk; installed release 0.5.0; rm "$ROOT/etc/wayhop/uninstall.sh"; MOCK_NET=down; export MOCK_NET; run remove
check "no uninstaller anywhere: refused" rc 2
check "no uninstaller anywhere: nothing changes" unchanged
router keenetic; installed release 0.6.6; MOCK_WGET=BusyBox; run remove
check "keenetic: an uninstaller from a wget that checks nobody is not run" called "routing-off"
check "keenetic: removed by the saved one" not has /opt/sbin/wayhop
router openwrt-apk; installed package 0.6.6; MOCK_STUCK=1; export MOCK_STUCK; run remove --all --yes
check "the package manager refusing: a failure" rc 1
check "the package manager refusing: the settings are not deleted" has /etc/wayhop/config.json
router openwrt-apk; mkdir -p "$ROOT/etc/wayhop"; echo '{}' > "$ROOT/etc/wayhop/config.json"; run remove
check "nothing installed: settings are mentioned and stay" unchanged
router openwrt-apk; mkdir -p "$ROOT/etc/wayhop"; echo '{}' > "$ROOT/etc/wayhop/config.json"; run remove --all --yes
check "nothing installed: --all clears old settings" not has /etc/wayhop
router openwrt-apk; run remove; check "nothing at all: said so" said "not installed"

# ---- an installation that was cut short, and one that stands still ----
for s in openwrt-apk openwrt-opkg keenetic entware; do
  case "$s" in openwrt-*) e=/etc/wayhop; i=/etc/init.d/wayhop; b=/usr/sbin/wayhop ;; *) e=/opt/etc/wayhop; i=/opt/etc/init.d/S99wayhop; b=/opt/sbin/wayhop ;; esac
  for gone in "$e/config.json" "$i" "$b"; do
    for a in "" install update; do
      router "$s"; with_curl; installed release 0.6.7; rm "$ROOT$gone" "$ST/running"; ANSWERS='4\n'
      # shellcheck disable=SC2086
      run $a
      check "$s: cut short, no $gone: '$a' finishes the installation" rc 0
      check "$s: cut short, no $gone: '$a' brings it" has "$gone"
      check "$s: cut short, no $gone: '$a' leaves it running" test -e "$ST/running"
    done
    router "$s"; installed release 0.6.7; rm "$ROOT$gone" "$ST/running"; run status
    check "$s: cut short, no $gone: status says so" said "cut short"
    check "$s: cut short, no $gone: status changes nothing" unchanged
    run remove
    check "$s: cut short, no $gone: remove works" rc 0
    check "$s: cut short, no $gone: remove takes the program" not has "$b"
  done
  router "$s"; with_curl; installed release 0.6.7; rm "$ROOT$b" "$ST/running"; : > "$ROOT$b.bak.gz"; run update
  check "$s: a program the start script puts back is an update, not a new installation" not said "cut short"
  for h in package release; do
    router "$s"; with_curl; entware_feed 0.6.7-1; installed "$h" 0.6.7; rm "$ST/running"; run update
    check "$s $h: the newest, not running: succeeds" rc 0
    check "$s $h: the newest, not running: is started" test -e "$ST/running"
    check "$s $h: the newest, not running: nothing is downloaded for that" not called "bootstrap "
    case "$s" in openwrt-*) check "$s $h: the newest, not running: starts with the router again" called "init enable" ;; esac
    router "$s"; with_curl; entware_feed 0.6.7-1; installed "$h" 0.6.7; rm "$ST/running"; printf '#!/bin/sh\nexit 0\n' > "$ROOT$i"; run update
    check "$s $h: the newest, does not start: not called fine" not said "already have the newest"
    if [ "$h" = package ]; then check "$s $h: the newest, does not start: a failure" rc 1
    else check "$s $h: the newest, does not start: installed again" called "bootstrap "; fi
  done
done
router keenetic; with_curl; installed release 0.6.7; rm "$ROOT/opt/etc/wayhop/config.json" "$ST/running"; MOCK_GITHUB=down; export MOCK_GITHUB; entware_feed 0.6.7-1; run
check "keenetic: cut short and no github.com: finished with the feed's package" called "wayhop_0.6.7-1_mipsel-3.4.ipk"
check "keenetic: cut short and no github.com: works" test -e "$ST/running"
router openwrt-opkg; installed release 0.6.7; rm "$ROOT/etc/wayhop/config.json" "$ST/running"; MOCK_FREE=9000; MOCK_FULL=old; export MOCK_FREE MOCK_FULL; run
check "cut short: the half-installed program does not take the room of the new one" rc 0

# ---- the release installers themselves ----
for s in openwrt-apk keenetic; do
  case "$s" in openwrt-*) e=/etc/wayhop; i=/etc/init.d/wayhop; b=/usr/sbin/wayhop ;; *) e=/opt/etc/wayhop; i=/opt/etc/init.d/S99wayhop; b=/opt/sbin/wayhop ;; esac
  # OpenWrt: a processor the feed has no package for, which takes the archive
  archive() { router "$s"; with_curl; [ "$s" = keenetic ] || { echo other > "$ROOT/etc/apk/arch"; echo "DISTRIB_ARCH='other'" > "$ROOT/etc/openwrt_release"; }; real_installer; }
  # nothing half done, no temporary files, starts with the router
  whole() {
    cmp -s "$ROOT$b" "$SRV/pkg/wayhop" && [ -x "$ROOT$i" ] && [ -s "$ROOT$e/config.json" ] && [ -e "$ST/running" ] &&
      [ -z "$(find "$ROOT" -name '*wayhop*.new' ! -path '*/keep.d/*')" ] && { [ "$s" = keenetic ] || [ -e "$ROOT/etc/rc.d/S95wayhop" ]; }
  }
  archive; run
  check "$s: the release installer installs" rc 0
  check "$s: the release installer leaves everything in its place" whole
  check "$s: the release installer leaves the uninstaller" test -s "$ROOT$e/uninstall.sh"
  check "$s: the settings folder is closed to others" test "$(ls -ld "$ROOT$e" | cut -c1-10)" = drwx------
  check "$s: the settings file is closed to others" test "$(ls -l "$ROOT$e/config.json" | cut -c1-10)" = -rw-------
  archive; MOCK_BUSY=8088; MOCK_WHO=77/other; export MOCK_BUSY MOCK_WHO; run
  check "$s: port 8088 taken: the installer picks a free one" said "http://192.0.2.1:8089"
  archive; MOCK_BUSY=8088; export MOCK_BUSY; run
  check "$s: port 8088 taken by a program without a name: a free one" said "http://192.0.2.1:8089"
  archive; MOCK_BUSY=8088; MOCK_WHO=77/other; export MOCK_BUSY MOCK_WHO; mkdir -p "$ROOT$e"; cp "$SRV/pkg/wayhop" "$ROOT$b"; cp "$SRV/pkg/$ri_i" "$ROOT$i"; run
  check "$s: port 8088 taken, after an installation cut short: a free one" said "http://192.0.2.1:8089"
  if [ "$s" = openwrt-apk ]; then
    archive; MOCK_FREE=120000; MOCK_CUT=sing-box; INSTALL_ARGS="--arch arm64 --with-sing-box"; export MOCK_FREE MOCK_CUT INSTALL_ARGS; run; unset INSTALL_ARGS
    check "$s: the release installer: sing-box that did not come does not fail it" whole
    check "$s: the release installer: it was asked for" called "apk add sing-box"
    check "$s: the release installer: apk does not go on wanting it" not line_in /etc/apk/world sing-box
  fi
  with_066() { # as the installer of 0.6.6 left it, with settings of its owner
    archive; installed release 0.6.6; mkdir -p "$ROOT/etc/rc.d"; : > "$ROOT/etc/rc.d/S95wayhop"; cp "$SRV/pkg/$ri_i" "$ROOT$i"
    printf '{\n  "listen": ":9000",\n  "auth": { "password_hash": "x" }\n}\n' > "$ROOT$e/config.json"
  }
  with_066; MOCK_SLOW=12; export MOCK_SLOW; run update
  check "$s: a slow start is waited for" said "0.6.6 -> 0.6.7"
  check "$s: a slow start does not undo the update" whole
  with_066; MOCK_BUSY=9000; export MOCK_BUSY; rm "$ST/running"; run update
  check "$s: the panel's port taken while WayHop stood still: a free one" said "http://192.0.2.1:8089"

  # The changes the installer makes, cut short right before one: by the power, by Ctrl+C, or that one change
  # failing (KILL_SIG=0, which signals nobody; the same when Ctrl+C is ignored, in the background). Every fourth, not
  # the same ones in each shell; KILL_STRIDE=1 takes them all (two minutes and a half a shell).
  stride="${KILL_STRIDE:-4}"; case "$SH_NAME" in sh) first=1 ;; *) first=2 ;; esac
  for from in "" 0.6.6; do for KILL_SIG in "" INT 0; do
    [ "$from$KILL_SIG" != 0 ] || continue
    n=$((first - stride)); [ -z "$KILL_SIG" ] || n=$((n + stride / 2)); bad=""; export KILL_SIG; if [ -n "$from" ]; then a=update; what="an update"; else a=install; what="an installation"; fi
    while [ "$n" -lt 80 ]; do
      n=$((n + stride)); [ "$n" -gt 0 ] || continue; if [ -n "$from" ]; then with_066; else archive; fi
      KILL_AT=$n; export KILL_AT; run $a; unset KILL_AT
      left="$(cat "$ST/killat" 2>/dev/null)"; rm -f "$ST/killat"
      if [ -z "$KILL_SIG" ]; then   # the router comes up again
        rm -f "$ST/running"; { [ "$s" = keenetic ] || [ -e "$ROOT/etc/rc.d/S95wayhop" ]; } && [ -x "$ROOT$i" ] && sh "$ROOT$i" start
      elif [ -n "$from" ] && [ ! -e "$ST/running" ]; then bad="$bad $n:stopped"; fi
      run $a
      { whole && [ "$RC" = 0 ]; } || bad="$bad $n"
      [ -z "$from" ] || grep -q ':9000' "$ROOT$e/config.json" || bad="$bad $n:settings"
      [ "${left:-0}" -le 0 ] || break
    done
    check "$s: $what cut short by ${KILL_SIG:-the power} (0: a change that failed) at any of its steps (up to $n): the next run finishes it (not after:$bad)" test -z "$bad"
  done; done
  unset KILL_SIG
done

# ---- refusals before the first change ----
for s in openwrt-apk openwrt-opkg keenetic entware; do
  router "$s"; MOCK_NET=down; MOCK_PING=no; export MOCK_NET MOCK_PING; run
  check "$s: no internet is refused" rc 2
  check "$s: no internet is named" said "No internet on the router"
  check "$s: no internet changes nothing" unchanged
  router "$s"; MOCK_NET=down; export MOCK_NET; run
  check "$s: online without DNS is told apart" said "DNS"
  router "$s"; MOCK_NET=hang; export MOCK_NET; run
  check "$s: a hanging download is refused" rc 2
  check "$s: a hanging download is stopped, not waited out" test "$TOOK" -lt 80
  check "$s: a hanging download changes nothing" unchanged
  router "$s"; MOCK_NET=portal; export MOCK_NET; run
  check "$s: a login page is not taken for the feed" rc 2
  check "$s: a login page changes nothing" unchanged
  router "$s"; MOCK_FREE=9000; export MOCK_FREE; run
  check "$s: no space is refused" rc 2
  check "$s: no space gives the numbers" said "9 MB free"
  check "$s: no space changes nothing" unchanged
  router "$s"; MOCK_TMP=9000; export MOCK_TMP; run
  check "$s: a full /tmp is refused" rc 2
  check "$s: a full /tmp changes nothing" unchanged
  router "$s"; MOCK_FREE=0; export MOCK_FREE; run
  check "$s: a full flash is refused" rc 2
  for m in i686 armv6l armv5tel riscv64 sparc; do
    router "$s"; MOCK_M=$m; run
    check "$s: $m is refused" rc 2
    check "$s: $m is named" said "$m"
    check "$s: $m changes nothing" unchanged
  done
  router "$s"; MOCK_M=armv7l; printf 'Features\t: swp half thumb fastmult edsp tls\n' > "$ROOT/proc/cpuinfo"; run
  check "$s: ARMv7 without a floating-point unit is refused" rc 2
  check "$s: ARMv7 without a floating-point unit changes nothing" unchanged
  router "$s"; echo "MemTotal:          58000 kB" > "$ROOT/proc/meminfo"; run
  check "$s: 64 MB of memory is refused" rc 2
  check "$s: 64 MB of memory changes nothing" unchanged
  router "$s"; MOCK_DATE=19700101; export MOCK_DATE; run
  check "$s: a wrong clock is refused" rc 2
  check "$s: a wrong clock gives the command" said "date -s"
  check "$s: a wrong clock changes nothing" unchanged
  router "$s"; MOCK_UID=1000; export MOCK_UID; run
  check "$s: not root is refused" rc 2
  check "$s: not root changes nothing" unchanged
done
router keenetic; rm "$ROOT/opt/bin/opkg"; run
check "Keenetic without Entware is refused" rc 2
check "Keenetic without Entware gets the guide" said "INSTALL_SIMPLE.md"
router entware; rm "$ROOT/opt/bin/opkg"; run
check "a computer is refused" said "neither OpenWrt"
router keenetic; MOCK_NOCURL=1; export MOCK_NOCURL; run
check "no curl to be had: a failure, not an unchecked download" rc 1
check "no curl to be had: nothing is downloaded from github.com" not grep -q 'https://github.com' "$CALLS"
router openwrt-apk; mkdir "$ROOT/tmp/wayhop-sh.lock"; echo $$ > "$ROOT/tmp/wayhop-sh.lock/pid"; run
check "a second run beside the first is refused" rc 2
check "a second run leaves the first one's lock" has /tmp/wayhop-sh.lock/pid
router openwrt-apk; mkdir "$ROOT/tmp/wayhop-sh.lock"; echo 99999999 > "$ROOT/tmp/wayhop-sh.lock/pid"; run
check "a lock left by a killed run does not block" rc 0
router openwrt-apk; installed package 0.6.6; : > "$ROOT/etc/wayhop/update.pending"; echo $$ > "$ROOT/tmp/wayhop-update-verify.pid"; run update
check "an update still being judged is left alone" rc 2

# ---- bad signature, failures ----
for s in openwrt-apk openwrt-opkg; do
  router "$s"; MOCK_SIG=bad; export MOCK_SIG; run
  check "$s: a bad signature stops the install" rc 1
  check "$s: a bad signature is named" said "STOPPED"
  check "$s: a bad signature leaves the router as it was" unchanged
  router "$s"; installed package 0.6.6; MOCK_SIG=bad; export MOCK_SIG; run update
  check "$s: a bad signature stops the update" rc 1
  check "$s: a bad signature is not called the newest" said "STOPPED"
  router "$s"; installed package 0.6.6; MOCK_LISTS=bad; export MOCK_LISTS; run update
  check "$s: a feed that did not answer is not called the newest" rc 1
  router "$s"; MOCK_FULL=1; export MOCK_FULL; run
  check "$s: the flash filling up is named" said "Not enough free space"
  check "$s: the flash filling up leaves the router as it was" unchanged
  router "$s"; MOCK_CUT=1; export MOCK_CUT; run
  check "$s: a package cut on the way: a failure" rc 1
  check "$s: a package cut on the way leaves the router as it was" unchanged
  if [ "$s" = openwrt-apk ]; then pmc=apk; pma=add; else pmc=opkg; pma=install; fi
  check "$s: a package cut on the way: other packages install after it" sh "$WORK/pm" "$pmc" "$pma" ip-full
  router "$s"; MOCK_INT=1; export MOCK_INT; run
  check "$s: Ctrl+C while the package installs: stops" rc 130
  check "$s: Ctrl+C while the package installs leaves the router as it was" unchanged
  check "$s: nothing is ever allowed untrusted" not grep -qE 'allow-untrusted|force-signature|no-check' "$CALLS"
done
router openwrt-apk; installed package 0.6.6; rm "$ROOT/usr/sbin/wayhop" "$ROOT/etc/init.d/wayhop" "$ST/running"; : > "$ST/pkgs"; echo base-files > "$ROOT/etc/apk/world"; MOCK_CUT=1; export MOCK_CUT; run
check "a feed line that was there before a failed install stays" unchanged
router openwrt-apk; MOCK_FREE=120000; MOCK_CUT=sing-box; export MOCK_FREE MOCK_CUT; ANSWERS='\n'; run
check "sing-box: a failed download does not fail WayHop" rc 0
check "sing-box: apk does not go on wanting it" not line_in /etc/apk/world sing-box
check "sing-box: apk goes on wanting WayHop" line_in /etc/apk/world wayhop
router openwrt-apk; echo other > "$ROOT/etc/apk/arch"; echo "DISTRIB_ARCH='other'" > "$ROOT/etc/openwrt_release"; MOCK_NOCURL=1; export MOCK_NOCURL; run
check "curl: a failed download leaves the router as it was" unchanged
router keenetic; with_curl; MOCK_GITHUB=down; export MOCK_GITHUB; entware_feed 0.6.7-1 bad; run
check "keenetic: a package that does not match the index stops" said "STOPPED"
check "keenetic: a package that does not match the index is not installed" unchanged
router keenetic; with_curl; STUB_RC=1; STUB_SAY="wayhop-bootstrap: SHA-256 MISMATCH for x"; export STUB_RC STUB_SAY; entware_feed 0.6.7-1; run
check "keenetic: an archive that fails its check stops" said "STOPPED"
check "keenetic: an archive that fails its check is not replaced by the feed" unchanged
router openwrt-apk; echo "someone else's key" > "$ROOT/etc/apk/keys/wayhop.pem"; run
check "a foreign key in the place of WayHop's is not replaced" unchanged
router openwrt-apk; MOCK_PANEL=down; export MOCK_PANEL; run
check "a panel that does not answer is a failure" rc 1
router openwrt-apk; installed package 0.6.6; echo "wayhop 0.6.7-r1" > "$ST/pkgs"; run update
check "an update that was undone is not called the newest" rc 1
router openwrt-apk; installed package 0.6.7; rm "$ST/running"; MOCK_BUSY=8088; export MOCK_BUSY; run update
check "another program answering on the panel's port is not taken for WayHop" rc 1

if [ "$SH_NAME" = sh ]; then
  router openwrt-apk; MOCK_LISTS=hang; export MOCK_LISTS; run
  check "a package list that hangs is stopped" test "$TOOK" -lt 80
  check "a package list that hangs leaves the router as it was" unchanged
fi

# ---- language and the command line ----
router openwrt-apk; MOCK_LANG=ru; export MOCK_LANG; run
check "the router's Russian: only Russian" not said "Done"
check "the router's Russian: Russian" said "Готово"
router openwrt-apk; MOCK_LANG=en; export MOCK_LANG; run
check "the router's English: only English" not said "Готово"
router openwrt-apk; MOCK_LANG=ru; export MOCK_LANG; run --lang en
check "--lang wins" said "Done"
for a in "--all" "install --all" "remove update" "--lang de" "nonsense"; do
  router openwrt-apk
  # shellcheck disable=SC2086
  run $a
  check "'$a' is a wrong command line" rc 3
  check "'$a' changes nothing" unchanged
done
router openwrt-apk; run update
check "update before install says how to install" said "To install it"

# ---- a download cut short ----
n="$(wc -c < "$SCRIPT")"; full="$SCRIPT"; for part in 10 35 60 85 99; do
  router openwrt-apk; head -c $((n * part / 100)) "$full" > "$WORK/cut.sh"; SCRIPT="$WORK/cut.sh"; run; SCRIPT="$full"
  check "$part% of the script does nothing" unchanged
  check "$part% of the script runs nothing" not grep -q . "$CALLS"
done
}

# ---- what the script says it knows, against the feed ----
SH="sh"; SH_NAME=static; RC=-; : > "$WORK/out"
val() { sed -n "s/^$1=\"\(.*\)\"\$/\1/p" "$SCRIPT"; }
map="$HERE/../feed/arch-map.txt"
same_archs() { [ -n "$1" ] && [ "$(printf '%s\n' $1 | sort)" = "$(printf '%s\n' $2 | sort)" ]; }
check "OpenWrt architectures are the feed's" same_archs "$(val OPENWRT_ARCHS)" "$(awk '!/^#/ && NF { sub(/\|.*/, ""); $1 = ""; print }' "$map")"
check "Entware architectures are the feed's" same_archs "$(val ENTWARE_ARCHS)" "$(awk '!/^#/ && NF { sub(/.*\|/, ""); print }' "$map")"
# The names Entware's own opkg.conf gives (bin.entware.net/<repository>/installer/opkg.conf), not the
# repository names (mipselsf-k3.4): opkg refuses a package stamped with anything else.
check "Entware architectures are names its opkg accepts" same_archs "$(val ENTWARE_ARCHS)" "aarch64-3.10 armv7-3.2 mipsel-3.4 mips-3.4 x64-3.2"
check "no verification is ever switched off" not grep -qE -- '--allow-untrusted|--force-signature|--no-check-certificate|curl[^|]* -[a-zA-Z]*k ' "$SCRIPT"

shells="sh"; if command -v busybox >/dev/null 2>&1 && busybox ash -c : 2>/dev/null; then shells="sh busybox-ash"; fi
for s in ${SHELLS:-$shells}; do
  SH_NAME="$s"
  if [ "$s" = sh ]; then SH="$(command -v sh)"; else SH="$(command -v busybox) ash"; fi
  # Debian's busybox runs its own applets before PATH, which would answer for the stubs. A function goes
  # before both.
  : > "$WORK/prelude"
  if [ "$s" != sh ]; then
    for c in "$BASE"/* wget; do c="${c##*/}"; printf '%s() { "$MOCKS/%s" "$@"; }\n' "$c" "$c"; done > "$WORK/prelude"
  fi
  suite
done

printf '\nwayhop.sh: %s runs, %s checks passed, %s failed (%s)\n' "$RUNS" "$PASS" "$FAIL" "$shells"
[ "$FAIL" = 0 ]
