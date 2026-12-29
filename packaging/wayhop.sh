#!/bin/sh
# wayhop.sh - installs, updates and removes WayHop on OpenWrt, KeeneticOS with Entware, and other Entware.
#
# One line for every router, the same one again later (on the router, as root):
#   wget -qO- https://awadak3davra.github.io/wayhop-feed/wayhop.sh | sh
# On Entware (Keenetic) better with curl, since the wget there does not check who answers:
#   opkg update && opkg install curl ca-bundle && curl -fsSL https://awadak3davra.github.io/wayhop-feed/wayhop.sh | sh
#
# WayHop is not there yet: it is installed and the panel's address is printed. WayHop is there: a short
# menu (update, remove, status), or without a terminal the commands for them, and nothing is changed.
# A command goes after "sh -s --":
#   ... | sh -s -- install | update | remove | remove --all | status
#   --all           with remove: also delete the settings, connections and keys (asks first)
#   --yes           do not ask, the answer is yes
#   --dry-run       say what would be done and change nothing
#   --lang en|ru    the language of the messages
#
# This script decides which way fits and calls what exists; it holds no install logic of its own:
#   OpenWrt   the package from WayHop's feed. The package manager checks the feed's signature against the
#             key embedded below. A router the feed has no package for takes the release archive.
#   Entware   the release archive through bootstrap.sh. Entware's opkg checks no signatures and an update
#             made by it cannot be undone, so the feed is only the second choice there, when github.com
#             does not answer; the package is then fetched over checked HTTPS and compared with the index.
# github.com is only ever asked through curl: the wget of OpenWrt before 25.12.7 hangs on its answers.
#
# Exit codes: 0 done, or nothing to do; 1 failed; 2 refused, nothing was changed; 3 wrong command line.
#
# Environment: WAYHOP_FEED replaces the feed address (a mirror or a local copy; its signature is still
# checked). Test hooks, never set on a router: WAYHOP_TEST_ROOT (prefix of every path), WAYHOP_TEST_TTY
# (a file answers are read from instead of /dev/tty).

{ # to the last line: a shell runs nothing of a download that was cut short, it only names the missing "}"

FEED_DEFAULT="https://awadak3davra.github.io/wayhop-feed"
REPO="awadak3davra/wayhop"
GUIDE="https://github.com/$REPO/blob/main/docs/INSTALL_SIMPLE.md"
GUIDE_RU="https://github.com/$REPO/blob/main/docs/INSTALL_SIMPLE.ru.md"

# Trust roots: the same values as packaging/feed/keys/. scripts/check-awg-installer-keys.sh fails the
# build when they drift apart.
FEED_USIGN_PUBKEY="untrusted comment: WayHop package feed
RWRPIiBbFocxjpgLjnQqmDCLsl6UIxNQbLKar75vb/65X5BEh5lnqbxL"
FEED_USIGN_FINGERPRINT="4f22205b1687318e"
FEED_APK_PUBKEY="-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE23fTWhefAmKj/2hBQI/toMNb0NK6
Fbrq7qv87e9Ge+RLd5mUVSBiP7N/dbifJm66REO1f41eTUEBb6eyn55Bsw==
-----END PUBLIC KEY-----"

# The architectures the feed has packages for: packaging/feed/arch-map.txt (the harness compares them).
OPENWRT_ARCHS="aarch64_cortex-a53 aarch64_cortex-a72 aarch64_generic arm_cortex-a7 arm_cortex-a9 arm_cortex-a15_neon-vfpv4 mipsel_24kc mips_24kc x86_64"
ENTWARE_ARCHS="aarch64-3.10 armv7-3.2 mipsel-3.4 mips-3.4 x64-3.2"

MIN_RAM_KB=90000        # a 128 MB router reports about 120000, a 64 MB one about 58000
MIN_DATE=20261201       # a clock before this makes every certificate "not valid yet"
ROOM_SINGBOX_KB=51200   # sing-box takes about 45 MB on the flash

# --- words -------------------------------------------------------------------------------------
# say: progress. tell: what must not be missed (questions, errors, the result); with the router's
# language unknown it is printed in both languages. Each takes the English and the Russian text.
say()  { if [ "$LNG" = ru ]; then printf '  %s\n' "$2"; else printf '  %s\n' "$1"; fi; }
tell() {
  [ "$LNG" = ru ] || printf '%s\n' "$1"
  [ "$LNG" = en ] || printf '%s\n' "$2"
}
refuse() { tell "$1" "$2" >&2; exit 2; }
fail()   { tell "$1" "$2" >&2; exit 1; }
have()   { command -v "$1" >/dev/null 2>&1; }
shown()  { printf '%s' "${1#"$R"}"; }   # a path without the test root

log_tail() { [ -s "$LOG" ] && { echo "  ---"; tail -n 12 "$LOG" | sed 's/^/  | /'; echo "  ---"; } >&2; return 0; }

ask() { # default(y|n) english russian -> 0 = yes
  [ "$YES" = 1 ] && return 0
  [ "$TTY" = 1 ] || { [ "$1" = y ]; return; }
  if [ "$1" = y ]; then as_h="[Y/n]"; else as_h="[y/N]"; fi
  case "$LNG" in
    en) printf '%s %s ' "$2" "$as_h" ;;
    ru) printf '%s %s ' "$3" "$as_h" ;;
    *)  printf '%s\n%s %s ' "$2" "$3" "$as_h" ;;
  esac
  as_a=""; read -r as_a <&3 || as_a=""
  case "$as_a" in
    '') [ "$1" = y ] ;;
    # Whole letters, not [Дд]: a byte-wise shell would take "Нет" for yes, both start with the same byte.
    [Yy]*|д*|Д*) return 0 ;;
    *) return 1 ;;
  esac
}

# --- running and downloading -------------------------------------------------------------------
# limited SECONDS COMMAND...: stops the command after that time. A stock OpenWrt wget can wait for ever.
limited() {
  li_max="$1"; shift
  "$@" </dev/null 3<&- &
  li_pid=$!; li_i=0
  while kill -0 "$li_pid" 2>/dev/null; do
    if [ "$li_i" -ge "$li_max" ]; then
      kill "$li_pid" 2>/dev/null; sleep 1; kill -9 "$li_pid" 2>/dev/null
      wait "$li_pid" 2>/dev/null; li_pid=""
      return 124
    fi
    sleep 1; li_i=$((li_i + 1))
  done
  wait "$li_pid"; li_rc=$?; li_pid=""
  return "$li_rc"
}
# Into the log, with no input and without the terminal's descriptor: a daemon started by a package script
# would keep it, and the ssh session would hang on exit.
# The terminal window closed in the middle must not stop a package manager or an installer half way.
quiet() {
  trap '' HUP
  "$@" </dev/null 3<&- >> "$LOG" 2>&1; qu_rc=$?
  trap 'exit 130' HUP
  return "$qu_rc"
}

curl_get() { # url file [seconds]
  rm -f "$2"
  limited "${3:-60}" curl -fsSL --connect-timeout 20 -o "$2" "$1" 2>/dev/null
  [ -s "$2" ]
}
get() { # url file [seconds]: any downloader; never for github.com
  if have curl && curl_get "$@"; then return 0; fi
  rm -f "$2"
  if have wget; then limited "${3:-60}" wget -q -T 20 -O "$2" "$1" 2>/dev/null
  elif have uclient-fetch; then limited "${3:-60}" uclient-fetch -q -T 20 -O "$2" "$1" 2>/dev/null; fi
  [ -s "$2" ]
}
busybox_wget() { wget --help 2>&1 | grep -qi busybox; }   # encrypts, but does not check who answers
checked_get() { # url file: only a downloader that checks who answers
  if have curl && curl_get "$1" "$2"; then return 0; fi
  if have wget && busybox_wget; then return 1; fi
  get "$1" "$2"
}

# --- the router --------------------------------------------------------------------------------
release_val() { sed -n "s/^$1=[\"']\{0,1\}\([^\"']*\)[\"']\{0,1\}[[:space:]]*\$/\1/p" "$R/etc/openwrt_release" 2>/dev/null | head -n 1; }

detect_language() {
  dl_l="$(uci -q get luci.main.lang 2>/dev/null)"
  case "$dl_l" in ru*) LNG=ru; return ;; en*) LNG=en; return ;; esac
  case "${LC_ALL:-${LANG:-}}" in ru*) LNG=ru ;; *) LNG=both ;; esac
}

detect_system() {
  KEENETIC=0; [ -e "$R/bin/ndmc" ] && KEENETIC=1
  if [ -f "$R/etc/openwrt_release" ] && [ "$KEENETIC" = 0 ]; then
    SYS=openwrt; SYSNAME="OpenWrt $(release_val DISTRIB_RELEASE)"
    BIN="$R/usr/sbin/wayhop"; INIT="$R/etc/init.d/wayhop"; ETC="$R/etc/wayhop"; VAR="$R/var/lib/wayhop"
    OPKG_ETC="$R/etc"; UNINSTALLER=uninstall-openwrt.sh; FLASH="$R/usr/sbin"
    if have apk && [ -d "$R/etc/apk" ]; then PMK=apk; elif have opkg; then PMK=opkg; else PMK=""; fi
  elif [ -e "$R/opt/bin/opkg" ]; then
    PATH="$R/opt/bin:$R/opt/sbin:$PATH"; export PATH
    SYS=entware; PMK=opkg; SYSNAME="Entware"; [ "$KEENETIC" = 1 ] && SYSNAME="KeeneticOS + Entware"
    BIN="$R/opt/sbin/wayhop"; INIT="$R/opt/etc/init.d/S99wayhop"; ETC="$R/opt/etc/wayhop"; VAR="$R/opt/var/wayhop"
    OPKG_ETC="$R/opt/etc"; UNINSTALLER=uninstall-entware.sh; FLASH="$R/opt"
  elif [ "$KEENETIC" = 1 ]; then
    refuse "This Keenetic has no Entware yet, and WayHop runs inside it. Set Entware up first, the steps are here: $GUIDE" \
           "На этом Keenetic ещё нет Entware, а WayHop работает внутри него. Сначала поставьте Entware, шаги здесь: $GUIDE_RU"
  else
    refuse "This is neither OpenWrt nor a router with Entware, so WayHop cannot be installed here. Run the line on the router itself: first ssh root@ROUTER-ADDRESS." \
           "Это не OpenWrt и не роутер с Entware, WayHop сюда не ставится. Запускайте строку на самом роутере: сначала ssh root@АДРЕС-РОУТЕРА."
  fi
  [ -n "$PMK" ] || refuse "This OpenWrt has neither apk nor opkg, so nothing can be installed on it. It needs an ordinary OpenWrt image." \
                          "В этой OpenWrt нет ни apk, ни opkg, поставить на неё ничего нельзя. Нужна обычная сборка OpenWrt."
}

pkg_version() { # name -> the installed version, empty when it is not installed
  case "$PMK" in
    apk)  apk list --manifest -I "$1" 2>/dev/null | awk -v n="$1" '$1 == n { print $2; exit }' ;;
    opkg) opkg status "$1" 2>/dev/null |
            awk '/^Version:/ { v = $2 } /^Status:/ && / installed/ { i = 1 } END { if (i && v != "") print v }' ;;
  esac
}
bin_version() { [ -x "$BIN" ] && "$BIN" --version 2>/dev/null | head -n 1 | awk '{ print $2 }' | sed 's/^v//'; }
detect_wayhop() {
  PKG_VER="$(pkg_version wayhop)"; VER="$(bin_version)"
  HOW=none
  if [ -n "$PKG_VER" ]; then HOW=package
  elif [ -e "$BIN" ] || [ -e "$INIT" ]; then HOW=release; fi
  # The installers write the settings file last and the start script puts a missing program back from its
  # copy. Without one of the three an installation was cut short, and WayHop never starts by itself.
  HALF=0
  [ "$HOW" = release ] || return 0
  if [ ! -s "$ETC/config.json" ] || [ ! -x "$INIT" ]; then HALF=1
  elif [ ! -x "$BIN" ] && [ ! -f "$BIN.bak" ] && [ ! -f "$BIN.bak.gz" ]; then HALF=1; fi
}

detect_arch() {
  case "$(uname -m 2>/dev/null)" in
    armv7l|armv7|armv8l)              echo arm ;;
    armv6*|armv5*|armv4*)             echo old-arm ;;
    aarch64|arm64)                    echo arm64 ;;
    x86_64|amd64)                     echo amd64 ;;
    i?86)                             echo x86-32 ;;
    mips|mips64)
      # Byte 5 of any program is the byte order: 1 little-endian, 2 big-endian. OpenWrt has no od.
      da_p="$(command -v busybox 2>/dev/null)"; case "$da_p" in /*) ;; *) da_p="$R/bin/busybox" ;; esac
      da_b="$(dd if="$da_p" bs=1 skip=5 count=1 2>/dev/null | tr '\001\002' 'LB')"
      if [ "$da_b" = B ]; then echo mips; else echo mipsle; fi ;;
    *) echo unknown ;;
  esac
}
arch_of_token() {
  case "$1" in
    aarch64*) echo arm64 ;; arm*) echo arm ;; mipsel*) echo mipsle ;; mips*) echo mips ;; x86_64|x64*) echo amd64 ;;
  esac
}
feed_token() { # -> the router's package architecture, when the feed has packages for it
  if [ "$PMK" = apk ]; then ft_l="$(cat "$R/etc/apk/arch" 2>/dev/null)"
  else ft_l="$(opkg print-architecture 2>/dev/null | awk '$1 == "arch" { print $3, $2 }' | sort -rn | awk '{ print $2 }')"; fi
  if [ "$SYS" = openwrt ]; then ft_k="$OPENWRT_ARCHS"; ft_l="$ft_l $(release_val DISTRIB_ARCH)"; else ft_k="$ENTWARE_ARCHS"; fi
  for ft_t in $ft_l; do
    case " $ft_k " in *" $ft_t "*) ;; *) continue ;; esac
    ft_a="$(arch_of_token "$ft_t")"
    # Some OpenWrt images name x86_64 on an ARM router: a package for another processor must not go in.
    # A 32-bit Entware on a 64-bit ARM kernel is normal and runs its own packages.
    if [ "$ft_a" = "$ARCH" ] || [ "$ft_a:$ARCH" = arm:arm64 ]; then echo "$ft_t"; return; fi
  done
}

free_kb() { { df -Pk "$1" 2>/dev/null || df -k "$1" 2>/dev/null; } | awk 'NR > 1 && NF >= 4 { a = $(NF - 2) } END { print a }'; }   # empty: could not be read
mb() { echo $((($1 + 1023) / 1024)); }

# Everything that can be wrong with the router itself, before anything is changed.
check_router() {
  case "$ARCH" in
    old-arm) refuse "This router's processor ($(uname -m)) is too old: WayHop needs ARMv7 or newer. It will not run here." \
                    "Процессор этого роутера ($(uname -m)) слишком старый: WayHop нужен ARMv7 или новее. Здесь он работать не будет." ;;
    x86-32)  refuse "This is a 32-bit x86 system ($(uname -m)). WayHop needs a 64-bit one: install the x86-64 image of OpenWrt." \
                    "Это 32-битная x86-система ($(uname -m)). WayHop нужна 64-битная: поставьте образ OpenWrt x86-64." ;;
    unknown) refuse "WayHop has no build for this processor ($(uname -m)). It runs on ARMv7, ARM64, MIPS and x86-64." \
                    "Для этого процессора ($(uname -m)) сборки WayHop нет. Есть для ARMv7, ARM64, MIPS и x86-64." ;;
    arm)     # The ARM build uses the floating-point unit, and exits at once on a processor without one.
             if grep -q '^Features' "$R/proc/cpuinfo" 2>/dev/null && ! grep '^Features' "$R/proc/cpuinfo" | grep -qw vfpv3; then
               refuse "This router's processor has no floating-point unit (VFPv3), and WayHop's ARM build needs it. It will not run here." \
                      "У процессора этого роутера нет блока вычислений VFPv3, а сборке WayHop для ARM он нужен. Здесь WayHop работать не будет."
             fi ;;
  esac
  NEED_KB=28672; case "$ARCH" in mips|mipsle) NEED_KB=32768 ;; esac
  RAM_KB="$(awk '/^MemTotal:/ { print $2; exit }' "$R/proc/meminfo" 2>/dev/null)"; RAM_KB="${RAM_KB:-0}"
  if [ "$RAM_KB" -gt 0 ] && [ "$RAM_KB" -lt "$MIN_RAM_KB" ]; then
    refuse "This router has only $(mb "$RAM_KB") MB of memory. WayHop needs a router with 128 MB or more (256 MB is better)." \
           "У этого роутера всего $(mb "$RAM_KB") МБ памяти. WayHop нужен роутер со 128 МБ или больше (лучше 256)."
  fi
  FREE_KB="$(free_kb "$FLASH")"
  if [ "$HOW" = none ] && [ -n "$FREE_KB" ] && [ "$FREE_KB" -lt "$NEED_KB" ]; then
    refuse "Not enough free space: $(mb "$FREE_KB") MB free, WayHop needs $(mb "$NEED_KB") MB. Remove packages or files you do not need, or connect a USB drive, then run the line again." \
           "Не хватает места: свободно $(mb "$FREE_KB") МБ, WayHop нужно $(mb "$NEED_KB") МБ. Удалите ненужные пакеты или файлы либо подключите флешку и запустите строку ещё раз."
  fi
  # The download is unpacked in /tmp, which is the router's memory.
  cr_t="$(free_kb "$R/tmp")"; cr_n=15360; [ "$WAY" = release ] && cr_n=46080
  if [ -n "$cr_t" ] && [ "$cr_t" -lt "$cr_n" ]; then
    refuse "Not enough free memory for the download: /tmp has $(mb "$cr_t") MB free, it needs $(mb "$cr_n") MB. Restart the router and run the line again." \
           "Не хватает памяти для загрузки: в /tmp свободно $(mb "$cr_t") МБ, нужно $(mb "$cr_n") МБ. Перезагрузите роутер и запустите строку ещё раз."
  fi
  cr_d="$(date +%Y%m%d 2>/dev/null)"
  case "$cr_d" in ''|*[!0-9]*) cr_d=$MIN_DATE ;; esac
  if [ "$cr_d" -lt "$MIN_DATE" ]; then
    refuse "The router's clock is wrong: it says $(date '+%Y-%m-%d'). With a wrong date secure sites do not open. Set the right one, for example: date -s '2027-01-31 12:00:00' (put today's date there), then run the line again." \
           "Часы роутера идут неверно: на них $(date '+%Y-%m-%d'). С неверной датой защищённые сайты не открываются. Поставьте верную, например: date -s '2027-01-31 12:00:00' (впишите сегодняшнюю дату), и запустите строку ещё раз."
  fi
}

check_internet() {
  if get "$FEED/wayhop.pub" "$TMP/pub"; then
    [ "$(tr -d '\r' < "$TMP/pub")" = "$FEED_USIGN_PUBKEY" ] && return 0
    refuse "Something on the way answers instead of WayHop's site (a login page of the provider or a hotel?). Open any site in a browser first, then run the line again." \
           "Вместо сайта WayHop отвечает что-то другое (страница входа провайдера или гостиницы?). Сначала откройте любой сайт в браузере, потом запустите строку ещё раз."
  fi
  if ping -c 1 -W 3 1.1.1.1 >/dev/null 2>&1 || ping -c 1 -W 3 8.8.8.8 >/dev/null 2>&1; then
    refuse "The router is online, but WayHop's site does not open: ${FEED#*://}. Usually it is DNS: set the DNS server 1.1.1.1 or 8.8.8.8 in the router's internet settings, then run the line again." \
           "Интернет на роутере есть, но сайт WayHop не открывается: ${FEED#*://}. Обычно дело в DNS: поставьте в настройках интернета на роутере DNS-сервер 1.1.1.1 или 8.8.8.8 и запустите строку ещё раз."
  fi
  refuse "No internet on the router. Check the provider's cable and that sites open on a phone connected to this router, then run the line again." \
         "На роутере нет интернета. Проверьте кабель провайдера и открываются ли сайты на телефоне, подключённом к этому роутеру, затем запустите строку ещё раз."
}

# An update in progress is judged for about a minute and a half and undone when it fails: leave it alone.
check_busy() {
  cb_p="$(cat "$R/tmp/wayhop-update-verify.pid" 2>/dev/null)"
  case "$cb_p" in ''|*[!0-9]*) return 0 ;; esac
  if [ -f "$ETC/update.pending" ] && kill -0 "$cb_p" 2>/dev/null; then
    refuse "WayHop is finishing an update right now. Wait two minutes, then run the line again." \
           "WayHop сейчас заканчивает обновление. Подождите две минуты и запустите строку ещё раз."
  fi
}

# --- the feed in the package manager's settings ------------------------------------------------
feed_url() { if [ "$PMK" = apk ]; then echo "$FEED/apk/$TOKEN/packages.adb"; elif [ "$SYS" = openwrt ]; then echo "$FEED/ipk/$TOKEN"; else echo "$FEED/entware/$TOKEN"; fi; }
feed_files() {
  if [ "$PMK" = apk ]; then set -- "$R/etc/apk/repositories" "$R/etc/apk/repositories.d"/*.list
  else set -- "$OPKG_ETC/opkg.conf" "$OPKG_ETC"/opkg/*.conf; fi
  for ff in "$@"; do [ -f "$ff" ] && printf '%s\n' "$ff"; done
}
key_file() { if [ "$PMK" = apk ]; then echo "$R/etc/apk/keys/wayhop.pem"; else echo "$OPKG_ETC/opkg/keys/$FEED_USIGN_FINGERPRINT"; fi; }

# drop_feed KEEP: removes the lines of WayHop's own feed other than KEEP (another architecture or an old
# form of the address). The AmneziaWG module's lines (/awg/) belong to install-awg.sh and stay.
drop_feed() {
  for df_f in $(feed_files); do
    F="$FEED" K="$1" awk '
      { u = $NF; sub(/\/+$/, "", u) }
      !/^[ \t]*#/ && u != ENVIRON["K"] && (index(u, ENVIRON["F"] "/apk/") == 1 || index(u, ENVIRON["F"] "/ipk/") == 1 || index(u, ENVIRON["F"] "/entware/") == 1) { next }
      { print }' "$df_f" > "$TMP/feedfile" || continue
    cmp -s "$TMP/feedfile" "$df_f" && continue
    if [ ! -s "$TMP/feedfile" ] && [ "${df_f##*/}" = wayhop.list ]; then rm -f "$df_f"
    else cat "$TMP/feedfile" > "$df_f"; fi
  done
}
has_feed() {
  for hf_f in $(feed_files); do
    U="$(feed_url)" awk '!/^[ \t]*#/ { x = $NF; sub(/\/+$/, "", x); if (x == ENVIRON["U"]) f = 1 } END { exit !f }' "$hf_f" && return 0
  done
  return 1
}
add_feed() {
  drop_feed "$(feed_url)"
  if [ "$SYS" = openwrt ]; then   # Entware's opkg checks no signatures: a key there would be of no use
    af_k="$(key_file)"
    if [ "$PMK" = apk ]; then af_b="$FEED_APK_PUBKEY"; else af_b="$FEED_USIGN_PUBKEY"; fi
    if [ ! -e "$af_k" ]; then
      mkdir -p "${af_k%/*}" && printf '%s\n' "$af_b" > "$af_k" && chmod 0644 "$af_k" || return 1
      UNDO_KEY="$af_k"
    elif [ "$(tr -d '\r' < "$af_k")" != "$af_b" ]; then
      fail "$(shown "$af_k") is not WayHop's key, and this script does not replace a key it did not write. If you do not know where it came from, delete that file and run the line again." \
           "$(shown "$af_k") это не ключ WayHop, а чужой ключ скрипт не заменяет. Если вы не знаете, откуда он, удалите этот файл и запустите строку ещё раз."
    fi
  fi
  has_feed && return 0
  if [ "$PMK" = apk ]; then
    mkdir -p "$R/etc/apk/repositories.d" && feed_url >> "$R/etc/apk/repositories.d/wayhop.list" || return 1
  else
    af_c="$OPKG_ETC/opkg/customfeeds.conf"; af_n=wayhop
    for af_f in $(feed_files); do awk '$2 == "wayhop" && $1 ~ /^src/ { f = 1 } END { exit !f }' "$af_f" && af_n=wayhop_feed; done
    mkdir -p "${af_c%/*}" || return 1
    [ -s "$af_c" ] && [ -n "$(tail -c 1 "$af_c")" ] && echo >> "$af_c"
    echo "src/gz $af_n $(feed_url)" >> "$af_c" || return 1
  fi
  UNDO_FEED=1
}
drop_key() {
  dk_k="$(key_file)"
  [ -f "$dk_k" ] || return 0
  case "$(tr -d '\r' < "$dk_k")" in "$FEED_APK_PUBKEY"|"$FEED_USIGN_PUBKEY") rm -f "$dk_k" ;; esac
}
# apk writes a name into /etc/apk/world before it has the package. Left there after a failure, with the feed
# line gone, it makes every later "apk add" on the router fail. opkg may keep a half-installed record.
undo_add() {
  if [ "$PMK" = apk ]; then apk del "$1" </dev/null >/dev/null 2>&1; else opkg remove "$1" </dev/null >/dev/null 2>&1; fi
}
undo_feed() { # an install that did not happen leaves the package manager as it was
  [ "$UNDO_PKG" = 1 ] && undo_add wayhop
  UNDO_PKG=0
  [ "$UNDO_FEED" = 1 ] && drop_feed ""
  [ -n "$UNDO_KEY" ] && rm -f "$UNDO_KEY"
  UNDO_FEED=0; UNDO_KEY=""
}

# What apk was told to keep WayHop at: "file" for a package added from a downloaded .apk (apk writes
# "wayhop><hash" by itself, and no upgrade touches it), "version" for one somebody named (wayhop=0.6.6).
kept_at() {
  [ "$PMK" = apk ] || return 0
  sed -n -e 's/^wayhop><.*/file/p' -e 's/^wayhop[=<~].*/version/p' "$R/etc/apk/world" 2>/dev/null | head -n 1
}

refresh_lists() {
  say "Reading the package lists..." "Читаю списки пакетов..."
  # shellcheck disable=SC2086
  limited 300 $PMK update >> "$LOG" 2>&1
  RL_RC=$?
}
feed_failed() { # the list of WayHop's own feed did not come (another feed failing is not our business)
  [ "$RL_RC" = 0 ] && return 1
  bad_signature || grep -F "${FEED#*://}" "$LOG" 2>/dev/null | grep -qiE 'error|warning|fail|unexpected'
}
# Of WayHop's feed, not of another one: apk names the address on the same line, opkg on the last
# "Downloading" line before its verdict.
bad_signature() {
  H="${FEED#*://}" awk '/^Downloading / { u = $0 }
    tolower($0) ~ /untrusted|signature check failed|bad signature/ && (index($0, ENVIRON["H"]) || index(u, ENVIRON["H"])) { f = 1 }
    END { exit !f }' "$LOG" 2>/dev/null
}

# Why the package manager did not do it, in words, with one next step.
explain_pm() {
  log_tail
  if bad_signature; then
    fail "STOPPED: the signature of WayHop's package list is wrong, so nothing was installed. Someone on the way may have changed the files. Try again later or from another network." \
         "ОСТАНОВЛЕНО: подпись списка пакетов WayHop неверна, поэтому ничего не установлено. Возможно, файлы подменили по дороге. Попробуйте позже или из другой сети."
  elif grep -qiE 'no space|not enough|only have|disk full' "$LOG"; then
    fail "Not enough free space on the router ($(mb "$(free_kb "$FLASH")") MB free). Remove packages or files you do not need, then run the line again." \
         "На роутере не хватает места (свободно $(mb "$(free_kb "$FLASH")") МБ). Удалите ненужные пакеты или файлы и запустите строку ещё раз."
  elif grep -qiE '(could not|unable to) lock' "$LOG"; then
    fail "The package manager is busy with something else. Wait a minute, then run the line again." \
         "Менеджер пакетов занят другим делом. Подождите минуту и запустите строку ещё раз."
  fi
  fail "The package manager could not do it, its last words are above. Run the line again in a few minutes; if it repeats, open an issue with this text: https://github.com/$REPO/issues" \
       "Менеджер пакетов не справился, его последние слова выше. Запустите строку ещё раз через несколько минут; если повторится, напишите нам с этим текстом: https://github.com/$REPO/issues"
}

# --- the release archive -----------------------------------------------------------------------
# curl checks who answers and copes with github.com's long headers; the routers' own wget may do neither.
need_curl() {
  have curl && curl_get "$FEED/wayhop.pub" "$TMP/pub" && return 0
  say "Installing curl, a small program for safe downloads..." "Ставлю curl, маленькую программу для безопасной загрузки..."
  refresh_lists
  if [ "$PMK" = apk ]; then limited 300 apk add curl >> "$LOG" 2>&1
  elif [ "$SYS" = openwrt ]; then limited 300 opkg install curl >> "$LOG" 2>&1
  else limited 300 opkg install curl ca-bundle >> "$LOG" 2>&1; fi
  have curl || undo_add curl
  have curl && curl_get "$FEED/wayhop.pub" "$TMP/pub"
}
run_bootstrap() { # 0 = done, 1 = the installer failed, 9 = github.com did not answer (nothing was run)
  curl_get "https://github.com/$REPO/releases/latest/download/bootstrap.sh" "$TMP/bootstrap.sh" 120 || return 9
  [ "$(head -n 1 "$TMP/bootstrap.sh")" = '#!/bin/sh' ] || return 9
  say "Downloading and installing WayHop, this takes a minute or two..." "Загружаю и ставлю WayHop, это займёт минуту-две..."
  if [ "$SYS" = openwrt ]; then rb_f=--openwrt; else rb_f=--entware; fi
  quiet sh "$TMP/bootstrap.sh" --arch "$ARCH" "$rb_f" && return 0
  # Its own refusals to resolve or fetch a release mean the same thing: github.com did not answer.
  grep -qE 'could not resolve a release tag|ships no SHA256SUMS.txt |wayhop-bootstrap: download failed' "$LOG" && return 9
  return 1
}
explain_bootstrap() {
  log_tail
  if grep -qE 'SIGNATURE verification FAILED|MISMATCH|refusing to downgrade' "$LOG"; then
    fail "STOPPED: the downloaded files did not pass the check, so nothing was installed. Someone on the way may have changed them. Try again later or from another network." \
         "ОСТАНОВЛЕНО: загруженные файлы не прошли проверку, поэтому ничего не установлено. Возможно, их подменили по дороге. Попробуйте позже или из другой сети."
  elif grep -q 'not enough free space' "$LOG"; then
    fail "Not enough free space on the router, the numbers are above. Remove what you do not need, then run the line again." \
         "На роутере не хватает места, цифры выше. Удалите ненужное и запустите строку ещё раз."
  fi
  fail "The installer did not finish, its last words are above. Run the line again; if it repeats, open an issue with this text: https://github.com/$REPO/issues" \
       "Установщик не закончил, его последние слова выше. Запустите строку ещё раз; если повторится, напишите нам с этим текстом: https://github.com/$REPO/issues"
}

# --- the package on Entware --------------------------------------------------------------------
# opkg there checks no signatures, so the index and the package come over checked HTTPS and the package
# has to match the index; where a verifier exists the index's signature is checked too.
entware_index() { # -> EI_FILE EI_SHA EI_VER
  checked_get "$(feed_url)/Packages" "$TMP/Packages" || return 1
  ei_v=""; have usign && ei_v=usign; have signify && ei_v=signify
  if [ -n "$ei_v" ]; then
    checked_get "$(feed_url)/Packages.sig" "$TMP/Packages.sig"
    printf '%s\n' "$FEED_USIGN_PUBKEY" > "$TMP/feed.pub"
    "$ei_v" -V -q -p "$TMP/feed.pub" -x "$TMP/Packages.sig" -m "$TMP/Packages" 2>/dev/null ||
      { echo "signature check failed for $(feed_url)/Packages" >> "$LOG"; return 1; }
  fi
  EI_FILE=""; EI_SHA=""; EI_VER=""
  ei_r="$(awk '/^Package:/ { p = $2 } p == "wayhop" && /^Version:/ { v = $2 } p == "wayhop" && /^Filename:/ { f = $2 }
    p == "wayhop" && /^SHA256sum:/ { s = $2 } END { print f, s, v }' "$TMP/Packages")"
  read -r EI_FILE EI_SHA EI_VER <<EOF
$ei_r
EOF
  case "$EI_FILE" in ''|*/*) return 1 ;; esac
  case "$EI_SHA" in *[!0-9a-f]*) return 1 ;; esac
  [ "${#EI_SHA}" = 64 ]
}
entware_package() {
  checked_get "$(feed_url)/$EI_FILE" "$TMP/$EI_FILE" || return 1
  if [ "$(sha256sum "$TMP/$EI_FILE" | cut -d' ' -f1)" != "$EI_SHA" ]; then
    echo "signature check failed: $(feed_url)/$EI_FILE does not match the feed's index" >> "$LOG"; return 1
  fi
  ep_p=""; have ip || ep_p="ip-full"; have ipset || ep_p="$ep_p ipset"; have iptables || ep_p="$ep_p iptables"
  if [ -n "$ep_p" ]; then
    refresh_lists
    # shellcheck disable=SC2086
    limited 300 opkg install $ep_p >> "$LOG" 2>&1
  fi
  quiet opkg install "$TMP/$EI_FILE"
}

# --- the panel ---------------------------------------------------------------------------------
# The first "listen" is the panel's own address; panel_tls has one too.
listen_value() { grep -o '"listen"[[:space:]]*:[[:space:]]*"[^"]*"' "$ETC/config.json" 2>/dev/null | head -n 1 | sed 's/.*"\([^"]*\)"$/\1/'; }
panel_port() { pp="$(listen_value)"; pp="${pp##*:}"; case "$pp" in ''|*[!0-9]*) echo 8088 ;; *) echo "$pp" ;; esac; }
panel_host() { ph="$(listen_value)"; case "$ph" in *:*) ph="${ph%:*}" ;; *) ph="" ;; esac; case "$ph" in 0.0.0.0|'[::]'|::) ph="" ;; esac; echo "$ph"; }
panel_url() {
  pu="$(panel_host)"
  if [ -z "$pu" ]; then   # the address this ssh session came to certainly opens from that computer
    pu="$(printf '%s\n' "${SSH_CONNECTION:-}" | awk '$3 ~ /^[0-9.]+$/ && $3 !~ /^127\./ { print $3 }')"
  fi
  [ -n "$pu" ] || for pu_i in br-lan br0 lan br-local; do
    pu="$(ip -4 addr show "$pu_i" 2>/dev/null | awk '/inet / { sub(/\/.*/, "", $2); print $2; exit }')"
    [ -n "$pu" ] && break
  done
  if [ -z "$pu" ]; then if [ "$LNG" = ru ]; then pu="АДРЕС-РОУТЕРА"; else pu="ROUTER-ADDRESS"; fi; fi
  echo "http://$pu:$(panel_port)"
}
port_busy() { { netstat -tln 2>/dev/null || ss -ltn 2>/dev/null; } | grep -qE "[:.]$1[[:space:]]"; }
wait_panel() { # [once]: up to a minute for the build that is on the disk to answer
  wp_h="$(panel_host)"; wp_u="http://${wp_h:-127.0.0.1}:$(panel_port)/api/health"
  wp_c="$("$BIN" --version 2>/dev/null | sed -n '1s/^[^(]*(\([0-9a-f]\{7,\}\).*/\1/p')"
  [ "${1:-}" = once ] || say "Waiting for the panel to start..." "Жду, пока запустится панель..."
  wp_i=0
  while [ "$wp_i" -lt 20 ]; do
    if have curl; then wp_b="$(curl -s -m 4 "$wp_u" 2>/dev/null)"; else wp_b="$(wget -q -T 4 -O - "$wp_u" 2>/dev/null)"; fi
    if [ -n "$wp_b" ]; then
      wp_a="$(printf '%s' "$wp_b" | sed -n 's/.*"commit"[[:space:]]*:[[:space:]]*"\([0-9a-f]\{7,\}\)".*/\1/p' | head -n 1)"
      # Another build is an old daemon that still holds the port, no name at all another program.
      [ -n "$wp_c" ] || return 0
      if [ -n "$wp_a" ]; then
        case "$wp_a" in "$wp_c"*) return 0 ;; esac
        case "$wp_c" in "$wp_a"*) return 0 ;; esac
      fi
    fi
    [ "${1:-}" = once ] && return 1
    wp_i=$((wp_i + 1)); sleep 3
  done
  return 1
}
# The newest version on the disk is not yet a WayHop that works: after a power cut or Ctrl+C in the
# middle of an update the program is in its place and nothing runs.
wake_up() {
  wait_panel once && return 0
  pidof wayhop >/dev/null 2>&1 && wait_panel && return 0
  [ -x "$INIT" ] || return 1
  say "WayHop is on the router but does not answer, starting it" "WayHop на роутере есть, но не отвечает, запускаю его"
  [ "$SYS" = openwrt ] && quiet "$INIT" enable
  quiet "$INIT" restart
  wait_panel
}
explain_panel() {
  if [ "$SYS" = openwrt ]; then ex_l="logread -e wayhop | tail -n 20"; else ex_l="$(shown "$INIT") restart"; fi
  fail "WayHop is on the router, but its panel does not answer yet. Wait a minute and open $(panel_url) . If it still does not open, run: $ex_l" \
       "WayHop на роутере есть, но панель пока не отвечает. Подождите минуту и откройте $(panel_url) . Если так и не открылась, выполните: $ex_l"
}

# --- commands ----------------------------------------------------------------------------------
line_for() { # arguments -> the whole line to paste
  if have curl && { ! have wget || busybox_wget; }; then lf="curl -fsSL $FEED/wayhop.sh"; else lf="wget -qO- $FEED/wayhop.sh"; fi
  if [ -n "$1" ]; then echo "$lf | sh -s -- $1"; else echo "$lf | sh"; fi
}
print_commands() {
  tell "To update:                      $(line_for update)" "Обновить:                       $(line_for update)"
  tell "To remove (settings stay):      $(line_for remove)" "Удалить (настройки останутся):  $(line_for remove)"
  tell "To remove with all settings:    $(line_for "remove --all")" "Удалить вместе с настройками:   $(line_for "remove --all")"
}
choose_way() { # -> WAY and TOKEN
  TOKEN="$(feed_token)"
  if [ "$HOW" = package ] && [ -n "$TOKEN" ]; then WAY=feed          # stays with the package manager
  elif [ "$HOW" = release ] && [ "$HALF" != 1 ]; then WAY=release    # stays with the archive
  elif [ "$SYS" = openwrt ] && [ -n "$TOKEN" ]; then WAY=feed
  else WAY=release; fi
}
prepare() { # everything that is checked before the first change
  ARCH="$(detect_arch)"; choose_way; check_router; check_busy
  say "Router: $SYSNAME, $ARCH, $(mb "$FREE_KB") MB free, $(mb "$RAM_KB") MB of memory" \
      "Роутер: $SYSNAME, $ARCH, свободно $(mb "$FREE_KB") МБ, памяти $(mb "$RAM_KB") МБ"
  case "$SYSNAME" in "OpenWrt 1"?.*) say "This OpenWrt is very old, WayHop was never tried on it: updating the router first is better" "Эта OpenWrt очень старая, WayHop на ней не проверяли: лучше сначала обновить роутер" ;; esac
  check_internet
}
dry_plan() {
  if [ "$WAY" = feed ] && [ "$SYS" = openwrt ]; then
    has_feed || say "Would add WayHop's signed feed to $PMK: $(feed_url)" "Добавлю в $PMK подписанный источник WayHop: $(feed_url)"
    case "$1:$PMK" in
      install:apk) dp="apk update; apk add wayhop" ;; install:*) dp="opkg update; opkg install wayhop" ;;
      update:apk) dp="apk update; $([ "$(kept_at)" = file ] && echo "apk add wayhop; ")apk upgrade --force-missing-repositories wayhop" ;; *) dp="opkg update; opkg upgrade wayhop" ;;
    esac
    say "Would run: $dp" "Выполню: $dp"
  elif [ "$WAY" = feed ]; then say "Would take the package from $(feed_url), check it and run: opkg install" "Возьму пакет из $(feed_url), проверю его и выполню: opkg install"
  else
    have curl || say "Would install curl with $PMK" "Поставлю curl через $PMK"
    say "Would run WayHop's release installer: bootstrap.sh --arch $ARCH" "Запущу установщик из выпуска WayHop: bootstrap.sh --arch $ARCH"
  fi
  tell "Dry run: nothing was changed." "Пробный запуск: ничего не изменено."
}

offer_singbox() { # only from OpenWrt's own signed feed, and only a version WayHop works with
  [ "$SYS" = openwrt ] && [ "$TTY" = 1 ] && [ "$YES" != 1 ] && ! have sing-box || return 0
  [ "$RAM_KB" -ge 200000 ] && [ "${FREE_KB:-0}" -ge $((NEED_KB + ROOM_SINGBOX_KB)) ] || return 0
  if [ "$PMK" = apk ]; then os_v="$(apk list sing-box 2>/dev/null | sed -n 's/^sing-box-\([0-9][0-9.]*\).*/\1/p' | head -n 1)"
  else os_v="$(opkg list sing-box 2>/dev/null | sed -n 's/^sing-box - \([0-9][0-9.]*\).*/\1/p' | head -n 1)"; fi
  case "$os_v" in 1.12.*|1.13.*|1.14.*) ;; *) return 0 ;; esac
  ask y "Also install sing-box (about 45 MB)? It is needed for VLESS, Hysteria2, Trojan and similar connections; WireGuard and AmneziaWG work without it." \
        "Поставить ещё sing-box (около 45 МБ)? Он нужен для подключений VLESS, Hysteria2, Trojan и похожих; WireGuard и AmneziaWG работают без него." && WANT_SB=1
  return 0
}

install_feed() { # OpenWrt: the signed package
  # The package always starts on port 8088. When something else holds it, WayHop gets a free one.
  if_p=""
  if [ ! -f "$ETC/config.json" ] && port_busy 8088; then
    for if_c in 8089 8090 8091 8099 18088; do port_busy "$if_c" || { if_p="$if_c"; break; }; done
  fi
  add_feed || { undo_feed; fail "Could not write the package manager's settings. Is the router's storage full or read-only? Check with: df -h" \
                                "Не удалось записать настройки менеджера пакетов. Память роутера заполнена или только для чтения? Проверьте: df -h"; }
  refresh_lists
  WANT_SB=0; offer_singbox
  say "Installing WayHop..." "Ставлю WayHop..."
  UNDO_PKG=1
  if [ "$PMK" = apk ]; then quiet apk add wayhop; else quiet opkg install wayhop; fi
  if [ -z "$(pkg_version wayhop)" ]; then undo_feed; explain_pm; fi
  UNDO_PKG=0; UNDO_FEED=0; UNDO_KEY=""
  if [ -n "$if_p" ] && [ -f "$ETC/config.json" ]; then
    say "Port 8088 is taken by another program, so the panel uses $if_p" "Порт 8088 занят другой программой, панель будет на $if_p"
    sed -i "s/\"listen\": \":8088\"/\"listen\": \":$if_p\"/; s/\"ui\": 8088/\"ui\": $if_p/" "$ETC/config.json"
    quiet "$INIT" restart
  fi
  if [ "$WANT_SB" = 1 ]; then
    say "Installing sing-box..." "Ставлю sing-box..."
    if [ "$PMK" = apk ]; then quiet apk add sing-box; else quiet opkg install sing-box; fi
    have sing-box || { undo_add sing-box; false; } || say "sing-box was not installed; you can add it later on the panel's Components page" "sing-box не поставился; его можно добавить позже на странице «Компоненты» в панели"
  fi
}
install_release() {
  need_curl || { log_tail; fail "curl could not be installed, and without it the download cannot be checked. Run: $PMK update, then run the line again." \
                                "Не удалось поставить curl, а без него загрузку не проверить. Выполните: $PMK update, и запустите строку ещё раз."; }
  run_bootstrap; ir=$?
  [ "$ir" = 0 ] && return 0
  if [ "$ir" = 9 ] && [ "$SYS" = entware ] && [ -n "$TOKEN" ]; then
    say "github.com does not answer, taking the package from ${FEED#*://}" "github.com не отвечает, беру пакет с ${FEED#*://}"
    if entware_index && entware_package && [ -n "$(pkg_version wayhop)" ]; then add_feed; UNDO_FEED=0; return 0; fi
    undo_add wayhop
    explain_pm
  fi
  [ "$ir" = 9 ] && { log_tail; fail "github.com does not answer from this router. Try again later or with another internet connection." \
                                    "github.com с этого роутера не отвечает. Попробуйте позже или через другой интернет."; }
  explain_bootstrap
}

do_install() {
  prepare
  if [ "$SYS" = entware ] && ! have curl && busybox_wget; then
    say "Note: this router's wget does not check that a site is the real one, so this script itself came unchecked. What it downloads from here on is checked." \
        "Заметьте: wget этого роутера не проверяет, настоящий ли сайт отвечает, поэтому сам этот скрипт пришёл без проверки. Всё, что он загрузит дальше, проверяется."
  fi
  di_old=0; grep -q '"password_hash"[[:space:]]*:[[:space:]]*"[^"]' "$ETC/config.json" 2>/dev/null && di_old=1
  [ -f "$ETC/config.json" ] && say "Settings of an earlier WayHop were found and will be used" "Найдены настройки прежнего WayHop, они будут использованы"
  if [ "$DRY" = 1 ]; then dry_plan install; return 0; fi
  # A program that was put down half way never ran, and the package needs its room.
  [ "$HALF$WAY" = 1feed ] && rm -f "$BIN" "$BIN.new" "$R/usr/libexec/wayhop/wayhop"
  if [ "$WAY" = feed ]; then install_feed; else install_release; fi
  wait_panel || explain_panel
  echo
  tell "Done, WayHop is installed. Open in a browser:  $(panel_url)" "Готово, WayHop установлен. Откройте в браузере:  $(panel_url)"
  if [ "$di_old" = 1 ]; then
    tell "Next: sign in with the login and password you had, then press \"Switch routing on\" if the page says routing is off." \
         "Дальше: войдите с прежними логином и паролем и нажмите «Включить маршрутизацию», если страница пишет, что она выключена."
  else
    tell "Next: the page asks you to make up a login and a password. Then add your first connection there." \
         "Дальше: страница попросит придумать логин и пароль. Потом добавьте там первое подключение."
  fi
}

newer() { # a b -> 0 when version a is newer than b (numbers only)
  A="$1" B="$2" awk 'BEGIN { n = split(ENVIRON["A"], a, /[^0-9]+/); m = split(ENVIRON["B"], b, /[^0-9]+/); if (m > n) n = m
    for (i = 1; i <= n; i++) if (a[i] + 0 != b[i] + 0) exit !(a[i] + 0 > b[i] + 0); exit 1 }'
}
already_newest() { tell "You already have the newest WayHop: $1. Panel: $(panel_url)" "У вас уже самый новый WayHop: $1. Панель: $(panel_url)"; }

do_update() {
  prepare
  if [ "$DRY" = 1 ]; then dry_plan update; return 0; fi
  du_was="${VER:-$PKG_VER}"
  if [ "$WAY" = feed ] && [ "$SYS" = openwrt ]; then
    add_feed || fail "Could not write the package manager's settings. Is the router's storage full? Check with: df -h" "Не удалось записать настройки менеджера пакетов. Память роутера заполнена? Проверьте: df -h"
    UNDO_FEED=0; UNDO_KEY=""
    refresh_lists
    feed_failed && explain_pm
    say "Updating WayHop..." "Обновляю WayHop..."
    # apk upgrades nothing while any of the router's package sources is unreachable, unless told so.
    if [ "$PMK" = apk ]; then
      [ "$(kept_at)" = file ] && quiet apk add wayhop
      quiet apk upgrade --force-missing-repositories wayhop
    else quiet opkg upgrade wayhop; fi
    du_rc=$?
    if [ "$(pkg_version wayhop)" = "$PKG_VER" ]; then
      [ "$du_rc" = 0 ] || explain_pm
      if [ "${VER%%-*}" = "${PKG_VER%%-*}" ]; then
        wake_up || explain_panel
        if [ "$(kept_at)" = version ]; then
          tell "WayHop stays at $PKG_VER: this version is fixed in the router's package settings (/etc/apk/world). To get new versions again, run: apk add wayhop" \
               "WayHop остаётся на $PKG_VER: эта версия закреплена в настройках пакетов роутера (/etc/apk/world). Чтобы снова получать новые версии, выполните: apk add wayhop"
          return 0
        fi
        already_newest "$PKG_VER"; return 0
      fi
      # The package is the newest, the running program is another build: an update that was undone, or an
      # archive installed over the package.
      fail "The newest package is $PKG_VER, but the running program is ${VER:-missing}. The panel's Components page says why, if an update was undone. To put the package back: remove WayHop with this script (settings stay) and install it again." \
           "Самый новый пакет $PKG_VER, а работает ${VER:-ничего}. Если обновление отменилось, причина написана на странице «Компоненты» в панели. Чтобы вернуть пакет: удалите WayHop этим скриптом (настройки останутся) и поставьте снова."
    fi
  elif [ "$WAY" = feed ]; then
    need_curl || { log_tail; fail "curl could not be installed, and without it the download cannot be checked. Run: opkg update, then run the line again." \
                                  "Не удалось поставить curl, а без него загрузку не проверить. Выполните: opkg update, и запустите строку ещё раз."; }
    entware_index || explain_pm
    if ! newer "$EI_VER" "$PKG_VER"; then
      wake_up || explain_panel
      already_newest "$PKG_VER"; return 0
    fi
    say "Updating WayHop..." "Обновляю WayHop..."
    entware_package || explain_pm
  else
    get "https://api.github.com/repos/$REPO/releases/latest" "$TMP/latest"
    du_new="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"v\([0-9][^"]*\)".*/\1/p' "$TMP/latest" 2>/dev/null | head -n 1)"
    if [ -n "$du_new" ] && [ -n "$VER" ] && ! newer "$du_new" "$VER"; then
      if wake_up; then already_newest "$VER"; return 0; fi
      say "It did not start, installing it again" "Он не запустился, ставлю его заново"
    fi
    need_curl || { log_tail; fail "curl could not be installed, and this update needs it. The panel can update WayHop too: Components, WayHop, Update now." \
                                  "Не удалось поставить curl, а для этого обновления он нужен. Обновить WayHop можно и в панели: Компоненты, WayHop, Обновить."; }
    run_bootstrap; case "$?" in
      0) ;;
      9) log_tail; fail "github.com does not answer from this router; WayHop was left as it was. Try again later." "github.com с этого роутера не отвечает, WayHop остался как был. Попробуйте позже." ;;
      *) explain_bootstrap ;;
    esac
  fi
  detect_wayhop
  wait_panel || explain_panel
  echo
  tell "Done, WayHop is updated: ${du_was:-?} -> ${VER:-$PKG_VER}. Panel: $(panel_url)" "Готово, WayHop обновлён: ${du_was:-?} -> ${VER:-$PKG_VER}. Панель: $(panel_url)"
}

# A newer uninstaller knows what a newer WayHop left on the router; the one an installer saved beside the
# settings is as old as that install, since the panel's own update replaces the program alone.
pick_uninstaller() { # -> UN: a copy outside the settings it may delete
  UN=""
  if checked_get "$FEED/$UNINSTALLER" "$TMP/uninstall.sh" && head -n 2 "$TMP/uninstall.sh" | grep -q 'WayHop (wayhop) uninstaller' &&
     sh -n "$TMP/uninstall.sh" 2>/dev/null; then UN="$TMP/uninstall.sh"; return; fi
  if [ -f "$ETC/uninstall.sh" ] && cp "$ETC/uninstall.sh" "$TMP/uninstall.sh"; then UN="$TMP/uninstall.sh"; fi
}
# Files dnsmasq had before WayHop's DNS page changed it: while its config still carries that page's marks,
# this is the only copy.
dns_unrestored() { grep -qE '^# wayhop-(moved|added): ' "$R/opt/etc/dnsmasq.conf" 2>/dev/null && [ -d "$VAR/native-dns" ]; }
awg_from_feed() { [ -e "$OPKG_ETC/wayhop-awg.state" ] || [ -n "$(pkg_version amneziawg-go)$(pkg_version kmod-amneziawg)$(pkg_version amneziawg-tools)" ]; }

do_remove() {
  dr_s=0; { [ -d "$ETC" ] || [ -d "$VAR" ]; } && dr_s=1
  if [ "$HOW" = none ] && { [ "$ALL" != 1 ] || [ "$dr_s" = 0 ]; }; then
    tell "WayHop is not installed, there is nothing to remove." "WayHop не установлен, удалять нечего."
    [ -d "$ETC" ] && tell "Its settings are still in $(shown "$ETC"). To delete them too: $(line_for "remove --all")" "Его настройки остались в $(shown "$ETC"). Удалить и их: $(line_for "remove --all")"
    return 0
  fi
  check_busy
  if [ "$DRY" = 1 ]; then
    [ "$HOW" = package ] && say "Would run: $PMK $([ "$PMK" = apk ] && echo del || echo remove) wayhop" "Выполню: $PMK $([ "$PMK" = apk ] && echo del || echo remove) wayhop"
    say "Would run WayHop's uninstaller and take WayHop's feed out of $PMK" "Запущу удаление WayHop и уберу его источник из $PMK"
    if [ "$ALL" = 1 ]; then say "Would delete $(shown "$ETC") and $(shown "$VAR")" "Удалю $(shown "$ETC") и $(shown "$VAR")"
    else say "Would keep the settings in $(shown "$ETC")" "Настройки в $(shown "$ETC") останутся"; fi
    tell "Dry run: nothing was changed." "Пробный запуск: ничего не изменено."; return 0
  fi
  if [ "$ALL" = 1 ] && ! ask n "Delete WayHop together with ALL settings, connections and keys? This cannot be undone." \
                               "Удалить WayHop вместе со ВСЕМИ настройками, подключениями и ключами? Вернуть их будет нельзя."; then
    [ "$TTY" = 1 ] || refuse "Nothing was removed: deleting the settings needs your yes. Run: $(line_for "remove --all --yes")" \
                             "Ничего не удалено: на удаление настроек нужно ваше согласие. Выполните: $(line_for "remove --all --yes")"
    tell "Nothing was removed." "Ничего не удалено."; return 0
  fi
  pick_uninstaller
  if [ "$HOW" = release ] && [ -z "$UN" ]; then
    refuse "This WayHop has no uninstaller on the router, and it cannot be downloaded now. Connect the router to the internet and run the line again. Nothing was changed." \
           "У этого WayHop на роутере нет программы удаления, а загрузить её сейчас не удалось. Подключите роутер к интернету и запустите строку ещё раз. Ничего не изменено."
  fi
  say "Removing WayHop..." "Удаляю WayHop..."
  if [ "$HOW" = package ]; then
    # The package's own script stops WayHop and takes its routing off the router.
    if [ "$PMK" = apk ]; then quiet apk del wayhop; else quiet opkg remove wayhop; fi
    if [ -n "$(pkg_version wayhop)" ]; then
      log_tail; fail "The package manager did not remove WayHop, its last words are above. Settings are untouched. Restart the router and run the line again." \
                     "Менеджер пакетов не удалил WayHop, его последние слова выше. Настройки не тронуты. Перезагрузите роутер и запустите строку ещё раз."
    fi
  elif [ -x "$BIN" ] && [ -f "$ETC/config.json" ] && ! grep -q routing-off "$UN"; then
    [ -x "$INIT" ] && quiet "$INIT" stop
    quiet "$BIN" --config "$ETC/config.json" routing-off   # the program knows best what it set up
  fi
  # Also after the package: an archive installed over it, or the panel's update, leaves files it does not own.
  if [ -n "$UN" ]; then
    if [ "$ALL" = 1 ]; then quiet sh "$UN" --purge --yes; else quiet sh "$UN" --keep-config --yes; fi
  fi
  if awg_from_feed; then
    say "AmneziaWG stays, and WayHop's feed with it" "AmneziaWG остаётся, и источник WayHop вместе с ним"
  else drop_feed ""; drop_key; fi
  if [ "$ALL" = 1 ]; then
    if dns_unrestored; then
      tell "Kept $(shown "$VAR"): it holds the DNS settings the router had before WayHop, and they could not be put back." \
           "$(shown "$VAR") оставлен: в нём настройки DNS, которые были до WayHop, вернуть их не удалось."
      rm -rf "$ETC"
    else rm -rf "$ETC" "$VAR"; fi
  fi
  if [ -e "$BIN" ] || [ -e "$INIT" ]; then
    log_tail; fail "Some WayHop files could not be deleted: $(shown "$BIN"), $(shown "$INIT"). Restart the router and run the line again." \
                   "Часть файлов WayHop удалить не удалось: $(shown "$BIN"), $(shown "$INIT"). Перезагрузите роутер и запустите строку ещё раз."
  fi
  echo
  if [ "$ALL" = 1 ]; then tell "Done, WayHop and its settings are removed." "Готово, WayHop и его настройки удалены."
  else
    tell "Done, WayHop is removed. Settings and connections are kept in $(shown "$ETC"): install WayHop again and they come back." \
         "Готово, WayHop удалён. Настройки и подключения остались в $(shown "$ETC"): поставите WayHop снова, и они вернутся."
  fi
  have sing-box && say "sing-box was left on the router: another program may use it" "sing-box оставлен на роутере: им может пользоваться другая программа"
  return 0
}

do_status() {
  if [ "$HOW" = none ]; then
    tell "WayHop is not installed." "WayHop не установлен."
    [ -d "$ETC" ] && tell "Settings of an earlier one are in $(shown "$ETC")." "Настройки прежнего лежат в $(shown "$ETC")."
    return 0
  fi
  if [ "$HALF" = 1 ]; then
    tell "WayHop is here only in part: its installation was cut short. To finish it: $(line_for "")" \
         "WayHop стоит не полностью: установка прервалась. Закончить её: $(line_for "")"
    return 0
  fi
  if [ "$HOW" = package ]; then ds_e="package from $PMK"; ds_r="пакет из $PMK"; else ds_e="release archive"; ds_r="архив выпуска"; fi
  tell "WayHop ${VER:-$PKG_VER} ($ds_e), $SYSNAME" "WayHop ${VER:-$PKG_VER} ($ds_r), $SYSNAME"
  if pidof wayhop >/dev/null 2>&1; then tell "Running. Panel: $(panel_url)" "Работает. Панель: $(panel_url)"
  else tell "Not running. Start it: $(shown "$INIT") start" "Не работает. Запустить: $(shown "$INIT") start"; fi
  tell "Free space: $(mb "$(free_kb "$FLASH")") MB" "Свободно места: $(mb "$(free_kb "$FLASH")") МБ"
}

menu() {
  do_status; echo
  tell " 1) update   2) remove   3) status   4) exit" " 1) обновить   2) удалить   3) состояние   4) выход"
  if [ "$LNG" = ru ]; then printf 'Введите цифру и нажмите Enter [4]: '; else printf 'Type a number and press Enter [4]: '; fi
  me=""; read -r me <&3 || me=""
  case "$me" in
    1) do_update ;;
    2) ask n "Remove WayHop from this router?" "Удалить WayHop с этого роутера?" || { tell "Nothing was removed." "Ничего не удалено."; return 0; }
       if ask n "Also delete ALL settings, connections and keys? This cannot be undone." "Удалить и ВСЕ настройки, подключения и ключи? Вернуть их будет нельзя."; then ALL=1; YES=1; fi
       do_remove ;;
    3) print_commands ;;
    *) ;;
  esac
}

usage() { cat <<'EOF'
wayhop.sh - installs, updates and removes WayHop on OpenWrt and on Entware (Keenetic and others)
wayhop.sh - ставит, обновляет и удаляет WayHop на OpenWrt и Entware (Keenetic и другие)

  (nothing)       install WayHop, or show a menu when it is already there
  install         install; when it is already there, update
  update          update to the newest version
  remove          remove WayHop, keep the settings
  remove --all    remove WayHop with all settings, connections and keys (asks first)
  status          what is installed and where the panel is
  --yes           do not ask, the answer is yes
  --dry-run       say what would be done, change nothing
  --lang en|ru    language / язык
EOF
}
bad_usage() { usage >&2; printf '\n%s: %s\n' "Unknown / Непонятно" "$1" >&2; exit 3; }

cleanup() {
  cl=$?
  trap - EXIT; trap '' INT TERM HUP   # a second Ctrl+C or a closing terminal must not cut this short
  [ -n "$li_pid" ] && kill "$li_pid" 2>/dev/null
  undo_feed
  [ -n "$LOCK" ] && rm -rf "$LOCK"
  [ -n "$TMP" ] && rm -rf "$TMP"
  exit "$cl"
}

main() {
  R="${WAYHOP_TEST_ROOT:-}"; FEED="${WAYHOP_FEED:-$FEED_DEFAULT}"; FEED="${FEED%/}"
  CMD=""; ALL=0; YES=0; DRY=0; LNG=""; TTY=0; TMP=""; LOCK=""; UNDO_FEED=0; UNDO_KEY=""; UNDO_PKG=0; RL_RC=0; LOG=/dev/null; li_pid=""
  while [ $# -gt 0 ]; do
    case "$1" in
      install|update|remove|status) [ -z "$CMD" ] || bad_usage "$1"; CMD="$1" ;;
      --all) ALL=1 ;; -y|--yes) YES=1 ;; --dry-run) DRY=1 ;;
      --lang) [ $# -ge 2 ] || bad_usage "--lang"; LNG="$2"; shift ;;
      --lang=*) LNG="${1#*=}" ;;
      -h|--help|help) usage; exit 0 ;;
      *) bad_usage "$1" ;;
    esac
    shift
  done
  case "$LNG" in ''|en|ru) ;; *) bad_usage "--lang $LNG" ;; esac
  [ "$ALL" = 1 ] && [ "$CMD" != remove ] && bad_usage "--all"
  case "$FEED" in *[[:space:]]*) bad_usage "WAYHOP_FEED" ;; http://?*|https://?*) ;; *) bad_usage "WAYHOP_FEED" ;; esac
  [ -n "$LNG" ] || detect_language

  if [ "$(id -u 2>/dev/null || echo 0)" != 0 ]; then
    refuse "This needs the router's administrator. Log in as root (ssh root@ROUTER-ADDRESS) and run the line again." \
           "Нужны права администратора роутера. Войдите как root (ssh root@АДРЕС-РОУТЕРА) и запустите строку ещё раз."
  fi
  detect_system

  trap cleanup EXIT; trap 'exit 130' INT TERM HUP
  TMP="$(mktemp -d /tmp/wayhop-sh.XXXXXX 2>/dev/null)" || TMP=""
  [ -n "$TMP" ] || refuse "Could not create a folder in /tmp: the router's memory is full. Restart the router and run the line again." \
                          "Не удалось создать папку в /tmp: память роутера заполнена. Перезагрузите роутер и запустите строку ещё раз."
  LOG="$TMP/log"; : > "$LOG"
  ma_l="$R/tmp/wayhop-sh.lock"
  if ! mkdir "$ma_l" 2>/dev/null; then
    if kill -0 "$(cat "$ma_l/pid" 2>/dev/null)" 2>/dev/null; then
      refuse "This script is already running in another window. Wait until it finishes." "Этот скрипт уже работает в другом окне. Дождитесь, пока он закончит."
    fi
    rm -rf "$ma_l"; mkdir "$ma_l" 2>/dev/null || refuse "Could not write to /tmp. Restart the router and run the line again." "Не удалось записать в /tmp. Перезагрузите роутер и запустите строку ещё раз."
  fi
  LOCK="$ma_l"; echo $$ > "$LOCK/pid"

  # Piped from wget the script itself is the input, so answers come from the terminal.
  ma_t="${WAYHOP_TEST_TTY:-/dev/tty}"
  if ( exec 3<"$ma_t" ) 2>/dev/null; then exec 3<"$ma_t"; TTY=1; fi

  detect_wayhop
  if [ "$HALF" = 1 ]; then case "$CMD" in ''|install|update)
    say "The last installation of WayHop was cut short, finishing it" "Прошлая установка WayHop прервалась, заканчиваю её"
    do_install; return 0 ;;
  esac; fi
  case "$CMD" in
    '') if [ "$HOW" = none ]; then do_install
        elif [ "$TTY" = 1 ] && [ "$DRY" != 1 ]; then menu
        else do_status; print_commands; fi ;;
    install) if [ "$HOW" = none ]; then do_install; else say "WayHop is already installed, checking for an update" "WayHop уже установлен, проверяю обновление"; do_update; fi ;;
    update)  if [ "$HOW" = none ]; then refuse "WayHop is not installed yet. To install it: $(line_for "")" "WayHop ещё не установлен. Установить: $(line_for "")"; fi; do_update ;;
    remove)  do_remove ;;
    status)  do_status ;;
  esac
}

main "$@"
}
