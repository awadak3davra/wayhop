#!/bin/sh
# What is left of WayHop on OpenWrt once its routing is switched off and the daemon has stopped,
# removed by name. Run by `wayhop routing-off` (uninstallrouting.go), so a package only has to call
# that one command before it is removed. Every step is safe to repeat and to run where nothing is left.
# WAYHOP_ROOT is the test's directory in place of /.
r="${WAYHOP_ROOT:-}"

# The kill switch's boot guard, which the daemon writes itself: no package owns these files.
rm -f "$r/etc/rc.d/S18wayhop-guard" "$r/etc/init.d/wayhop-guard" "$r/etc/wayhop/ks-guard.nft" "$r/etc/wayhop/ks-guard.nft.good" "$r/etc/wayhop/ks-learned.nft"

# dnsmasq: the panel's name, and the fast path's snippet: a pointer on flash (in any conf-dir uci names)
# and the snippet in RAM. Restarted only when one of them was there.
restart_dnsmasq=
drop() { if [ -e "$1" ]; then rm -f "$1" && restart_dnsmasq=1; fi; }
drop "$r/tmp/hosts/wayhop-panel"
confdirs="$(uci -q show dhcp 2>/dev/null | sed -n "s/^dhcp\.[^.]*\.confdir='\{0,1\}\([^']*\)'\{0,1\}$/\1/p")"
for f in wayhop-fastpath.conf wayhop-dns.conf; do
	for d in /etc/dnsmasq.d /tmp/dnsmasq.d $confdirs; do drop "$r$d/$f"; done
	for d in "$r"/tmp/dnsmasq.*.d; do drop "$d/$f"; done
done
drop "$r/var/run/dnsmasq/nftset.wayhop-fastpath"
drop "$r/var/run/dnsmasq/forward.wayhop-dns"
if [ -n "$restart_dnsmasq" ]; then "$r/etc/init.d/dnsmasq" restart >/dev/null 2>&1; fi

# The daemon's own nft tables, and the rules it marks with its name inside the router's firewall.
for t in wayhop_dns wayhop_pbr wayhop_ks wayhop_fw; do nft delete table inet "$t" 2>/dev/null; done
nft -a list table inet fw4 2>/dev/null |
	awk '$1=="chain"{c=$2} /comment "!wayhop: /{print "delete rule inet fw4 " c " handle " $NF}' |
	nft -f - 2>/dev/null

# What a killed sing-box leaves: its redirect would send every TCP connection to a dead port, and the
# rules it adds to the firewall for WayHop's TUN stay even after a clean stop. Not while one runs.
if ! pidof sing-box >/dev/null 2>&1; then
	nft delete table inet sing-box 2>/dev/null
	f="$r/etc/nftables.d/0-sing-box-auto-redirect.nft"
	if grep -q '"whtun0"' "$f" 2>/dev/null; then rm -f "$f"; fi
fi
exit 0
