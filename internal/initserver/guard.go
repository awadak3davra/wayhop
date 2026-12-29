package initserver

// serverGuardShell defines two helpers every server fragment uses, so that a client of the server (whoever
// holds its link, and any home device behind the router) gets the internet through it and not the server.
//
// wr_guard TAG sets WR_GUARD to the route rules a sing-box config of ours carries: a client's connection is
// looked up and refused when it leads to the server's own loopback, where a database or a control panel
// listens without a password, or to the address a cloud gives its machine's keys out at. The way out is
// direct, so the server looks the name up in any case. The rules name our inbound alone: whatever else the
// administrator runs in the same sing-box keeps its ways. Rule actions are there since 1.11, and a config an
// older one refuses would stop the server.
//
// wr_wg_hooks SUBNET PORT prints the [Interface] hooks of a WireGuard-family server. The firewall rules
// belong to the tunnel and not to the installer's run: a rule made once is gone after a reboot, and the
// tunnel then came up with no internet behind it. FORWARD is opened for the tunnel because Docker and ufw
// close it by default, and what the cloud keeps for the machine itself is refused first.
const serverGuardShell = `wr_guard() {
  WR_GUARD=""
  __wrg=$(sing-box version 2>/dev/null | head -n1 | awk '{split($3, v, "."); print v[1] * 1000 + v[2]}')
  if [ "${__wrg:-0}" -lt 1011 ]; then
    log "sing-box on this server is older than 1.11 and cannot keep clients away from the server's own services; update it under Versions and run Set up again"
    return 0
  fi
  WR_GUARD=',"route":{"rules":[{"inbound":["'"$1"'"],"action":"resolve"},{"inbound":["'"$1"'"],"ip_cidr":["127.0.0.0/8","0.0.0.0/8","169.254.0.0/16","100.100.100.200/32","168.63.129.16/32","::1/128","::/128","fe80::/10","fd00:ec2::254/128"],"action":"reject"}]}'
}
wr_wg_hooks() {
  __wrw="${WANIF:-eth0}"
  cat <<HOOKS
PostUp = iptables -t nat -C POSTROUTING -s $1 -o $__wrw -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s $1 -o $__wrw -j MASQUERADE
PostUp = iptables -C INPUT -p udp --dport $2 -j ACCEPT 2>/dev/null || iptables -I INPUT -p udp --dport $2 -j ACCEPT || true
PostUp = iptables -I FORWARD -o %i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT || true
PostUp = iptables -I FORWARD -i %i -j ACCEPT || true
PostUp = iptables -I FORWARD -i %i -d 169.254.0.0/16,100.100.100.200,168.63.129.16 -j REJECT || true
PostDown = iptables -D FORWARD -i %i -d 169.254.0.0/16,100.100.100.200,168.63.129.16 -j REJECT || true
PostDown = iptables -D FORWARD -i %i -j ACCEPT || true
PostDown = iptables -D FORWARD -o %i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT || true
PostDown = iptables -t nat -D POSTROUTING -s $1 -o $__wrw -j MASQUERADE || true
HOOKS
}
`
