package model

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// SettleFirstPeers is SettleFirstPeer for every connection of p, whose Params it replaces, never writes into.
func SettleFirstPeers(p *Profile) {
	for i := range p.Endpoints {
		SettleFirstPeer(&p.Endpoints[i])
	}
}

// SettleFirstPeer writes the server, port, keys and keepalive of a WireGuard or AmneziaWG tunnel into the
// first entry of its "peers". An imported .conf has them in both places. The form, Undo and the API change the
// tunnel's own, while OpenWrt's interface, and the core's tunnel with several peers, are made from the
// list: a new server was saved, shown and applied, and the tunnel went on calling the old one. The "servers"
// of an OpenVPN profile with several remotes are the same.
func SettleFirstPeer(e *Endpoint) {
	list, first := firstPeer(e)
	key, _ := e.Params["peer_public_key"].(string)
	if first == nil || e.Server == "" {
		return
	}
	next := maps.Clone(first)
	number := func(k string, n int) {
		if n <= 0 {
			delete(next, k)
		} else if fmt.Sprint(next[k]) != strconv.Itoa(n) { // a number read back from JSON is a float64
			next[k] = n
		}
	}
	next["server"] = e.Server
	number("port", e.Port)
	if e.Protocol == ProtoOpenVPN {
		if network, _ := e.Params["network"].(string); network != "" {
			next["network"] = network
		}
	} else if key != "" { // else the list alone knows the peer's keys
		next["public_key"] = key
		if psk, _ := e.Params["pre_shared_key"].(string); psk != "" {
			next["pre_shared_key"] = psk
		} else {
			delete(next, "pre_shared_key")
		}
		keepalive := e.PersistentKeepalive
		if keepalive == 0 {
			keepalive, _ = strconv.Atoi(fmt.Sprint(e.Params["persistent_keepalive"]))
		}
		number("persistent_keepalive", keepalive)
	}
	if reflect.DeepEqual(first, next) {
		return
	}
	e.Params = maps.Clone(e.Params)
	switch l := e.Params[list].(type) {
	case []any:
		l = slices.Clone(l)
		l[0] = next
		e.Params[list] = l
	case []map[string]any:
		l = slices.Clone(l)
		l[0] = next
		e.Params[list] = l
	}
}

// PeersBeside is what the param key says that the tunnel's own fields do not: a list SettleFirstPeer settles
// is returned without the first entry's copies of them. One whose copies differ, and any other param, is
// returned whole.
func PeersBeside(e Endpoint, key string) any {
	settled := e
	SettleFirstPeer(&settled)
	list, first := firstPeer(&e)
	if key != list || first == nil || e.Server == "" || !reflect.DeepEqual(e.Params[list], settled.Params[list]) {
		return e.Params[key]
	}
	first = maps.Clone(first)
	copies := []string{"server", "port"}
	if list == "servers" {
		copies = append(copies, "network")
	} else if own, _ := e.Params["peer_public_key"].(string); own != "" {
		copies = append(copies, "public_key", "pre_shared_key", "persistent_keepalive")
	}
	for _, k := range copies {
		delete(first, k)
	}
	out := []any{first}
	switch l := e.Params[list].(type) {
	case []any:
		out = append(out, l[1:]...)
	case []map[string]any:
		for _, m := range l[1:] {
			out = append(out, m)
		}
	}
	return out
}

// firstPeer names the param that lists who the tunnel calls, and gives its first entry.
func firstPeer(e *Endpoint) (list string, first map[string]any) {
	switch e.Protocol {
	case ProtoWireGuard, ProtoAmneziaWG:
		list = "peers"
	case ProtoOpenVPN:
		list = "servers"
	default:
		return "", nil
	}
	switch l := e.Params[list].(type) {
	case []any:
		if len(l) > 0 {
			first, _ = l[0].(map[string]any)
		}
	case []map[string]any:
		if len(l) > 0 {
			first = l[0]
		}
	}
	return list, first
}

// PeersAfterFirst are the entries of the "peers" of a WireGuard or AmneziaWG tunnel: the first, which is the
// tunnel's own server (SettleFirstPeer), and the rest. An OpenVPN profile's "servers" are not peers: it calls
// one of them at a time.
func PeersAfterFirst(e *Endpoint) (first map[string]any, more []map[string]any) {
	list, first := firstPeer(e)
	if list != "peers" {
		return nil, nil
	}
	switch l := e.Params[list].(type) {
	case []any:
		for _, v := range l[min(1, len(l)):] {
			if m, ok := v.(map[string]any); ok {
				more = append(more, m)
			}
		}
	case []map[string]any:
		more = l[min(1, len(l)):]
	}
	return first, more
}

// ServerAddresses are the hosts e connects to: its server, the one an XHTTP download leg dials, and those of a
// tunnel's other peers. Whatever keeps a connection out of its own tunnel needs all of them.
func (e *Endpoint) ServerAddresses() []string {
	all := []string{e.ServerAddress(), e.XHTTPDownloadAddress()}
	_, more := PeersAfterFirst(e)
	for _, p := range more {
		s, _ := p["server"].(string)
		all = append(all, strings.TrimSpace(s))
	}
	return slices.DeleteFunc(all, func(s string) bool { return s == "" })
}
