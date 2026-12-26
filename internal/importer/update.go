package importer

import (
	"errors"
	"fmt"

	"wayhop/internal/model"
)

// dialParams are the params that name a server beside Endpoint.Server and Port.
var dialParams = []string{"peers", "servers", "hop_ports", "realm", "realm_stun"}

// UpdateFrom is the connection have moved to what file says: a provider that changed its server or
// reissued its keys sends a new file, and the connection keeps its id, the name the user gave it, its switch
// and everything that uses it.
//
// What comes from the file and what stays is Reimport's answer, so an update from a file and a link
// imported again cannot differ. Reimport only ever sees the server it already had, though, and two
// things follow from a new one:
//   - A file of another protocol: nothing the old protocol kept in its params, transport, TLS or
//     multiplex means anything to the new one, and an old password left behind would travel with every
//     backup. Only the pins the user added stay.
//   - What says where to dial (dialParams) is the file's or nobody's. A wg:// link cannot express the
//     peers a .conf brought, and the core dials that list first, so it would go on dialling the old
//     server; a Hysteria 2 link with a host would leave the old one's realm in charge.
//
// Pins and an SSH host key the user added stay although they are the old server's: dropped without a
// word, whatever answers at the new address would be accepted. KeptFromOld names them.
func UpdateFrom(have, file model.Endpoint) (model.Endpoint, error) {
	if err := updatable(have, file); err != nil {
		return have, err
	}
	base := have
	if have.Protocol != file.Protocol {
		base.Params, base.Transport, base.TLS, base.Multiplex = nil, nil, nil, nil
		base.MTU, base.PersistentKeepalive = 0, 0
	}
	out := Reimport(base, file)
	if have.Protocol != file.Protocol {
		out.TLS = withUserPins(out.TLS, have.TLS)
	}
	if file.Name != "" && namedByImporter(&have) {
		out.Name = file.Name // made here from the old address, which it would go on naming
	}
	for _, k := range dialParams {
		if _, carried := file.Params[k]; !carried {
			delete(out.Params, k) // the map is Reimport's own
		}
	}
	return out, nil
}

// updatable refuses a file that cannot be put into have. Groups, lists, rules and DNS name a connection
// by its id and do not care what it is, but what runs it does: an AmneziaWG tunnel may have a kernel
// interface that lists are routed into, a WireGuard one may ride over another tunnel, a DNS server may
// ask the resolvers an OpenVPN server pushes. So a file of another protocol is taken only where both run
// the same way: between the proxy protocols of the core, and from WireGuard to AmneziaWG (what a provider
// whose WireGuard stopped passing sends), which can do all that WireGuard could.
func updatable(have, file model.Endpoint) error {
	switch have.Engine {
	case model.EngineExternal:
		return fmt.Errorf("this connection is the router's own tunnel, which WayHop only routes into: change its server and keys where the tunnel was made")
	case model.EngineByeDPI:
		return fmt.Errorf("a ByeDPI connection has no server or keys to update")
	}
	if have.Protocol == file.Protocol || coreProxy(have) && coreProxy(file) ||
		have.Protocol == model.ProtoWireGuard && file.Protocol == model.ProtoAmneziaWG {
		return nil
	}
	return fmt.Errorf("the file is %s and this connection is %s, which run in different ways, so what uses the connection could stop working: import the file as a new connection and move the groups and lists to it",
		file.Protocol, have.Protocol)
}

// coreProxy reports a proxy the core dials for each connection, with no interface and no pushed resolvers.
func coreProxy(e model.Endpoint) bool {
	if e.Engine != model.EngineSingBox {
		return false
	}
	switch e.Protocol {
	case model.ProtoVLESS, model.ProtoVMess, model.ProtoTrojan, model.ProtoShadowsocks, model.ProtoHysteria2,
		model.ProtoTUIC, model.ProtoAnyTLS, model.ProtoSnell, model.ProtoSOCKS, model.ProtoHTTP, model.ProtoSSH:
		return true
	}
	return false
}

// What KeptFromOld names.
const (
	KeptPin     = "pin"      // a certificate or public-key pin
	KeptHostKey = "host_key" // an SSH server's host key
	KeptLogin   = "login"    // a user name, password or SSH key typed in the form
)

// KeptFromOld names what merged (UpdateFrom's answer) still has that belongs to the server or account it
// had before and that file does not carry, so the operator can check it: a new server with another
// certificate or host key is refused while the old one is pinned.
func KeptFromOld(merged, file model.Endpoint) []string {
	kept := []string{}
	pin := KeptServerKeyPin(merged, file)
	if merged.TLS != nil {
		for _, p := range merged.TLS.PinCertSHA256 {
			pin = pin || file.TLS == nil || !containsPin(file.TLS.PinCertSHA256, p)
		}
	}
	if pin {
		kept = append(kept, KeptPin)
	}
	left := func(k string) bool {
		_, carried := file.Params[k]
		return !carried && len(agreedParam(merged.Params, k)) > 0
	}
	if left("host_key") {
		kept = append(kept, KeptHostKey)
	}
	if left("username") || left("password") || left("private_key") {
		kept = append(kept, KeptLogin)
	}
	return kept
}

// ParseFile reads one file: a single connection as Parse does, else a list of links, a Clash or sing-box
// configuration, or a base64 subscription with several. err is Parse's reason when there is nothing in it.
func ParseFile(text string) (eps []model.Endpoint, errs, notes []string, err error) {
	e, err := Parse(text)
	if err == nil {
		return []model.Endpoint{*e}, nil, nil, nil
	}
	if eps, errs, notes = ParseSubscriptionNotes(text); len(eps) > 0 {
		return eps, errs, notes, nil
	}
	if len(errs) > 0 && linkLines(text) > 1 {
		return nil, nil, nil, errors.New(errs[0]) // several links, none usable: why, not that there are several
	}
	return nil, nil, nil, err
}
