package nativedns

// ForwarderUpstreams returns the servers the dnsmasq instance answering on port 53 forwards to: its
// configured `server` entries (domain-scoped ones left out) and, unless noresolv, the nameservers of
// its resolv file, as written (an entry may carry `#port` and `@interface`). Nil when the
// configuration cannot be read or no instance answers on port 53.
func ForwarderUpstreams(run Runner) []string {
	fwds, ok := readForwarders(run)
	if !ok {
		return nil
	}
	for _, f := range fwds {
		if f.port == "53" {
			return f.upstreams
		}
	}
	return nil
}
