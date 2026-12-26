//go:build !linux

package server

// reloadDnsmasqHosts has nothing to tell off Linux: no router dnsmasq runs there.
func reloadDnsmasqHosts() error { return nil }
