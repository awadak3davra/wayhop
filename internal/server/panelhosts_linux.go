//go:build linux

package server

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// reloadDnsmasqHosts sends SIGHUP to every dnsmasq: it reads its hosts files again (and clears its
// cache), without the restart that would drop DNS for a moment. None running is not an error.
func reloadDnsmasqHosts() error {
	comms, _ := filepath.Glob("/proc/[0-9]*/comm")
	var errs []error
	for _, c := range comms {
		b, err := os.ReadFile(c)
		if err != nil || strings.TrimSpace(string(b)) != "dnsmasq" {
			continue
		}
		pid, err := strconv.Atoi(filepath.Base(filepath.Dir(c)))
		if err != nil {
			continue
		}
		if err := syscall.Kill(pid, syscall.SIGHUP); err != nil && !errors.Is(err, syscall.ESRCH) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
