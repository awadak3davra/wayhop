package main

import (
	"os"
	"syscall"
)

// fillName is what the boot fill calls itself in the process list.
const fillName = "wayhop-fill"

// leaveDaemonName runs this process again, in place, under fillName. Entware's init script took any
// process that `pidof wayhop` finds for the daemon, so a start while the kill switch's boot fill ran
// (up to 20 seconds) said "already running" and left the router without WayHop. The init script tells
// them apart now, but an update from the panel replaces only the binary. pidof matches the executed
// file's name and argv[0], so both change: /proc/self/exe for the first, fillName for the second.
// Where that is not possible the fill goes on under its own name.
func leaveDaemonName() {
	if os.Args[0] == fillName {
		return
	}
	_ = syscall.Exec("/proc/self/exe", append([]string{fillName}, os.Args[1:]...), os.Environ())
}
