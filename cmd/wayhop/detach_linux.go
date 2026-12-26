package main

import (
	"os/signal"
	"syscall"
)

// leaveTerminal gives a daemon that was started deaf to its terminal's hang-up (the Entware init script,
// nohup) a session of its own. Without it the end of that terminal, or Ctrl+C in an installer still
// running there, reached the core and the engines this process starts, which listen to both. A start by
// hand in a terminal keeps its place in it, and Ctrl+C with it. Refused where the process already leads
// a group, as under procd, which is the same thing as done.
func leaveTerminal() {
	if signal.Ignored(syscall.SIGHUP) {
		_, _ = syscall.Setsid()
	}
}
