package server

import (
	"fmt"
	"regexp"
	"strings"
)

// How an ndmc run failed, told apart for the operator. One reason, "ndmc failed or timed out", hid
// three different things: NDM not answering in time, ndmc exiting with an error, and ndmc not
// starting at all. Public issue #1 (14.12, KN-3812, 0.6.5): a native commit stopped with that reason
// on "ip route ...", while the reporter's own `ndmc -c ...` from a shell printed
//
//	ndm: ndmc: system failed [0xcffd0063].
//	ndmc: initialization failure.
//
// so ndmc itself could not start, in WayHop and outside it. Said as such, the operator looks at the
// router's command line instead of at the route.
var (
	errExactKeeneticNDMCTimeout = fmt.Errorf("%w: ndmc timed out", errExactKeeneticApply)
	errExactKeeneticNDMCExit    = fmt.Errorf("%w: ndmc exited with an error", errExactKeeneticApply)
)

// exactKeeneticNDMCStartError is an ndmc that exited at start-up, before it reached NDM, so the
// command was never executed. code is the firmware's "system failed [0x...]" code, "" when it printed
// only "initialization failure".
type exactKeeneticNDMCStartError struct{ code string }

func (e *exactKeeneticNDMCStartError) Error() string {
	return errExactKeeneticApply.Error() + ": ndmc could not start"
}

func (e *exactKeeneticNDMCStartError) Unwrap() error { return errExactKeeneticApply }

// detail is the operator's sentence for command (its first words, as exactKeeneticDetail gives them).
func (e *exactKeeneticNDMCStartError) detail(command string) string {
	what := "ndmc could not start"
	if e.code != "" {
		what += " (system failed [" + e.code + "])"
	}
	return fmt.Sprintf("%s, so NDM did not receive %q; if `ndmc -c \"show version\"` fails the same way "+
		"from the router's shell, the router's own command line is failing, outside WayHop", what, command)
}

// ndmcSystemFailedRe is the firmware's start-up failure line: "ndm: ndmc: system failed [0xcffd0063]."
var ndmcSystemFailedRe = regexp.MustCompile(`system failed \[(0x[0-9a-fA-F]{1,8})\]`)

// exactKeeneticNDMCStartFailure reports whether ndmc's output is its own start-up failure rather
// than NDM's answer, with the firmware's code when it printed one. Only the code leaves this
// function: the rest of the output is not shown.
func exactKeeneticNDMCStartFailure(output string) (code string, ok bool) {
	if m := ndmcSystemFailedRe.FindStringSubmatch(output); m != nil {
		return strings.ToLower(m[1]), true
	}
	lower := strings.ToLower(output)
	if strings.Contains(lower, "ndmc: initialization failure") || strings.Contains(lower, "cli::main: failed to initialize") {
		return "", true
	}
	return "", false
}
