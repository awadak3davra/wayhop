package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"wayhop/internal/ndmrci"
)

// How an ndmc run failed, told apart for the operator. One reason, "ndmc failed or timed out", hid
// three different things: NDM not answering in time, ndmc exiting with an error, and ndmc not
// starting at all. Public issue #1 (14.12, KN-3812, 0.6.5): a native commit stopped with that reason
// on "ip route ...", while the reporter's own `ndmc -c ...` from a shell printed
//
//	ndm: ndmc: system failed [0xcffd0063].
//	ndmc: initialization failure.
//
// That is a known KeeneticOS behaviour, not a broken router: on recent firmware an ndmc started from
// the Entware environment can fail before it reaches NDM, while the RCI NDM serves on 127.0.0.1:79
// keeps answering. So a command ndmc could not deliver is sent there instead (ndmrci); only when that
// fails too does the Apply stop, and it says both.
var (
	errExactKeeneticNDMCTimeout = fmt.Errorf("%w: ndmc timed out", errExactKeeneticApply)
	errExactKeeneticNDMCExit    = fmt.Errorf("%w: ndmc exited with an error", errExactKeeneticApply)
)

// keeneticLocalRCIURL is where a command ndmc could not deliver goes; a variable so a test can stand
// in for the router's RCI.
var keeneticLocalRCIURL = ndmrci.ParseURL

// exactKeeneticNDMCStartError is an ndmc that exited at start-up, before it reached NDM, so the
// command was never executed, and the router's local RCI did not take it either. code is the
// firmware's "system failed [0x...]" code, "" when it printed only "initialization failure".
//
// sent tells the two ways the RCI can fail apart. False: nothing listens there, the command never
// left. True: the request went out and no usable answer came back (a timeout, an HTTP error, an
// answer cut short or not NDM's), so NDM may have run the command. Both were reported as "NDM did
// not receive" it, which sent the reader looking for a dead RCI after a slow save that had worked.
//
// denied: the RCI answered that it wants an access token (KeeneticOS 5.1.9 and later). NDM did not see the
// command, and there is an RCI, so neither of the two sentences was true of it.
type exactKeeneticNDMCStartError struct {
	code   string
	sent   bool
	denied bool
}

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
	if e.denied {
		return fmt.Sprintf("%s and the router's local RCI (127.0.0.1:79) takes no commands without an access token, "+
			"so NDM did not receive %q", what, command)
	}
	if e.sent {
		return fmt.Sprintf("%s, and %q, sent through the router's local RCI (127.0.0.1:79) instead, got no "+
			"usable answer within %s: NDM may have run it", what, command, exactKeeneticNDMCTimeout)
	}
	return fmt.Sprintf("%s and the router's local RCI (127.0.0.1:79) did not answer either, so NDM did not "+
		"receive %q", what, command)
}

// exactKeeneticNDMCStartFailure reports whether ndmc's output is its own start-up failure rather
// than NDM's answer, with the firmware's code when it printed one.
func exactKeeneticNDMCStartFailure(output string) (code string, ok bool) {
	return ndmrci.StartFailure(output)
}

// ndmcViaRCINoted logs once per daemon that NDM commands are going through the RCI, so the log says
// why the Apply worked although ndmc does not.
var ndmcViaRCINoted sync.Once

func noteNDMCViaRCI(code string) {
	ndmcViaRCINoted.Do(func() {
		reason := "ndmc could not start"
		if code != "" {
			reason += " (system failed [" + code + "])"
		}
		log.Printf("keenetic: %s; sending NDM commands through the router's local RCI instead", reason)
	})
}

// exactKeeneticKeyLine is a command that carries a tunnel's private or pre-shared key. As ndmc's
// argument it stands in /proc/<pid>/cmdline, which any process on the router may read, and ndmc takes a
// command no other way (ParseBatch), so runExactKeeneticNDMCBinary sends such a line through the RCI.
var exactKeeneticKeyLine = regexp.MustCompile(`(?:^| )(?:private-key|preshared-key) `)

// keeneticRCICommand sends one NDM command through the router's local RCI and returns NDM's answer in
// ndmc's own layout (ndmrci.Text), refusal included. With an error, sent tells whether NDM may have run
// the command all the same: only a connection that was never made leaves it provably unsent.
func keeneticRCICommand(ctx context.Context, command string) (text string, sent bool, err error) {
	rciCtx, cancel := context.WithTimeout(ctx, exactKeeneticNDMCTimeout)
	defer cancel()
	raw, err := ndmrci.Parse(rciCtx, keeneticLocalRCIURL, command, exactKeeneticNDMCOutputLimit)
	if err != nil {
		var op *net.OpError
		return "", !errors.Is(err, ndmrci.ErrDenied) && !(errors.As(err, &op) && op.Op == "dial"), err
	}
	text, _, err = ndmrci.Text(raw)
	return text, true, err
}

// exactKeeneticViaRCI sends one native command that ndmc could not deliver through the router's local
// RCI. It is only ever called after ndmc failed to START: the command provably never reached NDM, so
// sending it again cannot apply it twice (a timeout or an error exit is never retried here).
// The caller's check of NDM's answer is the one the ndmc path uses.
func exactKeeneticViaRCI(ctx context.Context, command, code string) (string, error) {
	text, sent, err := keeneticRCICommand(ctx, command)
	if err != nil {
		if ctx.Err() != nil {
			return "", context.Cause(ctx)
		}
		return "", &exactKeeneticNDMCStartError{code: code, sent: sent, denied: errors.Is(err, ndmrci.ErrDenied)}
	}
	noteNDMCViaRCI(code)
	return text, nil
}

// ndmcAnsweredNothing reports an ndmc output that is no listing: empty, or a refusal and nothing else. A
// listing may well carry such words in a name, so only a short output without an interface is judged.
func ndmcAnsweredNothing(out string) bool {
	return strings.TrimSpace(out) == "" ||
		len(out) < 1024 && !strings.Contains("\n"+out, "\ninterface ") && exactKeeneticSemanticFailure(out)
}

// runNDMCRead runs an `ndmc -c "show ..."` read and, when ndmc fails, reads the same thing from the
// router's local RCI. ndmc failing means an error, or exit 0 with nothing or only a refusal in place of
// the listing (ndmcAnsweredNothing). It has runHostCommandBounded's shape, so the readers that take that function
// (and the tests that stand in for it) are unchanged. A read is safe to repeat, so any ndmc failure
// falls back, not only a failure to start; anything other than one ndmc command is run as it is.
func runNDMCRead(ctx context.Context, timeout time.Duration, outputLimit int, waitDelay time.Duration, name string, args ...string) (string, error) {
	out, err := runHostCommandBounded(ctx, timeout, outputLimit, waitDelay, name, args...)
	if err == nil && !ndmcAnsweredNothing(out) || ctx == nil || ctx.Err() != nil || name != exactKeeneticNDMCPath || len(args) != 2 || args[0] != "-c" ||
		!strings.HasPrefix(args[1], "show ") {
		return out, err
	}
	rciCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	raw, rerr := ndmrci.Parse(rciCtx, keeneticLocalRCIURL, args[1], outputLimit)
	if rerr != nil {
		return out, err
	}
	text, refused, terr := ndmrci.Text(raw)
	if terr != nil || refused {
		return out, err
	}
	noteNDMCViaRCI("")
	return text, nil
}
