package server

import (
	"context"
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"
)

func TestExactKeeneticNDMCStartFailure(t *testing.T) {
	for out, want := range map[string]string{
		// Public issue #1, 14.12, KN-3812: from a shell, even right after a reboot.
		"[C] Dec 15 00:23:22 ndm: ndmc: system failed [0xcffd0063].\nndmc: initialization failure.\n": "0xcffd0063",
		// The Entware LD_LIBRARY_PATH case (cmd/wayhop/loaderenv.go).
		"ndm: ndmc: system failed [0xCFFD0062].\nndm: Cli::Main: failed to initialize.\n": "0xcffd0062",
		"ndmc: initialization failure.\n":                                                 "",
	} {
		code, ok := exactKeeneticNDMCStartFailure(out)
		if !ok || code != want {
			t.Errorf("exactKeeneticNDMCStartFailure(%q) = %q, %v; want %q, true", out, code, ok, want)
		}
	}
	for _, out := range []string{"", "Command::Base error[7405600]: no such command: rout.",
		`{"status":[{"status":"error","code":"7405600"}]}`, "Network::RoutingTable: added static route."} {
		if code, ok := exactKeeneticNDMCStartFailure(out); ok {
			t.Errorf("exactKeeneticNDMCStartFailure(%q) = %q, true; want NDM's own answer, not a start failure", out, code)
		}
	}
}

// fakeNDMC writes a stand-in for /bin/ndmc that prints to stderr and exits with code.
func fakeNDMC(t *testing.T, stderr string, code int) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("test uses a POSIX executable script")
	}
	path := t.TempDir() + "/ndmc"
	body := "#!/bin/sh\nprintf '" + stderr + "' >&2\nexit " + string(rune('0'+code)) + "\n"
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// An ndmc that cannot start is reported as such, with the firmware's code and the command it did
// not deliver, never as "failed or timed out"; ndmc's text itself stays out.
func TestNDMCStartFailureIsReportedAsSuch(t *testing.T) {
	bin := fakeNDMC(t, "[C] Dec 15 00:23:22 ndm: ndmc: system failed [0xcffd0063].\\nndmc: initialization failure.\\n", 1)
	line := "ip route 203.0.113.67 255.255.255.255 Wireguard0 auto"
	out, err := runExactKeeneticNDMCBinary(context.Background(), bin, []string{"-c", line})
	var start *exactKeeneticNDMCStartError
	if out != "" || !errors.As(err, &start) || start.code != "0xcffd0063" || !errors.Is(err, errExactKeeneticApply) {
		t.Fatalf("run = %q, %v; want a start failure with code 0xcffd0063", out, err)
	}
	detail := exactKeeneticDetail(line, out, err)
	msg := detail.Error()
	if !errors.Is(detail, errExactKeeneticApply) ||
		!strings.Contains(msg, "ndmc could not start (system failed [0xcffd0063])") ||
		!strings.Contains(msg, `NDM did not receive "ip route 203.0.113.67"`) ||
		strings.Contains(msg, "timed out") || strings.Contains(msg, "Dec 15") {
		t.Errorf("detail = %q", msg)
	}
}

// A plain non-zero exit and a timeout are each named for what they are.
func TestNDMCExitAndTimeoutAreToldApart(t *testing.T) {
	bin := fakeNDMC(t, "something else\\n", 2)
	_, err := runExactKeeneticNDMCBinary(context.Background(), bin, []string{"-c", "show version"})
	if !errors.Is(err, errExactKeeneticNDMCExit) {
		t.Fatalf("run = %v, want errExactKeeneticNDMCExit", err)
	}
	if msg := exactKeeneticDetail("ip route 1.2.3.4", "", err).Error(); !strings.Contains(msg, `ndmc exited with an error on "ip route 1.2.3.4"`) {
		t.Errorf("exit detail = %q", msg)
	}
	if msg := exactKeeneticDetail("ip route 1.2.3.4", "", errExactKeeneticNDMCTimeout).Error(); !strings.Contains(msg, `ndmc did not answer within 20s on "ip route 1.2.3.4"`) {
		t.Errorf("timeout detail = %q", msg)
	}
	if msg := exactKeeneticDetail("ip route 1.2.3.4", "", errExactKeeneticApply).Error(); !strings.Contains(msg, "ndmc failed or timed out") {
		t.Errorf("generic detail = %q", msg)
	}
}

// Through the batch runner the operator gets the same sentence, for the first line that failed.
func TestNDMCRunnerBatchReportsStartFailure(t *testing.T) {
	runner := &exactKeeneticNDMCRunner{run: func(context.Context, string, string, ...string) (string, error) {
		return "", &exactKeeneticNDMCStartError{code: "0xcffd0063"}
	}}
	_, err := runner.ParseBatch(context.Background(), []string{"ip route 203.0.113.67 255.255.255.255 Wireguard0 auto"})
	if err == nil || !errors.Is(err, errExactKeeneticApply) || !strings.Contains(err.Error(), "system failed [0xcffd0063]") {
		t.Errorf("ParseBatch = %v", err)
	}
}
