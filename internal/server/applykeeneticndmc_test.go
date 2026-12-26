package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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

// fakeRCI stands in for the router's local RCI with answer, recording each command it was sent.
func fakeRCI(t *testing.T, answer string) *[]string {
	t.Helper()
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		asked = append(asked, body["parse"])
		io.WriteString(w, answer)
	}))
	t.Cleanup(srv.Close)
	old := keeneticLocalRCIURL
	keeneticLocalRCIURL = srv.URL + "/rci/parse"
	t.Cleanup(func() { keeneticLocalRCIURL = old })
	return &asked
}

const ndmcStartFailure0063 = "[C] Dec 15 00:23:22 ndm: ndmc: system failed [0xcffd0063].\\nndmc: initialization failure.\\n"

// Public issue #1: an ndmc that cannot start never reached NDM, so the same command goes through the
// router's local RCI, and NDM's answer comes back in ndmc's layout.
func TestNDMCStartFailureGoesThroughRCI(t *testing.T) {
	bin := fakeNDMC(t, ndmcStartFailure0063, 1)
	asked := fakeRCI(t, `{"prompt":"(config)","status":[{"status":"message","code":"72","ident":"Network::RoutingTable","message":"added static route."}]}`)
	line := "ip route 203.0.113.67 255.255.255.255 Wireguard0 auto"
	out, err := runExactKeeneticNDMCBinary(context.Background(), bin, []string{"-c", line})
	if err != nil || !strings.Contains(out, "added static route.") || exactKeeneticSemanticFailure(out) {
		t.Fatalf("run = %q, %v; want NDM's answer through RCI", out, err)
	}
	if len(*asked) != 1 || (*asked)[0] != line {
		t.Errorf("RCI was sent %q, want exactly %q", *asked, line)
	}

	// NDM's refusal through RCI is still a refusal to the batch runner.
	asked = fakeRCI(t, `{"status":[{"status":"error","code":"7405600","ident":"Command::Base","message":"no such command: rout."}]}`)
	runner := &exactKeeneticNDMCRunner{run: func(ctx context.Context, _ string, _ string, args ...string) (string, error) {
		return runExactKeeneticNDMCBinary(ctx, bin, args)
	}}
	_, err = runner.ParseBatch(context.Background(), []string{"rout 203.0.113.67"})
	if err == nil || !strings.Contains(err.Error(), `NDM refused on "rout 203.0.113.67"`) {
		t.Errorf("ParseBatch = %v, want NDM's refusal", err)
	}
	if len(*asked) != 1 || (*asked)[0] != "rout 203.0.113.67" {
		t.Errorf("RCI was sent %q", *asked)
	}
}

// When the RCI does not answer either, the Apply stops and says both, with the firmware's code and
// the command it did not deliver, never "failed or timed out"; ndmc's text itself stays out.
func TestNDMCStartFailureWithoutRCIIsReportedAsSuch(t *testing.T) {
	bin := fakeNDMC(t, ndmcStartFailure0063, 1)
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close() // nothing listens there any more
	old := keeneticLocalRCIURL
	keeneticLocalRCIURL = srv.URL + "/rci/parse"
	defer func() { keeneticLocalRCIURL = old }()
	line := "ip route 203.0.113.67 255.255.255.255 Wireguard0 auto"
	out, err := runExactKeeneticNDMCBinary(context.Background(), bin, []string{"-c", line})
	var start *exactKeeneticNDMCStartError
	if out != "" || !errors.As(err, &start) || start.code != "0xcffd0063" || !errors.Is(err, errExactKeeneticApply) {
		t.Fatalf("run = %q, %v; want a start failure with code 0xcffd0063", out, err)
	}
	detail := exactKeeneticDetail(line, out, err)
	msg := detail.Error()
	if !errors.Is(detail, errExactKeeneticApply) ||
		!strings.Contains(msg, "ndmc could not start (system failed [0xcffd0063]) and the router's local RCI (127.0.0.1:79) did not answer either") ||
		!strings.Contains(msg, `NDM did not receive "ip route 203.0.113.67"`) ||
		strings.Contains(msg, "timed out") || strings.Contains(msg, "Dec 15") || strings.Contains(msg, "outside WayHop") {
		t.Errorf("detail = %q", msg)
	}
}

// An RCI that took the request and gave no usable answer is not an RCI that "did not answer": the
// command went out, so the message says NDM may have run it, never that NDM did not receive it.
func TestNDMCStartFailureWithAnRCIThatAnswersBadlyMayHaveRun(t *testing.T) {
	bin := fakeNDMC(t, ndmcStartFailure0063, 1)
	line := "system configuration save"
	for name, handler := range map[string]http.HandlerFunc{
		"HTTP 500":  func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "busy", http.StatusInternalServerError) },
		"not NDM's": func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "<html>") },
		"cut short": func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `{"status":[`) },
	} {
		srv := httptest.NewServer(handler)
		old := keeneticLocalRCIURL
		keeneticLocalRCIURL = srv.URL + "/rci/parse"
		out, err := runExactKeeneticNDMCBinary(context.Background(), bin, []string{"-c", line})
		keeneticLocalRCIURL = old
		srv.Close()
		var start *exactKeeneticNDMCStartError
		if out != "" || !errors.As(err, &start) || !start.sent || start.code != "0xcffd0063" {
			t.Errorf("%s: run = %q, %v; want a start failure whose command was sent", name, out, err)
			continue
		}
		msg := exactKeeneticDetail(line, out, err).Error()
		if !strings.Contains(msg, "NDM may have run it") || strings.Contains(msg, "did not receive") ||
			!strings.Contains(msg, `"system configuration save"`) {
			t.Errorf("%s: detail = %q", name, msg)
		}
	}
}

// KeeneticOS 5.1.9 and later refuse the local RCI without an access token: NDM did not get the command, the
// message says why, and the router is not asked again for a while. A tunnel key still goes in, by ndmc.
func TestNDMCAndAnRCIThatWantsAToken(t *testing.T) {
	line := "ip route 203.0.113.67 255.255.255.255 Wireguard0 auto"
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		var asked atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			asked.Add(1)
			w.WriteHeader(status)
		}))
		old := keeneticLocalRCIURL
		keeneticLocalRCIURL = srv.URL + "/rci/parse"
		dead, alive := fakeNDMC(t, ndmcStartFailure0063, 1), fakeNDMC(t, "", 0)
		for range 2 {
			out, err := runExactKeeneticNDMCBinary(context.Background(), dead, []string{"-c", line})
			msg := exactKeeneticDetail(line, out, err).Error()
			if out != "" || !strings.Contains(msg, "takes no commands without an access token, so NDM did not receive") || strings.Contains(msg, "may have run") {
				t.Errorf("HTTP %d: %q, %q", status, out, msg)
			}
		}
		if _, err := runExactKeeneticNDMCBinary(context.Background(), alive, []string{"-c", "interface Wireguard0 wireguard private-key x"}); err != nil {
			t.Errorf("HTTP %d: the key line: %v", status, err)
		}
		if n := asked.Load(); n != 1 {
			t.Errorf("HTTP %d: the RCI was asked %d times", status, n)
		}
		keeneticLocalRCIURL = old
		srv.Close()
	}
}

// A failed ndmc exit (not a failure to start) is never re-sent through RCI: NDM may have run it.
func TestNDMCExitIsNotResentThroughRCI(t *testing.T) {
	bin := fakeNDMC(t, "something else\\n", 2)
	asked := fakeRCI(t, `{"status":[{"status":"message","message":"ok"}]}`)
	if _, err := runExactKeeneticNDMCBinary(context.Background(), bin, []string{"-c", "ip route 1.2.3.4"}); !errors.Is(err, errExactKeeneticNDMCExit) {
		t.Fatalf("err = %v", err)
	}
	if len(*asked) != 0 {
		t.Errorf("an ndmc that exited with an error had its command re-sent: %q", *asked)
	}
}

// Reads fall back to RCI on any ndmc failure (a read is safe to repeat), running-config as its lines.
func TestNDMCReadFallsBackToRCI(t *testing.T) {
	fakeRCI(t, `{"message":["! $$$ Model: Keenetic","interface Wireguard0","    description VPN","!"]}`)
	out, err := runNDMCRead(context.Background(), time.Second, 1<<20, time.Second, "/nonexistent/ndmc-for-test", "-c", "show running-config")
	if err == nil {
		t.Fatalf("a missing binary that is not exactKeeneticNDMCPath read through RCI: %q", out)
	}
	if !keeneticNDMCPathIsTheRealOne() {
		t.Skip("exactKeeneticNDMCPath exists on this host")
	}
	out, err = runNDMCRead(context.Background(), time.Second, 1<<20, time.Second, exactKeeneticNDMCPath, "-c", "show running-config")
	if err != nil || out != "! $$$ Model: Keenetic\ninterface Wireguard0\n    description VPN\n!\n" {
		t.Errorf("read = %q, %v", out, err)
	}
	if _, err := runNDMCRead(context.Background(), time.Second, 1<<20, time.Second, exactKeeneticNDMCPath, "-c", "ip route 1.2.3.4"); err == nil {
		t.Error("a configuration command was sent through the read fallback")
	}
}

// keeneticNDMCPathIsTheRealOne is true where /bin/ndmc does not exist, so running it fails the way a
// router's broken ndmc does and the fallback is what the test sees.
func keeneticNDMCPathIsTheRealOne() bool {
	_, err := os.Stat(exactKeeneticNDMCPath)
	return err != nil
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

// A key on a command line is readable in /proc by every process of the router, so a line that sets one
// goes through the RCI first; ndmc carries it only where the RCI does not answer.
func TestNDMCKeysStayOffTheCommandLine(t *testing.T) {
	const key = "interface Wireguard3 wireguard private-key dummy-private"
	const psk = "interface Wireguard3 wireguard peer dummy-peer preshared-key dummy-psk"
	bin := fakeNDMC(t, "", 0)
	ran := bin + ".ran"
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho \"$2\" >> '"+ran+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	asked := fakeRCI(t, `{"prompt":"(config)","status":[{"status":"message","message":"done."}]}`)
	for _, line := range []string{key, psk, "interface Wireguard3 up"} {
		if out, err := runExactKeeneticNDMCBinary(context.Background(), bin, []string{"-c", line}); err != nil || exactKeeneticSemanticFailure(out) {
			t.Fatalf("%q = %q, %v", line, out, err)
		}
	}
	if strings.Join(*asked, "|") != key+"|"+psk {
		t.Errorf("RCI was sent %q", *asked)
	}
	if b, _ := os.ReadFile(ran); string(b) != "interface Wireguard3 up\n" {
		t.Errorf("ndmc was started with %q", b)
	}

	// NDM's refusal is an answer: it is reported, not sent a second time.
	_ = os.Remove(ran)
	fakeRCI(t, `{"status":[{"status":"error","code":"7405600","ident":"Command::Base","message":"argument parse error."}]}`)
	if out, err := runExactKeeneticNDMCBinary(context.Background(), bin, []string{"-c", key}); err != nil || !exactKeeneticSemanticFailure(out) {
		t.Errorf("a refused key = %q, %v; want NDM's refusal", out, err)
	}
	if _, err := os.Stat(ran); err == nil {
		t.Error("a refused key was sent again through ndmc")
	}

	// No RCI: ndmc, as before.
	keeneticLocalRCIURL = "http://127.0.0.1:1/rci/parse"
	if _, err := runExactKeeneticNDMCBinary(context.Background(), bin, []string{"-c", key}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(ran); string(b) != key+"\n" {
		t.Errorf("without an RCI ndmc was started with %q", b)
	}
}

// ndmc may answer 0 for everything: that it could not start, and that NDM refused a read. Taken for a
// success, a command nobody ran was reported as done, and a refusal was read as a running configuration
// with nothing of WayHop's in it, so switching routing off had "nothing left to remove".
func TestNDMCExitZeroIsNotAnAnswer(t *testing.T) {
	asked := fakeRCI(t, `{"status":[{"status":"message","code":"72","ident":"Core::Configurator","message":"done."}]}`)
	line := "ip route 203.0.113.67 255.255.255.255 Wireguard0 auto"
	if out, err := runExactKeeneticNDMCBinary(context.Background(), fakeNDMC(t, ndmcStartFailure0063, 0), []string{"-c", line}); err != nil || !strings.Contains(out, "done.") {
		t.Errorf("a start failure with exit 0: %q, %v; want NDM's answer through RCI", out, err)
	}
	if len(*asked) != 1 || (*asked)[0] != line {
		t.Errorf("RCI was sent %q, want exactly %q", *asked, line)
	}

	refusal := "Command::Base error[7405602]: access denied."
	answer := func(text string) func(context.Context, time.Duration, int, time.Duration, string, ...string) (string, error) {
		return func(context.Context, time.Duration, int, time.Duration, string, ...string) (string, error) {
			return text, nil
		}
	}
	if out, err := readKeeneticRunningConfigWith(context.Background(), answer(refusal)); err == nil {
		t.Errorf("a refusal was read as the running configuration: %q", out)
	}
	if _, err := readKeeneticRunningConfigWith(context.Background(), answer("interface ISP\n    description \"error: none\"\n!\n")); err != nil {
		t.Errorf("a configuration that says error: %v", err)
	}
	for text, want := range map[string]bool{"": true, refusal: true, "interface ISP\n!\n": false} {
		if got := ndmcAnsweredNothing(text); got != want {
			t.Errorf("ndmcAnsweredNothing(%q) = %v", text, got)
		}
	}
}
