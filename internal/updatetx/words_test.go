package updatetx

import (
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Every reason verify.sh and the installers can write has its sentence, and page-updater.js lists each
// sentence, so the panel and the bot say all of them in the reader's language.
func TestEveryReasonHasItsWords(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	page, err := os.ReadFile("../../web/dist/page-updater.js")
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[string]bool{}
	collect := func(text string, res ...string) {
		for _, re := range res {
			for _, m := range regexp.MustCompile(re).FindAllStringSubmatch(text, -1) {
				if !strings.HasPrefix(m[1], "$") {
					reasons[m[1]] = true
				}
			}
		}
	}
	collect(string(script), `LAST="([^"]+)"`, `result (?:failed|rolled_back) "([^"]+)"`, `rollback "([^"]+)"`)
	for _, f := range []string{"../../packaging/install.sh", "../../packaging/openwrt/install.sh"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		collect(string(b), `tx_done (?:failed|rolled_back) "([^"]+)"`)
	}
	// What an update that ended before the swap leaves (internal/updater, server.selfUpdateUnheard).
	reasons["download wayhop-arm64: unexpected EOF"] = true
	reasons["lookup wayhop v0.5.8: no answer"] = true
	reasons["not confirmed as WayHop's own release: SHA256SUMS.txt of v0.5.8: its signature does not match"] = true
	if len(reasons) < 14 {
		t.Fatalf("read only %d reasons: %v", len(reasons), reasons)
	}
	for reason := range reasons {
		for _, result := range []string{"failed", "rolled_back"} {
			w := Result{Result: result, Reason: reason, To: "v0.5.8", By: "apk", At: now.Unix()}.Words(now)
			for _, p := range w {
				if !strings.Contains(string(page), `L("`+p.Tpl+`")`) {
					t.Errorf("%s %q: %q is not in page-updater.js", result, reason, p.Tpl)
				}
			}
			if len(w) < 2 {
				t.Errorf("%s %q says only %v", result, reason, w)
			}
		}
	}
}

func TestAResultInWords(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	for _, c := range []struct {
		r    Result
		want string
	}{
		{Result{Result: "rolled_back", Reason: "the new build does not stay running (it exits or crashes on start), within 90s; the previous build (wayhop 0.5.7 (abc)) runs again", To: "wayhop 0.5.8 (293a4894bb18, 2026-10-17)"},
			"The update to 0.5.8 was rolled back at 2027-01-15 07:59 (UTC). The new version does not start on this router. The previous version was put back."},
		{Result{Result: "failed", Reason: "the package manager exited 1: 'apk upgrade wayhop' (see /tmp/wayhop-update.log)", To: "0.5.8-r1", By: "apk"},
			"The update to 0.5.8-r1 failed at 2027-01-15 07:59 (UTC). " + saidPM},
		{Result{Result: "failed", Reason: "the package manager installed nothing new although the feed lists 0.5.8-r1: a pinned", To: "0.5.8-r1", By: "apk"},
			"The update to 0.5.8-r1 failed at 2027-01-15 07:59 (UTC). " + saidHeld + " Over SSH, “apk add wayhop” allows updates again."},
		{Result{Result: "failed", Reason: "the new build runs but does not answer on :8088, within 120s; opkg owns it", To: "0.5.8-1", By: "opkg"},
			"The update to 0.5.8-1 failed at 2027-01-15 07:59 (UTC). " + saidSilent + " " + saidNotPutBack},
		{Result{Result: "failed", Reason: "not confirmed as WayHop's own release: SHA256SUMS.txt has no line for x", To: "v0.5.8"},
			"The update to v0.5.8 failed at 2027-01-15 07:59 (UTC). " + saidUnsigned},
		{Result{Result: "failed", Reason: "a reason of tomorrow", To: "v0.5.8"},
			"The update to v0.5.8 failed at 2027-01-15 07:59 (UTC). a reason of tomorrow."},
		{Result{Result: "ok", Reason: "the new build answers", To: "v0.5.8"}, ""},
	} {
		c.r.At = now.Add(-time.Minute).Unix()
		if got := c.r.Note(now); strings.ReplaceAll(got, "(GMT)", "(UTC)") != c.want {
			t.Errorf("%s: %s\n got %s\nwant %s", c.r.Result, c.r.Reason, got, c.want)
		}
	}
}

// A private package source carries its password in the address, and the panel shows the log.
func TestTheLogTailHoldsNoPassword(t *testing.T) {
	got := strings.Join(logTail([]byte("one\nfetch https://me:hunter2@feed.example/x/APKINDEX.adb\nERROR: IO error\n"), 2), "|")
	if got != "fetch https://feed.example/x/APKINDEX.adb|ERROR: IO error" {
		t.Errorf("tail = %q", got)
	}
}
