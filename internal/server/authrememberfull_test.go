package server

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"wayhop/internal/atomicfile"
)

// A browser forgotten while the disk is full was still in the file: the next start let it back in.
func TestForgottenBrowserStaysForgottenOnAFullDisk(t *testing.T) {
	for _, how := range []string{"forgotten in Settings", "signed out there", "its token copied"} {
		t.Run(how, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "remembered-browsers.json")
			n := 0
			start := func() *rememberStore {
				return newRememberStore(func() string { return file }, time.Now, func() (string, error) {
					n++
					return "token-" + strconv.Itoa(n), nil
				})
			}
			st := start()
			phone, token, err := st.issue("cred", "phone", "192.0.2.1", false)
			if err != nil {
				t.Fatal(err)
			}
			_, tablet, err := st.issue("cred", "tablet", "192.0.2.2", false)
			if err != nil {
				t.Fatal(err)
			}
			st.write = func(string, []byte, os.FileMode) error { return errors.New("no space left on device") }
			switch how {
			case "forgotten in Settings":
				st.forget(func(b rememberedBrowser) bool { return b.ID == phone })
			case "signed out there":
				st.forgetToken(token, false)
			default:
				if _, _, ok, copied := st.resume(phone+".stolen", "cred", "192.0.2.9", false); ok || !copied {
					t.Fatalf("a token that is not its own: ok %v, copied %v", ok, copied)
				}
			}
			if _, _, ok, _ := st.resume(tablet, "cred", "192.0.2.2", false); !ok {
				t.Error("the other browser lost its sign-in at once")
			}
			if _, _, ok, _ := start().resume(token, "cred", "192.0.2.1", false); ok {
				t.Error("after a restart the forgotten browser is signed in without the password")
			}
		})
	}
}

// A disk that turned read-only keeps the file, so a lost phone comes back with the next start. The panel
// said "forgotten" and nothing else; now it is told, and the next look at the list tries the file again.
func TestForgottenBrowserOnAReadOnlyDiskIsReported(t *testing.T) {
	s, h, file, restart, _ := rememberTestServer(t)
	phone, mine := newTestBrowser(t, h, "http"), newTestBrowser(t, h, "http")
	phone.login(true)
	mine.login(true)
	unsaved := func() any {
		t.Helper()
		code, out := mine.do(http.MethodGet, "/api/auth/remembered", "")
		if code != http.StatusOK {
			t.Fatalf("the list = %d", code)
		}
		return out["unsaved"]
	}
	if got := unsaved(); got != false {
		t.Fatalf("unsaved = %v on a disk that works", got)
	}
	kept, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	// Neither written nor removed: a folder that is not empty stands in its place, for root too.
	st := s.auth.remember
	st.write = func(string, []byte, os.FileMode) error { return syscall.EROFS }
	if err := errors.Join(os.Remove(file), os.MkdirAll(filepath.Join(file, "x"), 0o700)); err != nil {
		t.Fatal(err)
	}
	id, _, _ := strings.Cut(phone.token(), ".")
	if code, _ := mine.do(http.MethodDelete, "/api/auth/remembered/"+id, ""); code != http.StatusOK {
		t.Fatalf("forget = %d", code)
	}
	if phone.open() {
		t.Fatal("the forgotten browser is let in at once")
	}
	if got := unsaved(); got != true {
		t.Fatalf("unsaved = %v while the file still names the forgotten browser", got)
	}
	// The disk is back, with the file as it was: looking at the list is enough.
	st.write = atomicfile.Write
	if err := errors.Join(os.RemoveAll(file), os.WriteFile(file, kept, 0o600)); err != nil {
		t.Fatal(err)
	}
	if got := unsaved(); got != false {
		t.Fatalf("unsaved = %v on the repaired disk", got)
	}
	restart()
	if phone.open() {
		t.Error("the forgotten browser is back after a restart")
	}
	if !mine.open() {
		t.Error("the other browser lost its sign-in")
	}
}
