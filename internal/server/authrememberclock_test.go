package server

import (
	"path/filepath"
	"testing"
	"time"
)

// The clock of a router without a battery is behind until the internet comes back: at the firmware's build
// date, say, months ago. What it dated then is not months old once the clock is set.
func TestRememberedBrowserOutlivesASetClock(t *testing.T) {
	path := filepath.Join(t.TempDir(), authRememberFile)
	c := &testClock{wall: time.Unix(1_800_000_000, 0)}
	m := newAuthManager(nil)
	open := func() *rememberStore {
		st := newRememberStore(func() string { return path }, c.now, m.randomToken)
		from := c.passed()
		st.steady = func() time.Duration { return c.passed() - from }
		return st
	}
	const months = 120 * 24 * time.Hour
	st := open()
	first := c.now().Unix()
	_, old, err := st.issue("cred", "old", "", false)
	if err != nil {
		t.Fatal(err)
	}
	for range 6 { // in use for half a year
		c.pass(25*24*time.Hour, 0)
		_, old, _, _ = st.resume(old, "cred", "", false)
	}

	// The power goes; the router is on for hours without the internet.
	c.pass(24*time.Hour, -months)
	st = open()
	made := c.now().Unix()
	_, fresh, err := st.issue("cred", "fresh", "", false)
	if err != nil {
		t.Fatal(err)
	}
	c.pass(3*time.Hour, 0)
	if n := len(st.browsers("cred")); n != 2 {
		t.Fatalf("%d browsers with the clock behind, want 2", n)
	}
	c.pass(time.Hour, months)
	list := st.browsers("cred")
	if len(list) != 2 {
		t.Fatalf("%d browsers once the clock was set, want 2", len(list))
	}
	for _, b := range list {
		if ago := c.now().Unix() - b.Used; ago < 0 || ago > 4*3600+1 || b.Expires-b.Used != int64(authRememberFor/time.Second) {
			t.Errorf("%s: used %d s ago, good for %d s", b.Label, ago, b.Expires-b.Used)
		}
		if want := map[string]int64{"old": first, "fresh": made + int64(months/time.Second)}[b.Label]; b.Created != want {
			t.Errorf("%s: created %d, want %d", b.Label, b.Created, want)
		}
	}
	// It is so on disk too, and nothing lives longer for it.
	st = open()
	for _, token := range []string{old, fresh} {
		if _, _, ok, _ := st.resume(token, "cred", "", false); !ok {
			t.Error("needs the password after a restart")
		}
	}
	c.pass(authRememberFor+time.Hour, 0)
	if n := len(st.browsers("cred")); n != 0 {
		t.Errorf("%d browsers never run out", n)
	}
}

// A clock put years ahead for a while does not sign out who used the panel since the start.
func TestRememberedBrowserOutlivesAClockAheadForAWhile(t *testing.T) {
	c := &testClock{wall: time.Unix(1_800_000_000, 0)}
	made := c.now().Unix()
	st := newRememberStore(func() string { return "" }, c.now, newAuthManager(nil).randomToken)
	st.steady = c.passed
	_, token, err := st.issue("cred", "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, set := range []time.Duration{5 * 365 * 24 * time.Hour, -5 * 365 * 24 * time.Hour} {
		c.pass(time.Minute, set)
		_, next, ok, _ := st.resume(token, "cred", "", false)
		if !ok {
			t.Fatalf("signed out by a clock set by %v", set)
		}
		token = next
	}
	if b := st.browsers("cred"); len(b) != 1 || b[0].Expires != c.now().Add(authRememberFor).Unix() || b[0].Created != made {
		t.Fatalf("dated wrong: %+v", b)
	}
}

// Remembered by a clock that is behind, and WayHop restarts before it is set: coming back is enough.
func TestRememberedBrowserUsedAgainBeforeTheClockIsSet(t *testing.T) {
	path := filepath.Join(t.TempDir(), authRememberFile)
	c, m := &testClock{wall: time.Unix(1_800_000_000, 0)}, newAuthManager(nil)
	st := newRememberStore(func() string { return path }, c.now, m.randomToken)
	_, token, err := st.issue("cred", "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	st = newRememberStore(func() string { return path }, c.now, m.randomToken)
	from := c.passed()
	st.steady = func() time.Duration { return c.passed() - from }
	c.pass(time.Minute, 0)
	_, token, _, _ = st.resume(token, "cred", "", false)
	c.pass(time.Minute, 120*24*time.Hour)
	if _, _, ok, _ := st.resume(token, "cred", "", false); !ok {
		t.Fatal("needs the password once the clock is set")
	}
}

// Dates given by the right clock of an earlier run are left alone: moved along, they would be months ahead,
// and the browser good for so much longer.
func TestAClockSetMovesNoEarlierDates(t *testing.T) {
	path := filepath.Join(t.TempDir(), authRememberFile)
	c, m := &testClock{wall: time.Unix(1_800_000_000, 0)}, newAuthManager(nil)
	if _, _, err := newRememberStore(func() string { return path }, c.now, m.randomToken).issue("cred", "", "", false); err != nil {
		t.Fatal(err)
	}
	used := c.now().Unix()
	c.pass(time.Minute, -120*24*time.Hour)
	st := newRememberStore(func() string { return path }, c.now, m.randomToken)
	from := c.passed()
	st.steady = func() time.Duration { return c.passed() - from }
	if n := len(st.browsers("cred")); n != 1 {
		t.Fatalf("%d browsers, want 1", n)
	}
	c.pass(time.Minute, 120*24*time.Hour)
	if b := st.browsers("cred"); len(b) != 1 || b[0].Used != used || b[0].Created != used {
		t.Fatalf("moved: %+v, want %d", b, used)
	}
}
