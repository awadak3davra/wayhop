package server

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wayhop/internal/platform"
	"wayhop/internal/pm"
	"wayhop/internal/updater"
)

// listsBox is an opkg router whose lists are not there, or old, until "opkg update".
type listsBox struct {
	path    string
	lists   bool
	updates int
	fail    error
}

func (b *listsBox) Run(_ context.Context, _ string, args ...string) (string, error) {
	switch args[0] {
	case "update":
		b.updates++
		if b.fail != nil {
			return "", b.fail
		}
		b.lists = true
		return "", nil
	case "search":
		return "sing-box - 1.12.17-r1\n", nil
	case "files":
		return "Package sing-box (1.12.17-r1) is installed on root and has the following files:\n" + b.path + "\n", nil
	case "status":
		return "Package: sing-box\nVersion: 1.12.17-r1\nStatus: install ok installed\n", nil
	case "list":
		if b.lists {
			return "sing-box - 1.12.17-r1\nsing-box - 1.12.25-r1\n", nil
		}
		return "sing-box - 1.12.17-r1\n", nil
	}
	return "", nil
}

func listsServer(t *testing.T, plat platform.Platform) (*compHarness, *listsBox) {
	t.Helper()
	h := newCompHarness(t)
	h.s.compAuto.check = nil
	h.s.platformOf = func() platform.Platform { return plat }
	t.Setenv("PATH", t.TempDir())
	bin := t.TempDir()
	box := &listsBox{path: filepath.Join(bin, "sing-box")}
	if err := os.WriteFile(box.path, []byte("#!/bin/sh\necho sing-box version 1.12.17\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	h.s.updater = updater.New(bin, "aarch64", nil)
	h.s.updater.WithPM(pm.Manager{Kind: pm.Opkg, Runner: box, HasLists: func() bool { return box.lists }})
	return h, box
}

// Nobody fetches the package lists of an OpenWrt router: they lie in RAM, and the daily check compared
// what is installed with nothing and called it up to date.
func TestTheDailyCheckFetchesThePackageLists(t *testing.T) {
	h, box := listsServer(t, platform.OpenWrt)
	st, err := h.s.compCheck(context.Background(), "sing-box")
	if err != nil || !st.Managed || !st.Available || st.Latest != "1.12.25-r1" || box.updates != 1 {
		t.Fatalf("check = %+v, %v, %d updates", st, err, box.updates)
	}
	// The next component of the same pass finds them new.
	if _, err := h.s.compCheck(context.Background(), "sing-box"); err != nil || box.updates != 1 {
		t.Fatalf("second check: %v, %d updates", err, box.updates)
	}
	if h.s.compAuto.file.ListsAt != 0 {
		t.Fatal("lists that lie in RAM were noted on flash")
	}
}

func TestAFailedFetchIsNotUpToDate(t *testing.T) {
	h, box := listsServer(t, platform.OpenWrt)
	box.fail = errors.New("no route")
	if st, err := h.s.compCheck(context.Background(), "sing-box"); !errors.Is(err, errListsRefresh) || st.Available {
		t.Fatalf("no lists: %+v, %v", st, err)
	}
	// An update the old lists already name is one all the same.
	box.lists = true
	if st, err := h.s.compCheck(context.Background(), "sing-box"); err != nil || !st.Available {
		t.Fatalf("old lists: %+v, %v", st, err)
	}
}

// Entware keeps its lists on flash: they are fetched once a week, over restarts too.
func TestListsOnFlashAreFetchedWeekly(t *testing.T) {
	h, box := listsServer(t, platform.Keenetic)
	check := func(want int) {
		t.Helper()
		h.s.updater.WithPM(pm.Manager{Kind: pm.Opkg, Runner: box})
		if _, err := h.s.freshenLists(context.Background()); err != nil || box.updates != want {
			t.Fatalf("%v, %d updates, want %d", err, box.updates, want)
		}
	}
	check(1)
	// A restart: only the file is left.
	bin := h.s.updater.BinDir
	restart := func() {
		h.s.updater = updater.New(bin, "aarch64", nil)
		h.s.compAuto.loaded, h.s.compAuto.file = false, compFile{}
	}
	restart()
	h.now = h.now.Add(6 * 24 * time.Hour)
	check(1)
	h.now = h.now.Add(25 * time.Hour)
	check(2)
	// A clock that stood ahead when it was written holds nothing back.
	restart()
	h.now = h.now.Add(-30 * 24 * time.Hour)
	check(3)
}

// WayHop installed as a package hears of its own update the same way, on the panel's check and the bot's.
func TestAPackagedWayHopHearsOfItsUpdate(t *testing.T) {
	h, box := listsServer(t, platform.OpenWrt)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	box.path, box.fail = exe, errors.New("no route")
	if info := (tgBackend{s: h.s}).UpdateCheck(context.Background()); info.Available || info.Err != errListsRefresh.Error() || info.Managed != "opkg" {
		t.Fatalf("bot without lists: %+v", info)
	}
	if st, err := h.s.compCheck(context.Background(), compSelfID); !errors.Is(err, errListsRefresh) || st.Available {
		t.Fatalf("without lists: %+v, %v", st, err)
	}
	box.fail, box.updates = nil, 0
	if st, err := h.s.compCheck(context.Background(), compSelfID); err != nil || !st.Managed || !st.Available || st.Latest != "1.12.25-r1" || box.updates != 1 {
		t.Fatalf("check = %+v, %v, %d updates", st, err, box.updates)
	}
	if info := (tgBackend{s: h.s}).UpdateCheck(context.Background()); !info.Available || info.Err != "" || box.updates != 1 {
		t.Fatalf("bot: %+v, %d updates", info, box.updates)
	}
}

// "Update now" asked GitHub for the newest release first, also for a WayHop that its package manager
// updates: where GitHub does not answer, the update the page had just offered failed.
func TestAPackagedWayHopUpdatesWithoutTheReleaseList(t *testing.T) {
	h, box := listsServer(t, platform.OpenWrt)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	box.path = exe
	h.s.updInit = func() string { return "" }

	code, out := h.s.selfInstall(context.Background(), "")
	if msg, _ := out["error"].(string); code != http.StatusConflict || !strings.Contains(msg, "no WayHop init script") || box.updates != 1 {
		t.Fatalf("%d %v, %d updates", code, out, box.updates)
	}
	h, box = listsServer(t, platform.OpenWrt)
	box.path, box.fail = exe, errors.New("no route")
	if code, out := h.s.selfInstall(context.Background(), ""); code != http.StatusBadGateway || out["error"] != errListsRefresh.Error() {
		t.Fatalf("without lists: %d %v", code, out)
	}
}
