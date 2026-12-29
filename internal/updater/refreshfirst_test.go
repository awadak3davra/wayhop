package updater

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"wayhop/internal/pm"
)

func catalogEngine(t *testing.T, id string) Engine {
	t.Helper()
	for _, e := range Engines {
		if e.ID == id {
			e.BinName += "-not-on-this-host"
			return e
		}
	}
	t.Fatalf("no engine %q", id)
	return Engine{}
}

// OpenWrt keeps its package lists in RAM. After a boot opkg knows of no package at all, and Components
// said that sing-box cannot be installed here.
func TestPlanPM_Install_OffersToRefreshEmptyLists(t *testing.T) {
	ctx := context.Background()
	u, _, r, _ := newBox(t, pm.Opkg, map[string]string{
		"opkg list sing-box": "", "opkg whatprovides sing-box": "What provides sing-box\n",
		"opkg list xray": "", "opkg whatprovides xray": "What provides xray\n",
		"opkg update": "Updated list of available packages in /var/opkg-lists/base\n",
	})
	sb := catalogEngine(t, "sing-box")
	p := u.PlanPM(ctx, sb, PlanInstall, "")
	if !p.RefreshFirst || p.Runnable() || p.Blocked == "" {
		t.Fatalf("no lists: refresh_first=%v blocked=%q", p.RefreshFirst, p.Blocked)
	}
	if r.ran("update") {
		t.Fatal("a plan refreshed the lists by itself")
	}
	// No feed carries this one: refreshing would not help.
	if p := u.PlanPM(ctx, catalogEngine(t, "xray"), PlanInstall, ""); p.RefreshFirst || p.Blocked == "" {
		t.Fatalf("xray: refresh_first=%v blocked=%q", p.RefreshFirst, p.Blocked)
	}
	// Refreshed, and still not there: now it is the feed's own answer.
	if _, err := u.RefreshPM(ctx); err != nil {
		t.Fatal(err)
	}
	if p := u.PlanPM(ctx, sb, PlanInstall, ""); p.RefreshFirst || !strings.Contains(p.Blocked, "no package called") {
		t.Fatalf("after a refresh: refresh_first=%v blocked=%q", p.RefreshFirst, p.Blocked)
	}
	// Old news: the router may have rebooted since.
	old := time.Now().Add(-2 * time.Hour)
	u.pmListsAt.Store(&old)
	if p := u.PlanPM(ctx, sb, PlanInstall, ""); !p.RefreshFirst {
		t.Fatal("two hours after a refresh it is not offered again")
	}
}

func TestRefreshPM_AFailedOneIsNoNews(t *testing.T) {
	u, _, r, _ := newBox(t, pm.Opkg, nil)
	r.errs["opkg update"] = errors.New("exit status 1")
	if _, err := u.RefreshPM(context.Background()); err == nil || u.ListsFresh() {
		t.Fatalf("err=%v fresh=%v", err, u.ListsFresh())
	}
}

// apk says itself that it has no lists, even right after a refresh that did not get them all.
func TestPlanPM_Install_ApkWithoutLists(t *testing.T) {
	ctx := context.Background()
	const none = "WARNING: opening from cache https://feed.example/packages.adb: No such file or directory\n"
	u, _, r, _ := newBox(t, pm.Apk, map[string]string{
		"apk list --available sing-box": none, "apk list --available xray": none,
	})
	u.ListsRefreshed()
	if p := u.PlanPM(ctx, catalogEngine(t, "sing-box"), PlanInstall, ""); !p.RefreshFirst || p.Blocked == "" {
		t.Fatalf("no indexes: refresh_first=%v blocked=%q", p.RefreshFirst, p.Blocked)
	}
	if p := u.PlanPM(ctx, catalogEngine(t, "xray"), PlanInstall, ""); p.RefreshFirst {
		t.Fatal("xray is in no feed")
	}
	// Any other failure to answer is not the lists' fault.
	r.errs["apk list --available sing-box"] = errors.New("exit status 99")
	if p := u.PlanPM(ctx, catalogEngine(t, "sing-box"), PlanInstall, ""); p.RefreshFirst || p.Blocked == "" {
		t.Fatalf("apk failed: refresh_first=%v blocked=%q", p.RefreshFirst, p.Blocked)
	}
}
