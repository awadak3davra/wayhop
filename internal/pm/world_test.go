package pm

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpgradeStepsOfAKeptPackage(t *testing.T) {
	old := apkWorld
	apkWorld = filepath.Join(t.TempDir(), "world")
	defer func() { apkWorld = old }()
	m := detect(func(name string) (string, error) {
		if name == "apk" {
			return "/usr/bin/apk", nil
		}
		return "", os.ErrNotExist
	})
	const up = "apk upgrade --force-missing-repositories sing-box"
	for world, want := range map[string]string{
		"":                           up, // no such file
		"libc\nsing-box\n":           up,
		"sing-box>=1.12\n":           up,
		"sing-box-tiny=1.0-r1\n":     up,
		"libsing-box><Q1abc=\n":      up,
		"a\nsing-box><Q1abc=\nb\n":   "apk add sing-box && " + up,
		"sing-box=1.12.17-r1\n":      "apk add sing-box && " + up,
		"sing-box~1.12\nsing-box2\n": "apk add sing-box && " + up,
	} {
		if world == "" {
			_ = os.Remove(apkWorld)
		} else if err := os.WriteFile(apkWorld, []byte(world), 0o600); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, s := range m.UpgradeSteps("sing-box") {
			got = append(got, strings.Join(s, " "))
		}
		if g := strings.Join(got, " && "); g != want {
			t.Errorf("%q: %s, want %s", world, g, want)
		}
	}
	if s := m.UpgradeSteps("sing-box; reboot"); s != nil {
		t.Errorf("an unusable name: %v", s)
	}
	if s := (Manager{Kind: Opkg}).UpgradeSteps("sing-box"); len(s) != 1 || strings.Join(s[0], " ") != "opkg install sing-box" {
		t.Errorf("opkg: %v", s)
	}
}
