package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wayhop/internal/salvage"
)

// savedConfig writes a config with a password and a setting of its own, as the panel does.
func savedConfig(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	c.Auth = Auth{Username: "admin", PasswordHash: "a-hash"}
	c.Listen = ":8099"
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestALostConfigComesBackWithItsPassword(t *testing.T) {
	for name, hurt := range map[string]func(path string) error{
		"empty":   func(p string) error { return os.WriteFile(p, nil, 0o600) },
		"missing": os.Remove,
		"zeros":   func(p string) error { return os.WriteFile(p, make([]byte, 300), 0o600) },
		"a comma too many": func(p string) error {
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			return os.WriteFile(p, []byte(strings.TrimRight(string(data), "}\n")+",\n}\n"), 0o644)
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := savedConfig(t)
			if err := hurt(path); err != nil {
				t.Fatal(err)
			}
			for start := 1; start <= 2; start++ {
				c, err := Load(path)
				if err != nil || c.Auth.PasswordHash != "a-hash" || c.Listen != ":8099" || c.Path() != path {
					t.Fatalf("start %d: %+v, %v", start, c, err)
				}
			}
			ev := salvage.Events(filepath.Dir(path))
			if len(ev) != 1 || ev[0].File != "config.json" || ev[0].From == 0 {
				t.Fatalf("the panel is told %+v", ev)
			}
			whole := name == "empty" || name == "missing"
			if _, err := os.Stat(path + ".damaged"); (err != nil) != whole || (ev[0].Aside == "") != whole {
				t.Fatalf("set aside: %v, %+v", err, ev[0])
			}
			if name == "a comma too many" && ev[0].Line < 5 {
				t.Fatalf("line %d", ev[0].Line)
			}
		})
	}
}

func TestADamagedConfigWithoutACopyIsNotReplaced(t *testing.T) {
	path := savedConfig(t)
	if err := os.Remove(path + ".good"); err != nil {
		t.Fatal(err)
	}
	bad := "{\n  \"listen\": \":8099\",\n}\n"
	if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Fatalf("err = %v", err)
	}
	if data, _ := os.ReadFile(path); string(data) != bad {
		t.Fatalf("the file is %q now", data)
	}
	if err := os.WriteFile(path+".good", []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("a damaged copy was taken")
	}
}

// What a person wrote into the file, or an older version, is what comes back later, not the last save.
func TestTheCopyFollowsTheFile(t *testing.T) {
	path := savedConfig(t)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(data), ":8099", ":8100", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil || c.Listen != ":8100" {
		t.Fatalf("%+v, %v", c, err)
	}
	if st, err := os.Stat(path + ".good"); err != nil || os.PathSeparator == '/' && st.Mode().Perm() != 0o600 {
		t.Fatalf("the copy: %v, %v", st, err)
	}
}

// JSON as it should be, and an address nothing can listen on.
func TestAMistypedAddressDoesNotKeepWayHopDown(t *testing.T) {
	for _, tc := range []struct{ was, typed string }{{`":8099"`, `"8099"`}, {`"127.0.0.1:9090"`, `"127.0.0.1;9090"`}} {
		path := savedConfig(t)
		data, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(data), tc.was) {
			t.Fatalf("%v\n%s", err, data)
		}
		typed := []byte(strings.Replace(string(data), tc.was, tc.typed, 1))
		if err := os.WriteFile(path, typed, 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(path)
		if err != nil || c.Listen != ":8099" || c.Clash.Controller != "127.0.0.1:9090" {
			t.Fatalf("%+v, %v", c, err)
		}
		if ev := salvage.Events(filepath.Dir(path)); len(ev) != 1 || ev[0].Line < 2 || ev[0].Aside == "" {
			t.Fatalf("the panel is told %+v", ev)
		}
		// No copy that could start either: the file is used as it always was.
		_ = os.Remove(path + ".good")
		_ = os.Remove(path + ".damaged")
		if err := os.WriteFile(path, typed, 0o600); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if c, err := Load(path); err != nil || c.Listen == ":8099" && c.Clash.Controller == "127.0.0.1:9090" {
				t.Fatalf("%+v, %v", c, err)
			}
		}
		if _, err := os.Stat(path + ".damaged"); err == nil {
			t.Fatal("a file was set aside for a copy no better than it")
		}
	}
}

// A copy that cannot follow must not bring an old password back.
func TestACopyThatCannotFollowIsRemoved(t *testing.T) {
	path := savedConfig(t)
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	good := path + ".good"
	if err := os.Remove(good); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(good, 0o700); err != nil { // nothing can be renamed over a directory
		t.Fatal(err)
	}
	c.Listen = ":8101"
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(good); !os.IsNotExist(err) {
		t.Fatalf("it stays: %v", err)
	}
}
