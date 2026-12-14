package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// U-C1: the -demo and -listen flags were copied into the config, and any later save wrote them to
// config.json: a start without the flags then ran in demo mode on loopback. A reset to defaults, the
// other way round, turned demo off for a process still running with -demo.
func TestSaveKeepsTheFileValuesOfStartFlags(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	disk := Default()
	disk.Listen, disk.Demo = ":8088", false
	data, _ := json.Marshal(disk)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	readDisk := func() (string, bool) {
		t.Helper()
		var got struct {
			Listen string `json:"listen"`
			Demo   bool   `json:"demo"`
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		return got.Listen, got.Demo
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	c.OverrideListen("127.0.0.1:18103")
	c.OverrideDemo()

	// A save that carries the running values back (the Settings page PUTs them whole).
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	if l, d := readDisk(); l != ":8088" || d {
		t.Errorf("disk after a save = listen %q demo %v, want \":8088\" false", l, d)
	}
	if c.Listen != "127.0.0.1:18103" || !c.Demo {
		t.Errorf("running values changed: %q %v", c.Listen, c.Demo)
	}
	// The Settings save rewrites the port to the UI port and keeps the flag's host.
	c.Listen = "127.0.0.1:9090"
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	if l, _ := readDisk(); l != ":9090" {
		t.Errorf("disk listen after a port change = %q, want \":9090\"", l)
	}
	// Another host is the operator's own edit and is written.
	c.Listen = "10.0.0.1:8088"
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	if l, _ := readDisk(); l != "10.0.0.1:8088" {
		t.Errorf("disk listen after a host edit = %q", l)
	}
	// A reset turns demo off on disk, and the process still runs as a demo.
	c.Demo = false
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	if _, d := readDisk(); d {
		t.Error("disk demo after a reset = true")
	}
	if !c.Demo {
		t.Error("a save turned demo off for a process started with -demo")
	}
}
