package plugin

import "testing"

// RunningByBin names only the running connections of that binary: the install health check compares
// exactly these before and after.
func TestRunningByBin(t *testing.T) {
	m := &Manager{procs: map[string]*proc{
		"awg-a": {binName: "amneziawg-go", running: true},
		"awg-b": {binName: "amneziawg-go"},
		"hy2":   {binName: "hysteria", running: true},
	}}
	got := m.RunningByBin("amneziawg-go")
	if len(got) != 1 || !got["awg-a"] {
		t.Fatalf("got %v, want only awg-a", got)
	}
	if len(m.RunningByBin("")) != 0 {
		t.Fatal("an empty binary name matched")
	}
}
