package salvage

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseSaysWhereTheMistakeIs(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		err        error
		why        string
		line       int
	}{
		{"fine", "{\"n\": 1}", nil, "", 0},
		{"saved by a Windows editor", "\xef\xbb\xbf{\r\n\"n\": 1\r\n}", nil, "", 0},
		{"no file", "", os.ErrNotExist, Missing, 0},
		{"empty", " \n", nil, Empty, 0},
		{"a comma too many", "{\n  \"n\": 1,\n}\n", nil, Damaged, 3},
		{"cut short", "{\n  \"n\": 1", nil, Damaged, 2},
		{"a word for a number", "{\n  \"n\":\n  \"one\"\n}", nil, Damaged, 3},
		{"zeros", string(make([]byte, 40)), nil, Damaged, 0},
		{"half zeros", "{\n\"n\"" + string(make([]byte, 40)), nil, Damaged, 0},
	} {
		var v struct {
			N int `json:"n"`
		}
		d := Parse([]byte(tc.text), tc.err, &v)
		if tc.why == "" {
			if d != nil || v.N != 1 {
				t.Errorf("%s: %+v, n = %d", tc.name, d, v.N)
			}
			continue
		}
		if d == nil || d.Why != tc.why || d.Line != tc.line || d.String() == "" {
			t.Errorf("%s: %+v, want %s in line %d", tc.name, d, tc.why, tc.line)
		}
	}
}

func TestEventsStayUntilForgotten(t *testing.T) {
	dir := t.TempDir()
	cfg, prof := filepath.Join(dir, "config.json"), filepath.Join(dir, "profile.json")
	if len(Events(dir)) != 0 || Forget(dir) != nil {
		t.Fatal("events out of nothing")
	}
	Note(cfg, &Damage{Why: Damaged, Line: 4}, cfg+".damaged", 100)
	Note(prof, &Damage{Why: Empty}, "", 200)
	Note(cfg, &Damage{Why: Missing}, "", 300)
	got := Events(dir)
	if len(got) != 2 || got[0].File != "config.json" || got[0].Why != Missing || got[0].From != 300 || got[0].Aside != "" || got[1].File != "profile.json" {
		t.Fatalf("%+v", got)
	}
	if st, err := os.Stat(filepath.Join(dir, FileName)); err != nil || os.PathSeparator == '/' && st.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", st, err)
	}
	if err := Forget(dir); err != nil || len(Events(dir)) != 0 {
		t.Fatalf("%v, %+v", err, Events(dir))
	}
}

func TestSetAsideKeepsOneCopyForItsOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	for _, text := range []string{"first", "second"} {
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		aside, err := SetAside(path)
		if err != nil || aside != path+".damaged" {
			t.Fatalf("%q, %v", aside, err)
		}
		data, _ := os.ReadFile(aside)
		st, err := os.Stat(aside)
		if err != nil || string(data) != text || os.PathSeparator == '/' && st.Mode().Perm() != 0o600 {
			t.Fatalf("%q %v %v", data, st, err)
		}
	}
	if _, err := SetAside(path); err == nil {
		t.Fatal("nothing to move, and no word of it")
	}
}
