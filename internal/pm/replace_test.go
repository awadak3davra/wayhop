package pm

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// dnsBox is a router with one of two packages, which answers as opkg and apk do.
type dnsBox struct {
	dir, has string
	named    bool // apk: the first package is in the list of wanted ones
	fail     string
	did      []string
}

func (b *dnsBox) Run(_ context.Context, name string, args ...string) (string, error) {
	cmd := strings.ReplaceAll(name+" "+strings.Join(args, " "), b.dir, "DIR")
	for _, cache := range []string{" --cache-dir DIR --cache-packages --cache-predownload", " --cache DIR"} {
		cmd = strings.Replace(cmd, cache, "", 1)
	}
	switch cmd {
	case "opkg status old", "opkg status new", "apk list --installed old", "apk list --installed new":
		pkg := args[len(args)-1]
		if pkg != b.has {
			return "", nil
		}
		if name == "apk" {
			return pkg + "-1.0-r1 x86_64 {feeds} (GPL-2.0) [installed]\n", nil
		}
		return "Package: " + pkg + "\nVersion: 1.0-r1\nStatus: install user installed\n", nil
	}
	b.did = append(b.did, cmd)
	if b.fail != "" && strings.HasPrefix(cmd, b.fail) {
		return "Collected errors", errors.New("exit status 255")
	}
	switch cmd {
	case "opkg --force-depends remove old", "opkg --force-depends remove new":
		b.has = ""
	case "opkg install new", "apk add new":
		b.has = "new"
	case "opkg install DIR/old_1.0_all.ipk", "opkg --force-reinstall install DIR/old_1.0_all.ipk", "apk add --no-network --allow-untrusted DIR/old-1.0-r1.1a2b3c4d.apk":
		b.has = "old"
	case "apk del --no-network new":
		b.has = ""
	case "apk del new":
		if b.has = ""; b.named {
			b.has = "old"
		}
	case "apk add old":
		if b.has == "" { // satisfied by a package that provides it
			b.has = "old"
		}
	}
	return "", nil
}

func (b *dnsBox) RunIn(ctx context.Context, dir, name string, args ...string) (string, error) {
	out, err := b.Run(ctx, name, args...)
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, "old_1.0_all.ipk"), []byte("x"), 0o600)
	}
	return out, err
}

func replacement(t *testing.T, kind Kind, b *dnsBox) *Replacement {
	t.Helper()
	b.dir, b.has = t.TempDir(), "old"
	r, err := Manager{Kind: kind, Runner: b}.Replace(b.dir, "old", "new")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// Both packages are on disk before the first one is touched, and the swap is the manager's own way of it.
func TestReplaceDownloadsFirst(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		kind            Kind
		fetch, do, back []string
	}{
		{Opkg, []string{"opkg update", "opkg download old", "opkg --download-only install new"},
			[]string{"opkg --force-depends remove old", "opkg install new"},
			[]string{"opkg --force-depends remove new", "opkg install DIR/old_1.0_all.ipk"}},
		{Apk, []string{"apk update", "apk cache download --available old", "apk cache download --add-dependencies new"},
			[]string{"apk add new"}, []string{"apk del new"}},
	} {
		b := &dnsBox{named: true}
		r := replacement(t, c.kind, b)
		for i, step := range []struct {
			run  func(context.Context) error
			want []string
			has  string
		}{{r.Fetch, c.fetch, "old"}, {r.Do, c.do, "new"}, {r.Back, c.back, "old"}} {
			b.did = nil
			if err := step.run(ctx); err != nil || !reflect.DeepEqual(b.did, step.want) || b.has != step.has {
				t.Fatalf("%s step %d: %v, ran %q, has %q", c.kind, i, err, b.did, b.has)
			}
			if r.Untouched(ctx) != (step.has == "old") {
				t.Fatalf("%s step %d: untouched = %v with %q", c.kind, i, !(step.has == "old"), b.has)
			}
		}
		// Every download that fails ends it there, with the reason; a list that could not be read does not.
		for _, cmd := range c.fetch {
			b := &dnsBox{fail: cmd}
			err := replacement(t, c.kind, b).Fetch(ctx)
			if refresh := cmd == c.fetch[0]; (err == nil) != refresh || b.has != "old" {
				t.Fatalf("%s with %q failing: %v, has %q", c.kind, cmd, err, b.has)
			}
			if last := b.did[len(b.did)-1]; cmd != c.fetch[0] && last != cmd {
				t.Fatalf("%s went on after %q: %q", c.kind, cmd, last)
			}
		}
	}
}

func TestReplaceComesBack(t *testing.T) {
	ctx := context.Background()
	// opkg took the first one away and could not bring the second.
	b := &dnsBox{fail: "opkg install new"}
	r := replacement(t, Opkg, b)
	if err := r.Fetch(ctx); err != nil {
		t.Fatal(err)
	}
	if err := r.Do(ctx); err == nil || b.has != "" || r.Untouched(ctx) {
		t.Fatalf("%v, has %q", err, b.has)
	}
	b.did = nil
	if err := r.Back(ctx); err != nil || b.has != "old" || len(b.did) != 1 {
		t.Fatalf("%v, has %q, ran %q", err, b.has, b.did)
	}
	// What counts is what is installed, not what a command of the way back said.
	b = &dnsBox{fail: "opkg --force-depends remove new"}
	r = replacement(t, Opkg, b)
	if err := r.Fetch(ctx); err != nil {
		t.Fatal(err)
	}
	b.has = "new"
	if err := r.Back(ctx); err != nil || b.has != "old" {
		t.Fatalf("%v, has %q", err, b.has)
	}
	// opkg refuses the removal: nothing more is done.
	b = &dnsBox{fail: "opkg --force-depends remove old"}
	r = replacement(t, Opkg, b)
	if err := r.Do(ctx); err == nil || !r.Untouched(ctx) || len(b.did) != 1 {
		t.Fatalf("%v, ran %q", err, b.did)
	}
	// apk never had the first one in its list of wanted packages: it is added by name.
	b = &dnsBox{}
	r = replacement(t, Apk, b)
	b.has = "new"
	if err := r.Back(ctx); err != nil || b.has != "old" {
		t.Fatalf("%v, has %q", err, b.has)
	}
	// apk keeps the second one and calls the first satisfied: that is no way back.
	b = &dnsBox{fail: "apk del new"}
	r = replacement(t, Apk, b)
	b.has = "new"
	if err := r.Back(ctx); err == nil || !strings.Contains(err.Error(), "old is not back") {
		t.Fatalf("took the second package for the first: %v", err)
	}
	// Without the copy there is nothing to put back, and the package there stays.
	b = &dnsBox{}
	r = replacement(t, Opkg, b)
	b.has = "new"
	if err := r.Back(ctx); err == nil || b.has != "new" || len(b.did) != 0 {
		t.Fatalf("%v, has %q, ran %q", err, b.has, b.did)
	}
}

// After a swap that was cut off the first package comes back out of the file kept for it, whatever is left.
func TestPutBackAfterACutSwap(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		kind Kind
		file string
		has  string
		want []string
	}{
		{Opkg, "old_1.0_all.ipk", "", []string{"opkg --force-reinstall install DIR/old_1.0_all.ipk"}},
		{Opkg, "old_1.0_all.ipk", "old", []string{"opkg --force-reinstall install DIR/old_1.0_all.ipk"}},
		{Opkg, "old_1.0_all.ipk", "new", []string{"opkg --force-depends remove new", "opkg --force-reinstall install DIR/old_1.0_all.ipk"}},
		{Apk, "old-1.0-r1.1a2b3c4d.apk", "old", []string{"apk add --no-network --allow-untrusted DIR/old-1.0-r1.1a2b3c4d.apk", "apk add --no-network old"}},
		{Apk, "old-1.0-r1.1a2b3c4d.apk", "new", []string{"apk del --no-network new", "apk add --no-network --allow-untrusted DIR/old-1.0-r1.1a2b3c4d.apk", "apk add --no-network old"}},
	} {
		b := &dnsBox{}
		r := replacement(t, c.kind, b)
		if _, err := r.Keep(t.TempDir()); err == nil {
			t.Fatalf("%s: kept what was not downloaded", c.kind)
		}
		for _, name := range []string{c.file, strings.Replace(c.file, "old", "old-full", 1)} {
			if err := os.WriteFile(filepath.Join(b.dir, name), []byte(name), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		flash := t.TempDir()
		name, err := r.Keep(flash)
		if got, _ := os.ReadFile(filepath.Join(flash, name)); err != nil || name != c.file || string(got) != c.file {
			t.Fatalf("%s: kept %q (%q): %v", c.kind, name, got, err)
		}
		b.dir, b.has = flash, c.has
		m := Manager{Kind: c.kind, Runner: b}
		if err := m.PutBack(ctx, "old", "new", filepath.Join(flash, name)); err != nil || b.has != "old" || !reflect.DeepEqual(b.did, c.want) {
			t.Errorf("%s with %q: %v, has %q, ran %q", c.kind, c.has, err, b.has, b.did)
		}
		// By name the first one may be there already: only the command says whether its files are.
		b.fail, b.has = strings.TrimSpace(c.want[slices.IndexFunc(c.want, func(s string) bool { return strings.Contains(s, "DIR/") })]), "old"
		if err := m.PutBack(ctx, "old", "new", filepath.Join(flash, name)); err == nil {
			t.Errorf("%s: a refused installation passed for one that was made", c.kind)
		}
	}
	if err := (Manager{Kind: Opkg, Runner: &dnsBox{}}).PutBack(ctx, "old", "new", "old_1.0_all.ipk"); err == nil {
		t.Error("took a file of no folder")
	}
}

func TestReplaceRefuses(t *testing.T) {
	for _, c := range []struct {
		kind          Kind
		dir, from, to string
	}{
		{None, "/tmp/x", "old", "new"}, {Opkg, "x", "old", "new"}, {Opkg, "/tmp/x", "--force", "new"},
		{Apk, "/tmp/x", "old", "new; reboot"}, {Apk, "/tmp/x", "old", "old"},
	} {
		if r, err := (Manager{Kind: c.kind, Runner: &dnsBox{}}).Replace(c.dir, c.from, c.to); err == nil || r != nil {
			t.Errorf("%+v was taken", c)
		}
	}
	out, err := ExecRunner{}.RunIn(context.Background(), t.TempDir(), "pwd")
	if err != nil || !strings.Contains(out, "TestReplaceRefuses") {
		t.Fatalf("ran in %q, %v", out, err)
	}
}
