package pm

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"wayhop/internal/atomicfile"
)

// Replacement swaps an installed package for one that does the same and more, and can put the first one
// back. It is for a package the router cannot do without meanwhile: dnsmasq, whose absence takes the home's
// DNS with it, the package manager's own included. So both packages are on disk and checked before the
// installed one is touched.
//
// What the managers do, measured with opkg of OpenWrt 24.10 and apk of 25.12:
//   - opkg refuses the second package while the first one holds its files, so the first is removed, past the
//     packages that need it: the second provides the same name;
//   - `opkg --force-reinstall --download-only install X` downloads nothing and removes X. The copy to put
//     back is taken with `opkg download`, which writes to the working directory;
//   - apk swaps the two in one transaction by itself (`apk add dnsmasq-full`), but removes the first before
//     it reads the second: a damaged download leaves neither. --cache-predownload checks it first;
//   - `apk cache download X` with X installed downloads nothing and succeeds: it takes --available. And
//     `apk add X` succeeds and changes nothing while another package provides X, so Back looks for itself.
type Replacement struct {
	m             Manager
	dir, from, to string
}

// Replace prepares the swap of from for to; dir is an empty directory for the downloads.
func (m Manager) Replace(dir, from, to string) (*Replacement, error) {
	if m.Kind != Opkg && m.Kind != Apk {
		return nil, errors.New("pm: no package manager detected")
	}
	if !filepath.IsAbs(dir) || !ValidPkgName(from) || !ValidPkgName(to) || from == to {
		return nil, fmt.Errorf("pm: refusing to replace %q with %q in %q", from, to, dir)
	}
	return &Replacement{m: m, dir: dir, from: from, to: to}, nil
}

// dirRunner is a Runner that can also run in a given directory; ExecRunner is one.
type dirRunner interface {
	RunIn(ctx context.Context, dir, name string, args ...string) (string, error)
}

// RunIn is Run with dir as the working directory.
func (ExecRunner) RunIn(ctx context.Context, dir, name string, args ...string) (string, error) {
	return runTool(ctx, dir, name, args...)
}

func (r *Replacement) run(ctx context.Context, args ...string) error {
	if r.m.Kind == Apk {
		args = append([]string{"--cache-dir", r.dir, "--cache-packages", "--cache-predownload"}, args...)
	} else {
		args = append([]string{"--cache", r.dir}, args...)
	}
	_, err := r.m.run(ctx, string(r.m.Kind), args...)
	return err
}

// Fetch refreshes the package lists and downloads what Do and Back need. After an error nothing on the
// router is another than before.
func (r *Replacement) Fetch(ctx context.Context) error {
	if r.m.Kind == Apk {
		// A list that could not be read is not the end: the one that has the package may have been.
		refresh := r.run(ctx, "update")
		for _, get := range [][]string{{"--available", r.from}, {"--add-dependencies", r.to}} {
			if err := r.run(ctx, append([]string{"cache", "download"}, get...)...); err != nil {
				return errors.Join(err, refresh)
			}
		}
		return nil
	}
	_, refresh := r.m.Refresh(ctx)
	runner, ok := r.m.Runner.(dirRunner)
	if !ok {
		runner = ExecRunner{}
	}
	if out, err := runner.RunIn(ctx, r.dir, "opkg", "download", r.from); err != nil {
		return errors.Join(fmt.Errorf("pm: opkg download %s: %w (output: %s)", r.from, err, strings.TrimSpace(out)), refresh)
	}
	if _, err := r.kept(); err != nil {
		return errors.Join(err, refresh)
	}
	if err := r.run(ctx, "--download-only", "install", r.to); err != nil {
		return errors.Join(err, refresh)
	}
	return nil
}

// kept is the downloaded file of the package to put back.
func (r *Replacement) kept() (string, error) {
	name := r.from + "_*.ipk"
	if r.m.Kind == Apk {
		name = r.from + "-[0-9]*.apk"
	}
	files, _ := filepath.Glob(filepath.Join(r.dir, name))
	if len(files) != 1 {
		return "", fmt.Errorf("pm: %d downloaded files of %s, want one", len(files), r.from)
	}
	return files[0], nil
}

// Keep copies the package to put back to dir, which outlives a reboot, and names the file there.
func (r *Replacement) Keep(dir string) (string, error) {
	file, err := r.kept()
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	name := filepath.Base(file)
	return name, atomicfile.Write(filepath.Join(dir, name), b, 0o600)
}

// PutBack installs from out of the file Keep made, after a swap of from for to that was cut off, whatever is
// left of the two. It needs no network. Measured with both managers killed on their way: the program is gone or
// half the new package is there, while opkg may still call the first one installed, and apk always does. So
// the first one is installed anew in any case.
func (m Manager) PutBack(ctx context.Context, from, to, file string) error {
	r, err := m.Replace(filepath.Dir(file), from, to)
	if err != nil {
		return err
	}
	remove, install := []string{"--force-depends", "remove", to}, []string{"--force-reinstall", "install", file}
	if m.Kind == Apk {
		// OpenWrt signs its index and not the packages, so apk trusts no package file by itself. It checked this
		// one against the index when it downloaded it, and only root can write where it lies.
		remove, install = []string{"del", "--no-network", to}, []string{"add", "--no-network", "--allow-untrusted", file}
	}
	run := func(args ...string) error {
		_, err := m.run(ctx, string(m.Kind), args...)
		return err
	}
	var gone error
	if r.installed(ctx, to) {
		gone = run(remove...)
	}
	if err := run(install...); err != nil {
		return errors.Join(gone, err)
	}
	if m.Kind == Apk {
		// By its name, or apk would keep to this file and update the package no more.
		gone = errors.Join(gone, run("add", "--no-network", from))
	}
	return r.isBack(ctx, gone)
}

// Do makes the swap. After an error the router has either of the two packages, or none: see Untouched.
func (r *Replacement) Do(ctx context.Context) error {
	if r.m.Kind == Apk {
		return r.run(ctx, "add", r.to)
	}
	if err := r.run(ctx, "--force-depends", "remove", r.from); err != nil {
		return err
	}
	return r.run(ctx, "install", r.to)
}

// Untouched reports that the first package is there and the second is not, as before Do.
func (r *Replacement) Untouched(ctx context.Context) bool {
	return r.installed(ctx, r.from) && !r.installed(ctx, r.to)
}

func (r *Replacement) installed(ctx context.Context, pkg string) bool {
	_, there := r.m.InstalledPackageVersion(ctx, pkg)
	return there
}

// Back puts the first package back, from the downloads.
func (r *Replacement) Back(ctx context.Context) error {
	if r.m.Kind == Apk {
		// Where the first one is still asked for by name, its return is part of the removal; the second
		// command is for a router whose list of wanted packages never named it.
		err := r.run(ctx, "del", r.to)
		if !r.installed(ctx, r.from) {
			err = errors.Join(err, r.run(ctx, "add", r.from))
		}
		return r.isBack(ctx, err)
	}
	file, err := r.kept()
	if err != nil {
		return err
	}
	var gone error
	if r.installed(ctx, r.to) {
		gone = r.run(ctx, "--force-depends", "remove", r.to)
	}
	return r.isBack(ctx, errors.Join(gone, r.run(ctx, "install", file)))
}

// isBack is what Back returns: err, or nothing once the first package is there again.
func (r *Replacement) isBack(ctx context.Context, err error) error {
	if r.Untouched(ctx) {
		return nil
	}
	return errors.Join(err, fmt.Errorf("pm: %s is not back in the place of %s", r.from, r.to))
}
