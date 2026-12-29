package updater

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"wayhop/internal/pm"
)

const (
	PackageStateUnmanaged    = "unmanaged"
	PackageStateUnknown      = "unknown"
	PackageStateCatalogError = "catalog_error"
	// PackageStateNoLists is a router without package lists: nothing failed, nobody fetched them since the boot.
	PackageStateNoLists        = "no_lists"
	PackageStateChannelMissing = "channel_missing"
	PackageStateCurrent        = "current"
	PackageStateBehind         = "behind"
	PackageStateAhead          = "ahead"
)

// PackageStatus is the package manager's answer for the exact binary WayHop runs. GitHub release
// tags are deliberately absent: once apk/opkg owns a path, only that manager's repository can say
// which build it would install without desynchronising its database.
type PackageStatus struct {
	Manager          pm.Kind        `json:"manager"`
	Managed          bool           `json:"managed"`
	OwnershipKnown   bool           `json:"ownership_known"`
	Package          string         `json:"package,omitempty"`
	Path             string         `json:"path,omitempty"`
	InstalledVersion string         `json:"installed_version,omitempty"`
	LatestVersion    string         `json:"latest_version,omitempty"`
	State            string         `json:"state"`
	Error            string         `json:"error,omitempty"`
	Candidates       []pm.Candidate `json:"candidates,omitempty"`
}

// PMRefreshArgv/RefreshPM expose only the package-index refresh operation. They do not expose the
// manager or its Runner, so the server cannot construct arbitrary package commands around this API.
func (u *Updater) PMRefreshArgv() []string {
	if u == nil {
		return nil
	}
	return u.pm.RefreshArgv()
}

func (u *Updater) RefreshPM(ctx context.Context) (string, error) {
	if u == nil {
		return "", fmt.Errorf("package updater unavailable")
	}
	out, err := u.pm.Refresh(ctx)
	if err == nil {
		u.ListsRefreshed()
	}
	return out, err
}

// ListsRefreshed notes that the package lists are new. RefreshPM does it for a run without an error; its
// caller does for one that got some of them.
func (u *Updater) ListsRefreshed() {
	now := time.Now()
	u.pmListsAt.Store(&now)
}

// ListsFresh says whether refreshing the package lists again would tell nothing new.
func (u *Updater) ListsFresh() bool {
	at := u.pmListsAt.Load()
	return at != nil && time.Since(*at) < time.Hour
}

// InstallPackage installs one package the panel names itself, not one a request does.
func (u *Updater) InstallPackage(ctx context.Context, pkg string) error {
	if u == nil {
		return fmt.Errorf("package updater unavailable")
	}
	_, err := u.pm.Install(ctx, pkg)
	return err
}

// PackageOf names the package a file belongs to, "" when it is no package's. known is false when the package
// manager did not say.
func (u *Updater) PackageOf(ctx context.Context, file string) (pkg string, known bool) {
	if u == nil || !u.pm.Available() {
		return "", false
	}
	pkg, _, err := u.pm.Owner(ctx, file)
	return u.pm.PackageName(pkg), err == nil
}

// ReplacePackage prepares putting one package in another's place (pm.Replacement); dir takes the downloads.
func (u *Updater) ReplacePackage(dir, from, to string) (*pm.Replacement, error) {
	if u == nil {
		return nil, fmt.Errorf("package updater unavailable")
	}
	return u.pm.Replace(dir, from, to)
}

// PutPackageBack installs from out of file after a replacement by to that was cut off (pm.Manager.PutBack).
func (u *Updater) PutPackageBack(ctx context.Context, from, to, file string) error {
	if u == nil {
		return fmt.Errorf("package updater unavailable")
	}
	return u.pm.PutBack(ctx, from, to, file)
}

// EnginePackageStatus resolves the same binary path as Installed/PlanPM and then asks the package
// manager about that exact file. An absent engine is not package-managed and is left to the install
// planner, which separately proves whether a package with that name exists.
func (u *Updater) EnginePackageStatus(ctx context.Context, e Engine) PackageStatus {
	if u == nil || !u.pm.Available() {
		return PackageStatus{State: PackageStateUnmanaged, OwnershipKnown: true}
	}
	path := filepath.Join(u.BinDir, e.BinName)
	if _, err := os.Stat(path); err != nil {
		resolved, lookErr := exec.LookPath(e.BinName)
		if lookErr != nil {
			return PackageStatus{Manager: u.pm.Kind, State: PackageStateUnmanaged, OwnershipKnown: true, Path: path}
		}
		path = resolved
	}
	return u.packageStatusForPath(ctx, path)
}

// SelfPackageStatus is EnginePackageStatus for the running WayHop executable. It lets the self row
// use apk/opkg as its source of truth instead of failing a GitHub check and then telling the operator
// that the panel refuses to touch the package anyway.
func (u *Updater) SelfPackageStatus(ctx context.Context, exePath string) PackageStatus {
	if u == nil || !u.pm.Available() {
		return PackageStatus{State: PackageStateUnmanaged, OwnershipKnown: true, Path: exePath}
	}
	// The apk package owns the file it ships, not the path it publishes it at (selfPackagePaths): an
	// unowned running binary is a package's when that file is, and its status is the package's.
	st := u.packageStatusForPath(ctx, exePath)
	if st.OwnershipKnown && !st.Managed {
		for _, p := range selfPackagePaths(exePath)[1:] {
			if alt := u.packageStatusForPath(ctx, p); !alt.OwnershipKnown || alt.Managed {
				return alt
			}
		}
	}
	return st
}

func (u *Updater) packageStatusForPath(ctx context.Context, path string) PackageStatus {
	u.pmStatusMu.Lock()
	defer u.pmStatusMu.Unlock()
	status := PackageStatus{Manager: u.pm.Kind, Path: path, State: PackageStateUnknown}
	owner, owned, err := u.pm.Owner(ctx, path)
	if err != nil {
		status.Error = "the package database could not verify ownership; retry after the package manager is idle"
		return status
	}
	status.OwnershipKnown = true
	if !owned {
		status.State = PackageStateUnmanaged
		return status
	}
	status.Managed = true
	status.Package = u.pm.PackageName(owner)
	if !pm.ValidPkgName(status.Package) {
		status.State = PackageStateUnknown
		status.Error = "the package manager returned an unusable package identity"
		return status
	}
	files, err := u.pm.Files(ctx, status.Package)
	if err != nil || !containsPath(files, path) {
		status.State = PackageStateUnknown
		status.Error = "the package record does not prove ownership of the binary WayHop is running"
		return status
	}
	if installed, present := u.pm.InstalledPackageVersion(ctx, status.Package); present {
		status.InstalledVersion = installed
	}
	candidates, err := u.pm.Candidates(ctx, status.Package)
	if err != nil {
		status.State = PackageStateCatalogError
		if errors.Is(err, pm.ErrNoLists) {
			status.State = PackageStateNoLists
		}
		// Package-manager output can include configured repository URLs, including private feed
		// credentials. The status API needs an actionable category, not the raw command output.
		status.Error = fmt.Sprintf("%s package catalog could not be read; refresh package lists and retry", u.pm.Kind)
		return status
	}
	status.Candidates = candidates
	for _, candidate := range candidates {
		if candidate.Available {
			status.LatestVersion = candidate.Version
			break
		}
	}
	if status.LatestVersion == "" {
		status.State = PackageStateChannelMissing
		status.Error = fmt.Sprintf("no configured %s repository offers package %q", u.pm.Kind, status.Package)
		return status
	}
	if status.InstalledVersion == "" {
		status.State = PackageStateUnknown
		status.Error = "the package is recorded as owner but its installed version could not be read"
		return status
	}
	switch {
	case pm.NewerVersion(status.LatestVersion, status.InstalledVersion):
		status.State = PackageStateBehind
	case pm.NewerVersion(status.InstalledVersion, status.LatestVersion):
		status.State = PackageStateAhead
	default:
		status.State = PackageStateCurrent
	}
	return status
}
