//go:build linux

package updater

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// procDir is where the kernel lists the processes. A variable for the tests: reading every process's
// exe takes root, so they point it at a directory of their own making.
var procDir = "/proc"

// exeInUse reports whether any process runs from path's inode. known=false when /proc could not be
// read in full (a process we may not inspect could be the one), which the caller treats as "held".
func exeInUse(path string) (inUse, known bool) {
	want, err := os.Stat(path)
	if err != nil {
		return false, false
	}
	ents, err := os.ReadDir(procDir)
	if err != nil {
		return false, false
	}
	known = true
	for _, d := range ents {
		if _, err := strconv.Atoi(d.Name()); err != nil {
			continue
		}
		fi, err := os.Stat(filepath.Join(procDir, d.Name(), "exe"))
		if err != nil {
			if os.IsPermission(err) {
				known = false
			}
			continue // a process that exited meanwhile, or a kernel thread with no exe
		}
		if os.SameFile(fi, want) {
			return true, true
		}
	}
	return false, known
}

// sameFileSystem reports whether two existing paths are on one file system, so that what is written
// under one is taken from the room of the other.
func sameFileSystem(a, b string) (same, known bool) {
	fa, err := os.Stat(a)
	if err != nil {
		return false, false
	}
	fb, err := os.Stat(b)
	if err != nil {
		return false, false
	}
	sa, ok1 := fa.Sys().(*syscall.Stat_t)
	sb, ok2 := fb.Sys().(*syscall.Stat_t)
	if !ok1 || !ok2 {
		return false, false
	}
	return sa.Dev == sb.Dev, true
}

// onOverlayLower reports whether path is a file of an overlay mount's read-only lower layer (the
// firmware image on OpenWrt): replacing it then writes a whiteout and frees nothing on the overlay.
func onOverlayLower(path string) (lower, known bool) {
	abs, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false, false
	}
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return false, false
	}
	defer f.Close()
	var mnt, fstype, opts string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		left, right, ok := strings.Cut(sc.Text(), " - ")
		lf, rf := strings.Fields(left), strings.Fields(right)
		if !ok || len(lf) < 5 || len(rf) < 3 {
			continue
		}
		mp := unescapeMount(lf[4])
		if !underMount(abs, mp) || len(mp) < len(mnt) {
			continue
		}
		mnt, fstype, opts = mp, rf[0], rf[2]
	}
	if mnt == "" {
		return false, false
	}
	if fstype != "overlay" {
		return false, true
	}
	upper := ""
	for _, o := range strings.Split(opts, ",") {
		if v, ok := strings.CutPrefix(o, "upperdir="); ok {
			upper = unescapeMount(v)
		}
	}
	if upper == "" {
		return false, false
	}
	rel := strings.TrimPrefix(abs, mnt)
	fi, err := os.Lstat(filepath.Join(upper, rel))
	if err != nil {
		return true, !os.IsPermission(err)
	}
	return !fi.Mode().IsRegular(), true
}

func underMount(path, mp string) bool {
	if mp == "/" {
		return true
	}
	return path == mp || strings.HasPrefix(path, mp+"/")
}

// unescapeMount undoes mountinfo's octal escapes (\040 for a space).
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
