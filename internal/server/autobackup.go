package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"wayhop/internal/atomicfile"
	"wayhop/internal/config"
)

// autoBackupDefaultKeep is the retention when Config.Backup.KeepN is unset (<=0).
const autoBackupDefaultKeep = 14

// backupDir resolves the auto-backup directory: Config.Backup.Dir, or <DataDir>/backups.
func (s *Server) backupDir(c config.Config) string {
	if d := strings.TrimSpace(c.Backup.Dir); d != "" {
		return d
	}
	return filepath.Join(c.DataDir, "backups")
}

func backupKeepN(c config.Config) int {
	if c.Backup.KeepN > autoBackupMaxKeep {
		return autoBackupMaxKeep
	}
	if c.Backup.KeepN > 0 {
		return c.Backup.KeepN
	}
	return autoBackupDefaultKeep
}

// autoBackupMaxKeep bounds the retention whatever keep_n says. The setting had no upper limit, and
// each file is a whole setup: a keep_n of a million was never pruned and filled the router's flash.
const autoBackupMaxKeep = 100

// autoBackupIfChanged is the scheduled backup: writeAutoBackup, unless the newest backup already
// holds exactly what would be written. A setup that nobody touched was written out again every
// interval under a new name, which is flash wear with nothing to show for it, and rotated the real
// history out of the retention with copies of one state. wrote is false when nothing was written,
// and path then names the backup that already holds the setup.
func (s *Server) autoBackupIfChanged(now time.Time) (path string, wrote bool, err error) {
	c := s.config()
	data, err := json.MarshalIndent(s.buildBackupBundle(), "", "  ")
	if err != nil {
		return "", false, fmt.Errorf("marshal: %w", err)
	}
	if newest := newestBackup(s.backupDir(c)); newest != "" {
		if have, rerr := os.ReadFile(newest); rerr == nil && bytes.Equal(have, data) {
			// Nothing to write, but the retention still applies: a lowered keep_n takes effect now,
			// not when the setup next changes.
			pruneBackups(s.backupDir(c), backupKeepN(c), newest)
			return newest, false, nil
		}
	}
	path, err = s.writeAutoBackup(now)
	return path, err == nil, err
}

// newestBackup is the path of the newest scheduled backup in dir, or "".
func newestBackup(dir string) string {
	own := ownBackups(dir)
	if len(own) == 0 {
		return ""
	}
	return own[len(own)-1]
}

// writeAutoBackup writes a timestamped whole-setup backup into the backup dir (atomically)
// and prunes to the newest KeepN. Returns the written path. `now` is injectable for tests.
// The bundle is byte-identical to GET /api/backup, so a scheduled file restores the same way.
func (s *Server) writeAutoBackup(now time.Time) (string, error) {
	c := s.config()
	dir := s.backupDir(c)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("backup dir: %w", err)
	}
	data, err := json.MarshalIndent(s.buildBackupBundle(), "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal: %w", err)
	}
	// A backup a crash left half-written: pruneBackups counts only finished files, so without this the
	// temp (a whole setup with its keys) outlived retention for good. BackupLoop is the only writer here.
	atomicfile.RemoveStaleMatching(dir, "wayhop-backup-*.json.*.tmp")
	// Sortable UTC name (human-friendly, chronological while the clock runs forward).
	path := filepath.Join(dir, "wayhop-backup-"+now.UTC().Format("20060102T150405Z")+".json")
	if err := atomicfile.Write(path, data, 0o600); err != nil {
		return "", fmt.Errorf("write: %w", err)
	}
	pruneBackups(dir, backupKeepN(c), path)
	return path, nil
}

// backupNameStamp matches the names writeAutoBackup gives.
var backupNameStamp = regexp.MustCompile(`^wayhop-backup-\d{8}T\d{6}Z\.json$`)

// ownBackups lists the finished backups the scheduled writer made in dir, oldest first. A file with
// another name (one the operator downloaded, got from the bot or renamed to keep) is theirs: retention
// counted those too, and removed them.
//
// The order is the UTC stamp in the name, not the mtime: a router's flash keeps mtimes to the second, and
// copying or touching an old file makes it look the newest.
func ownBackups(dir string) []string {
	files, _ := filepath.Glob(filepath.Join(dir, "wayhop-backup-*.json"))
	files = slices.DeleteFunc(files, func(p string) bool { return !backupNameStamp.MatchString(filepath.Base(p)) })
	slices.Sort(files)
	return files
}

// pruneBackups removes the scheduled backups in dir older than the newest keep, best-effort. keepPath,
// the one just written, always stays: after a backward clock step (an NTP correction on a router with no
// clock of its own) its name sorts as the oldest.
func pruneBackups(dir string, keep int, keepPath string) {
	own := ownBackups(dir)
	if keep <= 0 || len(own) <= keep {
		return
	}
	for _, p := range own[:len(own)-keep] {
		if p != keepPath {
			_ = os.Remove(p)
		}
	}
}

// BackupLoop writes a scheduled local backup every Config.Backup.AutoHours hours. Opt-in:
// disabled while AutoHours<=0 (the default). A base 30-min tick gates on AutoHours + the
// last write, so enabling it at runtime (config save) takes effect without a restart and no
// ticker is rebuilt. Off by default; only writes files, never touches routing. Stops on ctx.
func (s *Server) BackupLoop(ctx context.Context) {
	t := time.NewTicker(30 * time.Minute)
	defer t.Stop()
	var last time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			c := s.config()
			if c.Backup.AutoHours <= 0 {
				continue // disabled (default), or turned off at runtime
			}
			if !last.IsZero() && now.Sub(last) < time.Duration(c.Backup.AutoHours)*time.Hour {
				continue // not due yet
			}
			path, wrote, err := s.autoBackupIfChanged(now)
			switch {
			case err != nil:
				log.Printf("auto-backup: %v", err)
			case wrote:
				last = now
				log.Printf("auto-backup: wrote %s", path)
			default:
				last = now // nothing changed since the newest backup: nothing written, nothing logged
			}
		}
	}
}
