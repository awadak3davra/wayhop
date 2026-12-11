package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"wayhop/internal/atomicfile"
	"wayhop/internal/binstore"
	"wayhop/internal/generator"
)

// The routing lists' downloaded feeds reach the core as local rule-set files (generator
// Options.RuleSetDir), not inside its config. sing-box reloads a local rule-set by itself when its file
// is replaced (since 1.10; it watches the directory, so a rename over the file counts), which lets a
// feed update go into service as a file write, with the core running on (feedauto.go), and keeps the
// config, and so Core.Config in the record, the same while only a feed moves.
//
// The files are part of what an Apply installs (executionCoreArtifactV1.RuleSets): every start of the
// core writes them first. coreStep writes them with the config; every other start (the watchdog's
// restart, the scheduled restart, an updater's reload) goes through the supervisor's pre-start hook,
// which puts back the set last installed. They live in RAM, so a reboot loses them and boot converge
// (coreStep again) writes them before it starts the core.

// coreRuleSetDir is the RAM directory the core's rule-set files live in, next to WayHop's other
// runtime files.
const coreRuleSetDir = binstore.DefaultRunDir + "/rulesets"

// executionRuleSets records the generator's rule-set files in the artifact; nil when there are none,
// so an artifact without feeds encodes as it did before the field existed.
func executionRuleSets(files []generator.RuleSetFile) []executionRuleSetFileV1 {
	if len(files) == 0 {
		return nil
	}
	out := make([]executionRuleSetFileV1, 0, len(files))
	for _, f := range files {
		out = append(out, executionRuleSetFileV1{Tag: f.Tag, Path: f.Path, Content: append([]byte(nil), f.Content...)})
	}
	return out
}

// checkRuleSetFile refuses a file entry this daemon would not have generated: the record is read back
// from flash, and a path from it is written to as root.
func checkRuleSetFile(f executionRuleSetFileV1) error {
	clean := filepath.ToSlash(f.Path)
	base := path.Base(clean)
	if !strings.HasPrefix(f.Tag, "rsf-") || !strings.HasPrefix(base, "rsf-") || !strings.HasSuffix(base, ".json") ||
		path.Clean(clean) != clean || strings.Contains(clean, "/../") {
		return fmt.Errorf("refusing rule-set file %q (tag %q)", f.Path, f.Tag)
	}
	return nil
}

// writeRuleSetFiles puts each file in place, atomically (a temp in the same directory, renamed over
// it), so the core never reads half a file. A file that already holds the content is left alone: a
// rewrite would make the core reload it for nothing.
func writeRuleSetFiles(files []executionRuleSetFileV1) error {
	for _, f := range files {
		if err := checkRuleSetFile(f); err != nil {
			return err
		}
		if have, err := os.ReadFile(f.Path); err == nil && bytes.Equal(have, f.Content) {
			continue
		}
		if err := atomicfile.Write(f.Path, f.Content, 0o600); err != nil {
			return fmt.Errorf("write %s: %w", f.Path, err)
		}
	}
	return nil
}

// pruneRuleSetFiles removes the rule-set files in dirs that keep does not name: a list removed or
// emptied leaves its file behind otherwise, in RAM, until a reboot.
func pruneRuleSetFiles(dirs map[string]bool, keep []executionRuleSetFileV1) {
	kept := map[string]bool{}
	for _, f := range keep {
		kept[filepath.Clean(f.Path)] = true
	}
	for dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasPrefix(name, "rsf-") || !strings.HasSuffix(name, ".json") {
				continue
			}
			if p := filepath.Join(dir, name); !kept[filepath.Clean(p)] {
				_ = os.Remove(p)
			}
		}
	}
}

// installCoreRuleSets writes files, makes them the set the pre-start hook puts back, and removes the
// files of the set it replaces that are not in it.
func (s *Server) installCoreRuleSets(files []executionRuleSetFileV1) error {
	if err := writeRuleSetFiles(files); err != nil {
		return err
	}
	dirs := map[string]bool{}
	if prev := s.coreRuleSets.Load(); prev != nil {
		for _, f := range *prev {
			dirs[filepath.Dir(f.Path)] = true
		}
	}
	for _, f := range files {
		dirs[filepath.Dir(f.Path)] = true
	}
	owned := append([]executionRuleSetFileV1(nil), files...)
	s.coreRuleSets.Store(&owned)
	pruneRuleSetFiles(dirs, files)
	return nil
}

// noteCoreRuleSets makes files the set the pre-start hook puts back, writing nothing: at daemon start,
// from the applied record, before anything starts the core.
func (s *Server) noteCoreRuleSets(files []executionRuleSetFileV1) {
	owned := append([]executionRuleSetFileV1(nil), files...)
	s.coreRuleSets.Store(&owned)
}

// ensureCoreRuleSets is the core supervisor's pre-start hook: the files of the set last installed,
// back in place when a reboot-less loss (or anything else) took them. Runs under the supervisor's
// lock, so it reads only its own state.
func (s *Server) ensureCoreRuleSets() error {
	files := s.coreRuleSets.Load()
	if files == nil {
		return nil
	}
	if err := writeRuleSetFiles(*files); err != nil {
		return fmt.Errorf("the routing lists' rule-set files: %w", err)
	}
	return nil
}

// coreConfigLoaded reports whether the core running since startedAt was started from exactly config at
// path: the file holds those bytes and was last written before the start. Then an Apply that changes
// only the rule-set files needs no restart; the core reloads those by itself.
func coreConfigLoaded(path string, config []byte, startedAt time.Time) bool {
	if startedAt.IsZero() {
		return false
	}
	info, err := os.Stat(path)
	if err != nil || info.ModTime().After(startedAt) {
		return false
	}
	have, err := os.ReadFile(path)
	return err == nil && bytes.Equal(have, config)
}

// stageCheckRuleSets prepares a `sing-box check` of config, which opens every local rule-set it names:
// the candidate files go to a fresh directory beside the live ones, and the staged config is pointed at
// them. Writing them over the live files would put them in service before the Apply decided anything,
// since the running core reloads those. Only the paths change in the config checked.
func stageCheckRuleSets(config []byte, files []executionRuleSetFileV1) ([]byte, func(), error) {
	if len(files) == 0 {
		return config, func() {}, nil
	}
	parent := filepath.Dir(files[0].Path)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return nil, nil, fmt.Errorf("create %s: %w", parent, err)
	}
	dir, err := os.MkdirTemp(parent, ".check-")
	if err != nil {
		return nil, nil, fmt.Errorf("stage rule-set files: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	out := config
	for _, f := range files {
		if err := checkRuleSetFile(f); err != nil {
			cleanup()
			return nil, nil, err
		}
		staged := filepath.ToSlash(filepath.Join(dir, path.Base(filepath.ToSlash(f.Path))))
		if err := os.WriteFile(staged, f.Content, 0o600); err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("stage %s: %w", f.Tag, err)
		}
		from, errFrom := json.Marshal(f.Path)
		to, errTo := json.Marshal(staged)
		if err := errors.Join(errFrom, errTo); err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("stage %s: %w", f.Tag, err)
		}
		if !bytes.Contains(out, from) {
			cleanup()
			return nil, nil, fmt.Errorf("the config does not read the rule-set file %s", f.Path)
		}
		out = bytes.ReplaceAll(out, from, to)
	}
	return out, cleanup, nil
}
