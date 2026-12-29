// Package salvage reads a settings file that may have come to harm, and remembers for the panel what
// WayHop did about it.
//
// A router loses power in the middle of things, a USB stick returns a block of zeros, and people edit
// config.json by hand, as WayHop's own hints ask them to. A comma too many used to keep the daemon, and
// the panel with it, from starting; an emptied file started one without its password.
package salvage

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"time"

	"wayhop/internal/atomicfile"
)

// What can be wrong with a file.
const (
	Missing = "missing"
	Empty   = "empty"
	Damaged = "damaged"
)

// Damage is why a file could not be used.
type Damage struct {
	Why  string // Missing, Empty or Damaged
	Line int    // of the mistake in a Damaged file; 0 when no line is to blame
	Err  error  // the parser's words for a Damaged file
}

// String is the damage for the log.
func (d *Damage) String() string {
	if d.Why != Damaged {
		return d.Why
	}
	return d.Err.Error()
}

// Parse reads the JSON a file held into v; data and err are what os.ReadFile returned. nil: v is filled.
// An empty file is told from a damaged one, as the usual trace of a power cut.
func Parse(data []byte, err error, v any) *Damage {
	if err != nil {
		return &Damage{Why: Missing, Err: err}
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")) // Windows editors put one there
	if len(bytes.TrimSpace(data)) == 0 {
		return &Damage{Why: Empty}
	}
	if err = json.Unmarshal(data, v); err == nil {
		return nil
	}
	d := &Damage{Why: Damaged, Err: err}
	var syntax *json.SyntaxError
	var kind *json.UnmarshalTypeError
	at := int64(-1)
	switch {
	case bytes.IndexByte(data, 0) >= 0: // lost blocks, not somebody's typing
	case errors.As(err, &syntax):
		at = syntax.Offset
	case errors.As(err, &kind):
		at = kind.Offset
	}
	if at >= 0 && at <= int64(len(data)) {
		d.Line = 1 + bytes.Count(data[:at], []byte("\n"))
	}
	return d
}

// SetAside moves the damaged file at path out of the way and returns where it lies now. One name, so a
// stick that keeps failing does not fill up with copies.
func SetAside(path string) (string, error) {
	aside := path + ".damaged"
	if err := os.Rename(path, aside); err != nil {
		return "", err
	}
	_ = os.Chmod(aside, 0o600) // it holds what the file held: keys, tokens
	return aside, nil
}

// FileName is where the events lie, beside the files they are about.
const FileName = "restored.json"

// Event is one file that was not what WayHop had saved, and what it did.
type Event struct {
	File  string `json:"file"` // its name, without the directory
	At    int64  `json:"at"`
	Why   string `json:"why"`
	Line  int    `json:"line,omitempty"`
	Aside string `json:"aside,omitempty"` // where the damaged file lies
	// From is when the contents that took its place were saved or applied; 0: there were none.
	From int64 `json:"from,omitempty"`
}

// Note remembers what was done about path until Forget. The newest event of a file replaces its older one.
func Note(path string, d *Damage, aside string, from int64) {
	dir, name := filepath.Split(path)
	out := []Event{{File: name, At: time.Now().Unix(), Why: d.Why, Line: d.Line, Aside: aside, From: from}}
	for _, e := range Events(dir) {
		if e.File != name {
			out = append(out, e)
		}
	}
	data, err := json.Marshal(out)
	if err == nil {
		err = atomicfile.Write(filepath.Join(dir, FileName), data, 0o600)
	}
	if err != nil {
		log.Printf("wayhop: the panel will not mention it: %v", err)
	}
}

// Events returns what Note remembered in dir.
func Events(dir string) []Event {
	data, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		return nil
	}
	var out []Event
	if json.Unmarshal(data, &out) != nil {
		return nil
	}
	return out
}

// Forget drops the events of dir; the files set aside stay.
func Forget(dir string) error {
	if err := os.Remove(filepath.Join(dir, FileName)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
