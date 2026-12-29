package config

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"wayhop/internal/atomicfile"
	"wayhop/internal/salvage"
)

// keepgood.go keeps a second config.json. The first holds the panel's password: lost, the panel opened its
// first setup to whoever in the network came first, with every tunnel's key behind it. Unreadable, it kept
// WayHop from starting at all.

// goodCopy is where the last config.json WayHop could read or wrote lies.
func goodCopy(path string) string { return path + ".good" }

// keepGood brings the copy in line with data, the config.json just read or written. A copy that cannot be
// is removed: an old one would bring a replaced password back.
func (c *Config) keepGood(data []byte) {
	good := goodCopy(c.path)
	err := atomicfile.Write(good, data, 0o600) // the same bytes are not written twice
	if err == nil {
		return
	}
	log.Printf("wayhop: no copy of %s was kept: %v", filepath.Base(c.path), err)
	if err := os.Remove(good); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("wayhop: the old copy stays: %v", err)
	}
}

// fromGood returns the settings of the copy and when it was written; nil when there is none to use.
func fromGood(path string) (*Config, int64) {
	good := goodCopy(path)
	st, err := os.Stat(good)
	if err != nil {
		return nil, 0
	}
	data, err := os.ReadFile(good)
	c := DefaultAt(path)
	if d := salvage.Parse(data, err, c); d != nil {
		log.Printf("wayhop: the copy %s cannot be used either: %s", good, d)
		return nil, 0
	}
	c.path = path
	return c, st.ModTime().Unix()
}

// unstartable finds a mistyped address the daemon cannot start with. Validate's other complaints leave a
// panel to mend them in.
func unstartable(c *Config, data []byte) *salvage.Damage {
	key, val := "listen", c.Listen
	if val == "" || validHostPort(val) {
		key, val = "controller", c.Clash.Controller
	}
	if val == "" || validHostPort(val) {
		return nil
	}
	d := &salvage.Damage{Why: salvage.Damaged, Err: fmt.Errorf("%s: %q must be host:port", key, val)}
	if at := bytes.Index(data, []byte(strconv.Quote(key))); at >= 0 {
		d.Line = 1 + bytes.Count(data[:at], []byte("\n"))
	}
	return d
}

// loadHurt is Load for a config.json that is missing, empty or damaged.
func loadHurt(path string, d *salvage.Damage) (*Config, error) {
	c, from := fromGood(path)
	if c == nil {
		// Defaults over a file somebody can still mend would lose the password in it.
		if d.Why == salvage.Damaged {
			if d.Line > 0 {
				return nil, fmt.Errorf("parse config %s, line %d: %w", path, d.Line, d.Err)
			}
			return nil, fmt.Errorf("parse config %s: %w", path, d.Err)
		}
		if d.Why == salvage.Empty {
			log.Printf("wayhop: config %s is empty; recreating with defaults", path)
		}
		c = DefaultAt(path)
		c.path = path
		if err := c.Save(); err != nil {
			return nil, fmt.Errorf("write default config: %w", err)
		}
		return c, nil
	}
	where, aside := "", ""
	if d.Why == salvage.Damaged {
		var err error
		if aside, err = salvage.SetAside(path); err != nil {
			log.Printf("wayhop: the damaged %s could not be set aside: %v", path, err)
		} else {
			where = "; it lies in " + aside + " now"
		}
		if d.Line > 0 {
			where = fmt.Sprintf(" in line %d", d.Line) + where
		}
	}
	log.Printf("wayhop: config %s: %s%s. WayHop runs with the settings it had on %s. To start over without them: wayhop reset-password, or Settings in the panel",
		path, d, where, time.Unix(from, 0).Format("2006-01-02 15:04"))
	if err := c.Save(); err != nil {
		log.Printf("wayhop: they could not be saved: %v", err)
	}
	salvage.Note(path, d, aside, from)
	return c, nil
}
