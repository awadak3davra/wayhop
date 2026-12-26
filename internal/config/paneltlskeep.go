package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"

	"wayhop/internal/atomicfile"
)

// paneltlskeep.go keeps the panel's HTTPS through a step back to an older WayHop.
//
// 0.6.6 and older do not know panel_tls, and a build writes only what it knows: after a rollback the
// first save of any setting dropped the block, the DNS token in it included. The certificate and its key
// are files of their own and stayed, so the next update left a router with a good certificate and a panel
// on plain HTTP, without a word. A copy of the block lies beside the certificate, under the same
// permissions, and goes back into a config.json an older build has written since.

// panelTLSCopy is where the copy of panel_tls lies: with the certificate, beside config.json.
func (c *Config) panelTLSCopy() string {
	return filepath.Join(filepath.Dir(c.path), "tls", "panel-tls.json")
}

// keepPanelTLS brings the copy in line with the settings just saved: HTTPS switched off removes it.
func (c *Config) keepPanelTLS() {
	path := c.panelTLSCopy()
	if c.PanelTLS == nil {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("wayhop: the copy of the panel's HTTPS settings was not removed: %v", err)
		}
		return
	}
	data, err := json.MarshalIndent(c.PanelTLS, "", "  ")
	if err != nil {
		return
	}
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return // every save comes here, and this is flash
	}
	if err = os.MkdirAll(filepath.Dir(path), 0o700); err == nil {
		err = atomicfile.Write(path, data, 0o600)
	}
	if err != nil {
		log.Printf("wayhop: no copy of the panel's HTTPS settings was kept, a step back to an older version would lose them: %v", err)
	}
}

// takeBackPanelTLS puts the copy back into a config an older build wrote. A file this build wrote says so
// (PanelTLSKept): panel_tls missing from it was taken out by hand, and stays out.
func (c *Config) takeBackPanelTLS() {
	if c.PanelTLS != nil {
		// Written by hand, or before there was a copy: saved once, so both the copy and the mark exist
		// before anything can go wrong, not from whenever the next setting is changed.
		if !c.PanelTLSKept {
			if err := c.Save(); err != nil {
				log.Printf("wayhop: the panel's HTTPS settings could not be saved again: %v", err)
			}
		}
		return
	}
	if c.PanelTLSKept {
		return
	}
	data, err := os.ReadFile(c.panelTLSCopy())
	if err != nil {
		return
	}
	var t PanelTLS
	if err := json.Unmarshal(data, &t); err != nil {
		log.Printf("wayhop: the copy of the panel's HTTPS settings is unreadable: %v", err)
		return
	}
	c.PanelTLS = &t
	if err := c.Validate(); err != nil {
		c.PanelTLS = nil
		log.Printf("wayhop: the panel's HTTPS settings an older version dropped do not fit this config and stay off: %v", err)
		return
	}
	log.Printf("wayhop: an older version had dropped the panel's HTTPS settings; they are back")
	if err := c.Save(); err != nil {
		log.Printf("wayhop: they could not be saved: %v", err)
	}
}
