package main

import (
	"context"
	"fmt"
	"path/filepath"
	"time"

	"wayhop/internal/clash"
	"wayhop/internal/config"
	"wayhop/internal/core"
	"wayhop/internal/health"
	"wayhop/internal/server"
	"wayhop/internal/serverstore"
	"wayhop/internal/store"
	"wayhop/internal/traffic"
	"wayhop/internal/util"
	"wayhop/internal/writebehind"
	"wayhop/web"
)

// routingOffTimeout bounds `wayhop routing-off`: the panel's switch has its own bound inside, and the
// NDM removals after it are each bounded too.
const routingOffTimeout = 5 * time.Minute

// runRoutingOff is `wayhop [--config PATH] routing-off`: the uninstallers run it with the daemon
// stopped to take WayHop's routing off the router the way the panel's switch does
// (server.UninstallRouting), and on KeeneticOS the tunnels WayHop created with it.
func runRoutingOff(configPath string) error {
	util.RestrictNewFiles()
	abs, err := filepath.Abs(configPath)
	if err != nil {
		return fmt.Errorf("config path: %w", err)
	}
	cfg, err := config.Load(abs)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	sb := core.New(cfg.SingBox.Bin, cfg.SingBox.Config)
	cl, err := clash.New(cfg.Clash.Controller, cfg.Clash.Secret)
	if err != nil {
		return fmt.Errorf("clash client: %w", err)
	}
	st, err := store.Open(filepath.Join(filepath.Dir(abs), "profile.json"))
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	ss, err := serverstore.Open(filepath.Join(filepath.Dir(abs), "servers.json"))
	if err != nil {
		return fmt.Errorf("server store: %w", err)
	}
	mon := health.NewMonitor(cl, st, sb, cfg.Demo)
	srv := server.New(cfg, traffic.NewHub(1), cl, sb, st, mon, ss, web.FS())
	ctx, cancel := context.WithTimeout(context.Background(), routingOffTimeout)
	defer cancel()
	err = srv.UninstallRouting(ctx, abs)
	// The record of the switch, written behind like the daemon's, reaches the disk before exit.
	writebehind.FlushAll()
	return err
}
