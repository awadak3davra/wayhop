package main

import (
	"encoding/json"
	"fmt"
	"os"

	"wayhop/internal/generator"
	"wayhop/internal/importer"
	"wayhop/internal/model"
	"wayhop/internal/server"
	"wayhop/internal/updatetx"
	"wayhop/internal/version"
)

// runTool handles non-daemon CLI subcommands used for quick testing:
//
//	wayhop import <share-link-or-conf>   # parse a link into the wayhop model (JSON)
//	wayhop gen    <share-link-or-conf>   # parse + wrap in a profile + emit sing-box config
//	wayhop update-verifier               # print the update supervisor (internal/updatetx)
//	wayhop apply-state-v2 <path>         # rewrite apply-state.json for a build before the blob store
func runTool(args []string) error {
	switch args[0] {
	case "backstop-fill":
		// Run by the kill switch hook once per boot, before the daemon is up (server/killswitchfill.go):
		// 0 = complete, 3 = partial (the broad hold stays), other = failed.
		leaveDaemonName()
		os.Exit(server.BackstopFill(args[1:], os.Stderr))
		return nil

	case "update-verifier":
		// The update supervisor, for the installers and the package scripts to write beside the config
		// (internal/updatetx): one copy, embedded in the build that knows how it is used.
		_, err := os.Stdout.Write(updatetx.Script())
		return err

	case "apply-state-v2":
		// Before installing a build older than the apply-state blob store by hand: rewrite the record in
		// the inline schema 2 those builds read (the self-update does this itself). Run with the daemon
		// stopped.
		if len(args) < 2 {
			return fmt.Errorf("usage: wayhop apply-state-v2 <path to apply-state.json>")
		}
		return server.WriteLegacyApplyState(args[1])

	case "licenses":
		fmt.Print(version.ThirdParty)
		return nil

	case "import":
		if len(args) < 2 {
			return fmt.Errorf("usage: wayhop import <share-link-or-conf>")
		}
		e, err := importer.Parse(args[1])
		if err != nil {
			return err
		}
		return printJSON(e)

	case "gen":
		if len(args) < 2 {
			return fmt.Errorf("usage: wayhop gen <share-link-or-conf>")
		}
		e, err := importer.Parse(args[1])
		if err != nil {
			return err
		}
		p := &model.Profile{
			Endpoints: []model.Endpoint{*e},
			Groups:    []model.Group{{ID: "main", Name: "Main", Type: model.GroupURLTest, Members: []string{e.ID}}},
			Rules:     []model.Rule{{ID: "default", Default: true, Outbound: "main"}},
		}
		res, err := generator.Generate(p, generator.Options{MixedPort: 7890, ClashAddr: "127.0.0.1:9090"})
		if err != nil {
			return err
		}
		if len(res.Plugins) > 0 {
			fmt.Fprintf(os.Stderr, "note: %d endpoint(s) need an external engine plugin (e.g. AmneziaWG)\n", len(res.Plugins))
		}
		return printJSON(res.Config)

	case "gen-profile":
		// wayhop gen-profile <profile.json> [tun]
		// Generate the sing-box config from a FULL profile file (e.g. fetched from
		// GET /api/profile), optionally in TUN gateway mode — for offline validation
		// (pipe into `sing-box check`) without touching a running daemon.
		if len(args) < 2 {
			return fmt.Errorf("usage: wayhop gen-profile <profile.json> [tun]")
		}
		data, err := os.ReadFile(args[1])
		if err != nil {
			return err
		}
		var p model.Profile
		if err := json.Unmarshal(data, &p); err != nil {
			return fmt.Errorf("parse profile %q: %w", args[1], err)
		}
		opts := generator.Options{MixedPort: 7890, ClashAddr: "127.0.0.1:9090", CacheFile: "cache.db"}
		if len(args) > 2 && args[2] == "tun" {
			opts.TunEnabled = true
		}
		res, err := generator.Generate(&p, opts)
		if err != nil {
			return err
		}
		return printJSON(res.Config)

	default:
		return fmt.Errorf("unknown subcommand %q (try: import, gen, gen-profile)", args[0])
	}
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
