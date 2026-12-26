package server

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"wayhop/internal/pbr"
)

// ip prints what WayHop itself put into its tables: a blackhole route per kill-switched prefix
// (KeeneticOS), a route per prefix of a large list (OpenWrt fast mode). Past a megabyte the dump read as
// no answer at all, and with it went the election, the repair of a table that lost its route, and the
// OpenWrt postcheck of the kill switch's routes.
func TestRouteDumpIsReadBehindAnyNumberOfRoutes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell")
	}
	dir := t.TempDir()
	tool := filepath.Join(dir, "ip")
	script := "#!/bin/sh\necho 'default dev nwg1 table 151 '\n" +
		"awk 'BEGIN { for (i = 0; i < 60000; i++) printf \"blackhole 10.%d.%d.0/24 table 407 \\n\", i / 256 % 256, i % 256 }'\n" +
		"echo 'blackhole default table 151 metric 1000 '\nprintf 'default dev nwg2 table 152 '\n"
	if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	dump, err := readTableRoutes(context.Background(), false)
	if err != nil {
		t.Fatalf("the elector's read: %v", err)
	}
	if got := parseTableDefaults(dump); got[151] != "nwg1" || got[152] != "nwg2" {
		t.Fatalf("tables read as %v", got)
	}

	identity := ExecutionToolIdentityV1{Tool: executionToolIP, ResolvedPath: tool, Runnable: true,
		ContentSHA256: strings.Repeat("a", reviewSHA256HexLen), Version: "ip utility"}
	dump, err = exactKernelToolRunner{ip: identity}.Run(context.Background(), "", "ip", "route", "show", "table", "all")
	if err != nil {
		t.Fatalf("the postcheck's read: %v", err)
	}
	plan := &pbr.Plan{Egresses: []pbr.Egress{{Tag: "a", Kind: pbr.EgressInterface, Iface: "nwg1", Table: 151, FailClosed: true}}}
	if missing := plan.MissingFailClosedRoutes(dump, ""); len(missing) != 0 {
		t.Fatalf("read as missing: %v", missing)
	}
}
