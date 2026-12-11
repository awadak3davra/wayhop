package server

// healthtitle.go makes a check's title agree with its result.
//
// Most rows are named by the claim a pass makes ("Router storage has room", "VPN servers
// reachable"). Shown over a warn or fail that claim contradicts the line beside it: the review found
// "VPN servers reachable" over "1 of 3 endpoint(s) unreachable". The title is therefore derived from
// the status here, at the one place every row passes through, so the Diagnostics page and the
// Telegram bot's /diag read the same words: a pass keeps its claim, a warn or fail names the problem,
// and a row that did not run (na) names only what it is about.

// healthTitle holds the two non-pass titles of a claim-style row. A row whose label is already
// neutral ("Flow offload (fast path)", "IPv6 bypass check") has no entry and keeps its label.
type healthTitle struct{ problem, topic string }

// healthAllTitles is the problem title of a fail that means every one of them (review cycle 3,
// C3B-G1: "Some VPN servers are unreachable" over "3 of 3 unreachable").
var healthAllTitles = map[string]string{
	"endpoint_reach": "VPN servers are unreachable",
}

var healthTitles = map[string]healthTitle{
	"time":                    {"Router clock is off", "Router clock"},
	"endpoint_reach":          {"Some VPN servers are unreachable", "VPN servers"},
	"conntrack":               {"Connection-tracking table is filling up", "Connection-tracking table"},
	"disk-space":              {"Router storage is low", "Router storage"},
	"dns-bypass":              {"Some LAN clients bypass the router's DNS", "LAN clients and the router's DNS"},
	"group_depth":             {"Failover groups are shallower than they look", "Failover group depth"},
	"ipv6-carried":            {"IPv6 does not work where it is routed", "IPv6 where it is routed"},
	"lists_in_force":          {"Some routing lists are not in force", "Routing lists"},
	"source-iface":            {"Source-routing interfaces are missing", "Source-routing interfaces"},
	"keenetic_native_changed": {"WayHop's KeeneticOS tunnels were changed", "WayHop's KeeneticOS tunnels"},
	"wan_drift":               {"WAN uplink differs from the applied plane", "WAN uplink"},
	"singbox-build":           {"sing-box build lacks support for your endpoints", "sing-box build"},
	"subscription":            {"Subscription auto-refresh has problems", "Subscription auto-refresh"},
}

// titleFromResult returns the row with its label matched to its status.
func titleFromResult(row healthRow) healthRow {
	tt, ok := healthTitles[row.ID]
	if !ok {
		return row
	}
	switch row.Status {
	case "fail":
		row.Label = tt.problem
		if all := healthAllTitles[row.ID]; all != "" {
			row.Label = all
		}
	case "warn":
		row.Label = tt.problem
	case "na":
		row.Label = tt.topic
	}
	return row
}
