package core

import (
	"regexp"
	"sort"
	"strings"
)

// StartFailure is a classified reason a sing-box start/reload aborted, with a remedy the UI can show.
// sing-box exits non-zero AFTER a successful fork for a handful of recurring, very fixable reasons —
// but the raw FATAL line is a wall of nested errors. Classifying it turns "the core keeps dying" into
// an actionable message. Zero value (Kind=="") means "not a recognized failure".
type StartFailure struct {
	Kind    string   `json:"kind"`               // stable slug, e.g. "rule-set"
	Detail  string   `json:"detail"`             // human summary
	Items   []string `json:"items,omitempty"`    // the specific offenders (e.g. failing rule-set tags)
	Remedy  string   `json:"remedy,omitempty"`   // what the user can do about it
	RawLine string   `json:"raw_line,omitempty"` // the log line it was classified from
}

var (
	// "initialize rule-set[3]: initial rule-set: rs-ai_openai: invalid sing-box rule-set file"
	reRuleSetTag = regexp.MustCompile(`initial rule-set:\s*([A-Za-z0-9_.\-]+):`)
	// A listen/bind collision: another process already holds the port or TUN device.
	reAddrInUse = regexp.MustCompile(`(?i)address already in use|bind: address|listen .*: .*in use`)
	reTUNBusy   = regexp.MustCompile(`(?i)(create tun|tun device|device or resource busy|operation not permitted).*`)
)

// ClassifyStartFailure inspects the tail of a core log and reports WHY the process aborted.
// Pure (no I/O) so it is unit-tested against captured device output. Returns a zero StartFailure when
// nothing recognizable is present — callers should then fall back to showing the raw tail.
func ClassifyStartFailure(lines []string) StartFailure {
	for i := len(lines) - 1; i >= 0; i-- { // newest first: the fatal line is at the end
		ln := lines[i]
		if !strings.Contains(ln, "FATAL") && !strings.Contains(strings.ToLower(ln), "fatal") {
			continue
		}
		switch {
		case strings.Contains(ln, "rule-set"):
			// Collect every failing rule-set tag; sing-box concatenates them with " | ".
			seen := map[string]bool{}
			var items []string
			for _, m := range reRuleSetTag.FindAllStringSubmatch(ln, -1) {
				if tag := m[1]; !seen[tag] {
					seen[tag] = true
					items = append(items, tag)
				}
			}
			sort.Strings(items)
			f := StartFailure{
				Kind:    "rule-set",
				Detail:  "the core aborted while initializing routing rule-sets — a cached rule-set is corrupt or could not be downloaded",
				Items:   items,
				Remedy:  "check that the router can reach their source URLs, then clear the sing-box cache file (cache_file) to force a clean re-download; while a source does not answer, the cache holds the last good copies of the other lists",
				RawLine: ln,
			}
			// Nothing in the cache is wrong when the file could not be fetched: with the source blocked,
			// clearing it only threw away the copies the core still had.
			if !strings.Contains(ln, "invalid sing-box rule-set file") && !strings.Contains(ln, "unsupported version") {
				f.Detail = "the core aborted while initializing routing rule-sets — a rule-set could not be downloaded, and there is no saved copy of it"
				f.Remedy = "choose another exit in the list's \"Download via\", or switch the list off until its source answers; do not clear the sing-box cache file, it holds the last good copies of the other lists"
			}
			// `sing-box check` does NOT validate remote rule-sets (they load only at runtime), which is
			// why a config that validated cleanly still dies here — worth saying out loud.
			if strings.Contains(ln, "invalid sing-box rule-set file") {
				f.Detail += " (a cached rule-set file is invalid; note that `sing-box check` cannot catch this — remote rule-sets load only at runtime)"
			}
			// srs.Read refuses a binary rule-set whose format byte is newer than this core's ceiling
			// (1.12 reads up to v3, 1.13 v4, 1.14 v5). The file is intact, so a re-download fetches the
			// same bytes and the cache advice above would loop the operator.
			if strings.Contains(ln, "unsupported version") {
				newer := "update the core in Components, or point the list at a source published in an older format (clearing the cache does not help a rule-set that is too new: the same file is downloaded again)"
				if strings.Count(ln, "initial rule-set:") > strings.Count(ln, "unsupported version") {
					f.Detail = "the core aborted while initializing routing rule-sets — some are compiled in a newer format than this core reads, others are corrupt or could not be downloaded"
					f.Remedy = newer + "; for the others, " + f.Remedy
				} else {
					f.Detail = "the core aborted while initializing routing rule-sets — a rule-set is compiled in a newer format than this core reads"
					f.Remedy = newer
				}
			}
			return f
		case reAddrInUse.MatchString(ln):
			return StartFailure{
				Kind:    "port-in-use",
				Detail:  "the core could not bind a listen address — another process (possibly a second sing-box) already holds it",
				Remedy:  "stop the conflicting listener or change the inbound port",
				RawLine: ln,
			}
		case reTUNBusy.MatchString(ln):
			return StartFailure{
				Kind:    "tun",
				Detail:  "the core could not create/attach its TUN device — the name may already be taken by another core, or permissions are insufficient",
				Remedy:  "ensure no other sing-box owns the same interface_name, and that the daemon runs with the required privileges",
				RawLine: ln,
			}
		}
	}
	return StartFailure{}
}

// Summary renders the failure as one actionable line (empty when unclassified).
func (f StartFailure) Summary() string {
	if f.Kind == "" {
		return ""
	}
	s := f.Detail
	if len(f.Items) > 0 {
		s += ": " + strings.Join(f.Items, ", ")
	}
	if f.Remedy != "" {
		s += " — " + f.Remedy
	}
	return s
}
