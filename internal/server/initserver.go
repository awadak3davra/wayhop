package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"wayhop/internal/importer"
	"wayhop/internal/initserver"
	"wayhop/internal/model"
	"wayhop/internal/netdiag"
	"wayhop/internal/qr"
	"wayhop/internal/serverstore"
	"wayhop/internal/updater"
	"wayhop/internal/util"
)

// sshKnownHostsPath is the persistent, WayHop-owned known_hosts file used to pin
// provisioned-server SSH host keys. It lives next to the sing-box config (a writable,
// persistent WR-owned directory) so the pin survives reboots — unlike a router's default
// known_hosts, which may be non-persistent (re-TOFU each reboot) or unreadable. Set as
// Creds.KnownHostsFile on every Provision call; SingBox.Config is fixed at startup, so
// reading s.cfg directly here is race-safe (matches New()'s direct read).
func (s *Server) sshKnownHostsPath() string {
	return filepath.Join(filepath.Dir(s.cfg.SingBox.Config), "ssh_known_hosts")
}

// ---- saved-server registry (redundancy: manage several servers) ----

// handleServers lists saved servers (GET) or upserts one (POST). Credentials are
// never part of a server record.
func (s *Server) handleServers(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, s.servers.List())
		return
	}
	var sv serverstore.Server
	if err := decodeJSONBody(r.Body, &sv); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid server JSON")
		return
	}
	if why := savedServerProblem(&sv); why != "" {
		writeErr(w, http.StatusBadRequest, why)
		return
	}
	if sv.ID == "" {
		// An add (no id). One for a host:port already saved used to overwrite that record's name and
		// user without a word: it is refused with the record it would replace, unless the request
		// says ?replace=1, which then replaces that record under its own id.
		var existing *serverstore.Server
		for _, o := range s.servers.List() {
			if strings.EqualFold(o.Host, sv.Host) && o.Port == sv.Port {
				existing = &o
				break
			}
		}
		switch {
		case existing != nil && r.URL.Query().Get("replace") != "1":
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":    fmt.Sprintf("A server for %s already exists (%s).", net.JoinHostPort(sv.Host, strconv.Itoa(sv.Port)), existing.Name),
				"code":     "SERVER_EXISTS",
				"existing": existing,
			})
			return
		case existing != nil:
			// What the form does not send is a fact about that server, not about the record: kept.
			sv.ID = existing.ID
			if sv.Installed == nil {
				sv.Installed = existing.Installed
			}
			sv.Hardened = sv.Hardened || existing.Hardened
			if sv.Note == "" {
				sv.Note = existing.Note
			}
			if sv.CreatedAt == "" {
				sv.CreatedAt = existing.CreatedAt
			}
			if sv.LastJob == "" {
				sv.LastJob = existing.LastJob
			}
		default:
			// The id comes from the host alone, so the same host on another port took the other
			// record's id and replaced it. That one gets an id of its own.
			sv.ID = "srv-" + slug(sv.Host)
			for _, o := range s.servers.List() {
				if o.ID == sv.ID {
					sv.ID = "srv-" + slug(sv.Host) + "-" + strconv.Itoa(sv.Port)
					break
				}
			}
		}
	}
	if sv.Installed == nil {
		sv.Installed = []string{}
	}
	if err := s.servers.Upsert(sv); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sv)
}

// validServerID is the ids WayHop makes ("srv-" and the host): one is a segment of the address that
// deletes the server, so a "/", a space or a lone dot would make a record nothing can remove.
var validServerID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,299}$`)

// savedServerProblem fills in what a saved server may leave out (port 22, root, the host as its name)
// and says what is wrong with the rest, "" when nothing is. The form and a backup go through it alike: a
// backup's servers used to be stored as they came.
func savedServerProblem(sv *serverstore.Server) string {
	if !netdiag.ValidTarget(sv.Host) {
		return "enter a valid host or IP"
	}
	if sv.User != "" && !netdiag.ValidTarget(sv.User) {
		return "enter a valid SSH user"
	}
	if sv.Port == 0 {
		// 0 means "not supplied": the panel sends `parseInt(field) || 22`, and an imported
		// config may omit the field entirely. Default it before the range check below, so
		// an absent port stays a convenience rather than becoming a validation error.
		sv.Port = 22
	}
	if sv.Port < 1 || sv.Port > 65535 {
		// Host and user are validated above; the port was not, so anything an int could hold
		// was stored verbatim — -1, 65536 and 4294967296 all came back 200 "Server saved".
		// Nothing downstream re-checks it either, so the first sign of trouble was a dial
		// failing much later, during provisioning, with an error that named neither the field
		// nor the value. Reject it where the user can still see which field is wrong.
		return "enter an SSH port between 1 and 65535"
	}
	if sv.ID != "" && !validServerID.MatchString(sv.ID) {
		return "the server's id may hold letters, digits, dots, dashes and underscores only"
	}
	if sv.User == "" {
		sv.User = "root"
	}
	if sv.Name == "" {
		sv.Name = sv.Host
	}
	return ""
}

func (s *Server) handleDeleteServer(w http.ResponseWriter, r *http.Request) {
	if err := s.servers.Delete(r.PathValue("id")); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": r.PathValue("id")})
}

// handleServerOptions returns the catalog of provisionable protocols + details.
func (s *Server) handleServerOptions(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, initserver.Options())
}

// handleServerJob returns a running/finished job snapshot for the smart console.
func (s *Server) handleServerJob(w http.ResponseWriter, r *http.Request) {
	j, ok := s.jobs.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "job not found")
		return
	}
	// The harden-keys job stores the freshly generated root SSH private key in its
	// Result, so the snapshot is credential-bearing — keep it out of any browser/
	// proxy cache, matching backup.go / config.go / subscription.go.
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, j.Snapshot())
}

// ---- reachability + script preview (unchanged behaviour) ----

func (s *Server) handleServerCheck(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Host string `json:"host"`
		Port int    `json:"port"`
	}
	if err := decodeJSONBody(r.Body, &b); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if b.Port == 0 {
		b.Port = 22
	}
	if !netdiag.ValidTarget(b.Host) {
		writeErr(w, http.StatusBadRequest, "enter a valid host or IP")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	// Ping and the port probe run side by side: one after the other, a dead host took the ping
	// timeout plus the 8 s connect (about 12 s) to say so, and the panel sat on "Checking…" for all of
	// it. Together the answer comes as soon as the slower of the two gives up.
	portCh := make(chan bool, 1)
	go func() { portCh <- netdiag.DialPort(b.Host, b.Port, 8*time.Second) }()
	ping := netdiag.Ping(ctx, b.Host, 2)
	portOpen := <-portCh
	writeJSON(w, http.StatusOK, map[string]any{
		"reachable": ping.Ok || portOpen,
		"ping_ok":   ping.Ok,
		"ping_ms":   ping.AvgMs,
		"port":      b.Port,
		"port_open": portOpen,
	})
}

func (s *Server) handleServerScript(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Protocols []string `json:"protocols"`
		Host      string   `json:"host"`
	}
	if err := decodeJSONBody(r.Body, &b); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if len(b.Protocols) == 0 {
		writeErr(w, http.StatusBadRequest, "pick at least one protocol")
		return
	}
	for _, p := range b.Protocols {
		if !initserver.ValidOption(p) {
			writeErr(w, http.StatusBadRequest, "unknown option: "+p)
			return
		}
	}
	if b.Host != "" && !netdiag.ValidTarget(b.Host) {
		writeErr(w, http.StatusBadRequest, "enter a valid host or IP")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"script": initserver.BuildScriptPinned(b.Protocols, b.Host, s.singBoxPin(r.Context(), ""), s.config().Updater.Mirrors...)})
}

// ---- provisioning (job-based, with smart console) ----

type provisionReq struct {
	ServerID  string   `json:"server_id"`
	Name      string   `json:"name"`
	Host      string   `json:"host"`
	Port      int      `json:"port"`
	User      string   `json:"user"`
	Password  string   `json:"password"`
	Key       string   `json:"key"`
	Sudo      string   `json:"sudo_password"`
	HostKey   string   `json:"host_key"` // the fingerprint confirmed in the panel (handleServerHostKey)
	Protocols []string `json:"protocols"`
}

// handleServerProvision starts a provisioning job and returns its id immediately;
// the UI polls /api/server/job/{id} for the smart console. Credentials are used
// for this request only and never stored.
func (s *Server) handleServerProvision(w http.ResponseWriter, r *http.Request) {
	var b provisionReq
	if err := decodeJSONBody(r.Body, &b); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if b.ServerID != "" {
		if sv, ok := s.servers.Get(b.ServerID); ok {
			b.Host, b.Port, b.User = savedAddress(sv, b.Port, b.User)
			if b.Name == "" {
				b.Name = sv.Name
			}
		}
	}
	// Validate the SSH user, not just the host: b.User flows verbatim into the ssh argv
	// (user@host), so a leading-hyphen user like "-oProxyCommand=…" would be reparsed by ssh
	// as an option and run a command before auth (argument injection, CWE-88 → RCE as the
	// daemon uid). ValidTarget's leading-char class excludes '-'. This matches the invariant
	// resolveHardenTarget already enforces for the other SSH handlers (harden/lockdown/etc.).
	if !netdiag.ValidTarget(b.Host) || b.User == "" || !netdiag.ValidTarget(b.User) {
		writeErr(w, http.StatusBadRequest, "a valid host and SSH user are required")
		return
	}
	if len(b.Protocols) == 0 {
		writeErr(w, http.StatusBadRequest, "pick at least one option to set up")
		return
	}
	for _, p := range b.Protocols {
		if !initserver.ValidOption(p) {
			writeErr(w, http.StatusBadRequest, "unknown option: "+p)
			return
		}
	}
	if b.Port == 0 {
		b.Port = 22
	}
	s.startServerJob(w, b.Host, "provision", b.ServerID, func(job *initserver.Job) { s.runProvision(job, b) })
}

// startServerJob starts a job that changes a server and answers with its id. While another one is at work there
// the answer is 409 with the id and kind of that one: a panel that was closed or reloaded meanwhile shows it.
func (s *Server) startServerJob(w http.ResponseWriter, host, kind, serverID string, run func(*initserver.Job)) {
	job, busy := s.jobs.NewOn(hostForm(host), kind, serverID)
	if busy != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "WayHop is still working on this server; wait until it is done", "job_id": busy.ID(), "kind": busy.Snapshot().Kind})
		return
	}
	go run(job)
	writeJSON(w, http.StatusOK, map[string]any{"job_id": job.ID()})
}

// A small server builds AmneziaWG's kernel module for minutes, and a new one may first finish its own updates.
const (
	setUpLimit  = 15 * time.Minute
	updateLimit = 10 * time.Minute
)

// runProvision drives the connect -> install -> create-client -> add-to-Connections
// -> test pipeline, narrating each step into the job's console.
func (s *Server) runProvision(job *initserver.Job, b provisionReq) {
	ctx, cancel := context.WithTimeout(context.Background(), setUpLimit)
	defer cancel()
	defer func() {
		if rec := recover(); rec != nil {
			job.Fail("internal error", fmt.Sprintf("%v", rec))
			job.Finish(false, nil)
		}
	}()

	name := b.Name
	if name == "" {
		name = b.Host
	}
	job.Logf("Provisioning %s (%s) — %s", name, b.Host, strings.Join(protoNames(b.Protocols), ", "))

	var output string
	if s.config().Demo {
		output = s.provisionDemo(job, b)
	} else {
		var ok bool
		output, ok = s.provisionReal(ctx, job, b)
		if !ok {
			job.Finish(false, nil)
			return
		}
	}

	// Each config is attributed to its protocol by the WR_PROTO marker the script
	// prints — never paired by position (a failed protocol would shift the index).
	configs := initserver.ExtractTagged(output)
	// Links for people (a tg://proxy for Telegram) are handed back, never imported as connections.
	links := initserver.ExtractShareLinks(output)
	if len(configs) == 0 && len(links) == 0 {
		job.Start("Read client configs")
		job.Fail("the installer returned no client config", "Check the install step output above — a protocol may have failed to install.")
		job.Finish(false, nil)
		return
	}

	// What comes back is the server's word, and a server can be someone else's by now: one connection or
	// link for each protocol asked for, to this very host, and never over a connection to another one.
	configs, links = s.askedOnly(job, b, configs, links)

	added := []string{}       // endpoint ids created (for the job result + count)
	addedProtos := []string{} // protocol ids that ACTUALLY provisioned (config parsed + imported)
	for _, tc := range configs {
		label := initserver.OptionName(tc.Proto)
		job.Start("Create client: " + label)
		ep, err := importer.Parse(tc.Config)
		if err != nil {
			// Do NOT surface err.Error() here: importer.Parse (and the url.Parse it
			// wraps) embed the raw share link verbatim via fmt.Errorf("parse %q", raw),
			// so the error string carries the live UUID/password/host. That would land
			// unredacted in the job console + snapshot (redactSecrets only scrubs the
			// WR_CLIENT_CONFIG= marker lines on the raw-output echo, not this branch).
			// Surface only the scheme (public protocol name) plus a generic reason.
			job.Fail("could not parse the "+label+" client config", sanitizeLinkErr(tc.Config))
			continue
		}
		if !sameHost(ep.Server, b.Host) {
			job.Fail("the "+label+" client config names another server", "The server answered with a connection to "+strconv.Quote(ep.Server)+" instead of itself. It was not added; check that server.")
			continue
		}
		ep.ID = s.freeEndpointID(*ep)
		ep.Name = name + " · " + label
		// The installer's self-signed certificate is checked by the pins it printed beside the link,
		// not accepted unchecked; a pin that is not a SHA-256 hash was left out, and is said so.
		pinNotes := tc.ApplyPins(ep)
		// The remote end provisioned fine; the question here is whether THIS router can carry the
		// client side. A protocol it cannot run would otherwise be created enabled and only fail at
		// Apply, after a configuration has been built around it. Stored disabled rather than dropped:
		// the server exists and its config is worth keeping, and an operator watching this console can
		// act on a line that says why.
		gateWhy := ""
		if code, why := s.gateEndpoint(ctx, *ep); code != 0 {
			ep.Enabled, ep.Held = false, &model.Hold{}
			gateWhy = why
		}
		if err := s.store.UpsertEndpoint(*ep); err != nil {
			job.Fail("could not add "+label+" to Connections", err.Error())
			continue
		}
		job.OK("added “" + ep.Name + "” to Connections (" + ep.Server + ":" + itoa(ep.Port) + ")")
		for _, n := range pinNotes {
			job.Logf("%s", n)
		}
		if gateWhy != "" {
			job.Logf("kept disabled — %s", gateWhy)
		}
		added = append(added, ep.ID)
		addedProtos = append(addedProtos, tc.Proto)

		job.Start("Test " + label)
		if s.config().Demo {
			time.Sleep(350 * time.Millisecond)
			job.OK("reachable — 42 ms (simulated)")
		} else {
			testEndpointReachability(ctx, job, *ep)
		}
	}

	shareLinks := []map[string]string{}
	for _, l := range links {
		label := initserver.OptionName(l.Proto)
		job.Start("Link: " + label)
		job.OK("ready — open it on the phone; it is in the result below, not in Connections")
		sl := map[string]string{"proto": l.Proto, "name": label, "link": l.Link}
		// The panel is usually on a computer and Telegram on a phone: the camera takes the link.
		if q, err := qr.Encode(l.Link); err == nil {
			sl["qr_svg"] = q.SVG()
		}
		shareLinks = append(shareLinks, sl)
		addedProtos = append(addedProtos, l.Proto)
	}

	// Record/refresh the saved server for redundancy + future re-use. Mark only
	// the protocols that ACTUALLY provisioned (not every requested one), so the
	// servers list never claims a protocol whose install failed.
	s.saveProvisionedServer(job, b, addedProtos)

	// The requested list and the delivered one are different things; name both for what they are.
	ok, partial := provisionVerdict(len(b.Protocols), len(addedProtos))
	job.Finish(ok, map[string]any{
		"server_id":             serverIDFor(b),
		"added_endpoints":       added,
		"requested_protocols":   b.Protocols,
		"provisioned_protocols": addedProtos,
		"share_links":           shareLinks,
		"partial":               partial,
	})
}

// provisionVerdict decides how a provisioning run should be reported.
//
// Reporting OK whenever a single protocol came up would render a plain "Done — client added to
// Connections" for a run that asked for three and got one, with only the console saying otherwise. A run that delivered part of what was asked for is
// neither a success nor a failure, and the summary has to be able to say so — the same rule as a
// connection check that could not run the engine.
func provisionVerdict(requested, provisioned int) (ok, partial bool) {
	if provisioned == 0 {
		return false, false // nothing was delivered; this is a failure, not a partial result
	}
	return true, provisioned < requested
}

func (s *Server) provisionReal(ctx context.Context, job *initserver.Job, b provisionReq) (string, bool) {
	job.Start("Connect to " + b.Host)
	if !netdiag.DialPort(b.Host, b.Port, 8*time.Second) {
		job.Fail("SSH port "+itoa(b.Port)+" is not reachable",
			"Confirm the server is up, the port is right, and no firewall blocks it. Use Check reachability first.")
		return "", false
	}
	job.OK("SSH port " + itoa(b.Port) + " open")

	job.Start("Install " + strings.Join(protoNames(b.Protocols), " + "))
	script := initserver.BuildScriptPinned(b.Protocols, b.Host, s.singBoxPin(ctx, ""), s.config().Updater.Mirrors...)
	creds := initserver.Creds{Host: b.Host, Port: b.Port, User: b.User, Password: b.Password, Key: b.Key, SudoPassword: b.Sudo, KnownHostsFile: s.sshKnownHostsPath(), HostKey: b.HostKey}
	out, ran, err := initserver.ProvisionRoot(ctx, creds, script)
	if !ran {
		job.Fail(noSignIn, "Enter the SSH password or key, or use Preview script and run it on the server yourself.")
		job.Logf("one-liner: %s", initserver.OneLiner(creds))
		return "", false
	}
	if signInStopped(job, err) {
		return "", false
	}
	if tl := tail(redactSecrets(out), 1200); tl != "" {
		job.Output(tl)
	}
	if detail, hint := cutShort(err); detail != "" {
		job.Fail(detail, hint)
		return out, true // what was set up before that has printed its config
	}
	if err != nil {
		why := initserver.StopReason(redactSecrets(out))
		if why == "" {
			why = "Review the output above. Common causes: a blocked apt mirror/PPA, no outbound internet, or insufficient privileges (need root)."
		}
		job.Fail("the installer reported an error", why)
		return out, true // keep going only if configs were still printed
	}
	job.OK("installer finished")
	return out, true
}

// hardenKeyKept is how long a generated key stays readable in its job: long enough to download it.
const hardenKeyKept = 15 * time.Minute

// askedOnly keeps the first config and the first link of each protocol the setup asked for. 4 MiB of
// installer output holds tens of thousands of short links, each with a QR code or a profile write.
func (s *Server) askedOnly(job *initserver.Job, b provisionReq, configs []initserver.TaggedConfig, links []initserver.ShareLink) ([]initserver.TaggedConfig, []initserver.ShareLink) {
	seen, dropped := map[string]bool{}, 0
	wanted := func(kind, proto string) bool {
		if !slices.Contains(b.Protocols, proto) || seen[kind+proto] {
			dropped++
			return false
		}
		seen[kind+proto] = true
		return true
	}
	configs = slices.DeleteFunc(slices.Clone(configs), func(c initserver.TaggedConfig) bool { return !wanted("config ", c.Proto) })
	links = slices.DeleteFunc(slices.Clone(links), func(l initserver.ShareLink) bool { return !wanted("link ", l.Proto) })
	if dropped > 0 {
		job.Logf("%d more connection(s) in the server's answer were not asked for and were left out", dropped)
	}
	return configs, links
}

// hostForm is the one spelling of a host: case, a trailing dot, an IPv6 address's brackets and form.
func hostForm(h string) string {
	h = strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(h), "[]"), "."))
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	return h
}

func sameHost(a, b string) bool { return hostForm(a) == hostForm(b) }

// freeEndpointID is ep's id, or the next free one when the id belongs to a connection to another server:
// ids are made of the host with every other character turned into a dash, so vpn-a.example and
// vpn.a.example share one, and storing would replace the other server's connection in every group and list.
func (s *Server) freeEndpointID(ep model.Endpoint) string {
	taken := map[string]string{}
	for _, e := range s.store.Profile().Endpoints {
		taken[e.ID] = e.Server
	}
	id := ep.ID
	for n := 2; ; n++ {
		if server, has := taken[id]; !has || sameHost(server, ep.Server) {
			return id
		}
		id = ep.ID + "-" + strconv.Itoa(n)
	}
}

// provisionDemo simulates the whole pipeline (no SSH) so the flow + console can be
// exercised without a real server. It returns synthetic installer output.
func (s *Server) provisionDemo(job *initserver.Job, b provisionReq) string {
	host := b.Host
	job.Start("Connect to " + host)
	time.Sleep(300 * time.Millisecond)
	job.OK("SSH port " + itoa(b.Port) + " open (simulated)")

	job.Start("Install " + strings.Join(protoNames(b.Protocols), " + "))
	job.Logf("(demo) skipping real SSH — synthesizing a successful install")
	time.Sleep(500 * time.Millisecond)
	job.OK("installer finished (simulated)")

	var sb strings.Builder
	for _, p := range b.Protocols {
		switch p {
		case initserver.ProtoReality:
			sb.WriteString("WR_PROTO=vless-reality\n")
			sb.WriteString("WR_CLIENT_CONFIG=vless://11111111-2222-3333-4444-555555555555@" + host +
				":443?security=reality&sni=www.microsoft.com&fp=chrome&pbk=DemoPublicKey0000000000000000000000000000000&sid=abcd1234&flow=xtls-rprx-vision&type=tcp#wayhop-server\n")
		case initserver.ProtoAmneziaWG:
			conf := "[Interface]\nPrivateKey = DEMOclientPrivateKey00000000000000000000000=\nAddress = 10.13.13.2/32\nDNS = 1.1.1.1\nJc = 4\nJmin = 40\nJmax = 70\nS1 = 0\nS2 = 0\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\n[Peer]\nPublicKey = DEMOserverPublicKey00000000000000000000000=\nEndpoint = " + host + ":51820\nAllowedIPs = 0.0.0.0/0"
			sb.WriteString("WR_PROTO=amneziawg\n")
			sb.WriteString("WR_CLIENT_CONFIG_B64=" + b64(conf) + "\n")
		case initserver.ProtoMTProto:
			sb.WriteString("WR_PROTO=mtproto\n")
			sb.WriteString(initserver.ShareLinkMarker + "tg://proxy?server=" + host + "&port=8449&secret=ee0123456789abcdef0123456789abcdef7777772e62696e672e636f6d\n")
		}
	}
	return sb.String()
}

// saveProvisionedServer records or refreshes the saved server. Two things it must not do: merge
// OUTSIDE the store lock, and swallow the write error.
//
// A Get -> mergeStrings -> Upsert with the store unlocked in between would let two jobs provisioning
// different protocols on the same host both read the old list, and the later Upsert would drop the
// other one's protocol, so the servers list would under-claim what is installed. Patch does the same
// read-modify-write INSIDE the store mutex, with the persist-then-commit and deep-clone the store
// already implements. On a host the list does not know yet, a miss followed by a separate create would
// be two lock acquisitions, and the create replaces the whole record, so two first provisions would
// lose a protocol the same way. PatchOrCreate finds or creates under that one hold.
//
// A discarded error would be the job handing back a server_id for a record that does not exist:
// the store persists before it commits, so a failed write leaves the server missing from disk AND
// memory, while the panel offers to harden a server it cannot resolve. Say so instead.
func (s *Server) saveProvisionedServer(job *initserver.Job, b provisionReq, installedProtos []string) {
	id := serverIDFor(b)
	var name string
	created, err := s.servers.PatchOrCreate(id, serverstore.Server{CreatedAt: time.Now().UTC().Format(time.RFC3339)},
		func(sv *serverstore.Server) {
			sv.Name = util.FirstNonEmpty(b.Name, sv.Name, b.Host)
			sv.Host, sv.Port, sv.User = b.Host, b.Port, b.User
			sv.Installed = mergeStrings(sv.Installed, installedProtos)
			sv.LastJob = job.ID()
			name = sv.Name
		})
	if err == nil && created {
		job.Logf("saved “%s” to your servers list", name)
	}
	if err != nil {
		job.Fail("could not save this server to your servers list",
			"The connections were imported and work; only the servers-list entry failed to write. Check free space on the router, then add the server again from Servers.")
	}
}

// ---- the server's host key, before anything is sent to it ----

// noSignIn is a job started with neither a password nor a key.
const noSignIn = "nothing to sign in with"

// hostKeyStopped reports a sign-in that ended at the server's host key. The panel asks about the key
// before it starts a job, so this is a key that changed in between, or a caller that did not ask.
func hostKeyStopped(job *initserver.Job, err error) bool {
	var hk *initserver.HostKeyError
	if !errors.As(err, &hk) {
		return false
	}
	for _, k := range hk.Known {
		job.Logf("host key before: %s %s", k.Type, k.Fingerprint)
	}
	job.Logf("host key now: %s %s", hk.Seen.Type, hk.Seen.Fingerprint)
	if len(hk.Known) > 0 {
		job.Fail("the server's host key has changed", "Nothing was sent to it. Start again and compare the key: go on only if the server was reinstalled.")
	} else {
		job.Fail("the server's host key is not confirmed", "Nothing was sent to it. Start again and confirm the key.")
	}
	return true
}

// signInStopped reports a sign-in that did not get in, each reason in its own words, and says whether
// that is what err was.
func signInStopped(job *initserver.Job, err error) bool {
	switch {
	case hostKeyStopped(job, err):
	case errors.Is(err, initserver.ErrSignInRefused):
		job.Fail("the server refused the sign-in", "Check the user name and the password or key. Many servers do not let root in with a password.")
	case errors.Is(err, initserver.ErrNoAnswer):
		job.Fail("no SSH server answered", "Confirm the server is up, the port is right, and no firewall blocks it. Use Check reachability first.")
	case errors.Is(err, initserver.ErrKeyLocked):
		job.Fail("the private key is protected with a passphrase", "WayHop cannot enter it. Use a key without a passphrase, or the password.")
	case errors.Is(err, initserver.ErrKeyUnreadable):
		job.Fail("the private key could not be read", "Paste the whole private key, from its -----BEGIN line to its -----END line.")
	case errors.Is(err, initserver.ErrNotRoot):
		job.Fail("this user may not act as root on the server", "Sign in as root, or as a user who may use sudo. With a key, also enter the password sudo asks for.")
	default:
		return false
	}
	return true
}

// cutShort says what became of a script that was still at work when the connection to the server ended.
func cutShort(err error) (detail, hint string) {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		detail = "the server did not finish in time"
	case errors.Is(err, initserver.ErrCut):
		detail = "the connection to the server broke off"
	default:
		return "", ""
	}
	return detail, "What is already done stays on the server, so run it again."
}

// handleServerHostKey asks a server for its host key, before the panel sends it anything secret. The
// answer says whether the key is the one on file, a new one, or another one than before; the panel
// shows the last two and sends the confirmed fingerprint back with the sign-in.
func (s *Server) handleServerHostKey(w http.ResponseWriter, r *http.Request) {
	var b hardenReq
	if err := decodeJSONBody(r.Body, &b); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if b.User == "" {
		b.User = "root" // not used: nobody signs in here
	}
	if !s.resolveHardenTarget(&b) {
		writeErr(w, http.StatusBadRequest, "enter a valid host or IP")
		return
	}
	seen, known, err := s.scanHostKey(r.Context(), initserver.Creds{Host: b.Host, Port: b.Port, User: b.User, KnownHostsFile: s.sshKnownHostsPath()})
	if err != nil {
		log.Printf("host key of %s: %v", net.JoinHostPort(b.Host, itoa(b.Port)), err)
		writeErr(w, http.StatusBadGateway, "no SSH server answered: check the address and the port")
		return
	}
	state := "new"
	if slices.Contains(known, seen) {
		state = "known"
	} else if len(known) > 0 {
		state = "changed"
	}
	writeJSON(w, http.StatusOK, map[string]any{"state": state, "host": b.Host, "port": b.Port, "key": seen, "known": known})
}

func (s *Server) scanHostKey(ctx context.Context, c initserver.Creds) (initserver.HostKey, []initserver.HostKey, error) {
	if !s.config().Demo {
		return initserver.ScanHostKey(ctx, c)
	}
	// The demo signs in nowhere: a made-up key, new the first time it is asked for.
	sum := sha256.Sum256([]byte("demo host key " + c.Host))
	k := initserver.HostKey{Type: "ssh-ed25519", Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])}
	if _, asked := s.demoHostKeys.LoadOrStore(net.JoinHostPort(c.Host, itoa(c.Port)), true); asked {
		return k, []initserver.HostKey{k}, nil
	}
	return k, nil, nil
}

// ---- hardening (key install, then gated password lockdown) ----

type hardenReq struct {
	ServerID string `json:"server_id"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	Key      string `json:"key"`
	Sudo     string `json:"sudo_password"` // what sudo asks a user signed in with a key
	HostKey  string `json:"host_key"`      // the fingerprint confirmed in the panel (handleServerHostKey)
}

// savedAddress is where a job for a saved server signs in: at the server's own host, with the port and
// user typed for this run. The saved ones used to win over what was typed, without a word.
func savedAddress(sv serverstore.Server, port int, user string) (string, int, string) {
	if port == 0 {
		port = sv.Port
	}
	return sv.Host, port, util.FirstNonEmpty(user, sv.User)
}

// keepAddress saves the port and user a sign-in just worked with, when they are not the saved ones.
func (s *Server) keepAddress(b hardenReq) {
	sv, ok := s.servers.Get(b.ServerID)
	if !ok || sv.Port == b.Port && sv.User == b.User {
		return
	}
	_ = s.servers.Patch(b.ServerID, func(sv *serverstore.Server) { sv.Port, sv.User = b.Port, b.User })
}

func (s *Server) resolveHardenTarget(b *hardenReq) bool {
	if b.ServerID != "" {
		if sv, ok := s.servers.Get(b.ServerID); ok {
			b.Host, b.Port, b.User = savedAddress(sv, b.Port, b.User)
		}
	}
	if b.Port == 0 {
		b.Port = 22
	}
	return netdiag.ValidTarget(b.Host) && b.User != "" && netdiag.ValidTarget(b.User)
}

// handleServerHardenKeys generates a fresh SSH key on the server, installs the
// public key, and returns the private key in the job result for download.
func (s *Server) handleServerHardenKeys(w http.ResponseWriter, r *http.Request) {
	var b hardenReq
	if err := decodeJSONBody(r.Body, &b); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if !s.resolveHardenTarget(&b) {
		writeErr(w, http.StatusBadRequest, "host and SSH user are required")
		return
	}
	s.startServerJob(w, b.Host, "harden-keys", b.ServerID, func(job *initserver.Job) { s.runHardenKeys(job, b) })
}

func (s *Server) runHardenKeys(job *initserver.Job, b hardenReq) {
	defer func() {
		if rec := recover(); rec != nil {
			job.Fail("internal error", fmt.Sprintf("%v", rec))
			job.Finish(false, nil)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	job.Start("Generate + install SSH key for " + b.User + "@" + b.Host)
	if s.config().Demo {
		time.Sleep(400 * time.Millisecond)
		priv := "-----BEGIN OPENSSH PRIVATE KEY-----\n(demo key — not usable)\n-----END OPENSSH PRIVATE KEY-----\n"
		job.OK("key installed into authorized_keys (simulated)")
		job.Finish(true, map[string]any{"private_key": priv, "public_key": "ssh-ed25519 AAAA...demo wayhop-managed", "filename": keyFilename(b)})
		job.ForgetAfter("private_key", hardenKeyKept)
		return
	}
	creds := initserver.Creds{Host: b.Host, Port: b.Port, User: b.User, Password: b.Password, Key: b.Key, KnownHostsFile: s.sshKnownHostsPath(), HostKey: b.HostKey}
	out, ran, err := initserver.Provision(ctx, creds, initserver.HardenKeysScript(b.User))
	if !ran {
		job.Fail(noSignIn, "Enter the SSH password or key.")
		job.Finish(false, nil)
		return
	}
	if signInStopped(job, err) {
		job.Finish(false, nil)
		return
	}
	priv, pub := initserver.ExtractSSHKey(out)
	if err != nil || priv == "" {
		job.Output(tail(redactSecrets(out), 800))
		job.Fail("key generation failed", "Ensure ssh-keygen exists on the server and the user's home is writable.")
		job.Finish(false, nil)
		return
	}
	job.OK("key installed into authorized_keys")
	job.Logf("DOWNLOAD AND SAVE this key before disabling password login — it is your only way back in.")
	_ = s.servers.Patch(b.ServerID, func(sv *serverstore.Server) { sv.LastJob = job.ID() })
	s.keepAddress(b)
	job.Finish(true, map[string]any{"private_key": priv, "public_key": pub, "filename": keyFilename(b)})
	job.ForgetAfter("private_key", hardenKeyKept)
}

// handleServerLockdown disables SSH password auth (destructive — gated behind the
// UI confirming the key was saved and key-auth works).
func (s *Server) handleServerLockdown(w http.ResponseWriter, r *http.Request) {
	var b hardenReq
	if err := decodeJSONBody(r.Body, &b); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if !s.resolveHardenTarget(&b) {
		writeErr(w, http.StatusBadRequest, "host and SSH user are required")
		return
	}
	if b.Key == "" && !s.config().Demo {
		writeErr(w, http.StatusBadRequest, "lockdown requires the new SSH key (so wayhop can verify key-auth works first)")
		return
	}
	s.startServerJob(w, b.Host, "lockdown", b.ServerID, func(job *initserver.Job) { s.runLockdown(job, b) })
}

func (s *Server) runLockdown(job *initserver.Job, b hardenReq) {
	defer func() {
		if rec := recover(); rec != nil {
			job.Fail("internal error", fmt.Sprintf("%v", rec))
			job.Finish(false, nil)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if s.config().Demo {
		job.Start("Verify key-based login")
		time.Sleep(300 * time.Millisecond)
		job.OK("key-auth works (simulated)")
		job.Start("Disable password authentication")
		time.Sleep(400 * time.Millisecond)
		job.OK("password auth disabled, pubkey enforced (simulated)")
		_ = s.servers.Patch(b.ServerID, func(sv *serverstore.Server) { sv.Hardened = true; sv.LastJob = job.ID() })
		job.Finish(true, map[string]any{"hardened": true})
		return
	}
	creds := initserver.Creds{Host: b.Host, Port: b.Port, User: b.User, Key: b.Key, SudoPassword: b.Sudo, KnownHostsFile: s.sshKnownHostsPath(), HostKey: b.HostKey}

	job.Start("Verify key-based login")
	if _, ran, err := initserver.Provision(ctx, creds, "echo WR_KEY_OK"); !ran || err != nil {
		if hostKeyStopped(job, err) {
			job.Finish(false, nil)
			return
		}
		job.Fail("could not log in with the new key", "Aborting — password login is left ENABLED so you are not locked out. Re-run key install and download the key.")
		job.Finish(false, nil)
		return
	}
	job.OK("key-based login confirmed")

	job.Start("Disable password authentication")
	out, ran, err := initserver.ProvisionRoot(ctx, creds, initserver.HardenLockdownScript)
	if errors.Is(err, initserver.ErrNotRoot) {
		signInStopped(job, err)
		job.Finish(false, nil)
		return
	}
	if !ran || err != nil || !initserver.LockdownConfirmed(out) {
		job.Output(tail(redactSecrets(out), 800))
		job.Fail("could not disable password auth", "sshd may have rejected the change; password login is unchanged. Review the output and harden manually if needed.")
		job.Finish(false, nil)
		return
	}
	job.OK("password auth disabled, pubkey enforced")
	s.keepAddress(b)
	// Seen from outside: what the server offers now, not what its settings say.
	job.Start("Check that no password is accepted")
	switch methods, known := initserver.AuthMethods(ctx, creds); {
	case !known:
		job.OK("the server did not say which sign-ins it offers")
	case slices.Contains(methods, "password") || slices.Contains(methods, "keyboard-interactive"):
		job.Fail("the server still offers a password sign-in", "The settings were written, but the SSH service has not taken them. Restart it on the server (systemctl restart ssh), then run this step again.")
		job.Finish(false, nil)
		return
	default:
		job.OK("only " + strings.Join(methods, ", "))
	}
	// The lockdown ALREADY happened on the server; only its record can still fail. A discarded error
	// here left the panel showing the box as un-hardened while password login was in fact disabled -
	// the operator reads a security state that is not the one in force. The job still succeeded.
	if err := s.servers.Patch(b.ServerID, func(sv *serverstore.Server) { sv.Hardened = true; sv.LastJob = job.ID() }); err != nil {
		job.Logf("note: password auth IS disabled on the server, but recording it in your servers list failed (%v) - the entry may still show “not hardened”", err)
	}
	job.Finish(true, map[string]any{"hardened": true})
}

// ---- per-server binary versions (check + update) ----

// serverBinUpdateReq is a hardenReq (creds + server_id) plus the binary to update.
type serverBinUpdateReq struct {
	hardenReq
	Binary  string `json:"binary"`  // singbox | awg
	Version string `json:"version"` // target x.y.z (required for github-managed)
	Confirm bool   `json:"confirm"` // explicit gate (update is destructive)
}

// handleServerCheckVersions probes a provisioned server's binary versions over SSH
// (read-only) and compares the GitHub-managed ones to the latest release.
func (s *Server) handleServerCheckVersions(w http.ResponseWriter, r *http.Request) {
	var b hardenReq
	if err := decodeJSONBody(r.Body, &b); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if !s.resolveHardenTarget(&b) {
		writeErr(w, http.StatusBadRequest, "host and SSH user are required")
		return
	}
	job := s.jobs.New("check-versions", b.ServerID)
	go s.runCheckVersions(job, b)
	writeJSON(w, http.StatusOK, map[string]any{"job_id": job.ID()})
}

func (s *Server) runCheckVersions(job *initserver.Job, b hardenReq) {
	defer func() {
		if rec := recover(); rec != nil {
			job.Fail("internal error", fmt.Sprintf("%v", rec))
			job.Finish(false, nil)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	job.Start("Read installed versions on " + b.Host)
	if s.config().Demo {
		time.Sleep(400 * time.Millisecond)
		job.OK("read sing-box + AmneziaWG (simulated)")
		job.Finish(true, map[string]any{"binaries": demoServerBinaries(), "arch": "x86_64", "curl": true})
		return
	}
	creds := initserver.Creds{Host: b.Host, Port: b.Port, User: b.User, Password: b.Password, Key: b.Key, KnownHostsFile: s.sshKnownHostsPath(), HostKey: b.HostKey}
	out, ran, err := initserver.Provision(ctx, creds, initserver.VersionCheckScript())
	if !ran {
		job.Fail(noSignIn, "Enter the SSH password or key.")
		job.Finish(false, nil)
		return
	}
	if signInStopped(job, err) {
		job.Finish(false, nil)
		return
	}
	if err != nil || !initserver.VerCheckRan(out) {
		job.Output(tail(redactSecrets(out), 800))
		job.Fail("couldn't read versions over SSH", "Verify the credentials and that the server is reachable.")
		job.Finish(false, nil)
		return
	}
	s.keepAddress(b)
	found := initserver.ExtractVersions(out)
	binaries := s.resolveBinaryVersions(ctx, found)
	if len(binaries) == 0 {
		job.OK("no managed binaries found on the server")
	} else {
		if found["curl"] == "0" {
			job.Output("⚠ curl not found on the server — sing-box binary updates require curl")
		}
		job.OK(versionsSummary(binaries))
	}
	_ = s.servers.Patch(b.ServerID, func(sv *serverstore.Server) { sv.LastJob = job.ID() })
	job.Finish(true, map[string]any{"binaries": binaries, "arch": found["arch"], "curl": found["curl"] == "1"})
}

// resolveBinaryVersions turns the raw probe markers into UI rows: parsed installed
// version + (for GitHub-managed binaries) the latest release + an update flag.
func (s *Server) resolveBinaryVersions(ctx context.Context, found map[string]string) []map[string]any {
	rows := make([]map[string]any, 0, len(initserver.ServerBinaries))
	for _, b := range initserver.ServerBinaries {
		raw, ok := found[b.Key]
		if !ok {
			continue // not installed on this server
		}
		installed := updater.ParseVersion(raw)
		if installed == "" {
			installed = strings.TrimSpace(raw)
		}
		row := map[string]any{"key": b.Key, "name": b.Name, "managed": b.Managed, "installed": installed}
		if b.Managed == "github" && b.Repo != "" {
			if rel, err := s.updater.Latest(updater.ForServer(ctx), updater.Engine{Repo: b.Repo}); err == nil && rel.Tag != "" {
				row["latest"] = updater.ParseVersion(rel.Tag)
				row["latest_tag"] = rel.Tag
				row["update_available"] = updater.Newer(raw, rel.Tag)
			} else {
				row["latest_error"] = "couldn't reach GitHub"
			}
		} else {
			row["note"] = "managed by apt — Update runs an apt upgrade"
		}
		rows = append(rows, row)
	}
	return rows
}

// handleServerUpdateBinary updates one binary on a provisioned server over SSH.
// DESTRUCTIVE (briefly restarts the endpoint) — gated behind an explicit confirm.
func (s *Server) handleServerUpdateBinary(w http.ResponseWriter, r *http.Request) {
	var b serverBinUpdateReq
	if err := decodeJSONBody(r.Body, &b); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if !s.resolveHardenTarget(&b.hardenReq) {
		writeErr(w, http.StatusBadRequest, "host and SSH user are required")
		return
	}
	if _, ok := initserver.UpdateScriptFor(b.Binary, b.Version); !ok {
		writeErr(w, http.StatusBadRequest, "unknown binary")
		return
	}
	if b.Binary == "singbox" && updater.ParseVersion(b.Version) == "" {
		writeErr(w, http.StatusBadRequest, "a target version (x.y.z) is required for sing-box")
		return
	}
	if !b.Confirm && !s.config().Demo {
		writeErr(w, http.StatusBadRequest, "update must be explicitly confirmed")
		return
	}
	s.startServerJob(w, b.Host, "update-binary", b.ServerID, func(job *initserver.Job) { s.runUpdateServerBinary(job, b) })
}

func (s *Server) runUpdateServerBinary(job *initserver.Job, b serverBinUpdateReq) {
	defer func() {
		if rec := recover(); rec != nil {
			job.Fail("internal error", fmt.Sprintf("%v", rec))
			job.Finish(false, nil)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), updateLimit)
	defer cancel()
	name := b.Binary
	for _, sb := range initserver.ServerBinaries {
		if sb.Key == b.Binary {
			name = sb.Name
		}
	}
	job.Start("Update " + name + " on " + b.Host)
	if s.config().Demo {
		time.Sleep(600 * time.Millisecond)
		job.OK(name + " updated" + verSuffix(b.Version) + " (simulated)")
		job.Finish(true, map[string]any{"binary": b.Binary, "new_version": updater.ParseVersion(b.Version)})
		return
	}
	script, _ := initserver.UpdateScriptFor(b.Binary, b.Version, s.config().Updater.Mirrors...)
	if b.Binary == "singbox" {
		script = initserver.UpdateSingBoxScriptPinned(b.Version, s.singBoxPin(ctx, b.Version), s.config().Updater.Mirrors...)
	}
	creds := initserver.Creds{Host: b.Host, Port: b.Port, User: b.User, Password: b.Password, Key: b.Key, SudoPassword: b.Sudo, KnownHostsFile: s.sshKnownHostsPath(), HostKey: b.HostKey}
	job.Logf("the current binary is backed up as <path>.wayhop.bak on the server before the swap")
	out, ran, err := initserver.ProvisionRoot(ctx, creds, script)
	if !ran {
		job.Fail(noSignIn, "Enter the SSH password or key.")
		job.Finish(false, nil)
		return
	}
	if signInStopped(job, err) {
		job.Finish(false, nil)
		return
	}
	okUp, newVer := initserver.UpdateConfirmed(out)
	if err != nil || !okUp {
		job.Output(tail(redactSecrets(out), 1200))
		detail, hint := cutShort(err)
		if detail == "" {
			detail, hint = "the update did not confirm success", "The service may not have restarted; a .wayhop.bak of the old binary is on the server. Review the output."
		}
		job.Fail(detail, hint)
		job.Finish(false, nil)
		return
	}
	job.OK(name + " → " + updater.ParseVersion(newVer))
	_ = s.servers.Patch(b.ServerID, func(sv *serverstore.Server) { sv.LastJob = job.ID() })
	s.keepAddress(b.hardenReq)
	job.Finish(true, map[string]any{"binary": b.Binary, "new_version": updater.ParseVersion(newVer)})
}

// versionsSummary is the one-line step result for a version check.
func versionsSummary(binaries []map[string]any) string {
	upd := 0
	for _, b := range binaries {
		if v, _ := b["update_available"].(bool); v {
			upd++
		}
	}
	if upd == 0 {
		return fmt.Sprintf("%d binary(ies) checked — all up to date", len(binaries))
	}
	return fmt.Sprintf("%d binary(ies) checked — %d update(s) available", len(binaries), upd)
}

func verSuffix(v string) string {
	if x := updater.ParseVersion(v); x != "" {
		return " → " + x
	}
	return ""
}

func demoServerBinaries() []map[string]any {
	return []map[string]any{
		{"key": "singbox", "name": "sing-box", "managed": "github", "installed": "1.12.8", "latest": "1.12.17", "latest_tag": "v1.12.17", "update_available": true},
		{"key": "awg", "name": "AmneziaWG", "managed": "apt", "installed": "1.0.20240306", "note": "managed by apt — Update runs an apt upgrade"},
	}
}

// ---- helpers ----

func testEndpointReachability(ctx context.Context, job *initserver.Job, ep model.Endpoint) {
	ping := netdiag.Ping(ctx, ep.Server, 2)
	port := netdiag.DialPort(ep.Server, ep.Port, 6*time.Second)
	switch {
	case port:
		job.OK("reachable — port " + itoa(ep.Port) + " open" + pingSuffix(ping))
	case ping.Ok:
		job.OK("host reachable" + pingSuffix(ping) + " (UDP port can't be probed directly)")
	default:
		job.Fail("endpoint not reachable yet", "The client was saved, but "+ep.Server+":"+itoa(ep.Port)+" did not respond. Give the server a moment, then Test it from Connections.")
	}
}

func pingSuffix(p netdiag.PingResult) string {
	if p.Ok && p.AvgMs >= 0 {
		return fmt.Sprintf(" · ping %.0f ms", p.AvgMs)
	}
	return ""
}

func protoNames(ids []string) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, initserver.OptionName(id))
	}
	return out
}

func serverIDFor(b provisionReq) string {
	if b.ServerID != "" {
		return b.ServerID
	}
	return "srv-" + slug(b.Host)
}

func keyFilename(b hardenReq) string {
	return "wayhop-" + slug(b.Host) + "-ed25519"
}

func slug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteRune('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func mergeStrings(a, b []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range append(append([]string{}, a...), b...) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func itoa(n int) string { return fmt.Sprintf("%d", n) }

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "…" + s[len(s)-n:]
}

// redactSecrets blanks the marker lines that carry credential material — client
// share links/configs and the generated SSH private key — before raw installer
// output is echoed to the job console, so a secret never lands in the console log
// on a failure path. The configs are still imported and the key still handed back
// through the structured job result; only the raw-output echo is scrubbed.
func redactSecrets(out string) string {
	lines := strings.Split(out, "\n")
	for i, ln := range lines {
		for _, m := range []string{"WR_CLIENT_CONFIG=", "WR_CLIENT_CONFIG_B64=", "WR_SSH_KEY_B64=", initserver.ShareLinkMarker} {
			if strings.HasPrefix(strings.TrimSpace(ln), m) {
				lines[i] = m + "<redacted>"
				break
			}
		}
	}
	return strings.Join(lines, "\n")
}

// sanitizeLinkErr renders a client share-link parse failure WITHOUT leaking the
// link itself. importer.Parse wraps the raw link into its error via
// fmt.Errorf("parse %q", raw) (and net/url does the same), so err.Error() carries
// the live UUID/password/host. Only the scheme is named — a public protocol name,
// never a secret, and only when a clean scheme token actually precedes "://" — so
// the credential body after "://" never reaches the job console/snapshot.
func sanitizeLinkErr(raw string) string {
	if i := strings.Index(raw, "://"); i > 0 {
		scheme := raw[:i]
		if scheme != "" && len(scheme) <= 12 && !strings.ContainsAny(scheme, " \t\r\n") {
			return "the " + scheme + " share link could not be parsed — check the install output above"
		}
	}
	return "the client config could not be parsed — check the install output above"
}

func b64(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}
