// page-diagnostics.js — route-scoped chunk for the diagnostics page.
//
// Loaded by loadChunk() the first time that route is opened, NOT from index.html, so its bytes
// stay out of the initial payload the perf budget measures. A classic script, like app.js: these
// declarations become globals and app.js has already defined el/t/api/state by the time this runs.
//
// Everything here is reachable ONLY from this page's renderer — attributed by walking the call
// graph from every render* entry point, counting an identifier anywhere in a body (strings
// included) as a reference, so the shared set is over-estimated and this set is not.
//
// The battery itself lives here: the client-side checks, the report builder and renderDiagnostics
// moved out of app.js when the initial payload ran out of room. PAGES.diagnostics therefore binds
// its renderer lazily — the name resolves when the route is opened, not when app.js is parsed.

// CHECKS maps an id to its client-side thunk. time/ipv6/dns/offload/pbr_kernel are NOT
// here — they fold in from the backend /api/healthcheck call (see HC_BACKEND). This
// single map drives BOTH the full battery run and a single-row re-check.
const CHECKS = { core: chkCore, internet: chkInternet, tunnels: chkTunnels, censored: chkCensored, exit: chkExit, services: chkServices, system: chkSystem, log: chkLog };
const HC_BACKEND = ["time", "ipv6", "dns", "offload", "pbr_kernel", "endpoint_reach"];
// Rows this chunk adds beyond app.js's fixed HC_ORDER. They are named here (HC_LABEL is app.js's
// object; extending it from the chunk keeps the eager payload as it was) and batteryIds counts and
// lists them from the start, so a row that is still running shows as checking, not as nothing, and
// "Checking… n/m" cannot reach m while one is still out (QA-040).
HC_LABEL.services = L("Services through each exit");
// The daemon names a row by its result (internal/server/healthtitle.go): a warn or fail is titled by
// the problem, a row that did not run by its topic. Those titles reach the page as data and are put
// through t() at render, so they are listed here to be seen by the translation gate.
const HC_SERVER_TITLES = [L("Router clock is off"), L("Router clock"), L("Some VPN servers are unreachable"), L("VPN servers are unreachable"), L("VPN servers"),
  L("Connection-tracking table is filling up"), L("Connection-tracking table"), L("Router storage is low"), L("Router storage"),
  L("the router's DNS is not connected to WayHop's resolver"), L("WayHop's resolver gets no answer from its DNS servers"),
  L("Check the tunnel these servers are asked through, or choose other servers on the DNS page."),
  L("WayHop tries again by itself. Until then the router asks its own DNS servers, and the provider can read the names."),
  L("Some LAN clients bypass the router's DNS"), L("LAN clients and the router's DNS"),
  L("Failover groups are shallower than they look"), L("Failover group depth"),
  L("IPv6 does not work where it is routed"), L("IPv6 where it is routed"),
  L("Some routing lists are not in force"), L("Routing lists"), L("Source-routing interfaces are missing"), L("Source-routing interfaces"),
  L("WayHop's KeeneticOS tunnels were changed"), L("WayHop's KeeneticOS tunnels"),
  L("WAN uplink differs from the applied plane"), L("WAN uplink"),
  L("sing-box build lacks support for your endpoints"), L("sing-box build"),
  L("Subscription auto-refresh has problems"), L("Subscription auto-refresh"),
  L("Router firmware"), L("checked on OpenWrt only"), L("the firmware version was not recognised"),
  L("OpenWrt {0}: any device in the home network can take over this router through its own web page (LuCI)"),
  L("OpenWrt {0} gets no more security fixes"), L("OpenWrt {0} lacks security fixes that are already out"), L("OpenWrt {0} has the security fixes known to this WayHop"),
  L("Update the router to OpenWrt 25.12.7 or newer. First switch routing off here and save a backup (Settings); afterwards install sing-box again if it is missing (Components).")];
// diagRowTitle is hcLabel with the title matched to the value (C4B-G1): "Some routing lists are not in
// force" over "2 of 2 configured lists match nothing" said "some" for all of them. A summary that opens
// with "N of N" takes the all-of-them title.
const DIAG_ALL_TITLE = { lists_in_force: L("No routing list works"), endpoint_reach: L("VPN servers are unreachable") };
function diagRowTitle(id, r) {
  const own = hcLabel(id, r);
  if (!r || (r.status !== "warn" && r.status !== "fail") || !DIAG_ALL_TITLE[id]) return own;
  const m = /^(\d+) of (\d+)\b/.exec(String(r.summary || ""));
  return m && +m[1] > 0 && m[1] === m[2] ? DIAG_ALL_TITLE[id] : own;
}
function batteryIds(res) {
  const ids = hcIds(res);
  for (const id of Object.keys(CHECKS)) if (!ids.includes(id)) ids.push(id);
  return ids;
}

// nativeSupportCard — read-only "what can this router carry natively?" card for
// the Diagnostics page. Fetches GET /api/native/capabilities and renders one pill
// per protocol: NATIVE (kernel/firmware, ok), "install: <pkg>" (native possible,
// warn) for installable entries, or muted "via sing-box" for the sing-box-only set.
// Purely informational — no routing change. The card self-loads after mount so a
// slow/absent endpoint never blocks the rest of the page.
function nativeSupportCard() {
  const card = el("div", { class: "card", id: "natcap" });
  card.appendChild(el("div", { id: "natcap-body" },
    el("div", { class: "card-title", style: "margin-bottom:var(--sp-2)" }, t("Native support")),
    el("div", { class: "hint" }, t("Loading…"))));
  loadNativeCaps(); // fire-and-forget; paints into #natcap-body when it settles
  return card;
}







// recheckOne re-runs a single check after the user fixes something — no need to
// re-run the whole battery on a CPU-light router. Reuses the exact same thunk /
// backend path and writes back through the same results+paint cycle, guarded by
// the run's abort token so a concurrent full re-run can't be clobbered.
// hcDiagOf picks a tunnel-test result out of a backend check: nested as `diag`, or the /diag fields
// on the check itself. null for every other check.
function hcDiagOf(c) {
  if (!c) return null;
  if (c.diag && typeof c.diag === "object") return c.diag;
  if (c.cascade && c.cascade.diag && typeof c.cascade.diag === "object") return c.cascade.diag;
  return c.steps || c.loss || c.counters ? c : null;
}

async function recheckOne(id) {
  const h = state.hbat; if (!h || h.running) return;
  const abort = h.abort;
  (h.busy = h.busy || {})[id] = true; paintBattery();
  const settle = (r) => { if (state.hbat && state.hbat.abort === abort) { state.hbat.results[id] = r; if (state.hbat.busy) delete state.hbat.busy[id]; paintBattery(); } };
  try {
    if (CHECKS[id]) { settle(await withHealthCheckDeadline(CHECKS[id])); }
    else { const d = await withHealthCheckDeadline(() => api.get("/api/healthcheck")); const c = (d.checks || []).find(x => x.id === id); settle(c ? { status: c.status, summary: c.summary, detail: c.detail, fix: c.fix, label: c.label, diag: hcDiagOf(c) } : { status: "na", summary: t("this router does not report that check") }); }
  } catch (e) { settle({ status: "warn", summary: t("check failed"), detail: e.message }); }
}

// diagRerunFailed runs again, read-only, only the checks the last full check found failing or
// worth a look (C4B-U8). app.js fires "wh:after-fix" after an Apply, a Keep & Save, a component install
// and a connection change; the results live in state.hbat, so this runs whether or not the
// Diagnostics page is on screen, and the page shows the fresh answer when it is opened. It never
// toasts: the result is one line in the full-check card ("After the last change: fixed 6 of 8 · 2 left").
let diagRerunBusy = false;
const diagIsProblem = r => !!r && (r.status === "fail" || r.status === "warn");
async function diagRerunFailed() {
  const h = state.hbat;
  if (!h || h.running || diagRerunBusy) return;
  const failed = Object.keys(h.results || {}).filter(id => diagIsProblem(h.results[id]) && !(h.busy || {})[id]);
  if (!failed.length) return;
  diagRerunBusy = true;
  const abort = h.abort;
  const mine = () => state.hbat === h && h.abort === abort && !h.running;
  h.busy = h.busy || {};
  failed.forEach(id => { h.busy[id] = true; });
  h.rerun = { total: failed.length, fixed: 0, left: failed.length, running: true };
  paintBattery();
  const settle = (id, r) => { if (!mine()) return; h.results[id] = r; delete h.busy[id]; paintBattery(); };
  const tasks = failed.filter(id => CHECKS[id]).map(id => async () => {
    try { settle(id, await withHealthCheckDeadline(CHECKS[id])); }
    catch (e) { settle(id, { status: "warn", summary: t("check failed"), detail: e.message }); }
  });
  const remote = failed.filter(id => !CHECKS[id]);
  if (remote.length) tasks.push(async () => {
    try {
      const d = await withHealthCheckDeadline(() => api.get("/api/healthcheck"));
      const by = new Map((d.checks || []).map(c => [c.id, c]));
      remote.forEach(id => {
        const c = by.get(id);
        settle(id, c ? { status: c.status, summary: c.summary, detail: c.detail, fix: c.fix, label: c.label, diag: hcDiagOf(c) }
          : { status: "na", summary: t("this router does not report that check") });
      });
    } catch (e) { remote.forEach(id => settle(id, { status: "warn", summary: t("check failed"), detail: e.message })); }
  });
  try { await runPool(tasks, 3); }
  finally {
    diagRerunBusy = false;
    if (mine()) {
      failed.forEach(id => { delete h.busy[id]; });
      const left = failed.filter(id => diagIsProblem(h.results[id])).length;
      h.rerun = { total: failed.length, fixed: failed.length - left, left, running: false };
      paintBattery();
    } else if (state.hbat === h && h.busy) failed.forEach(id => { delete h.busy[id]; });
  }
}
// One listener for the life of the page (the chunk loads once, the guard covers a reload of it). The
// short wait lets the router settle after an Apply; a burst of events runs the checks once.
if (typeof window !== "undefined" && !window.__whDiagAfterFix) {
  window.__whDiagAfterFix = true;
  let timer = 0;
  window.addEventListener("wh:after-fix", () => {
    clearTimeout(timer);
    timer = setTimeout(() => { diagRerunFailed(); }, 3000);
  });
}

// A remote target can accept TCP and then never finish the probe. Without a deadline one such
// target leaves Run all disabled forever and makes a completed page look dead. The server-side
// probes have their own shorter bounds; this is the UI's last-resort terminal state. Promise.race
// cannot cancel the older API helpers, but it does attach their rejection handler and lets the
// operator retry instead of stranding the battery.
const HEALTH_CHECK_TIMEOUT_MS = 60000;
function withHealthCheckDeadline(fn, timeoutMs) {
  const ms = timeoutMs || HEALTH_CHECK_TIMEOUT_MS;
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error("health check timed out after " + Math.round(ms / 1000) + "s")), ms);
  });
  return Promise.race([Promise.resolve().then(fn), timeout]).finally(() => clearTimeout(timer));
}

// runPool runs thunks with bounded concurrency so the router CPU isn't hammered.
async function runPool(thunks, n) {
  const q = thunks.slice();
  await Promise.all(Array.from({ length: Math.min(n, q.length) }, async () => { while (q.length) await q.shift()(); }));
}





async function chkCore() {
  const w = await api.get("/api/watchdog");
  const h = state.health || {}, sb = h.singbox || {};
  // sing-box is the supplementary PROXY engine (VLESS/Trojan/Hy2/… family), not the main VPN — the
  // native kernel tunnels carry the rest. sb.running already includes a Clash-API probe, so an
  // init-managed core WayHop didn't spawn (its process handle nil ⇒ w.alive false) still reads UP
  // instead of a false "down". A native-only profile needs no proxy engine at all.
  const running = w.alive || sb.running;
  const d = t("restarts: {0}", w.restarts || 0) + (w.last_restart ? " · " + t("last: {0}", new Date(w.last_restart).toLocaleString(lang())) : "") + (w.last_error ? "\n" + t("last error: {0}", w.last_error) : "");
  if (isNativeOnly(h)) return { status: "pass", summary: t("not required"), detail: t("Native-only mode — sing-box not required") };
  if (running) return { status: w.restarts ? "warn" : "pass", summary: w.restarts ? t("running (crashed {0}× since boot)", w.restarts) : t("sing-box running"), detail: d, fix: w.restarts ? t("The core has crash-restarted — check Log analysis below for the cause.") : "" };
  if (!sb.available) return { status: "warn", summary: t("sing-box absent"), detail: d };
  if (!w.supervised) return { status: "warn", summary: t("not started (WAN-only)"), detail: d };
  return { status: "fail", summary: t("down — auto-restarting"), detail: d, fix: t("The VPN core stopped and is restarting itself. If it keeps crashing, check Log analysis below for the error.") };
}
async function chkInternet() {
  const r = await api.post("/api/netdiag/all", { target: "cloudflare.com" });
  const rows = r.results || [], wan = rows.find(x => x.egress === "direct"), tun = rows.filter(x => x.egress !== "direct");
  const up = tun.filter(x => x.reachable).length;
  const d = rows.map(x => (x.reachable ? "✓ " : "✗ ") + (x.name || x.egress) + (x.reachable ? " · " + x.latency_ms + " ms" : " · " + (x.err || "unreachable"))).join("\n");
  if (!wan) return { status: "na", summary: t("no probe came back, so nothing was tested"), detail: d };
  if (!wan.reachable) return { status: "fail", summary: t("no internet on the router"), detail: d, fix: t("The router itself can't reach the internet. Check the cable/modem and your ISP — this isn't a VPN problem.") };
  // The WAN being up while no tunnel reaches out is not "the internet works" for a VPN router: the row
  // said pass over "0/4 tunnels reach out". It is a warning, and its title says which half failed.
  if (tun.length && !up) return { status: "warn", summary: t("online · WAN {0} ms · {1}/{2} tunnels reach out", wan.latency_ms, up, tun.length), detail: d, fix: t("The router is online but no tunnel reaches the internet. Open Connections to check them."), deep: "connections" };
  return { status: "pass", summary: t("online · WAN {0} ms · {1}/{2} tunnels reach out", wan.latency_ms, up, tun.length), detail: d };
}
async function chkTunnels() {
  const eps = await api.get("/api/health/endpoints");
  const tun = (eps || []).filter(e => e.kind !== "group");
  if (!tun.length) return { status: "na", summary: t("no tunnels configured — nothing to check") };
  const up = tun.filter(e => e.state === "alive"), down = tun.filter(e => e.state === "down");
  const d = tun.map(e => (e.state === "alive" ? "✓ " : e.state === "down" ? "✗ " : "… ") + (e.name || e.id) + (e.latency_ms ? " · " + e.latency_ms + " ms" : "") + (e.success_rate ? " · " + e.success_rate + "%" : "") + (e.cause ? " · " + t(e.cause) : "")).join("\n");
  if (up.length === tun.length) return { status: "pass", summary: t("all {0} tunnels up", tun.length), detail: d };
  const fix = down.map(e => (e.name || e.id) + ": " + t(e.cause_fix || e.cause || "down")).join("\n");
  if (up.length === 0) return { status: "fail", summary: t("all tunnels down"), detail: d, fix: fix || t("All tunnels are down — open Connections to toggle/restart them or check the servers."), deep: "connections" };
  return { status: "warn", summary: t("{0} of {1} tunnels up", up.length, tun.length), detail: d, fix, deep: "connections" };
}
async function chkExit() {
  const x = await api.get("/api/exit-ip");
  if (!x.available || !x.ip) return { status: "na", summary: t("no exit IP to report"), detail: t("No exit IP — sing-box may be off, or general traffic uses the WAN by design (split-tunnel).") };
  const flag = x.cc ? ccFlag(x.cc) + " " + countryName(x.cc, x.country) : "";
  const asn = x.asn || x.isp || "";
  const summary = t("exit IP {0}", x.ip) + (flag ? " · " + flag : "") + (asn ? " · " + asn : "");
  let detail = t("Traffic exits from {0}", x.ip) + (x.cached ? " " + t("(cached)") : "");
  if (x.country || x.cc) detail += "\n" + t("Country: {0}", countryName(x.cc, x.country) + (x.cc ? " (" + x.cc + ")" : ""));
  if (x.asn) detail += "\n" + t("AS: {0}", x.asn);
  if (x.isp && x.isp !== x.asn) detail += "\n" + t("ISP: {0}", x.isp);
  if ("hosting" in x) detail += "\n" + t("Type: {0}", x.hosting ? t("Datacenter / hosting (expected for a VPN exit)") : t("Residential"));
  return { status: "pass", summary, detail, geo: { ip: x.ip, cc: x.cc, country: x.country, asn: x.asn, isp: x.isp } };
}
// chkServices asks, through every exit, who the internet sees and whether ChatGPT, Claude and YouTube
// Premium work there (POST /api/netdiag/services, competitor gap 3). A service counts as reached
// where it said so or answered without saying; "blocked" is only ever the service's own refusal. The
// row's label travels with the result: it is not one of the fixed rows app.js names.
async function chkServices() {
  const label = t("Services through each exit");
  const r = await api.post("/api/netdiag/services", {});
  const rows = r.results || [], ids = r.services || [];
  const names = { chatgpt: "ChatGPT", claude: "Claude", youtube_premium: "YouTube Premium" };
  const mark = { available: "✓", blocked: "✗", reachable: "?", unreachable: "–" };
  const why = { apply_needed: t("Apply once to check through this exit"), core_not_running: t("the proxy core is not running"),
    interface_missing: t("its interface is not up on the router"), not_checkable: t("this exit cannot be checked") };
  const checked = rows.filter(x => !x.err);
  const lines = rows.map(x => {
    const head = x.name || x.egress;
    if (x.err) return "· " + head + " · " + (why[x.err] || x.err);
    const id = x.identity || {};
    const where = id.country ? ccFlag(id.country) + " " + id.country + (id.colo ? " / " + id.colo : "") + (id.warp ? " · WARP" : "") : t("unknown");
    const svc = (x.services || []).map(v => (mark[v.state] || "?") + " " + (names[v.service] || v.service) + (v.region ? " (" + v.region + ")" : "")).join("   ");
    return head + " · " + where + "\n    " + svc;
  });
  const detail = lines.join("\n") + "\n\n" + t("✓ works · ✗ refused in this region · ? answered, cannot tell · – no answer");
  if (!checked.length) return { status: "na", label, summary: t("no exit could be checked"), detail };
  const nowhere = ids.filter(sid => !checked.some(x => (x.services || []).some(v => v.service === sid && (v.state === "available" || v.state === "reachable"))));
  if (nowhere.length) return { status: "warn", label, summary: t("{0}: no exit gets it to work", nowhere.map(sid => names[sid] || sid).join(", ")),
    detail, fix: t("Route the service through an exit where it shows ✓, or add an exit in a country it serves."), deep: "routing" };
  return { status: "pass", label, summary: t("every service works through at least one exit"), detail };
}
async function chkSystem() {
  const s = await api.get("/api/system");
  const meta = { version: s.version, arch: s.arch };
  if (!s.available) return { status: "na", summary: t("this host reports no resource figures"), meta };
  const sum = t("{0}% RAM · load {1} · up {2}", Math.round(s.mem_used_pct), (s.load1 != null ? s.load1.toFixed(2) : "–"), humanDur(s.uptime_s));
  const st = s.mem_used_pct >= 92 ? "warn" : "pass";
  return { status: st, summary: sum, detail: sum + "\n" + t("free RAM {0} of {1} MB", Math.round((s.mem_avail_kb || 0) / 1024), Math.round((s.mem_total_kb || 0) / 1024)), fix: st === "warn" ? t("RAM is nearly full — heavy connection load can drop packets. Reboot or reduce load.") : "", meta };
}
// chkCensored promotes the "is anything blocked" question into the one-click battery:
// it probes a couple of representative censored hosts through EVERY exit (the same
// non-disruptive Clash-delay path chkInternet uses — no live selector change) and
// reports whether a tunnel still carries them.
async function chkCensored() {
  const hosts = [["YouTube", "youtube.com"], ["Instagram", "instagram.com"]];
  const lines = [], bad = [];
  let anyData = false;
  for (const [label, host] of hosts) {
    let r;
    try { r = await api.post("/api/netdiag/all", { target: host }); } catch (e) { lines.push("✗ " + label + " · " + t("test failed: {0}", e.message)); continue; }
    anyData = true;
    const rows = r.results || [];
    const viaTun = rows.filter(x => x.egress !== "direct" && x.reachable);
    const wan = rows.find(x => x.egress === "direct");
    if (viaTun.length) lines.push("✓ " + label + " · " + tn("via {0} tunnel ({1})|via {0} tunnels ({1})", viaTun.length, viaTun.map(x => x.name || x.egress).join(", ")));
    else if (wan && wan.reachable) { lines.push("● " + label + " · " + t("only on WAN — no tunnel reached it")); bad.push(label + ": " + t("no tunnel reached it")); }
    else { lines.push("✗ " + label + " · " + t("unreachable everywhere")); bad.push(label + ": " + t("unreachable (DPI/dead?)")); }
  }
  const detail = lines.join("\n");
  if (!anyData) return { status: "na", summary: t("no exit answered, so nothing was tested"), detail };
  if (bad.length) return { status: "warn", summary: t("{0} of {1} not reachable via a tunnel", bad.length, hosts.length), detail, fix: bad.join("\n") + "\n" + t("Open Connections to check the tunnels, or Routing to confirm the carve-outs."), deep: "connections" };
  return { status: "pass", summary: t("blocked sites reachable through tunnels"), detail };
}
async function chkLog() {
  const d = await api.get("/api/diagnostics");
  const n = (d.found || []).length;
  if (!n && !d.count) return {
    // No log to read is not a finding. It said "not verified" and coloured itself amber anyway,
    // which put "there is nothing to look at" on the list of things to look at.
    status: "na",
    label: t("Engine log check"),
    summary: t("no engine log to read — nothing was analysed"),
  };
  if (!n) return { status: "pass", summary: t("no known errors in {0} log lines", d.count) };
  // Signatures and events are different numbers. The row used to print the signature count as
  // "known issues", so one url-test timeout that matched two patterns read as two incidents. The
  // daemon now reports both; say how many log lines were explained, and by how many distinct causes.
  const ev = typeof d.events === "number" ? d.events : n;
  return {
    status: "warn",
    summary: ev === n
      ? tn("sing-box logged {0} known issue|sing-box logged {0} known issues", n)
      : t("Log lines scanned: {0} · known issues: {1}", ev, n),
    kb: d.found,
  };
}

function humanDur(sec) { return fmtDur(sec); }
// ccFlag turns a 2-letter ISO country code into its regional-indicator emoji flag.
function ccFlag(cc) { if (!cc || !/^[A-Za-z]{2}$/.test(cc)) return ""; cc = cc.toUpperCase(); return String.fromCodePoint(...[...cc].map(c => 0x1F1E6 + c.charCodeAt(0) - 65)); }

// buildReport renders the battery into a self-contained Markdown report for pasting
// into a support chat or an issue: a header (build, exit, timestamp), the verdict, every
// row's status, then the non-pass details. With mask=true (default) public IPs, WG
// keys and tokens are scrubbed first — the report carries the exit IP + ASN now.
function buildReport(h, mask) {
  // Same set the page renders, for the same reason: a report that omits the failing check is a
  // support ticket that sends the reader after the wrong thing. Seven of thirteen rows were
  // missing from this on the operator's own router, including a live dns-bypass warning.
  const res = h.results, done = hcIds(res).filter(id => res[id]);
  // The verdict is over checks that RAN. A report headed "PASS" whose rows are mostly "did not
  // run" sends the reader past the gap instead of at it, so the header states it as a number.
  const ranIDs = done.filter(id => res[id].status !== "na");
  const worst = ranIDs.map(id => res[id]).reduce((a, r) => r.status === "fail" ? "fail" : (r.status === "warn" && a !== "fail") ? "warn" : a, "pass");
  const sys = (res.system && res.system.meta) || {}, exit = (res.exit && res.exit.geo) || {};
  let out = "## WayHop diagnostics\n";
  out += "- time: " + new Date(h.ranAt).toISOString() + "\n";
  if (sys.version) out += "- build: " + sys.version + (sys.arch ? " (" + sys.arch + ")" : "") + "\n";
  if (exit.ip) out += "- exit: " + exit.ip + (exit.cc ? " " + exit.cc : "") + (exit.asn ? " · " + exit.asn : "") + "\n";
  out += "\n### Verdict: " + (ranIDs.length ? worst.toUpperCase() : "NOT CHECKED")
    + " (" + ranIDs.length + " checked"
    + (done.length - ranIDs.length ? ", " + (done.length - ranIDs.length) + " not checked here" : "")
    + ")\n";
  done.forEach(id => out += "- [" + res[id].status.toUpperCase() + "] " + diagRowTitle(id, res[id]) + " — " + (res[id].summary || "") + "\n");
  const det = done.filter(id => res[id].status !== "pass" && res[id].status !== "na" && (res[id].detail || res[id].fix));
  if (det.length) { out += "\n### Details\n"; det.forEach(id => { const r = res[id]; out += "\n**" + diagRowTitle(id, r) + "** (" + r.status + ")\n"; if (r.fix) out += "Fix: " + r.fix + "\n"; if (r.detail) out += "```\n" + r.detail + "\n```\n"; }); }
  // Lists in fastest mode: list and tunnel names with the RTT, never the lists' probe targets (they
  // would name what the operator routes).
  const fast = fastestLines(state.fastestInfo);
  if (fast.length) { out += "\n### Fastest lists\n"; fast.forEach(l => out += "- " + l + "\n"); }
  return mask ? scrubText(maskServers(out, (state.profile || {}).endpoints)) : out;
}
// maskServers hides the servers' names and addresses: scrubText knows an address by its shape, and a name
// (a home server's DuckDNS one) or an imported connection's id made of its address has none.
function maskServers(s, endpoints) {
  const alias = new Map();
  let n = 0;
  (endpoints || []).forEach(e => {
    const p = e.params || {};
    [e.server, p.endpoint_ip, (e.tls || {}).sni, (e.transport || {}).host,
      ...(Array.isArray(p.peers) ? p.peers.map(x => x && x.server) : [])].forEach(h => {
      h = String(h || "").trim().toLowerCase();
      if (!h || alias.has(h)) return;
      n++;
      [h, h.replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "")].forEach(f => { if (f && !alias.has(f)) alias.set(f, "server" + n); });
    });
  });
  if (!n) return s;
  const re = [...alias.keys()].sort((a, b) => b.length - a.length)
    .map(f => (/^\w/.test(f) ? "\\b" : "") + f.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + (/\w$/.test(f) ? "\\b" : ""));
  return s.replace(new RegExp(re.join("|"), "gi"), m => alias.get(m.toLowerCase()) || m);
}
// scrubText masks secrets + public IPs so a copied report is safe to share. Private /
// LAN addresses (10/8, 192.168/16, 172.16-31, 127/8, 0.x) are kept — they aren't
// sensitive and help debugging. Mirrors the publish/ scrub discipline.
function scrubText(s) {
  return String(s)
    .replace(/\b[A-Za-z0-9+/]{43}=/g, "[key]")
    .replace(/\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b/g, "[uuid]")
    // A MAC is six hex pairs joined by colons, which the full-form IPv6 pattern below also matches:
    // aa:bb:cc:dd:ee:ff came out of here as "[ipv6]". The value was hidden either way, so this was
    // never a leak - it is a report that tells its reader the wrong thing about what was removed, on
    // the one page whose whole job is handing someone else an accurate picture. Named before the
    // IPv6 rules so the more specific shape wins.
    .replace(/\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b/g, "[mac]")
    .replace(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g, (m, a, b, c, d) => isPrivIP(+a, +b) ? m : a + ".x.x." + d)
    // Compressed (::) IPv6 FIRST — else a public exit like 2606:4700::1111 slips through the
    // full-form pattern below (which needs 4+ explicit hextet groups) and leaks despite masking.
    .replace(/(?:[0-9a-fA-F]{1,4}:)+:[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{1,4})*/g, "[ipv6]")
    .replace(/\b(?:[0-9a-fA-F]{1,4}:){4,7}[0-9a-fA-F]{0,4}\b/g, "[ipv6]");
}

// egressSelect lists the exits a reachability test can use: WAN (direct) + every
// enabled tunnel + group. The value is the sing-box outbound tag (endpoint/group
// ID, or "direct").
function egressSelect(selected) {
  const sel = el("select", { class: "rl-sel" });
  const add = (v, t) => sel.appendChild(el("option", { value: v }, t));
  add("direct", "WAN (direct)");
  const prof = state.profile || {};
  (prof.endpoints || []).filter(e => e.enabled).forEach(e => add(e.id, e.name || e.id));
  (prof.groups || []).forEach(g => add(g.id, "▣ " + g.name));
  if (selected) sel.value = selected;
  return sel;
}

// Preset reachability targets (bare hosts: pingable on WAN, GET https://host through a tunnel).
const NETDIAG_PRESETS = [
  { cat: "Connectivity", items: [["Cloudflare", "cloudflare.com"], ["Google", "google.com"], ["Apple", "apple.com"]] },
  { cat: "Commonly blocked", items: [["Instagram", "instagram.com"], ["X", "x.com"], ["YouTube", "youtube.com"], ["Facebook", "facebook.com"], ["Telegram", "web.telegram.org"]] },
  { cat: "DNS / IP", items: [["1.1.1.1", "1.1.1.1"], ["8.8.8.8", "8.8.8.8"], ["9.9.9.9", "9.9.9.9"]] },
  { cat: "Streaming / geo", items: [["Netflix", "netflix.com"], ["ChatGPT", "chat.openai.com"], ["Spotify", "spotify.com"]] },
];

// The currently-mounted diagnostic output container (diagWrap) and its live lines
// node (diagOut). Module-level so a stream started before navigating away can
// re-attach to a freshly-rendered Diagnostics page — it writes through these
// refs, which renderDiagOutput updates on every (re-)render. null when unmounted.
let diagWrap = null, diagOut = null;

/* groupPageCards splits a page's cards into labelled groups, in a stated order.
 *
 * Unlike the Settings navigator this hides nothing. Diagnostics is a toolbox: putting half the
 * tools behind a tab would add a click to the page's primary job. What it was missing was the
 * distinction between "this runs something" and "this reports what the device already knows",
 * which a heading gives without costing navigation.
 *
 * Cards carry data-group; anything unclassified is appended afterwards rather than dropped.
 */
function groupPageCards(view, groups) {
  const cards = [...view.querySelectorAll(':scope > [data-group]')];
  if (!cards.length) return;
  const by = new Map();
  cards.forEach(c => {
    const k = c.getAttribute('data-group');
    if (!by.has(k)) by.set(k, []);
    by.get(k).push(c);
    c.remove();
  });
  const emit = (list) => list.forEach(c => view.appendChild(c));
  groups.forEach(g => {
    const list = by.get(g.key);
    if (!list || !list.length) return;
    view.appendChild(el('div', { class: 'page-group', 'data-group-key': g.key },
      el('div', { class: 'page-group-title' }, g.title),
      g.hint ? el('div', { class: 'page-group-hint' }, g.hint) : null));
    emit(list);
    by.delete(g.key);
  });
  by.forEach(emit);
}


// diagFilterBox narrows the page to what you are actually chasing.
//
// Diagnostics opens at ten cards — the battery, the recorder, native support, per-device reach, and
// the tools behind their disclosure — which is two screens before a single check has run. Someone
// arrives here with a question ("is DNS leaking?", "which exit is down?") and pays for the other
// nine cards to find the one that answers it. Measured at 1670px / 2 screens with no way to shorten
// it, which is what the density gate refuses.
//
// It filters at two levels because the page has two kinds of content. The health battery is a LIST,
// so a query narrows it row by row: typing "dns" leaves the DNS checks and drops the rest, which is
// the reason to type at all. Every other card is a unit, so it either matches or goes. Headings and
// the tools disclosure follow their contents rather than deciding for themselves — a heading with
// nothing under it is a lie about what is on screen.
function diagFilterBox(view) {
  const label = t("Filter diagnostics — check, tool or report");
  const inp = el("input", { type: "search", placeholder: label, "aria-label": label });
  const apply = () => {
    const q = inp.value.trim().toLowerCase();
    view.querySelectorAll(".card:not(.diag-verdict)").forEach(card => {
      if (card.id === "hbat" && !state.hbat) return; // the full-check rows stay hidden until a run
      const rows = [...card.querySelectorAll(".health-row")];
      if (!q) {
        card.hidden = false;
        rows.forEach(r => { r.hidden = false; });
        return;
      }
      if (rows.length) {
        // Match the card's own name too, so a query for the battery itself ("working", from "Is
        // everything working?") keeps it whole instead of emptying it row by row.
        const title = ((card.querySelector(".card-title") || {}).textContent || "").toLowerCase();
        let shown = 0;
        rows.forEach(r => {
          const hit = title.includes(q) || (r.textContent || "").toLowerCase().includes(q);
          r.hidden = !hit;
          if (hit) shown++;
        });
        card.hidden = shown === 0;
        return;
      }
      card.hidden = !(card.textContent || "").toLowerCase().includes(q);
    });
    // A group heading stands for the cards after it, up to the next heading: it survives exactly as
    // long as one of them does.
    view.querySelectorAll(".page-group").forEach(head => {
      let alive = false;
      for (let n = head.nextElementSibling; n && !n.classList.contains("page-group"); n = n.nextElementSibling) {
        if (n.classList.contains("card") && !n.hidden) { alive = true; break; }
      }
      head.hidden = !!q && !alive;
    });
    const adv = view.querySelector(".diag-adv");
    if (adv) adv.hidden = !!q && ![...adv.querySelectorAll(".card")].some(c => !c.hidden);
    // A query that hid every card left a blank page under the box, which reads as broken.
    none.hidden = !q || [...view.querySelectorAll(".card:not(.diag-verdict)")].some(c => !c.hidden && !c.closest("[hidden]"));
  };
  const none = el("div", { class: "hint filter-none", role: "status", hidden: "" }, t("Nothing found"));
  inp.addEventListener("input", apply);
  return el("div", { class: "field diag-filter" }, inp, none);
}

async function renderDiagnostics(view) {
  view.appendChild(el("div", { class: "block-head" },
    el("div", {},
      el("div", { class: "desc" }, "Confirm everything is working, test reachability through each exit, and analyze engine logs for known errors."))));
  try { await loadProfile(); } catch (_) {} // ensure the egress dropdown lists current tunnels

  // The page's answer first ("Everything's working" / "N problems", each problem a link), then the
  // one input that asks the router anything, then the filter; the grouped cards follow.
  view.appendChild(diagVerdictCard());
  const ask = askCard();
  ask.removeAttribute("data-group"); // stays second instead of moving under "Checks and tools"
  view.appendChild(ask);
  view.appendChild(diagFilterBox(view));

  // One input in front, the specific tools behind a disclosure. The tools are unchanged and none of
  // them moved out of reach — they are simply no longer the first thing you have to choose between.
  // What the router is doing comes BEFORE the tools that ask it questions: most visits end here.
  view.appendChild(diagNowCard());
  view.appendChild(diagCascadesCard());
  view.appendChild(flightRecorderCard());

  const battery = healthBatteryCard(); // one-click "Run all checks" battery + verdict + copy report
  battery.setAttribute("data-group", "tools");
  view.appendChild(battery);
  if (state.hbat) paintBattery();        // restore a prior run across tab nav

  // Everything below is built into this container and disclosed together at the end.
  const tools = el("div", { class: "diag-tools" });
  const rlists = (state.profile && state.profile.routing_lists) || [];
  if (rlists.length) view.appendChild(listMemoryCard(rlists)); // kernel memory per routing list
  const nativeCard = nativeSupportCard(); // read-only: what this router can carry natively
  nativeCard.setAttribute("data-group", "reports");
  view.appendChild(nativeCard);

  tools.appendChild(tunnelSpeedCard());

  // Throughput: on-demand speedtest through the active proxy (moved off the dashboard). Globals
  // (speedResults / pinSpeed / runSpeedtest) are module-level, so the persisted result restores here.
  {
    const stResult = el("span", { class: "hint", style: "margin-left:12px" });
    pinSpeed(stResult, "__global");
    const stBtn = el("button", { class: "btn btn-sm" }, "Speedtest");
    stBtn.addEventListener("click", () => runSpeedtest(stBtn, stResult));
    tools.appendChild(el("div", { class: "card" },
      el("div", { class: "row-between", style: "align-items:center" },
        // The path is stated by the RESULT, which prints the server's own `via` — "direct", "proxy",
        // or a kernel tunnel's exit name — derived from where the rules send the test's site (QA-112), not
        // from the request. The title used to promise "through active proxy" unconditionally, so on
        // a router with no core running it claimed one path while its own numbers, on the same line,
        // were annotated "(direct)". Measured on the demo: "Throughput (through active proxy)
        // ↓ 772.26 Mbps ↑ 319.43 Mbps · 227 ms (direct)".
        el("div", { class: "hint" }, t("Throughput")),
        el("div", { style: "display:flex;align-items:center" }, stResult, stBtn))));
  }

  // Network tools — egress-aware ping/traceroute/DNS (streamed live) + reachability.
  // Results live in state.diag so they survive tab navigation; a running stream
  // keeps filling in even while you're on another page and re-attaches on return.
  const egress = egressSelect((state.diag && state.diag.egress) || "direct");
  const target = el("input", { type: "text", value: (state.diag && state.diag.target) || "", placeholder: "host, IP or URL — e.g. youtube.com, 1.1.1.1, https://chat.openai.com" });
  const ndOut = el("div", { style: "margin-top:14px" });
  // An empty host is said at the host field (it was a toast); a run needs one.
  const run = f => () => target.value.trim() ? f() : checkFields([[target, t("Enter a host, IP or URL")]]);
  // Hero action: test the target across every exit at once — the universal answer.
  const testAll = el("button", { class: "btn btn-primary", onclick: run(() => runDiagAll(target.value, ndOut)) }, "Test all exits");
  const btnRow = el("div", { style: "margin-top:10px;display:flex;gap:8px;flex-wrap:wrap;align-items:center" });
  // An interface-backed egress (an external endpoint bound to a kernel iface like
  // awg0/awg1) can run real ICMP through that link, so it gets ping/traceroute too —
  // only a proxy outbound (vless/etc.) or group is restricted to HTTP reachability.
  // A group is not a proxy. Measured on a live Keenetic: selecting "Primary group" swapped
  // Ping / Traceroute / Resolve for a single "Reachability" under the words "ICMP can't traverse a
  // proxy" - false about that group, whose five members are all native tunnels, and it withheld two
  // tools that work through the member the group has actually elected (nwg3 at the time). The
  // election is READ from foElected, the same helper the Failover page draws "#1 current" with, so
  // this can never disagree with what the operator is shown one page over.
  const ifaceOfEndpoint = (id) => {
    const ep = findEndpoint(id);
    return (ep && ep.engine === "external" && ep.params && ep.params.interface) || "";
  };
  const diagIface = () => {
    const direct = ifaceOfEndpoint(egress.value);
    if (direct) return direct;
    const g = (state.profile.groups || []).find(x => x.id === egress.value);
    return g ? ifaceOfEndpoint(foElected(g)) : "";
  };
  function diagButtons() {
    btnRow.innerHTML = "";
    const iface = diagIface();
    const proxy = egress.value && egress.value !== "direct" && !iface;
    if (proxy) {
      btnRow.appendChild(el("button", { class: "btn btn-primary btn-sm", type: "button", "aria-label": t("Reachability"), title: t("Reachability"), onclick: run(() => runDiagReach(target.value, egress.value, ndOut)) }, "Reachability"));
      btnRow.appendChild(el("span", { class: "hint" }, "ICMP can't traverse a proxy — this GETs the target through it."));
    } else {
      [["Ping", "ping"], ["Traceroute", "traceroute"], ["Resolve (DNS)", "dns"], ["Full", "all"]].forEach(([lbl, tool]) =>
        btnRow.appendChild(el("button", { class: "btn btn-sm" + (tool === "all" ? " btn-primary" : ""), type: "button", "aria-label": t(lbl), title: t(lbl), onclick: run(() => runDiagStream(tool, target.value, egress.value, ndOut)) }, lbl)));
      if (iface) btnRow.appendChild(el("span", { class: "hint" }, t("↳ bound to {0}", iface)));
    }
  }
  egress.onchange = diagButtons;
  diagButtons();
  target.addEventListener("keydown", e => { if (e.key === "Enter") run(() => runDiagAll(target.value, ndOut))(); });
  const advanced = el("details", { class: "nd-advanced", style: "margin-top:14px" },
    // "one exit" is true of three of the four. The DNS lookup resolves through the router's own
    // resolver whatever is selected here — see the note the stream emits — and listing it beside
    // the tools that DO take the exit is what made the operator read its answer as coming from a
    // tunnel it never touched.
    el("summary", { style: "cursor:pointer;color:var(--ink-2);font-size:13px;user-select:none" }, "Advanced — one tool, one exit (ping · traceroute · reachability; DNS answers from the router's own resolver)"),
    el("div", { class: "field", style: "margin:12px 0 0;max-width:260px" }, el("label", {}, "Egress"), egress),
    btnRow);
  tools.appendChild(el("div", { class: "card" },
    el("div", { class: "card-title", style: "margin-bottom:8px" }, "Network tools"),
    el("div", { class: "hint", style: "margin-bottom:12px" }, "Type a host, IP or URL and test whether it's reachable through every exit at once — WAN, each tunnel, and your routing groups."),
    el("div", { style: "display:flex;gap:10px;align-items:flex-end;flex-wrap:wrap" },
      el("div", { class: "field", style: "margin:0;flex:1;min-width:240px" }, el("label", {}, "Target"), target),
      testAll),
    advanced, ndOut));
  if (state.diag) renderDiagOutput(ndOut); // restore a prior / in-flight result

  // "Where does a domain go?" — surfaces the /api/diagnostics/trace explainer (already in the
  // daemon, previously UI-less): resolve the domain, then show the LIVE connections to its IPs and
  // the exit each actually took (ground truth from the connection table — it can't lie about the
  // real exit), plus the configured rules/lists/kernel-zones that reference it. Read-only.
  const traceIn = el("input", { type: "text", placeholder: t("domain — e.g. youtube.com, chatgpt.com") });
  const traceOut = el("div", { style: "margin-top:12px" });
  async function runTrace() {
    // A pasted address (a full link, or a host with a path) is traced by its host: it was refused, in
    // English from the daemon, though the domain is right there.
    let d = (traceIn.value || "").trim();
    try { if (d.includes("://")) d = new URL(d).hostname; } catch (e) { d = d.trim(); }
    for (const c of ["/", "?", "#"]) d = d.split(c)[0];
    if (d !== traceIn.value.trim()) traceIn.value = d;
    // Empty: say so where the answer goes, and drop the previous answer, which would read as this one (U-C6).
    if (!d) { traceOut.innerHTML = ""; traceOut.appendChild(el("div", { class: "hint", role: "alert", style: "color:var(--err)" }, t("Enter a domain."))); return traceIn.focus(); }
    traceOut.innerHTML = ""; traceOut.appendChild(el("div", { class: "hint" }, t("tracing…")));
    try {
      const r = await api.get("/api/diagnostics/trace?domain=" + encodeURIComponent(d));
      traceOut.innerHTML = ""; renderTraceResult(traceOut, r);
    } catch (e) {
      traceOut.innerHTML = "";
      traceOut.appendChild(el("div", { class: "hint", role: "alert", style: "color:var(--err)" },
        e.message.includes("a valid domain is required") ? t("Enter a domain such as youtube.com, without spaces.") : errNode(e.message)));
    }
  }
  traceIn.addEventListener("keydown", e => { if (e.key === "Enter") runTrace(); });
  tools.appendChild(el("div", { class: "card" },
    el("div", { class: "card-title", style: "margin-bottom:8px" }, t("Where does a domain go?")),
    el("div", { class: "hint", style: "margin-bottom:12px" }, t("Resolve a domain and see the live connections to it and which exit each actually took, plus the configured rules and lists that match it.")),
    el("div", { style: "display:flex;gap:10px;align-items:flex-end;flex-wrap:wrap" },
      el("div", { class: "field", style: "margin:0;flex:1;min-width:240px" }, el("label", {}, t("Domain")), traceIn),
      el("button", { class: "btn btn-primary", onclick: runTrace }, t("Trace"))),
    traceOut));

  // "What each device is reaching" — surfaces GET /api/clients/destinations (already in the daemon,
  // previously UI-less): per LAN client, the external services it recently contacted + the exit each
  // took. Read-only visibility (the foundation for "add this as a routing rule"). Load-on-demand (a
  // full conntrack scan), like Log analysis's Load button.
  const destOut = el("div", { style: "margin-top:12px" });
  // Until the first scan the empty block below carries the one Scan button; the header button appears once
  // there is a result to scan again, so the card never shows two identical Scan controls.
  const scanBtn = el("button", { class: "btn btn-sm", type: "button", onclick: scanDests }, t("Scan"));
  const destHead = el("div", { class: "row-between", style: "margin-bottom:8px" },
    el("div", { class: "card-title" }, t("What each device is reaching")));
  async function scanDests() {
    if (!scanBtn.isConnected) destHead.appendChild(scanBtn);
    destOut.innerHTML = ""; destOut.appendChild(el("div", { class: "hint" }, t("scanning…")));
    try {
      const r = await api.get("/api/clients/destinations");
      destOut.innerHTML = ""; renderClientDests(destOut, r);
    } catch (e) { destOut.innerHTML = ""; destOut.appendChild(el("div", { class: "hint", style: "color:var(--err)" }, errNode(e.message))); }
  }
  view.appendChild(el("div", { class: "card", "data-group": "reports" },
    destHead,
    el("div", { class: "hint", style: "margin-bottom:4px" },
      t("Per device on your network: the external services it recently contacted and which exit each took (WAN or a tunnel).")),
    destOut));
  // Until the first scan the card says so, with the one action that fills it.
  destOut.appendChild(emptyBlock(t("Not scanned yet."), { label: t("Scan"), onclick: scanDests }));

  // Log: the lines WayHop and the core printed since they started, from memory (GET /api/logs), with
  // a level filter, a search and a download. Nothing is fetched until it is asked for.
  const logSrc = el("select", { "aria-label": t("Source") },
    el("option", { value: "wayhop" }, "WayHop"), el("option", { value: "sing-box" }, "sing-box"));
  const logLevel = el("select", { "aria-label": t("Filter") },
    el("option", { value: "" }, t("All lines")), el("option", { value: "warn" }, t("Warnings and errors")),
    el("option", { value: "error" }, t("Errors")));
  const logFind = el("input", { type: "search", placeholder: t("Find in the log"), "aria-label": t("Find in the log") });
  const logPre = el("pre", { class: "log-view", tabindex: "0" });
  const logCount = el("div", { class: "hint", style: "margin-top:6px" });
  const logBody = el("div", {});
  // QA-251: WayHop's own log never says "warn" and rarely "error": "cannot read", "could not persist",
  // "is unreadable", "is malformed", "did not exit", "SECURITY:" were all hidden by both filters.
  const LOG_ERR = /\b(error|fatal|panic|failed|cannot|could not|unreadable|malformed|refused|denied)\b/i,
    LOG_WARN = /\b(warn|warning|security|did not|not applied|not started|timed out|timeout)\b/i;
  let logLines = null;
  function paintLog() {
    if (!logLines) return;
    const q = logFind.value.trim().toLowerCase(), lvl = logLevel.value;
    const shown = logLines.filter(l => (!q || l.toLowerCase().includes(q)) &&
      (!lvl || LOG_ERR.test(l) || (lvl === "warn" && LOG_WARN.test(l))));
    // An empty sing-box log on a router without sing-box read "No lines match. 0 of 0 lines", as if a
    // filter had hidden them: say why there is none.
    const noCore = !logLines.length && logSrc.value === "sing-box" && state.health && state.health.singbox && state.health.singbox.available === false;
    logPre.textContent = shown.length ? shown.join("\n") : noCore ? t("sing-box is not installed, so it has no log.") : t("No lines match.");
    logCount.textContent = t("{0} of {1} lines", shown.length, logLines.length);
    logPre.scrollTop = logPre.scrollHeight;
  }
  async function loadLog() {
    try {
      const r = await api.get("/api/logs?source=" + encodeURIComponent(logSrc.value));
      logLines = r.lines || [];
      logBody.innerHTML = "";
      logBody.append(logPre, logCount);
      paintLog();
    } catch (e) { logBody.innerHTML = ""; logBody.appendChild(el("div", { class: "hint", style: "color:var(--err)" }, errNode(e.message))); }
  }
  // QA-250: before "Load", Download did nothing at all; it loads the log first.
  async function downloadLog() {
    if (!logLines) await loadLog();
    if (!logLines) return; // loadLog said why under the card
    const a = el("a", { href: URL.createObjectURL(new Blob([logLines.join("\n") + "\n"], { type: "text/plain" })),
      download: logSrc.value === "wayhop" ? "wayhop-log.txt" : "wayhop-" + logSrc.value + "-log.txt" }); // not "wayhop-wayhop-log.txt"
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }
  logSrc.addEventListener("change", () => { if (logLines) loadLog(); });
  logLevel.addEventListener("change", paintLog);
  logFind.addEventListener("input", paintLog);
  logBody.appendChild(emptyBlock(t("Not loaded yet."), { label: t("Load"), onclick: loadLog }));
  view.appendChild(el("div", { class: "card", "data-group": "reports" },
    el("div", { class: "row-between", style: "margin-bottom:8px" },
      el("div", { class: "card-title" }, t("Log")),
      el("div", { class: "log-actions" },
        el("button", { class: "btn btn-sm", type: "button", onclick: loadLog }, t("Refresh now")),
        el("button", { class: "btn btn-sm", type: "button", onclick: downloadLog }, t("Download")))),
    el("div", { class: "hint full", style: "margin-bottom:8px" },
      t("What WayHop and sing-box printed since they started, kept in memory only. Lines can name devices, addresses and servers: read them before you share them.") + " "
        + t("To send them to somebody, take “Report a problem” at the top of the page: they are replaced there.")),
    el("div", { class: "log-filters" }, logSrc, logLevel, logFind),
    logBody));

  // Log analysis — paste a log (or load sing-box's) -> known-error cards.
  const ta = el("textarea", { placeholder: "Paste engine log lines (sing-box / Xray / WireGuard…) to find known errors.", style: "min-height:110px;font-family:ui-monospace,Consolas,monospace;font-size:12px" });
  const logOut = el("div", { style: "margin-top:12px" });
  async function analyze(live) {
    logOut.innerHTML = ""; logOut.appendChild(el("div", { class: "hint" }, "analyzing…"));
    try {
      const r = live ? await api.get("/api/diagnostics") : await api.post("/api/diagnostics", { text: ta.value });
      logOut.innerHTML = ""; renderDiagResult(logOut, r);
    } catch (e) { logOut.innerHTML = ""; logOut.appendChild(el("div", { class: "hint", style: "color:var(--err)" }, errNode(e.message))); }
  }
  tools.appendChild(el("div", { class: "card" },
    el("div", { class: "row-between", style: "margin-bottom:10px" },
      el("div", { class: "card-title" }, "Log analysis"),
      // Without sing-box on the router there is no log to load: disabled, saying so, with the install.
      (state.health && state.health.singbox && state.health.singbox.available === false)
        ? disabledWithReason(el("button", { class: "btn btn-sm", type: "button" }, "Load sing-box log"),
          t("sing-box is not installed, so it has no log."), { label: t("Install it on Components"), href: "#updater" })
        : el("button", { class: "btn btn-sm", onclick: () => analyze(true) }, "Load sing-box log")),
    el("div", { class: "field" }, el("label", {}, "Analyze log text"), ta),
    el("button", { class: "btn btn-sm", onclick: () => analyze(false) }, "Analyze"),
    logOut));

  // The specific tools, disclosed as one group. Closed by default but present in the DOM, so
  // nothing here is unreachable — and a keyboard or screen-reader user still finds every control.
  // groupPageCards lifts every [data-group] card out and re-appends it under its heading, so this
  // disclosure has to be added AFTER that pass — appended before, it kept its original position and
  // ended up above the groups, which put the fallback tools in front of the front door.
  groupPageCards(view, [
    { key: 'tools', title: 'Checks and tools',
      hint: 'You start these and wait for a result.' },
    { key: 'reports', title: 'What this router reports',
      hint: 'What the device already knows, without running a test.' },
  ]);

  // The tools fold sits under "Checks and tools", the heading it belongs to (C3B-G2, B-G3): at the
  // end of the page that heading stood over nothing, directly above "What this router reports".
  const toolsFold = el("details", { class: "diag-adv" },
    el("summary", { class: "hint" }, t("One tool at a time — speedtest, ping, traceroute, DNS, domain trace, log analysis")),
    el("div", { class: "hint diag-adv-note" },
      t("Ask the router above covers these. Reach for one directly when you already know which question you are asking.")),
    tools);
  const reportsHead = view.querySelector(':scope > .page-group[data-group-key="reports"]');
  if (reportsHead && view.querySelector(':scope > .page-group[data-group-key="tools"]')) view.insertBefore(toolsFold, reportsHead);
  else view.appendChild(toolsFold);
}


// Pin the last speed-test result for `key` (an endpoint id, or "__global" for the
// throughput test) into `out`, with the time it was measured — so the Speed/Speedtest
// button reads as a living measurement that survives a re-render, not a fire-and-forget
// action. Cleared on page reload (results are session-ephemeral).
// tunnelSpeedCard is the tunnel x source table: what each test server last gave each tunnel, the
// month's traffic use and whether the schedule would run now.
function tunnelSpeedCard() {
  const body = el("div", {});
  const card = el("div", { class: "card", "data-group": "reports", "data-tp-live": "1" },
    el("div", { class: "card-title", style: "margin-bottom:8px" }, t("Tunnel speed by test server")), body);
  const paint = () => {
    const d = state.throughput;
    body.innerHTML = "";
    if (!d) { body.appendChild(el("div", { class: "hint" }, t("Not measured yet."))); return; }
    const srcs = [];
    (d.media_sources || []).concat(d.sources || []).forEach(x => { if (!srcs.includes(x.id)) srcs.push(x.id); });
    Object.values(d.tunnels || {}).forEach(st => Object.keys(st.sources || {}).forEach(k => { if (!srcs.includes(k)) srcs.push(k); }));
    const ids = Object.keys(d.tunnels || {}).filter(id => findEndpoint(id)).sort((a, b) => nameOf(a).localeCompare(nameOf(b)));
    if (!ids.length) body.appendChild(el("div", { class: "hint" }, t("Not measured yet.")));
    else {
      const tbl = el("table", { class: "tbl" });
      tbl.appendChild(el("thead", {}, el("tr", {}, el("th", {}, t("Tunnel")), ...srcs.map(x => el("th", {}, x)), el("th", {}, t("Measured")))));
      const tb = el("tbody", {});
      ids.forEach(id => {
        const st = d.tunnels[id];
        tb.appendChild(el("tr", {}, el("td", {}, nameOf(id)),
          ...srcs.map(x => {
            const c = (st.sources || {})[x];
            if (!c) return el("td", { class: "hint" }, "—");
            if (c.mbps) return el("td", { title: fmtClock(c.at) }, t("{0} Mbit/s", tpMbps(c.mbps)));
            return el("td", { class: "hint", title: hcText(c.error) || "" }, c.status && c.status !== 200 ? "HTTP " + c.status : c.status === 200 ? t("no usable sample") : t("no answer"));
          }),
          el("td", { style: "white-space:nowrap" }, tpSpan(id) || el("span", { class: "hint" }, "—"))));
      });
      tbl.appendChild(tb);
      body.appendChild(el("div", { class: "tbl-wrap", style: "overflow-x:auto" }, tbl));
    }
    const u = d.usage || {};
    body.appendChild(el("div", { class: "hint", style: "margin-top:8px" },
      t("Used this month: {0} of {1}.", fmtBytes(u.used_bytes || 0), fmtBytes(u.budget_bytes || 0)) + " " +
      (!d.scheduled ? t("Scheduled measurements are off.")
        : d.clock_ok === false ? t("Scheduled measurements are on; the router's clock is not set yet, so they wait.")
        : d.wan && d.wan.known ? (d.wan.idle ? t("Scheduled measurements are on; the line is idle now.") : t("Scheduled measurements are on; the line is busy now, so they wait."))
          : t("Scheduled measurements are on; the line's load is not known yet, so they wait.")) + (d.scheduled ? " " + tpPlanText(d) : "")));
  };
  card._tpLive = paint;
  paint();
  loadThroughput().then(paint);
  return card;
}

function pinSpeed(out, key) {
  const r = speedResults[key];
  if (!out || !r) return;
  out.textContent = r.text + " · " + fmtTime(r.ts);
  out.style.color = r.ok ? "var(--ok)" : "var(--err)";
}

async function runSpeedtest(btn, out) {
  const label = btn.textContent;
  btn.setAttribute("disabled", "true"); btn.textContent = t("Testing…");
  if (out) { out.textContent = t("running…"); out.style.color = "var(--ink-2)"; }
  try {
    const r = await api.post("/api/speedtest", { bytes: 10000000 });
    const txt = "↓ " + t("{0} Mbit/s", r.down_mbps) + (r.up_mbps ? "   ↑ " + t("{0} Mbit/s", r.up_mbps) : "") + "   ·   " + t("{0} ms", r.latency_ms >= 0 ? r.latency_ms : "?") + " (" + (r.via ? exitLabel(r.via) : "?") + ")";
    speedResults["__global"] = { text: txt, ts: Date.now(), ok: true };
    if (out) { out.textContent = txt; out.style.color = "var(--ok)"; }
  } catch (e) { speedResults["__global"] = { text: t("failed: {0}", e.message), ts: Date.now(), ok: false }; if (out) { out.textContent = t("failed: {0}", e.message); out.style.color = "var(--err)"; } toast(t("Speedtest: {0}", e.message), "err"); }
  finally { btn.removeAttribute("disabled"); btn.textContent = label; }
}

// Two overlapping runs of this rendered the card twice. It clears #natcap-body up front, but two of
// its appends happen AFTER an await, so a second run's clear removes only what the first had painted
// so far — the first then resumes and appends its tunnel list and sing-box row underneath the
// second's. The router showed one protocol list and two "Detected native tunnels" blocks. The token
// makes the newest run the only one allowed to paint; every await is followed by a check.
let natcapRun = 0;
async function loadNativeCaps() {
  const run = ++natcapRun;
  const stale = () => run !== natcapRun;
  const body = () => document.getElementById("natcap-body");
  let d;
  try { d = await api.get("/api/native/capabilities"); }
  catch (e) {
    if (stale()) return;
    const b = body(); if (!b) return;
    b.innerHTML = "";
    b.appendChild(el("div", { class: "card-title", style: "margin-bottom:var(--sp-2)" }, t("Native support")));
    b.appendChild(el("div", { class: "hint", style: "color:var(--ink-2)" }, t("Unavailable") + " — ", errNode(e.message)));
    return;
  }
  if (stale()) return;
  const b = body(); if (!b) return;
  b.innerHTML = "";
  const native = d.native || {}, installable = d.installable || {};
  const sbReq = d.singbox_required || [];
  const sbSet = new Set(sbReq);
  // Where no sing-box is installed nothing goes "via" it: these protocols would need it.
  const noCore = isNativeOnly(state.health) && !state.health.singbox.available;
  // Title carries the detected platform so support reports show what we measured on.
  const title = el("div", { class: "row-between", style: "align-items:flex-start;margin-bottom:var(--sp-3)" },
    el("div", { class: "card-title" }, t("Native support")),
    d.platform ? el("span", { class: "badge proto" }, d.platform) : null);
  b.appendChild(title);

  // One union of all protocols we know about, kept in a stable order.
  const all = [];
  const seen = new Set();
  const push = k => { if (k && !seen.has(k)) { seen.add(k); all.push(k); } };
  Object.keys(native).forEach(push);
  Object.keys(installable).forEach(push);
  sbReq.forEach(push);

  if (!all.length) {
    b.appendChild(el("div", { class: "hint" }, t("No capability data reported.")));
  } else {
    const rows = el("div", { style: "display:flex;flex-direction:column;gap:var(--sp-2)" });
    all.forEach(proto => {
      let pill;
      if (native[proto]) {
        // kernel/firmware-native — carried without sing-box.
        pill = el("span", { class: "pill st ok", title: t("Carried by the kernel / firmware — no sing-box needed") },
          el("span", { class: "dot" }), t("NATIVE"));
      } else if (installable[proto]) {
        // native possible once the package is installed — actionable below in
        // "Recommended installs"; the pill flags it so the per-protocol row is consistent.
        pill = el("span", { class: "pill st warn", title: t("Native once this package is installed") },
          el("span", { class: "dot" }), t("install") + ": " + installable[proto]);
      } else if (sbSet.has(proto)) {
        // only reachable via the sing-box core.
        pill = noCore ? el("span", { class: "pill st muted" }, t("needs sing-box"))
          : el("span", { class: "pill st muted", title: t("Carried by the sing-box core") }, t("via sing-box"));
      } else {
        pill = el("span", { class: "pill st muted" }, "—");
      }
      rows.appendChild(el("div", { class: "row-between", style: "gap:var(--sp-3);align-items:center" },
        el("span", { style: "font-size:var(--fs-control);font-weight:500" }, proto), pill));
    });
    // Same shape as the native-DNS card in AUD-77, found the same way: on the Keenetic this card
    // measured 816px — 45% of a 1793px Diagnostics page — because a real platform reports a row per
    // protocol plus its recommended installs, where the demo reports a handful. Lead with the count
    // the reader came for (how much this router carries WITHOUT sing-box) and disclose the matrix.
    // The recommended installs below stay open: they are the actionable part.
    const nNative = all.filter(p => native[p]).length;
    const nInst = all.filter(p => !native[p] && installable[p]).length;
    const nVia = all.filter(p => !native[p] && !installable[p] && sbSet.has(p)).length;
    const bits = [t("{0} of {1} carried natively", nNative, all.length)];
    if (nInst) bits.push(t("{0} native once installed", nInst));
    if (nVia) bits.push(noCore ? t("need sing-box: {0}", nVia) : t("{0} via sing-box", nVia));
    b.appendChild(el("div", { class: "ns-sum" }, bits.join(" · ")));
    const det = el("details", { class: "ns-det" }, el("summary", { class: "hint" }, t("Show each protocol")));
    det.appendChild(rows);
    b.appendChild(det);
  }

  // Recommended installs — turn the "install: <pkg>" pills into copyable opkg
  // commands so the user can act without leaving the page. Detect + recommend only;
  // nothing is executed here. Skipped entirely when nothing is installable.
  const recos = Object.keys(installable)
    .filter(p => !native[p] && installable[p]) // a kernel-native proto never needs a package
    .map(p => ({ proto: p, pkg: installable[p] }));
  if (recos.length) {
    const platform = d.platform || "";
    const sec = el("div", { style: "margin-top:var(--sp-3);border-top:1px solid var(--divider);padding-top:var(--sp-3)" },
      el("div", { class: "hint", style: "font-weight:600;margin-bottom:var(--sp-2)" }, t("Recommended installs")));
    recos.forEach(({ proto, pkg }) => {
      if (platform === "keenetic") {
        // Keenetic native protos are FIRMWARE COMPONENTS managed by the device's own UI —
        // NOT opkg-installable, so an "opkg install" command would be wrong. Recommend
        // enabling them in the Keenetic app instead (detect+recommend scope; WR never writes
        // ndmc). Show an instruction, not a copyable shell command.
        sec.appendChild(el("div", { style: "display:flex;flex-direction:column;gap:4px;margin-bottom:var(--sp-2)" },
          el("div", { class: "hint" }, proto + " — " + t("not enabled (firmware component)")),
          el("div", { class: "hint", style: "color:var(--muted)" },
            t("Enable it in the Keenetic app (System → Component options) and reboot — it then routes natively."))));
        return;
      }
      // AmneziaWG is not in OpenWrt's own feeds: `apk add kmod-amneziawg` fails until WayHop's feed
      // and key are added. The Components page runs install-awg.sh, which adds them, picks the kmod or
      // userspace path for this kernel and rolls back on failure, so send the operator there instead.
      if (proto === "amneziawg") {
        sec.appendChild(el("div", { style: "display:flex;flex-direction:column;gap:4px;margin-bottom:var(--sp-2)" },
          el("div", { class: "hint" }, proto + " — " + t("not built in")),
          el("div", { style: "display:flex;gap:var(--sp-2);align-items:center;flex-wrap:wrap" },
            el("a", { class: "btn btn-sm", href: "#updater", "aria-label": t("Install it on Components") + " " + proto }, t("Install it on Components")))));
        return;
      }
      // OpenWrt (and default): a copyable install command for THIS host's package manager.
      //
      // This used to hardcode `opkg update && opkg install`. OpenWrt moved to apk in 24.10, and on a
      // 25.12 box there is no opkg binary at all — the command could not run. The daemon already
      // detects the manager and ships the exact command per protocol (`install_cmds`, alongside
      // `package_manager`); this page was throwing that away and printing its own guess. Prefer what
      // the router reported; fall back to composing from the reported manager; keep opkg only as the
      // last resort for a daemon too old to report either.
      //
      // Not a hypothetical: the test router reports `package_manager: "apk"`, and `/etc/opkg` exists on it
      // even though opkg does not — so neither the version nor a directory can stand in for asking.
      const mgr = d.package_manager || "";
      const cmd = (d.install_cmds && d.install_cmds[proto])
        || (mgr === "apk" ? "apk update && apk add " + pkg
          : mgr === "opkg" ? "opkg update && opkg install " + pkg
            : "opkg update && opkg install " + pkg);
      const code = el("code", { class: "mono", style: "font-family:ui-monospace,Menlo,Consolas,monospace;font-size:var(--fs-small);background:var(--card-2);border-radius:5px;padding:2px 6px;word-break:break-all" }, cmd);
      const copy = el("button", { class: "btn btn-sm", title: t("Copy command"), "aria-label": t("Copy command") + " " + proto, onclick: () => copyText(cmd) }, t("Copy"));
      sec.appendChild(el("div", { style: "display:flex;flex-direction:column;gap:4px;margin-bottom:var(--sp-2)" },
        el("div", { class: "hint" }, proto + " — " + t("not built in")),
        el("div", { style: "display:flex;gap:var(--sp-2);align-items:center;flex-wrap:wrap" }, code, copy)));
    });
    b.appendChild(sec);
  }

  // Detected native tunnels — what /api/vpn/discover already found on the router
  // (iface · type · name). Each row gets an "Adopt as exit" button that POSTs to
  // /api/vpn/adopt: the OS keeps owning the tunnel; WayHop only adds a DISABLED
  // external endpoint that ROUTES THROUGH it. Best-effort: a 404 / empty list shows
  // nothing extra, mirroring loadNativeCaps' own graceful try/catch.
  try {
    const dv = await api.get("/api/vpn/discover");
    if (stale()) return;   // a newer run has already cleared and repainted the card
    const vpns = (dv && dv.vpns) || [];
    if (vpns.length) {
      // Tunnels already represented by an external endpoint shouldn't offer Adopt again. The server
      // decides (v.adopted), matching by public key first: an interface-name match alone would hide
      // a new Keenetic tunnel that reused a deleted one's WireguardN slot.
      const sec = el("div", { style: "margin-top:var(--sp-3);border-top:1px solid var(--divider);padding-top:var(--sp-3)" },
        el("div", { class: "hint", style: "font-weight:600;margin-bottom:var(--sp-2)" }, t("Detected native tunnels")),
        // One-time explainer: adopting is non-destructive and never auto-enables.
        el("div", { class: "hint", style: "color:var(--ink-2);margin-bottom:var(--sp-2);line-height:1.5" },
          t("WayHop will ROUTE THROUGH the tunnel but does not manage it (the OS owns it). It is added disabled — enable it in Connections to start routing.")));
      vpns.forEach(v => {
        // The name is what the ROUTER calls this tunnel — on KeeneticOS the description the
        // operator typed in its own UI, which is also the name WayHop gives the endpoint it creates
        // on adopt. It used to be dropped in favour of the public key, and on the KeeneticOS
        // discovery path the key is empty (`show interface` does not expose it), so the row
        // collapsed to "nwg2 · amneziawg": measured on a live Keenetic, six tunnels named
        // WgProvider_Malta … LanAccessTunnel in NDM and told apart by nothing on this page, with
        // the one adoptable row asking him to guess which tunnel he was about to add. The key stays
        // as the fallback identity for a host that reports one and no name.
        const parts = [v.iface, v.type, v.name || v.public_key].filter(Boolean);
        const statusPill = v.active
          ? el("span", { class: "pill st ok", title: t("Tunnel has a recent handshake") }, el("span", { class: "dot" }), t("active"))
          : el("span", { class: "pill st muted", title: t("Configured but no recent handshake") }, t("idle"));
        // Adopt button: disabled-looking "Adopted" once an external endpoint exists
        // for this iface; otherwise a btn-sm that adopts + refreshes the card.
        // Both states name their interface. The live test router has awg0 AND awg1 adopted, which put
        // two controls called "Adopted" on the page with nothing to tell them apart — the same
        // object-less naming the Failover actions had, and invisible on a demo with no native
        // tunnels at all.
        const represented = !!v.adopted;
        const adoptBtn = v.needs_repair
          ? el("button", { class: "btn btn-sm", "aria-label": t("Repair adoption") + " " + v.iface, title: t("Capture this KeeneticOS tunnel's exact ownership and NDM identity without changing whether it is enabled"),
              onclick: async () => {
                try {
                  await api.post("/api/vpn/adopt", { iface: v.iface });
                  await reread();
                  toast(t("Repaired adoption metadata for {0}", v.iface), "ok");
                  loadNativeCaps();
                } catch (err) { toast(err.message, "err"); }
              } }, t("Repair adoption"))
          : represented
          ? el("button", { class: "btn btn-sm", disabled: "true", "aria-label": t("Adopted") + " " + v.iface, title: t("Already added as a routing exit") }, t("Adopted"))
          : el("button", { class: "btn btn-sm", "aria-label": t("Adopt as exit") + " " + v.iface, title: t("Add this OS-owned tunnel as a routing exit (added disabled — WayHop will not manage it)"),
              onclick: async () => {
                try {
                  await api.post("/api/vpn/adopt", { iface: v.iface });
                  // Keep the profile fresh so the Connections page + the re-rendered
                  // card both see the new external endpoint, then refresh the card.
                  await reread();
                  toast(t("Adopted {0} — enable it in Connections to route through it", v.iface), "ok");
                  loadNativeCaps();
                } catch (err) { toast(err.message, "err"); }
              } }, t("Adopt as exit"));
        // .nt-row rather than row-between: as flex rows the right-hand cluster was as wide as that
        // row's own button label, so the one interface still offering "Adopt as exit" put its status
        // pill 62px left of every "Adopted" row above it.
        sec.appendChild(el("div", { class: "nt-row" },
          el("span", { class: "nt-name", title: parts.join(" · ") }, parts.join(" · ")),
          el("span", { class: "nt-acts" }, statusPill, adoptBtn)));
      });
      b.appendChild(sec);
    }
  } catch (_) { /* endpoint absent (404) or unreachable — show nothing extra */ }

  // sing-box presence — the core that carries everything not natively supported.
  // When the live profile is native-only (kernel plane carries everything in fast mode),
  // an absent core is BY DESIGN: show a positive "not required" badge instead of a red
  // "absent" warning. The native-only signal is read defensively from the capabilities
  // payload (d.native_only) or, failing that, the daemon health verdict — so when neither
  // field is present this falls back to the existing present/absent pill, unchanged.
  const sbNativeOnly = !!d.native_only || isNativeOnly(state.health);
  const sbPill = d.singbox_present
    ? el("span", { class: "pill st ok" }, el("span", { class: "dot" }), t("present"))
    : sbNativeOnly
      ? el("span", { class: "pill st ok", title: t("Every endpoint is kernel-native and traffic is routed by the kernel plane in fast mode, so the sing-box core is intentionally not running.") }, el("span", { class: "dot" }), t("not required"))
      : el("span", { class: "pill st warn" }, el("span", { class: "dot" }), t("absent"));
  b.appendChild(el("div", { class: "row-between", style: "gap:var(--sp-3);align-items:center;margin-top:var(--sp-3);border-top:1px solid var(--divider);padding-top:var(--sp-3)" },
    el("span", { class: "hint" }, "sing-box"), sbPill));
  if (sbNativeOnly && !d.singbox_present)
    b.appendChild(el("div", { class: "hint", style: "color:var(--ok);margin-top:var(--sp-2)" }, t("Native-only mode — sing-box not required")));
}

// healthBatteryCard holds the rows of the full check. The verdict, the run button and the report
// controls moved to the page verdict on top (diagVerdictCard, stage 3): two cards both asking "is
// everything working?" was the same answer twice. Hidden until a full check has run.
function healthBatteryCard() {
  const card = el("div", { class: "card", id: "hbat", hidden: state.hbat ? null : "" });
  card.appendChild(el("div", { class: "row-between" }, el("div", { class: "card-title" }, t("Full check results")), diagCopyControls()));
  card.appendChild(el("div", { id: "hbat-verdict", class: "hint", style: "margin-top:4px" }));
  card.appendChild(el("div", { id: "hbat-rows", class: "health-rows", style: "margin-top:12px" }));
  return card;
}

// diagCopyOff: "Copy report" is off until the full check has run, and said nothing about why: the
// page opens with it greyed out and no hint that the check above makes the report.
function diagCopyOff(btn, off) {
  btn.disabled = off;
  btn.title = off ? t("The report is ready once the full check has run.") : "";
}
// diagRunControls: run the full check, or collect the file for somebody who helps. Built once with the
// verdict card; paintDiagVerdict only changes their state.
function diagRunControls() {
  const runBtn = el("button", { class: "btn btn-primary btn-sm", id: "hbat-run", type: "button",
    onclick: () => { runHealthBattery(); diagOpenCheck(""); } }, t("Run the full check"));
  return el("div", { class: "diag-v-ctl" }, runBtn,
    el("button", { class: "btn btn-sm", id: "diag-report", type: "button", onclick: () => reportProblem() }, t("Report a problem")));
}

// reportProblem collects what a person who helps asks for first: the router, what is broken, why changes
// were not applied, the last log lines. The daemon replaces the keys and the addresses (supportscrub.go).
// What is saved is the very text on the screen, so its owner can read it before passing it on.
function reportProblem() {
  let text = "";
  const say = el("div", { class: "hint", role: "status", style: "margin-top:12px" });
  const pre = el("pre", { class: "log-view", tabindex: "0" });
  const look = el("details", { hidden: "", style: "margin-top:12px" }, el("summary", {}, t("See what is in the file")), pre);
  const save = el("button", { class: "btn btn-primary", type: "button", disabled: "", onclick: () => {
    const a = el("a", { href: URL.createObjectURL(new Blob([text], { type: "application/json" })),
      // Not named after the router like a backup: the panel may be open by a name of its owner's.
      download: "wayhop-report-" + new Date().toISOString().slice(0, 10) + ".json" });
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 60000);
  } }, t("Save the file"));
  const copy = el("button", { class: "btn", type: "button", disabled: "", onclick: () => copyText(text) }, t("Copy"));
  const load = async () => {
    say.replaceChildren(el("span", { class: "spin" }), " ", t("Checking the router and collecting the file. It takes up to 20 seconds."));
    try {
      await waitForAuthentication();
      const r = await fetchRead("/api/support-bundle");
      if (!r.ok) throw handleAuthAPIError(await apiErr(r));
      text = await r.text();
    } catch (e) {
      say.replaceChildren(errNode(e.message), " ", el("button", { class: "btn btn-sm", type: "button", onclick: load }, t("Retry")));
      return;
    }
    say.textContent = t("The file is ready: {0}. Nothing is sent by itself: save it and attach it to your message.", fmtBytes(new Blob([text]).size));
    pre.textContent = text;
    look.hidden = false;
    save.disabled = copy.disabled = false;
    if (save.isConnected) save.focus();
  };
  modal({
    title: t("Report a problem"),
    body: el("div", {},
      el("div", {}, t("One file for the person who helps you: the router and its firmware, what does not work, why changes were not applied and the last lines of the log.")),
      el("div", { class: "hint full", style: "margin-top:8px" }, t("Passwords, keys, links, the addresses of your servers, your own address and the names of sites are already replaced in it. The names you gave to connections, groups and lists stay, and so do addresses inside the home network.")),
      say, look),
    footer: [el("a", { class: "btn btn-ghost", target: "_blank", rel: "noopener noreferrer", href: "https://github.com/awadak3davra/wayhop/issues/new",
      title: t("Everyone can read what is written there.") }, t("Write on GitHub")), copy, save],
  });
  load();
}

// diagCopyControls copies the full check's own report (IPs masked by default); it stands with the results.
function diagCopyControls() {
  const copyBtn = el("button", { class: "btn btn-sm", id: "hbat-copy", type: "button", onclick: () => copyReport() }, "Copy report");
  loadFastestInfo(); // the report's fastest-list summary, read ahead so the copy stays synchronous
  diagCopyOff(copyBtn, !(state.hbat && !state.hbat.running));
  // Mask toggle (default ON): the report carries exit IP + ISP/ASN once geo is in,
  // so scrub public IPs / keys / tokens before it lands on a clipboard or support chat.
  const maskCb = el("input", { type: "checkbox", id: "hbat-mask", style: "margin:0" });
  maskCb.checked = localStorage.getItem("wr_mask_report") !== "0";
  maskCb.onchange = () => localStorage.setItem("wr_mask_report", maskCb.checked ? "1" : "0");
  const maskLbl = el("label", { class: "hint", style: "display:flex;gap:5px;align-items:center;cursor:pointer;user-select:none", title: "Hide public IPs, keys and tokens in the copied report" }, maskCb, t("Mask IPs"));
  return el("div", { class: "diag-v-ctl" }, copyBtn, maskLbl);
}

async function runHealthBattery() {
  const abort = {};
  state.hbat = { ranAt: Date.now(), results: {}, busy: {}, open: {}, abort, running: true };
  paintBattery();
  const mine = () => state.hbat && state.hbat.abort === abort;
  const set = (id, r) => { if (mine()) { state.hbat.results[id] = r; paintBattery(); } };
  try {
    const safe = (id, fn) => async () => { try { set(id, await withHealthCheckDeadline(fn)); } catch (e) { set(id, { status: "warn", summary: t("check failed"), detail: e.message }); } };
    const tasks = Object.keys(CHECKS).map(id => safe(id, CHECKS[id]));
    tasks.push(async () => { // backend-only probes folded in: clock skew + IPv6 leak + DoH
      // The server's LABEL is kept. Dropping it was half of why rows the daemon computes never
      // reached the screen: an id absent from HC_LABEL had nothing to be called, so the fixed list
      // below looked like the only safe thing to render.
      try { const d = await withHealthCheckDeadline(() => api.get("/api/healthcheck")); (d.checks || []).forEach(c => set(c.id, { status: c.status, summary: c.summary, detail: c.detail, fix: c.fix, label: c.label, diag: hcDiagOf(c) })); }
      catch (e) { HC_BACKEND.forEach(id => set(id, { status: "warn", summary: t("unavailable"), detail: e.message })); }
    });
    await runPool(tasks, 3);
  } catch (e) {
    // A programming error must be terminal too. Fill only missing standard rows so completed
    // evidence is preserved and the operator can see that the remaining checks were not verified.
    batteryIds(state.hbat ? state.hbat.results : {}).forEach(id => {
      if (mine() && !state.hbat.results[id]) set(id, { status: "warn", summary: t("check failed"), detail: e.message });
    });
  } finally {
    if (mine()) { state.hbat.running = false; paintBattery(); }
  }
}

function paintBattery() {
  const card = document.getElementById("hbat");
  if (!card || !state.hbat) return;
  const h = state.hbat, res = h.results;
  const done = hcIds(res).map(id => res[id]).filter(Boolean);
  // An `na` row never colours the page: it reports that a check did not run, which is not a verdict
  // about the router. Folding it into either side is what this whole status was added to stop.
  const ran = done.filter(r => r.status !== "na");
  const skipped = done.length - ran.length;
  const worst = ran.reduce((a, r) => r.status === "fail" ? "fail" : (r.status === "warn" && a !== "fail") ? "warn" : a, "pass");
  const card0 = document.getElementById("hbat");
  if (card0) card0.hidden = false;
  const vb = document.getElementById("hbat-verdict");
  if (vb) {
    vb.innerHTML = "";
    if (h.running) { const ids = batteryIds(res); vb.appendChild(el("div", {}, el("span", { class: "spin" }), " ", t("Checking… {0}/{1}", ids.filter(id => res[id]).length, ids.length))); }
    else if (done.length) {
      const fails = ran.filter(r => r.status === "fail").length, warns = ran.filter(r => r.status === "warn").length;
      // "Everything's working" over a run where six checks never ran is the claim this counts away
      // from. With nothing left to run it stays exactly as short as it was.
      const txt = !ran.length ? t("Nothing could be checked here")
        : worst === "fail" ? t("Something is broken") + (fails > 1 ? " (" + fails + ")" : "")
          : worst === "warn" ? warns + " " + (warns > 1 ? t("things to look at") : t("thing to look at"))
            : t("Everything's working");
      // The big verdict is the page's, on top; this card states the run's own result in one line.
      const tally = ran.length ? t("{0} checked", ran.length) : "";
      const line = [txt, tally, skipped ? t("{0} not checked here", skipped) : "", t("Checked") + " " + timeAgo(h.ranAt)]
        .filter(Boolean).join(" · ");
      vb.appendChild(el("div", {}, line));
    }
    // After a fix the failed checks run again by themselves (C4B-U8); this line says so while they
    // run and what came of it after.
    const rr = h.rerun;
    if (rr && !h.running) {
      vb.appendChild(el("div", { role: "status" }, rr.running
        ? [el("span", { class: "spin" }), " ", tn("{0} result is from before the last change; checking it again…|{0} results are from before the last change; checking them again…", rr.total)]
        : t("After the last change: fixed {0} of {1} · {2} left", rr.fixed, rr.total, rr.left)));
    }
  }
  paintDiagVerdict(); // the page verdict counts the full check's failures too
  const cb = document.getElementById("hbat-copy"); if (cb) diagCopyOff(cb, h.running || !done.length);
  const rb = document.getElementById("hbat-run"); if (rb) rb.disabled = h.running;
  const wrap = document.getElementById("hbat-rows");
  if (wrap) {
    wrap.innerHTML = "";
    h.open = h.open || {};
    // While running the rows keep their places (they fill in as results arrive); a finished run puts
    // problems first, so a fail is never below a screen of green rows.
    // Rows that will fold under their cause (below) start closed, unlike a lone fail.
    const coreRows = !h.running && diagCoreMissing() ? Object.keys(res).filter(id => DIAG_CORE_IDS.has(id) && diagIsProblem(res[id])) : [];
    if (coreRows.length > 1) coreRows.forEach(id => { if (!(id in h.open)) h.open[id] = false; });
    const ids = batteryIds(res);
    if (!h.running) ids.sort((a, b) => hcRank(res[a]) - hcRank(res[b])); // stable: designed order within a band
    ids.forEach(id => wrap.appendChild(healthRowEl(id, res[id], h.running, (h.busy || {})[id], h.open)));
    // One cause, one row (C4B-G1): with sing-box missing, the checks that fail only because of it sit
    // under the cause, folded, instead of eight rows each restating it. The rows above were appended
    // one per id, in order, so the n-th child is ids[n].
    const caused = !h.running && diagCoreMissing() ? ids.filter(id => DIAG_CORE_IDS.has(id) && diagIsProblem(res[id])) : [];
    if (caused.length > 1) {
      const inGroup = new Set(caused), rows = [...wrap.children];
      wrap.replaceChildren(diagCauseBlock(caused, h), ...rows.filter((_, i) => !inGroup.has(ids[i])));
    }
  }
}

// diagCauseBlock is the missing core as one row with its one action, and the checks it explains in a
// fold under it. Each of them keeps its own result, but its fix names the cause: a server or port fix
// on "VPN servers are unreachable" sent the operator after the wrong thing.
const DIAG_CAUSE_KEY = "__cause_core";
function diagCauseBlock(ids, h) {
  const res = h.results;
  ids.forEach(id => { if (!(id in h.open)) h.open[id] = false; });
  const det = el("details", { class: "diag-cause-rows", open: h.open[DIAG_CAUSE_KEY] ? "" : null },
    el("summary", {}, tn("Show the {0} check it explains|Show the {0} checks it explains", ids.length)),
    ...ids.map(id => healthRowEl(id, Object.assign({}, res[id], {
      fix: t("This check fails because sing-box is not installed. Install it on Components, then check again."),
    }), false, (h.busy || {})[id], h.open)));
  det.addEventListener("toggle", () => { h.open[DIAG_CAUSE_KEY] = det.open; });
  return el("div", { class: "diag-cause-block" },
    el("div", { class: "health-row" },
      statusPill("err", t("fail")),
      el("span", { class: "lbl" }, t("sing-box is not installed")),
      el("span", { class: "res" }, tn("{0} check fails because of it|{0} checks fail because of it", ids.length)),
      // The page's primary for this is in the verdict card above; this one is a plain button.
      el("a", { class: "btn btn-sm", href: "#updater", "aria-label": t("Install sing-box") }, t("Install sing-box"))),
    det);
}

function healthRowEl(id, r, running, busy, open) {
  // Every name below is the title matched to the row's value (diagRowTitle, C4B-G1).
  const hcLabel = typeof diagRowTitle === "function" ? diagRowTitle : globalThis.hcLabel;
  const chipCls = busy || (!r && running) ? "muted" : !r ? "muted"
    : r.status === "na" ? "muted" : r.status === "pass" ? "ok" : r.status === "warn" ? "warn" : "err";
  const chipInner = busy || (!r && running) ? el("span", { class: "spin" }) : !r ? el("span", { class: "dot", style: "opacity:.3" }) : el("span", { class: "dot" });
  const chipLabel = busy || (!r && running) ? t("checking…") : !r ? t("pending")
    : r.status === "na" ? t("not checked") : r.status === "pass" ? t("pass") : r.status === "warn" ? t("warning") : t("fail");
  const chip = el("span", { class: "pill " + chipCls, role: "img", "aria-label": chipLabel }, chipInner);
  // r.summary/detail/fix may be server-provided (backend checks) — translate them here too.
  // Client-side chk* strings are already localized, so t() is a no-op pass-through for those.
  const res = el("span", { class: "res" }, busy ? t("checking…") : !r && running ? t("checking…") : !r ? "—" : (r.summary ? hcText(r.summary) : ""));
  // per-row re-check: re-run just this check after a fix, without the whole battery
  const recheck = el("button", { class: "btn-icon", title: t("Re-check"), "aria-label": t("Check again: {0}", hcText(hcLabel(id, r))), onclick: (e) => { e.stopPropagation(); recheckOne(id); } }, "↻");
  recheck.disabled = !!(running || busy);
  // The daemon names its own checks; HC_LABEL only overrides the ones the page words differently.
  // Falling straight through to the raw id put `dns-bypass` on screen as "dns-bypass".
  const head = el("div", { class: "health-row" }, chip, el("span", { class: "lbl" }, hcText(hcLabel(id, r))), res, recheck);
  const expandable = r && !busy && ((r.status !== "pass" && r.status !== "na") || r.detail || r.kb || r.fix || r.diag);
  if (!expandable) return head;
  const isOpen = open && id in open ? open[id] : r.status === "fail";
  const chev = el("span", { class: "hint", style: "margin:0 2px" }, isOpen ? "▴" : "▾");
  head.insertBefore(chev, recheck);
  head.style.cursor = "pointer";
  const body = el("div", { class: "health-body", style: "padding:4px 0 10px 30px;display:" + (isOpen ? "" : "none") });
  if (r.fix) body.appendChild(el("div", { style: "background:var(--card-2);border-radius:8px;padding:10px 12px;line-height:1.55;white-space:pre-wrap" }, el("b", {}, t("Fix") + ": "), hcText(r.fix)));
  // The button goes where the fix text points (C3B-G1): a check that fails for want of sing-box
  // says "install sing-box on Components", so its button opens Components, not Connections.
  const deep = r.status !== "pass" && typeof diagCoreMissing === "function" && DIAG_CORE_IDS.has(id) && diagCoreMissing() ? "updater" : r.deep;
  if (deep && HC_DEEP[deep]) body.appendChild(el("button", { class: "btn btn-sm", style: "margin-top:8px", onclick: () => { location.hash = HC_DEEP[deep][0]; } }, t(HC_DEEP[deep][1])));
  if (r.kb) r.kb.forEach(e => body.appendChild(kbCard(e)));
  // A cascade check carries the same measurements as a tunnel test (app.js ufDiagView).
  if (r.diag) body.appendChild(ufDiagView(r.diag));
  if (r.detail) body.appendChild(el("details", { style: "margin-top:8px" }, el("summary", { class: "hint", style: "cursor:pointer" }, t("Show details")), mono(hcText(r.detail))));
  body.appendChild(el("button", { class: "btn btn-sm", style: "margin-top:8px", "aria-label": t("Copy") + " " + hcText(hcLabel(id, r)), onclick: () => copyText("[" + r.status.toUpperCase() + "] " + hcText(hcLabel(id, r)) + " — " + (r.summary || "") + (r.detail ? "\n" + r.detail : "")) }, t("Copy")));
  if (open) open[id] = isOpen;
  const toggle = () => {
    const showing = body.style.display !== "none";
    body.style.display = showing ? "none" : "";
    chev.textContent = showing ? "▾" : "▴";
    chev.setAttribute("aria-expanded", showing ? "false" : "true");
    if (open) open[id] = !showing;
  };
  head.onclick = toggle; // mouse: click anywhere on the row
  // Keyboard access: the row contains a nested Re-check button so the row div can't be role=button
  // (nested interactives). Expose the toggle on the chevron instead — role=button + tabindex +
  // Enter/Space (like the IPTV expander). stopPropagation so a chevron click doesn't also fire head.onclick.
  chev.setAttribute("aria-expanded", isOpen ? "true" : "false");
  a11yClick(chev, (ev) => { if (ev && ev.stopPropagation) ev.stopPropagation(); toggle(); }, t("Details: {0}", hcText(hcLabel(id, r))));
  return el("div", {}, head, body);
}

// RL_MEM_COLOURS gives each list a stable slot colour so the bar and the per-row figures below it
// name the same thing. Position-based rather than hashed: the row order IS the match order, so the
// bar reads left to right the way the list does top to bottom.
const RL_MEM_COLOURS = ["var(--accent)", "var(--ok)", "var(--warn)", "#a78bfa", "#22d3ee", "#f472b6", "#facc15", "#94a3b8"];

// listMemoryCard shows what the routing lists cost in kernel memory: one bar segmented per list, and
// a figure per list beneath it.
//
// The numbers come from the kernel's own accounting (`ipset list -t`, one call), not from an estimate
// derived from entry counts — a hash set's footprint depends on its sizing, not only on how much is
// in it. A list the kernel holds no set for is ABSENT rather than zero: on a router where the plane
// is not installed nothing is measured, and "costs nothing" would be a different claim.
// Moved from Routing (UI review stage 3): a cost report belongs with what the router reports.
function listMemoryCard(lists) {
  const card = el("div", { class: "card rl-mem", "data-group": "reports" });
  card.appendChild(el("div", { class: "card-title", style: "margin-bottom:8px" }, t("Kernel memory used by routing lists")));
  const body = el("div", {}, el("div", { class: "hint" }, t("measuring…")));
  card.appendChild(body);
  api.get("/api/pbr/lists/memory").then(r => {
    body.innerHTML = "";
    if (!r || !r.measured) {
      body.appendChild(el("div", { class: "hint" }, r && r.reason === "nft"
        ? t("Not measured: nftables does not report how much memory its sets use.")
        : t("Not measured: the kernel routing plane is not installed on this router, so these lists hold no kernel sets.")));
      return;
    }
    const byID = new Map((r.lists || []).map(e => [e.id, e]));
    const shown = lists.map((rl, i) => ({ rl, i, bytes: (byID.get(rl.id) || {}).bytes || 0 }))
      .filter(x => x.bytes > 0);
    if (!shown.length) {
      body.appendChild(el("div", { class: "hint" },
        t("No kernel sets yet — apply the routing plane and these lists will appear here with what they cost.")));
      return;
    }
    const total = shown.reduce((n, x) => n + x.bytes, 0);
    const bar = el("div", { class: "rl-mem-bar", role: "img",
      "aria-label": tn("{0} list holding {1} of kernel memory|{0} lists holding {1} of kernel memory", shown.length, fmtBytes(total)) });
    shown.forEach(x => {
      // Percent of the total, floored at a visible sliver: a list costing 800 bytes next to one
      // costing half a megabyte would otherwise be an invisible segment with a legend entry.
      const pct = Math.max(1.5, (x.bytes * 100) / total);
      bar.appendChild(el("span", { class: "rl-mem-seg",
        style: "width:" + pct.toFixed(2) + "%;background:" + RL_MEM_COLOURS[x.i % RL_MEM_COLOURS.length],
        title: (x.rl.name || x.rl.id) + " — " + fmtBytes(x.bytes) }));
    });
    body.appendChild(bar);
    const legend = el("div", { class: "rl-mem-legend" });
    shown.sort((a, b) => b.bytes - a.bytes).forEach(x => {
      legend.appendChild(el("div", { class: "rl-mem-item" },
        el("span", { class: "rl-mem-dot", style: "background:" + RL_MEM_COLOURS[x.i % RL_MEM_COLOURS.length] }),
        el("span", { class: "rl-mem-name" }, x.rl.name || x.rl.id),
        el("span", { class: "rl-mem-size" }, fmtBytes(x.bytes))));
    });
    body.appendChild(legend);
    body.appendChild(el("div", { class: "hint" },
      t("{0} in total. This is kernel memory, held for as long as the lists are applied.", fmtBytes(total))));
  }).catch(e => {
    body.innerHTML = "";
    body.appendChild(el("div", { class: "hint" }, errNode(t("Could not read kernel memory: {0}", e.message))));
  });
  return card;
}

function timeAgo(ms) { return fmtAgo(ms); }

/* ---------- the verdict: "is everything working?" answered before anything is run ----------
 * Built from what the router already reports (exits, routing lists, paths to servers, the kernel
 * lists, the engine) plus the last full check when one ran. Each problem links to where it is fixed;
 * a check from the full run scrolls to its row and opens it. */
let diagLive = null;
function diagVerdictCard() {
  diagLive = null;
  const card = el("div", { class: "card diag-verdict", id: "diag-verdict" },
    el("div", { class: "diag-v-head", id: "diag-v-head" }),
    el("ul", { class: "diag-v-list", id: "diag-v-list" }),
    el("div", { class: "diag-v-run" }, el("span", { class: "hint", id: "diag-v-run" }), diagRunControls()));
  const load = async () => {
    const get = p => api.get(p).catch(() => null);
    const [health, lists, under, pbr] = await Promise.all([get("/api/health"), get("/api/routing/status"), get("/api/underlay"), get("/api/pbr/status")]);
    diagLive = { health, lists, under, pbr };
    paintDiagVerdict();
  };
  load();
  onPageRepaint(paintDiagVerdict); // exits' health is live: repaint with the health tick
  // Live like the recorder: re-read on a slow timer, retired when the page is left.
  const iv = setInterval(() => { if (!card.isConnected) { clearInterval(iv); return; } load(); }, 30000);
  return card;
}

// One root cause, one problem (C3B-G1, RULES X2/X5): with sing-box missing, every check that only fails
// because of it folds under "sing-box is not installed", with the install as its action. DIAG_CORE_IDS
// are the full-check rows that cannot pass without the core.
const DIAG_CORE_IDS = new Set(["core", "tunnels", "endpoint_reach", "internet", "censored", "exit", "services", "native_only", "singbox-build"]);
// diagAddToList adds one site or address to a list's own entries. Saved, not in force: it waits for Apply
// like every other change, and says so.
async function diagAddToList(rl, entry) {
  rl.manual = rl.manual || [];
  const had = rl.manual.includes(entry);
  if (!had) rl.manual.push(entry);
  try {
    // The whole list goes back, so it must still be the list as saved (QA-152).
    keepRev(rl, await api.post("/api/routing", rl, ifMatch(rl)));
    updateDirty();
    toastSavedPendingApply(t("Added {0} → {1}", entry, rl.name || rl.id));
    return true;
  } catch (e) {
    if (!had) rl.manual.splice(rl.manual.indexOf(entry), 1); // roll back the optimistic add
    toast(e.message, "err");
    return false;
  }
}
// diagListPicker is btn with the choice of a list behind it. onNew, when given, is what "New list" does.
function diagListPicker(btn, entry, lists, onNew) {
  const sel = el("select", { "aria-label": t("Add to list"), style: "font-size:12px;padding:2px 4px;width:auto;max-width:220px" },
    ...lists.map(rl => el("option", { value: rl.id }, rl.name || rl.id)), onNew ? el("option", { value: "" }, t("New list")) : null);
  const add = el("button", { class: "btn btn-sm btn-primary", type: "button" }, t("Add"));
  const picker = el("span", { hidden: "", style: "display:inline-flex;align-items:center;gap:6px;margin-left:6px" }, sel, add);
  btn.onclick = () => { if (lists.length) picker.hidden = !picker.hidden; else onNew(); };
  add.onclick = async () => {
    const rl = lists.find(x => x.id === sel.value);
    if (!rl) return onNew && onNew();
    add.disabled = true;
    if (await diagAddToList(rl, entry)) { picker.hidden = true; btn.textContent = t("Added, waits for Apply"); btn.disabled = true; }
    add.disabled = false;
  };
  return el("span", { style: "display:inline-flex;align-items:center;flex-wrap:wrap" }, btn, picker);
}
// routeDestAction: a per-destination "Route" button that adds the observed destination (its sniffed
// domain, or the bare IP as an explicit /32-/128 CIDR) to a chosen routing list's manual entries:
// the "discover what a device reaches → route it" flow (COMMUNITY_BACKLOG Tier-B).
function routeDestAction(d) {
  const entry = d.domain || (String(d.dst).includes(":") ? d.dst + "/128" : d.dst + "/32");
  const btn = el("button", { class: "btn btn-sm", type: "button", title: t("Add this destination to a routing list (staged; apply on the toolbar)") }, t("Route"));
  return diagListPicker(btn, entry, (state.profile && state.profile.routing_lists) || [], () => diagNewList(entry));
}
// diagNewList opens the own-list form on Routing with the site filled in, and the exit that opened it.
function diagNewList(entry, outbound) {
  state.newList = Object.assign({ name: entry.replace(/\/(32|128)$/, ""), manual: [entry] }, outbound ? { outbound } : {});
  location.hash = "#routing";
}
// askSendButton is the cure under an answer that has one: the site does not open directly, opens through a
// connection, and nothing sends it anywhere yet (a list or a default route that does is another cure).
// Offered are the lists whose own exit opened it and that hold for every device; else a new list.
function askSendButton(entry, trace, reach) {
  const rows = (reach && reach.results) || [], direct = rows.find(x => x.egress === "direct"), p = state.profile || {};
  if (!entry || !direct || direct.reachable) return null;
  if (trace && ((trace.configured || []).length || (trace.connections || []).some(c => c.exit && c.exit !== "direct"))) return null;
  if ((p.rules || []).some(r => r.default && r.outbound && r.outbound !== "direct")) return null;
  // A group's row carries the member it resolved to; the group is known by its "▣ " name (askVerdict).
  const opens = id => { const g = findGroup(id); return rows.some(x => x.reachable && (g ? x.name === "▣ " + g.name : x.egress === id && !/^▣ /.test(x.name || ""))); };
  const exit = [...(p.groups || []), ...(p.endpoints || []).filter(e => e.enabled)].map(x => x.id).find(opens);
  if (!exit) return null;
  const lists = (p.routing_lists || []).filter(l => l.enabled !== false && !l.scope_mode && opens(l.outbound));
  return el("div", { style: "margin:8px 0" }, diagListPicker(el("button", { class: "btn btn-primary btn-sm", type: "button" },
    t("Send {0} through the VPN", entry.replace(/\/(32|128)$/, ""))), entry, lists, () => diagNewList(entry, exit)));
}
function diagCoreMissing() {
  const h = (diagLive && diagLive.health) || state.health || {};
  return !!(h.singbox && h.singbox.available === false) && !isNativeOnly(h);
}
// diagNeedsCore: an exit that cannot run without sing-box (the engines the router runs itself can).
function diagNeedsCore(e) { return !!e && (!e.engine || e.engine === "singbox"); }
function diagGroupByCause(out) {
  if (!diagCoreMissing()) return out;
  const caused = out.filter(p => p.cause === "core");
  if (!caused.length) return out;
  const rest = out.filter(p => p.cause !== "core");
  return [{ kind: "err", group: caused, text: t("sing-box is not installed"),
    sub: tn("{0} check fails because of it|{0} checks fail because of it", caused.length),
    action: { label: t("Install sing-box"), href: "#updater" } }, ...rest];
}

// diagProblems lists what is wrong now: kind err (broken) or warn (look at it), the text, and where
// to go (href) or which full-check row to open (row).
function diagProblems() {
  const out = [];
  const L = diagLive || {};
  const prof = state.profile || {};
  const h = L.health || state.health || {};
  const eps = (prof.endpoints || []).filter(e => e.enabled);
  if (!h.demo && eps.length && !(h.singbox && h.singbox.running) && !isNativeOnly(h)) {
    out.push({ kind: "err", text: t("The proxy engine is not running"), row: "core", cause: "core" });
  }
  if (failoverState.local_fault) out.push({ kind: "err", text: t("No connection answers"), href: "#connections" });
  eps.filter(e => (healthMap[e.id] || {}).state === "down").forEach(e =>
    out.push({ kind: "err", text: t("{0} does not answer", ufShort(e.name || e.id)), href: "#connections", item: diagExitSel(e.id),
      cause: diagNeedsCore(e) ? "core" : "" }));
  (Array.isArray(L.lists) ? L.lists : []).forEach(s => {
    const rl = (prof.routing_lists || []).find(x => x.id === s.id);
    // Kept: the source fails and the list still routes by the copy it has; its row on Routing says so.
    if (rl && rl.enabled !== false && !s.ok && !s.kept) out.push({ kind: "err", text: t("The source of list {0} does not work", rl.name || rl.id), href: "#routing", item: diagListSel(rl.id) });
  });
  ((L.under && L.under.tunnels) || []).forEach(u => {
    const n = ufShort(u.name || u.id);
    if (u.state === "down") out.push({ kind: "err", text: t("{0} has no path to its server", n), href: "#connections", item: diagExitSel(u.id) });
    else if (u.state === "fallback") out.push({ kind: "warn", text: t("{0} reaches its server over a backup path", n), href: "#connections", item: diagExitSel(u.id) });
    else if (u.state === "direct") out.push({ kind: "warn", text: t("{0} reaches its server directly through the provider: every tunnel set to carry it failed", n), href: "#connections", item: diagExitSel(u.id) });
  });
  if (L.pbr && L.pbr.installed && L.pbr.stale) out.push({ kind: "warn", text: t("Routing lists in the router are out of date, press Apply"), href: "#routing" });
  const hb = state.hbat;
  if (hb && !hb.running) {
    hcIds(hb.results).forEach(id => {
      const r = hb.results[id];
      if (!r || (r.status !== "fail" && r.status !== "warn")) return;
      out.push({ kind: r.status === "fail" ? "err" : "warn", text: hcText(diagRowTitle(id, r)) + (r.summary ? ": " + hcText(r.summary) : ""), row: id,
        cause: DIAG_CORE_IDS.has(id) ? "core" : "" });
    });
  }
  return diagGroupByCause(out);
}

// diagExitSel and diagListSel name the row that shows a connection or exit group (Connections) and a
// routing list (Routing). The pages own the markup; these only read the ids they already put on rows.
function diagExitSel(id) { return id ? { sel: "[data-exit-row=\"" + CSS.escape(String(id)) + "\"]", pick: true } : null; }
function diagListSel(id) { return id ? { sel: "[data-rlframe=\"" + CSS.escape(String(id)) + "\"]" } : null; }

// diagGoTo opens the page that holds a failing item and brings that item into view (UI review cycle 2,
// B-G1): the problem links used to land at the top of Connections, leaving the operator to find
// "Hysteria2 JP" among the rest. The page renders on its own after the hash changes; this waits for
// the row (up to a few seconds on a slow router), selects it where the page is master-detail, scrolls
// to it and marks it for a moment. A row that never appears leaves the page open, as before.
function diagGoTo(href, item) {
  if (location.hash !== href) location.hash = href;
  const until = Date.now() + 5000;
  const reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const mark = () => {
    const row = document.querySelector(item.sel);
    if (!row) return;
    row.scrollIntoView({ block: "center", behavior: reduce ? "auto" : "smooth" });
    row.classList.remove("diag-target");
    void row.offsetWidth; // restart the animation when the same row is opened twice
    row.classList.add("diag-target");
    if (typeof row.focus === "function") row.focus({ preventScroll: true });
    setTimeout(() => row.classList.remove("diag-target"), 2000);
  };
  const tick = () => {
    const row = document.querySelector(item.sel);
    if (!row) { if (Date.now() < until) setTimeout(tick, 150); return; }
    // Selecting may redraw the list, so the row is looked up again before it is marked.
    if (item.pick && !row.classList.contains("sel")) { row.click(); setTimeout(mark, 120); } else mark();
  };
  setTimeout(tick, 0);
}

function diagOpenCheck(id) {
  if (id && state.hbat) {
    state.hbat.open = state.hbat.open || {}; state.hbat.open[id] = true;
    if (DIAG_CORE_IDS.has(id)) state.hbat.open[DIAG_CAUSE_KEY] = true; // a row folded under its cause opens with it
    paintBattery();
  }
  const card = document.getElementById("hbat");
  if (!card) return;
  card.hidden = false;
  const reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  card.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "start" });
}

function paintDiagVerdict() {
  const head = document.getElementById("diag-v-head");
  if (!head) return;
  const list = document.getElementById("diag-v-list"), run = document.getElementById("diag-v-run");
  if (!diagLive) {
    head.replaceChildren(el("div", { class: "hero-pill hero-muted" }, el("span", { class: "spin" }), t("Checking…")));
    return;
  }
  const P = diagProblems();
  const errs = P.filter(p => p.kind === "err").length, warns = P.length - errs;
  // Named by aria-label as well as text: a link inside a closed fold has no rendered text, and an
  // audit that reads innerText saw "-> #connections" with no name (C4B-G2).
  const probLink = p => p.href ? el("a", { href: p.href, class: "diag-v-link", "aria-label": p.text, onclick: p.item ? (ev) => { ev.preventDefault(); diagGoTo(p.href, p.item); } : null }, p.text)
    : el("button", { type: "button", class: "linkbtn diag-v-link", "aria-label": p.text, onclick: () => diagOpenCheck(p.row) }, p.text);
  const empty = !P.length && !!(state.applyState || {}).nothing_configured;
  const word = empty ? t("NOT SET UP") : !P.length ? "✓ " + t("Everything's working")
    : errs ? tn("{0} problem|{0} problems", errs) + (warns ? " · " + tn("{0} thing to look at|{0} things to look at", warns) : "")
      : tn("{0} thing to look at|{0} things to look at", warns);
  head.replaceChildren(
    el("div", { class: "hero-pill " + (errs ? "hero-err" : warns ? "hero-warn" : empty ? "hero-muted" : "hero-ok") }, word),
    el("div", { class: "hint" }, empty ? t("Nothing is configured yet — add a connection or a routing list first.") : state.hbat && !state.hbat.running
      ? t("From what the router reports right now and the last full check.") : t("From what the router reports right now.")));
  const wasOpen = fold => list.querySelector("details." + fold + "[open]") ? "" : null;
  // Broken first; the first five shown, the rest under "Show all N".
  P.sort((a, b) => (a.kind === "err" ? 0 : 1) - (b.kind === "err" ? 0 : 1));
  const items = P.map(p => p.group
    // The cause, what it breaks, the one action, and the checks it explains behind a fold.
    ? el("li", { class: "diag-v-cause" },
      statusPill(p.kind, t("fail")),
      el("span", { class: "diag-v-link" }, p.text),
      el("span", { class: "hint" }, " · " + p.sub),
      el("a", { class: "btn btn-primary btn-sm", href: p.action.href, "aria-label": p.action.label }, p.action.label),
      el("details", { class: "diag-v-caused", open: wasOpen("diag-v-caused") }, el("summary", { class: "hint" }, t("Show the checks")),
        el("ul", { class: "diag-v-list" }, ...p.group.map(c => el("li", {}, probLink(c))))))
    : el("li", {},
      statusPill(p.kind, p.kind === "err" ? t("fail") : t("warning")),
      probLink(p)));
  const shown = items.slice(0, 5);
  if (items.length > 5) {
    const more = el("details", { class: "fold-more", open: wasOpen("fold-more") },
      el("summary", { class: "hint" }, t("Show all {0}", items.length)), el("ul", { class: "diag-v-list" }, ...items.slice(5)));
    shown.push(el("li", { class: "diag-v-more" }, more));
  }
  redrawInto(list, shown); // with every health tick: only what changed, so an open fold and the focus stay
  list.hidden = !P.length;
  const hb = state.hbat;
  const go = document.getElementById("hbat-run");
  if (go) go.disabled = !!(hb && hb.running);
  run.textContent = !hb ? t("The full check has not run yet.")
    : hb.running ? t("The full check is running…") : t("Full check: {0}", fmtAgo(hb.ranAt));
}

function copyReport() {
  const h = state.hbat; if (!h) return;
  const mask = !((document.getElementById("hbat-mask") || {}).checked === false); // default ON
  copyText(buildReport(h, mask));
}

function isPrivIP(a, b) { return a === 10 || a === 127 || a === 0 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31); }

// looksLikeLogLine recognises ONE log line by its shape. The paste test in askClassify only catches
// multi-line or very long input, which is not how people ask about a log: they copy the single line
// that looks wrong. Measured on a live Keenetic — pasting
// "2026-08-20 07:11:02 FATAL start service: configure tun interface: invalid argument" (84 chars,
// one line) fell through every branch and answered "could not tell what this is", then advised
// "…or paste a log", which is exactly what had just been done. The knowledge base knows that line.
//
// Deliberately narrow: a leading timestamp, the router's own "+0000 <date>" prefix, or an uppercase
// severity token — and never a single word, which is a name.
function looksLikeLogLine(q) {
  if (!/\s/.test(q)) return false;
  if (/^\d{4}[-/]\d{2}[-/]\d{2}[ T]/.test(q)) return true;
  if (/^\+\d{4}\s+\d{4}[-/]\d{2}/.test(q)) return true;
  return /(^|\s)(FATAL|PANIC|ERROR|WARN|WARNING|INFO|DEBUG|TRACE)(\s|:)/.test(q);
}

function askClassify(raw) {
  const q = (raw || "").trim();
  if (!q) return null;
  // Multi-line or very long input is a paste, not a name. Checked first: a log line can contain a
  // domain, and running a reachability test on the first hostname in someone's stack trace would be
  // a confidently wrong answer.
  if (/\r|\n/.test(q) || q.length > 160) return { kind: "log", value: q };
  const lc = q.toLowerCase();
  const ep = (state.profile.endpoints || []).find(e => e.id === q || (e.name || "").toLowerCase() === lc);
  if (ep) return { kind: "exit", value: q, ep: ep };
  const gr = (state.profile.groups || []).find(g => g.id === q || (g.name || "").toLowerCase() === lc);
  if (gr) return { kind: "exit", value: q, group: gr };
  if (/^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i.test(q)) return { kind: "device", value: q };
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(q)) {
    return isPrivateIPv4(q) ? { kind: "device", value: q } : { kind: "ip", value: q };
  }
  // An IPv6 address (2001:4860:4860::8888) was "could not tell what this is". Link-local and unique
  // local ones (fe80::, fd00::) are devices on the network, as the private IPv4 ranges are.
  if (/^[0-9a-f]{0,4}:[0-9a-f:.]*$/i.test(q) && q.split(":").length > 2) {
    return /^(fe[89ab]|f[cd])/i.test(q) ? { kind: "device", value: q } : { kind: "ip", value: q };
  }
  if (/^https?:\/\//i.test(q)) return { kind: "url", value: q };
  // host:port (netflix.com:443) is an address to reach: read as a URL, the form the reach test takes
  // (it was "could not tell what this is").
  if (/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+:\d{1,5}$/i.test(q)) return { kind: "url", value: q };
  if (/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+\.?$/i.test(q)) {
    return { kind: "domain", value: q };
  }
  // Checked LAST so a plain domain or an exit name still wins; only text nothing else claims is
  // read as a log.
  if (looksLikeLogLine(q)) return { kind: "log", value: q };
  return { kind: "unknown", value: q };
}

// ── Flight recorder ───────────────────────────────────────────────────────────────────────────
// What the router has been doing, on one time axis: a band per exit showing its recent probes, and
// the event feed beneath it.
//
// The band is probe COUNT, not wall-clock. The monitor keeps outcomes and not timestamps, so the
// honest label is "the last N probes at a nominal cadence" — stretching them across a real clock
// would invent precision the data does not have, and would hide a gap where the daemon was stopped.
function flightRecorderCard() {
  const card = el("div", { class: "card fr", "data-group": "reports" });
  card.appendChild(el("div", { class: "card-title" }, t("Flight recorder")));
  const body = el("div", {}, el("div", { class: "hint" }, t("Reading…")));
  card.appendChild(body);
  const paint = async () => {
    let hist = null, evs = null;
    try { hist = await api.get("/api/health/history"); } catch (_) { hist = null; }
    try { evs = await api.get("/api/failover/events?limit=25"); } catch (_) { evs = null; }
    body.innerHTML = "";
    const windows = (hist && hist.known && hist.windows) || [];
    if (!hist || !hist.known) {
      body.appendChild(el("div", { class: "hint" },
        t("WayHop could not read the probe history, so nothing is shown rather than an empty band.")));
    } else if (!windows.length) {
      body.appendChild(el("div", { class: "hint" }, t("Nothing has been probed yet.")));
    } else {
      const span = windows[0];
      body.appendChild(el("div", { class: "hint fr-scale" },
        t("Each cell is one probe, oldest on the left. Up to {0} probes at about {1}s apart.",
          span.samples.length, span.interval_s)));
      // 32 exits made this card 1033px of a 1824px page. The scale line above already says what the
      // card is FOR; the per-exit bands are the detail. Worst-first so the folded ones are the
      // healthy ones, and the fold names how many it holds.
      // 5, not 8. A fold threshold set at or above the scale real routers actually run at never fires
      // where it is needed: this was 8, the Keenetic has exactly 8 exits, and the card stayed at full
      // height (666px of a 1699px page) on the one box the fold existed for. Thresholds belong below
      // typical REAL scale, not below the synthetic stress scale they were tuned against.
      const FR_VISIBLE = 5;
      const pct = (w) => w.samples.filter(Boolean).length / (w.samples.length || 1);
      const ordered = [...windows].sort((a, b) => pct(a) - pct(b));
      const frMore = ordered.length > FR_VISIBLE
        ? el("details", { class: "fr-more" },
            el("summary", { class: "hint" }, t("Show all {0}", ordered.length)))
        : null;
      ordered.forEach((w, wi) => {
        const ok = w.samples.filter(Boolean).length;
        const row = el("div", { class: "fr-row" },
          el("span", { class: "fr-name", title: w.name || w.id }, ufShort(w.name || w.id)),
          el("span", { class: "fr-band" }, ...w.samples.map((s, i) =>
            el("span", { class: "fr-cell " + (s ? "ok" : "bad"),
              title: (s ? t("probe {0}: answered") : t("probe {0}: no answer")).replace("{0}", String(i + 1)) }))),
          el("span", { class: "fr-pct" }, Math.round(ok / w.samples.length * 100) + "%"),
          // Not "partial" beside "100%": say how many probes the share is out of while the window fills.
          w.full ? null : el("span", { class: "fr-partial", title: t("The window is not full yet") }, tn("{0} probe so far|{0} probes so far", w.samples.length)));
        if (frMore && wi >= FR_VISIBLE) frMore.appendChild(row); else body.appendChild(row);
      });
      if (frMore) body.appendChild(frMore);
    }
    const feed = el("div", { class: "fr-events" });
    body.appendChild(feed);
    if (!evs || !evs.known) {
      feed.appendChild(el("div", { class: "hint" }, t("The event log could not be read.")));
    } else if (!(evs.events || []).length) {
      feed.appendChild(el("div", { class: "hint" }, evs.since_ms
        ? t("No outage or switch since the daemon started ({0}).", fmtWhen(evs.since_ms))
        : t("No outage or switch recorded yet.")));
      // The two statements on this card measure different things, and only one arrangement of the
      // data makes that matter: a red cell in a band above, and "no outage" here. Measured on the
      // operator's Keenetic — one exit at 29/30 with a single failed probe, and this line reading
      // "No outage or switch since the daemon started (25m ago)". Both are true: a cell is one probe
      // (the legend says so) while an outage is a committed state change, which the monitor's
      // fast-out hysteresis only promotes after consecutive failures. Said ONLY in that arrangement,
      // because on a clean ribbon it explains something the reader is not looking at.
      if (windows.some(w => (w.samples || []).some(ok => !ok))) {
        feed.appendChild(el("div", { class: "hint" },
          t("A missed probe above is not an outage on its own — a run of them is what counts as one.")));
      }
    } else {
      // The per-exit bands above cap at 5, and this feed did not cap at all — so the card grew with
      // how often the router had actually failed over. On the Keenetic, whose All_VPN group switches
      // regularly, it reached 370px and pushed Diagnostics to 1712px = 2.1 screens. The ring holds
      // 256 events, so the worst case is about 7400px. Newest first is already the order, and the
      // recent ones are the ones being looked for, so show a handful and disclose the rest.
      const EV_VISIBLE = 6;
      const evMore = evs.events.length > EV_VISIBLE
        ? el("details", { class: "fr-ev-more" },
            el("summary", { class: "hint" }, t("Show all {0}", evs.events.length)))
        : null;
      evs.events.forEach((ev, ei) => {
        const ico = ev.kind === "down" ? "▼" : ev.kind === "up" ? "▲" : "⇄";
        const evName = ufShort(ev.name || ev.id);
        const text = (typeof listUpdateEventText === "function" && listUpdateEventText(ev, evName))
          || (ev.kind === "switch" ? t("{0} switched to {1}", evName, targetLabel(ev.to))
            : ev.kind === "up" ? t("{0} came back", evName)
              : downEventText(ev, evName));
        const row = el("div", { class: "fo-log-row " + ev.kind },
          el("span", { class: "fo-log-i", "aria-hidden": "true" }, ico),
          el("span", { class: "fo-log-x" }, text),
          el("span", { class: "fo-log-w" }, fmtWhen(ev.at)));
        if (evMore && ei >= EV_VISIBLE) evMore.appendChild(row); else feed.appendChild(row);
      });
      if (evMore) feed.appendChild(evMore);
    }
    if (openBands) { const d = body.querySelector(".fr-more"); if (d) d.open = true; }
    if (openEvents) { const d = body.querySelector(".fr-ev-more"); if (d) d.open = true; }
  };

  // The recorder is a LIVE view and rendered exactly once, so it froze at whatever was true when the
  // page was opened. Measured on a live router twenty minutes after a restart: the card still
  // showed a nine-probe window with "partial" beside every exit while the daemon held thirty full
  // samples, and an outage during that time would not have appeared on the one card whose whole
  // purpose is to show outages. Repaint on the probe cadence the API itself reports.
  //
  // isConnected is the stop condition, the same test diagRefresh uses: leaving the page detaches the
  // card, so the timer retires itself instead of polling the router forever behind a page nobody is
  // looking at.
  let openBands = false, openEvents = false;
  const rememberDisclosures = () => {
    const b = body.querySelector(".fr-more"), e2 = body.querySelector(".fr-ev-more");
    openBands = !!(b && b.open);
    openEvents = !!(e2 && e2.open);
  };
  paint();
  const iv = setInterval(() => {
    if (!card.isConnected) { clearInterval(iv); return; }
    // A repaint rebuilds the disclosures, so carry their state across it: collapsing "Show all 12
    // exits" under someone reading it would make the refresh worse than the staleness it fixes.
    rememberDisclosures();
    paint();
  }, FR_REFRESH_MS);
  return card;
}

// The probes are about 10s apart, so anything faster only costs the router requests. It is a floor
// rather than a read of interval_s because the first paint has not happened yet when the timer is
// armed, and a hostile or zero interval must never turn this into a spin.
const FR_REFRESH_MS = 15000;

function renderDiagResult(out, r) {
  if (r.found && r.found.length) {
    out.appendChild(el("div", { class: "card-title", style: "margin:6px 0 10px" }, tn("{0} known issue detected|{0} known issues detected", r.found.length)));
    r.found.forEach(e => out.appendChild(kbCard(e)));
  } else {
    out.appendChild(el("div", { class: "card" }, el("div", { class: "empty" },
      r.count ? tn("No known errors matched in {0} log line.|No known errors matched in {0} log lines.", r.count) : t("No log yet. Paste logs above, or start sing-box on the device and reload."))));
  }
  if (r.lines && r.lines.length) {
    const pre = el("div", { style: "font-family:ui-monospace,Consolas,monospace;font-size:12px;max-height:340px;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.55" });
    r.lines.forEach(lm => {
      const color = lm.entries ? "var(--warn)" : lm.error ? "var(--err)" : "var(--ink-2)";
      pre.appendChild(el("div", { style: "color:" + color }, (lm.entries ? "● " : "  ") + lm.line));
    });
    out.appendChild(el("div", { class: "card" }, el("div", { class: "card-title", style: "margin-bottom:10px" }, tn("Log ({0} line)|Log ({0} lines)", r.lines.length)), pre));
  }
}

function kbCard(e) {
  return el("div", { class: "card" },
    // "any" marks an entry about every engine (kb.go): it names none, so it gets no engine badge.
    el("div", { class: "name", style: "font-size:15px" }, t(e.title), e.engine && e.engine !== "any" ? el("span", { class: "badge", style: "margin-left:8px" }, e.engine) : null,
      (e.count > 1 ? el("span", { class: "badge", style: "margin-left:6px", title: t("matched {0} log lines", e.count) }, "×" + e.count) : null)),
    el("div", { class: "sub", style: "margin-top:8px;line-height:1.55" }, hcText(e.explanation)),
    el("div", { style: "margin-top:10px;line-height:1.55" }, el("b", {}, t("Fix") + ": "), hcText(e.fix)),
    (e.sources && e.sources.length) ? el("div", { class: "hint", style: "margin-top:10px" }, t("Sources") + ": ",
      ...e.sources.map(s => el("a", { href: s, target: "_blank", rel: "noopener", style: "margin-right:12px" }, srcLabel(s)))) : null);
}

function srcLabel(url) {
  try {
    const u = new URL(url);
    if (u.hostname.includes("github")) { const m = u.pathname.match(/issues\/(\d+)|discussions\/(\d+)/); return m ? "GitHub #" + (m[1] || m[2]) : "GitHub"; }
    return u.hostname.replace("www.", "");
  } catch (_) { return "link"; }
}

// ── What is happening right now ───────────────────────────────────────────────────────────────
// The page opened with tools: things you START and then wait for. But the first question in front of
// a router is not "run me a test", it is "what is this box doing at this moment" — and every fact
// needed to answer it was already being served, scattered across five endpoints and three other
// pages. Reading them here costs one round of requests and replaces a guess.
//
// Each line is a measurement with its source named, never a reassurance: where the default goes,
// which plane carries it, what the lists have actually matched, and who answers the clients' DNS.
function diagNowCard() {
  const card = el("div", { class: "card", "data-group": "reports" });
  card.appendChild(el("div", { class: "card-head" },
    el("div", { class: "card-title" }, t("Right now")),
    el("div", { class: "hint" }, t("Measured from the router, not inferred from the configuration."))));
  const body = el("div", { class: "diag-now" });
  body.appendChild(el("div", { class: "hint" }, t("reading…")));
  card.appendChild(body);

  const row = (label, value, note) => el("div", { class: "diag-now-row" },
    el("span", { class: "diag-now-k" }, label),
    el("span", { class: "diag-now-v", style: "overflow-wrap:anywhere" }, value),
    note ? el("span", { class: "diag-now-n" }, note) : null);

  const load = async () => {
    const get = p => api.get(p).catch(() => null);
    const [health, pbrSt, st, traffic] = await Promise.all([
      get("/api/health"), get("/api/pbr/status"), get("/api/state"), get("/api/routing/traffic"),
    ]);
    const rows = el("div", {});
    // Plain words on the rows; the engineering terms and raw values wait under "Technical details".
    const tech = [];

    // 1. Which plane carries traffic. The one fact every other line depends on.
    // An answer that did not come is not "should be running but is not".
    const sb = (health && health.singbox) || {};
    // Nor is it on a router where nothing is set up: there is nothing for it to carry.
    const empty = !!(st && st.nothing_configured) && !sb.running;
    if (!health) rows.appendChild(row(t("How traffic is carried"), t("unknown")));
    else rows.appendChild(row(t("How traffic is carried"),
      sb.native_only ? t("by the router's own tunnels") : (sb.running ? t("by the router's tunnels and sing-box") : empty ? t("WayHop does not route anything yet") : t("sing-box should be running but is not")),
      sb.native_only ? (sb.available ? t("sing-box is installed but not needed here") : t("sing-box is not installed and is not needed here")) : ""));
    if (health && !empty) tech.push([t("Datapath"), sb.native_only ? t("kernel plane only") : (sb.running ? t("kernel plane + sing-box") : t("sing-box expected but not running"))]);

    // 2. Where unmatched traffic goes — the question behind "why is this site slow/blocked".
    const def = (state.profile.rules || []).find(r => r.default && !r.disabled);
    const defTarget = def ? (def.outbound || "direct") : "direct";
    rows.appendChild(row(t("Other traffic"),
      defTarget === "direct" ? t("goes out through the provider") : t("goes through {0}", nameOf(defTarget) || defTarget),
      def ? "" : t("no default rule — the provider carries it")));

    // 3. The kernel policy plane, and what it has actually matched since it was installed. Counters,
    // not presence: a zone that has matched nothing is a rule nobody is using.
    if (pbrSt && !empty) {
      rows.appendChild(row(t("Routing lists in the router"),
        pbrSt.installed && !pbrSt.stale ? t("in force") : (pbrSt.installed ? t("out of date, press Apply") : t("not in force yet, press Apply")),
        pbrSt.verified ? t("checked against the router") : t("not checked since the last Apply")));
      tech.push([t("Kernel policy plane"),
        (pbrSt.installed && !pbrSt.stale ? t("active · {0} zones", pbrSt.zones) : (pbrSt.installed ? t("stale") : t("not applied"))) + " · " +
        (pbrSt.verified ? t("verified against the live kernel") : t("not verified since the last apply"))]);
    }
    // Per list, the kernel's packets where it matched some, else the core's connections, each under
    // its own unit (QA-113). Decided once for the page, a hybrid router's idle kernel lists hid a
    // rule-set list's 500 connections behind "none yet". Ranked by bytes, the one figure both share.
    const lists = (traffic && traffic.lists) || {};
    const hit = Object.keys(lists).map(id => {
      const s = lists[id], k = s.kernel && s.kernel.packets ? s.kernel : null;
      return { id: id, k: k, n: k ? k.packets : s.conns || 0, b: (k || s).bytes || 0 };
    }).filter(x => x.n > 0).sort((a, b) => b.b - a.b || b.n - a.n).slice(0, 3);
    // Without a core, and with rules that read no counter, nobody counted: that is not "none".
    const uncounted = sb.running === false && !Object.values(lists).some(s => s.kernel);
    if (Object.keys(lists).length) {
      rows.appendChild(row(t("Lists matching traffic"),
        // A list by its name: nameOf names exits, so these read "cidr-telegram", "ads".
        hit.length ? hit.map(x => (((state.profile.routing_lists || []).find(l => l.id === x.id) || {}).name || x.id) + " (" +(x.k ? x.n + " " + t("pkts") : t("{0} conns", x.n)) + ")").join(", ") : uncounted ? t("not counted: the router carries them itself") : t("none yet"),
        hit.some(x => x.k) ? t("packets since the rules were installed") : ""));
    }

    // 4. Who answers the clients. The bypass this router could not see until interception existed.
    const dns = state.profile.dns || {};
    const final = (dns.servers || []).find(s => s.tag === dns.final);
    rows.appendChild(row(t("Clients' DNS"),
      dns.intercept ? t("answered by this router") : t("clients may use their own resolver"),
      final ? t("default resolver {0} · {1}", final.tag, final.detour ? (nameOf(final.detour) || final.detour) : t("direct")) : ""));

    if (st && st.pending) {
      rows.appendChild(row(t("Configuration"), t("changes are staged but not applied"),
        t("what you see above is the running state, not the saved one")));
    }
    const techBox = el("details", { class: "diag-tech" }, el("summary", { class: "hint" }, t("Technical details")));
    tech.forEach(([k, v]) => techBox.appendChild(row(k, v)));
    if (tech.length) rows.appendChild(techBox);
    body.replaceChildren(rows);
  };
  load();
  return card;
}

// diagCascadesCard: per carried tunnel, what the router does now (GET /api/underlay/observe) and a
// "Test tunnel" action (POST /diag, rendered by app.js ufDiagView).
// Absent when no tunnel has a carrier.
function diagCascadesCard() {
  const card = el("div", { class: "card", "data-group": "reports", hidden: "" });
  const body = el("div", { class: "uf-dg" });
  card.append(el("div", { class: "card-head" },
    el("div", { class: "card-title" }, t("Paths to servers")),
    el("div", { class: "hint" }, t("Tunnels that reach their server through other connections: what the router does with each right now, and every switch."))), body);
  (async () => {
    let d = null;
    try { d = await api.get("/api/underlay"); } catch (_) { return; }
    const tunnels = (d && d.tunnels) || [];
    if (!tunnels.length) return;
    tunnels.forEach(u => body.appendChild(diagCascadeRow(u)));
    card.hidden = false;
  })();
  return card;
}

function diagCascadeRow(u) {
  const rows = el("div", { class: "diag-now" }, el("div", { class: "hint" }, t("reading…")));
  const row = (label, value, note) => el("div", { class: "diag-now-row" },
    el("span", { class: "diag-now-k" }, label), el("span", { class: "diag-now-v", style: "overflow-wrap:anywhere" }, value),
    note ? el("span", { class: "diag-now-n" }, note) : null);
  const out = el("div", {});
  const test = el("button", { class: "btn btn-sm", type: "button", "aria-label": t("Test tunnel {0}", u.name || u.id) }, t("Test tunnel"));
  test.addEventListener("click", async () => {
    if (test.disabled) return;
    test.disabled = true; test.textContent = t("Testing…");
    out.replaceChildren(el("div", { class: "uf-diag hint" }, t("Testing the tunnel, up to a minute…")));
    try {
      const r = await ufDiagRun(u.id);
      out.replaceChildren(ufDiagView(r, { carrierName: obs && obs.via && obs.via === r.carrier ? obs.via_name : "" }));
    }
    catch (e) { out.replaceChildren(el("div", { class: "uf-diag hint uf-diag-err" }, errNode(e.message))); }
    test.disabled = false; test.textContent = t("Test tunnel");
  });
  let obs = null; // the router's view; it also names the carrier in a test result
  api.get("/api/underlay/observe?endpoint=" + encodeURIComponent(u.id)).then(o => {
    obs = o;
    // Short name, the interface small after it (the panel's one naming rule: no " (native)").
    const via = o.via ? (o.via_name && o.via_name !== o.via
      ? el("span", {}, ufShort(o.via_name), " ", el("small", { class: "uf-ndm-i" }, o.via)) : o.via) : t("none, direct through the provider");
    const src = o.probe_source === "configured" ? t("set by hand") : o.probe_source === "allow-ips" ? t("from allowed IPs")
      : o.probe_source === "prefix" ? t("from the tunnel address") : "";
    const agree = o.agree
      ? el("span", { class: "pill st ok" }, el("span", { class: "dot" }), t("agree"))
      : el("span", { class: "pill st err" }, el("span", { class: "dot" }), t("disagree"));
    rows.replaceChildren(
      row(t("Via connection on the router"), via),
      row(t("Host route device"), o.route_dev || "—"),
      row(t("Via connection and route"), agree, o.agree ? "" : t("the tunnel connects via one interface while its server route uses another")),
      row(t("Probe through the tunnel"), u.tunnel_ms > 0 ? t("answers in {0} ms", u.tunnel_ms) : t("no answer"),
        o.probe ? o.probe + (src ? " · " + src : "") : ""));
  }, () => rows.replaceChildren(el("div", { class: "hint" }, t("The router's view of this tunnel could not be read."))));
  return el("div", { class: "uf-dg-t" },
    el("div", { class: "uf-dg-h" }, el("b", { title: u.name || u.id }, ufShort(u.name || u.id)),
      el("span", { class: "uf-dg-acts" }, test,
        el("a", { href: "#connections", class: "btn btn-sm btn-ghost", "aria-label": t("Open {0} in Connections", u.name || u.id) }, t("Open in Connections")))),
    rows, diagHistory(u), out);
}

// diagHistory is the full switch history of one tunnel (newest first), the only place it is listed
// in full; the connection card shows the last switch.
function diagHistory(u) {
  const H = u.history || [];
  // The history lives in the daemon's memory, so a restart starts it empty: said here, so an empty
  // list after a restart is not read as "it never switched" (wave 7).
  if (!H.length) return el("div", { class: "hint" }, t("No switches since the daemon started."));
  const box = el("div", { class: "uf-hist" },
    el("div", { class: "hint" }, t("Switch history since the daemon started.")));
  H.forEach(h => {
    const kcls = h.kind === "fail" || h.kind === "down" ? "err" : h.kind === "back" || h.kind === "manual" ? "ok" : "warn";
    box.appendChild(el("div", { class: "uf-h-row" },
      el("time", { datetime: h.at ? new Date(h.at).toISOString() : null }, ufClock(h.at)),
      el("span", { class: "uf-h-k " + kcls, "aria-hidden": "true" }),
      el("span", { class: "uf-h-x" }, ufHistText(h))));
  });
  return box;
}

// Titles of the known-issue patterns (internal/kb/kb.go), which kbCard passes through t(); listed
// for the i18n gate. The explanations and fixes go through hcText(): their dictionary entries are
// kept complete by internal/kb's TestEveryEntryHasARussianText rather than listed here (~20 KB).
const KB_TITLES = [
  L("TUN interface already exists"),
  L("TUN interface rejected (invalid argument)"),
  L("WireGuard outbound route conflict"),
  L("sing-box failed to start"),
  L("Shadowsocks password/cipher mismatch"),
  L("VMess UUID / authentication rejected"),
  L("Trojan password rejected"),
  L("System clock is wrong"),
  L("Server TLS certificate is not trusted"),
  L("TUIC UUID/password rejected"),
  L("QUIC/UDP path blocked (Hysteria2 / TUIC)"),
  L("Reality rejected the connection"),
  L("Reality key / SNI verification failed"),
  L("Connection / latency test timed out"),
  L("User / UUID not recognized"),
  L("WireGuard handshake never completed"),
  L("Handshake from an unknown peer"),
  L("AmneziaWG junk-packet parameters mismatch"),
  L("AmneziaWG packet-type / header mismatch"),
  L("TLS certificate verification failed"),
  L("Hysteria2 authentication failed"),
  L("SSH server's host key is not the pinned one"),
  L("SSH login refused"),
  L("SSH server refuses port forwarding"),
  L("Provisioned inbound port already in use"),
  L("VMess inbound: client UUID rejected"),
  L("Trojan inbound: client password rejected"),
  L("Shadowsocks inbound: PSK/password mismatch"),
  L("Hysteria2 inbound: client authentication failed"),
  L("TUIC v5 inbound: UUID/password rejected"),
  L("Client rejected the server's self-signed TLS certificate"),
  L("QUIC/UDP inbound unreachable (Hysteria2/TUIC)"),
  L("DNS resolution failed"),
  L("Connection refused"),
  L("Failover group can't reach its test target"),
  L("Connection timed out"),
  L("Permission denied"),
  L("sing-box rejected the config (parse error)"),
  L("A protocol key or short-id is malformed"),
  L("Connection reset by peer (likely DPI / blocking)"),
  L("Network is unreachable (often IPv6 with no IPv6 route)"),
  L("TLS handshake timed out or was dropped"),
  L("awg-quick can't apply DNS (resolvconf missing)"),
  L("AmneziaWG route/address already exists"),
  L("WayHop's local proxy / Clash-API port is already in use"),
  L("Out of file descriptors (open-files limit)"),
];

// Texts the daemon sends in English in the full check's rows and hcText passes through t(): the
// underlay notes (internal/server/underlay_diag.go), the shallow-group detail (healthgroupdepth.go),
// the lists-in-force detail and fix (healthlistsinforce.go) and the resolver note (healthcheck.go).
const DIAG_SERVER_TEXTS = [
  L("Nothing answered through the tunnel: the carrier does not pass it, or the server's tunnel address does not answer ping."),
  L("Small packets pass but full-size ones do not: the carrier's MTU is too small for this tunnel."),
  L("Pings were lost through the tunnel."), L("The tunnel answered."),
  L("The tunnel answered; the interfaces dropped packets during the test."),
  L("{0} — only members with a kernel link can be elected; once none of those works, that traffic stops, or leaves through the provider if the router drops the tunnel itself."),
  L("{0} — only members with a kernel link can be elected; once none of those is up, that traffic is dropped."),
  L("{0} — only the proxy core can match this list, and in this routing mode no LAN traffic reaches the core"),
  L("{0} — neither the kernel plane nor the proxy core carries it"),
  L("Switch routing mode to hybrid or tun so the core sees LAN traffic, or express these lists as IP/CIDR so the kernel can carry them in {0} mode."),
  L("{0} · the router's own resolvers could not be read, so this says nothing about whether its lookups are encrypted"),
  L("the running proxy configuration could not be read, so this was not checked"),
];
void DIAG_SERVER_TEXTS;

// ── Ask the router ────────────────────────────────────────────────────────────────────────────
// Diagnostics had three text inputs — a target, a domain, and a log paste — each in its own card
// with its own buttons. They ask the same kind of question ("what happens to this thing?") and
// differ only in what you happen to be holding, so the page made you classify your own problem
// before it would help. One input classifies it instead.
//
// The classification is stated, never silent. A guess that quietly runs the wrong tool is worse
// than no guess, so every answer says how the input was read and offers the other readings.

const ASK_KINDS = {
  domain: L("a domain"),
  url: L("a URL"),
  ip: L("a public IP"),
  device: L("a device on your network"),
  exit: L("one of your exits"),
  log: L("a pasted log"),
};

// isPrivateIPv4 decides "device on my LAN" vs "host out on the internet". The distinction changes
// which question is even answerable: a LAN address has no route to test, it has a client history.
function isPrivateIPv4(s) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  if (m.slice(1).some(x => Number(x) > 255)) return false;
  return a === 10 || a === 127 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31)
    || (a === 169 && b === 254);
}

// askRun answers one question into a feed entry. Every branch reuses the renderer the old dedicated
// card used, so the answers are the same answers — only the way you ask changed.
async function askRun(kind, value, body) {
  body.innerHTML = "";
  const busy = el("div", { class: "hint" }, t("working…"));
  body.appendChild(busy);
  const fail = (e) => { body.innerHTML = ""; body.appendChild(el("div", { class: "hint ask-err" }, errNode(e.message || String(e)))); };
  try {
    if (kind === "log") {
      const r = await api.post("/api/diagnostics", { text: value });
      body.innerHTML = ""; renderDiagResult(body, r);
      return;
    }
    if (kind === "device") {
      const r = await api.get("/api/clients/destinations");
      body.innerHTML = "";
      // "The scan found nothing for this device" and "the scan could not run" are different answers,
      // and only the first is about the device. Off a router the connection table does not exist at
      // all, so reporting "no recent traffic" there would be a measurement claim built on a probe
      // that never happened — and it would read as a verdict about the device.
      if (!r || !r.available) {
        renderClientDests(body, r || {});
        return;
      }
      // The scan returns every client; narrowing to the one asked about is the whole point of
      // having typed an address. If it is not there, say so rather than showing everyone else.
      const all = r.clients || [];
      const want = value.toLowerCase();
      const hit = all.filter(c => [c.ip, c.mac, c.name].some(x => (x || "").toLowerCase() === want));
      if (!hit.length) {
        body.appendChild(el("div", { class: "hint" },
          t("No recent traffic recorded for {0}. It may be idle, or its traffic may not pass through this router.", value)));
        if (all.length) {
          body.appendChild(el("div", { class: "hint" }, tn("{0} other device does have recent traffic.|{0} other devices do have recent traffic.", all.length)));
        }
        return;
      }
      // The renderer refuses to draw a payload that does not say it is available; passing only the
      // filtered clients dropped that flag and the answer silently became "this needs the router".
      renderClientDests(body, Object.assign({}, r, { clients: hit }));
      return;
    }
    if (kind === "exit") {
      // A named exit is asked "are you working", which is the probe the Connections page runs.
      const ep = (state.profile.endpoints || []).find(e => e.id === value || (e.name || "").toLowerCase() === value.toLowerCase());
      const id = ep ? ep.id : value;
      const h = await api.post("/api/health/test/" + encodeURIComponent(id), {});
      if (h && h.id) healthMap[h.id] = h;
      body.innerHTML = "";
      const alive = h && h.state === "alive";
      body.appendChild(el("div", { class: "ask-verdict " + (alive ? "ok" : "err") },
        alive ? t("{0} answered in {1} ms", nameOf(id) || id, h.latency_ms || "?")
              : t("{0} did not answer", nameOf(id) || id)));
      if (h && h.cause) body.appendChild(el("div", { class: "hint" }, t(h.cause)));
      if (h && h.cause_fix) body.appendChild(el("div", { class: "hint" }, "↳ " + t(h.cause_fix)));
      if (h && h.success_rate != null) {
        body.appendChild(el("div", { class: "hint" },
          t("{0}% of the last probes answered", h.success_rate)));
      }
      return;
    }
    // domain / url / ip — where does it go, and can every exit reach it.
    body.innerHTML = "";
    // The one-line answer goes above the tables; it is filled once both halves are in.
    const verdictBox = el("div", { class: "ask-verdict muted", role: "status" });
    body.appendChild(verdictBox);
    let trace = null;
    // A URL's host is traced as a domain is: asked as https://www.example.org/… the answer skipped the
    // list that sends it through a dead exit and said "reachable through 1 of 6 exits".
    const host = kind === "domain" ? value : kind === "url" && (/^(?:https?:\/\/)?([a-z0-9.-]*[a-z][a-z0-9.-]*)(?=:\d|[/?#]|$)/i.exec(value) || [])[1];
    if (host) {
      const traceBox = el("div", { class: "ask-part" });
      body.appendChild(traceBox);
      try {
        trace = await api.get("/api/diagnostics/trace?domain=" + encodeURIComponent(host));
        renderTraceResult(traceBox, trace);
      } catch (e) {
        traceBox.appendChild(el("div", { class: "hint ask-err" }, errNode(t("Could not trace it: {0}", e.message))));
      }
    }
    const reachBox = el("div", { class: "ask-part" });
    body.appendChild(reachBox);
    await runDiagAll(value, reachBox);
    const d = state.diag && state.diag.target === value.trim() && state.diag.kind === "matrix" ? state.diag.result : null;
    const v = askVerdict(trace, d);
    if (v) { verdictBox.className = "ask-verdict " + v.cls; verdictBox.textContent = v.text; } else verdictBox.remove();
    const send = askSendButton(host || (kind === "ip" ? value + (value.includes(":") ? "/128" : "/32") : ""), trace, d);
    if (send) body.insertBefore(send, v ? verdictBox.nextSibling : body.firstChild);
  } catch (e) { fail(e); }
}

// askVerdict turns the trace (where the router sends it) and the reach matrix (which exits open it)
// into the one sentence the question was asked for: reachable, blocked, which exit carries it, or a
// DNS problem. The tables below stay as the evidence. null when neither half came back.
function askVerdict(trace, reach) {
  if (trace && trace.resolve_error) return { cls: "err", text: t("DNS problem: the router cannot find the address of this name.") };
  const rows = (reach && reach.results) || [];
  const conns = (trace && trace.connections) || [], cfg = (trace && trace.configured) || [];
  const via = (conns.find(c => c.exit) || {}).exit || (cfg[0] && (cfg[0].outbound || "direct")) || "";
  const name = (id) => id === "direct" ? t("your provider (direct)") : (nameOf(id) || id);
  const okOn = rows.filter(x => x.reachable);
  // The matrix names WAN in English ("WAN (direct)"), as the table cell the page translates whole.
  const rowName = x => x.egress === "direct" ? t("WAN (direct)") : x.name || x.egress;
  if (via) {
    // A group's row carries the member it resolved to as its egress, so a list routed to a group never
    // found its row and the answer fell back to "Reachable through 1 of 6 exits" with no word that the
    // list's own exit is down. The group's row is the one bearing its "▣ " name.
    const grp = (state.profile.groups || []).find(g => g.id === via);
    const row = grp ? rows.find(x => x.name === "▣ " + grp.name) : rows.find(x => x.egress === via);
    if (row && row.reachable) return { cls: "ok", text: t("Reachable. It goes through {0}.", name(via)) };
    if (row) {
      const alt = okOn[0];
      return { cls: "err", text: alt ? t("Blocked through {0}, the exit it is routed to. It opens through {1}.", name(via), rowName(alt))
        : t("Blocked: it does not open through {0}, the exit it is routed to, or any other.", name(via)) };
    }
    if (!rows.length) return { cls: "muted", text: t("It goes through {0}. Reachability was not tested.", name(via)) };
  }
  if (!rows.length) return null;
  if (!okOn.length) return { cls: "err", text: t("Blocked: no exit reaches it.") };
  if (okOn.length === rows.length) return { cls: "ok", text: t("Reachable through every exit.") };
  return { cls: "warn", text: t("Reachable through {0} of {1} exits: {2}.", okOn.length, rows.length, okOn.map(rowName).join(", ")) };
}

// askCard is the input, and the feed the answers land in.
function askCard() {
  const card = el("div", { class: "card ask", "data-group": "tools" });
  card.appendChild(el("div", { class: "card-title" }, t("Ask the router")));
  card.appendChild(el("div", { class: "hint ask-hint" },
    t("A domain, an IP, one of your exits, a device on your network, or a pasted log. It works out which and answers below.")));
  const input = el("input", { type: "text", class: "ask-in",
    placeholder: t("youtube.com · 1.1.1.1 · 192.168.1.42 · Frankfurt VLESS · paste a log") });
  input.setAttribute("aria-label", t("Ask the router"));
  const feed = el("div", { class: "ask-feed" });

  const ask = (forceKind, rawValue) => {
    // A reclassification chip belongs to the historical answer that contains it. Capture that
    // answer's value in the callback; otherwise changing the input and then clicking an old chip
    // silently runs the NEW text under the OLD answer's controls.
    const c = askClassify(rawValue == null ? input.value : rawValue);
    if (!c) return input.focus();
    const kind = forceKind || c.kind;
    if (kind === "unknown") {
      feed.prepend(askEntry(c.value, "unknown", null));
      return;
    }
    const entry = askEntry(c.value, kind, (other) => ask(other, c.value));
    feed.prepend(entry);
    askRun(kind, c.value, entry.querySelector(".ask-body"));
  };
  input.addEventListener("keydown", e => { if (e.key === "Enter") { e.preventDefault(); ask(null); } });
  card.appendChild(el("div", { class: "ask-row" }, input,
    el("button", { class: "btn btn-primary", onclick: () => ask(null) }, t("Ask"))));
  card.appendChild(feed);
  return card;
}

// askEntry is one answer in the feed: what was asked, how it was read, and room for the answer.
// The "read as" line is not decoration — it is the only way a wrong guess becomes visible, and the
// chips beside it are how you overrule it without retyping.
function askEntry(value, kind, reask) {
  const entry = el("div", { class: "ask-entry" });
  const head = el("div", { class: "ask-head" },
    el("span", { class: "ask-q" }, value.length > 60 ? value.slice(0, 60) + "…" : value.replace(/\s+/g, " ")),
    el("span", { class: "ask-read" }, kind === "unknown"
      ? t("could not tell what this is")
      : t("read as {0}", t(ASK_KINDS[kind] || kind))));
  entry.appendChild(head);
  if (kind === "unknown") {
    entry.appendChild(el("div", { class: "ask-body" },
      el("div", { class: "hint" },
        t("Try a domain (youtube.com), an IP, the name of one of your exits, a device address, or paste a log."))));
    return entry;
  }
  if (reask) {
    const chips = el("div", { class: "ask-chips" });
    Object.keys(ASK_KINDS).filter(k => k !== kind).forEach(k => {
      chips.appendChild(el("button", { class: "btn btn-ghost btn-sm",
        "aria-label": t("Ask again reading it as {0}", t(ASK_KINDS[k])),
        onclick: () => reask(k) }, t(ASK_KINDS[k])));
    });
    head.appendChild(chips);
  }
  entry.appendChild(el("div", { class: "ask-body" }));
  return entry;
}

// 13 function(s) for the server page now live in web/dist/page-server.js,
// loaded on demand by loadChunk(). See PAGES.server.chunk.

// renderTraceResult draws a /api/diagnostics/trace explain into wrap: resolved IPs, the LIVE
// connections + the exit each actually took (ground truth), the configured rules/lists/kernel-zones
// that reference the domain, and the count of geo/remote matchers that can't be checked statically.
function renderTraceResult(wrap, r) {
  const rowStyle = "display:flex;justify-content:space-between;gap:12px;padding:5px 0;border-bottom:1px solid var(--divider);font-size:13px";
  if (r.resolve_error) {
    wrap.appendChild(el("div", { class: "hint", style: "color:var(--err)" }, t("Could not resolve this domain: ") + r.resolve_error));
  } else if (r.ips && r.ips.length) {
    wrap.appendChild(el("div", { class: "hint", style: "margin-bottom:10px" }, t("Resolved IPs: ") + r.ips.join(", ")));
  }
  const conns = r.connections || [];
  if (conns.length) {
    wrap.appendChild(el("div", { class: "card-title", style: "margin:6px 0;font-size:13px" }, t("Live connections (ground truth)")));
    conns.forEach(c => wrap.appendChild(el("div", { style: rowStyle },
      el("span", { style: "font-family:ui-monospace,Consolas,monospace;overflow-wrap:anywhere" },
        c.dst + (c.dport ? ":" + c.dport : "") + (c.domain && c.domain !== r.domain ? " (" + c.domain + ")" : "")),
      el("span", { class: "badge" }, t("via {0}", c.exit ? nameOf(c.exit) : t("direct"))))));
  }
  // The daemon's words were shown as sent: "LIST", "“streaming”" (the id, not "Streaming unblock")
  // and "domain youtube.com". The three match forms (trace.go matchDomainIP) are said here.
  const why = w => { const m = /^(domain|domain_suffix|ip ∈) (.+)$/.exec(w || "");
    return m ? t({ "domain": "name {0}", "domain_suffix": "ends in {0}", "ip ∈": "address in {0}" }[m[1]], m[2])
      : t(w).replace(/ — needs the on-router dataset$/, " — " + t("needs the on-router dataset")); }; // geoMatcherWhy
  const traceRow = c => el("div", { style: "padding:5px 0;border-bottom:1px solid var(--divider);font-size:13px" },
    // A kernel-zone match is not a rule on the Rules list: it keeps the daemon's own name for it.
    el("span", { class: "badge", style: "margin-right:8px" }, c.kind === "list" ? t("routing list") : c.kind === "rule" ? t("rule") : c.kind),
    // QA-252: English quotes in every language ("“Streaming unblock”" beside «» everywhere else).
    el("span", {}, t("«{0}»", c.kind === "list" && ((state.profile.routing_lists || []).find(l => l.id === c.id) || {}).name || c.id) + " → " + exitLabel(c.outbound)),
    c.why ? el("span", { class: "hint", style: "margin-left:8px" }, why(c.why)) : null);
  const cfg = r.configured || [];
  if (cfg.length) {
    wrap.appendChild(el("div", { class: "card-title", style: "margin:14px 0 6px;font-size:13px" }, t("Configured rules & lists that match")));
    cfg.forEach(c => wrap.appendChild(traceRow(c)));
  }
  const uneval = r.unevaluated || [];
  if (uneval.length) {
    wrap.appendChild(el("div", { class: "card-title", style: "margin:14px 0 6px;font-size:13px" }, t("May also match (can't check statically)")));
    uneval.forEach(c => wrap.appendChild(traceRow(c)));
    wrap.appendChild(el("div", { class: "hint", style: "margin-top:6px" },
      t("These use geo/remote rule-sets whose contents aren't loaded here — test live to confirm.")));
  }
  if (r.note) wrap.appendChild(el("div", { class: "hint", style: "margin-top:10px" }, t(r.note))); // trace.go's three notes are keys
  if (!conns.length && !cfg.length && !r.resolve_error && !r.note)
    wrap.appendChild(el("div", { class: "hint" }, t("No live connections and no configured rule matches this domain right now.")));
}

// renderClientDests draws GET /api/clients/destinations: each LAN client (name + IP) followed by the
// PUBLIC destinations it reached — the sniffed domain (or bare IP), the exit it took, and its bytes.
function renderClientDests(wrap, r) {
  if (!r || !r.available) {
    wrap.appendChild(el("div", { class: "hint" }, t("The connection table isn't available here (this needs the router).")));
    return;
  }
  const clients = r.clients || [];
  if (!clients.length) {
    wrap.appendChild(el("div", { class: "hint" }, t("No active external connections right now.")));
    return;
  }
  clients.forEach(c => {
    wrap.appendChild(el("div", { class: "card-title", style: "margin:12px 0 4px;font-size:13px" },
      // A device with no DHCP lease name rendered as "(192.168.88.11)" — parentheses around the only
      // thing there, which reads as a name that failed to load. Measured on a live Keenetic:
      // every one of the three devices Scan found is nameless, so the whole report was bracketed.
      c.name ? c.name + " (" + c.ip + ")" : c.ip));
    (c.dests || []).forEach(d => wrap.appendChild(el("div", { style: "display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;padding:4px 0;border-bottom:1px solid var(--divider);font-size:12.5px" },
      el("span", { style: "font-family:ui-monospace,Consolas,monospace;overflow-wrap:anywhere" }, d.domain || d.dst),
      el("span", { style: "white-space:nowrap;display:inline-flex;align-items:center;gap:8px" },
        el("span", { class: "hint" }, fmtBytes((d.up_bytes || 0) + (d.down_bytes || 0))),
        // The exit by the name the operator gave it. The daemon sends the outbound TAG, and the badge
        // printed it raw: measured on a live Keenetic, every tunnelled row read "via
        // grp-primary" while the Failover page calls that same group "Primary group". nameOf
        // resolves an endpoint or a group and falls back to the id, so an outbound the profile no
        // longer holds still shows something rather than nothing.
        el("span", { class: "badge" }, t("via {0}", d.exit ? nameOf(d.exit) : t("direct"))),
        routeDestAction(d)))));
  });
}

function diagToolLabel(tool) {
  return ({ ping: "Ping", traceroute: "Traceroute", dns: "DNS lookup", all: "Full diagnostic", reach: "Reachability", matrix: "All exits" })[tool] || "Test";
}

// renderDiagOutput (re)draws state.diag into wrap and (re)binds the live refs, so
// a still-running stream's diagAppend lands in the freshly-mounted node.
function renderDiagOutput(wrap) {
  diagWrap = wrap; diagOut = null;
  wrap.innerHTML = "";
  const d = state.diag;
  if (!d) return;
  if (d.kind === "reach") { renderReach(wrap, d.result); return; }
  if (d.kind === "matrix") { renderReachMatrix(wrap, d.result); return; }
  if (d.kind === "pending") { wrap.appendChild(el("div", { class: "hint" }, d.note || "running…")); return; }
  // errNode, as the other answers: the daemon's refusal ("enter a valid host, IP or http(s) URL") was
  // shown in its English here, in Ask the router and the reachability tools.
  if (d.kind === "error") { wrap.appendChild(el("div", { class: "hint", style: "color:var(--err)" }, errNode(d.message || "error"))); return; }
  // streamed tool (ping / traceroute / dns / all)
  const st = d.status || "done";
  const right = el("div", { style: "display:flex;gap:8px;align-items:center" },
    el("span", { class: "pill st " + (st === "running" ? "warn" : st === "error" ? "err" : "ok") },
      st === "running" ? "running…" : st === "stopped" ? "stopped" : st === "error" ? "error" : "done"));
  if (st === "running") right.appendChild(el("button", { class: "btn btn-sm", onclick: () => { if (state.diag && state.diag.abort) state.diag.abort.abort(); } }, "Stop"));
  wrap.appendChild(el("div", { class: "row-between", style: "margin-bottom:8px" },
    el("div", { class: "card-title" }, t(diagToolLabel(d.tool)) + " · " + d.target), right));
  const lines = el("div", { class: "diag-out" });
  (d.lines || []).forEach(l => lines.appendChild(el("div", { class: "diag-line" }, l || " ")));
  wrap.appendChild(lines);
  diagOut = lines;
  lines.scrollTop = lines.scrollHeight;
}

// diagAppend pushes one streamed line into state (always) and the live DOM (only
// when the Diagnostics page is currently mounted) — that split is what lets a
// stream keep accumulating across navigation without losing data.
function diagAppend(line) {
  if (!state.diag) return;
  (state.diag.lines = state.diag.lines || []).push(line);
  if (diagOut && diagOut.isConnected) {
    diagOut.appendChild(el("div", { class: "diag-line" }, line || " "));
    diagOut.scrollTop = diagOut.scrollHeight;
  }
}
function diagRefresh() { if (diagWrap && diagWrap.isConnected) renderDiagOutput(diagWrap); }

// runDiagStream streams a WAN tool (ping/traceroute/dns/all) over SSE, appending
// each line live. myDiag-vs-state.diag guards keep a superseded stream from
// writing into a newer one's output.
async function runDiagStream(tool, target, egress, wrap) {
  target = (target || "").trim();
  if (!target) { toast("Enter a host, IP or URL", "err"); return; }
  if (state.diag && state.diag.abort) state.diag.abort.abort();
  const abort = new AbortController();
  const myDiag = { kind: "stream", tool, target, egress, lines: [], status: "running", abort };
  state.diag = myDiag;
  renderDiagOutput(wrap);
  try {
    await waitForAuthentication();
    const r = await fetchRead("/api/netdiag/stream?tool=" + encodeURIComponent(tool) + "&target=" + encodeURIComponent(target) + "&egress=" + encodeURIComponent(egress || ""), { signal: abort.signal });
    if (!r.ok) { let m = "stream failed (" + r.status + ")"; try { m = (await r.json()).error || m; } catch (_) {} throw new Error(m); }
    if (!r.body) throw new Error("no stream body");
    const reader = r.body.getReader(), dec = new TextDecoder();
    let buf = "";
    for (;;) {
      if (state.diag !== myDiag || !wrap.isConnected) { reader.cancel(); abort.abort(); return; } // superseded, OR the user navigated away (wrap detached) — free the stream
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let i;
      while ((i = buf.indexOf("\n\n")) >= 0) {
        const frame = buf.slice(0, i); buf = buf.slice(i + 2);
        if (frame.indexOf("event: done") === 0) continue;
        const m = frame.match(/^data: ?([\s\S]*)$/);
        if (m && state.diag === myDiag) diagAppend(m[1]);
      }
    }
    if (state.diag === myDiag) {
      // A tool that could not start answers one "<tool> unavailable: ..." line (netdiag): that run is an
      // error, not DONE, and a missing binary is said in words above the raw line (U-C5).
      const unavail = tool !== "all" && (myDiag.lines || []).find(l => /^\w+ unavailable: /.test(l || ""));
      myDiag.status = unavail ? "error" : "done";
      if (unavail && /executable file not found/.test(unavail)) myDiag.lines.unshift(t("{0} is not installed on this router.", tool));
      diagRefresh();
    }
  } catch (e) {
    if (state.diag !== myDiag) return;
    myDiag.status = e.name === "AbortError" ? "stopped" : "error";
    const human = e.name !== "AbortError" ? errHuman(e.message) : null;
    if (e.name !== "AbortError") diagAppend(human ? human.text : "error: " + e.message);
    diagRefresh();
  }
}

// runDiagReach / runDiagAll: tunnel reachability + the all-exits matrix. Both park
// their result in state.diag so they persist across navigation like the streams.
// myDiag is an ownership token (like runDiagStream's): a slow earlier probe that
// resolves after a newer action started must NOT clobber it. And we re-render via
// diagRefresh() (current diagWrap), not the captured wrap — otherwise a result
// that lands after you navigate away+back paints into the now-detached node and
// the visible page stays stuck on "testing…".
async function runDiagReach(target, egress, wrap) {
  target = (target || "").trim();
  if (!target) { toast("Enter a host, IP or URL", "err"); return; }
  if (state.diag && state.diag.abort) state.diag.abort.abort();
  const myDiag = { kind: "pending", tool: "reach", target, egress, note: "testing reachability through the tunnel…" };
  state.diag = myDiag;
  renderDiagOutput(wrap);
  try {
    const r = await api.post("/api/netdiag", { target, egress });
    if (state.diag !== myDiag) return;
    state.diag = { kind: "reach", tool: "reach", target, egress, result: r };
  } catch (e) {
    if (state.diag !== myDiag) return;
    state.diag = { kind: "error", tool: "reach", target, egress, message: e.message };
  }
  diagRefresh();
}
async function runDiagAll(target, wrap) {
  target = (target || "").trim();
  if (!target) { toast("Enter a host, IP or URL", "err"); return; }
  if (state.diag && state.diag.abort) state.diag.abort.abort();
  const myDiag = { kind: "pending", tool: "matrix", target, note: "testing reachability through every exit…" };
  state.diag = myDiag;
  renderDiagOutput(wrap);
  try {
    const r = await api.post("/api/netdiag/all", { target });
    if (state.diag !== myDiag) return;
    state.diag = { kind: "matrix", tool: "matrix", target, result: r };
  } catch (e) {
    if (state.diag !== myDiag) return;
    state.diag = { kind: "error", tool: "matrix", target, message: e.message };
  }
  diagRefresh();
}

function renderReach(out, r) {
  const ok = r.reachable;
  out.appendChild(el("div", { class: "row-between", style: "margin-bottom:8px" },
    el("div", { class: "card-title" }, t("Reachability via {0}", r.name || r.egress)),
    el("span", { class: "pill st " + (ok ? "ok" : "err") }, el("span", { class: "dot" }),
      ok ? t("{0} ms", r.latency_ms) : "unreachable")));
  out.appendChild(el("div", { class: "hint", style: "word-break:break-all" }, t("GET {0}", r.url) + (r.err ? "  —  " + r.err : "")));
}

function renderReachMatrix(out, r) {
  const rows = (r.results || []).slice();
  const reached = rows.filter(x => x.reachable).length;
  out.appendChild(el("div", { class: "card-title", style: "margin-bottom:4px" }, t("Reachability of {0} by exit", r.target)));
  out.appendChild(el("div", { class: "hint", style: "margin-bottom:10px" }, t("{0} of {1} exits reached it", reached, rows.length)));
  // Sort state persists on state.diag so it survives re-render / tab nav. Unreachable
  // exits sink (latency = Infinity) regardless of direction's effect on the rest.
  if (state.diag && !state.diag.sort) state.diag.sort = { col: "latency", dir: 1 };
  const sort = (state.diag && state.diag.sort) || { col: "latency", dir: 1 };
  const lat = x => x.reachable ? (x.latency_ms || 0) : Infinity;
  const cmp = ({
    name: (a, b) => (a.name || a.egress || "").localeCompare(b.name || b.egress || ""),
    status: (a, b) => (a.reachable ? 0 : 1) - (b.reachable ? 0 : 1),
    latency: (a, b) => lat(a) - lat(b),
  })[sort.col] || (() => 0);
  rows.sort((a, b) => cmp(a, b) * sort.dir);
  const setSort = (col) => { const s = state.diag.sort = state.diag.sort || { col: "latency", dir: 1 }; if (s.col === col) s.dir = -s.dir; else { s.col = col; s.dir = 1; } diagRefresh(); };
  const th = (label, col, alignR) => {
    const active = sort.col === col;
    return el("th", { class: alignR ? "rm-r" : "", "aria-sort": active ? (sort.dir > 0 ? "ascending" : "descending") : "none" },
      el("button", { class: "rm-th" + (active ? " active" : ""), onclick: () => setSort(col) }, label, active ? el("span", { class: "rm-arr" }, sort.dir > 0 ? "▴" : "▾") : null));
  };
  const table = el("table", { class: "rm-table" },
    el("thead", {}, el("tr", {}, th(t("Exit"), "name"), th(t("Status"), "status"), th(t("Latency"), "latency", true))),
    el("tbody", {}, ...rows.map(x => {
      const ok = x.reachable, ms = ok ? x.latency_ms : null;
      const band = ms == null ? null : ms < 150 ? "fast" : ms < 600 ? "moderate" : "slow";
      const latCls = ms == null ? "" : ms < 150 ? "lat-ok" : ms < 600 ? "lat-warn" : "lat-err";
      // Color alone conveys latency quality, which is invisible to colorblind users. Add a
      // tiny fixed-width leading glyph (monochrome-distinguishable: blank/"~"/"!") that differs
      // by band plus an aria-label, without disturbing the tabular-nums right-alignment or sort.
      const glyph = band === "moderate" ? "~" : band === "slow" ? "!" : ""; // fast = no glyph (baseline); fixed cue width keeps numbers aligned
      const latCue = ms == null ? null : el("span", { class: "lat-cue", "aria-hidden": "true", style: "display:inline-block;width:1.1em;text-align:center" }, glyph);
      const latText = ok ? t("{0} ms", ms) : "—";
      const latAria = ms == null ? latText : (ms + " ms, " + band);
      return el("tr", {},
        el("td", { "data-label": t("Exit") }, x.name || x.egress),
        el("td", { "data-label": t("Status") }, el("span", { class: "pill st " + (ok ? "ok" : "err") }, el("span", { class: "dot" }), ok ? t("reachable") : t("unreachable"))),
        el("td", { "data-label": t("Latency"), class: "rm-r " + latCls, title: x.err || "", "aria-label": latAria }, latCue, latText));
    })));
  out.appendChild(table);
  const wan = rows.find(x => x.egress === "direct");
  // "too" was the whole sentence: it was written for the run where the tunnels failed AND the WAN
  // failed as well, but the condition only ever asked about the WAN. So a target that is simply
  // blocked on the provider — the ordinary reason these tunnels exist — was reported as a fault of
  // the router. Measured on a live Keenetic asking about youtube.com: WAN (direct)
  // unreachable, all five tunnels and the group reachable at 291-641 ms, and the page told him to
  // check the uplink the operator's own six successful probes had just exercised.
  const tunnelsReach = rows.some(x => x.egress !== "direct" && x.reachable);
  if (wan && !wan.reachable) out.appendChild(el("div", { class: "hint", style: "margin-top:10px" + (tunnelsReach ? "" : ";color:var(--warn)") },
    tunnelsReach
      ? t("The direct path to this target is blocked or filtered — your exits reach it, which is what they are for.")
      : t("WAN (direct) failed too — the router itself can't reach this target; check the uplink/DNS.")));
}
