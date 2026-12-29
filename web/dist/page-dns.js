// page-dns.js — route-scoped chunk for the dns page.
//
// Loaded by loadChunk() the first time that route is opened, NOT from index.html, so its bytes
// stay out of the initial payload the perf budget measures. A classic script, like app.js: these
// declarations become globals and app.js has already defined el/t/api/state by the time this runs.
//
// Everything here is reachable ONLY from this page's renderer — attributed by walking the call
// graph from every render* entry point, counting an identifier anywhere in a body (strings
// included) as a reference, so the shared set is over-estimated and this set is not.
// Writes the DNS plane with the version it was read at, and keeps that version in step with the
// daemon on success. A refusal here is not a failure to retry: the settings on the daemon differ
// from the ones on screen, so the page has to be reloaded before the edit can mean anything.
// Reports a failed DNS write. A staleness refusal is not a retryable error: the plane on screen is
// out of date, so retrying the same submission just gets refused again. Re-rendering re-reads the
// plane and its version, which is the only thing that makes a retry meaningful.
// dnsRuleRefusal reads the daemon's refusal of a rule's query type or domain (server/dns.go) into the
// field it names and a translated sentence; null for any other refusal.
function dnsRuleRefusal(msg) {
  let m = /^Query type (".*?") is not a DNS record type\./.exec(msg);
  if (m) return ["qt", t("Query type {0} is not a DNS record type: use a name such as A, AAAA or HTTPS, or a number from 0 to 65535.", m[1])];
  m = /^Domain(?: suffix)? (".*?") is not a site name\./.exec(msg);
  if (m) return ["suf", t("Not a site name: {0}. Type it as example.com or .example.com, without spaces, * or other symbols.", m[1])];
  if (/^This DNS rule would block every site/.test(msg)) return ["suf", t("This rule would block every site. Add a site or a list.")];
  return null;
}

function dnsWriteFailed(e) {
  const stale = /STALE_CONFIG/.test(e.message || "");
  toast((e.message || "").replace(/^STALE_CONFIG:\s*/, ""), "err");
  if (stale) route();
  return stale;
}

// ── DNS check ─────────────────────────────────────────────────────────────────────────────────
// The report supplies every verdict. This block only translates its stable codes and presents the
// measurements; in particular, silence is never promoted to forgery and no_data is never an error.
const DNS_CHECK_STATUS_TEXT = {
  pass: { label: L("Passed"), text: L("Answer received and checked.") },
  warn: { label: L("Warning"), text: L("The answer revealed a possible problem.") },
  fail: { label: L("Failed"), text: L("This check found a definite mismatch.") },
  no_data: { label: L("No data"), text: L("No usable answer; this is not a failure.") },
  skipped: { label: L("Skipped"), text: L("Not run, so it says nothing about the resolver.") },
};
const DNS_CHECK_PATH_TEXT = {
  wan: L("Provider"),
  tunnel: L("VPN tunnel"),
  router: L("Router"),
};
const DNS_CHECK_VERDICT_TEXT = {
  genuine: { label: L("Genuine"), text: L("This is really that resolver.") },
  partial: { label: L("Partial"), text: L("Nothing definitely wrong was found, but some checks warned or got no answer.") },
  forged: { label: L("Forged"), text: L("Something else answers in its name.") },
  unreachable: { label: L("Unreachable"), text: L("No answer on this path.") },
  unknown_operator: { label: L("Unknown operator"), text: L("No known fingerprint; nothing wrong was found.") },
};
const DNS_CHECK_PROBE_TEXT = {
  base: L("An ordinary A lookup asked whether this path can resolve names."),
  identity: L("The operator fingerprint asked who actually answered."),
  dnssec_bogus: L("A deliberately broken DNSSEC name must be rejected."),
  dnssec_signed: L("A correctly signed name must validate."),
  nxdomain: L("A random nonexistent name must return NXDOMAIN."),
  second_reply: L("A second different answer to one query would indicate injection."),
  source: L("The answer must come from the address that was asked."),
  canary: L("A popular name's HTTPS certificate can confirm its answer through a tunnel."),
  decoy: L("An unused documentation address must not answer DNS."),
};
const DNS_CHECK_CODE_TEXT = {
  ok: L("This check passed."),
  no_reply: L("No answer came back, so this check proves nothing."),
  decoy_answered: L("An address with no DNS service answered, so this path intercepts DNS."),
  path_intercepted: L("Something on this path answers DNS for addresses with no DNS service."),
  bogus_accepted: L("A name with broken DNSSEC was accepted."),
  ad_missing: L("The signed answer lacked the AD validation flag."),
  identity_mismatch: L("The answering identity does not match the named operator."),
  identity_silent: L("The operator identity query got no answer."),
  nx_rewritten: L("A nonexistent name was rewritten to an answer."),
  nx_unclear: L("The test name got neither an address nor NXDOMAIN, so this proves nothing."),
  second_reply: L("More than one different answer arrived for the same query."),
  foreign_source: L("The answer came from a different address than the one asked."),
  canary_bogon: L("The popular name resolved to an invalid or documentation address."),
  canary_bad_cert: L("The certificate did not verify the popular name's answer."),
  canary_unverified: L("The certificate proof could not be completed."),
  canary_wan_off: L("Popular blocked names on the provider's line were not tested."),
  not_validating: L("This resolver answered but did not prove DNSSEC validation."),
};
const DNS_CHECK_EXPOSURE_TEXT = {
  provider: L("Lookup names are readable on the provider's line."),
  exit: L("The VPN exit and the resolver can read lookup names inside the tunnel."),
  resolver: L("Encryption hides lookup names from the provider and VPN exit; only the resolver can read them."),
  unknown: L("Who can read lookup names has not been measured."),
};
const DNS_CHECK_LEVEL_TEXT = {
  provider_plain: {
    label: L("Provider reads lookups"),
    text: L("The provider can read every name."),
  },
  tunnel_plain: {
    label: L("Plaintext inside a VPN"),
    text: L("Hidden from the provider; the VPN exit and the resolver can read them."),
  },
  provider_encrypted: {
    label: L("Encrypted on the provider's line"),
    text: L("Encrypted; the provider sees only which resolver you use."),
  },
  tunnel_encrypted: {
    label: L("Encrypted inside the VPN"),
    text: L("Encrypted inside the VPN; only the resolver can read them."),
  },
  unknown: {
    label: L("Privacy unknown"),
    text: L("The check could not establish who can read lookups."),
  },
};
const DNS_CHECK_SEVERITY_TEXT = {
  critical: L("Critical"),
  warn: L("Warning"),
  info: L("Note"),
};
// Review prints the server's words; the page-wide translator finds them here.
const DNS_REVIEW_WORDS = [L("Answer clients"), L("On"), L("Default resolver"), L("DNS plane"), L("changes how names are resolved for routed traffic")];
const DNS_CHECK_WARN_TEXT = {
  plain_on_provider: (f) => f[1]
    ? t("The provider can read lookups to {0}; {1} flows were measured.", dnsCheckFact(f, 0), f[1])
    : t("The provider can read lookups to {0}.", dnsCheckFact(f, 0)),
  plain_last_resort: (f) => f[1]
    ? t("Plaintext last resort: {0}. Failed tunnel lookups can fall back to it ({1} flows measured).", dnsCheckFact(f, 0), f[1])
    : t("Plaintext last resort: {0}. Failed tunnel lookups can fall back to it.", dnsCheckFact(f, 0)),
  resolver_forged: (f) => t("{0} on {1} failed authentication; something else may be answering in its name.", dnsCheckFact(f, 0), dnsCheckFact(f, 1)),
  path_intercepted: (f) => t("Something on {0} answers DNS for addresses that have no DNS service.", dnsCheckFact(f, 0)),
  clients_bypass: (f) => dnsCheckList(f).length
    ? t("Devices on {0} can bypass the router and use another resolver.", dnsCheckList(f).join(", "))
    : t("Devices can bypass the router and use another resolver."),
  encrypted_escape: () => t("Devices can use their own DoH or DoT resolvers and bypass the router."),
  ipv6_gap: (f) => t("IPv6 offers a route around the DNS rules: {0}.", dnsCheckList(f).join(", ")),
  single_path: (f) => dnsCheckList(f)[0]
    ? t("DNS has only one tunnel path through {0}; if it goes down, lookups stop.", f[0])
    : t("DNS has only one upstream; if it stops answering, lookups stop."),
  profile_not_served: () => t("The encrypted resolvers in this profile do not answer the household's devices."),
  encrypted_direct: () => t("The encrypted resolver leaves on the provider's line, so the provider can see which resolver you use."),
  not_measured: () => t("This router's DNS path could not be measured, so its privacy is unknown."),
  own_lookups_plain: (f) => t("The router's own lookups use {0} in plaintext on purpose so tunnels can be found after a reboot.", dnsCheckFact(f, 0)),
};
const DNS_CHECK_OPTION_TEXT = {
  chain_into_tunnels: {
    title: L("Send lookups through VPN tunnels"),
    gives: L("Hides lookup names from the provider."),
    cost: L("DNS through a tunnel stops while that tunnel is down unless another working row follows it."),
  },
  remove_last_resort: {
    title: L("Remove the plaintext last resort"),
    gives: L("Stops failed tunnel queries from falling back to plain provider DNS."),
    cost: L("If every tunnel dies, the household loses DNS until one returns."),
  },
  replace_resolver: {
    title: L("Replace the resolver that is not genuine"),
    gives: L("Stops another server answering in the named resolver's place."),
    cost: L("The replacement must be reachable and genuine on the chosen path; changing resolvers can briefly interrupt lookups."),
  },
  intercept_on: {
    title: L("Answer all plain DNS from this router"),
    gives: L("Devices with a hardcoded plain resolver follow the router's DNS path."),
    cost: L("The router answers devices that expected another resolver, so its DNS policies apply to them too."),
  },
  block_encrypted_escape: {
    title: L("Block devices' own encrypted resolvers"),
    gives: L("Well-known DoH and DoT resolvers fall back to plain DNS, which the router can intercept."),
    cost: L("Devices using other DoH hosts can still bypass the router; some devices may lose DNS until they fall back."),
  },
  fix_ipv6: {
    title: L("Close the IPv6 bypass"),
    gives: L("Brings IPv6 under the same DNS path and blocking rules as IPv4."),
    cost: L("Devices without a working IPv6 DNS route may lose name resolution until IPv6 is configured."),
  },
  add_second_tunnel: {
    title: L("Add a backup tunnel resolver"),
    gives: L("Another tunnel can answer if the first one goes down."),
    cost: L("Lookup privacy then depends on both VPN exits and their resolvers."),
  },
  encrypted_upstream: {
    title: L("Encrypt lookups to the resolver"),
    gives: L("The provider or VPN exit sees only the resolver address, not lookup names."),
    cost: L("Requires DoT or DoH to work on the chosen path; an unreachable encrypted resolver can interrupt DNS."),
  },
  encrypted_in_tunnel: {
    title: L("Encrypt lookups inside the VPN"),
    gives: L("Only the resolver can read names, not the provider or VPN exit."),
    cost: L("Both the tunnel and encrypted resolver must work; either failing can interrupt DNS."),
  },
};
const DNS_CHECK_PROGRESS_TEXT = {
  path: L("Measuring the DNS path"),
  decoys: L("Checking for DNS interception"),
  resolvers: L("Checking resolver identities"),
  encrypted: L("Testing encrypted transports"),
};

let dnsCheckSession = null;
let dnsCheckSerial = 0;

function dnsCheckList(value) { return Array.isArray(value) ? value : []; }
function dnsCheckFact(facts, index) {
  const value = dnsCheckList(facts)[index];
  return value == null || value === "" ? t("not reported") : String(value);
}
function dnsCheckText(table, code, ...args) {
  const key = String(code || "unknown");
  const entry = (table || {})[key];
  if (typeof entry === "function") return entry(...args);
  return entry ? t(entry, ...args) : key;
}
let dnsCheckRerun = false; // the chain changed, so the last report no longer describes this router
function dnsCheckStop() {
  if (!dnsCheckSession) return;
  if (dnsCheckSession.timer != null) clearTimeout(dnsCheckSession.timer);
  dnsCheckSession = null;
}
// route() replaces the view on navigation. Stopping on the hash event clears the timer immediately;
// the isConnected check in dnsCheckActive also covers renders superseded without a hash change.
if (typeof window !== "undefined") window.addEventListener("hashchange", dnsCheckStop);
function dnsCheckActive(session) {
  if (dnsCheckSession !== session) return false;
  // route() attaches the view only when the render finishes, so "not connected" means gone only once
  // the card has been connected. Without this the first read returned at once and the card never left
  // "Reading DNS check…".
  if (session.card.isConnected) session.mounted = true;
  return !session.mounted || session.card.isConnected;
}
function dnsCheckSchedule(session) {
  if (!dnsCheckActive(session) || session.timer != null) return;
  session.timer = setTimeout(() => {
    session.timer = null;
    dnsCheckRead(session);
  }, 1000);
}
function dnsCheckError(e) { return (e && e.message) || String(e || t("unknown error")); }

function dnsCheckCard(view, nat) {
  dnsCheckStop();
  const body = el("div", { class: "dns-check-body" },
    el("div", { class: "hint", role: "status" }, t("Reading DNS check…")));
  const card = el("section", { class: "card dns-check", id: "dns-check" },
    el("div", { class: "card-head" },
      el("div", { class: "card-title" }, t("DNS privacy check"))),
    body);
  const session = {
    id: ++dnsCheckSerial, view, card, body, timer: null, loading: false, starting: false,
    autoStarted: false, canaries: false, extraNames: "", scenario: "", state: null, error: "", errorKind: "",
    expanded: new Set(), nat: nat || null,
  };
  dnsCheckSession = session;
  dnsCheckRead(session);
  return card;
}

async function dnsCheckRead(session) {
  if (!dnsCheckActive(session) || session.loading) return;
  if (session.timer != null) { clearTimeout(session.timer); session.timer = null; }
  session.loading = true;
  let next;
  try {
    const suffix = session.scenario ? "?scenario=" + encodeURIComponent(session.scenario) : "";
    next = await api.get("/api/dns/check" + suffix);
  } catch (e) {
    session.loading = false;
    if (!dnsCheckActive(session)) return;
    session.error = t("DNS check unavailable: {0}", dnsCheckError(e));
    session.errorKind = "read";
    dnsCheckDraw(session);
    if (session.state && session.state.running) dnsCheckSchedule(session);
    return;
  }
  session.loading = false;
  if (!dnsCheckActive(session)) return;
  session.state = next || {};
  session.error = "";
  session.errorKind = "";
  dnsCheckDraw(session);
  if (!session.state.running && (dnsCheckRerun || (!session.state.report && !session.autoStarted))) {
    session.autoStarted = true;
    dnsCheckRerun = false;
    await dnsCheckStart(session, false);
    return;
  }
  if (session.state.running) dnsCheckSchedule(session);
}

async function dnsCheckStart(session, full) {
  if (!dnsCheckActive(session) || session.starting) return;
  if (session.timer != null) { clearTimeout(session.timer); session.timer = null; }
  const names = full ? session.extraNames.split(/[\s,]+/).map(x => x.trim()).filter(Boolean) : [];
  if (names.length > 10) {
    session.error = t("Enter no more than 10 extra names.");
    session.errorKind = "start";
    dnsCheckDraw(session);
    return;
  }
  session.starting = true;
  session.error = "";
  session.errorKind = "";
  dnsCheckDraw(session);
  const request = { full: !!full };
  if (full) {
    request.canaries_on_wan = session.canaries;
    request.extra_names = names;
  }
  let conflict = false;
  try { await api.post("/api/dns/check", request); }
  catch (e) {
    conflict = !!(e && e.status === 409);
    if (!conflict) {
      session.error = t("Could not start the DNS check: {0}", dnsCheckError(e));
      session.errorKind = "start";
    }
  }
  session.starting = false;
  if (!dnsCheckActive(session)) return;
  dnsCheckDraw(session);
  // A 409 means somebody else's check is already running; following it is more useful than an error.
  if (!session.error || conflict) dnsCheckSchedule(session);
}

function dnsCheckExpandedKey(address, path) {
  path = path || {};
  return (address || "") + "\x00" + (path.kind || "") + "\x00" + (path.iface || "");
}

function dnsCheckDraw(session) {
  let focusedKey = null;
  if (typeof document !== "undefined" && document.activeElement && document.activeElement.dataset && document.activeElement.dataset.expandKey) {
    focusedKey = document.activeElement.dataset.expandKey;
  }
  session._focusedKey = focusedKey;
  session.body.textContent = "";
  const st = session.state || {};
  session.body.appendChild(dnsCheckTop(session, st));
  if (session.error) session.body.appendChild(el("div", { class: "hint qp-warn", role: "alert" }, session.error));
  if (session.starting || st.running) session.body.appendChild(dnsCheckProgress(session, st));
  if (st.report) {
    session.body.appendChild(dnsCheckReport(session, st, st.report));
  } else if (!session.starting && !st.running) {
    session.body.appendChild(el("div", { class: "hint" }, t("No DNS report yet. Start with the router's own path, then check resolver identities when you are ready.")));
    const retry = el("button", {
      class: "btn btn-sm",
      onclick: () => session.errorKind === "read" && !session.autoStarted ? dnsCheckRead(session) : dnsCheckStart(session, false),
    }, session.errorKind === "read" && !session.autoStarted ? t("Retry") : t("Check the DNS path"));
    session.body.appendChild(el("div", { class: "acts" }, retry));
  }
  if (focusedKey && typeof session.body.querySelectorAll === "function") {
    const back = [...session.body.querySelectorAll("[data-expand-key]")].find(node => node.dataset.expandKey === focusedKey);
    if (back) back.focus({ preventScroll: true });
  }
}

// dnsCheckTop is the page's answer in one block: a status pill, one sentence, and the warnings that
// matter most, the IPv6 bypass among them (it was a small line deep in the Query path card). The
// ladder, the warning list and the tables below are the detail behind it.
function dnsCheckTop(session, st) {
  const report = st.report || null;
  const level = report ? String(report.level || "unknown") : "";
  const kind = !report ? "idle" : level === "tunnel_encrypted" ? "ok" : level === "provider_plain" ? "err" : level === "unknown" ? "idle" : "warn";
  const word = !report ? t("Checking…") : dnsCheckLevel(level).label;
  const pill = typeof statusPill === "function" ? statusPill(kind, word)
    : el("span", { class: "pill st " + (kind === "idle" ? "muted" : kind) }, word);
  const sentence = !report ? t("Measuring the path your lookups take; the answer appears here.")
    : dnsCheckText(DNS_CHECK_EXPOSURE_TEXT, (report.path || {}).exposure || "unknown");
  const box = el("div", { class: "dns-top", role: "status" },
    el("div", { class: "dns-top-head" }, pill, el("span", { class: "dns-top-t" }, sentence)));
  // One verdict line and one fix (C3B-D3): the warnings are listed once, in their own section below,
  // not repeated here. The IPv6 bypass stays: no warning row below states it.
  const warn = [];
  const eff = session.nat && session.nat.effective;
  if (eff && (eff.ipv6_gaps || []).length) {
    warn.push(t("This LAN also has IPv6, and over it devices can bypass the router's DNS: {0}.", dnsIPv6Routes(eff.ipv6_gaps)));
  }
  if (warn.length) box.appendChild(el("ul", { class: "dns-top-warn" }, ...warn.map(x => el("li", {}, x))));
  const fix = report ? dnsCheckOptionPlan(session, report).find(p => p.primary) : null;
  let fixRow = null;
  if (fix) {
    const note = el("span", { class: "hint dns-check-action-note", role: "status" });
    fixRow = el("div", { class: "dns-top-fix" },
      dnsCheckOptionButton(session, fix, note, true),
      el("span", { class: "hint" }, t(fix.copy.gives || fix.copy.title)), note);
    box.appendChild(fixRow);
  }
  // Staged DNS changes come first (C4B-D2): the report measures what the router runs now, so while
  // changes wait for Apply the top line says so and opens Review & Apply instead of asking the user
  // to fix again what is already fixed.
  if (report) {
    const pend = el("div", { class: "dns-top-fix", hidden: true });
    box.appendChild(pend);
    box._whPendFill = (fresh) => { if (fresh) session._pendAt = 0; return dnsTopPendingFill(session, pend, fixRow); };
    box.setAttribute("data-dns-pending-top", "");
    box._whPendFill();
  }
  return box;
}

// dnsTopPendingFill shows "N DNS changes wait for Apply" in the verdict block when GET /api/changeset
// lists rows of the DNS plane. The report redraws while it polls, so one answer is kept on the session
// for a few seconds; a pending-mark repaint (any staged save or undo) drops it.
async function dnsTopPendingFill(session, pend, fixRow) {
  let n = 0;
  const now = Date.now();
  if (session._pendAt && now - session._pendAt < 4000) n = session._pendN || 0;
  else {
    try {
      const cs = await api.get("/api/changeset");
      n = cs && cs.baseline_available ? (cs.changes || []).filter(c => c && c.object_type === "dns").length : 0;
    } catch (_) { n = 0; }
    session._pendAt = Date.now();
    session._pendN = n;
  }
  if (pend.isConnected === false) return;
  pend.textContent = "";
  pend.hidden = !n;
  if (fixRow) fixRow.hidden = !!n;
  if (!n) return;
  pend.appendChild(el("button", { class: "btn btn-primary btn-sm", type: "button",
    onclick: () => { if (typeof openReviewChanges === "function") openReviewChanges(); } }, t("Review and apply")));
  pend.appendChild(el("span", { class: "hint" },
    tn("{0} DNS change waits for Apply|{0} DNS changes wait for Apply", n) + ". " +
    t("This result is from before them; check again after Apply.")));
}
// One listener for the chunk: a staged save or undo repaints the pending marks, and the verdict
// block on screen re-reads its count.
if (typeof document !== "undefined" && typeof document.addEventListener === "function" && !window.__whDnsPendTop) {
  window.__whDnsPendTop = true;
  document.addEventListener("wh:pending-painted", () => {
    document.querySelectorAll("[data-dns-pending-top]").forEach(box => { if (box._whPendFill) box._whPendFill(true); });
    dnsForwardLook();
  });
  window.addEventListener("wh:after-fix", () => {
    document.querySelectorAll("[data-dns-pending-top]").forEach(box => { if (box._whPendFill) box._whPendFill(true); });
  });
}

// Options a DNS report suggests, each with whether this router can do it from this page (C3B-D2).
// A chain this router cannot take here is not a fix this page can make: it keeps its router steps as a
// secondary action, and where WayHop's own resolver path gives the same result, that is offered as the
// step that is possible. The first possible step, recommended first, is the one primary.
const DNS_CHECK_VIA_WAYHOP = new Set(["chain_into_tunnels", "encrypted_upstream", "encrypted_in_tunnel"]);
function dnsCheckOptionPlan(session, report) {
  const options = dnsCheckList(report.options).slice().sort((a, b) => Number(!!b.recommended) - Number(!!a.recommended));
  const nat = session.nat || {};
  const chainEditable = !!(nat.chain && nat.chain.editable);
  const has = id => !!(id && session.view && session.view.querySelector && session.view.querySelector("#" + id));
  const plan = options.map(option => {
    const copy = DNS_CHECK_OPTION_TEXT[option.id] || { title: String(option.id || "unknown"), gives: "", cost: "" };
    const action = option.action || {};
    const p = { option, copy, action, doable: false, alt: null, why: "", primary: false };
    if (action.kind === "chain") {
      p.doable = chainEditable;
      if (!chainEditable) {
        // The router's reason, or "" for the plain case; worded as a whole sentence where it is shown.
        p.why = (nat.chain && nat.chain.reason) || "default";
        if (DNS_CHECK_VIA_WAYHOP.has(option.id) && has("dns-serve-clients") && !(typeof dnsState !== "undefined" && dnsState && dnsState.serve_clients)) {
          p.alt = { target: "dns-serve-clients", label: t("Answer devices through WayHop") };
        }
      }
    } else if (action.kind === "section") {
      p.doable = has(action.target);
    }
    return p;
  });
  const first = plan.find(p => p.doable || p.alt);
  if (first) first.primary = true;
  return plan;
}
// The button that carries out one planned option; primary styles it as the page's one main action.
function dnsCheckOptionButton(session, p, note, primary) {
  const cls = primary ? "btn btn-primary btn-sm" : "btn btn-sm";
  // The verdict's fix (primary) repeats one option of the list below it; its name says which one it is,
  // so the two do not read as the same control to a screen reader or voice control.
  const title = t(p.copy.title);
  const named = (s) => primary ? t("Fix now: {0}", s) : s;
  if (p.alt) {
    return el("button", { class: cls, type: "button", "aria-label": named(p.alt.label + ": " + title),
      onclick: () => dnsCheckOpenSection(p.alt.target, note) }, p.alt.label);
  }
  if (p.action.kind === "chain") {
    const b = el("button", { class: p.doable ? cls : "btn btn-sm", type: "button",
      "aria-label": named((p.doable ? t("Review resolver chain") : t("Show the router's own steps")) + ": " + title),
      onclick: () => dnsCheckOpenChain(p.action, note, b) }, p.doable ? t("Review resolver chain") : t("Show the router's own steps"));
    return b;
  }
  if (p.action.kind === "section") {
    return el("button", { class: cls, type: "button", "aria-label": named(t("Open setting") + ": " + title), disabled: p.doable ? null : true,
      onclick: () => dnsCheckOpenSection(p.action.target, note) }, t("Open setting"));
  }
  // A kind this page does not know (a newer daemon) stays visible by its name.
  return el("button", { class: "btn btn-sm", type: "button", disabled: true },
    p.action.kind && p.action.kind !== "none" ? String(p.action.kind) : t("No control available"));
}

function dnsCheckProgress(session, st) {
  const p = st.progress || {};
  const stage = dnsCheckText(DNS_CHECK_PROGRESS_TEXT, p.stage || "path");
  const detail = p.total > 1 ? stage + " · " + t("{0} of {1} checks", p.done || 0, p.total) : stage;
  return el("div", { class: "hint dns-check-progress", role: "status" },
    el("span", { class: "spin", "aria-hidden": "true" }), " ",
    el("span", {}, session.starting ? t("Starting the DNS check…") : t("Checking DNS: {0}", detail)));
}

function dnsCheckSection(title, hint) {
  return el("section", { class: "dns-check-section" },
    el("h3", { class: "dns-check-heading" }, title),
    hint ? el("div", { class: "hint" }, hint) : null);
}

// A section folded to one line that already carries its answer. The report redraws while it polls, so
// what was opened is kept on the session. side is a control that must stay reachable while folded.
function dnsCheckFold(session, key, title, summary, openByDefault, side) {
  if (!session.folds) session.folds = new Map();
  const open = session.folds.has(key) ? session.folds.get(key) : !!openByDefault;
  const id = "dns-fold-" + session.id + "-" + key;
  const body = el("div", { class: "dns-fold-body", id, hidden: open ? null : true });
  const toggle = el("button", {
    class: "dns-fold-toggle", type: "button", "aria-expanded": open ? "true" : "false", "aria-controls": id,
    onclick: () => {
      const next = toggle.getAttribute("aria-expanded") !== "true";
      session.folds.set(key, next);
      toggle.setAttribute("aria-expanded", next ? "true" : "false");
      body.hidden = !next;
    },
  },
    el("span", { class: "dns-fold-chev", "aria-hidden": "true" }, "▸"),
    el("span", { class: "dns-fold-text" },
      el("span", { class: "dns-fold-title" }, title),
      summary ? el("span", { class: "dns-fold-sum" }, summary) : null));
  toggle.dataset.expandKey = "fold-" + key;
  const root = el("section", { class: "dns-check-section dns-fold" },
    el("div", { class: "dns-fold-head" }, toggle, side || null),
    body);
  return { root, body };
}

// The time of a check, in the page's language. A clock time cannot go stale on an open page, as "2 min ago" would.
function dnsCheckWhen(value) {
  const date = new Date(value || "");
  if (!value || isNaN(date.getTime())) return value || "";
  const lang = (document.documentElement && document.documentElement.lang) || undefined;
  if (date.toDateString() === new Date().toDateString()) return date.toLocaleTimeString(lang, { hour: "2-digit", minute: "2-digit" });
  return date.toLocaleString(lang, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
}
function dnsCheckTable(labels, className) {
  const body = el("tbody");
  const table = el("table", { class: "dns-check-table" + (className ? " " + className : "") },
    el("thead", {}, el("tr", {}, ...labels.map(label => el("th", { scope: "col" }, label)))), body);
  return { table, body, labels };
}
function dnsCheckRow(spec, cells, className) {
  const row = el("tr", { class: className || "" });
  cells.forEach((cell, i) => row.appendChild(el("td", { "data-label": spec.labels[i] || "" }, cell)));
  spec.body.appendChild(row);
  return row;
}
function dnsCheckPath(path) {
  const p = path || {};
  const kind = dnsCheckText(DNS_CHECK_PATH_TEXT, p.kind || "unknown");
  const generic = p.kind === "wan" || p.kind === "router";
  const primary = (!generic && p.label) || p.iface || kind;
  const parts = [primary];
  if (p.iface && p.iface !== primary) parts.push(p.iface);
  if (kind !== primary && p.kind) parts.push(kind);
  return parts.join(" · ");
}
function dnsCheckAddress(address, port) {
  const a = String(address || "");
  if (!port) return a || t("not reported");
  return (a.includes(":") && !a.startsWith("[") ? "[" + a + "]" : a) + ":" + port;
}
function dnsCheckStatusClass(status) {
  return status === "pass" ? "ok" : status === "warn" ? "warn" : status === "fail" ? "err" : "muted";
}
function dnsCheckStatusPill(status) {
  const key = String(status || "unknown");
  const entry = DNS_CHECK_STATUS_TEXT[key] || { label: key, text: key };
  return el("span", { class: "pill " + dnsCheckStatusClass(key), title: t(entry.text) }, t(entry.label));
}
function dnsCheckLevel(level) {
  const key = String(level || "unknown");
  const entry = DNS_CHECK_LEVEL_TEXT[key] || { label: key, text: key };
  return { label: t(entry.label), text: t(entry.text) };
}
function dnsCheckVerdict(verdict) {
  const key = String(verdict || "unknown");
  const entry = DNS_CHECK_VERDICT_TEXT[key] || { label: key, text: key };
  const cls = key === "genuine" ? "ok" : key === "forged" ? "err" : key === "partial" ? "warn" : "muted";
  return { pill: el("span", { class: "pill " + cls, title: t(entry.text) }, t(entry.label)), text: t(entry.text), cls };
}

function dnsCheckReport(session, st, report) {
  const out = el("div", { class: "dns-check-report" });
  out.appendChild(dnsCheckLadder(session, st, report));
  out.appendChild(dnsCheckWarnings(report));
  out.appendChild(dnsCheckOptions(session, report));
  out.appendChild(dnsCheckWhere(session, report));
  out.appendChild(dnsCheckResolvers(session, report));
  out.appendChild(dnsCheckEncrypted(session, report));
  const demo = dnsCheckDemo(session, st, report);
  if (demo) out.appendChild(demo);
  return out;
}

function dnsCheckLadder(session, st, report) {
  const section = el("section", { class: "dns-check-section dns-verdict" },
    el("div", { class: "dns-verdict-head" },
      el("h3", { class: "dns-check-heading" }, t("Who can read your lookups")),
      dnsCheckStamp(session, st, report)));
  const rungs = ["provider_plain", "tunnel_plain", "provider_encrypted", "tunnel_encrypted"];
  const reached = rungs.indexOf(report.level);
  // On a phone only the current rung is drawn; this says how far up the ladder it is.
  section.appendChild(el("div", {
    class: "dns-level-bar " + (report.level === "tunnel_encrypted" ? "ok" : report.level === "provider_plain" ? "err" : "warn"), "aria-hidden": "true",
  }, ...rungs.map((_, i) => el("i", { class: i <= reached ? "on" : null }))));
  const ladder = el("div", { class: "dns-check-ladder" });
  ["provider_plain", "tunnel_plain", "provider_encrypted", "tunnel_encrypted"].forEach(level => {
    const text = dnsCheckLevel(level);
    const current = report.level === level;
    const cls = level === "tunnel_encrypted" ? "ok" : level === "provider_plain" ? "err" : "warn";
    ladder.appendChild(el("div", {
      class: "dns-check-rung " + cls + (current ? " current" : ""),
      "aria-current": current ? "step" : null,
    },
      el("div", { class: "dns-check-rung-title" }, text.label),
      el("div", { class: "hint" }, text.text),
      current ? el("span", { class: "dns-rung-mark" }, "▲ " + t("You are here")) : null));
  });
  if (!DNS_CHECK_LEVEL_TEXT[report.level] || report.level === "unknown") {
    const unknown = dnsCheckLevel(report.level || "unknown");
    ladder.appendChild(el("div", { class: "dns-check-rung unknown current", "aria-current": "step" },
      el("div", { class: "dns-check-rung-title" }, unknown.label),
      el("div", { class: "hint" }, unknown.text),
      el("span", { class: "dns-rung-mark" }, "▲ " + t("You are here"))));
  }
  section.appendChild(ladder);
  // The exposure sentence is the verdict line at the top of the card; it is not repeated here (C3B-D3),
  // except a code this page has no sentence for (a newer daemon), which stays visible by its name.
  const exposure = (report.path || {}).exposure || "unknown";
  if (!DNS_CHECK_EXPOSURE_TEXT[exposure]) section.appendChild(el("div", { class: "dns-check-exposure" }, String(exposure)));
  return section;
}

function dnsCheckWhere(session, report) {
  const path = report.path || {};
  const rows = dnsCheckList(path.upstreams);
  const first = rows[0] ? (rows[0].address || "") : "";
  const summary = [path.answering || "", first].filter(Boolean).join(" → ") + (rows.length > 1 ? " +" + (rows.length - 1) : "");
  const fold = dnsCheckFold(session, "where", t("Where lookups go"), summary);
  const section = fold.body;
  if (path.answering) section.appendChild(el("div", { class: "hint" }, t("{0} answers devices on this router.", path.answering)));
  const upstreams = dnsCheckTable([t("Resolver"), t("Interface or tunnel"), t("Kind"), t("Notes")], "dns-check-upstreams");
  dnsCheckList(path.upstreams).forEach(up => {
    const notes = [];
    if (up.last_resort) notes.push(el("span", { class: "pill warn" }, t("Last resort")));
    if (up.via_tunnel) notes.push(el("span", { class: "pill muted" }, t("Through a tunnel")));
    if ((up.kind === "doh" || up.kind === "dot") && up.port) notes.push(el("span", { class: "pill muted" }, t("Local proxy :{0}", up.port)));
    dnsCheckRow(upstreams, [
      up.kind === "doh" || up.kind === "dot" ? (up.address || t("not reported")) : dnsCheckAddress(up.address, up.port),
      up.label || up.iface || (up.via_tunnel ? up.leaves_by : "") || (up.kind === "local" ? t("on this router") : t("Provider's line")),
      up.kind === "plain" ? t("Plain DNS") : up.kind === "local" ? t("Local") : up.kind === "doh" ? "DoH" : up.kind === "dot" ? "DoT" : (up.kind || t("not reported")),
      notes.length ? notes : "—",
    ]);
  });
  if (!dnsCheckList(path.upstreams).length) section.appendChild(el("div", { class: "hint" }, t("No upstreams were reported.")));
  else section.appendChild(upstreams.table);
  if (!path.measured) {
    section.appendChild(el("div", { class: "hint dns-check-unmeasured" }, t("Read from settings, not measured.")));
  } else {
    if (path.sample_sec) section.appendChild(el("div", { class: "hint" }, t("Flows measured over {0} seconds.", path.sample_sec)));
    const flows = dnsCheckTable([t("Resolver"), t("Path"), t("Protocol"), t("Lookups"), t("Replies"), t("Test")], "dns-check-flows");
    dnsCheckList(path.flows).forEach(flow => {
      dnsCheckRow(flows, [
        dnsCheckAddress(flow.server, flow.port),
        dnsCheckPath({ iface: flow.iface, kind: flow.kind }),
        String(flow.proto || "").toUpperCase() || t("not reported"),
        String(flow.flows || 0),
        String(flow.replied || 0),
        flow.from_canary ? el("span", { class: "pill ok" }, t("Test lookup")) : "—",
      ]);
    });
    if (!dnsCheckList(path.flows).length) section.appendChild(el("div", { class: "hint" }, t("No DNS flows were measured.")));
    else section.appendChild(flows.table);
  }
  const own = dnsCheckList(path.own_resolv_conf);
  if (own.length) section.appendChild(el("div", { class: "hint dns-check-own" },
    t("The router's own lookups use {0} and stay plain on purpose so it can find its tunnels after a reboot.", own.join(", "))));
  return fold.root;
}

function dnsCheckWarnings(report) {
  const rank = { critical: 0, warn: 1, info: 2 };
  const warnings = dnsCheckList(report.warnings).slice().sort((a, b) => {
    const ar = rank[a.severity] == null ? 3 : rank[a.severity];
    const br = rank[b.severity] == null ? 3 : rank[b.severity];
    return ar - br;
  });
  if (!warnings.length) return el("div", { class: "hint dns-check-none" }, t("No warnings were reported."));
  const section = dnsCheckSection(t("Warnings"));
  warnings.forEach(warning => {
    const severity = String(warning.severity || "unknown");
    const cls = severity === "critical" ? "err" : severity === "warn" ? "warn" : "muted";
    const facts = dnsCheckList(warning.facts);
    const sentence = dnsCheckText(DNS_CHECK_WARN_TEXT, warning.id, facts);
    section.appendChild(el("div", { class: "dns-check-warning " + cls },
      el("div", {},
        el("span", { class: "pill " + cls }, dnsCheckText(DNS_CHECK_SEVERITY_TEXT, severity)), " ",
        el("span", {}, sentence)),
      !DNS_CHECK_WARN_TEXT[warning.id] && facts.length ? el("div", { class: "hint" }, facts.join(" · ")) : null));
  });
  return section;
}

function dnsCheckOptions(session, report) {
  const plan = dnsCheckOptionPlan(session, report);
  if (!plan.length) return el("div", { class: "hint dns-check-none" }, t("No changes are suggested by this report."));
  const section = dnsCheckSection(t("What you can do"));
  plan.forEach(p => {
    const { option, copy } = p;
    const note = el("div", { class: "hint dns-check-action-note", role: "status" });
    // The page's one primary is in the verdict line at the top (dnsCheckTop); the same step here is a
    // plain button, so one screen never shows two identical main actions (C4B-D3).
    const buttons = [dnsCheckOptionButton(session, p, note, false)];
    // The router's own steps stay reachable beside the WayHop alternative.
    if (p.alt) buttons.push(dnsCheckOptionButton(session, Object.assign({}, p, { alt: null }), note, false));
    const row = el("div", { class: "dns-check-option" + (option.recommended ? " recommended" : "") },
      el("div", { class: "dns-check-option-main" },
        el("div", { class: "dns-check-option-title" }, t(copy.title),
          option.recommended ? el("span", { class: "pill ok" }, t("Recommended")) : null),
        copy.gives ? el("div", {}, t(copy.gives)) : null,
        option.gives ? el("div", { class: "hint" }, t("Reaches: {0}", dnsCheckLevel(option.gives).label)) : null,
        copy.cost ? el("div", { class: "hint" }, t("Cost: {0}", t(copy.cost))) : null,
        // Whole sentences (C5-29): the reason used to repeat "on this router" and ran into the next one.
        p.why ? el("div", { class: "hint qp-warn" }, (p.why === "default"
          ? t("WayHop cannot edit this router's built-in DNS chain.")
          : t("WayHop cannot change the resolver chain here: {0}.", hcText(String(p.why).replace(/\.$/, "")))) +
          (p.alt ? " " + t("Answering devices through WayHop's resolvers reaches the same result.") : "")) : null,
        dnsCheckList(option.facts).length ? el("div", { class: "hint" }, dnsCheckList(option.facts).join(" · ")) : null,
        note),
      el("div", { class: "acts" }, ...buttons));
    section.appendChild(row);
  });
  return section;
}

function dnsCheckOpenSection(targetId, note) {
  const target = document.getElementById(targetId || "");
  if (!target) {
    note.textContent = t("This control is not available on this page yet.");
    return;
  }
  // A section folded inside another (the router's own lookups under "Query path") opens first.
  const fold = typeof target.closest === "function" ? target.closest("details") : null;
  if (fold) fold.open = true;
  const reduced = typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
  // The target can sit deep inside a card (the "Answer clients" row in Settings), where the page's
  // scroll-margin rule for its sections does not reach: it landed under the sticky header and the
  // jump bar (C4B-D1). The margin is measured from whatever is sticky on screen right now.
  target.style.scrollMarginTop = dnsStickyOffset() + 12 + "px";
  target.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "start" });
  target.classList.add("dns-check-target");
  // The control itself takes focus (the row's checkbox), so Space toggles it at once; a section with
  // no control of its own is focused as a whole.
  const ctl = typeof target.querySelector === "function"
    ? target.querySelector("[role=checkbox], [role=switch], input:not([type=hidden]), select, textarea") : null;
  const focusEl = ctl && !ctl.disabled ? ctl : target;
  const hadTabindex = focusEl.hasAttribute("tabindex");
  if (focusEl === target && !hadTabindex) target.setAttribute("tabindex", "-1");
  focusEl.focus({ preventScroll: true });
  setTimeout(() => {
    target.classList.remove("dns-check-target");
    if (focusEl === target && !hadTabindex) target.removeAttribute("tabindex");
  }, 1800);
}
// dnsStickyOffset is the height of what stays pinned at the top of the viewport: the topbar and,
// where it is sticky (wide screens), the DNS jump bar.
function dnsStickyOffset() {
  let h = 0;
  [".topbar", ".dns-nav"].forEach(sel => {
    const n = document.querySelector(sel);
    if (!n || typeof getComputedStyle !== "function") return;
    const pos = getComputedStyle(n).position;
    if (pos === "sticky" || pos === "fixed") h += n.getBoundingClientRect().height;
  });
  return Math.round(h);
}

async function dnsCheckOpenChain(action, note, button) {
  button.disabled = true;
  try {
    const nat = await api.get("/api/dns/native");
    if (button && button.isConnected === false) return;
    const base = nat && nat.chain;
    const chain = Object.assign({ editable: false, managed: false, vias: [], reason: "" }, base || {}, {
      rows: dnsCheckList(action.rows).map(row => ({ address: row.address || "", port: row.port || 0, via: row.via || "", iface: row.iface || "" })),
      vias: dnsCheckChainVias(action, base),
    });
    const editor = el("div", {});
    // A chain this router cannot take here used to open as the full editor (fields, Delete, Apply)
    // under a line saying nothing can be changed. It is now shown as what it is: the recommendation,
    // read-only, with where it can be set instead.
    if (!chain.editable) {
      editor.appendChild(el("div", { class: "hint qp-warn" },
        t("The resolver chain cannot be edited here: {0}", chain.reason || t("this router has no editable native DNS chain"))));
      dnsChainReadOnly(editor, chain);
    } else dnsChainEditor(editor, chain, (nat && nat.serve_clients) || {});
    const back = modal({
      title: t("Review the resolver chain"), body: editor,
      footer: el("button", { class: "btn", onclick: () => back.close() }, t("Close")),
    });
  } catch (e) {
    note.textContent = t("Could not open the resolver chain: {0}", dnsCheckError(e));
  } finally {
    button.disabled = false;
  }
}

// Off a router the demo still opens the proposed rows. Supplying the profile's exits keeps their
// tunnel selections visible; the existing Review control stays disabled when the chain is not editable.
function dnsCheckChainVias(action, base) {
  const out = dnsCheckList(base && base.vias).slice();
  const seen = new Set(out.map(v => v.id));
  const add = (id, kind) => {
    if (!id || seen.has(id)) return;
    seen.add(id);
    out.push({ id, name: nameOf(id) || id, kind, ifaces: [] });
  };
  const profile = (typeof state !== "undefined" && state.profile) || {};
  dnsCheckList(profile.endpoints).forEach(endpoint => add(endpoint.id, "endpoint"));
  dnsCheckList(profile.groups).forEach(group => add(group.id, "group"));
  dnsCheckList(action.rows).forEach(row => add(row.via, "endpoint"));
  return out;
}

// What the identity check found, as the line the fold shows when closed.
function dnsCheckResolverSummary(report) {
  if (!report.full) return el("span", { class: "pill muted" }, t("Not checked yet"));
  const rows = dnsCheckList(report.resolvers);
  const count = (verdict) => rows.filter(row => row.verdict === verdict).length;
  const failed = count("forged");
  const other = rows.length - failed - count("genuine");
  return [
    failed ? el("span", { class: "pill err" }, t("Failed: {0}", failed)) : null,
    dnsCheckList(report.interception).some(result => result.intercepted) ? el("span", { class: "pill err" }, t("Intercepted")) : null,
    count("genuine") ? el("span", { class: "pill ok" }, t("Genuine: {0}", count("genuine"))) : null,
    other ? el("span", { class: "pill muted" }, t("Other: {0}", other)) : null,
  ];
}

function dnsCheckResolvers(session, report) {
  const busy = session.starting || !!((session.state || {}).running);
  const bad = dnsCheckList(report.resolvers).some(row => row.verdict === "forged") || dnsCheckList(report.interception).some(result => result.intercepted);
  const run = el("button", {
    class: report.full ? "btn btn-sm" : "btn btn-primary btn-sm", disabled: busy ? true : null,
    onclick: () => { if (session.folds) session.folds.set("resolvers", true); dnsCheckStart(session, true); },
  }, busy ? t("Checking…") : t("Check resolvers"));
  // A failed check does not wait to be opened.
  const fold = dnsCheckFold(session, "resolvers", t("Are these resolvers real?"), dnsCheckResolverSummary(report), bad, run);
  const section = fold.body;
  section.appendChild(el("div", { class: "hint" }, t("Identity checks ask who answered; they do not compare addresses between paths.")));
  const canary = el("input", { type: "checkbox", id: "dns-check-canaries" });
  canary.checked = !!session.canaries;
  canary.onchange = () => { session.canaries = canary.checked; };
  const extra = el("textarea", {
    id: "dns-check-extra", rows: "3", placeholder: t("one name per line"),
    "aria-label": t("Extra names to test (up to 10)"),
  });
  extra.value = session.extraNames;
  extra.oninput = () => { session.extraNames = extra.value; };
  canary.disabled = busy;
  extra.disabled = busy;
  section.appendChild(el("div", { class: "dns-check-controls" },
    el("label", { class: "check", for: "dns-check-canaries" }, canary,
      el("span", {}, t("Also test popular blocked names on the provider's line (your provider will see these lookups)"))),
    el("div", { class: "field dns-check-extra" }, el("label", { for: "dns-check-extra" }, t("Extra names to test (up to 10)")), extra)));
  if (!report.full) {
    section.appendChild(el("div", { class: "hint" }, t("Resolver identity has not been checked yet. Choose any extra tests above, then press Check resolvers.")));
    return fold.root;
  }
  if (report.full_at) section.appendChild(el("div", { class: "hint" }, t("Resolvers checked {0}", dnsCheckWhen(report.full_at))));
  const interception = dnsCheckList(report.interception);
  section.appendChild(el("h4", { class: "dns-check-subheading" }, t("Interception by path")));
  if (!interception.length) {
    section.appendChild(el("div", { class: "hint" }, t("No interception results were returned.")));
  } else {
    interception.forEach(result => {
      const code = result.status === "pass" ? t("Nothing answered at addresses with no DNS service: no interception seen.") : dnsCheckText(DNS_CHECK_CODE_TEXT, result.code);
      section.appendChild(el("div", { class: "dns-check-interception" },
        el("div", { class: "dns-check-interception-head" },
          el("strong", {}, dnsCheckPath(result.path)), dnsCheckStatusPill(result.status),
          result.intercepted ? el("span", { class: "pill err" }, t("Intercepted")) : null),
        el("div", {}, code),
        result.detail ? el("code", { class: "dns-check-detail" }, result.detail) : null));
    });
  }
  const resolvers = dnsCheckList(report.resolvers);
  if (!resolvers.length) {
    section.appendChild(el("div", { class: "hint" }, t("No resolver results were returned.")));
    return fold.root;
  }
  const table = dnsCheckTable([t("Resolver"), t("Path"), t("Verdict"), t("RTT"), t("Site"), t("Probes")], "dns-check-resolvers-table");
  resolvers.forEach((result, index) => {
    const verdict = dnsCheckVerdict(result.verdict);
    if (result.path && result.path.kind === "router") {
      if (result.verdict === "forged") verdict.text = t("Answers this router hands to devices failed a check.");
      if (result.verdict === "unknown_operator") verdict.text = t("This is what devices get from the router; nothing wrong was found.");
    }
    const address = result.address || t("not reported");
    const path = dnsCheckPath(result.path);
    const probeId = "dns-check-probes-" + session.id + "-" + index;
    const key = dnsCheckExpandedKey(result.address, result.path);
    const expand = el("button", {
      class: "btn btn-sm", "aria-expanded": "false", "aria-controls": probeId,
      "aria-label": t("Show probes for {0} on {1}", address, path),
    }, t("Show probes"));
    expand.dataset.expandKey = key;
    const main = dnsCheckRow(table, [
      el("span", {}, el("span", { class: "dns-check-address" }, address),
        result.operator ? el("span", { class: "hint" }, " " + result.operator) : null),
      path,
      el("span", { title: verdict.text }, verdict.pill),
      result.rtt_ms ? t("{0} ms", result.rtt_ms) : "—",
      result.site || "—",
      expand,
    ], "dns-check-result " + verdict.cls);
    const probes = dnsCheckList(result.probes);
    const details = el("div", { class: "dns-check-probes", id: probeId },
      el("div", { class: "hint" }, verdict.text));
    if (!probes.length) details.appendChild(el("div", { class: "hint" }, t("No individual probe results were returned.")));
    probes.forEach(probe => {
      const status = DNS_CHECK_STATUS_TEXT[probe.status] || { label: String(probe.status || "unknown"), text: String(probe.status || "unknown") };
      // A passed probe needs only its name: "this check passed" under a green pill says nothing.
      const passed = probe.status === "pass";
      const ms = probe.ms ? t("{0} ms", probe.ms) : "";
      const names = probe.id === "canary" && /^\d+\/\d+$/.test(probe.detail || "");
      details.appendChild(el("div", { class: "dns-check-probe" },
        el("div", { class: "dns-check-probe-head" }, dnsCheckStatusPill(probe.status),
          el("strong", {}, dnsCheckText(DNS_CHECK_PROBE_TEXT, probe.id))),
        passed ? null : el("div", {}, dnsCheckText(DNS_CHECK_CODE_TEXT, probe.code)),
        passed ? (ms ? el("div", { class: "hint" }, ms) : null) : el("div", { class: "hint" }, t(status.text), ms ? " · " + ms : ""),
        names ? el("div", { class: "hint" }, t("Names verified: {0}", probe.detail))
          : probe.detail ? el("div", { class: "dns-check-raw" }, el("span", { class: "hint" }, t("Raw detail: ")), el("code", {}, probe.detail)) : null));
    });
    const probeRow = el("tr", { class: "dns-check-probes-row", hidden: true },
      el("td", { colspan: "6", "data-label": t("Probes") }, details));
    if (!session.expanded) session.expanded = new Set();
    const isOpen = session.expanded.has(key);
    probeRow.hidden = !isOpen;
    if (isOpen) {
      expand.setAttribute("aria-expanded", "true");
      expand.setAttribute("aria-label", t("Hide probes for {0} on {1}", address, path));
      expand.textContent = t("Hide probes");
    }
    table.body.appendChild(probeRow);
    expand.onclick = () => {
      const open = probeRow.hidden;
      probeRow.hidden = !open;
      if (!session.expanded) session.expanded = new Set();
      if (open) {
        session.expanded.add(key);
      } else {
        session.expanded.delete(key);
      }
      expand.setAttribute("aria-expanded", String(open));
      expand.setAttribute("aria-label", t(open ? "Hide probes for {0} on {1}" : "Show probes for {0} on {1}", address, path));
      expand.textContent = t(open ? "Hide probes" : "Show probes");
    };
    if (session._focusedKey === key && typeof expand.focus === "function") {
      expand.focus();
    }
    // Keep the expander tied to its own row even when a newer daemon reorders results.
    main.dataset.dnsResolver = address;
  });
  section.appendChild(table.table);
  return fold.root;
}

function dnsCheckEncrypted(session, report) {
  const results = dnsCheckList(report.encrypted);
  const working = results.filter(result => result.status === "pass").length;
  const summary = !report.full ? el("span", { class: "pill muted" }, t("Not checked yet"))
    : results.length ? el("span", { class: working ? "pill ok" : "pill warn" }, t("Working: {0} of {1}", working, results.length)) : null;
  const fold = dnsCheckFold(session, "encrypted", t("Encrypted transports"), summary);
  const section = fold.body;
  section.appendChild(el("div", { class: "hint" }, t("These results decide which encrypted upgrades are possible.")));
  if (!report.full) {
    section.appendChild(el("div", { class: "hint" }, t("Encrypted transports are tested by Check resolvers.")));
    return fold.root;
  }
  if (!results.length) {
    section.appendChild(el("div", { class: "hint" }, t("No encrypted transport results were returned.")));
    return fold.root;
  }
  const groups = [];
  results.forEach(result => {
    const path = result.path || {};
    let group = groups.find(g => g.path.kind === path.kind && g.path.iface === path.iface && g.path.label === path.label);
    if (!group) { group = { path, results: [] }; groups.push(group); }
    group.results.push(result);
  });
  groups.forEach(group => {
    section.appendChild(el("h4", { class: "dns-check-subheading" }, dnsCheckPath(group.path)));
    const table = dnsCheckTable([t("Resolver"), t("Transport"), t("Result"), t("RTT"), t("Certificate name")], "dns-check-encrypted-table");
    group.results.forEach(result => {
      const status = result.status === "pass" ? t("Works") : result.status === "no_data" ? t("No answer")
        : (DNS_CHECK_STATUS_TEXT[result.status] ? t(DNS_CHECK_STATUS_TEXT[result.status].label) : String(result.status || "unknown"));
      dnsCheckRow(table, [
        result.address || t("not reported"),
        String(result.proto || "").toUpperCase() || t("not reported"),
        el("span", { class: "dns-check-transport-status", title: result.detail || "" }, dnsCheckStatusPill(result.status), " ", status),
        result.rtt_ms ? t("{0} ms", result.rtt_ms) : "—",
        result.cert_name || "—",
      ]);
    });
    section.appendChild(table.table);
  });
  return fold.root;
}

// When this report was taken, and the way to take another: after changing the chain, this is how it catches up.
function dnsCheckStamp(session, st, report) {
  const when = dnsCheckWhen(report.finished_at);
  return el("div", { class: "dns-check-stamp" },
    el("span", {}, when ? t("Checked {0}", when) : t("Check time not reported.")),
    el("button", { class: "btn btn-sm", disabled: (session.starting || st.running) ? true : null, onclick: () => dnsCheckStart(session, false) }, t("Check the DNS path")));
}

function dnsCheckDemo(session, st, report) {
  const footer = el("footer", { class: "dns-check-footer hint" });
  const scenarios = dnsCheckList(st.scenarios);
  if (report.demo && scenarios.length) {
    const select = el("select", { "aria-label": t("Demo scenario") },
      ...scenarios.map(name => el("option", { value: name }, name)));
    select.value = report.scenario || session.scenario || scenarios[0];
    select.onchange = () => {
      session.scenario = select.value;
      session.autoStarted = true;
      dnsCheckRead(session);
    };
    footer.appendChild(el("label", { class: "field dns-check-scenario" }, el("span", {}, t("Demo scenario")), select));
    return footer;
  }
  return null;
}

// ── Encrypted resolver quick list ──────────────────────────────────────────────────────────────
const DNS_FAST_STATUS_TEXT = {
  ok: L("Answered"),
  bad_cert: L("The certificate did not match this resolver."),
  timeout: L("No answer: the connection timed out."),
  refused: L("No answer: the connection was refused or reset."),
  bad_answer: L("The resolver returned an invalid or empty DNS answer."),
  other: L("The transport check failed."),
};
const DNS_FAST_FILTER_TEXT = {
  none: L("No filtering"),
  ads: L("Blocks ads"),
  malware: L("Blocks malware"),
  family: L("Family"),
};

let dnsFastSession = null;
let dnsFastSerial = 0;

let dnsFastLastVia = ""; // the way out chosen, kept across the page's re-renders
function dnsFastStop() {
  if (!dnsFastSession) return;
  if (dnsFastSession.timer != null) clearTimeout(dnsFastSession.timer);
  dnsFastSession = null;
}
if (typeof window !== "undefined") window.addEventListener("hashchange", dnsFastStop);
function dnsFastActive(session) {
  if (dnsFastSession !== session) return false;
  // The view is attached only after renderDNS returns; an initially detached card is not a left page.
  if (session.card.isConnected) session.mounted = true;
  return !session.mounted || session.card.isConnected;
}
function dnsFastSchedule(session) {
  if (!dnsFastActive(session) || session.timer != null) return;
  session.timer = setTimeout(() => {
    session.timer = null;
    dnsFastRead(session);
  }, 1000);
}
function dnsFastList(value) { return Array.isArray(value) ? value : []; }
function dnsFastBadCert(result) {
  return !!result && dnsFastList(result.transports).some(transport => transport && transport.status === "bad_cert");
}
function dnsFastViaLabel(session) {
  const vias = dnsFastList(session.state && session.state.vias);
  const via = vias.find(item => item && item.id === session.via) || {};
  const reportPath = session.state && session.state.report && session.state.report.path;
  const label = via.label || (reportPath && reportPath.label);
  return label === "Provider" ? t(label) : label || session.via || t("not reported");
}

function dnsFastCard(view, nat) {
  dnsFastStop();
  const viaSelect = el("select", { id: "dns-fast-via", "aria-label": t("Measure through") });
  const measure = el("button", { class: "btn btn-sm", type: "button" }, t("Measure again"));
  const progressFill = el("span", { class: "dns-fast-progress-fill" });
  const progress = el("div", { class: "dns-fast-progress", role: "status", "aria-label": t("Measuring encrypted resolvers") }, progressFill);
  const summary = el("div", { class: "hint dns-fast-summary", title: t("Ping is one lookup over an open encrypted connection.") });
  const providerNote = el("div", { class: "hint dns-fast-provider" });
  const body = el("div", { class: "dns-fast-body" });
  const card = el("section", { class: "card dns-fast", id: "dns-fast" },
    el("div", { class: "card-head dns-fast-head" },
      el("div", { class: "card-title" }, t("Encrypted DNS")),
      el("div", { class: "acts dns-fast-controls" },
        el("label", { class: "dns-fast-via", for: "dns-fast-via" }, el("span", {}, t("Measure through")), viaSelect),
        measure)),
    progress, summary, providerNote);
  const autoBox = el("div", { class: "dns-fast-auto" });
  card.appendChild(autoBox);
  card.appendChild(body);
  const session = {
    id: ++dnsFastSerial, view, nat, card, body, viaSelect, measure, progress, progressFill, summary, providerNote,
    via: dnsFastLastVia, state: null, timer: null, loading: false, starting: false, autoChecked: false, measureRequested: false,
    // The sort is this viewer's choice and outlives a reload (C3B-D5, O5).
    sort: (() => { try { return localStorage.getItem("wh.dns.fastSort") === "name" ? "name" : "ms"; } catch (_) { return "ms"; } })(),
    filter: "all", expanded: new Set(), noAnswerOpen: false, error: "", optionSignature: "",
    autoBox, auto: null, wasRunning: false,
  };
  dnsFastSession = session;
  viaSelect.onchange = () => {
    session.via = viaSelect.value;
    dnsFastLastVia = session.via;
    session.measureRequested = true;
    session.autoChecked = true;
    session.error = "";
    session.state = Object.assign({}, session.state, { report: null, running: false });
    dnsFastDraw(session);
    dnsFastRead(session);
  };
  measure.onclick = () => dnsFastStart(session);
  dnsFastDraw(session);
  dnsFastRead(session);
  dnsFastAutoLoad(session);
  return card;
}

// ── Daily switch to the fastest resolver (C4B-U9, server/dnsauto.go) ───────────────────────────
// Opt-in, off by default. The daemon measures through the default resolver's way out a few times a
// day and, at most once a day, stages the same change "Use" makes when one of this list (same
// filtering) is clearly faster. It never applies: the change waits in Review & Apply.
const DNS_AUTO_REASON_TEXT = {
  "no clear winner": L("no clear winner"),
  "DNS changes wait in Review & Apply": L("DNS changes wait in Review & Apply"),
  "it switched less than a day ago": L("it switched less than a day ago"),
  "waits in Review & Apply": L("waits in Review & Apply"),
  "the default resolver is not one of the encrypted resolvers on this card": L("the default resolver is not one of the encrypted resolvers on this card"),
  "the default resolver's way out cannot be measured from this router": L("the default resolver's way out cannot be measured from this router"),
};

async function dnsFastAutoLoad(session) {
  let auto;
  try { auto = await api.get("/api/dns/fast/auto"); }
  catch (e) {
    if (!dnsFastActive(session)) return;
    session.autoBox.textContent = "";
    session.autoBox.appendChild(el("div", { class: "hint" }, t("Could not read the daily switch: {0}", dnsCheckError(e))));
    return;
  }
  if (!dnsFastActive(session)) return;
  session.auto = auto || {};
  dnsFastAutoDraw(session);
}

function dnsFastAutoDate(at) {
  const ms = Date.parse(at || "");
  return ms ? new Date(ms).toLocaleDateString(lang()) : t("time not reported");
}

function dnsFastAutoDecisionText(auto) {
  const d = auto.decision;
  if (!d) {
    if (!auto.enabled) return "";
    return t("Collecting measurements: {0} of {1}.", Math.min(auto.measures || 0, auto.needed || 3), auto.needed || 3);
  }
  const when = dnsFastAutoDate(d.at);
  const ms = value => value ? t("{0} ms", value) : t("no answer");
  const reason = d.reason ? dnsCheckText(DNS_AUTO_REASON_TEXT, d.reason) : "";
  if (d.outcome === "switched") return t("Switched to {0} on {1}: {2} vs {3}.", d.to, when, ms(d.to_ms), ms(d.from_ms));
  if (d.outcome === "kept") return t("Kept {0} on {1}: {2}.", d.from || t("the current resolver"), when, reason || t("no clear winner"));
  return t("Did not switch on {0}: {1}.", when, reason || t("not reported"));
}

function dnsFastAutoDraw(session) {
  const auto = session.auto || {};
  const box = session.autoBox;
  box.textContent = "";
  // It acts at once, so it is a switch like the other instant automation controls (C5-17, RULES S4),
  // and it says what it does: it proposes, the change waits in Review & Apply.
  const label = t("Suggest the fastest resolver once a day");
  const note = el("div", { class: "hint dns-fast-auto-note", role: "status" });
  let busy = false;
  const sw = switchEl(!!auto.enabled, async s => {
    if (busy || auto.unavailable) return;
    const want = !s.classList.contains("on");
    busy = true;
    try {
      session.auto = await api.put("/api/dns/fast/auto", { enabled: want });
      dnsFastAutoDraw(session);
    } catch (e) {
      busy = false;
      note.textContent = t("Could not save the daily switch: {0}", dnsCheckError(e));
    }
  }, label);
  sw.id = "dns-fast-auto-on";
  if (auto.unavailable) { sw.setAttribute("aria-disabled", "true"); sw.classList.add("disabled"); sw.tabIndex = -1; }
  box.appendChild(el("div", { class: "row-between upd-auto" },
    el("div", {}, el("div", {}, label)), sw));
  box.appendChild(el("div", { class: "hint" }, auto.unavailable
    ? (auto.unavailable_via
      ? t("The default resolver goes out through «{0}», which the router cannot measure from here: only the provider and the router's own tunnels can be measured. So its failures are not watched and it is not switched automatically.", auto.unavailable_via)
      : t("This host cannot measure"))
    : t("Only among this list's encrypted resolvers with the same filtering, and only when one is faster in each of the last {1} measurements and at least {0}% faster overall. The change waits in Review & Apply; it is never applied by itself.", auto.margin_pct || 20, auto.needed || 3)));
  const text = dnsFastAutoDecisionText(auto);
  if (text) note.textContent = text;
  box.appendChild(note);
  if (auto.waits_apply) {
    box.appendChild(el("div", { class: "hint dns-fast-auto-wait" },
      el("span", {}, t("The switch waits in Review & Apply.")), " ",
      el("button", { class: "btn btn-sm", type: "button", onclick: () => openReviewChanges() }, t("Review & Apply"))));
  }
  if ((auto.fail_streak || 0) >= 3) {
    box.appendChild(el("div", { class: "hint qp-warn", role: "alert" },
      t("The default resolver did not answer the last {0} measurements while others did.", auto.fail_streak)));
  }
}

async function dnsFastRead(session) {
  if (!dnsFastActive(session) || session.loading) return;
  if (session.timer != null) { clearTimeout(session.timer); session.timer = null; }
  session.loading = true;
  dnsFastSyncHead(session);
  const asked = session.via;
  let next;
  try {
    next = await api.get("/api/dns/fast?via=" + encodeURIComponent(session.via || ""));
  } catch (e) {
    session.loading = false;
    if (!dnsFastActive(session)) return;
    session.error = t("Could not measure encrypted resolvers: {0}", dnsCheckError(e));
    dnsFastDraw(session);
    return;
  }
  session.loading = false;
  if (!dnsFastActive(session)) return;
  if (asked !== session.via) { dnsFastRead(session); return; }
  session.state = next || {};
  // A measurement that just ended can change the daily switch's count, streak or decision.
  if (session.wasRunning && !session.state.running) dnsFastAutoLoad(session);
  session.wasRunning = !!session.state.running;
  const vias = dnsFastList(session.state.vias);
  if (session.via && !vias.some(item => item && item.id === session.via)) session.via = "";
  if (!session.via) session.via = session.state.default || (vias[0] && vias[0].id) || "direct";
  session.error = "";
  dnsFastDraw(session);
  if (!vias.length) return;
  if (session.state.running) {
    session.autoChecked = true;
    session.measureRequested = false;
    dnsFastSchedule(session);
    return;
  }
  const report = session.state.report;
  const finished = report && Date.parse(report.finished_at || "");
  const stale = !!(report && finished && Date.now() - finished > 3600000);
  const owed = !!session.owedMeasure && !session.state.running;
  if (owed) session.owedMeasure = false;
  const chosenNeedsReport = owed || (session.measureRequested && !report);
  const openingNeedsReport = !session.autoChecked && session.via !== "direct" && (!report || stale);
  session.autoChecked = true;
  session.measureRequested = false;
  if (chosenNeedsReport || openingNeedsReport) await dnsFastStart(session);
}

async function dnsFastStart(session) {
  if (!dnsFastActive(session) || session.starting || session.loading) return;
  if (!dnsFastList(session.state && session.state.vias).length) return;
  if (session.timer != null) { clearTimeout(session.timer); session.timer = null; }
  session.starting = true;
  session.error = "";
  dnsFastDraw(session);
  let conflict = false;
  try { await api.post("/api/dns/fast", { via: session.via }); }
  catch (e) {
    conflict = !!(e && e.status === 409);
    if (conflict) session.owedMeasure = true;
    if (!conflict) session.error = t("Could not start the resolver measurement: {0}", dnsCheckError(e));
  }
  session.starting = false;
  if (!dnsFastActive(session)) return;
  if (!session.error || conflict) {
    session.state = Object.assign({}, session.state, { running: true });
    dnsFastDraw(session);
    dnsFastSchedule(session);
  } else dnsFastDraw(session);
}

function dnsFastSyncHead(session) {
  const st = session.state || {};
  const vias = dnsFastList(st.vias);
  const signature = JSON.stringify(vias.map(via => [via && via.id, via && via.label, via && via.iface]));
  if (signature !== session.optionSignature) {
    session.optionSignature = signature;
    session.viaSelect.textContent = "";
    vias.forEach(via => {
      if (!via) return;
      const suffix = via.iface ? " (" + via.iface + ")" : "";
      const name = via.id === "direct" ? t("Provider") : (via.label || via.id || "");
      session.viaSelect.appendChild(el("option", { value: via.id || "" }, name + (via.iface && name.includes(via.iface) ? "" : suffix)));
    });
  }
  session.viaSelect.value = session.via;
  const busy = session.starting || session.loading || !!st.running;
  session.viaSelect.disabled = busy || !vias.length;
  session.measure.disabled = busy || !vias.length;
  session.progress.hidden = !busy;
  const progress = st.progress || {};
  const percent = progress.total > 0 ? Math.max(2, Math.min(100, 100 * (progress.done || 0) / progress.total)) : 100;
  session.progressFill.setAttribute("style", "width:" + percent + "%");
  session.progressFill.classList.toggle("indeterminate", !(progress.total > 0));
  const label = dnsFastViaLabel(session);
  if (busy) {
    session.summary.textContent = t("Measuring through {0}…", label);
  } else {
    const report = st.report || {};
    const finished = Date.parse(report.finished_at || "");
    const ago = finished ? fmtWhen(finished) : t("time not reported");
    session.summary.textContent = st.report
      ? t("Measured through {0}, {1}.", label, ago)
      : t("No measurement through {0} yet.", label);
  }
  session.providerNote.textContent = session.via === "direct"
    ? t("Your provider sees which resolvers are tried, not what is asked.") : "";
  session.providerNote.hidden = session.via !== "direct";
}

const DNS_FAST_TOP = 5; // the panel-wide top-N before "Show all N"

function dnsFastDraw(session) {
  if (!dnsFastActive(session)) return;
  dnsFastSyncHead(session);
  let focusKey = "";
  if (typeof document !== "undefined" && document.activeElement && typeof session.body.contains === "function"
    && session.body.contains(document.activeElement)) {
    focusKey = document.activeElement.getAttribute("data-fast-focus") || "";
  }
  session.body.textContent = "";
  if (session.error) session.body.appendChild(el("div", { class: "hint qp-warn", role: "alert" }, session.error));
  if (!session.state) {
    if (!session.error) session.body.appendChild(el("div", { class: "hint", role: "status" }, t("Reading encrypted resolvers…")));
    return;
  }
  const steps = dnsFastSteps(session);
  if (steps) session.body.appendChild(steps);
  const report = session.state.report;
  if (report && report.certs_unreliable) {
    session.body.appendChild(el("div", { class: "dns-fast-clock", role: "alert" },
      el("div", { class: "dns-fast-group-title" }, t("Every certificate failed")),
      el("div", { class: "hint full" }, t("This points at this router's clock or missing CA certificates, not at the resolvers. Fix the time, then Measure again."))));
    return;
  }
  const rows = dnsFastRows(session);
  session.body.appendChild(dnsFastFilters(session, rows));
  const unmeasuredHost = !dnsFastList(session.state.vias).length;
  if (unmeasuredHost) session.body.appendChild(el("div", { class: "hint dns-fast-host-note" }, t("This host cannot measure")));
  const filtered = rows.filter(row => session.filter === "all" || (row.entry.filter || "") === session.filter);
  if (!filtered.length) {
    session.body.appendChild(el("div", { class: "hint dns-fast-empty" }, t("No resolvers match this filter.")));
    return;
  }
  const list = el("div", { class: "dns-fast-list" + (unmeasuredHost ? " unmeasured" : "") });
  const maxMs = Math.max(0, ...filtered.map(row => row.result && row.result.alive ? Number(row.result.ms) || 0 : 0));
  // The fastest is the quickest live answer whatever the order shown (wave 6: the list can be sorted
  // by name too), so it is found by delay, not by being first.
  let fastestRow = null;
  filtered.forEach(row => {
    if (row.result && row.result.alive
      && (!fastestRow || (Number(row.result.ms) || 0) < (Number(fastestRow.result.ms) || 0))) fastestRow = row;
  });
  const alive = [], bad = [], silent = [], unmeasured = [];
  filtered.forEach(row => {
    row.fastest = row === fastestRow;
    row.maxMs = maxMs;
    if (unmeasuredHost || !row.result) unmeasured.push(row);
    else if (row.result.alive) alive.push(row);
    else if (dnsFastBadCert(row.result)) bad.push(row);
    else silent.push(row);
  });
  // Sort: by delay (the measured order, quickest first) or by name (wave 6).
  const byName = (a, b) => String(a.entry.name || a.entry.id || "").localeCompare(String(b.entry.name || b.entry.id || ""));
  const byMs = (a, b) => (Number(a.result && a.result.ms) || 0) - (Number(b.result && b.result.ms) || 0);
  if (session.sort === "name") [alive, unmeasured, bad, silent].forEach(g => g.sort(byName));
  else alive.sort(byMs);
  const shown = alive.concat(unmeasured);
  const limit = session.filter === "all" && !session.showAll && shown.length > DNS_FAST_TOP;
  shown.filter((row, i) => !limit || i < DNS_FAST_TOP || dnsFastInUse(row.entry))
    .forEach(row => list.appendChild(dnsFastRow(session, row)));
  if (limit) {
    list.appendChild(el("button", {
      class: "btn btn-sm dns-fast-more", type: "button", "data-fast-focus": "more",
      onclick: () => { session.showAll = true; dnsFastDraw(session); },
    }, t("Show all {0}", shown.length)));
  }
  if (bad.length || silent.length) list.appendChild(el("div", { class: "dns-fast-separator" }));
  if (bad.length) {
    const group = el("section", { class: "dns-fast-bad-group" },
      el("div", { class: "dns-fast-group-title" }, t("Certificate did not check out")),
      el("div", { class: "hint" }, t("Something answered at this address without the certificate it should hold. Do not use it.")));
    bad.forEach(row => group.appendChild(dnsFastRow(session, row)));
    list.appendChild(group);
  }
  if (silent.length) {
    const group = el("details", { class: "dns-fast-silent-group", open: session.noAnswerOpen ? "open" : null },
      el("summary", {},
        el("span", { class: "dns-fast-group-title" }, t("No answer on this path")),
        el("span", { class: "badge" }, String(silent.length))),
      el("div", { class: "hint" }, t("This path may block these resolvers. Try another way out in Measure through.")));
    silent.forEach(row => group.appendChild(dnsFastRow(session, row)));
    group.addEventListener("toggle", () => { session.noAnswerOpen = group.open; });
    list.appendChild(group);
  }
  session.body.appendChild(list);
  if (focusKey && typeof session.body.querySelectorAll === "function") {
    const target = [...session.body.querySelectorAll("[data-fast-focus]")]
      .find(node => node.getAttribute("data-fast-focus") === focusKey);
    if (target) target.focus({ preventScroll: true });
  }
}

function dnsFastRows(session) {
  const catalog = dnsFastList(session.state.catalog).filter(Boolean);
  const byID = new Map(catalog.map(entry => [entry.id, entry]));
  const report = session.state.report;
  if (!report) return catalog.map(entry => ({ entry, result: null }));
  const used = new Set();
  const rows = dnsFastList(report.results).filter(Boolean).map(result => {
    used.add(result.id);
    const entry = byID.get(result.id) || { id: result.id || "", name: result.id || "", filter: "", ip: "", host: "" };
    return { entry, result };
  });
  catalog.forEach(entry => { if (!used.has(entry.id)) rows.push({ entry, result: null }); });
  return rows;
}

function dnsFastFilters(session, rows) {
  const bar = el("div", { class: "dns-fast-filters", role: "group", "aria-label": t("Filter resolvers") });
  const choices = [["all", L("All")], ["none", DNS_FAST_FILTER_TEXT.none], ["ads", DNS_FAST_FILTER_TEXT.ads],
    ["malware", DNS_FAST_FILTER_TEXT.malware], ["family", DNS_FAST_FILTER_TEXT.family]];
  choices.forEach(([id, label]) => {
    const count = id === "all" ? rows.length : rows.filter(row => (row.entry.filter || "") === id).length;
    const button = el("button", {
      class: "btn btn-sm dns-fast-filter" + (session.filter === id ? " on" : ""), type: "button",
      "aria-pressed": session.filter === id ? "true" : "false", "data-fast-focus": "filter-" + id,
      onclick: () => { session.filter = id; dnsFastDraw(session); },
    }, el("span", {}, t(label)), el("span", { class: "dns-fast-count" }, String(count)));
    bar.appendChild(button);
  });
  // Sort order, remembered for the page's life in the session object like the filter.
  const sorts = el("div", { class: "dns-fast-sort", role: "group", "aria-label": t("Sort resolvers") },
    el("span", { class: "hint" }, t("Sort:")));
  [["ms", t("By delay")], ["name", t("By name")]].forEach(([id, label]) => {
    const cur = (session.sort || "ms") === id;
    sorts.appendChild(el("button", {
      class: "btn btn-sm dns-fast-filter" + (cur ? " on" : ""), type: "button",
      "aria-pressed": cur ? "true" : "false", "data-fast-focus": "sort-" + id,
      onclick: () => { session.sort = id; try { localStorage.setItem("wh.dns.fastSort", id); } catch (_) {} dnsFastDraw(session); },
    }, label));
  });
  bar.appendChild(sorts);
  return bar;
}

function dnsFastToggle(session, id) {
  if (session.expanded.has(id)) session.expanded.delete(id);
  else session.expanded.add(id);
  dnsFastDraw(session);
}

function dnsFastRow(session, row) {
  const entry = row.entry || {}, result = row.result;
  const unmeasuredHost = !dnsFastList(session.state.vias).length;
  const bad = dnsFastBadCert(result);
  const status = result && result.alive ? "ok" : bad ? "err" : "muted";
  const statusText = result && result.alive ? t("Alive") : bad ? t("Bad certificate") : t("No answer");
  const expanded = session.expanded.has(entry.id);
  const detailID = "dns-fast-detail-" + session.id + "-" + String(entry.id || "row").replace(/[^A-Za-z0-9_-]/g, "_");
  const toggle = () => dnsFastToggle(session, entry.id);
  const country = entry.country || "";
  const filterText = dnsCheckText(DNS_FAST_FILTER_TEXT, entry.filter || "unknown");
  const main = el("div", { class: "dns-fast-main" },
    el("div", { class: "dns-fast-name-line" },
      el("button", {
        class: "dns-fast-name", type: "button", "aria-expanded": expanded ? "true" : "false", "aria-controls": detailID,
        "data-fast-focus": "name-" + entry.id, onclick: toggle,
      }, entry.name || entry.id || ""),
      row.fastest ? el("span", { class: "badge badge-ok" }, t("Fastest")) : null,
      dnsFastInUse(entry) ? statusPill("ok", t("In use")) : null),
    el("div", { class: "dns-fast-sub" },
      country ? el("span", {}, country) : null,
      el("span", {}, filterText)));
  const chevron = el("button", {
    class: "dns-fast-chevron", type: "button", "aria-expanded": expanded ? "true" : "false", "aria-controls": detailID,
    "aria-label": expanded ? t("Hide details for {0}", entry.name || entry.id || "") : t("Show details for {0}", entry.name || entry.id || ""),
    "data-fast-focus": "chevron-" + entry.id, onclick: toggle,
  }, expanded ? "▴" : "▾");
  const children = [
    el("span", { class: "dns-fast-dot " + status, role: "img", "aria-label": statusText, title: statusText }),
    el("div", { class: "dns-fast-name-cell" }, main, chevron),
  ];
  if (!unmeasuredHost) {
    const ms = result && result.alive ? Number(result.ms) || 0 : 0;
    const ping = el("div", { class: "dns-fast-ping" },
      el("span", { class: "dns-fast-ms" }, ms ? String(ms) : "—"), ms ? el("span", { class: "dns-fast-ms-unit" }, t("ms")) : null,
      ms ? el("span", { class: "dns-fast-ping-track", "aria-hidden": "true" },
        el("span", { class: "dns-fast-ping-bar", style: "width:" + Math.max(2, Math.min(100, 100 * ms / Math.max(1, row.maxMs))) + "%" })) : null);
    children.push(ping, dnsFastTransports(entry, result, false));
    const best = result && (dnsFastList(result.transports).find(transport => transport && transport.proto === result.best && transport.status === "ok")
      || dnsFastList(result.transports).find(transport => transport && transport.status === "ok"));
    const trustTitle = best ? t("Issuer: {0}; {1} days left", best.issuer || t("not reported"), best.cert_days == null ? t("not reported") : best.cert_days) : "";
    children.push(el("div", { class: "dns-fast-trust" },
      result && result.alive ? el("span", { class: "dns-fast-cert", title: trustTitle }, t("Certificate OK")) : null,
      result && result.validates === true ? el("span", { class: "dns-fast-dnssec" }, t("DNSSEC")) : null));
    const inUse = dnsFastInUse(entry);
    children.push(el("div", { class: "dns-fast-action" }, result && result.alive ? el("button", {
      class: "btn btn-sm " + (row.fastest && !inUse ? "btn-primary" : "") + " dns-fast-use", type: "button",
      "aria-label": t("Use {0}", entry.name || entry.id || ""), "data-fast-focus": "use-" + entry.id,
      onclick: () => dnsFastUse(session, entry, result),
    }, inUse ? t("Change") : t("Use")) : null));
  }
  const wrap = el("div", {
    class: "dns-fast-row " + status + (expanded ? " expanded" : "") + (unmeasuredHost ? " unmeasured" : ""),
    "data-fast-id": entry.id || "",
    // The whole row opens its details: the name and a small arrow are a narrow target, above all on a phone.
    onclick: event => { if (!event.target.closest("button, a, input, select, .dns-fast-details")) toggle(); },
  }, ...children);
  wrap.appendChild(dnsFastDetails(session, entry, result, detailID, expanded));
  return wrap;
}

function dnsFastTransports(entry, result, details) {
  const transports = dnsFastList(result && result.transports);
  const wrap = el("div", { class: details ? "dns-fast-transports dns-fast-detail-transports" : "dns-fast-transports" });
  [["dot", "DoT"], ["doh", "DoH"]].forEach(([proto, label]) => {
    const measured = transports.find(transport => transport && transport.proto === proto);
    const supported = measured || (proto === "dot" ? entry.dot : !!entry.doh_path);
    if (!supported) return;
    const ok = measured && measured.status === "ok";
    const failed = !!result && (!measured || !ok);
    const best = ok && result.best === proto;
    const value = ok && measured.ms ? label + " " + measured.ms : label + (result ? " —" : "");
    const title = measured ? dnsCheckText(DNS_FAST_STATUS_TEXT, measured.status || "unknown") : t("Not measured");
    wrap.appendChild(el("span", {
      class: "dns-fast-transport" + (best ? " best" : "") + (failed ? " failed" : ""),
      title: title + (best ? " · " + t("Best transport") : ""),
    }, value, best ? el("span", { "aria-hidden": "true" }, " ✓") : null));
  });
  return wrap;
}

function dnsFastDetails(session, entry, result, detailID, expanded) {
  const transports = dnsFastList(result && result.transports);
  const best = transports.find(transport => transport && transport.proto === (result && result.best)) || transports[0] || {};
  const details = el("div", { class: "dns-fast-details", id: detailID, hidden: expanded ? null : "hidden" },
    el("div", { class: "dns-fast-detail-grid" },
      el("span", { class: "dns-fast-detail-label" }, t("Address")),
      el("span", { class: "dns-fast-address" }, entry.ip || "—"),
      el("span", { class: "dns-fast-detail-label" }, t("Certificate name")),
      el("span", {}, best.cert_name || entry.host || "—"),
      el("span", { class: "dns-fast-detail-label" }, t("Issuer")),
      el("span", {}, best.issuer || "—"),
      el("span", { class: "dns-fast-detail-label" }, t("Days left")),
      el("span", {}, best.cert_days == null ? "—" : String(best.cert_days)),
      el("span", { class: "dns-fast-detail-label" }, t("DNSSEC")),
      el("span", {}, result && result.validates === true ? t("Validates") : result && result.validates === false ? t("Does not validate") : "—")),
    dnsFastTransports(entry, result, true));
  const lines = el("div", { class: "dns-fast-transport-details" });
  transports.forEach(transport => {
    if (!transport) return;
    const label = transport.proto === "dot" ? "DoT" : transport.proto === "doh" ? "DoH" : String(transport.proto || "unknown");
    const status = dnsCheckText(DNS_FAST_STATUS_TEXT, transport.status || "unknown");
    lines.appendChild(el("div", { class: "dns-fast-transport-detail" },
      el("span", { class: "dns-fast-detail-proto" }, label),
      el("span", {}, status),
      el("span", {}, t("Lookup: {0}", transport.ms ? t("{0} ms", transport.ms) : "—")),
      el("span", {}, t("Connection: {0}", transport.connect_ms ? t("{0} ms", transport.connect_ms) : "—"))));
  });
  if (!transports.length) lines.appendChild(el("div", { class: "hint" }, t("Not measured")));
  details.appendChild(lines);
  return details;
}

function dnsFastDefaultServer() {
  const servers = dnsFastList(dnsState && dnsState.servers);
  if (dnsState && dnsState.final) return servers.find(server => server && server.tag === dnsState.final) || null;
  return servers[0] || null;
}
function dnsFastInUse(entry) {
  const current = dnsFastDefaultServer();
  return !!(current && entry.ip && current.server === entry.ip && /^(https|tls|quic|h3)$/.test(current.type || ""));
}

function dnsFastSteps(session) {
  const current = dnsFastDefaultServer();
  if (!current || !String(current.tag || "").startsWith("fast_")) return null;
  const nat = session.nat || {}, serve = nat.serve_clients || {}, chain = nat.chain;
  const id = String(current.tag).slice(5).replace(/_/g, "-");
  const entry = dnsFastList(session.state.catalog).find(item => item && (item.id === id || item.ip === current.server));
  const strip = el("div", { class: "dns-fast-steps", "aria-label": t("What is left to do") });
  strip.appendChild(el("div", { class: "dns-fast-step done" },
    el("span", { class: "dns-fast-step-number" }, "1"),
    el("div", {}, el("span", { class: "dns-fast-step-title" }, t("Resolver chosen")),
      el("span", { class: "hint" }, (entry && entry.name) || current.server || current.tag)),
    el("span", { class: "pill ok" }, t("Done"))));
  const applied = !profileDirty && (!serve.configured || serve.listening);
  strip.appendChild(el("div", { class: "dns-fast-step" + (applied ? " done" : "") },
    el("span", { class: "dns-fast-step-number" }, "2"),
    el("div", {}, el("span", { class: "dns-fast-step-title" }, t("Applied"))),
    applied ? el("span", { class: "pill ok" }, t("Done"))
      : profileDirty ? el("button", { class: "btn btn-sm", type: "button", onclick: () => openReviewChanges() }, t("Review & Apply"))
        : el("span", { class: "pill warn" }, t("Not listening"))));
  if (serve.configured && chain && chain.editable && (!nat.answering || nat.answering.plane !== "core")) {
    const first = dnsFastList(chain.rows)[0] || {};
    const devicesUse = first.address === "127.0.0.1" && Number(first.port) === Number(serve.port);
    const note = el("span", { class: "hint dns-fast-step-note" });
    strip.appendChild(el("div", { class: "dns-fast-step" + (devicesUse ? " done" : "") },
      el("span", { class: "dns-fast-step-number" }, "3"),
      el("div", {}, el("span", { class: "dns-fast-step-title" }, t("Devices use it")), note),
      devicesUse ? el("span", { class: "pill ok" }, t("Done")) : el("button", {
        class: "btn btn-sm", type: "button", onclick: event => dnsFastOpenChain(session, note, event.currentTarget),
      }, t("Add to resolver chain"))));
  } else if (serve.configured && dnsOwnUpstream(nat) === 0) {
    strip.appendChild(el("div", { class: "dns-fast-step done" },
      el("span", { class: "dns-fast-step-number" }, "3"),
      el("div", {}, el("span", { class: "dns-fast-step-title" }, t("Devices use it"))),
      el("span", { class: "pill ok" }, t("Done"))));
  } else if (!serve.configured || !nat.answering || nat.answering.plane !== "core") {
    strip.appendChild(el("div", { class: "dns-fast-step" },
      el("span", { class: "dns-fast-step-number" }, "3"),
      el("div", {}, el("span", { class: "dns-fast-step-title" }, t("Devices use it")),
        !serve.configured ? el("span", { class: "hint" }, t("Turn on answering this home's devices to use this resolver."))
          : dnsForwardNote(nat) || el("span", { class: "hint" }, t("This router's DNS program cannot be pointed here from the panel yet."))),
      el("span", { class: "pill warn" }, t("Not yet"))));
  }
  return strip;
}

function dnsFastOpenChain(session, note, button) {
  button.disabled = true;
  try {
    const nat = session.nat || {}, base = nat.chain || {}, serve = nat.serve_clients || {};
    const proposed = { address: "127.0.0.1", port: serve.port || 0, via: "", iface: "" };
    const chain = Object.assign({ editable: false, managed: false, vias: [], reason: "" }, base, {
      rows: [proposed].concat(dnsFastList(base.rows)
        .filter(row => !(row && row.address === proposed.address && Number(row.port) === Number(proposed.port)))
        .map(row => Object.assign({}, row))),
      vias: dnsFastList(base.vias).map(via => Object.assign({}, via, { ifaces: dnsFastList(via && via.ifaces) })),
    });
    const editor = el("div", {});
    dnsChainEditor(editor, chain, serve);
    const back = modal({
      title: t("Review the resolver chain"), body: editor,
      footer: el("button", { class: "btn", onclick: () => back.close() }, t("Close")),
    });
  } catch (e) {
    note.textContent = t("Could not open the resolver chain: {0}", dnsCheckError(e));
  } finally { button.disabled = false; }
}

function dnsFastUse(session, entry, result) {
  const measured = dnsFastList(result.transports).filter(transport => transport && transport.status === "ok");
  if (!measured.length && result.best) measured.push({ proto: result.best, status: "ok", ms: result.ms });
  if (!measured.length) return;
  const transport = el("select", { id: "dns-fast-use-transport" },
    ...measured.map(item => el("option", { value: item.proto },
      (item.proto === "dot" ? "DoT" : "DoH") + (item.ms ? " · " + t("{0} ms", item.ms) : ""))));
  transport.value = measured.some(item => item.proto === result.best) ? result.best : measured[0].proto;
  const measured0 = session.state && session.state.report;
  // Opened for the resolver already in use, it keeps that one's way out; the way it was measured
  // through is only a guess for a new one.
  const now = dnsFastList(dnsState && dnsState.servers).find(x => x && x.tag === "fast_" + String(entry.id || "resolver").replace(/[^A-Za-z0-9_]/g, "_"));
  const detour = routingOutboundSelect(now ? now.detour || "direct" : measured0 && measured0.demo ? primaryDetourGuess() : (session.via || "direct"), false);
  detour.id = "dns-fast-use-detour";
  const directWarn = el("div", { class: "hint qp-warn" }, t("The provider sees that you use this resolver, though not what you ask."));
  const syncDetour = () => { directWarn.hidden = detour.value !== "direct"; };
  detour.onchange = syncDetour;
  const serve = el("input", { type: "checkbox", id: "dns-fast-use-serve" });
  serve.checked = true;
  const error = el("div", { class: "hint qp-warn dns-fast-use-error", role: "alert" });
  const body = el("div", {},
    el("div", { class: "dns-fast-use-summary" }, entry.name || entry.id || "",
      // A unit, not a label: .badge capitalises, and the dialog read "59 МС" ("MS") beside "DoT · 59 мс".
      result.ms ? el("span", { class: "badge", style: "text-transform:none" }, t("{0} ms", result.ms)) : null),
    el("div", { class: "field" }, el("label", { for: transport.id }, t("Transport")), transport),
    el("div", { class: "field" }, el("label", { for: detour.id }, t("Lookups leave through")), detour, directWarn),
    el("label", { class: "check", for: serve.id }, serve,
      el("span", {}, t("Answer this home's devices through it"))),
    el("div", { class: "hint" }, t("The router answers local DNS requests and forwards them here. Apply the change before devices use it.")),
    error);
  const save = el("button", { class: "btn btn-primary", type: "button" }, t("Use resolver"));
  const back = modal({
    title: t("Use {0}", entry.name || entry.id || ""), body,
    footer: [el("button", { class: "btn", type: "button", onclick: () => back.close() }, t("Cancel")), save],
  });
  // saveDNS refreshes after a rejected write. Keep this form through that same-page refresh, but not real navigation.
  if (typeof window !== "undefined") window.addEventListener("hashchange", () => back.close(), { once: true });
  syncDetour();
  save.onclick = async () => {
    if (save.disabled) return;
    save.disabled = true;
    error.textContent = "";
    // Wait for earlier edits before changing the shared plane; saveDNS remains the only writer below.
    await dnsSaveChain.catch(() => {});
    if (back.isConnected === false) return;
    const previous = dnsState;
    const next = Object.assign({}, dnsState, { servers: dnsFastList(dnsState && dnsState.servers).slice() });
    const tag = "fast_" + String(entry.id || "resolver").replace(/[^A-Za-z0-9_]/g, "_");
    const proto = transport.value === "dot" ? "tls" : "https";
    const server = {
      tag, type: proto, server: entry.ip, sni: entry.host, detour: detour.value || "direct", enabled: true,
    };
    if (proto === "https") server.path = entry.doh_path || "/dns-query";
    const rules = dnsFastList(next.rules);
    next.servers = next.servers.filter(item => !item || !String(item.tag || "").startsWith("fast_") || item.tag === tag
      || rules.some(rule => rule && rule.server === item.tag));
    const at = next.servers.findIndex(item => item && item.tag === tag);
    if (at >= 0) next.servers[at] = server; else next.servers.push(server);
    next.enabled = true;
    next.final = tag;
    next.serve_clients = serve.checked;
    if ((session.nat || {}).router_forward) next.forward_router = serve.checked;
    dnsState = next;
    const oldToasts = typeof document !== "undefined" && typeof document.querySelectorAll === "function"
      ? new Set([...document.querySelectorAll("#toasts .toast.err")]) : new Set();
    back.classList.add("auth-gate");
    // Named by the resolver: the notice adds "Saved. Takes effect after…" itself, and read
    // "Resolver saved. Saved. Takes effect…".
    const ok = await saveDNS(entry.name || tag, true);
    back.classList.remove("auth-gate");
    if (!ok) {
      if (dnsState === next) dnsState = previous;
      let message = t("Could not save the resolver.");
      if (typeof document !== "undefined" && typeof document.querySelectorAll === "function") {
        const fresh = [...document.querySelectorAll("#toasts .toast.err")].find(node => !oldToasts.has(node));
        if (fresh) message = fresh.textContent || message;
      }
      error.textContent = message;
      save.disabled = false;
      return;
    }
    back.close();
    if (typeof setTimeout === "function") setTimeout(() => {
      const card = document.getElementById("dns-fast");
      if (card) card.scrollIntoView({ block: "start" });
    }, 150);
    // Whoever chose a resolver came to start using it: its review is the next step, not a button to find.
    if (typeof openReviewChanges === "function") openReviewChanges();
  };
}

// ── Query path ────────────────────────────────────────────────────────────────────────────────
// One picture of where a lookup actually goes: a device on the LAN, the router's :53, the split that
// picks a resolver, the transport that carries it, the exit it leaves through.
//
// The page had all of this before, spread over four cards, and none of it in order. You could read
// the resolver list, the rule list and the leak widget and still not be able to answer "if my laptop
// asks for netflix.com right now, who sees the question?" — which is the only question DNS settings
// are ever changed to affect.
//
// The path has two halves and they are known in different ways, so they are drawn differently:
//
//   CONFIGURED (the fork, the transport, the detour, the exit) is read from the profile. It is always
//   known, because it is what WayHop will emit.
//   RUNTIME (who holds :53, whether LAN clients are forced through it, whether DoT is blocked) has to
//   be measured on the device. Off a router, or when the firewall could not be read, it is UNKNOWN —
//   and an unknown runtime must never be drawn as a clean path, which is the whole point of
//   RulesUnknown existing in the detector.
//
// tun is GET /api/dns's reading of the core this plane is generated into: only with TUN does it keep
// FakeIP servers.
function dnsQueryPath(nat, tun, lists) {
  dnsLastTun = !!tun;
  const eff = (nat && nat.effective) || null;
  const measured = !!(nat && nat.available && eff);
  const wrap = el("div", { class: "card qp", id: "dns-query-path" });
  wrap.appendChild(el("div", { class: "card-head" },
    el("div", { class: "card-title" }, t("Query path")),
    el("div", { class: "acts" },
      el("button", { class: "btn btn-sm", onclick: () => openDNSRule(null) }, t("+ Add rule")))));

  // Stage 1-2: the client and the router's :53.
  const head = el("div", { class: "qp-head" });
  head.appendChild(el("div", { class: "qp-stage" },
    el("div", { class: "qp-stage-l" }, t("LAN client")),
    el("div", { class: "qp-stage-v" }, t("any device")),
    el("div", { class: "qp-stage-s" }, t("asks for a name"))));

  const port = el("div", { class: "qp-stage" },
    el("div", { class: "qp-stage-l" }, t("Port 53 on the router")));
  if (!measured) {
    port.classList.add("unknown");
    port.appendChild(el("div", { class: "qp-stage-v" }, t("not measured")));
    port.appendChild(el("div", { class: "qp-stage-s" },
      nat && nat.available === false
        ? t("This host has no router DNS stack to inspect.")
        : t("WayHop could not read the device, so who holds :53 is unknown.")));
  } else if (eff.rules_unknown) {
    // The distinction AUD-43 exists for: an unreadable firewall is not a firewall with no rules.
    port.classList.add("unknown");
    const who = (eff.listeners || []).map(l => l.process).filter(Boolean);
    port.appendChild(el("div", { class: "qp-stage-v" }, who.length ? who[0] : t("unknown")));
    port.appendChild(el("div", { class: "qp-stage-s" },
      t("The firewall could not be read, so whether LAN DNS is forced here is unknown.")));
  } else {
    const who = (eff.listeners || []).map(l => l.process).filter(Boolean);
    port.appendChild(el("div", { class: "qp-stage-v" }, who.length ? who[0] : t("no listener seen")));
    // QA-107: on a LAN with IPv6 an IPv4-only redirect is not the whole door.
    if (eff.hijack53 && (eff.ipv6_gaps || []).includes("53")) {
      port.classList.add("warn");
      port.appendChild(el("div", { class: "qp-stage-s" }, t("LAN :53 is redirected here over IPv4 only; IPv6 is not")));
    } else if (eff.hijack53) {
      port.classList.add("ok");
      port.appendChild(el("div", { class: "qp-stage-s" }, eff.hijack53_to
        ? t("LAN :53 is redirected here ({0})", eff.hijack53_to)
        : t("LAN :53 is redirected here")));
    } else {
      port.classList.add("warn");
      port.appendChild(el("div", { class: "qp-stage-s" }, t("Clients may use their own resolver instead")));
    }
  }
  head.appendChild(port);
  wrap.appendChild(head);

  // Stage 3-6: one row per branch, in the order sing-box evaluates them.
  const rules = (dnsState.rules || []);
  const servers = (dnsState.servers || []);
  const byTag = new Map(servers.map(s => [s.tag, s]));
  const branches = el("div", { class: "qp-branches" });
  // One branch per rule, and 20 rules made this 917px of a 2260px page. Rules are ORDERED and
  // reorderable in place, so this folds rather than filters: every row keeps its position and its
  // move buttons, and a folded row is one click away rather than renumbered or hidden from the
  // ordering. The first few are the ones that decide most queries, being evaluated first.
  const QP_VISIBLE = 4;
  const qpMore = rules.length > QP_VISIBLE
    ? el("details", { class: "qp-more" },
        el("summary", { class: "hint" }, t("Show all {0}", rules.length)))
    : null;
  branches.appendChild(el("div", { class: "qp-brhead" },
    el("span", {}, "#"),
    el("span", {}, t("When the name matches")),
    el("span", {}, t("Resolver")),
    el("span", {}, t("Transport")),
    el("span", {}, t("Leaves through")),
    el("span", {}, "")));

  // Rows edit in place. The page used to carry a second card listing the same rules with the same
  // targets, so every rule was stated twice and the two could be read in different orders. The path
  // is the truth, so the path is where a rule is reordered, edited and deleted.
  //
  // Real rule rows keep the .dns-rule / .m / order-control classes the reorder gate asserts on; the
  // final catch-all deliberately does NOT, because it is not a rule and must not be counted as a
  // position that can move.
  const branchRow = (n, match, tag, isFinal) => {
    const s = byTag.get(tag);
    const row = el("div", { class: "qp-br" + (isFinal ? " final" : " dns-rule") });
    row.appendChild(el("span", { class: "qp-br-n" }, n));
    row.appendChild(el("span", { class: "qp-br-m m" }, match));
    if (tag === "reject") {
      row.appendChild(el("span", { class: "qp-br-r" }, el("span", { class: "pill err" }, t("blocked"))));
      row.appendChild(el("span", { class: "qp-br-t" }, t("answered locally, never sent")));
      row.appendChild(el("span", { class: "qp-br-e" }, "—"));
    } else if (!s) {
      // A rule pointing at a resolver that no longer exists routes nowhere; saying so beats an
      // empty cell that reads as "direct".
      row.appendChild(el("span", { class: "qp-br-r" }, el("span", { class: "pill err" }, tag || "—")));
      row.appendChild(el("span", { class: "qp-br-t" }, t("no such resolver")));
      row.appendChild(el("span", { class: "qp-br-e" }, "—"));
    } else {
      const enc = DNS_ENC_TYPES.includes(s.type);
      row.appendChild(el("span", { class: "qp-br-r" }, s.tag,
        s.enabled === false ? el("span", { class: "pill muted" }, t("off")) : null));
      row.appendChild(el("span", { class: "qp-br-t" },
        el("span", { class: "badge proto" + (enc ? " enc" : "") }, t(DNS_TYPE_BADGE[s.type] || s.type)),
        // A VPN's pushed resolvers are asked inside its tunnel: the WAN sees only the tunnel.
        enc ? null : DNS_VPN_TYPES[s.type] ? el("span", {}, t("via tunnel"))
          : el("span", { class: "qp-plain", title: t("Unencrypted — whoever carries it can read it") }, t("plaintext"))));
      // The detour IS the exit: an empty one means the query leaves over the raw WAN. A VPN's pushed
      // resolvers have no detour; they are asked through that connection's tunnel.
      const exit = DNS_VPN_TYPES[s.type] ? s.endpoint : s.detour;
      row.appendChild(el("span", { class: "qp-br-e" }, exit
        ? (nameOf(exit) || exit)
        : el("span", { class: "qp-wan" }, t("WAN (no tunnel)"))));
    }
    return row;
  };

  // More than a few rules: a selection box per rule and a batch bar above them (wave 6; RULES T2-T4).
  const bulk = rules.length > DNS_BULK_MIN ? dnsRuleBulkBar(rules) : null;
  rules.forEach((r, i) => {
    const parts = (r.rule_sets || []).map(dnsListName)
      .concat(r.domain_suffix || [], r.domain || [], r.geosite || []);
    const match = parts.length ? parts.join(", ") : t("(no match)");
    const row = branchRow(String(i + 1), match, r.server, false);
    if (bulk) {
      const key = dnsRuleKey(r, i);
      row.setAttribute("data-dnsrule", key);
      row.querySelector(".qp-br-m").prepend(el("input", { type: "checkbox", class: "qp-sel", "data-dnssel": key,
        checked: dnsSelected.has(key) ? "" : null, "aria-label": t("Select DNS rule {0}", match),
        onchange: (ev) => { if (ev.target.checked) dnsSelected.add(key); else dnsSelected.delete(key); bulk.sync(); } }));
    }
    if (r.disabled) row.classList.add("off");
    // A rule that matches by routing lists needs one of them switched on: with every one off no set
    // is emitted for it and Apply leaves the rule out (it never widens to its other matchers). The
    // row said "blocked" or named a resolver all the same. It reads as a rule that is off, with the
    // mark beside the lists that make it so.
    if (dnsRuleListsOff(r)) {
      row.classList.add("off");
      row.querySelector(".qp-br-m").appendChild(el("span", { class: "pill muted" }, t("off")));
    }
    // Exactly the controls the removed card carried, on the row they belong to.
    row.appendChild(el("span", { class: "qp-br-a" },
      // Serialize through dnsSaveChain for the reason the rule editor states: a bare PUT here
      // races a concurrent save. Rule ORDER is meaning - sing-box takes the first match - and
      // two quick arrow clicks sent two writes stamped with the same rev, so the second was
      // refused as stale and rolled back to a snapshot the first had already superseded: the
      // panel showed one order while the router enforced another. Mutating INSIDE the chain
      // operates on the latest state, and adopting r.dns keeps this path identical to every
      // other DNS write.
      orderControls(i, rules.length, t("DNS rule {0}", match), (from, to) => {
        return dnsQueue(async () => {
          const prev = dnsState.rules.slice();
          dnsState.rules = moveInArray(dnsState.rules, from, to);
          try { const r = await dnsPut(); if (r && r.dns) dnsAdopt(r.dns); route(); }
          catch (e) { dnsState.rules = prev; dnsWriteFailed(e); }
        });
      }),
      el("button", { class: "btn btn-sm", "aria-label": t("Edit DNS rule {0}", match), onclick: () => openDNSRule(i) }, t("Edit")),
      // Identity first, then by unique id — a non-rerendering saveDNS reassigns dnsState and
      // orphans the rule instance this row captured.
      el("button", { class: "btn btn-danger btn-sm", "aria-label": t("Delete DNS rule {0}", match),
        // Deleted at once with "Undo" for ~10 s instead of a confirm (wave 6; RULES R5, O3).
        onclick: () => dnsDeleteRules([r], [match]) }, t("Delete"))));
    if (qpMore && i >= QP_VISIBLE) qpMore.appendChild(row); else branches.appendChild(row);
  });
  // The fold sits between the last visible rule and the catch-all, so the catch-all stays where it
  // belongs: visually last, because it is what runs when nothing above matched.
  if (qpMore) branches.appendChild(qpMore);
  // The lists that look their names up through their own exit: made by the daemon from the tick on the list,
  // so there is nothing to edit here. They come after every rule above, in the order of the lists.
  (lists || []).forEach((l, i) => {
    byTag.set("list:" + l.id, l.server ? Object.assign({}, byTag.get(l.server), { detour: l.exit }) : null);
    const row = l.problem ? el("div", {}, el("span", { class: "qp-br-n" }, "–"), el("span", { class: "qp-br-m" }, t("from list {0}", l.name), el("span", { class: "pill muted" }, t("off"))),
      el("span", { class: "hint", style: "grid-column:3/-1" }, (errHuman(l.problem) || { text: l.problem }).text))
      : branchRow(String(rules.length + i + 1), t("from list {0}", l.name), "list:" + l.id, false);
    row.className = "qp-br" + (l.problem ? " off" : "");
    if (!l.problem) row.appendChild(el("span", { class: "qp-br-a" }));
    branches.appendChild(row);
  });
  const finalRow = branchRow("★", t("everything else"), dnsAnswersAll(dnsState, tun), true);
  // The catch-all is not editable here: it is the "Default resolver" picker below, and giving it
  // move arrows would imply an order it does not have.
  finalRow.appendChild(el("span", { class: "qp-br-a" }));
  branches.appendChild(finalRow);
  if (!rules.length && !(lists || []).length) {
    branches.appendChild(el("div", { class: "hint qp-norules" },
      t("No rules yet — every query takes the row above. Add one to send chosen names to a different resolver, or to block them at DNS level.")));
  }
  // With another program on :53 these rows are not the path a client's lookup takes (dnsPlaneNotice).
  if (((nat || {}).answering || {}).plane === "native" && dnsOwnUpstream(nat) !== 0) {
    wrap.appendChild(el("div", { class: "hint qp-warn" },
      t("These rows are not the path of your devices' lookups. {0} answers devices, through the upstreams in the card below.", nat.answering.process)));
  }
  if (bulk) wrap.appendChild(bulk);
  wrap.appendChild(branches);

  // The escape hatch. A perfect chain above means nothing if a client can ignore all of it, and that
  // verdict is only as good as the firewall read that produced it.
  const foot = el("div", { class: "qp-foot" });
  if (!measured) {
    foot.appendChild(el("div", { class: "hint" },
      t("Whether a device can bypass all of this with its own DoH is a runtime question — run WayHop on the router to answer it.")));
  } else if (eff.rules_unknown) {
    foot.appendChild(el("div", { class: "hint qp-unknown" },
      t("⚠ The firewall could not be read, so nothing above about enforcement is confirmed.")));
  // Both, not either. This branch used to fire on the :853 signal alone under a field named for DoH,
  // and told the user nobody could route around the rows above while any browser with its own DoH
  // resolver walked straight past them. The warning below is the honest answer whenever either hatch
  // is open; the daemon's own note says which one and why.
  // IPv4 shut is not the LAN shut when the LAN has IPv6, and the DoH refusal names addresses: it
  // never meant "clients cannot route around this" (QA-107).
  } else if (eff.doh_bypass_blocked && eff.dot_bypass_blocked && (eff.ipv6_gaps || []).length) {
    foot.appendChild(el("div", { class: "hint qp-warn" },
      t("⚠ This LAN also has IPv6, but these routes are shut for IPv4 only: {0}. Over IPv6 they bypass every row above.",
        dnsIPv6Routes(eff.ipv6_gaps))));
  } else if (eff.doh_bypass_blocked && eff.dot_bypass_blocked) {
    foot.appendChild(el("div", { class: "hint qp-ok" },
      t("✓ DoT (:853) and the well-known DoH resolvers are refused, so most devices fall back to the router. DoH to any other resolver still gets through.")));
  } else {
    foot.appendChild(el("div", { class: "hint qp-warn" },
      t("⚠ A device with its own DoH or DoT resolver bypasses every row above. Nothing here blocks it.")));
  }
  wrap.appendChild(foot);
  return wrap;
}

// ---- DNS rules: selection, batch bar, delete with undo (wave 6) ----
// The rules are ordered and edited on the query path; past DNS_BULK_MIN of them a box per rule and a
// batch bar (Switch on, Switch off, Delete, Cancel) appear above them, as on Routing. A rule is keyed
// by its id, or by its position when it has none; a save re-renders and the keys are read again.
// Two rules are enough to select (C3B-D5: with the demo's few rules the bar never rendered).
const DNS_BULK_MIN = 1;
const dnsSelected = new Set();
function dnsRuleKey(r, i) { return r && r.id ? "id:" + r.id : "at:" + i; }
// dnsRulesByKeys finds the selected rules in the CURRENT dnsState (a save replaces the objects).
function dnsRulesByKeys(keys) {
  return (dnsState.rules || []).filter((r, i) => keys.has(dnsRuleKey(r, i)));
}
// dnsListName is a rule's routing list by the name the operator gave it. rule_sets holds list ids, and
// nameOf only knows connections and groups, so a rule used to read "rl-3f2a" for the list "Telegram".
function dnsListName(id) {
  const rl = ((state.profile && state.profile.routing_lists) || []).find(l => l.id === id);
  return (rl && (rl.name || rl.id)) || id;
}
function dnsRuleMatch(r) {
  const parts = (r.rule_sets || []).map(dnsListName).concat(r.domain_suffix || [], r.domain || [], r.geosite || []);
  return parts.length ? parts.join(", ") : t("(no match)");
}

function dnsRuleBulkBar(rules) {
  const keys = rules.map((r, i) => dnsRuleKey(r, i));
  for (const k of Array.from(dnsSelected)) if (!keys.includes(k)) dnsSelected.delete(k);
  const all = el("input", { type: "checkbox", "aria-label": t("Select all DNS rules") });
  const count = el("span", { class: "rl-bulk-n", role: "status" });
  const btn = (label, onclick, cls) => el("button", { class: "btn btn-sm" + (cls ? " " + cls : ""), type: "button", onclick }, label);
  const on = btn(t("Switch on"), () => dnsBulkEnable(true));
  const off = btn(t("Switch off"), () => dnsBulkEnable(false));
  const del = btn(t("Delete"), () => dnsBulkDelete(), "btn-danger");
  const cancel = btn(t("Cancel"), () => { dnsSelected.clear(); sync(); }, "btn-ghost");
  const rowOff = t("Clear the selection to change one rule");
  const bar = el("div", { class: "rl-bulk", hidden: "", role: "toolbar", "aria-label": t("Actions for the selected DNS rules") },
    count, on, off, del, cancel);
  const sync = () => {
    const n = dnsSelected.size;
    all.checked = n > 0 && n >= keys.length;
    all.indeterminate = n > 0 && n < keys.length;
    count.textContent = n ? tn("{0} rule selected|{0} rules selected", n) : "";
    const picked = rules.filter((r, i) => dnsSelected.has(dnsRuleKey(r, i)));
    on.disabled = !picked.some(r => r.disabled);
    off.disabled = !picked.some(r => !r.disabled);
    bar.hidden = n === 0;
    document.querySelectorAll("[data-dnssel]").forEach(cb => { cb.checked = dnsSelected.has(cb.getAttribute("data-dnssel")); });
    document.querySelectorAll("[data-dnsrule] .qp-br-a button").forEach(b => {
      // A move button at the end of the list stays disabled when the selection clears: re-enabling
      // every row button turned the first rule's "up" and the last one's "down" live.
      b.disabled = n > 0 || b.hasAttribute("data-ord-end");
      if (n > 0) b.title = rowOff; else if (b.title === rowOff) b.removeAttribute("title");
    });
  };
  all.onchange = () => { dnsSelected.clear(); if (all.checked) keys.forEach(k => dnsSelected.add(k)); sync(); };
  bar.sync = sync;
  // "Select all" leads the bar's header line, above the rules, so it is there before anything is ticked.
  const head = el("label", { class: "qp-selall hint" }, all, " ", t("Select all DNS rules"));
  const box = el("div", { class: "qp-bulk" }, head, bar);
  box.sync = sync;
  dnsBindEsc();
  setTimeout(sync, 0);
  return box;
}

// Esc clears the rule selection while its bar is up, unless a dialog or menu takes Esc first.
// Registered once, by the first bar (not at load: the chunk also runs under test harnesses).
let dnsEscBound = false;
function dnsBindEsc() {
  if (dnsEscBound) return;
  dnsEscBound = true;
  document.addEventListener("keydown", ev => {
    if (ev.key !== "Escape" || ev.defaultPrevented || !dnsSelected.size) return;
    if (document.querySelector(".modal-backdrop")) return;
    const bar = document.querySelector(".qp-bulk");
    if (!bar || !bar.sync) return;
    dnsSelected.clear();
    bar.sync();
  });
}

function dnsBulkEnable(want) {
  const keys = new Set(dnsSelected);
  let n = 0;
  dnsSelected.clear();
  saveDNSAfter(() => {
    n = 0;
    dnsRulesByKeys(keys).forEach(r => { if (!!r.disabled === want) { r.disabled = !want; n++; } });
    if (!n) return false;
  }, null, true).then(ok => {
    if (ok) toastSavedPendingApply(tn(want ? "{0} DNS rule switched on|{0} DNS rules switched on" : "{0} DNS rule switched off|{0} DNS rules switched off", n));
  });
}

// Not asked about: nothing is applied yet, and the message offers Undo.
function dnsBulkDelete() {
  const picked = dnsRulesByKeys(dnsSelected);
  if (!picked.length) return;
  const names = picked.map(dnsRuleMatch);
  dnsSelected.clear();
  dnsDeleteRules(picked, names);
}

// dnsDeleteRules removes rules (found again in the current state) and offers Undo: the same rules,
// back at the positions they had, in one save.
function dnsDeleteRules(rules, names) {
  let removed = [];
  saveDNSAfter(() => {
    removed = [];
    rules.forEach(r => {
      let idx = dnsState.rules.indexOf(r);
      if (idx < 0 && r.id) idx = dnsState.rules.findIndex(x => x && x.id === r.id);
      if (idx >= 0) removed.push({ idx, rule: JSON.parse(JSON.stringify(dnsState.rules[idx])) });
    });
    if (!removed.length) return false;
    const drop = new Set(removed.map(x => x.idx));
    dnsState.rules = dnsState.rules.filter((_, i) => !drop.has(i));
    removed.sort((a, b) => a.idx - b.idx);
  }, null, true).then(ok => {
    if (!ok) return;
    const what = removed.length === 1 ? t("Deleted DNS rule «{0}»", names[0] || dnsRuleMatch(removed[0].rule)) : tn("{0} DNS rule deleted|{0} DNS rules deleted", removed.length);
    const back = removed.slice();
    toast(what + ". " + t("Saved. Takes effect after «Review and apply»."), "ok", { label: t("Undo"), onclick: () => {
      saveDNSAfter(() => {
        // Ascending positions: each goes back where it stood, the earlier ones already in place.
        back.forEach(x => {
          if (x.rule.id && dnsState.rules.some(r => r && r.id === x.rule.id)) return; // made again meanwhile
          dnsState.rules.splice(Math.min(x.idx, dnsState.rules.length), 0, x.rule);
        });
      }, back.length === 1 ? t("Restored DNS rule «{0}»", dnsRuleMatch(back[0].rule)) : tn("{0} DNS rule restored|{0} DNS rules restored", back.length), true);
    } });
  });
}

// dnsAnswersAll names the resolver that answers what no rule matches, as the core will run it
// (model.DNSSettings.DefaultServer): the chosen default while the core keeps it, else the first server
// it keeps. A disabled server is never kept, and without TUN (fast or mixed mode) neither is a FakeIP
// one: the page showed an enabled FakeIP server at the top as the catch-all there.
// dnsLastTun is the TUN answer the query path was last drawn with: whether a FakeIP resolver can be
// the catch-all decides who takes over when the default one is deleted.
let dnsLastTun = true;

// dnsDeleteResolver asks before a resolver goes, naming everything that leans on it: the DNS rules
// that send names to it, and — the one the confirm used to leave out (UI review cycle 2, B-D6) —
// every lookup no rule claims, when it is the resolver that answers those. It says which resolver
// will answer them instead, or that none is left.
async function dnsDeleteResolver(s) {
  const usedBy = (dnsState.rules || []).filter(r => r && r.server === s.tag).map(dnsRuleMatch);
  const lines = [];
  if (dnsAnswersAll(dnsState, dnsLastTun) === s.tag) {
    const after = { ...dnsState, servers: (dnsState.servers || []).filter(x => x && x.tag !== s.tag), final: dnsState.final === s.tag ? "" : dnsState.final };
    const next = dnsAnswersAll(after, dnsLastTun);
    lines.push(next
      ? t("{0} is the default resolver: it answers every lookup no rule claims. After deleting it, {1} answers them.", s.tag, next)
      : t("{0} is the default resolver: it answers every lookup no rule claims. After deleting it, no resolver is left for them.", s.tag));
  }
  // A rule may not name a resolver that is gone (the server refuses the save, U-B8): the rules that
  // use it are moved, in the same save, to the resolver picked here, or to a block. With no other
  // resolver there is nothing to move them to, and the dialog says so instead of promising a delete.
  const others = (dnsState.servers || []).filter(x => x && x.tag && x.tag !== s.tag);
  // Resolvers that look their own server name up through this one: left naming it, the save was refused
  // in English. They move to another resolver that can do that, or the delete says why it cannot go.
  const boots = others.filter(x => x.domain_resolver === s.tag);
  const bootTo = boots.length ? (others.find(x => dnsBootable(x) && !boots.includes(x)) || {}).tag : "";
  if (boots.length && !bootTo) {
    await modalConfirm(t("Other resolvers look their server name up through it, and no other resolver can do that. Give them another bootstrap resolver first, or add a resolver given by an IP address."),
      { title: t("Delete DNS resolver {0}?", s.tag), acknowledgeOnly: true, okLabel: t("OK"), dependents: boots.map(x => x.tag) });
    return;
  }
  if (boots.length) lines.push(t("{1} becomes the bootstrap resolver of {0}.",boots.map(x => x.tag).join(", "), bootTo));
  let target = null;
  if (usedBy.length && !others.length) {
    await modalConfirm(t("DNS rules use it and there is no other resolver to send them to. Change or delete those rules first, or add another resolver."),
      { title: t("Delete DNS resolver {0}?", s.tag), acknowledgeOnly: true, okLabel: t("OK"), dependents: usedBy, dependentsTitle: t("DNS rules that use it:") });
    return;
  }
  if (usedBy.length) {
    target = el("select", { id: "dns-del-target" }, ...others.map(x => el("option", { value: x.tag }, x.tag)),
      el("option", { value: "reject" }, t("Block these names (reject)")));
    lines.push(t("The DNS rules that use it are moved to the resolver picked below."));
  }
  const extra = target ? el("div", { class: "field" }, el("label", { for: "dns-del-target" }, t("Move their rules to")), target) : null;
  if (!await modalConfirm(lines.join(" "), { danger: true, title: t("Delete DNS resolver {0}?", s.tag), okLabel: t("Delete resolver «{0}»", s.tag), extra, dependents: usedBy, dependentsTitle: t("DNS rules that use it:") })) return;
  const to = target ? target.value : null;
  saveDNSAfter(() => {
    let idx = dnsState.servers.indexOf(s); if (idx < 0) idx = dnsState.servers.findIndex(x => x && x.tag === s.tag); if (idx < 0) return false;
    dnsState.servers.splice(idx, 1); if (dnsState.final === s.tag) dnsState.final = "";
    if (to) (dnsState.rules || []).forEach(r => { if (r && r.server === s.tag) r.server = to; });
    if (bootTo) dnsState.servers.forEach(x => { if (x && x.domain_resolver === s.tag) x.domain_resolver = bootTo; });
  }, s.tag + " ✕", true);
}

// dnsFitAddress puts a resolver's address, pasted as its provider gives it, into the fields it is made
// of, and chooses the bootstrap a host name needs. An address it cannot read stays as typed, for the daemon to name.
const DNS_SCHEMES = { https: "https", doh: "https", h3: "h3", tls: "tls", dot: "tls", quic: "quic", doq: "quic", udp: "udp", dns: "udp", tcp: "tcp" };
function dnsFitAddress(f, servers) {
  const a = splitAddress(f.server.value), web = a && a.path.length > 1;
  const type = !a ? "" : a.scheme ? DNS_SCHEMES[a.scheme] : web && !["https", "h3"].includes(f.type.value) ? "https" : f.type.value;
  if (type) {
    f.type.value = type;
    f.server.value = a.host;
    if (a.scheme || a.port) f.port.value = a.port;
    if (a.scheme || web) f.path.value = web ? a.path : "";
  }
  f.path.value = f.path.value.replace(/\{\?dns\}\s*$/, ""); // the RFC 8484 template a provider documents
  const host = f.server.value.trim();
  if (host && !f.boot.value && DNS_ENC_TYPES.includes(f.type.value) && !/^[\d.]+$|:/.test(host)) {
    const can = servers.filter(dnsBootable), by = can.find(x => /^[\d.]+$|:/.test(x.server)) || can[0];
    if (by) f.boot.value = by.tag;
  }
}

// dnsBootable says whether the daemon takes x as another resolver's bootstrap: enabled, and a network
// resolver (not local, fakeip or a VPN's pushed resolvers).
function dnsBootable(x) { return !!x && x.enabled && DNS_NET_TYPES.includes(x.type); }

function dnsAnswersAll(d, tun) {
  const runs = s => s.enabled && (tun || s.type !== "fakeip");
  const named = (d.servers || []).find(s => s.tag === d.final);
  if (d.final && (!named || runs(named))) return d.final;
  return ((d.servers || []).find(runs) || {}).tag || "";
}

// dnsIPv6Routes names the routes IPv6 leaves open (EffectivePath.IPv6Gaps). The warning said "the DNS
// redirect and refusals" for any of them, DoT alone included. Port and protocol names read the same in
// every language, so they are not translated.
function dnsIPv6Routes(gaps) {
  const name = { "53": ":53", dot: "DoT (:853)", doh: "DoH" };
  return (gaps || []).map(g => name[g] || g).join(", ");
}

// dnsPathNote says what a resolver's detour MEANS: which exit its queries leave through, and — the
// question the page could not answer — whether they may fall back to the provider when that exit is
// gone. The row showed "via X" and stopped, which reads as a setting rather than as the behaviour it
// buys: a tunnel detour hides the query but takes DNS down with the tunnel, while a failover group
// ending in `direct` keeps resolving over the raw WAN (still encrypted, but the provider sees whom
// you asked). Those are opposite trade-offs and they looked identical.
function dnsPathNote(detour, tag) {
  detour = (detour || "").trim();
  if (tag && dnsWithoutTunnel.includes(tag)) {
    return { cls: "hint", text: t("while the tunnel is down it is asked without it, still encrypted") };
  }
  if (detour === "" || detour === "direct") {
    return { cls: "hint", text: t("leaves through the provider — never hidden") };
  }
  const g = (state.profile.groups || []).find(x => x.id === detour);
  if (!g) {
    return { cls: "hint dns-path-strict", text: t("tied to one tunnel — DNS stops if it goes down") };
  }
  const members = g.members || [];
  const last = members[members.length - 1];
  if (last === "direct") {
    return { cls: "hint", text: t("falls back to the provider when every tunnel is down") };
  }
  return { cls: "hint dns-path-strict", text: t("no provider fallback — DNS stops if every member is down") };
}

// dnsFilterBox makes a long DNS page navigable the way Routing and Settings already are.
//
// This page opens taller than two screens on a router with real resolvers and rules on it, and the
// thing an operator arrives looking for is one row: a resolver, a domain, a switch by name. Scrolling
// past everything else to reach it is the cost a filter removes. The rule the whole page obeys is the
// one the density gate states: make the overflow navigable, never hide it behind an inner scrollbar.
//
// Typing hides non-matching ROWS, and a card left with no matching row hides with them. A card that
// carries no filterable rows at all — the query path, the leak widget — is scenery for the whole page
// rather than an answer to a search, so it steps aside while a search is active and returns intact
// when the box is cleared.
function dnsFilterBox(view) {
  const inp = el("input", {
    type: "search", placeholder: t("Filter DNS — resolver, domain or setting"),
    "aria-label": t("Filter DNS — resolver, domain or setting"),
  });
  const apply = () => {
    const q = inp.value.trim().toLowerCase();
    view.querySelectorAll(".card").forEach(card => {
      const rows = [...card.querySelectorAll(".dns-row, .dns-rule, .dns-tog, .dns-fast-row")];
      if (!q) {
        card.hidden = false;
        rows.forEach(r => { r.hidden = false; });
        return;
      }
      let shown = 0;
      rows.forEach(r => {
        const hit = (r.textContent || "").toLowerCase().includes(q);
        r.hidden = !hit;
        if (hit) shown++;
      });
      card.hidden = shown === 0;
    });
    // A query that hid every card left a blank page under the box, which reads as broken.
    none.hidden = !q || [...view.querySelectorAll(".card")].some(c => !c.hidden);
  };
  const none = el("div", { class: "hint filter-none", role: "status", hidden: "" }, t("Nothing found"));
  inp.addEventListener("input", apply);
  return el("div", { class: "field dns-filter" }, inp, none);
}

// dnsToggleRow — a labelled accessible switch bound to a boolean key on dnsState. Optimistic: flips
// the switch, mutates state, PUTs; saveDNS's error path re-renders from the persisted state (reverting
// a rejected flip). fakeip forces independent_cache (sing-box requires the pairing; validateDNS 400s).
// gate: { key, reason } when this switch does nothing until another one is on. "Break hardcoded
// encrypted resolvers" is the case it exists for: keeneticPBROptionsFor only passes
// DNSRejectEncrypted through inside "if p.DNS.Intercept", so with interception off the switch stores
// true and installs no rule at all - while its own hint promises those clients "fall back to plain
// DNS and are intercepted", which cannot happen. Measured on the demo: flipping it alone toasted a
// plain confirmation and saved intercept_reject_encrypted:true against intercept:false.
//
// The dependency is NOT resolved by turning interception on for the operator. That redirects every
// client's DNS to this router, which is a decision with its own consequences and its own switch one
// row above; making it a side effect of a different click is how a router starts answering queries
// nobody asked it to answer.
// The field names GET /api/changeset gives each DNS switch (changeset.diffDNSPlane), so a row can show
// "awaiting apply" for exactly its own change.
const DNS_CHANGE_FIELD = { enabled: "DNS management", leak_proof: "Leak protection", serve_clients: "Answer clients", forward_router: "Router's DNS",
  fakeip: "FakeIP", intercept: "Intercept DNS", intercept_reject_encrypted: "Reject encrypted DNS" };
// A checkbox, not a switch: the click saves at once but the router changes only with the next Apply
// (UI review cycle 2, B-D2), and the row says "awaiting apply" until then.
let dnsCacheAddedByFakeIP = false; // true while the separate cache is on only because FakeIP turned it on here
// saveDNSAfter runs mutate on dnsState only once every earlier save has landed, then saves. A delete
// that spliced dnsState before queueing was undone by the earlier PUT's answer, which reassigns
// dnsState: the record came back and the panel still said it was deleted (BW-03). mutate returns
// false when there is nothing to change any more.
function saveDNSAfter(mutate, msg, rerender) {
  return dnsQueue(() => (mutate() === false ? false : saveDNSNow(msg, rerender)));
}

// dnsServeRows are the switch that answers the home's devices and, on a router whose dnsmasq WayHop can
// point here, the one that has it do so.
let dnsWithoutTunnel = []; // the tags the daemon asks past a tunnel that is down
function dnsServeRows(nat) {
  const own = !!(nat && nat.router_forward);
  dnsWithoutTunnel = (own && nat.router_forward.without_tunnel) || [];
  const serve = dnsToggleRow(t("Answer clients through these encrypted resolvers"), "serve_clients",
    own ? t("Home devices get answers through these resolvers after Apply.")
      : t("Home devices get answers through these resolvers after Apply. On a router with a chain, add WayHop's resolver to it, with the tunnel rows behind."));
  serve.id = "dns-serve-clients";
  if (!own) return [serve];
  const fwd = dnsToggleRow(t("Send the router's DNS here"), "forward_router",
    t("WayHop has the router's dnsmasq ask these resolvers, so nothing has to be typed in LuCI. With routing off or WayHop stopped, the router asks its own servers again."),
    { key: "serve_clients", reason: t("Turn on answering this home's devices to use this resolver.") });
  fwd.id = "dns-forward-router";
  const at = dnsForwardStand(nat);
  fwd.setAttribute("data-dns-fwd", at); // what dnsForwardLook compares with
  if (at !== "on" && at !== "off") {
    const again = () => { if (fwd.isConnected) { dnsForwardLook(); setTimeout(again, at === "error" ? 10000 : 2000); } };
    setTimeout(again, 2000);
  }
  return [serve, fwd];
}

// dnsForwardNote says how far the router's DNS is from being connected here, with the button that does it;
// null where WayHop cannot, or where it is done.
function dnsForwardNote(nat) {
  const rf = nat && nat.router_forward, serve = (nat && nat.serve_clients) || {};
  if (!rf || rf.on || !serve.configured || dnsOwnUpstream(nat) >= 0) return null;
  const at = dnsForwardStand(nat);
  if (at === "off" && !(dnsState && dnsState.forward_router)) {
    return el("button", { class: "btn btn-sm", type: "button", onclick: () => {
      if (applyInFlight) { toast(t("Apply in progress — finish it first"), "err"); return; }
      dnsState.forward_router = true;
      saveDNS(t("{0}: on", t("Send the router's DNS here")), true);
    } }, t("Let WayHop connect it"));
  }
  return el("span", { class: "hint full", role: "status" },
    at === "off" ? t("WayHop connects the router's DNS after Apply.")
      : at === "trying" ? t("Connecting…")
        : [t("Not connected yet, WayHop tries again by itself:"), " ", errNode(rf.error)]);
}

function dnsForwardStand(nat) {
  const rf = (nat && nat.router_forward) || {};
  return rf.on ? (rf.wanted ? "on" : "leaving") : !rf.wanted ? "off" : rf.error ? "error" : "trying";
}

// dnsForwardLook redraws the page once the router's DNS stands otherwise than the page says: the
// connection is made, and taken away, after an Apply, by the daemon. Not under an open window or a field being typed in.
async function dnsForwardLook() {
  const note = document.querySelector("[data-dns-fwd]");
  if (!note || note._whAsking || document.hidden) return;
  note._whAsking = true;
  const nat = await api.get("/api/dns/native").catch(() => null);
  note._whAsking = false;
  if (!nat || !note.isConnected || dnsForwardStand(nat) === note.getAttribute("data-dns-fwd")) return;
  if (document.querySelector(".modal") || (document.activeElement && document.activeElement.matches("input:not([type=checkbox]), textarea"))) return;
  route();
}

function dnsToggleRow(label, key, hint, gate) {
  const blocked = gate && !dnsState[gate.key] ? gate.reason : "";
  const pendKey = "dns:dns:" + (DNS_CHANGE_FIELD[key] || key);
  const sw = checkEl(!!dnsState[key], (s) => {
    if (applyInFlight) { toast(t("Apply in progress — finish it first"), "err"); return; } // don't mutate staged DNS mid-Apply (checked before flipSwitch, so no visual desync)
    // Only the ON direction is refused. Switching an already-stored no-op back OFF is cleanup and
    // must always be possible: a gate that locks a setting into the state it should not be in is a
    // worse trap than the silent no-op it was meant to prevent.
    if (blocked && !dnsState[key]) { toast(blocked, "err"); return; }
    const want = !dnsState[key];
    flipSwitch(s, want);
    dnsState[key] = want;
    // FakeIP brings the separate cache with it; switching FakeIP off puts the cache back to what it
    // was before, remembered here, so it works also before the first Apply when the change set has no
    // baseline to undo against (U-C8). dnsDropImpliedCache stays the fallback after a reload.
    // Answering devices takes dnsmasq asking here, which WayHop sets up where it can.
    if (key === "serve_clients" && want && document.getElementById("dns-forward-router")) dnsState.forward_router = true;
    if (key === "fakeip" && want) { if (!dnsState.independent_cache) dnsCacheAddedByFakeIP = true; dnsState.independent_cache = true; }
    if (key === "fakeip" && !want && dnsCacheAddedByFakeIP) { dnsState.independent_cache = false; dnsCacheAddedByFakeIP = false; }
    // Switching a gated row OFF closes the only door it had: it can no longer be turned back on while
    // its gate is shut, so it must READ unavailable from this click, not from the next render that
    // happens to come along.
    if (blocked) { setGateLook(s, !want, blocked); }
    // A switch other rows depend on must redraw the page: leaving a dependent row enabled after its
    // gate closed (or greyed after it opened) is the same stale-state lie in the other direction.
    // The one saved-not-applied notice every page uses, naming what changed: a bare "label ✓" did not
    // read as a save, and a DNS change only reaches the router with the next Apply.
    saveDNS(want ? t("{0}: on", label) : t("{0}: off", label), DNS_GATE_KEYS.has(key))
      .then(ok => { if (ok) paintPendingMarks(pendKey); if (ok && key === "fakeip" && !want) dnsDropImpliedCache(); });
  }, label);
  // Greyed only while it cannot be turned ON. Already on and inert stays clickable, and the hint
  // below says why it is doing nothing.
  setGateLook(sw, blocked && !dnsState[key], blocked);
  return el("div", { class: "dns-tog" },
    el("div", { class: "top" }, el("label", { onclick: () => sw.click() }, label, pendingMark(pendKey)), sw),
    hint ? el("div", { class: "hint" }, blocked ? blocked + " " + hint : hint) : null);
}

// dnsDropImpliedCache undoes the "Independent cache" change FakeIP brought with it, once FakeIP is
// off again: the page has no control for that cache, so a leftover row in Review & Apply was a pending
// change nobody could see here (review cycle 3, C3B-D1). Only the row the change set still lists is
// undone, against the baseline it was computed from; anything else is left alone.
async function dnsDropImpliedCache() {
  if (dnsState.fakeip || !dnsState.independent_cache) return;
  try {
    const cs = await api.get("/api/changeset");
    const row = cs && cs.baseline_available && (cs.changes || []).find(c => c.object_type === "dns" && c.field === "Independent cache" && !c.undo_blocked);
    if (!row) return;
    await api.post("/api/changeset/undo", { baseline_rev: cs.baseline_rev || "", scope: "field", object_type: "dns", id: "dns", field: "Independent cache" });
    await reread();
    refreshApplyState();
    route();
  } catch (_) { /* the row stays in the review with its own Undo */ }
}

// setGateLook marks a switch as unavailable-rather-than-off, in one place so the render and the
// click agree on what unavailable looks like.
function setGateLook(sw, unavailable, reason) {
  if (unavailable) { sw.setAttribute("aria-disabled", "true"); sw.title = reason; }
  else { sw.removeAttribute("aria-disabled"); sw.title = ""; }
}

// The keys another row is gated on. Flipping one changes whether a different switch can act at all.
const DNS_GATE_KEYS = new Set(["intercept", "serve_clients", "forward_router"]);




// openNativePlan previews the native write-back on OpenWrt: POSTs the adopted NativeDNS to
// /api/dns/native/plan and shows the exact uci the router WOULD get, plus the separate user-gated
// commit commands. Nothing is applied. KeeneticOS writes its chain from dnsNativeCard instead.
async function openNativePlan(nat) {
  try {
    const r = await api.post("/api/dns/native/plan", { native: nat.native });
    const body = el("div", {},
      el("div", { class: "hint", style: "margin-bottom:8px" }, t("What writing the current native DNS back to your router would change. Nothing is applied automatically — the apply step is manual/gated.")),
      el("div", { class: "name", style: "margin:6px 0 4px" }, r.platform === "openwrt" ? t("uci commands") : t("dnsmasq.d content")),
      el("pre", { class: "code", style: "max-height:38vh;overflow:auto;white-space:pre-wrap;margin:0" }, r.content || ""),
      el("div", { class: "name", style: "margin:12px 0 4px" }, t("Then, to apply (user-gated):")),
      el("pre", { class: "code", style: "max-height:20vh;overflow:auto;white-space:pre-wrap;margin:0" }, (r.apply || []).join("\n")));
    const back = modal({ title: t("Native DNS write-back plan"), body, footer: el("button", { class: "btn", onclick: () => back.close() }, t("Close")) });
  } catch (e) { toast(e.message, "err"); }
}

// The DNS server types that ask the resolvers a VPN connection pushes (sing-box 1.14+), each named
// after the protocol of the connection it needs. They have no address and no detour: the connection
// is both, so a row names it where the address goes and reads its tunnel as the path.
const DNS_VPN_TYPES = { openvpn: L("OpenVPN (pushed resolvers)"), openconnect: L("OpenConnect (pushed resolvers)") };

function dnsServerRow(s, i) {
  const net = DNS_NET_TYPES.includes(s.type);
  const enc = DNS_ENC_TYPES.includes(s.type);
  const vpn = !!DNS_VPN_TYPES[s.type];
  // An IPv6 server with a port in brackets: "2606:4700:4700::1111:8443" hid where the address ended.
  const addr = net ? ((s.server_port ? hostPort(s.server, s.server_port) : s.server) + (s.path || "")) : vpn ? (nameOf(s.endpoint) || s.endpoint || "—") : (s.type === "fakeip" ? (s.inet4_range || "198.18.0.0/15") : t("device resolver"));
  const leakWarn = (net && !enc) ? el("span", { class: "pill err", title: t("plaintext DNS — the ISP can read your queries") }, t("⚠ plaintext")) : null;
  const via = net ? t("via {0}", nameOf(s.detour) || (s.detour ? s.detour : t("direct"))) : null;
  const path = net ? dnsPathNote(s.detour, s.tag) : vpn ? dnsPathNote(s.endpoint) : null;
  return el("div", { class: "dns-row" },
    el("span", { class: "badge" }, t(DNS_TYPE_BADGE[s.type] || s.type)),
    el("div", { class: "main" },
      el("div", { class: "name" }, el("span", { class: "tag" }, s.tag), leakWarn),
      el("div", { class: "sub" }, el("span", { class: "addr" }, addr), via ? el("span", {}, "· " + via) : null),
      path ? el("div", { class: "dns-row-path " + path.cls }, path.text) : null),
    el("div", { class: "acts" },
      el("button", { class: "btn btn-sm", "aria-label": t("Edit resolver {0}", s.tag), onclick: () => openDNSServer(i) }, t("Edit")),
      // Identity first (robust to in-flight index shifts), then by unique tag: a non-rerendering
      // saveDNS (toggle/strategy/default-resolver) reassigns dnsState to fresh round-tripped
      // instances while the rendered rows still close over the OLD objects, so indexOf(s) alone
      // returns -1 and the confirmed delete silently no-ops until a re-render.
      el("button", { class: "btn btn-danger btn-sm", onclick: () => dnsDeleteResolver(s), "aria-label": t("Delete resolver {0}", s.tag) }, t("Delete"))));
}

// dnsOwnUpstream is the place of WayHop's own resolver (sing-box's, or the daemon's on a router without
// it) among the upstreams the router's DNS program asks; -1 when it asks others only.
function dnsOwnUpstream(nat) {
  const port = Number(((nat || {}).serve_clients || {}).port);
  return port ? (((nat || {}).native || {}).resolvers || [])
    .findIndex(r => Number(r.port) === port && (r.address === "127.0.0.1" || r.address === "::1")) : -1;
}

// dnsPlaneNotice says which plane answers clients, as measured. The profile's resolvers and rules are
// sing-box's, or WayHop's own resolver's where no sing-box runs: a router where dnsmasq holds :53 and
// asks others never takes a device to them, so a page that opens on "encrypted, split DNS" misleads
// about the one thing it is for. The verdict names the first upstream too, because that is where a
// lookup actually goes.
function dnsPlaneNotice(nat) {
  const ans = nat && nat.available && nat.answering;
  if (!ans) return null;
  const first = ((nat.native || {}).resolvers || [])[0];
  const own = dnsOwnUpstream(nat), serve = nat.serve_clients || {};
  const lines = [];
  let cls = "hint qp-ok";
  if (ans.plane === "unknown") {
    cls = "hint qp-warn";
    lines.push(t("WayHop could not read which program holds port 53, so it cannot say who answers your devices."));
  } else if (ans.plane === "core") {
    lines.push(t("sing-box holds port 53, so the resolvers and rules on this page answer your devices."));
  } else {
    lines.push(own >= 0 ? t("{0} on this router answers your devices and asks WayHop's resolver, which uses the resolvers and rules further down.", ans.process)
      : !isNativeOnly(state.health) ? t("{0} on this router answers your devices. The resolvers and rules further down belong to sing-box and serve only its own lookups, including Secure defaults.", ans.process)
      : serve.configured ? t("{0} on this router answers your devices. The resolvers and rules further down belong to WayHop's own resolver, and {0} does not ask it.", ans.process)
      : t("{0} on this router answers your devices. The resolvers and rules further down are not used: sing-box does not run here, and answering clients is off.", ans.process));
    if (own >= 0 && !serve.listening) {
      cls = "hint qp-warn";
      lines.push(t("⚠ WayHop's resolver does not answer now, so lookups that reach it fail."));
    }
    if (own === 0) {
      // Where they go from there is the default resolver's own row.
    } else if (!first) {
      cls = "hint qp-warn";
      lines.push(t("No upstream was read from its configuration."));
    } else if (first.via_tunnel) {
      lines.push(t("Their lookups go first to {0}, through a tunnel.", first.address));
    } else if (first.kind === "doh" || first.kind === "dot") {
      lines.push(t("Their lookups go first to {0}, encrypted.", first.address));
    } else if (first.kind === "local") {
      lines.push(t("Their lookups go first to another program on this router ({0}). Whether the provider can read them depends on its settings.", first.address + (first.port ? "#" + first.port : "")));
    } else {
      cls = "hint qp-warn";
      lines.push(t("⚠ Their lookups go first to {0} in plaintext, and your provider can read them.", first.address));
    }
  }
  const note = ans.plane === "native" && dnsForwardNote(nat);
  return el("div", { class: "card", "data-dnsplane": ans.plane },
    el("div", { class: "card-head" }, el("div", { class: "card-title" }, t("Who answers your devices"))),
    ...lines.map(x => el("div", { class: cls }, x)), note ? el("div", { class: "acts" }, note) : null);
}

// dnsPathSection is the one "Query path" section (UI review stage 3). "Who answers your devices",
// "Query path" and "Router's native DNS" explained the same chain three times; they are now one card:
// a step diagram (device -> router -> resolver -> exit), the plane notice under it, the router's
// upstream chain (its editor on KeeneticOS) and, folded, the proxy core's own lookups — open when the
// core is what answers devices, because then those rows ARE the devices' path. The three parts are
// built by their own functions as before and only placed here; their ids stay, so links still land.
function dnsPathSection(nat, plane, qp, nativeCard) {
  if (!plane && !qp && !nativeCard) return null;
  const card = el("section", { class: "card dns-path", id: "dns-path" },
    el("div", { class: "card-head" }, el("div", { class: "card-title" }, t("Query path"))),
    dnsPathSteps(nat));
  if (plane) {
    const head = plane.querySelector(".card-head");
    if (head) head.remove();
    plane.classList.remove("card");
    plane.classList.add("dns-path-plane");
    card.appendChild(plane);
  }
  if (nativeCard) { nativeCard.classList.add("dns-path-sub"); card.appendChild(nativeCard); }
  if (qp) {
    qp.classList.add("dns-path-sub");
    // The core answers devices when it holds port 53, or when no native stack was read at all.
    const core = !nativeCard || !!(nat && nat.answering && nat.answering.plane === "core");
    const asked = dnsOwnUpstream(nat);
    const own = el("details", { class: "dns-path-own" },
      el("summary", {}, core ? t("Rules and resolvers of sing-box, which answers your devices")
        : asked >= 0 || isNativeOnly(state.health) ? t("Rules and resolvers of WayHop's own resolver") : t("The router's own lookups (sing-box)")), qp);
    if (core || asked === 0) own.open = true;
    card.appendChild(own);
  }
  return card;
}

// dnsPathSteps draws the chain as four steps; a step that leaks (plaintext on the provider's line) is
// marked warn. What is not known says so rather than guessing.
function dnsPathSteps(nat) {
  let ans = (nat && nat.available && nat.answering) || null;
  let first = (((nat && nat.native) || {}).resolvers || [])[0] || null;
  // No native stack read (another platform, or the core answers devices): the chain is the proxy
  // core's own, so draw its default resolver instead of three "not read" steps.
  // The same when the router's DNS program asks WayHop's resolver first.
  let exitName = "";
  const asked = !!ans && ans.plane === "native" && dnsOwnUpstream(nat) === 0;
  if ((asked || !first && (!ans || ans.plane === "core")) && typeof dnsState === "object" && dnsState && (dnsState.servers || []).length) {
    const sv = dnsState.servers.find(x => x.tag === dnsState.final) || dnsState.servers[0];
    const kind = DNS_ENC_TYPES.includes(sv.type) ? (sv.type === "tls" ? "dot" : "doh") : DNS_NET_TYPES.includes(sv.type) ? "plain" : "local";
    exitName = sv.detour && sv.detour !== "direct" ? (nameOf(sv.detour) || sv.detour) : "";
    first = { address: sv.server || sv.tag, kind, via_tunnel: !!exitName };
    if (!ans) ans = { plane: "core" };
  }
  const enc = first && (first.kind === "doh" || first.kind === "dot");
  const router = !ans ? t("not read") : ans.plane === "core" ? "sing-box" : ans.plane === "unknown" ? t("not read") : (ans.process || t("not read")) + (asked ? " → WayHop" : "");
  const resolver = !first ? t("not read") : (first.address || t("not read")) + " · " + (enc ? t("encrypted") : first.kind === "local" ? t("on this router") : t("plain"));
  const exit = !first ? "—" : first.via_tunnel ? (exitName ? ufShort(exitName) : t("through a tunnel")) : first.kind === "local" ? t("not read") : t("the provider's line");
  const leak = first && !enc && !first.via_tunnel && first.kind !== "local";
  const step = (k, v, cls) => el("li", { class: "dns-step" + (cls ? " " + cls : "") },
    el("span", { class: "dns-step-k" }, k), el("span", { class: "dns-step-v" }, v));
  return el("ol", { class: "dns-steps", "aria-label": t("How a lookup travels") },
    step(t("Device"), t("asks for a name")),
    step(t("Router"), router, ans && ans.plane === "unknown" ? "warn" : ""),
    step(t("Resolver"), resolver, leak ? "warn" : ""),
    step(t("Exit"), exit, leak ? "warn" : first && first.via_tunnel ? "ok" : ""));
}

// dnsNativeCard renders the router's ADOPTED native DNS stack, the resolvers the device actually
// serves, in order. On KeeneticOS the rows are the editor of that chain; elsewhere they are read-only
// with a preview of the write-back. A router that cannot take a chain says why.
const DNS_TIER_LABEL = { 1: "via VPN", 2: "WAN-encrypted", 3: "geo-fallback" };
// The page is long, and most visits want one part of it. Stays in reach while scrolling and marks where you are.
function dnsPageNav(view) {
  // An anchor bar, not tabs: every section stays on the page and a click scrolls to it.
  const items = [
    ["dns-check", t("Privacy check")], ["dns-fast", t("Encrypted DNS")], ["dns-path", t("Query path")],
    ["dns-toggles", t("Settings")], ["dns-resolvers", t("Resolvers")],
  ].filter(([id]) => view.querySelector("#" + id));
  const buttons = new Map();
  const nav = el("nav", { class: "dns-nav", "aria-label": t("DNS page sections") },
    el("span", { class: "dns-nav-l", "aria-hidden": "true" }, t("Go to:")), ...items.map(([id, label]) => {
    const button = el("button", { class: "dns-nav-item", type: "button", onclick: () => dnsCheckOpenSection(id, {}) }, label);
    buttons.set(id, button);
    return button;
  }));
  if (typeof IntersectionObserver === "function") {
    const seen = new Set();
    const observer = new IntersectionObserver(entries => {
      if (!document.contains(nav)) { observer.disconnect(); return; }
      entries.forEach(entry => { if (entry.isIntersecting) seen.add(entry.target.id); else seen.delete(entry.target.id); });
      const current = items.find(([id]) => seen.has(id));
      buttons.forEach((button, id) => {
        if (current && current[0] === id) button.setAttribute("aria-current", "true");
        else button.removeAttribute("aria-current");
      });
    }, { rootMargin: "-130px 0px -55% 0px" });
    items.forEach(([id]) => observer.observe(view.querySelector("#" + id)));
  }
  return nav;
}

function dnsNativeCard(nat) {
  const nd = nat.native || {};
  const rows = nd.resolvers || [];
  const chain = nat.chain;
  const card = el("div", { class: "card", id: "dns-native" });
  card.appendChild(el("div", { class: "card-head" },
    el("div", { class: "card-title" }, t("Router's native DNS")),
    el("div", { class: "acts" },
      rows.length && !chain && !(nat.router_forward || {}).on ? el("button", { class: "btn btn-sm", title: t("Show the uci/dnsmasq commands that would write this back to the router (not run automatically)"), onclick: () => openNativePlan(nat) }, t("Preview write-back")) : null,
      nd.strict_order ? el("span", { class: "pill muted" }, t("strict-order")) : null,
      el("span", { class: "pill ok" }, t("adopted") + " · " + (nat.platform || "")))));
  // WayHop's own resolvers on a router without the proxy core: FakeIP for the lists that ask for it.
  const fk = nat.fakeip || {};
  if (fk.lists) {
    card.appendChild(el("div", { class: "hint", style: "margin-bottom:8px" },
      el("span", { class: "pill " + (fk.running && !fk.error ? "ok" : "err") }, "FakeIP"), " ",
      fk.running ? t("{0} list(s), {1} name(s) mapped", fk.lists, fk.mappings || 0) : t("not running"),
      fk.error ? " · " + fk.error : ""));
  }
  if (chain && chain.editable) {
    card.appendChild(el("div", { class: "hint", style: "margin-bottom:8px" },
      t("The upstreams dnsmasq asks for your devices, strictly in this order. Bind one to a connection and its lookups stay inside that tunnel. Changes are reviewed first, tried, and put back if dnsmasq stops answering.")));
    dnsChainEditor(card, chain, nat.serve_clients || {});
    return card;
  }
  card.appendChild(el("div", { class: "hint", style: "margin-bottom:8px" },
    chain ? t("The DNS your router actually serves. It cannot be changed from here: {0}.", chain.reason || "")
      : t("The DNS your router actually serves (dnsmasq + DoH). Preview the write-back to see the exact router commands; applying them is a manual, gated step.")));
  if (!rows.length) {
    card.appendChild(el("div", { class: "hint" }, t("No upstreams detected.")));
    return card;
  }
  // A read-only view of somebody else's stack, so it leads with what it establishes and discloses
  // the row-by-row detail. On the test test router this card was 679px — the tallest thing on the page
  // and the reason DNS opened past two screens with a real router's configuration, while the demo,
  // which adopts nothing, never showed it at all.
  const enc = rows.filter(rz => /doh|dot/i.test(rz.kind || "")).length;
  const tunnelled = rows.filter(rz => rz.via_tunnel).length;
  const bits = [
    rows.length === 1 ? t("1 upstream") : t("{0} upstreams", rows.length),
  ];
  // What WayHop's own resolver asks is encrypted or not by its default resolver, drawn above.
  if (enc) bits.push(t("{0} encrypted", enc)); else if (dnsOwnUpstream(nat) < 0) bits.push(t("none encrypted"));
  if (tunnelled) bits.push(t("{0} via a tunnel", tunnelled));
  card.appendChild(el("div", { class: "dns-native-sum" }, bits.join(" · ")));
  const det = el("details", { class: "dns-native-det" },
    el("summary", { class: "hint" }, t("Show each upstream")));
  rows.forEach(rz => det.appendChild(dnsNativeRow(rz)));
  card.appendChild(det);
  return card;
}

// dnsChainEditor is the chain as rows: an address and what carries it. A row names a connection, never
// an interface, because interface names differ on every router; the daemon turns the choice into
// server=IP@iface when it writes. A binding the profile does not know (written by hand) stays offered
// as itself, so editing another row cannot quietly drop it.
function dnsChainEditor(card, chain, serve) {
  serve = serve || {};
  const rows = (chain.rows || []).map(r => Object.assign({}, r));
  const list = el("div", { class: "dns-chain" });
  const viaSelect = (r, n) => {
    const groups = (chain.vias || []).filter(v => v.kind === "group");
    const eps = (chain.vias || []).filter(v => v.kind !== "group");
    const opt = v => el("option", { value: v.id }, v.name + (v.ifaces.length ? " (" + v.ifaces.join(", ") + ")" : ""));
    const sel = el("select", { "aria-label": t("Upstream {0} leaves through", n) },
      el("option", { value: "" }, t("Provider, no tunnel")),
      r.iface && !r.via ? el("option", { value: "@" + r.iface }, t("{0} (not in the profile)", r.iface)) : null,
      eps.length ? el("optgroup", { label: t("Connections") }, ...eps.map(opt)) : null,
      groups.length ? el("optgroup", { label: t("Exit groups: one row per member, in order") }, ...groups.map(opt)) : null);
    sel.value = r.via || (r.iface ? "@" + r.iface : "");
    sel.onchange = () => {
      const v = sel.value;
      r.iface = v.startsWith("@") ? v.slice(1) : "";
      r.via = v.startsWith("@") ? "" : v;
    };
    return sel;
  };
  const draw = () => {
    list.replaceChildren();
    rows.forEach((r, i) => {
      const addr = (r.address || "") + (r.port ? "#" + r.port : "");
      const inp = el("input", { type: "text", value: addr, placeholder: "1.1.1.1", "aria-label": t("Upstream {0} address", i + 1) });
      inp.oninput = () => {
        const [a, p] = inp.value.trim().split("#");
        r.address = a;
        r.port = p ? parseInt(p, 10) || 0 : 0;
      };
      list.appendChild(el("div", { class: "dns-row dns-chain-row" },
        el("span", { class: "badge" }, String(i + 1)),
        el("div", { class: "main" }, inp,
          r.label ? el("div", { class: "sub" }, r.label) : null,
          r.link_absent ? el("div", { class: "sub" }, el("span", { class: "pill err" }, t("this interface is missing right now"))) : null),
        el("div", { class: "dns-chain-via" }, viaSelect(r, i + 1)),
        el("div", { class: "acts" },
          orderControls(i, rows.length, t("upstream {0}", i + 1), (from, to) => {
            const moved = moveInArray(rows, from, to);
            rows.length = 0;
            rows.push(...moved);
            draw();
          }),
          el("button", { class: "btn btn-danger btn-sm", "aria-label": t("Delete upstream {0}", i + 1),
            onclick: () => { rows.splice(i, 1); draw(); } }, t("Delete")))));
    });
    if (!rows.length) list.appendChild(el("div", { class: "hint" }, t("No upstreams detected.")));
  };
  draw();
  card.appendChild(list);
  const addWayHop = el("button", { class: "btn btn-sm", disabled: serve.listening ? null : "disabled", onclick: () => {
    if (!serve.listening) return;
    rows.unshift({ address: "127.0.0.1", port: serve.port, via: "", iface: "" });
    draw();
  } }, t("Add WayHop's encrypted resolver"));
  card.appendChild(el("div", { class: "acts dns-chain-acts" }, addWayHop,
    el("button", { class: "btn btn-sm", onclick: () => { rows.push({ address: "", via: (chain.vias || [])[0] ? chain.vias[0].id : "" }); draw(); } }, t("+ Add upstream")),
    chain.managed ? el("button", { class: "btn btn-sm", title: t("Put back the upstreams this router had before WayHop set them"), onclick: () => dnsChainRestore(chain) }, t("Restore original")) : null,
    el("button", { class: "btn btn-primary btn-sm", disabled: chain.editable === false ? true : null,
      title: chain.editable === false ? (chain.reason || t("this router has no editable native DNS chain")) : null,
      onclick: () => dnsChainReview(rows, chain) }, t("Review and apply"))));
  if (serve.configured && !serve.listening) {
    if (serve.held_by) {
      card.appendChild(el("div", { class: "hint" }, t("Port {0} is held by {1}, so WayHop's resolver cannot listen there.", serve.port, serve.held_by)));
    } else {
      card.appendChild(el("div", { class: "hint" }, t("Apply first, so the resolver is running")));
    }
  }
}

// dnsChainReadOnly lists a recommended chain the panel cannot write: each upstream in order and the
// path it should leave by, and what to do with it instead. No inputs, no Apply.
function dnsChainReadOnly(card, chain) {
  const rows = chain.rows || [];
  const via = (r) => r.via ? (((chain.vias || []).find(v => v.id === r.via) || {}).name || nameOf(r.via) || r.via)
    : r.iface ? r.iface : t("Provider, no tunnel");
  const list = el("ol", { class: "dns-chain dns-chain-ro" });
  rows.forEach(r => list.appendChild(el("li", { class: "dns-row dns-chain-row" },
    el("span", { style: "font-family:var(--mono)" }, (r.address || "?") + (r.port ? "#" + r.port : "")),
    el("span", { class: "sub" }, " · " + t("leaves through {0}", via(r))))));
  if (!rows.length) list.appendChild(el("li", { class: "hint" }, t("No upstreams detected.")));
  card.appendChild(el("div", { class: "card-title", style: "margin:var(--sp-3) 0 var(--sp-2)" }, t("Recommended upstreams")));
  card.appendChild(list);
  card.appendChild(el("div", { class: "hint" },
    t("To use them, enter these upstreams in this order in the router's own DNS settings, each through the connection named beside it.")));
}

// dnsChainReview shows what the write will do, in the daemon's words, before anything happens.
async function dnsChainReview(rows, chain) {
  if (applyInFlight) { toast(t("Apply in progress — finish it first"), "err"); return; }
  const body = { rows: rows.map(r => ({ address: r.address, port: r.port || 0, via: r.via || "", iface: r.iface || "" })), rev: chain.rev };
  let res;
  try { res = await api.post("/api/dns/native/chain/plan", body); }
  catch (e) { toast(e.message, "err"); return; }
  const plan = res.plan || {};
  const content = el("div", {},
    el("div", { class: "name", style: "margin:0 0 4px" }, t("dnsmasq will ask, in this order")),
    el("pre", { class: "code", style: "max-height:26vh;overflow:auto;white-space:pre-wrap;margin:0" }, (plan.lines || []).join("\n")),
    (plan.moved || []).length ? el("div", { class: "name", style: "margin:12px 0 4px" }, t("Moved aside in the main dnsmasq config, as comments")) : null,
    (plan.moved || []).length ? el("pre", { class: "code", style: "max-height:18vh;overflow:auto;white-space:pre-wrap;margin:0" }, plan.moved.join("\n")) : null,
    plan.added_conf_dir ? el("div", { class: "hint", style: "margin-top:8px" }, t("The main config did not read the conf-dir, so that line is added too.")) : null,
    ...(res.warnings || []).map(w => el("div", { class: "hint qp-warn", style: "margin-top:8px" }, "⚠ " + w)),
    el("div", { class: "hint full", style: "margin-top:12px" }, t("Each tunnel row is tried first through a throwaway dnsmasq. If none answers, nothing changes. Then dnsmasq restarts, so lookups pause for a second or two, and if it stops answering the old files go back.")));
  const go = el("button", { class: "btn btn-primary" }, t("Apply this chain"));
  const back = modal({ title: t("Review the upstream chain"), body: content, footer: el("span", {},
    el("button", { class: "btn", onclick: () => back.close() }, t("Cancel")), " ", go) });
  go.onclick = async () => {
    go.disabled = true;
    go.textContent = t("Applying…");
    try { dnsChainResult(back, await api.post("/api/dns/native/chain", body), t("The upstream chain is set.")); }
    catch (e) { back.close(); dnsWriteFailed(e); }
  };
}

// dnsChainResult replaces the review with what happened. A failure says whether the router was put back.
function dnsChainResult(back, rep, okText) {
  back.close();
  if (rep.ok) dnsCheckRerun = true;
  const steps = (rep.steps || []).map(s => el("div", { class: "hint " + (s.ok ? "qp-ok" : "qp-warn") },
    (s.ok ? "✓ " : "⚠ ") + s.step + (s.detail ? ": " + s.detail : "")));
  const body = el("div", {},
    el("div", { class: "name", style: "margin-bottom:8px" }, rep.ok ? okText : rep.error || t("error")),
    !rep.ok ? el("div", { class: "hint", style: "margin-bottom:8px" }, rep.rolled_back ? t("The router is back on the files it had.") : t("Nothing on the router changed.")) : null,
    ...steps);
  const done = modal({ title: rep.ok ? t("Done") : t("The chain was not changed"), body,
    footer: el("button", { class: "btn", onclick: () => { done.close(); route(); } }, t("Close")) });
}

async function dnsChainRestore(chain) {
  if (applyInFlight) { toast(t("Apply in progress — finish it first"), "err"); return; }
  if (!await modalConfirm(t("Put back the upstreams this router had before WayHop set them? dnsmasq restarts, so lookups pause for a second or two."),
    { danger: true, title: t("Restore the router's own upstreams?"), okLabel: t("Restore and restart dnsmasq") })) return;
  try {
    const rep = await api.post("/api/dns/native/chain/restore", { rev: chain.rev });
    dnsChainResult({ close() {} }, rep, t("The original upstreams are back."));
  } catch (e) { dnsWriteFailed(e); }
}

function dnsNativeRow(rz) {
  const kind = (rz.kind || "").toUpperCase();
  const badge = kind === "PLAIN" ? "Do53" : (kind === "DOH" ? "DoH" : (kind === "DOT" ? "DoT" : (kind === "LOCAL" ? "Local" : kind)));
  const tier = el("span", {}, t(DNS_TIER_LABEL[rz.tier] || ("tier " + rz.tier)));
  return el("div", { class: "dns-row" },
    el("span", { class: "badge" }, badge),
    el("div", { class: "main" },
      el("div", { class: "name" }, el("span", { class: "tag" }, rz.address || "")),
      el("div", { class: "sub" }, tier, rz.via_tunnel ? el("span", {}, "· " + t("via tunnel")) : null)),
    // The source is a config identifier of unbounded length and its column is now sized from the
    // container, so a long one truncates. title keeps the full value recoverable.
    el("div", { class: "acts" }, el("span", { class: "pill muted", title: rz.source || "" }, rz.source || "")));
}

function dnsSuggestTag(p) {
  const base = (p.name || p.type || "dns").toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 24) || "dns";
  const taken = new Set(dnsState.servers.map(s => s.tag));
  let tag = base, n = 1;
  while (taken.has(tag)) tag = base + "_" + (++n);
  return tag;
}

async function openDNSServer(idx) {
  const editing = idx != null;
  const cur = editing ? dnsState.servers[idx] : { type: "https", enabled: true, path: "/dns-query", detour: primaryDetourGuess() };
  let presets = [];
  try { presets = (await api.get("/api/dns/catalog")).presets || []; } catch (_) {}

  const presetSel = el("select", { id: "dnsm-preset" }, el("option", { value: "" }, t("— choose a provider —")),
    ...presets.map((p, i) => el("option", { value: String(i), title: p.note ? hcText(p.note) : "" }, hcText(p.name))));
  const tagIn = el("input", { id: "dnsm-tag", type: "text", value: cur.tag || "", placeholder: "dns_secure" });
  const typeSel = el("select", { id: "dnsm-type" }, ...Object.entries(Object.assign({}, DNS_TYPE_LABEL, DNS_VPN_TYPES)).map(([x, l]) => el("option", { value: x }, t(l))));
  typeSel.value = cur.type || "https";
  const serverIn = el("input", { id: "dnsm-server", type: "text", value: cur.server || "", placeholder: "1.1.1.1" });
  const portIn = el("input", { id: "dnsm-port", type: "number", value: cur.server_port || "", placeholder: "443" });
  const pathIn = el("input", { id: "dnsm-path", type: "text", value: cur.path || "", placeholder: "/dns-query" });
  const detourSel = routingOutboundSelect(cur.detour || "direct", false); detourSel.id = "dnsm-detour";
  const bootSel = el("select", { id: "dnsm-boot" }, el("option", { value: "" }, t("(none — server is an IP)")),
    // Only what the daemon takes as a bootstrap (model.DNSSettings.Validate): an enabled network resolver.
    // A VPN's pushed resolvers answer only its own names, a local or fakeip one cannot look a name up,
    // and offering them only led to a refusal in English. A value already stored stays listed.
    ...dnsState.servers.filter((x, j) => j !== idx && (dnsBootable(x) || x.tag === cur.domain_resolver)).map(x => el("option", { value: x.tag }, x.tag)));
  bootSel.value = cur.domain_resolver || "";
  const i4In = el("input", { id: "dnsm-i4", type: "text", value: cur.inet4_range || "198.18.0.0/15", placeholder: "198.18.0.0/15" });
  const i6In = el("input", { id: "dnsm-i6", type: "text", value: cur.inet6_range || "", placeholder: "fc00::/18" });
  // Checkboxes, not switches: these wait for the dialog's Save (RULES F10).
  const enChk = el("input", { id: "dnsm-en", type: "checkbox" }); if (cur.enabled !== false) enChk.setAttribute("checked", "true");

  const rowServer = el("div", { class: "field" }, el("label", {}, t("Server (IP or hostname)")), serverIn);
  const rowPort = el("div", { class: "field" }, el("label", {}, t("Port (blank = default)")), portIn);
  const rowPath = el("div", { class: "field" }, el("label", {}, t("DoH path")), pathIn);
  const rowDetour = el("div", { class: "field" }, el("label", {}, t("Ride via (detour)")), detourSel);
  const rowBoot = el("div", { class: "field" }, el("label", {}, t("Bootstrap resolver (hostname only)")), bootSel);
  const rowI4 = el("div", { class: "field" }, el("label", {}, t("FakeIP IPv4 range")), i4In);
  const rowI6 = el("div", { class: "field" }, el("label", {}, t("FakeIP IPv6 range (optional)")), i6In);
  // A VPN type names the connection whose pushed resolvers it asks; only connections of that protocol
  // are offered. The two switches are sing-box's accept_default_resolvers and accept_search_domain.
  const vpnSel = el("select", { id: "dnsm-vpn" });
  const defChk = el("input", { id: "dnsm-vdef", type: "checkbox" }); if (cur.accept_default_resolvers) defChk.setAttribute("checked", "true");
  const sdChk = el("input", { id: "dnsm-vsd", type: "checkbox" }); if (cur.accept_search_domain) sdChk.setAttribute("checked", "true");
  const rowVPN = el("div", {},
    el("div", { class: "field" }, el("label", {}, t("Connection")), vpnSel),
    el("label", { class: "check" }, defChk, el("span", {}, t("Also answer names outside the VPN's own domains"))),
    el("label", { class: "check" }, sdChk, el("span", {}, t("Complete short names with the VPN's search domains"))),
    el("div", { class: "hint" }, t("Asks the DNS servers this connection's VPN pushes, through its tunnel, only while it is up. Names outside the VPN's domains get no answer unless the first box is on; a VPN that pushes servers but no domains needs it. Needs sing-box 1.14+.")));

  const sync = () => {
    const ty = typeSel.value;
    const net = DNS_NET_TYPES.includes(ty), enc = DNS_ENC_TYPES.includes(ty), fake = ty === "fakeip", vpn = !!DNS_VPN_TYPES[ty];
    rowServer.style.display = net ? "" : "none";
    rowPort.style.display = net ? "" : "none";
    rowPath.style.display = (ty === "https" || ty === "h3") ? "" : "none";
    rowDetour.style.display = net ? "" : "none";
    rowBoot.style.display = enc ? "" : "none";
    rowI4.style.display = fake ? "" : "none";
    rowI6.style.display = fake ? "" : "none";
    rowVPN.style.display = vpn ? "" : "none";
    if (vpn) {
      const eps = (state.profile.endpoints || []).filter(e => e.protocol === ty);
      const want = [vpnSel.value, ty === cur.type ? cur.endpoint : ""].find(id => id && eps.some(e => e.id === id));
      // The saved connection is gone (its resolver was parked when it was deleted): left visibly unset,
      // so switching the resolver back on cannot point it at a different VPN without a word. A new
      // resolver, or a type switch, starts on the first connection of that protocol.
      const lost = !want && ty === cur.type && !!cur.endpoint;
      vpnSel.textContent = "";
      if (lost) vpnSel.appendChild(el("option", { value: "" }, "—"));
      eps.forEach(e => vpnSel.appendChild(el("option", { value: e.id }, e.name || e.id)));
      vpnSel.value = want || (lost || !eps.length ? "" : eps[0].id);
    }
  };
  typeSel.onchange = sync;
  const fit = () => {
    dnsFitAddress({ type: typeSel, server: serverIn, port: portIn, path: pathIn, boot: bootSel }, dnsState.servers.filter((x, j) => j !== idx));
    sync();
  };
  serverIn.onchange = fit;
  presetSel.onchange = () => {
    if (!presetSel.value) return; // placeholder ("— choose a provider —") selected — guard the RAW string: +"" coerces to 0 and would silently load presets[0]
    const p = presets[+presetSel.value];
    if (!p) return;
    typeSel.value = p.type;
    if (p.server != null) serverIn.value = p.server;
    portIn.value = p.server_port || "";
    pathIn.value = p.path || "";
    if (!tagIn.value.trim()) tagIn.value = dnsSuggestTag(p);
    sync();
  };

  const body = el("div", {},
    el("div", { class: "field" }, el("label", {}, t("Provider preset")), presetSel),
    el("div", { class: "field" }, el("label", {}, t("Tag")), tagIn),
    el("div", { class: "field" }, el("label", {}, t("Type")), typeSel),
    rowServer, rowPort, rowPath, rowDetour, rowBoot, rowI4, rowI6, rowVPN,
    // In a .field of its own so a refusal (offErr) is written under the switch, not inside its label.
    el("div", { class: "field" }, el("label", { class: "check" }, enChk, el("span", {}, t("Enabled")))));

  const saveBtn = el("button", { class: "btn btn-primary" }, editing ? t("Save") : t("Add"));
  const back = modal({
    title: editing ? t("Edit resolver") : t("Add resolver"),
    body,
    footer: [el("button", { class: "btn", onclick: () => back.close() }, t("Cancel")), saveBtn],
  });
  sync();
  const asked = o => JSON.stringify([o.type, o.server, o.server_port || 0, o.path || "", o.sni || "", o.detour || ""]);
  let silent = editing ? asked(cur) : ""; // saved as it is without asking: unchanged, or "Save anyway"
  saveBtn.onclick = async () => {
    if (saveBtn.disabled) return; // in-flight guard: one resolver per Add
    if (DNS_NET_TYPES.includes(typeSel.value)) fit();
    const ty = typeSel.value;
    const o = { tag: tagIn.value.trim(), type: ty, enabled: enChk.checked };
    const net = DNS_NET_TYPES.includes(ty), doh = ty === "https" || ty === "h3";
    // Each refusal under its own field (they were toasts, an empty server one in the daemon's English).
    const taken = dnsState.servers.some((s, j) => s.tag === o.tag && !(editing && j === idx));
    // Switching off a resolver the default or another's bootstrap names was refused in the daemon's
    // English (model.DNSSettings.Validate): said here, at the switch.
    const off = editing && cur.enabled !== false && !o.enabled;
    const leaning = off ? dnsState.servers.filter(x => x !== cur && dnsBootable(x) && x.domain_resolver === cur.tag).map(x => x.tag) : [];
    const offErr = !off ? "" : dnsState.final === cur.tag ? t("It is the default resolver. Choose another default resolver first, or keep it on.")
      : leaning.length ? t("It is the bootstrap resolver of {0}. Give them another one first, or keep it on.", leaning.join(", ")) : "";
    // "reject" is what a rule's "Block (reject)" stores: a resolver tagged so sat in "Resolve through"
    // twice, and a rule sent to it blocked instead.
    // Plain UDP/TCP under leak protection, and an enabled VPN resolver with no connection to ask, were
    // refused in the daemon's English (model.DNSSettings.Validate, validateVPNDNSServer).
    const plainErr = (ty === "udp" || ty === "tcp") && dnsState.leak_proof
      ? t("Leak protection allows only encrypted resolvers: choose DoH, DoT, DoQ or HTTP/3, or turn leak protection off first.") : "";
    const vpnErr = DNS_VPN_TYPES[ty] && o.enabled && !(vpnSel.value || (ty === cur.type && cur.endpoint))
      ? t("There is no connection of this kind to ask yet: add it on the Connections page first, or save this resolver switched off.") : "";
    if (!checkFields([[typeSel, plainErr], [vpnSel, vpnErr],
      [tagIn, !o.tag ? t("Tag is required") : taken ? t("Another resolver already has the tag {0}.", o.tag)
      : o.tag === "reject" ? t("The tag \"reject\" means Block in the rules: choose another tag.") : ""],
      [serverIn, net && !serverIn.value.trim() ? t("Enter the resolver's IP address or host name.") : ""],
      [portIn, net && portIn.value.trim() && !(Number.isInteger(Number(portIn.value)) && +portIn.value >= 1 && +portIn.value <= 65535) ? t("Enter a port between 1 and 65535.") : ""], // U-D4
      [pathIn, doh && pathIn.value.trim() && !/^\/\S*$/.test(pathIn.value.trim()) ? t("The DoH path starts with / and has no spaces, for example /dns-query.") : ""],
      [enChk, offErr]])) return;
    if (net) {
      o.server = serverIn.value.trim();
      const port = parseInt(portIn.value, 10); if (port) o.server_port = port;
      const det = detourSel.value; if (det && det !== "direct") o.detour = det;
      const boot = bootSel.value; if (boot) o.domain_resolver = boot;
      if (doh) { const pth = pathIn.value.trim(); if (pth) o.path = pth; }
      // The name its certificate is checked against has no field here. Dropped, a server given by
      // address was then checked against that address: the test failed and, saved anyway, so did DNS.
      if (editing && cur.sni && o.server === cur.server && ty !== "udp" && ty !== "tcp") o.sni = cur.sni;
    }
    if (ty === "fakeip") {
      o.inet4_range = i4In.value.trim() || "198.18.0.0/15";
      const i6 = i6In.value.trim(); if (i6) o.inet6_range = i6;
    }
    if (DNS_VPN_TYPES[ty]) {
      // Left unset, a parked resolver keeps naming its old connection, which the daemon then names
      // back if it is switched on.
      o.endpoint = vpnSel.value || (ty === cur.type ? cur.endpoint || "" : "");
      if (defChk.checked) o.accept_default_resolvers = true;
      if (sdChk.checked) o.accept_search_domain = true;
    }
    saveBtn.disabled = true;
    // One question to a new or changed server before it is saved: a wrong digit used to be found when
    // the home had no names. A server the router cannot ask from here ("unknown") is saved as before.
    if (net && o.enabled && asked(o) !== silent) {
      const label = saveBtn.textContent;
      saveBtn.textContent = t("Checking…");
      let r = null;
      try { r = await api.post("/api/dns/server/test", o); } catch (_) {}
      saveBtn.textContent = label;
      if (r && r.result === "silent") {
        silent = asked(o);
        saveBtn.disabled = false; saveBtn.textContent = t("Save anyway");
        checkFields([[serverIn, t("This DNS server did not answer from the router. Check the address or pick a ready-made provider.")]]);
        return;
      }
    }
    // Serialize through dnsSaveChain like saveDNS() — a direct PUT + dnsState reassignment here
    // can race a concurrent background saveDNS() (toggle/strategy/default) and clobber dnsState.
    // Mutating inside the chained step also means it operates on the latest dnsState, not a stale one.
    await dnsQueue(async () => {
      const prev = dnsState.servers.slice(), prevRules = dnsState.rules, prevFinal = dnsState.final;
      if (editing) dnsState.servers[idx] = o; else dnsState.servers.push(o);
      // A renamed resolver takes its references along (the default, rules, other resolvers' bootstrap):
      // left behind they named a tag that no longer exists and the save was refused in English.
      const was = editing && cur.tag;
      if (was && was !== o.tag) {
        if (dnsState.final === was) dnsState.final = o.tag;
        dnsState.rules = (dnsState.rules || []).map(r => r.server === was ? { ...r, server: o.tag } : r);
        dnsState.servers = dnsState.servers.map(s => s.domain_resolver === was ? { ...s, domain_resolver: o.tag } : s);
      }
      if (dnsState.fakeip && ty === "fakeip") dnsState.independent_cache = true;
      try {
        const r = await dnsPut();
        if (r && r.dns) dnsAdopt(r.dns);
        state.profile.dns = dnsState; updateDirty();
        toast(editing ? t("Resolver updated") : t("Resolver added"), "ok");
        back.close(); route();
      } catch (e) {
        dnsState.servers = prev; dnsState.rules = prevRules; dnsState.final = prevFinal; saveBtn.disabled = false;
        if (fieldFromServer(e.message, [[/: server ".*" is not an IP address or a host name|: empty server address/, serverIn], [/: hostname .* needs a bootstrap/, bootSel],
          [/: server_port /, portIn], [/: the DoH path /, pathIn], [/^dns server tag "reject" /, tagIn],
          [/: plaintext \w+ is not allowed with leak protection/, typeSel], [/: choose the \w+ connection whose pushed resolvers it asks/, vpnSel]])) return;
        if (dnsWriteFailed(e)) back.close();
      }
    });
  };
}

// dnsRuleListsOff reports a rule that names routing lists, every one of them switched off: the
// generator emits no set for such a list and drops the rule (generator dnsFrom).
function dnsRuleListsOff(r) {
  const sets = asList(r.rule_sets).filter(Boolean);
  const lists = state.profile.routing_lists || [];
  return sets.length > 0 && sets.every(id => { const rl = lists.find(x => x.id === id); return !!rl && rl.enabled === false; });
}

function openDNSRule(idx) {
  const editing = idx != null;
  const cur = editing ? dnsState.rules[idx] : { rule_sets: [], domain_suffix: [], query_type: [], server: dnsState.servers[0] ? dnsState.servers[0].tag : "reject" };
  const lists = state.profile.routing_lists || [];
  const listBox = el("div", { style: "max-height:160px;overflow:auto;border:1px solid var(--border);border-radius:6px;padding:8px" });
  if (!lists.length) listBox.appendChild(el("div", { class: "hint" }, t("No routing lists — add one under Routing to match by list.")));
  const listChecks = {};
  lists.forEach(rl => {
    const c = el("input", { type: "checkbox" }); if ((cur.rule_sets || []).includes(rl.id)) c.setAttribute("checked", "true");
    listChecks[rl.id] = c;
    // A list that is switched off matches nothing, here as in routing: say so where it is picked.
    listBox.appendChild(el("label", { class: "check" }, c, el("span", {}, rl.name || rl.id),
      rl.enabled === false ? el("span", { class: "pill muted" }, t("off")) : null));
  });
  // asList, not `|| []`: these come from the stored rule and a scalar there throws while the form is
  // being built, so the dialog never opens at all — see app.js and the endpoint whose local_address
  // was a string.
  const sufIn = el("textarea", { id: "dnsr-suf", rows: "3", placeholder: "example.com\ninternal.lan" }, asList(cur.domain_suffix).join("\n"));
  const qtIn = el("input", { id: "dnsr-qt", type: "text", value: asList(cur.query_type).join(","), placeholder: "A,AAAA" });
  const srvSel = el("select", { id: "dnsr-srv" }, ...dnsState.servers.map(s => el("option", { value: s.tag }, s.tag)), el("option", { value: "reject" }, t("Block (reject)")));
  srvSel.value = cur.server || "reject";

  const body = el("div", {},
    el("div", { class: "field" }, el("label", {}, t("Match routing lists")), listBox),
    el("div", { class: "field" }, el("label", {}, t("Domain suffixes (one per line)")), sufIn),
    el("div", { class: "field" }, el("label", {}, t("Query types (comma-separated, e.g. A,AAAA)")), qtIn),
    el("div", { class: "field" }, el("label", {}, t("Resolve via")), srvSel));

  const saveBtn = el("button", { class: "btn btn-primary" }, editing ? t("Save") : t("Add"));
  const back = modal({
    title: editing ? t("Edit DNS rule") : t("Add DNS rule"),
    body,
    footer: [el("button", { class: "btn", onclick: () => back.close() }, t("Cancel")), saveBtn],
  });
  saveBtn.onclick = async () => {
    if (saveBtn.disabled) return; // in-flight guard, as the other editors have: one rule per Add
    // Spread `cur` first so fields this modal does NOT expose (geosite, domain, disabled — settable
    // via the API / an imported config and rendered in the rule row) are preserved on edit instead
    // of being silently dropped by a from-scratch rebuild; the edited fields below then override.
    const o = Object.assign({}, cur, {
      id: (editing && cur.id) ? cur.id : ("r" + Date.now().toString(36)),
      rule_sets: Object.keys(listChecks).filter(id => listChecks[id].checked),
      // A line typed twice (any case) was stored twice and shown twice in the rule row.
      domain_suffix: dnsUniq(sufIn.value.split("\n"), x => x.toLowerCase()),
      query_type: dnsUniq(qtIn.value.split(","), x => x.toUpperCase()),
      server: srvSel.value,
    });
    // Every condition the daemon counts (model.dnsRuleHasNoMatcher), the ones this form does not show
    // included: a rule matching by domain or geosite was refused here and accepted there (QA-155).
    const matches = ["rule_sets", "domain_suffix", "domain", "geosite", "query_type"].some(k => asList(o[k]).some(v => String(v).trim()));
    // Said under the suffix field, the one most rules use (was a toast away from the form).
    if (!checkFields([[sufIn, matches ? "" : t("A rule needs at least one match condition")]])) return;
    saveBtn.disabled = true;
    // Serialize through dnsSaveChain like saveDNS() so this PUT + dnsState reassignment can't race
    // a concurrent background saveDNS() and clobber dnsState (mutate inside → operates on latest state).
    await dnsQueue(async () => {
      const prev = dnsState.rules.slice();
      if (editing) dnsState.rules[idx] = o; else dnsState.rules.push(o);
      try {
        const r = await dnsPut();
        if (r && r.dns) dnsAdopt(r.dns);
        state.profile.dns = dnsState; updateDirty();
        toast(t("Rule saved"), "ok"); back.close(); route();
      } catch (e) {
        dnsState.rules = prev; saveBtn.disabled = false;
        // A refused entry is said under its own field, in the operator's language (was an English toast).
        const why = dnsRuleRefusal(e.message || "");
        if (why) { const input = why[0] === "qt" ? qtIn : sufIn; fieldError(input, why[1]); input.focus(); return; }
        if (dnsWriteFailed(e)) back.close();
      }
    });
  };
}

// dnsUniq trims the entries, drops the empty ones and keeps the first of those key() calls equal.
function dnsUniq(xs, key) {
  const seen = new Set();
  return xs.map(x => x.trim()).filter(x => x && !seen.has(key(x)) && seen.add(key(x)));
}

async function previewDNS() {
  try {
    const gen = await api.post("/api/generate", {});
    const dns = gen && gen.config && gen.config.dns;
    const pre = el("pre", { class: "code", style: "max-height:60vh;overflow:auto;white-space:pre-wrap;margin:0" },
      dns ? JSON.stringify(dns, null, 2) : t("No dns block — enable DNS management first."));
    const back = modal({ title: t("Generated dns block"), body: pre, footer: el("button", { class: "btn", onclick: () => back.close() }, t("Close")) });
  } catch (e) { toast(e.message, "err"); }
}

// dnsUntouched: nothing was ever set on this plane, so the template replaces nothing and there is
// nothing to ask about. The dialog asked to "replace the DNS setup" of a page nobody had used.
function dnsUntouched(cur) {
  return Object.values(cur || {}).every(v => !v || (Array.isArray(v) && !v.length));
}

// dnsSettingWord is one side of a "Back to default" line, in the words the page itself uses for it.
function dnsSettingWord(key, v) {
  if (key === "strategy") return csWord(v || "default");
  if (key === "final" || key === "client_subnet") return v ? String(v) : t("none");
  return v ? t("on") : t("off");
}

// applyDNSSecureDefaults replaces the plane with the server's template. The confirm names ALL of what
// that changes (U-C7): the resolvers, the DNS rules it deletes (counted and by their match), and each
// switch that goes back to its default. Rules that point at a resolver the template also has (or that
// block) are kept: they still mean the same thing after the reset.
async function applyDNSSecureDefaults() {
  let tpl;
  try { tpl = (await api.get("/api/dns?template=1")).dns; } catch (e) { toast(e.message, "err"); return; }
  const cur = dnsState || {};
  const tags = new Set((tpl.servers || []).map(s => s.tag));
  const rules = cur.rules || [];
  const kept = rules.filter(r => r.server === "reject" || tags.has(r.server));
  const dropped = rules.filter(r => !kept.includes(r));
  const words = { enabled: t("Enable DNS management"), leak_proof: t("Leak protection (encrypted-only)"),
    serve_clients: t("Answer clients through these encrypted resolvers"), forward_router: t("Send the router's DNS here"), fakeip: t("FakeIP domain routing"),
    intercept: t("Intercept clients' DNS"), intercept_reject_encrypted: t("Break hardcoded encrypted resolvers"),
    strategy: t("IP strategy"), final: t("Default resolver (unmatched queries)"), disable_cache: t("DNS cache off"),
    independent_cache: t("Separate DNS cache"), client_subnet: t("Client subnet (ECS)"), reverse_mapping: t("Reverse mapping") };
  const switches = Object.keys(words).filter(k => JSON.stringify(cur[k] || false) !== JSON.stringify(tpl[k] || false))
    .map(k => t("Back to default: {0} ({1} → {2})", words[k], dnsSettingWord(k, cur[k]), dnsSettingWord(k, tpl[k])));
  const lines = (cur.servers || []).map(x => tags.has(x.tag) ? t("Resolver replaced: {0}", x.tag) : t("Resolver removed: {0}", x.tag))
    .concat(dropped.map(r => t("DNS rule deleted: {0} → {1}", dnsRuleMatch(r), r.server)), switches);
  const msg = t("Replace the current DNS setup with the secure defaults (encrypted DoH via the tunnel + local, leak-proof)?") + " "
    + (dropped.length ? tn("{0} DNS rule is deleted.|{0} DNS rules are deleted.", dropped.length) + " " : "")
    + (kept.length ? tn("{0} DNS rule that uses a resolver the defaults also have is kept.|{0} DNS rules that use a resolver the defaults also have are kept.", kept.length) + " " : "")
    // Review puts back what the last Apply had, so before the first one there is nothing to put back.
    + (state.applyState && state.applyState.applied_at ? t("Until you apply, each change can be undone in Review & Apply.")
      : t("The current settings are not kept, so this cannot be undone."));
  if (lines.length && !dnsUntouched(cur) && !await modalConfirm(msg,
    { danger: true, title: t("Replace the DNS setup?"), okLabel: t("Replace with secure defaults"),
      dependents: lines, dependentsTitle: t("What changes:") })) return;
  try {
    // Assign dnsState INSIDE the save chain (like openDNSServer/openDNSRule) so a background saveDNS()
    // still in flight can't clobber this template — nor this reassignment clobber that chained save.
    const next = Object.assign({}, tpl, kept.length ? { rules: kept.map(r => Object.assign({}, r)) } : {});
    await dnsQueue(() => { dnsAdopt(next); return saveDNSNow(t("Secure DNS settings chosen"), true); });
  } catch (e) { toast(e.message, "err"); }
}

function dnsLeakWidget() {
  const card = el("div", { class: "card" });
  const body = el("div", {}, el("div", { class: "hint" }, t("Checks that lookups are private (DoH) and that no IPv6 path leaks around the tunnel. Runs the same server-side probes as Diagnostics.")));
  card.appendChild(el("div", { class: "card-head" },
    el("div", { class: "card-title" }, t("DNS leak test")),
    el("div", { class: "acts" }, el("button", { class: "btn btn-sm", onclick: () => runDNSLeak(body) }, t("Run test")))));
  card.appendChild(body);
  return card;
}

async function runDNSLeak(body) {
  body.textContent = ""; body.appendChild(el("div", { class: "hint" }, t("Testing…")));
  try {
    const d = await api.get("/api/healthcheck");
    const rows = (d.checks || []).filter(c => c.id === "dns" || c.id === "ipv6");
    body.textContent = "";
    if (!rows.length) { body.appendChild(el("div", { class: "hint" }, t("No DNS probe available on this device."))); return; }
    rows.forEach(c => {
      // Backend healthcheck status enum is pass | warn | fail | na (never "ok"). Every value is named
      // here, because the fall-through is the RED pill: mapping "pass" alone once turned a leak-free
      // check into a false alarm, and leaving "na" unnamed would do it again to a check that simply
      // did not run — the dns/ipv6 rows report exactly that on a host with nothing to read.
      const cls = c.status === "pass" ? "ok" : c.status === "warn" ? "warn" : c.status === "na" ? "muted" : "err";
      body.appendChild(el("div", { style: "display:flex;align-items:center;justify-content:space-between;gap:10px;padding:5px 0" },
        el("span", {}, hcText(c.label) || c.id),
        el("span", { class: "pill " + cls, title: hcText(c.detail) || "" }, hcText(c.summary) || c.status)));
      // A check that did not run carries no advice worth acting on.
      if (c.status !== "pass" && c.status !== "na" && c.fix) body.appendChild(el("div", { class: "hint" }, "→ " + hcText(c.fix)));
    });
  } catch (e) { body.textContent = ""; body.appendChild(el("div", { class: "hint" }, t("Leak test unavailable: "), errNode(e.message))); }
}
