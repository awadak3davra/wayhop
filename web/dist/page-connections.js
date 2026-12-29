// page-connections.js — route-scoped chunk for the connections page.
//
// Loaded by loadChunk() the first time that route is opened, NOT from index.html, so its bytes
// stay out of the initial payload the perf budget measures. A classic script, like app.js: these
// declarations become globals and app.js has already defined el/t/api/state by the time this runs.
//
// Everything here is reachable ONLY from this page's renderer — attributed by walking the call
// graph from every render* entry point, counting an identifier anywhere in a body (strings
// included) as a reference, so the shared set is over-estimated and this set is not.
// Attention order: broken first, then unprobed, then working (slowest first, since a slow exit is
// the next thing to look at), then switched-off, then tunnels that are not exits yet. A list sorted
// best-first buries the one row the user opened the page for.
// nativeGone maps an adopted endpoint's id to the /api/vpn/discover "missing" record for it: its
// tunnel is not on the router (deleted: true when the router's own configuration no longer has it).
// Filled by discoverTunnels, read by the exits list's rank, row and panel.
let nativeGone = {};
// discoveredVpns: every tunnel the last discover saw (adopted or not), or null when it has not
// answered. "Replace tunnel" reads it to say up front that there is nothing to replace with.
let discoveredVpns = null;
let discoverFailed = ""; // why the last look at the router's tunnels saw none of them, or not all

// discoverTunnels reads /api/vpn/discover for the exits list. The server answers it by bringing the
// adopted endpoints up to date with the router (a renamed tunnel's endpoint follows it, a deleted
// unused one is dropped), so the caller reads the profile AFTER it. A tunnel is listed as "not an
// exit yet" only when the server matched it to no endpoint: it matches by public key first, so a
// new tunnel that took a deleted one's interface name is offered instead of hiding behind the old
// record. Best-effort: absent CLI tools or an unreachable endpoint simply means there are none.
async function discoverTunnels() {
  try {
    const dv = (await api.get("/api/vpn/discover")) || {};
    nativeGone = {}; // not before: a look that failed says nothing about a tunnel known to be gone
    discoverFailed = dv.discover_error || "";
    tunnelTruthAt = Date.now(); // the health poll need not ask again for a while (C5-02)
    (dv.missing || []).forEach(m => { nativeGone[m.endpoint_id] = m; });
    discoveredVpns = dv.vpns || [];
    const removed = dv.removed || [];
    if (removed.length) {
      toast(t("Removed {0}: deleted on the router", removed.map(m => m.name || m.endpoint_id).join(", ")), "ok");
    }
    return { tunnels: (dv.vpns || []).filter(tn => !tn.adopted), error: dv.discover_error || "" };
  } catch (e) {
    discoverFailed = e.message;
    return { tunnels: [], error: "" };
  }
}

// discoverHint says a partial look out loud: without it a tunnel the router failed to report reads
// exactly like one it does not have.
function discoverHint(err) {
  return el("div", { class: "hint", style: "padding:6px 10px" },
    t("Could not read every tunnel from the router: {0}", err));
}

function exitRank(item) {
  if (item.kind === "native") return 5;
  const e = item.ep;
  // Switched off by the user is a choice, not a problem: never counted as needing attention, even
  // when its tunnel is also gone. One status per connection, in this order: off, not on the router,
  // then the health monitor (which already reports a gone tunnel down, health/notrunning.go).
  if (!e.enabled) return 4;
  if (nativeGone[e.id]) return 0;
  const h = healthMap[e.id];
  if (h && h.state === "down") return 0;
  if (!h || h.state === "unknown" || !h.probes) return 1;
  return 2;
}

// A rule is a bundle of matchers, not a kind/value pair — it may carry domains, suffixes, a geosite,
// a geoip, CIDRs and ports at once. Name it after what it actually matches, leading with the first
// non-empty matcher and counting the rest, so two rules aimed at the same exit stay distinguishable.
function ruleSummary(r) {
  const fields = [
    ["domain", r.domain], ["suffix", r.domain_suffix], ["geosite", r.geosite],
    ["geoip", r.geoip], ["ip", r.ip_cidr], ["port", r.port],
  ].filter(([, v]) => v && v.length);
  if (!fields.length) return r.id || t("rule");
  const [label, vals] = fields[0];
  const extra = fields.reduce((n, [, v]) => n + v.length, 0) - 1;
  return label + " " + vals[0] + (extra ? " +" + extra : "");
}

function exitPanelFor(item) {
  const panel = el("div", { class: "insp-panel" });
  if (!item) {
    panel.appendChild(el("div", { class: "insp-empty" }, t("Select a connection to see its details.")));
    return panel;
  }

  if (item.kind === "native") {
    const tn = item.tn;
    panel.appendChild(el("div", { class: "insp-head" },
      el("div", { class: "insp-title" }, tn.name || tn.iface),
      el("div", { class: "insp-pills" },
        el("span", { class: "badge" }, tn.type),
        tn.active
          ? el("span", { class: "pill st ok", title: t("Recent handshake — the tunnel is carrying traffic") }, el("span", { class: "dot" }), t("up"))
          : el("span", { class: "pill st muted", title: t("No recent handshake") }, el("span", { class: "dot" }), t("idle")),
        tn.full_tunnel ? el("span", { class: "pill", title: t("Routes all traffic (0.0.0.0/0)") }, t("full tunnel")) : null)));
    panel.appendChild(el("div", { class: "insp-sub" },
      el("span", { class: "badge proto external" }, t("OS tunnel")),
      el("span", { class: "addr" }, "⇄ " + tn.iface)));
    panel.appendChild(el("div", { class: "insp-note" },
      t("Managed by the router's own VPN client. WayHop can use it as it is, with no keys to enter again.")));
    panel.appendChild(el("div", { class: "insp-acts" },
      el("button", { class: "btn btn-primary", onclick: async () => {
        try {
          const got = await api.post("/api/vpn/adopt", { iface: tn.iface });
          if (got && got.id) selectedExitId = got.id;
          // Adopting moves one row from "not an exit yet" to a real exit — a change to this list and
          // nothing else. route() would empty the page to a skeleton and re-fetch for it, which reads
          // as the whole panel reloading; rebuild just the list instead.
          if (!await refreshConnectionsInPlace()) { await reread(); route(); }
          const ep = got && findEndpoint(got.id);
          toast(t("Added {0}", tn.name || tn.iface), "ok", ep && !ep.enabled ? { label: t("Turn it on"), onclick: async () => {
            await toggleEndpoint(ep);
            if (ep.enabled) { connJustAdded = ep.id; connJustMany = null; } // its next step: the sites
            await refreshConnectionsInPlace();
          } } : null);
        } catch (err) { toast(err.message, "err"); }
      } }, t("Use in WayHop"))));
    return panel;
  }

  const e = item.ep;
  const isExternal = e.engine === "external";
  panel.appendChild(el("div", { class: "insp-head" },
    el("div", { class: "insp-title", title: e.name || e.id }, ufShort(e.name || e.id), pillFor(e),
      ufTechName(e) ? el("small", { class: "insp-tech" }, ufTechName(e)) : null),
    el("div", { class: "insp-pills" },
      switchEl(e.enabled, (s) => toggleEndpoint(e, s), (e.name || e.id) + switchWord(e.enabled)))));
  panel.appendChild(subMeta(e));
  // Just added: its next step sits here, in its own detail (connectionNextStep). Opening another
  // connection ends it.
  // So does a list that goes through it: the step is done.
  if (connJustAdded === e.id && !dependentsOf(e.id).some(d => d.list)) panel.appendChild(connectionNextStep(e));
  else connJustAdded = null;
  // An adopted tunnel keeps the fact of its adoption visible — it used to live on a second list
  // that no longer exists, and "why does this exit have no server address" is answered by it.
  if (isExternal && e.params && e.params.interface) {
    panel.appendChild(el("div", { class: "insp-note" },
      t("Adopted from the OS tunnel {0}.", e.params.interface)));
  }
  // Kept rather than removed because something still uses it (or it is switched on): say so, and
  // what to do, instead of rendering a healthy-looking exit that carries nothing.
  // Switched off, a missing tunnel is not a problem yet: said quietly, not in red.
  const gone = nativeGone[e.id];
  if (gone && e.enabled) {
    panel.appendChild(el("div", { class: "insp-note", style: "color:var(--err)" }, gone.deleted
      ? t("The router no longer has this tunnel. Use Replace tunnel to point this connection at the new one, or delete it here.")
      : t("This tunnel is not running on the router right now.")));
    // The way out sits next to the problem. WayHop cannot start a tunnel the router owns, so the
    // actions are the ones it has: ask the router again, or point the connection at another tunnel.
    panel.appendChild(el("div", { class: "insp-fix" },
      el("button", { class: "btn btn-sm", type: "button", onclick: async ev => {
        const b = ev.currentTarget; b.disabled = true;
        if (!await refreshConnectionsInPlace()) route();
        if (discoverFailed) toast(t("Could not read every tunnel from the router: {0}", discoverFailed), "err");
        else toast(nativeGone[e.id] ? t("Still not running on the router") : t("{0} is running again", e.name || e.id), nativeGone[e.id] ? "err" : "ok");
      } }, t("Check again")),
      gone.deleted ? replaceTunnelButton(e) : null));
  } else if (gone) {
    panel.appendChild(el("div", { class: "hint" }, t("Switched off. Its tunnel is not on the router either.")));
  }
  if (isExternal && !e.enabled) {
    panel.appendChild(el("div", { class: "hint", style: "margin-top:6px" },
      t("OS-managed tunnel — switch it on to route through it")));
  } else {
    panel.appendChild(statsLine(e));
    // The last speed measurement, small and muted: an old figure is context, not state.
    // Live (data-tp-live): "Measuring…" while a run goes, then the new figure, kept on the card.
    const tpLine = el("div", { class: "insp-tp hint", "data-tp-live": "1" });
    tpLine._tpLive = () => {
      const n = tpNote(e.id), d = state.throughput, run = d && d.tunnels && d.tunnels[e.id];
      tpLine.hidden = !n && !(run && run.running);
      tpLine.replaceChildren(t("Last speed test") + ": ", run && run.running ? t("Measuring…") + (run.live_mbps ? " " + t("{0} Mbit/s", tpMbps(run.live_mbps)) : "") : (tpSpan(e.id) || "—"));
    };
    tpLine._tpLive();
    panel.appendChild(tpLine);
    panel.appendChild(exitTrafficBlock(e));
  }
  // The cause line carries the fault in the shared words (exitState) and, for a missing engine, the
  // one-click way to Components.
  if (!isExternal) panel.appendChild(causeLine(e));
  // The usual cure a month later, where the fault is said and not only in "More": the provider replaced
  // the server, and a second connection in place of this one would carry no list. Live, with the cause.
  if (!isExternal && e.engine !== "byedpi") {
    const box = el("div", { "data-live": "1", style: "margin-top:8px" }, el("div", { class: "hint" }, t("If your provider gave you a new file or link, put it here: your lists keep working.")),
      el("button", { class: "btn btn-sm", type: "button", style: "margin-top:6px", onclick: () => openUpdateFrom(e) }, t("Update from a file or link")));
    box._live = () => {
      const st = exitState(e.id), core = (state.health || {}).singbox || {};
      box.hidden = st.kind !== "down" || !!st.fix || tunnelStopped(e.id) || core.running === false && foGroupNeedsCore({ members: [e.id] }, 1);
    };
    box._live();
    panel.appendChild(box);
  }
  panel.appendChild(stoppedBlock(e));

  const deps = dependentsOf(e.id);
  const depBox = el("div", { class: "insp-deps" },
    el("div", { class: "insp-deps-t" }, t("Depended on by")));
  if (!deps.length) {
    depBox.appendChild(el("div", { class: "insp-deps-none" },
      t("No list uses this connection yet."), " ", connJustAdded === e.id ? "" : chooseSitesLink("")));
    // The same offer once the card is closed, or when the other one dies while this one waits unused.
    const box = el("div", { "data-live": "1", hidden: "", style: "margin-top:8px" });
    let shown = null;
    box._live = () => {
      const old = !e.enabled || panel.querySelector(".conn-next [data-take]") ? null : deadBefore(e.id, [e.id]);
      if ((old && old.id) === shown) return;
      shown = old && old.id;
      box.hidden = !old;
      box.replaceChildren(...(old ? [el("div", { class: "hint", style: "margin-bottom:6px" }, takeText(old, e.id)), takeButton(old, e.id)] : []));
    };
    box._live();
    depBox.appendChild(box);
  } else {
    deps.forEach(d => depBox.appendChild(el("div", { class: "insp-dep" + (d.weak ? " weak" : "") },
      el("span", { class: "insp-dep-i", "aria-hidden": "true" }, d.icon),
      d.list || d.group
        ? el("a", { class: "insp-dep-l", href: d.list ? "#routing" : "#failover", title: d.list ? t("Open this list on the Routing page") : t("Open its details"),
          onclick: ev => { ev.preventDefault(); dashOpenItem(d.list || d.group, !!d.list); } }, d.label)
        : el("span", { class: "insp-dep-l" }, d.label),
      el("span", { class: "insp-dep-n" }, d.note))));
    // A dependency that can fail over elsewhere is a different risk from one that cannot, and the
    // difference is the whole reason to look before switching an exit off.
    // The verdict waits for health (C4-01): before the first answer every member reads as "still being
    // checked", which counted as somewhere to switch, so the first render promised a fallback that the
    // next one took back. Live: repainted with the health tick (data-live, refreshPills).
    const sum = el("div", { class: "insp-deps-sum", "data-live": "1" });
    const born = Date.now();
    sum._live = () => {
      const now = dependentsOf(e.id);
      const groupIds = now.filter(d => d.group).map(d => d.group);
      // A member the monitor has not read yet is unknown for a few ticks, not for ever.
      const pending = !lastHealthOK || Date.now() - born < 20000 && groupIds.some(gid => (findGroup(gid) || { members: [] }).members.some(m => m !== e.id && exitState(m).kind === "checking"));
      // A group listing other members whose members are all down has nowhere to switch (C3-02).
      const stuck = now.filter(d => d.stuck);
      const hard = now.filter(d => !d.weak).length;
      sum.style.color = !pending && stuck.length ? "var(--err)" : "";
      sum.textContent = pending && groupIds.length ? t("Checking whether there is somewhere to switch…")
        : stuck.length ? t("Nowhere to switch: the other members of {0} are not working either.", stuck.map(d => "«" + d.label + "»").join(", "))
          : hard === 0 ? t("All of these can switch to another connection.")
            : hard === 1 ? t("One of these has no other connection to switch to.")
              : t("{0} of these have no other connection to switch to.", hard);
    };
    sum._live();
    depBox.appendChild(sum);
  }
  // How this tunnel reaches its own server (WG-family tunnels only), then what depends on it.
  const pathSec = ufPathSection(e);
  if (pathSec) panel.appendChild(pathSec);
  panel.appendChild(depBox);

  // One primary action (Test, "does it work"), Edit beside it, the rest in "More" (Delete keeps its
  // confirmation in delEndpoint).
  // "Test" is the one test: the connection's delay, and for a tunnel that reaches its server through
  // other connections also the tunnel test (packet sizes, loss), drawn in the path section.
  panel.appendChild(el("div", { class: "insp-acts" },
    el("button", { class: "btn btn-primary", "aria-label": t("Test") + " " + (e.name || e.id),
      title: pathSec ? t("Connects through it now and measures the delay; with a path to its server, also tests that path") : t("Connects through it now and measures the delay"),
      onclick: ev => { testEndpoint(e, ev.currentTarget); if (pathSec && pathSec._test) pathSec._test(); } }, t("Test")),
    el("button", { class: "btn", "aria-label": t("Edit") + " " + (e.name || e.id), onclick: () => openEditEndpoint(e) }, t("Edit")),
    foMoreMenu(e.name || e.id,
    el("button", { class: "btn", "aria-label": t("Check config {0}", e.name || e.id), title: t("Looks for mistakes in the settings without connecting"), onclick: ev => checkEndpointConfig(e, ev.currentTarget) }, t("Check config")),
    isExternal || e.engine === "byedpi" ? null
      : el("button", { class: "btn", "aria-label": t("Update from a file or link") + " " + (e.name || e.id), title: t("The provider gave you a new file or link for this connection"), onclick: () => openUpdateFrom(e) }, t("Update from a file or link")),
    // The download speed through this one tunnel; the row beside its latency shows the result.
    // An exit that cannot run (its engine is missing) has nothing to measure: the button says so
    // instead of measuring nothing.
    e.enabled ? (exitState(e.id).fix
      // The reason is inside the disabled item, with no second "Install" link of its own in the menu
      // (C3-07: a bare "Install" between the items read as "install this connection"); the detail
      // above already carries Install beside the cause.
      // title "": the tip tpButton sets ("Downloads up to 100 MB…") would otherwise stay on a button
      // that cannot measure, since disabledWithReason only fills an empty title with the reason.
      ? disabledWithReason(Object.assign(tpButton("tunnel", e.id, "btn", e.name || e.id), { _tpLive: () => {}, title: "" }),
        t("Cannot measure: {0}", exitState(e.id).reason))
      : tpButton("tunnel", e.id, "btn", e.name || e.id)) : null,
    isExternal ? replaceTunnelButton(e) : null,
    el("button", { class: "btn btn-danger", "aria-label": t("Delete") + " " + (e.name || e.id), onclick: () => delEndpoint(e) }, t("Delete")))));
  return panel;
}

// tunnelStopped: the router has the tunnel WayHop made for this connection, and does not run it.
const tunnelStopped = id => (healthMap[id] || {}).cause_id === "tunnel-stopped" && exitState(id).kind === "down";
// stoppedBlock is under the fault of a connection that is down: that its sites open past it meanwhile, and
// the button that starts a tunnel stopped on the router.
function stoppedBlock(e) {
  const box = el("div", { "data-live": "1", style: "margin-top:8px" });
  let shown = null;
  box._live = () => {
    const past = exitState(e.id).kind === "down" && !!(failoverState.past || {})[e.id], stopped = tunnelStopped(e.id);
    if (shown === past + "|" + stopped) return;
    shown = past + "|" + stopped;
    box.hidden = !past && !stopped;
    box.replaceChildren(past ? el("div", { class: "hint field-warn", style: "margin-bottom:6px" }, t("What is sent through this connection goes through your provider now.")) : "",
      stopped ? el("button", { class: "btn btn-sm btn-primary", type: "button", onclick: ev => startTunnel(e, ev.currentTarget) }, t("Start the tunnel")) : "");
  };
  box._live();
  return box;
}
// What the daemon says of a tunnel that did not start (tunnelstart.go), beside the network service's codes.
const TUNNEL_START_WHY = [L("the router gives no reason"), L("it is disabled in the router's network settings")];
async function startTunnel(e, btn) {
  btn.disabled = true;
  btn.textContent = t("Starting…");
  try {
    await api.post("/api/endpoints/" + encodeURIComponent(e.id) + "/start", {});
    // The tunnel shakes hands with its server on the first packet: the test sends it.
    await testEndpoint(e);
  } catch (err) {
    const why = err.message || "";
    toast(t("The tunnel did not start: {0}", TUNNEL_START_WHY.includes(why) ? t(why) : errSaid(why)), "err");
  }
  btn.disabled = false;
  btn.textContent = t("Start the tunnel");
}

// exitTrafficBlock is what this connection carried in the last 5 minutes, hour and day, with the
// average and the busiest minute (ten minutes for the day), from the in-memory history of the daemon
// (GET /api/traffic/history). A fold: read when it is opened, then with the health tick (data-live)
// at most once a minute while it stays open, so choosing a row reads nothing. Opened once, it opens
// again for the next connection chosen. A bar per minute shows the last hour.
let TRAFFIC_OPEN = false;
function exitTrafficBlock(e) {
  // Styled here, not in styles.css: this chunk loads with the page, the stylesheet with every page.
  const box = el("details", { class: "insp-traffic", "data-live": "1", style: "margin-top:10px" });
  const body = el("div");
  box.append(el("summary", { class: "insp-deps-t", style: "cursor:pointer" }, t("Traffic")), body);
  let at = 0, busy = false;
  const paint = h => {
    const minute = t("The busiest minute"), ten = t("The busiest ten minutes");
    const rows = [[t("{0} min", 5), h.m5, minute], [t("{0} h", 1), h.h1, minute], [t("{0} h", 24), h.h24, ten]];
    const since = h.since && Date.now() - h.since < 24 * 3600 * 1000 ? fmtClock(h.since) : "";
    body.replaceChildren();
    if (!h.h24 || !h.h24.bytes) {
      body.appendChild(el("div", { class: "hint" }, since ? t("Nothing through it since {0}.", since) : t("Nothing through it in the last 24 hours.")));
      return;
    }
    const grid = el("div", { class: "insp-traffic-grid", style: "display:grid;grid-template-columns:repeat(4,auto);justify-content:start;gap:2px 16px;align-items:baseline;font-size:var(--fs-small)" });
    rows.forEach(([label, w, peakIs]) => {
      w = w || {};
      grid.append(el("span", { style: "color:var(--ink-3)" }, label),
        el("span", { style: "font-variant-numeric:tabular-nums" }, fmtBytes(w.bytes || 0)),
        el("span", { class: "hint" }, t("avg {0}", fmtRate(w.avg || 0))),
        el("span", { class: "hint", title: peakIs }, t("peak {0}", fmtRate(w.peak || 0))));
    });
    body.appendChild(grid);
    const mins = Array.isArray(h.minutes) ? h.minutes : [];
    const top = Math.max(1, ...mins);
    const spark = el("div", { role: "img", "aria-label": t("The last hour, a bar per minute"),
      style: "display:flex;align-items:flex-end;gap:1px;height:28px;margin:8px 0 4px" });
    mins.forEach(b => spark.appendChild(el("span", { style: "flex:1 1 0;min-width:1px;background:var(--accent);opacity:.6;border-radius:1px 1px 0 0;height:" + Math.max(b ? 4 : 0, Math.round(b / top * 100)) + "%" })));
    body.appendChild(spark);
    if (since) body.appendChild(el("div", { class: "hint" }, t("Counted since {0}: the history is kept in memory and starts over when WayHop restarts.", since)));
  };
  const load = async () => {
    if (busy || Date.now() - at < 60000) return;
    busy = true; at = Date.now();
    try { paint(await api.get("/api/traffic/history?id=" + encodeURIComponent(e.id))); }
    catch (_) { body.replaceChildren(); }
    finally { busy = false; }
  };
  box.addEventListener("toggle", () => { TRAFFIC_OPEN = box.open; if (box.open) load(); });
  box._live = () => { if (box.open) load(); };
  if (TRAFFIC_OPEN) box.open = true; // its toggle event reads it
  return box;
}

// A row says two live things — the dot and the trailing note — and both change without the list
// being rebuilt: the health tick moves latency every 5 s, and switching an exit off stages
// `enabled` on the profile object in place. Written once at construction they kept the answer the
// row was born with, so an exit switched on and applied still read "off" until the page was
// reloaded. They are written here instead, from the same source, and repainted by paintExitsList.
function paintExitRow(row, item) {
  let dotCls = "muted", note = "";
  if (item.kind === "native") { dotCls = item.tn.active ? "native" : "native idle"; note = t("not used yet"); }
  else {
    // One vocabulary with the detail, the group cards and the Dashboard (exitState). A tunnel the
    // router reports gone is down with that reason; the health feed already says so (notrunning.go),
    // and the discovery read here only answers sooner.
    const e = item.ep, gone = nativeGone[e.id], st = exitState(e.id);
    if (st.kind === "off") { dotCls = "muted"; note = st.short; }
    // One short note for every down row, the reason on hover (C3-11: the long form here squeezed the
    // name to "Amn…" while the other down rows said "not working").
    else if (gone) { dotCls = "err"; note = t("not working"); row.title = t("Not working: {0}", gone.deleted ? t("deleted on the router") : t("not running on the router")); }
    // The full cause belongs in the panel, where there is room for it and for its suggested fix; the
    // row keeps the short form plus the reason on hover.
    else if (st.kind === "down") { dotCls = "err"; note = st.short; row.title = st.text; }
    else if (st.kind === "ok") { dotCls = st.cls; note = st.short; row.title = ""; }
    else note = st.short;
  }
  const dot = row.querySelector(".insp-dot");
  if (dot) dot.className = "insp-dot " + dotCls;
  // The last speed measurement rides after the latency: "192 ms · ↓ 19.6 Mbit/s · 14:02". Nothing is
  // added for a tunnel that was never measured; a stale figure is dimmed; a failed attempt says why
  // on hover.
  // The row is name, state and delay; the last speed measurement and its age live on the detail card.
  const tp = null;
  const key = note + "\n" + (tp ? tp.text + "\n" + tp.title + (tp.stale ? "s" : "") : "");
  const meta = row.querySelector(".insp-row-m");
  if (meta && meta._key !== key) {
    meta._key = key;
    meta.textContent = note;
    if (tp) meta.append(note ? " · " : "", tpSpan(item.ep.id));
    row.classList.toggle("tp", !!tp); // the longer note takes its own line, so the name keeps its width
  }
}

// paintExitsList repaints every row of the exits list plus the header verdict derived from the same
// ranks. It touches one class and one text node per row, so the nodes — and whatever has keyboard
// focus — stay alive; rebuilding the list to say the same thing is what the render deliberately
// avoids (see selectExit). A no-op anywhere but the connections page.
//
// The rows are looked up on every call rather than through the pillNodes() cache: this render
// awaits the profile and native-VPN discovery before it inserts anything, so a health tick landing
// in that window caches an EMPTY list for the generation and the cache only rebuilds on the next
// navigation — measured here as rows that never repainted at all. One querySelectorAll over a
// handful of rows is not worth that failure mode.
function paintExitsList() {
  const rows = document.querySelectorAll("[data-exit-row]");
  if (!rows.length) return;
  rows.forEach(row => {
    const item = row._exitItem;
    if (!item) return;
    paintExitRow(row, item);
  });
  // The state chips above the list count from the same exitState the rows just painted. "Needing
  // attention" used to be a pill here that looked like a filter and was not (A-06); it is now the
  // "Not working" chip, and a connection still being checked for the first time is not counted.
  if (connCounts) connCounts();
}

// ── Connections list: search, state filter and bulk selection (UI review cycle 2, wave 6: A-06, A-10) ──
// The view (search text + state chip) lives in the address, "#connections?st=down&q=nl", written with
// replaceState so typing adds no history entries, and read back on every build so Back to the page
// and an in-place refresh both return to it. The selection is kept by id across in-place refreshes.
// Every row is in exactly one state chip, so the chips add up to All (wave 7): a connection checked for
// the first time is "Not checked yet" and a router tunnel that is not a connection here is "Not used yet".
// Those two show only while they hold a row (or are the chosen filter), so a settled list keeps three.
const CONN_STATES = [["all", "All"], ["ok", "Working"], ["down", "Not working"], ["off", "Switched off"],
  ["checking", L("Not checked yet")], ["native", L("Not used yet")]];
const CONN_STATES_OPTIONAL = new Set(["checking", "native"]);
const connSel = new Set();
let connCounts = null;   // repaints the chip counts (set by the live list, called by paintExitsList)
let connEscKey = null;   // the live list's Escape handler, so a rebuilt list replaces it, never stacks

function connViewFromHash() {
  const p = new URLSearchParams((location.hash.split("?")[1]) || "");
  const st = p.get("st");
  return { st: CONN_STATES.some(s => s[0] === st) ? st : "all", q: p.get("q") || "" };
}
function connViewToHash(v) {
  if (!/^#connections(\?|$)/.test(location.hash || "")) return;
  const p = new URLSearchParams();
  if (v.st !== "all") p.set("st", v.st);
  if (v.q.trim()) p.set("q", v.q.trim());
  const want = "#connections" + (p.toString() ? "?" + p.toString() : "");
  if (location.hash !== want) history.replaceState(null, "", want);
}

// connStateOf sorts a row into a chip, in exitState's words: a tunnel the router lost is not working;
// one checked for the first time ("checking") and a tunnel that is not an exit yet are in All only.
function connStateOf(item) {
  if (item.kind !== "exit") return "native";
  const e = item.ep, st = exitState(e.id);
  if (st.kind === "off") return "off";
  if (nativeGone[e.id] || st.kind === "down" || st.kind === "silent") return "down";
  return st.kind === "ok" ? "ok" : "checking";
}
// connChipCounts counts the rows per chip. Every chip starts at 0 from CONN_STATES, so a chip is never
// missing a number, and All is the number of rows. A row whose state has no chip is a bug (the live
// Keenetic list said "All 8" over chips adding to 6: two router tunnels fell through a chip map that
// had no key for them) and is reported on the console rather than silently left out.
function connChipCounts(items, stateOf) {
  const c = Object.fromEntries(CONN_STATES.map(([k]) => [k, 0]));
  items.forEach(it => {
    const s = stateOf(it);
    if (s === "all" || !Object.prototype.hasOwnProperty.call(c, s)) console.error("conn chip: no chip for state", s, it && it.id);
    else c[s]++;
  });
  c.all = items.length;
  return c;
}
// connHay is what the search looks in: name, server, protocol and interface.
function connHay(item) {
  if (item.kind !== "exit") return [item.tn.name, item.tn.iface, item.tn.type].join(" ").toLowerCase();
  const e = item.ep, p = e.params || {};
  return [e.name, e.id, e.server, e.protocol, e.engine, p.interface, ufTechName(e)].filter(Boolean).join(" ").toLowerCase();
}

// connListControls builds the search + chips toolbar, the batch bar and the row checkboxes for one
// build of the list. items are the list's rows in order; getPanel answers the detail panel on screen.
// Returns { top, selectAll, shown, wrapRow(item, row), panelChanged(panel), start() }.
// onVisible(rows) is told which rows a filter change left on screen, so the detail can follow it (C3-03).
function connListControls(items, getPanel, onVisible) {
  const view = connViewFromHash();
  const wraps = new Map();
  const ids = new Set(items.filter(it => it.kind === "exit").map(it => it.id));
  for (const id of Array.from(connSel)) if (!ids.has(id)) connSel.delete(id);
  let busy = false;

  const search = el("input", { type: "search", class: "conn-search", value: view.q, "data-nodirty": "",
    placeholder: t("Search: name, server, protocol, interface"), "aria-label": t("Search connections") });
  const chips = el("div", { class: "sx-facets", role: "group", "aria-label": t("Show connections") });
  const chipNodes = {};
  CONN_STATES.forEach(([key, label]) => {
    const n = el("span", { class: "conn-chip-n" });
    const b = el("button", { class: "btn btn-sm sx-facet conn-chip", type: "button", "data-conn-st": key,
      "aria-pressed": view.st === key ? "true" : "false" }, t(label), " ", n);
    b._n = n;
    b.addEventListener("click", () => { view.st = key; apply(); });
    chipNodes[key] = b;
    chips.appendChild(b);
  });
  search.addEventListener("input", () => { view.q = search.value; apply(); });
  const shown = el("span", { class: "conn-shown" });
  const none = el("div", { class: "conn-none", hidden: "" },
    emptyBlock(t("No connection matches this filter."), { label: t("Show all"), onclick: () => { view.st = "all"; view.q = ""; search.value = ""; apply(); search.focus(); } }));

  // The batch bar: what is selected, the actions for all of it, and the way out (T3, T4).
  const selectAll = el("input", { type: "checkbox", class: "insp-pick-cb", "aria-label": t("Select all shown connections") });
  const barCount = el("span", { class: "conn-bulk-n" });
  const barStatus = el("span", { class: "hint conn-bulk-st", role: "status", "aria-live": "polite" });
  const act = (label, fn, cls) => el("button", { class: "btn btn-sm" + (cls ? " " + cls : ""), type: "button", onclick: () => { if (!busy) fn(); } }, label);
  const acts = [
    act(t("Switch on"), () => connBulkEnable(Array.from(connSel), runner)),
    act(t("Switch off"), () => connBulkDisable(Array.from(connSel), runner)),
    act(t("Add to group…"), () => connBulkAddToGroup(Array.from(connSel))),
    act(t("Delete"), () => connBulkDelete(Array.from(connSel), runner), "btn-danger"),
  ];
  const cancel = act(t("Cancel"), () => { connSel.clear(); sync(); }, "btn-ghost");
  const bar = el("div", { class: "conn-bulk", hidden: "", role: "region", "aria-label": t("Selected connections") },
    barCount, ...acts, cancel, barStatus);
  const top = el("div", { class: "conn-top" },
    el("div", { class: "conn-tools" }, search, chips), bar);
  // A phone has no Esc key (C3-12): there the way out is the Cancel button on the batch bar.
  const coarse = window.matchMedia && window.matchMedia("(pointer: coarse)").matches;
  const batchNote = el("div", { class: "hint conn-batch-note" }, coarse
    ? t("Actions for one connection are off while connections are selected. Tap Cancel to clear the selection.")
    : t("Actions for one connection are off while connections are selected. Esc clears the selection."));

  // runner walks the selection one item at a time with the same endpoints a single change uses,
  // saying where it is; it stops at the first refusal and answers how far it got.
  const runner = async (word, list, step) => {
    busy = true;
    [...acts, cancel, selectAll].forEach(b => { b.disabled = true; });
    let done = 0;
    try {
      for (const id of list) {
        barStatus.textContent = t("{0}: {1} of {2}…", word, done + 1, list.length);
        try { await step(id); } catch (err) { return { done, failed: id, err }; }
        done++;
      }
      return { done };
    } finally {
      busy = false;
      barStatus.textContent = "";
      [...acts, cancel, selectAll].forEach(b => { b.disabled = false; });
    }
  };

  const visibleIds = () => items.filter(it => it.kind === "exit" && wraps.get(it.id) && !wraps.get(it.id).hidden).map(it => it.id);
  const sync = () => {
    const n = connSel.size, vis = visibleIds();
    const allOn = vis.length > 0 && vis.every(id => connSel.has(id));
    selectAll.checked = n > 0 && allOn;
    selectAll.indeterminate = n > 0 && !allOn;
    selectAll.disabled = busy || !vis.length;
    barCount.textContent = tn("{0} selected|{0} selected", n);
    bar.hidden = n === 0;
    document.querySelectorAll("[data-connsel]").forEach(cb => { cb.checked = connSel.has(cb.getAttribute("data-connsel")); });
    // Row actions are off in batch mode (T3): the detail panel is inert, and says why.
    const panel = getPanel();
    if (panel) {
      panel.inert = n > 0;
      panel.classList.toggle("insp-batch", n > 0);
      if (n > 0 && batchNote.parentNode !== panel) panel.prepend(batchNote);
      if (!n) batchNote.remove();
    }
  };
  selectAll.addEventListener("change", () => {
    const vis = visibleIds();
    if (selectAll.checked) vis.forEach(id => connSel.add(id)); else vis.forEach(id => connSel.delete(id));
    sync();
  });

  const counts = () => {
    const c = connChipCounts(items, connStateOf);
    Object.entries(chipNodes).forEach(([k, b]) => {
      b._n.textContent = String(c[k]);
      if (CONN_STATES_OPTIONAL.has(k)) b.hidden = c[k] === 0 && view.st !== k;
      // The problem chip is the one coloured when it has something in it (D5); the word says it too.
      b.classList.toggle("conn-chip-warn", k === "down" && c.down > 0);
    });
  };
  // A health tick recounts the chips but does not re-filter: rows do not vanish under the pointer.
  // The filter applies when the operator changes it.
  const apply = () => {
    const needle = view.q.trim().toLowerCase();
    let n = 0;
    const visible = [];
    items.forEach(it => {
      const w = wraps.get(it.id);
      if (!w) return;
      const vis = (view.st === "all" || connStateOf(it) === view.st) && (!needle || connHay(it).includes(needle));
      w.hidden = !vis;
      if (vis) { n++; visible.push(it); }
      else connSel.delete(it.id); // a change never reaches a row the operator cannot see
    });
    Object.entries(chipNodes).forEach(([k, b]) => { b.setAttribute("aria-pressed", k === view.st ? "true" : "false"); b.classList.toggle("on", k === view.st); });
    counts(); // an optional chip left empty by this change of filter hides again
    shown.textContent = n < items.length ? t("{0} of {1} shown", n, items.length) : "";
    none.hidden = n > 0;
    connViewToHash(view);
    if (onVisible) onVisible(visible);
    sync();
  };

  const wrapRow = (it, row) => {
    let pick;
    if (it.kind === "exit") {
      const cb = el("input", { type: "checkbox", class: "insp-pick-cb", "data-connsel": it.id, "aria-label": t("Select {0}", it.full || it.label) });
      cb.checked = connSel.has(it.id);
      cb.addEventListener("change", () => { if (cb.checked) connSel.add(it.id); else connSel.delete(it.id); sync(); });
      pick = el("label", { class: "insp-pick" }, cb);
    } else pick = el("span", { class: "insp-pick", "aria-hidden": "true" });
    const w = el("div", { class: "insp-item" }, pick, row);
    wraps.set(it.id, w);
    return w;
  };

  const start = () => {
    connCounts = counts;
    if (connEscKey) document.removeEventListener("keydown", connEscKey);
    connEscKey = ev => {
      if (!top.isConnected) { document.removeEventListener("keydown", connEscKey); connEscKey = null; return; }
      if (busy || ev.ctrlKey || ev.metaKey || ev.altKey || document.querySelector(".modal-backdrop")) return;
      const tgt = ev.target;
      const typing = tgt && (tgt.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(tgt.tagName));
      // Keyboard for the list (review cycle 4, C4-06): "/" jumps to the search, Delete asks to delete
      // the selection (the same confirm the batch bar's Delete shows), Esc clears the selection.
      if (ev.key === "/" && !typing) { ev.preventDefault(); search.focus(); search.select(); return; }
      if (ev.key === "Delete" && !typing && connSel.size) { ev.preventDefault(); connBulkDelete(Array.from(connSel), runner); return; }
      if (ev.key !== "Escape" || !connSel.size) return;
      ev.preventDefault();
      connSel.clear(); sync();
    };
    document.addEventListener("keydown", connEscKey);
    counts();
    apply();
  };
  return { top, selectAll, shown, none, wrapRow, panelChanged: () => sync(), start };
}

// connAfterBatch reloads what a batch changed and clears the selection it acted on.
async function connAfterBatch() {
  connSel.clear();
  await reread();
  if (!await refreshConnectionsInPlace()) route();
}
// connStopped says where a batch stopped and how far it got before that.
function connStopped(res, total, action) {
  const name = nameOf(res.failed) || res.failed;
  toast(t("Stopped at «{0}»: {1}. Done before it: {2} of {3}.", name, (res.err && res.err.message) || "", res.done, total), "err", action);
}
function connApplyBusy() {
  if (typeof applyInFlight !== "undefined" && applyInFlight) { toast(t("Apply in progress — finish it first"), "err"); return true; }
  return false;
}

async function connBulkEnable(ids, run) {
  if (connApplyBusy()) return;
  const off = ids.filter(id => { const e = findEndpoint(id); return e && !e.enabled; });
  if (!off.length) { toast(t("The selected connections are already on"), "info"); return; }
  const res = await run(t("Switching on"), off, id => api.post("/api/endpoints/" + encodeURIComponent(id), { enabled: true }, 0, "PATCH"));
  await connAfterBatch();
  if (res.failed) { connStopped(res, off.length); return; }
  afterFix("connection");
  const doneIds = off.slice(0, res.done);
  toast(tn("{0} connection switched on|{0} connections switched on", res.done), "ok", { label: t("Undo"), onclick: async () => {
    try { for (const id of doneIds) await api.post("/api/endpoints/" + encodeURIComponent(id), { enabled: false }, 0, "PATCH"); }
    catch (err) { toast(err.message, "err"); }
    await connAfterBatch();
  } });
}

// connBulkDisable: what points at the selection is named first, since switching off parks it; Undo
// puts the connections back on and every group, list and rule they changed back as it was (the same
// path as one switch-off's Undo, undoDisable, for the whole set at once).
async function connBulkDisable(ids, run) {
  if (connApplyBusy()) return;
  const on = ids.filter(id => { const e = findEndpoint(id); return e && e.enabled; });
  if (!on.length) { toast(t("The selected connections are already off"), "info"); return; }
  const deps = [];
  on.forEach(id => dependentsOf(id).forEach(d => deps.push((nameOf(id) || id) + " → " + d.label + " (" + d.note + ")")));
  if (deps.length && !await modalConfirm(t("What points at them stops routing until you give it an exit. Groups lose these members."),
    { danger: true, title: tn("Switch {0} connection off?|Switch {0} connections off?", on.length),
      okLabel: tn("Switch {0} connection off|Switch {0} connections off", on.length),
      dependents: deps, dependentsTitle: t("These point at them:") })) return;
  // One snapshot of everything the set touches, taken before any of it changes.
  const kinds = { groups: "id", lists: "id", rules: "id", carriers: "id", dnsServers: "tag", dnsRules: "id" };
  const before = {}, seen = new Set(), left = {};
  Object.keys(kinds).forEach(k => { before[k] = []; });
  on.forEach(id => {
    const s = exitRefsSnapshot(id);
    Object.keys(kinds).forEach(k => s[k].forEach(o => { const key = k + ":" + o[kinds[k]]; if (!seen.has(key)) { seen.add(key); before[k].push(o); } }));
    left[id] = s.groups;
  });
  const res = await run(t("Switching off"), on, async id => {
    const base = "/api/endpoints/" + encodeURIComponent(id);
    try { await api.post(base, { enabled: false }, 0, "PATCH"); }
    catch (err) {
      if (!deps.length || !err.data || err.data.code !== "ENDPOINT_IN_USE") throw err;
      await api.post(base + "?detach=1", { enabled: false }, 0, "PATCH");
    }
  });
  const doneIds = on.slice(0, res.done);
  doneIds.forEach(id => rememberMemberships(id, left[id])); // switching one back on offers its groups again
  await connAfterBatch();
  if (res.failed) { connStopped(res, on.length); return; }
  toast(tn("{0} connection switched off|{0} connections switched off", res.done), "ok", { label: t("Undo"), onclick: async () => {
    try {
      for (const id of doneIds) await api.post("/api/endpoints/" + encodeURIComponent(id), { enabled: true }, 0, "PATCH");
      await restoreExitRefs(before);
      doneIds.forEach(forgetMemberships);
      toast(t("Put back as it was"), "ok");
    } catch (err) { toast(t("Could not undo everything: {0}", err.message), "err"); }
    await connAfterBatch();
  } });
}

// exitRefsSnapshotMany is exitRefsSnapshot for several exits at once, each object copied once and
// before anything changes; a carried connection that is itself being deleted comes back as one.
function exitRefsSnapshotMany(ids) {
  const set = new Set(ids), seen = new Set();
  const out = { groups: [], lists: [], rules: [], carriers: [], dnsServers: [], dnsRules: [] };
  ids.forEach(id => {
    const s = exitRefsSnapshot(id);
    Object.keys(out).forEach(k => (s[k] || []).forEach(o => {
      const key = k + ":" + (o.id || o.tag);
      if (seen.has(key) || (k === "carriers" && set.has(o.id))) return;
      seen.add(key); out[k].push(o);
    }));
  });
  return out;
}

// connBulkDelete deletes after one confirmation that names every connection and what uses them, and
// offers Undo like a single delete. It said "This cannot be undone" because a deleted connection's keys
// were taken to be gone; the profile snapshot holds them, and a single delete's Undo already used it.
async function connBulkDelete(ids, run) {
  if (connApplyBusy()) return;
  const eps = ids.map(findEndpoint).filter(Boolean);
  if (!eps.length) return;
  // One connection is the row's own delete (C5-27): singular text, the same confirm and its Undo.
  if (eps.length === 1) { await delEndpoint(eps[0]); return; }
  // A group whose every member is selected would be left empty, which the server refuses for its last
  // member (raw `group "x" has no other members` stopped the batch, U-F11). One member of each such
  // group is left out of the batch and named, with the way to delete it (its own delete asks for a
  // replacement, U-A9).
  const sel = new Set(eps.map(e => e.id));
  const keep = new Map(); // endpoint id -> names of the groups it is kept for
  ((state.profile && state.profile.groups) || []).forEach(g => {
    const m = g.members || [];
    if (!m.length || !m.every(id => sel.has(id))) return;
    const k = m.find(id => keep.has(id)) || m[m.length - 1];
    if (!keep.has(k)) keep.set(k, []);
    keep.get(k).push(g.name || g.id);
  });
  const keptLines = [...keep].map(([id, gs]) => t("«{0}» is kept so that {1} is not left without a connection. Delete it on its own to pick a replacement, or delete that group first.",
    nameOf(id) || id, gs.map(n => "«" + n + "»").join(", ")));
  const doEps = eps.filter(e => !keep.has(e.id));
  if (!doEps.length) { keptLines.forEach(m => toast(m, "info")); return; }
  const names = doEps.map(e => e.name || e.id);
  const deps = [];
  doEps.forEach(e => dependentsOf(e.id).forEach(d => deps.push((e.name || e.id) + " → " + d.label + " (" + d.note + ")")));
  const shownNames = names.slice(0, 8).join(", ") + (names.length > 8 ? " " + t("and {0} more", names.length - 8) : "");
  if (!await modalConfirm(shownNames + "\n\n" + (deps.length
    ? t("They are also removed from their groups; lists, rules and resolvers that use them are left without an exit until you give them one.")
    : t("Nothing else uses them.")) + " " + t("Undo is offered right after.") + (keptLines.length ? "\n\n" + keptLines.join("\n") : ""),
  { danger: true, title: tn("Delete {0} connection?|Delete {0} connections?", doEps.length),
    okLabel: tn("Delete {0} connection|Delete {0} connections", doEps.length),
    dependents: deps, dependentsTitle: t("Also uses them:") })) return;
  const list = doEps.map(e => e.id);
  // Taken before the first delete: the connections and everything that names them (one snapshot, so a
  // group holding two of them comes back with both).
  const snaps = doEps.map(e => JSON.parse(JSON.stringify(e))), before = exitRefsSnapshotMany(list);
  // Where each one stood: Undo puts them back there (appended, only the order differed from what was
  // applied, and the panel said "awaiting apply" with nothing to review or discard).
  const at = new Map((state.profile.endpoints || []).map((e, i) => [e.id, i]));
  const res = await run(t("Deleting"), list, async id => {
    const base = "/api/endpoints/" + encodeURIComponent(id);
    try { await api.del(base); }
    catch (err) {
      if (!err.data || err.data.code !== "ENDPOINT_IN_USE") throw err;
      await api.del(base + "?detach=1"); // the confirmation above listed what is left without an exit
    }
  });
  await connAfterBatch();
  // Undo for the first n of the batch. Each connection is put back on its own: a deleted connection is
  // new to the daemon, so one stored before a check existed (a Reality link imported without its key)
  // can be refused, and in one shared try that refusal cost every later connection and all the
  // references theirs. What names a connection that did not come back stays as the delete left it.
  const undo = n => ({ label: t("Undo"), onclick: async () => {
    const mine = snaps.slice(0, n), failed = new Map();
    // In the order they stood, each into its old place.
    for (const s of mine.slice().sort((a, b) => at.get(a.id) - at.get(b.id))) {
      const ep = Object.assign({}, s); delete ep._rev;
      try { await api.post("/api/endpoints?at=" + at.get(s.id), ep); } catch (err) { failed.set(s.id, err.message); }
    }
    let refErr = "";
    try { await restoreExitRefs(refsWithout(before, new Set(failed.keys()))); } catch (err) { refErr = err.message; }
    await reread(); route();
    const nm = s => s.name || s.id, back = mine.filter(s => !failed.has(s.id)).map(nm);
    if (failed.size || refErr) {
      toast(t("Could not undo everything for {0}: {1}", (failed.size ? mine.filter(s => failed.has(s.id)).map(nm) : back).join(", "),
        [...new Set(failed.values())].concat(refErr || []).join("; ")), "err");
    } else toast(t("{0} is back as it was", back.join(", ")), "ok");
  } });
  // A batch that stopped midway has deleted the ones before the stop: they get the Undo the
  // confirmation promised, on the message that says where it stopped.
  if (res.failed) { connStopped(res, list.length, res.done ? undo(res.done) : null); return; }
  toast(tn("{0} connection deleted|{0} connections deleted", res.done), "ok", undo(snaps.length));
  keptLines.forEach(m => toast(m, "info"));
}

// refsWithout is a references snapshot minus what cannot be put back while the connections in gone
// (ids) are missing: a group keeps its other members; a list, a rule, a carried path or a resolver
// that pointed at one of them is left as the delete parked it.
function refsWithout(before, gone) {
  if (!gone.size) return before;
  const keep = id => !gone.has(id);
  const servers = (before.dnsServers || []).filter(sv => keep(sv.detour) && keep(String(sv.endpoint || "").trim()));
  const tags = new Set(servers.map(sv => sv.tag));
  return {
    groups: before.groups.map(g => Object.assign({}, g, { members: (g.members || []).filter(keep) })).filter(g => g.members.length),
    lists: before.lists.filter(l => keep(l.outbound) && keep(l.download_via) && (l.candidates || []).every(keep)),
    rules: before.rules.filter(r => keep(r.outbound)),
    carriers: (before.carriers || []).filter(o => ((o.carrier && o.carrier.paths) || []).every(keep)),
    dnsServers: servers,
    dnsRules: (before.dnsRules || []).filter(r => tags.has(r.server)),
  };
}

// connGroupGuess is the group a new connection most likely belongs in: the one whose members share
// its protocol or its region (a country code or flag in the name), else the first "fastest" group,
// else the first group. Groups that already hold it are skipped. null when there is none.
function connGroupGuess(ep) {
  const groups = ((state.profile && state.profile.groups) || []).filter(g => !(g.members || []).includes(ep.id));
  if (!groups.length) return null;
  const region = s => {
    const out = new Set();
    String(s || "").replace(/[\u{1F1E6}-\u{1F1FF}]{2}/gu, m => { out.add(m); return m; });
    (String(s || "").match(/\b[A-Z]{2}\b/g) || []).forEach(m => out.add(m));
    return out;
  };
  const mine = region(ep.name);
  let best = null, bestScore = 0;
  groups.forEach(g => {
    let score = 0;
    (g.members || []).map(findEndpoint).filter(Boolean).forEach(m => {
      if (m.protocol && m.protocol === ep.protocol) score += 1;
      region(m.name).forEach(r => { if (mine.has(r)) score += 2; });
    });
    region(g.name).forEach(r => { if (mine.has(r)) score += 2; });
    if (score > bestScore) { best = g; bestScore = score; }
  });
  return best || groups.find(g => g.type === "urltest") || groups[0];
}

// connAddToGroup puts ids into group gid in one save. A switched-off connection cannot be a member,
// so those are left out and named. Undo restores the members the group had.
async function connAddToGroup(gid, ids) {
  const g = findGroup(gid);
  if (!g) return false;
  const had = (g.members || []).slice();
  const off = ids.map(findEndpoint).filter(e => e && !e.enabled);
  const add = ids.filter(id => { const e = findEndpoint(id); return e && e.enabled && !had.includes(id); });
  if (!add.length) {
    toast(off.length ? t("Switched-off connections cannot join a group: {0}", off.map(e => e.name || e.id).join(", ")) : t("Already in «{0}»", g.name || g.id), "info");
    return false;
  }
  try { await api.post("/api/groups", Object.assign({}, g, { members: had.concat(add) }), ifMatch(g)); }
  catch (err) { toast(err.message, "err"); return false; }
  await reread();
  // Ticked connections the group already held were left out without a word: "1 connection added" for
  // two ticked read as one of them lost.
  const already = ids.filter(id => had.includes(id)).map(id => nameOf(id) || id);
  toast(tn("{0} connection added to «{1}»|{0} connections added to «{1}»", add.length, g.name || g.id)
    + (already.length ? ". " + t("Already in it: {0}", already.join(", ")) : "")
    + (off.length ? ". " + t("Left out, switched off: {0}", off.map(e => e.name || e.id).join(", ")) : "")
    // A group's members wait for Apply, as the Undo toasts on Routing say (it read as done).
    + ". " + t("Saved. Takes effect after «Review and apply»."), "ok",
  { label: t("Undo"), onclick: async () => {
    const cur = findGroup(gid);
    try { if (cur) await api.post("/api/groups", Object.assign({}, cur, { members: had }), ifMatch(cur)); }
    catch (err) { toast(err.message, "err"); }
    await reread();
    if (!await refreshConnectionsInPlace()) route();
  } });
  return true;
}

// connPickGroup asks which group, preselecting the likely one. Resolves the group id or null.
function connPickGroup(ids, title) {
  const groups = (state.profile && state.profile.groups) || [];
  if (!groups.length) {
    return modalConfirm(t("There is no exit group yet. Create one on Exit groups, then add these connections to it."),
      { title, okLabel: t("Open Exit groups") }).then(go => { if (go) location.hash = "#failover"; return null; });
  }
  const first = findEndpoint(ids[0]);
  const guess = first ? connGroupGuess(first) : null;
  return new Promise(resolve => {
    let answered = false;
    const done = v => { if (answered) return; answered = true; back.close(); resolve(v); };
    // A group already holding every selected connection that can go in is marked and cannot be
    // picked (C3-09: it was offered, and the answer came after submit as "Already in …"). The note
    // about switched-off connections shows only when the selection has one.
    const onIds = ids.filter(id => { const e = findEndpoint(id); return e && e.enabled; });
    const full = g => onIds.length > 0 && onIds.every(id => (g.members || []).includes(id));
    const sel = el("select", { class: "inp", id: "conn-group-pick", "data-nodirty": "" },
      groups.map(g => el("option", { value: g.id, disabled: full(g) ? "" : null },
        (g.name || g.id) + " · " + (full(g) ? t("all of them are in it already") : tn("{0} member|{0} members", (g.members || []).length)))));
    const open = groups.filter(g => !full(g));
    if (guess && !full(guess)) sel.value = guess.id;
    else if (open.length) sel.value = open[0].id;
    const ok = el("button", { class: "btn btn-primary", type: "button", onclick: () => done(sel.value) }, t("Add to group"));
    const hasOff = onIds.length < ids.length;
    const body = el("div", {}, el("div", { class: "field" }, el("label", { for: "conn-group-pick" }, t("Group")), sel),
      hasOff ? el("div", { class: "hint" }, t("Switched-off connections are left out: a group cannot hold them.")) : null,
      !open.length ? el("div", { class: "hint" }, t("Every group already holds all of these connections.")) : null);
    if (!open.length) ok.disabled = true;
    const back = modal({ title, body,
      footer: el("div", { style: "display:flex;gap:10px;justify-content:flex-end" },
        el("button", { class: "btn", type: "button", onclick: () => done(null) }, t("Cancel")), ok) });
    back.onDismiss = () => done(null);
  });
}

async function connBulkAddToGroup(ids) {
  const gid = await connPickGroup(ids, tn("Add {0} connection to a group|Add {0} connections to a group", ids.length));
  if (!gid) return;
  if (await connAddToGroup(gid, ids)) {
    connSel.clear();
    if (!await refreshConnectionsInPlace()) route();
  }
}

function exitRow(item, onPick) {
  const sel = item.id === selectedExitId;
  const row = el("div", { class: "insp-row" + (sel ? " sel" : "") + (item.kind === "native" ? " native" : ""), role: "button", tabindex: "0",
    "data-exit-row": item.id,
    "aria-label": t("Inspect {0}", item.label), "aria-current": sel ? "true" : null });
  const pick = () => {
    if (item.id === selectedExitId) return;
    onPick(item);
  };
  row.addEventListener("click", pick);
  row.addEventListener("keydown", ev => {
    if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); pick(); return; }
    // Up/Down/Home/End move between the shown rows (C4-06); a filtered-out row is skipped.
    if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(ev.key)) return;
    const rows = [...document.querySelectorAll("[data-exit-row]")].filter(r => r.offsetParent !== null);
    const at = rows.indexOf(row);
    const to = ev.key === "Home" ? 0 : ev.key === "End" ? rows.length - 1 : at + (ev.key === "ArrowDown" ? 1 : -1);
    if (to < 0 || to >= rows.length || to === at) return;
    ev.preventDefault();
    rows[to].focus();
  });

  // item.ep is the live endpoint inside state.profile, so a staged on/off flip is visible from the
  // row without threading the change through the render that built it.
  row._exitItem = item;
  row.append(
    el("span", { class: "insp-dot muted", "aria-hidden": "true" }),
    el("span", { class: "insp-row-n", title: item.full || null }, item.label,
      item.sub ? el("small", { class: "insp-row-sub" }, item.sub) : null),
    el("span", { class: "insp-row-m" }));
  paintExitRow(row, item);
  return row;
}

// dependentLabel turns one server-reported dependent into something an operator recognises. The
// kinds come from the API and are stable; an unknown one still shows its name rather than nothing.
function dependentLabel(d) {
  const kinds = {
    routing_list: t("routing list"),
    download_via: t("routing list (list download)"),
    rule: t("rule"),
    dns_detour: t("DNS server"),
    dns_server: t("DNS server"),
    group_member: t("exit group"),
    sole_member_of: t("exit group"),
  };
  return (kinds[d.kind] || d.kind) + " " + (d.name || d.id);
}

// askDependentsChoice offers the two ways forward when something still routes through a connection:
// move those references to another exit, or go ahead and leave them parked with no exit.
//
// The old flow simply refused and told the operator to "repoint it first" — without saying what to
// repoint to, and revealing one blocker at a time. Both choices are done server-side in a single
// revision so no half-repointed profile is ever published.
//
// Deleting an exit and switching one off ask this question of the same dependent set for the same
// reason (a disabled endpoint is not emitted as an outbound either), and the server answers both the
// same way — so they share this dialog and differ only in the words on its two buttons.
// ONE question and ONE action: "what happens to them" is a choice in a list (move to an exit, straight
// to the WAN where offered, or leave them without one), and the red button does the thing. It used to
// be four buttons side by side (Cancel, Move and delete, Send to WAN, Delete and leave) whose
// consequences overlapped and could only be told apart by reading all four.
function askDependentsChoice(name, dependents, replacements, words) {
  return new Promise(resolve => {
    let answered = false;
    const done = v => { if (answered) return; answered = true; back.close(); resolve(v); };
    const list = el("ul", { style: "margin:8px 0 16px 18px;padding:0" });
    // Only what points at this exit DIRECTLY needs an answer (C3-04). A group it is a member of just
    // loses it and keeps its other members: said as information, with no choice to make. A group it
    // is the ONLY member of (sole_member_of) is left with nothing, so that one does need the choice.
    // The server names a group this exit is the ONLY member of as "group_member" too (U-A9): it is
    // told apart here from the profile, said as it is, and needs the choice like any direct reference.
    // Such a group cannot be left empty: only a connection (deleting) or a connection or group
    // (switching off) can take its place, so the WAN, block and "leave them" choices go away.
    const soleOf = d => {
      if (d.kind === "sole_member_of") return true;
      if (d.kind !== "group_member" || !words.self) return false;
      const g = findGroup(d.id);
      return !!g && (g.members || []).every(m => m === words.self);
    };
    const sole = dependents.filter(soleOf);
    const needs = dependents.filter(d => d.kind !== "group_member" || soleOf(d));
    dependents.forEach(d => list.appendChild(el("li", {}, dependentLabel(d),
      soleOf(d) ? el("span", { class: "hint" }, " · " + t("it is the only member: the group gets the connection picked below"))
        : d.kind === "group_member" ? el("span", { class: "hint" }, " · " + t("keeps its other members")) : null)));
    // The choices: straight to the WAN, block, or another connection, each once (G3-04: "direct" and
    // "block" also came as "Move them to direct"/"Move them to block"); working connections first,
    // one that does not work marked so; then leaving them without an exit.
    // Radio choices, each with one line saying what the traffic of those rules and lists then does
    // (G4-03: "Block them" and "Leave them without an exit" read the same in a list). Radio names are
    // unique per dialog. Where direct and block are both offered (deleting a group), those two and "to a
    // connection" are the three choices; "leave without an exit" stays only where block is not offered
    // or for a connection's delete/switch-off.
    askDependentsChoice.seq = (askDependentsChoice.seq || 0) + 1;
    const rname = "dep-choice-" + askDependentsChoice.seq;
    const reps = replacements || [];
    const hasDirect = !sole.length && !!(words.direct || reps.includes("direct")), hasBlock = !sole.length && reps.includes("block");
    // A switched-off connection is shown but cannot be picked (U-A8, U-B6): moving things to it
    // leaves them on an exit that is not emitted, and Apply refuses the profile.
    const conns = reps.filter(r => r !== "direct" && r !== "block")
      .filter(r => !sole.length || !words.soleNeedsConn || findEndpoint(r))
      .map(r => { const ep = findEndpoint(r); return { r, off: !!(ep && !ep.enabled), down: ["down", "off"].includes(exitState(r).kind) }; })
      .sort((a, b) => (a.off - b.off) || (a.down - b.down));
    const connSel = el("select", { class: "inp", "aria-label": t("Connection to move them to"), style: "margin-top:4px" },
      ...conns.map(c => el("option", { value: c.r, disabled: c.off || null },
        (nameOf(c.r) || c.r) + (c.off ? " · " + t("switched off") : c.down ? " · " + t("not working") : ""))));
    const pickable = conns.filter(c => !c.off);
    const radios = [];
    const opt = (value, label, consequence, extra) => {
      const r = el("input", { type: "radio", name: rname, value });
      radios.push(r);
      return el("label", { class: "check dep-opt" }, r, el("span", {}, label,
        el("small", { class: "hint", style: "display:block" }, consequence), extra || null));
    };
    const opts = [];
    if (hasDirect) opts.push(opt("to:direct", words.direct || t("Send them straight to the WAN (direct)"),
      t("Their traffic leaves through the router's own internet, unprotected.")));
    if (hasBlock) opts.push(opt("to:block", t("Block them"),
      t("Their traffic is dropped: those sites stop opening until you give them another exit.")));
    if (pickable.length) opts.push(opt("to:conn", t("Move them to a connection"),
      t("Their traffic goes through the connection picked here."), connSel));
    if (!sole.length && !(words.direct && hasBlock)) opts.push(opt("detach", words.anyway, words.hint));
    const choice = el("fieldset", { class: "field dep-choice", style: "border:0;padding:0;margin:0" },
      el("legend", { style: "font-weight:600;margin-bottom:6px" }, t("What happens to them")), ...opts);
    // Prefer a working connection when there is one; else the first choice offered.
    const firstOk = pickable.find(c => !c.down) || (sole.length ? pickable[0] : null);
    if (firstOk) connSel.value = firstOk.r;
    else if (pickable.length) connSel.value = pickable[0].r;
    const first = radios.find(r => r.value === (firstOk ? "to:conn" : "")) || radios[0];
    if (first) first.checked = true;
    connSel.addEventListener("change", () => { const r = radios.find(x => x.value === "to:conn"); if (r) r.checked = true; });
    const picked = () => {
      const r = radios.find(x => x.checked);
      if (!r || r.value === "detach") return { detach: true };
      return { replace: r.value === "to:conn" ? connSel.value : r.value.slice(3) };
    };
    // Nothing can take the place of a sole member: say what to do instead of offering a refusal.
    const stuck = sole.length && !pickable.length;
    const body = el("div", {},
      el("p", { style: "margin:0 0 6px" }, words.lead || t("{0} still routes traffic for:", name)),
      list,
      words.note ? el("p", { class: "hint", style: "margin:0 0 12px" }, words.note) : null,
      stuck ? el("p", { class: "hint full", role: "status" }, t("No other switched-on connection can take its place in {0}. Delete that group first, or add another connection to it.",
        sole.map(d => d.name || d.id).join(", "))) : needs.length ? choice : null);
    const cancel = el("button", { class: "btn", type: "button", onclick: () => done(null) }, t("Cancel"));
    const okBtn = el("button", { class: "btn btn-danger", type: "button", "data-confirm-ok": "1",
      onclick: () => done(!needs.length ? { detach: true } : picked()) }, words.confirm);
    if (stuck) okBtn.disabled = true;
    const back = modal({
      title: words.title,
      body,
      footer: el("div", { style: "display:flex;gap:10px;justify-content:flex-end" }, cancel, okBtn),
    });
    back.onDismiss = () => done(null);
  });
}

// connectionNextStep: a new connection carries nothing until something points at it. Its detail opens
// with a card that says so and offers the one real step: choose the sites that go through it. A group is
// the quiet second one, and only where there is one or two connections could make one: it led there with
// a single connection, and the person made a group that carried nothing and still had no sites chosen. It was a dialog with four equal buttons over the
// page plus a toast for the same event, and its "Open…" buttons only navigated (A-07).
let connJustAdded = null; // the id whose detail shows the card, until it is closed or another is opened
let connJustMany = null; // {ids, msg} when that was an import of several: the card then speaks of all of them
// connCouldGroup: a group is useful from two switched-on connections on.
const connCouldGroup = () => ((state.profile && state.profile.endpoints) || []).filter(e => e.enabled).length > 1;
const chooseSitesLink = cls => el("a", { class: cls, href: "#routing" }, t("Choose sites"));
let byedpiPresent = null; // whether the ByeDPI form last found its component installed (null: not checked)
// connRouterCan: OpenWrt could run WireGuard itself, without sing-box, and Settings does not say so
// (engine_plugin's router). routerRunsIt says so there: saved from here, a connection being added is not
// left behind for another page. The zones are judged in internal/server/tunnelzone.go.
// connWgLacksCore: here WireGuard is sing-box's to run, and there is none.
let connRouterCan = false, connWgLacksCore = false;
// wgReady brings what the router lacks to run WireGuard itself, on a yes (internal/server/nativewg.go), and
// says whether it now can. The restart of the network service cuts this page off for a few seconds.
const WG_FAILED = {
  room: L("There is no room for it: WireGuard needs about 1 MB of the router's storage."),
  install: L("WireGuard could not be installed. Check that the router has Internet access. If it has, its package source does not offer wireguard-tools for this firmware."),
};
async function wgReady(st) {
  const add = st.wireguard_need === "install";
  if (!await modalConfirm(add ? t("WayHop will install WireGuard (packages wireguard-tools and kmod-wireguard) from the router's package source and restart the network service. Every connection drops for a few seconds.")
    : t("WireGuard is installed, but the router has not read it yet: for that its network service has to restart. Every connection drops for a few seconds."),
  { title: t("Let the router itself run it") + "?", okLabel: add ? t("Install") : t("Restart the network service") })) return false;
  let note = null;
  try {
    await api.post("/api/native/wireguard", {});
    note = toast(add ? t("Installing WireGuard on the router. This takes up to a minute…") : t("The network service is restarting…"), "info", { keep: 4e5 });
    for (let i = 0; i < 180; i++) {
      await new Promise(r => setTimeout(r, 2000));
      let now = null;
      try { now = await api.get("/api/native/zones"); } catch (_) {} // the network is away
      if (now && now.wireguard) return true;
      if (now && !now.wireguard_busy) { toast(t(WG_FAILED[now.wireguard_failed] || L("The network service did not take WireGuard in. Reboot the router, then try again.")), "err"); return false; }
    }
    toast(t("The network service did not take WireGuard in. Reboot the router, then try again."), "err");
  } catch (e) { toast(e.message, "err"); } finally { if (note) note.remove(); }
  return false;
}
async function routerRunsIt() {
  try {
    const st = await api.get("/api/native/zones");
    const fit = (st.zones || []).filter(z => z.fits).map(z => z.name), zone = fit.includes("wan") ? "wan" : fit[0];
    if (!zone) {
      toast(t("No firewall zone here fits: it has to be closed from outside, hide the home network (masquerading) and be open to it, as the standard zone wan is."), "err");
      return false;
    }
    if (!st.wireguard && st.wireguard_need && !await wgReady(st)) return false;
    const cfg = await api.get("/api/config");
    await api.put("/api/config", Object.assign(cfg, { native_firewall_zone: zone }), { "If-Match": cfg.rev });
    connRouterCan = connWgLacksCore = false;
    toast(t("The router itself now runs WireGuard, in firewall zone {0}. Settings can change it back.", zone), "ok");
    return true;
  } catch (e) { toast(e.message, "err"); return false; }
}
// switchOnNow switches ep on unless the daemon did already, as it does with what waited for the router.
async function switchOnNow(ep) {
  await reread();
  const e = findEndpoint(ep.id);
  if (e && !e.enabled) await toggleEndpoint(e, null);
}
// letRouterRun is the button for it; then runs once it is saved.
const letRouterRun = (cls, then) => el("button", { class: cls, type: "button", onclick: async ev => {
  const b = ev.currentTarget; b.disabled = true;
  if (await routerRunsIt()) await then(); else b.disabled = false;
} }, t("Let the router itself run it"));
// coreLack is the way out beside the daemon's refusal of a connection for want of sing-box: the router
// itself where it could run it (letRouterRun in tunnelzone.go), else Components.
const noCoreHere = msg => /engine\.singbox is unavailable: sing-box is not installed/.test(msg);
const byRouter = msg => /Or let the router run it: /.test(msg);
function coreLack(msg, ep) {
  if (!noCoreHere(msg)) return null;
  if (!byRouter(msg)) return { label: t("Install it on Components"), onclick: () => { location.hash = "#updater"; } };
  return { label: t("Let the router itself run it"), onclick: async () => {
    if (!await routerRunsIt()) return;
    await switchOnNow(ep);
    if (!await refreshConnectionsInPlace()) route();
  } };
}
// deadBefore is the connection a just-added one most likely stands in for: the only one that is on, does
// not work, and has something going through it that to (a connection or a group) can take over. The
// provider's new file is added with "Add connection" more often than put into the old one, and then the
// lists stayed on the dead tunnel.
function deadBefore(to, ids) {
  const dead = to && exitState(to).kind !== "down" ? ((state.profile && state.profile.endpoints) || []).filter(e => e.enabled && !ids.includes(e.id) && exitState(e.id).kind === "down") : [];
  if (dead.length !== 1) return null;
  const b = localDisableBlockers(dead[0].id);
  return b.dependents.length && b.replacements.includes(to) ? dead[0] : null;
}
// takePlace moves what goes through old to to and switches old off, in one save.
async function takePlace(old, to) {
  const before = exitRefsSnapshot(old.id);
  try {
    await api.post("/api/endpoints/" + encodeURIComponent(old.id) + "?replace_with=" + encodeURIComponent(to), { enabled: false }, 0, "PATCH");
  } catch (err) { toast(err.message, "err"); return false; }
  rememberMemberships(old.id, before.groups);
  connJustAdded = null;
  await reread();
  if (!await refreshConnectionsInPlace()) route();
  toast(t("«{0}» is switched off. What went through it goes through «{1}» after “Review & Apply”.", takeName(old, to), nameOf(to) || to), "ok",
    { label: t("Undo"), onclick: () => undoDisable(old.id, before) });
  return true;
}
// Two connections of one name (the same server, added before names were told apart) are told by address.
const takeName = (old, to) => old.name && old.name !== nameOf(to) ? old.name : old.server ? hostPort(old.server, old.port) : old.id;
const takeText = (old, to) => t("«{0}» does not work, and your lists still go through it. One press moves them here.", takeName(old, to));
const takeButton = (old, to) => el("button", { class: "btn btn-sm btn-primary", type: "button", "data-take": "1", onclick: async ev => {
  const b = ev.currentTarget; b.disabled = true;
  if (!await takePlace(old, to)) b.disabled = false;
} }, t("Use it instead of «{0}»", takeName(old, to)));
function connectionNextStep(ep) {
  const name = ep.name || ep.id;
  const many = connJustMany && connJustMany.ids.includes(ep.id) ? connJustMany : null, ids = many ? many.ids : [ep.id];
  // A connection that cannot run yet (its engine is missing) leads with that fix (C3-08): offering a
  // group first put a connection that cannot work into a group. The group offer comes second, and
  // "Check" is gone (the detail's Test under the card is the same action).
  // A just-added connection has no health yet, so the engine question is answered from what it is:
  // a member that needs the proxy core on a router without one (foGroupNeedsCore, as the group dialog).
  let st = exitState(ep.id), coreMissing = false;
  if (!st.fix && (state.health && state.health.singbox || {}).available === false
    && (typeof foGroupNeedsCore === "function" && foGroupNeedsCore({ members: ids }, 1)
      || connWgLacksCore && ids.some(id => { const e = findEndpoint(id) || {}; return e.engine === "singbox" && e.protocol === "wireguard"; }))) {
    coreMissing = true;
    st = { reason: t("the proxy core (sing-box) is not installed"), fix: { label: t("Install sing-box"), href: "#updater", title: t("Install it on Components") } };
  }
  const broken = !st.fix && !!(state.health && state.health.singbox || {}).start_failed
    && typeof foGroupNeedsCore === "function" && foGroupNeedsCore({ members: ids }, 1);
  if (broken) st = { reason: t("sing-box does not start"), fix: { label: t("Open Components"), href: "#updater" } };
  // QA-238: a ByeDPI connection needs its own component too, which its form just found missing.
  // Naming sing-box alone sent the user to install it and Apply, only to read that ByeDPI was absent.
  if (ep.engine === "byedpi" && byedpiPresent === false && (coreMissing || !st.fix)) {
    st = { reason: coreMissing ? t("sing-box and the ByeDPI component are not installed") : t("the ByeDPI component is not installed"),
      fix: { label: t("Install"), href: "#updater", title: t("Install it on Components") } };
  }
  const off = !st.fix && !many && !ep.enabled; // nothing is missing any more: it only has to be turned on
  // Files imported into a group of their own are in one already.
  const holds = ((state.profile && state.profile.groups) || []).find(x => ids.every(id => (x.members || []).includes(id)));
  const to = many ? holds && holds.id : ep.id, old = st.fix || !ep.enabled ? null : deadBefore(to, ids);
  const card = el("div", { class: "conn-next", role: "status" },
    el("div", { class: "conn-next-t" }, many ? many.msg : t("Connection «{0}» added", name)),
    el("div", { class: "hint" }, broken ? t("Not working: {0}", st.reason)
      : off ? t("It is switched off. Turn it on, then choose which sites go through it.")
      : st.fix && !ep.enabled
      ? ep.held ? t("Saved switched off: {0}. Once that is installed, the connection goes on by itself.", st.reason)
        : t("Saved switched off: {0}. Install that first, then turn the connection on.", st.reason)
      : st.fix ? t("Cannot run yet: {0}. Install that first, then choose which sites go through the VPN.", st.reason)
      : old ? takeText(old, to)
      : many ? t("Next: choose which sites go through the VPN.") : t("Nothing goes through it yet. Next: choose which sites go through it.")));
  const acts = el("div", { class: "conn-next-acts" });
  const close = () => { connJustAdded = null; card.remove(); };
  const byItself = coreMissing && connRouterCan && !many && ep.protocol === "wireguard";
  if (byItself) acts.appendChild(letRouterRun("btn btn-sm btn-primary", async () => {
    await switchOnNow(ep);
    if (!await refreshConnectionsInPlace()) route();
  }));
  if (st.fix) acts.appendChild(el("a", { class: byItself ? "btn btn-sm" : "btn btn-sm btn-primary", href: st.fix.href, title: st.fix.title || null }, st.fix.label));
  if (off) acts.appendChild(el("button", { class: "btn btn-sm btn-primary", type: "button", onclick: async ev => {
    const b = ev.currentTarget; b.disabled = true;
    await toggleEndpoint(ep, null); // says itself why it was refused
    if (!await refreshConnectionsInPlace()) route();
  } }, t("Turn on")));
  if (old) acts.appendChild(takeButton(old, to));
  acts.appendChild(chooseSitesLink(st.fix || off || old ? "btn btn-sm" : "btn btn-sm btn-primary"));
  const second = "btn btn-sm";
  const grouped = !!holds || !!old; // taking the old one's place takes it in its groups too
  const g = grouped ? null : connGroupGuess(ep);
  if (g && ep.enabled) {
    acts.appendChild(el("button", { class: second, type: "button", onclick: async ev => {
      const b = ev.currentTarget; b.disabled = true;
      if (await connAddToGroup(g.id, ids)) {
        connJustAdded = null;
        if (!await refreshConnectionsInPlace()) route();
      } else b.disabled = false;
    } }, t("Add to group «{0}»", g.name || g.id)));
  } else if (g) {
    acts.appendChild(disabledWithReason(el("button", { class: second, type: "button" }, t("Add to group «{0}»", g.name || g.id)),
      t("It is switched off: a group cannot hold it.")));
  } else if (!grouped && connCouldGroup()) {
    acts.appendChild(el("a", { class: second, href: "#failover" }, t("Open Exit groups")));
  }
  acts.appendChild(el("button", { class: "btn btn-sm btn-ghost", type: "button", onclick: close }, t("Close")));
  card.appendChild(acts);
  return card;
}

function askDeleteDependents(name, dependents, replacements, self) {
  return askDependentsChoice(name, dependents, replacements, {
    self, soleNeedsConn: true, // a deleted sole member's group takes a connection, not a group
    title: t("Delete {0}", name),
    confirm: t("Delete «{0}»", name),
    hint: t("These keep their addresses but are switched off until you give them an exit."),
    anyway: t("Leave them without an exit"),
  });
}

// The switch-off wording. Nothing is destroyed on this path — the exit stays, off — but whatever it
// carried does stop routing, which is what the operator asked for when they clicked the switch.
function askDisableDependents(name, dependents, replacements, self) {
  // A group may not hold a switched-off member, so switching it off takes it OUT of every group it is
  // in, whatever is chosen below. That used to happen silently ("Participants: 3" became 2 and stayed
  // 2 after switching it back on); it is said here, with the way back.
  const groups = [...new Set(dependents.filter(d => d.kind === "group_member" || d.kind === "sole_member_of").map(d => d.name || d.id))];
  return askDependentsChoice(name, dependents, replacements, {
    self,
    // "still routes traffic" was said of an exit that carried nothing (0% uptime): these are the
    // things that point at it, whatever it carries now.
    lead: t("These point at {0}:", name),
    note: groups.length ? t("{0} leaves the groups {1}. Undo is offered right after, and switching it back on offers to put it back.", name, groups.join(", ")) : "",
    title: t("Switch {0} off", name),
    confirm: t("Switch «{0}» off", name),
    hint: t("These keep their addresses but stop routing until you give them an exit."),
    anyway: t("Leave them without an exit"),
  });
}

// replaceTunnelButton is "Replace tunnel", or the same button disabled with the reason when the router
// has no other tunnel to pick (the dialog used to open only to say so), with the way to make one.
function replaceTunnelButton(e) {
  const btn = el("button", { class: "btn", type: "button", "aria-label": t("Replace tunnel") + " " + (e.name || e.id),
    title: t("The tunnel died and you made a new one: point this connection at it"), onclick: () => replaceTunnel(e) }, t("Replace tunnel"));
  const others = discoveredVpns ? discoveredVpns.filter(v => v.endpoint_id !== e.id) : null;
  if (!others || others.length) return btn;
  btn.title = "";
  return disabledWithReason(btn, t("The router has no other tunnel to pick."),
    { label: t("+ Add connection"), onclick: () => openAddConnection() });
}

// replaceTunnel points an adopted connection at another tunnel the router has now: the old one died
// and a new one was made (same country, say). Rules, lists, groups and DNS keep pointing at this
// connection; only the tunnel under it changes. A record WayHop already made for the new tunnel is
// folded into this one by the daemon.
async function replaceTunnel(e) {
  let vpns = [];
  try { vpns = ((await api.get("/api/vpn/discover")) || {}).vpns || []; }
  catch (err) { toast(err.message, "err"); return; }
  const choices = vpns.filter(v => v.endpoint_id !== e.id);
  const name = e.name || e.id;
  const picked = await new Promise(resolve => {
    let answered = false;
    const done = v => { if (answered) return; answered = true; back.close(); resolve(v); };
    const list = el("div", { style: "display:flex;flex-direction:column;gap:8px;margin:10px 0" });
    choices.forEach(v => list.appendChild(el("button", { class: "btn", style: "text-align:left;display:block",
      onclick: () => done(v) },
      (v.name && v.name !== v.iface ? v.name + " · " : "") + v.iface + (v.active ? "" : " · " + t("down"))
        + (v.adopted ? " · " + t("already a connection: it will be merged into this one") : ""))));
    const body = el("div", {},
      el("p", { style: "margin:0 0 6px" }, t("Pick the tunnel that now stands in for {0}. Everything that routes through it keeps doing so.", name)),
      choices.length ? list : el("p", { class: "hint" }, t("The router has no other tunnel to pick.")));
    const back = modal({ title: t("Replace tunnel of {0}", name), body,
      footer: el("div", { style: "display:flex;justify-content:flex-end" },
        el("button", { class: "btn", onclick: () => done(null) }, t("Cancel"))) });
    back.onDismiss = () => done(null);
  });
  if (!picked) return;
  try {
    await api.post("/api/endpoints/" + encodeURIComponent(e.id) + "/replace-tunnel", { iface: picked.iface });
    await reread(); route();
    toast(t("{0} now uses {1}", name, picked.name || picked.iface), "ok");
  } catch (err) { toast(err.message, "err"); }
}

const IMPORT_FILE_KB = 256; // the daemon's importFileMax
const IMPORT_ACCEPT = ".conf,.ovpn,.json,.txt,.yaml,.yml";
const IMPORT_FILES_MAX = 50; // read in one go

// readImportFile is the text of a file to import. A file that cannot be a connection is not read at all.
async function readImportFile(f) {
  if (f.size > IMPORT_FILE_KB * 1024) throw new Error(t("The file is larger than {0} KB, more than a connection can be.", IMPORT_FILE_KB));
  try { return await f.text(); }
  catch (_) { throw new Error(t("The file could not be read.")); } // a folder, or gone since it was chosen
}

// fileLabel is a file's name as text to show. It comes from outside: direction marks and line breaks go (they
// make a name read as another), and a long one keeps its start and its end.
function fileLabel(name) {
  const s = [...String(name || "")].filter(c => !/[\p{Cc}\p{Cf}\u2028\u2029]/u.test(c));
  return s.length > 80 ? s.slice(0, 60).join("") + "…" + s.slice(-16).join("") : s.join("").trim() || "?";
}

// pickBar is the selection line under a list of data-subpick boxes (T2, A-08): a three-state "all", how many
// are ticked, and go, which is off while none is. sync brings it up to date with the list.
// also runs with every change of the ticks.
function pickBar(list, go, also) {
  const picks = () => $$("input[data-subpick]:not(:disabled)", list);
  const all = el("input", { type: "checkbox", "aria-label": t("Select all") });
  const count = el("span", { class: "hint" });
  const sync = () => {
    const b = picks(), n = b.filter(c => c.checked).length;
    all.checked = n > 0 && n === b.length;
    all.indeterminate = n > 0 && n < b.length;
    count.textContent = t("{0} of {1} selected", n, b.length);
    if (n) go.removeAttribute("disabled"); else go.setAttribute("disabled", "true");
    if (also) also();
  };
  all.addEventListener("change", () => { picks().forEach(c => { c.checked = all.checked; }); sync(); });
  return { node: el("div", { class: "sub-go", hidden: "" }, el("label", { class: "check sub-all" }, all, el("span", {}, t("All"))), count, go), sync };
}

// pickRow is one connection of such a list; note is said after it, and one already here (have) has no tick.
function pickRow(e, i, sync, have, note) {
  const cb = el("input", { type: "checkbox", value: String(i), "data-subpick": "" });
  cb.checked = !have; cb.disabled = !!have;
  cb.addEventListener("change", sync);
  return el("label", { class: "check" }, cb, el("span", { translate: "no" }, (e.name || e.id) + "  "), el("span", { class: "badge" }, e.protocol),
    e.server ? el("span", { class: "sub-host" }, hostPort(e.server, e.port)) : null, note || null);
}

// keptOff says which connections a save stored switched off, and why. The daemon names each with its reason
// ("name (protocol): reason"); one reason, such as a missing sing-box, is said once for all it holds back.
function keptOff(lines) {
  const why = new Map();
  for (const line of lines) {
    const [, name, reason] = /^([\s\S]*?) \([\w-]+\): ([\s\S]*)$/.exec(line) || [line, line, ""];
    why.set(reason, [...(why.get(reason) || []), name]);
  }
  const cores = [...why.keys()].filter(noCoreHere), router = cores.length > 0 && cores.every(byRouter);
  const said = r => noCoreHere(r) ? router ? t("sing-box is not installed. Install it on Components or let the router itself run WireGuard: they switch on by themselves then.")
      : t("sing-box is not installed. Install it on Components: they switch on by themselves then.")
    : /^(?:this host cannot|XHTTP needs|protocol )/.test(r) ? t("This router cannot run them now: the details name what is missing.") : errSaid(r);
  const node = el("span", { class: "err-human" },
    el("span", {}, t("Saved switched off: {0}.", lines.length) + " "
      + [...new Set([...why.keys()].map(said))].map(redactSecrets).join(" ")),
    el("details", { class: "err-raw" }, el("summary", {}, t("Technical details")),
      el("code", {}, redactSecrets([...why].map(([r, names]) => names.join(", ") + (r ? ": " + r : "")).join("\n")))));
  return { node, action: router ? { label: t("Let the router itself run it"), onclick: async () => { if (await routerRunsIt() && !await refreshConnectionsInPlace()) route(); } } : cores.length ? { label: t("Install it on Components"), onclick: () => { location.hash = "#updater"; } } : null };
}

// bulkAdd saves the chosen connections, and a new group of them when one is asked for, in one save, and says
// what was not taken as sent. The answer's summary is for the caller to show; ids is where each one is stored
// (another id than its own when that one was taken).
async function bulkAdd(chosen, group) {
  const r = await api.post("/api/endpoints/bulk", group ? { endpoints: chosen, group } : { endpoints: chosen });
  // The daemon stores what this host cannot carry, or what cannot load, DISABLED and says so in
  // stored_disabled (QA-028); unreported, that flip read as a silent edit of the import.
  const off = r.stored_disabled || [];
  // A link imported again updates its connection and keeps the user's edits (QA-148), so the
  // count says which: new, updated, or already as the link has it.
  r.summary = tn("Imported {0} connection|Imported {0} connections", r.added ?? r.saved)
    + (r.updated ? tn(", {0} updated|, {0} updated", r.updated) : "")
    + (r.unchanged ? tn(", {0} unchanged|, {0} unchanged", r.unchanged) : "")
    + (r.duplicates ? tn(", {0} duplicate skipped|, {0} duplicates skipped", r.duplicates) : "") + (r.errors && r.errors.length ? t(", {0} failed", r.errors.length) : "");
  if (off.length) { await errWords(); const k = keptOff(off); toast(k.node, "err", k.action); }
  if (r.notes && r.notes.length) toast(redactSecrets(r.notes.join("; ")), "info"); // e.g. an ECH config on a Reality link, not used
  r.ids = [...new Set(r.ids || chosen.map(x => x.id))].filter(Boolean);
  return r;
}

// importFilesView lists what several files hold and adds the ticked ones in one save. The files are read one
// after the other: a small router should not hold fifty at once. alive is false once the dialog has closed or
// other files were chosen; done closes the dialog as every other import does.
function importFilesView(files, done, alive) {
  const found = [], taken = files.slice(0, IMPORT_FILES_MAX);
  const status = el("div", { class: "hint", role: "status" });
  const list = el("div", { class: "checks", style: "margin-top:14px" });
  const failed = el("div", {});
  const name = el("input", { type: "text", placeholder: t("e.g. Europe") });
  const type = el("select", {},
    el("option", { value: "urltest" }, t("fastest")),
    el("option", { value: "fallback" }, t("in order")),
    el("option", { value: "selector" }, t("manual")));
  const inGroup = el("input", { type: "checkbox" });
  const groupFields = el("div", { hidden: "", style: "margin-top:12px" }, el("div", { class: "field" }, el("label", {}, t("Group name")), name),
    el("div", { class: "field" }, el("label", {}, t("Type")), type));
  inGroup.addEventListener("change", () => { groupFields.hidden = !inGroup.checked; if (inGroup.checked) name.focus(); });
  // A provider's .ovpn files ask for a login and do not hold it, one login for them all: it is asked for
  // here once, as the form asks for it after one file. Added without it they never connected.
  const noLogin = e => e.protocol === "openvpn" && e.params.auth_user_pass && !e.params.username;
  const ticked = () => $$("input[data-subpick]:checked", list).map(c => found[+c.value]);
  const user = el("input", { type: "text", autocomplete: "off" }), pass = el("input", { type: "password", autocomplete: "new-password" });
  const loginBox = el("div", { hidden: "", style: "margin-top:12px" },
    el("div", { class: "hint", style: "margin-bottom:8px" }, t("Some of these files sign in with a user name and password and do not hold them. Enter the ones from your provider: they go into each such connection.")),
    el("div", { class: "field" }, el("label", {}, "Username"), user),
    el("div", { class: "field" }, el("label", {}, "Password"), el("div", { class: "secret-row" }, pass, fReveal(pass, "Password"))));
  const go = el("button", { class: "btn btn-primary", type: "button", disabled: "true", onclick: async () => {
    if (!ticked().length || go.disabled) return;
    const login = { username: user.value.trim(), ...(pass.value && { password: pass.value }) };
    if (!checkFields([[user, login.username || !ticked().some(noLogin) ? "" : t("Enter the user name from your provider: this profile signs in with it.")],
      [name, name.value.trim() || !inGroup.checked ? "" : t("Name required")]])) return;
    const chosen = ticked().map(e => noLogin(e) ? { ...e, params: { ...e.params, ...login } } : e);
    // As a new group starts in its own dialog (groupDialog); the daemon gives it its id and members.
    const group = inGroup.checked ? { name: name.value.trim(), type: type.value, interrupt_on_switch: type.value !== "selector",
      test: { url: "http://cp.cloudflare.com/generate_204", interval: 60, tolerance: 50 } } : null;
    go.disabled = true;
    try {
      const r = await bulkAdd(chosen, group);
      if (r.group_waits) toast(t("The group «{0}» appears once these connections are switched on.", group.name), "info");
      else if (group && !r.group) toast(t("The group was not created: none of these connections is switched on."), "err");
      await done(r.summary + (r.group ? ". " + t("Created {0}", group.name) : ""), r.ids, r.added > 0);
    } catch (err) {
      go.disabled = false; // nothing was saved: the list stays for another try
      if (!fieldFromServer(err.message, [[/^A group named /, name]])) toast(redactSecrets(err.message), "err");
    }
  } }, t("Add selected"));
  const bar = pickBar(list, go, () => { loginBox.hidden = !ticked().some(noLogin); });
  const groupBox = el("div", { hidden: "", style: "margin-top:12px" }, el("label", { class: "check" }, inGroup, el("span", {}, t("Put them into one group"))), groupFields);
  const fail = (f, err) => {
    // The daemon's own reason is in the importer's English: said as an import's error, the original under it.
    const said = err.status ? friendlyImportError(err.message, null).querySelector(".ie-msg").textContent : err.message;
    const line = [el("bdi", { translate: "no" }, fileLabel(f.name)), ": " + said];
    failed.appendChild(err.status ? el("details", { class: "hint" }, el("summary", { style: "cursor:pointer" }, line), el("div", {}, redactSecrets(err.message)))
      : el("div", { class: "hint" }, line));
  };
  (async () => {
    let bad = 0;
    for (const [n, f] of taken.entries()) {
      status.textContent = t("Reading file {0} of {1}…", n + 1, taken.length);
      let r = null;
      try { r = await api.post("/api/import/file", { name: f.name, text: await readImportFile(f) }); }
      catch (err) { if (!alive()) return; bad++; fail(f, err); continue; }
      if (!alive()) return;
      r.endpoints.forEach((e, i) => {
        const from = fileLabel(f.name);
        list.appendChild(pickRow(e, found.push(e) - 1, bar.sync, r.have[i], el("span", { class: "hint" },
          r.have[i] ? t("already here as «{0}»", r.have[i]) : from.startsWith(e.name) ? "" : el("bdi", { translate: "no" }, from))));
      });
      if (r.errors.length) failed.appendChild(skippedLines(r.errors, fileLabel(f.name) + ": " + tn("{0} line skipped|{0} lines skipped", r.errors.length)));
      if (r.notes.length) failed.appendChild(skippedLines(r.notes, fileLabel(f.name) + ": " + tn("{0} note|{0} notes", r.notes.length)));
    }
    status.textContent = [found.length ? "" : t("No connections found."),
      bad ? tn("{0} file could not be imported:|{0} files could not be imported:", bad) : "",
      files.length > taken.length ? t("At most {0} files are read at once: the last {1} were left out.", taken.length, files.length - taken.length) : ""].filter(Boolean).join(" ");
    bar.node.hidden = groupBox.hidden = !found.length;
    bar.sync();
  })();
  return el("div", {}, list, loginBox, groupBox, bar.node, el("div", { style: "margin-top:12px" }, status, failed));
}

// takeFiles lets files be dropped anywhere on node: left to itself the browser opens a dropped file in
// place of the panel.
function takeFiles(node, onFiles) {
  const files = ev => !!ev.dataTransfer && [...ev.dataTransfer.types].includes("Files");
  const mark = on => { node.style.boxShadow = on ? "inset 0 0 0 3px var(--accent)" : ""; };
  node.addEventListener("dragover", ev => { if (files(ev)) { ev.preventDefault(); mark(true); } });
  node.addEventListener("dragleave", ev => { if (!node.contains(ev.relatedTarget)) mark(false); });
  node.addEventListener("drop", ev => {
    if (!files(ev)) return;
    ev.preventDefault(); mark(false);
    const got = [...ev.dataTransfer.files];
    if (got.length) onFiles(got);
  });
}

// updatePreview shows what an update from a file changes, from the daemon's dry run: the addresses, whether
// the keys are new and the other settings by name. No key is in the answer.
function updatePreview(pre) {
  const line = (text, err) => el("div", err ? { class: "field-err", role: "alert" } : { class: "hint" }, text);
  if (pre.unchanged) return line(t("The file has the settings this connection already has: there is nothing to update."));
  const moved = pre.was.protocol !== pre.now.protocol;
  const at = a => el("bdi", { translate: "no" }, [moved ? String(a.protocol || "").toUpperCase() : "", hostPort(a.server, a.port)].filter(Boolean).join(" "));
  const same = !moved && pre.was.server === pre.now.server && pre.was.port === pre.now.port;
  const kept = { pin: t("The server certificate or key you pinned stays. If the new server has another one, remove the pin in Edit."),
    host_key: t("The SSH host key you saved stays. If the new server has another one, change it in Edit."),
    login: t("The login you entered stays: the file has none.") };
  return el("div", {},
    el("div", { class: "toast info", style: "margin:0 0 12px" },
      same ? el("div", {}, t("Address") + ": ", at(pre.now), " (" + t("the same") + ")")
        : el("div", {}, t("Address") + ": ", at(pre.was), " → ", at(pre.now)),
      el("div", {}, pre.new_keys ? t("Keys: new") : t("Keys: the same")),
      pre.changed.length ? el("div", {}, t("Also changes: {0}", pre.changed.map(f => t(f)).join(", "))) : null),
    pre.problem ? el("div", { class: "field-err", role: "alert" }, errNode(redactSecrets(pre.problem))) : null,
    ...(pre.findings || []).map(f => line(f, true)),
    ...pre.kept.map(k => kept[k] ? line(kept[k]) : null),
    pre.same_server.length ? line(t("The same address is also used by {0}, with other keys. It does not change.", pre.same_server.join(", "))) : null,
    pre.problem ? null : line(t("The old address and keys are overwritten. Undo is offered right after.")));
}

// openUpdateFrom puts a new file or link into an existing connection (POST /api/endpoints/{id}/update-from):
// the daemon merges it and says what changes, and Update saves exactly the text that was previewed, at the
// revision it was previewed against.
function openUpdateFrom(e) {
  const name = e.name || e.id, path = "/api/endpoints/" + encodeURIComponent(e.id) + "/update-from";
  let gen = 0, timer = 0, shown = null;
  const out = el("div", { style: "margin-top:14px", role: "status" });
  const refusal = msg => el("div", { class: "field-err", role: "alert" }, errNode(redactSecrets(msg)));
  async function preview(text) {
    const mine = ++gen; // a newer text wins, whichever answer comes first
    clearTimeout(timer); shown = null; go.disabled = true;
    if (!text.trim()) return out.replaceChildren();
    out.replaceChildren(el("div", { class: "hint" }, t("parsing…")));
    try {
      const pre = await api.post(path, { link: text, dry_run: true });
      if (mine !== gen) return;
      shown = { text, pre };
      go.disabled = !!(pre.problem || pre.unchanged);
      out.replaceChildren(updatePreview(pre));
    } catch (err) {
      if (mine === gen) out.replaceChildren(err.status === 400 ? friendlyImportError(err.message, null) : refusal(err.message));
    }
  }
  async function save() {
    if (!shown || go.disabled) return;
    const { text, pre } = shown;
    go.disabled = true;
    try {
      // Undo puts back what was stored when the preview was made, which this page may not have loaded.
      if ((findEndpoint(e.id) || {})._rev !== pre.rev) await loadProfile();
      const cur = findEndpoint(e.id), snap = cur && cur._rev === pre.rev ? JSON.parse(JSON.stringify(cur)) : null;
      const saved = await api.post(path, { link: text }, { "If-Match": pre.rev });
      back.remove();
      await reread(); route();
      toast(t("Updated {0}", name), "ok", snap ? { label: t("Undo"), onclick: () => undoUpdate(snap, saved.rev) } : null);
    } catch (err) {
      toast(redactSecrets(err.message), "err");
      if (err.status !== 412) preview(text); // saved elsewhere since: the page reloads and closes this (handleAuthAPIError)
    }
  }
  const read = async files => {
    if (files.length > 1) return toast(t("Choose one file: a connection is updated from one."), "err");
    try { ta.value = await readImportFile(files[0]); preview(ta.value); }
    catch (err) { toast(err.message, "err"); }
  };
  const ta = el("textarea", { spellcheck: "false", autocomplete: "off", placeholder: t("Paste a vless:// / hysteria2:// / tuic:// link — or a [Interface] WireGuard / AmneziaWG config"),
    oninput: () => { shown = null; go.disabled = true; gen++; clearTimeout(timer); timer = setTimeout(() => preview(ta.value), 500); } });
  const file = el("input", { type: "file", accept: IMPORT_ACCEPT, style: "display:none",
    onchange: ev => { const f = [...ev.target.files]; ev.target.value = ""; if (f.length) read(f); } });
  const pick = el("button", { class: "btn", type: "button", onclick: () => file.click() }, t("Import file…"));
  const go = el("button", { class: "btn btn-primary", type: "button", disabled: "true", onclick: save }, t("Update"));
  const back = modal({ title: t("Update {0}", name), body: el("div", {},
      el("p", { style: "margin:0 0 10px" }, t("The new file or link gives this connection its server, keys and protocol settings. Its groups, lists, rules and DNS stay, and so does a name you gave it.")),
      el("div", { class: "field" }, el("label", {}, t("New link or configuration")), ta), pick, file, out),
    footer: [el("button", { class: "btn btn-ghost", type: "button", onclick: () => back.remove() }, t("Cancel")), go] });
  takeFiles(back, read);
  // A connection of a subscription is updated by its refresh: said before a file is looked for.
  if (e.origin) api.post(path, { link: "", dry_run: true }).catch(err => {
    if (err.status !== 409) return; // an empty text is what else it answers
    ta.disabled = pick.disabled = true; out.replaceChildren(refusal(err.message));
  });
}

// undoUpdate puts back the connection as it was before an update from a file, unless it was saved again since.
async function undoUpdate(snap, rev) {
  const name = snap.name || snap.id;
  let failed = "";
  try { await api.post("/api/endpoints", snap, { "If-Match": rev }); }
  catch (err) { failed = redactSecrets(err.message); }
  await reread(); route();
  if (failed) toast(t("Could not undo everything for {0}: {1}", name, failed), "err");
  else toast(t("{0} is back as it was", name), "ok");
}

async function delEndpoint(e) {
  const name = e.name || e.id;
  // The consequence sentence is stated only when it IS one. It used to be unconditional, so deleting
  // a connection that belongs to no group promised "it will also be removed from every failover group
  // that uses it" — measured on the demo with a freshly added trojan whose membership count was zero.
  // A warning that fires on nothing teaches the reader to skim the one that fires on something.
  //
  // When there ARE groups they are named, to the same standard as the switch-off dialog one click
  // away, which lists each dependent by name rather than counting them.
  const holding = (state.profile.groups || []).filter(g => (g.members || []).includes(e.id));
  // A group it is the ONLY member of is not "removed from": it would be left empty, so the next step
  // asks which connection takes its place (U-A9).
  const soleIn = holding.filter(g => g.members.every(m => m === e.id)).map(g => g.name || g.id);
  const inGroups = holding.filter(g => !g.members.every(m => m === e.id)).map(g => g.name || g.id);
  // The title asks the question; the body says only what follows from it (C3-10: it repeated the title).
  const msg = (inGroups.length
    ? tn("It will also be removed from this failover group: {1}.|It will also be removed from these failover groups: {1}.",
      inGroups.length, inGroups.join(", ")) + " "
    : "") + (soleIn.length
    ? t("It is the only member of {0}: next you pick the connection that takes its place there.", soleIn.join(", ")) + " "
    : "") + t("Undo is offered right after.");
  // What else uses it is split by how (C3-04): what points at it DIRECTLY gets the choice in the next
  // step (the server asks for it); what reaches it through a group is information only, and says
  // whether that group has another working member to carry it. No step is promised that will not come.
  const others = (typeof dependentsOf === "function" ? dependentsOf(e.id) : []).filter(d => d.icon !== "⇄");
  const direct = others.filter(d => d.direct);
  const lines = others.map(d => d.label + " (" + d.note + ")" + (d.direct ? ""
    : " · " + (d.weak ? t("continues through its group") : t("its group has no other working member"))));
  // A snapshot for Undo, taken before anything changes: the connection itself and every group, list
  // and rule that names it (the same restore path as a switch-off's Undo).
  const snap = JSON.parse(JSON.stringify(e)), before = exitRefsSnapshot(e.id);
  const at = (state.profile.endpoints || []).findIndex(x => x.id === e.id); // Undo puts it back here
  if (!await modalConfirm(msg, { danger: true, title: t("Delete connection {0}?", name), okLabel: t("Delete connection «{0}»", name),
    dependents: lines, dependentsTitle: direct.length ? t("Also uses it (you choose what happens to them next):") : t("Also uses it:") })) return;
  const base = "/api/endpoints/" + encodeURIComponent(e.id);
  const finish = async () => {
    await reread(); route();
    toast(t("{0} deleted", name), "ok", { label: t("Undo"), onclick: () => undoDelete(snap, before, at) });
  };
  try { await api.del(base); await finish(); return; }
  catch (err) {
    const data = err && err.data;
    if (!data || data.code !== "ENDPOINT_IN_USE") { toast(err.message, "err"); return; }
    const choice = await askDeleteDependents(name, data.dependents || [], data.replacements || [], e.id);
    if (!choice) return;
    const q = choice.detach ? "?detach=1" : "?replace_with=" + encodeURIComponent(choice.replace);
    try { await api.del(base + q); await finish(); }
    catch (err2) { toast(err2.message, "err"); }
  }
}

// undoDelete puts a deleted connection back: the connection as it was, then every group, list, rule,
// carried connection and DNS resolver it changed (C3-10, U-A7). Same order as undoDisable: a group may only hold a connection that exists.
async function undoDelete(snap, before, at) {
  const name = snap.name || snap.id;
  try {
    const ep = Object.assign({}, snap); delete ep._rev;
    // Into its old place: appended, only the order differed from what was applied, and the panel said
    // "awaiting apply" with nothing to review or discard until a needless Apply.
    await api.post("/api/endpoints" + (at >= 0 ? "?at=" + at : ""), ep);
    await restoreExitRefs(before);
  } catch (err) {
    toast(t("Could not undo everything for {0}: {1}", name, err.message), "err");
    await reread(); route();
    return;
  }
  await reread(); route();
  toast(t("{0} is back as it was", name), "ok");
}

function fInput(id, label, value, opts) {
  opts = opts || {};
  const input = el("input", { type: opts.type || "text", id, value: value != null ? String(value) : "", placeholder: opts.ph || "" });
  if (opts.type !== "password") return el("div", { class: "field" }, el("label", {}, label), input);
  return el("div", { class: "field" }, el("label", {}, label), el("div", { class: "secret-row" }, input, fReveal(input, label)));
}

// hopPortsError checks Hysteria2 hop ports as the generator reads them: ports and ranges, by commas.
function hopPortsError(v) {
  const ok = v.split(",").every(r => /^\s*\d{1,5}\s*(-\s*\d{1,5}\s*)?$/.test(r) && r.split("-").every(p => +p >= 1 && +p <= 65535));
  return ok ? "" : t("Enter a range such as 20000-50000, or several separated by commas, with ports from 1 to 65535.");
}
// fHopPorts is Hysteria2's port hopping. The core calls the server on these ports and ignores Port, so a new
// port typed above was saved and did nothing: the field says what it takes the place of.
function fHopPorts(value) {
  const field = fInputValidated("f-hop", "Hop ports (20000-50000, optional)", value, "", hopPortsError);
  const note = el("div", { class: "hint" }, t("The server is called on these ports in turn, and the port above is not used."));
  const input = field.querySelector("#f-hop"), show = () => { note.style.display = input.value.trim() ? "" : "none"; };
  input.addEventListener("input", show); show();
  field.appendChild(note);
  return field;
}

// fReveal masks a secret input and returns the Show / Hide button for beside it. QA-255: as Settings'
// secrets are (a shared screenshot carried the Trojan/Shadowsocks/Hysteria2 passwords in clear), and
// never offered to the browser's password store as the panel's own.
function fReveal(input, label) {
  input.type = "password"; input.autocomplete = "new-password"; input.spellcheck = false;
  const show = el("button", { class: "btn btn-sm reveal", type: "button" }, t("Show"));
  const say = () => { show.textContent = input.type === "text" ? t("Hide") : t("Show"); show.setAttribute("aria-label", show.textContent + " " + t(label)); };
  show.addEventListener("click", () => { input.type = input.type === "password" ? "text" : "password"; say(); });
  say();
  return show;
}

// fSecretValidated is fInputValidated for a key: masked, Show after the input (QA-256).
function fSecretValidated(id, label, value, ph, validate) {
  const f = fInputValidated(id, label, value, ph, validate), input = f.querySelector("input");
  input.after(fReveal(input, label));
  return f;
}

// fText is fInput for multi-line values: a private key, or host keys one per line.
function fText(id, label, value, ph) {
  return el("div", { class: "field" }, el("label", {}, label),
    el("textarea", { id, rows: "3", spellcheck: "false", autocomplete: "off", placeholder: ph || "", style: "font-family:var(--mono);font-size:12px" },
      value != null ? String(value) : ""));
}

function fSelect(id, label, options, value) {
  const opts = options.map(o => el("option", { value: o }, o));
  // If the stored value is not one of the known options (e.g. an SS-2022 cipher this
  // build's dropdown doesn't list, or a v2ray transport type like "quic"), inject an
  // option for it so it round-trips on save. Otherwise the browser sets selectedIndex
  // to -1 and .value to "" on an unknown value, and collect() would then silently
  // rewrite the field to "" — blanking the cipher / dropping the transport block and
  // breaking a working endpoint on any edit (even a rename).
  if (value != null && value !== "" && !options.includes(value)) {
    opts.push(el("option", { value }, value));
  }
  const sel = el("select", { id }, ...opts);
  if (value != null) sel.value = value;
  return el("div", { class: "field" }, el("label", {}, label), sel);
}

function fCheck(id, label, checked) {
  const c = el("input", { type: "checkbox", id });
  if (checked) c.setAttribute("checked", "true");
  return el("label", { class: "check" }, c, el("span", {}, label));
}

// fECH is Encrypted Client Hello (model.ECH): off, the server's config pasted (base64 as share links
// carry it, or the PEM block sing-box prints), or looked up in DNS (kept for the record's TTL). sing-box
// never runs the lookup over QUIC (hysteria2, tuic), so there only a pasted config is offered, and a
// link that asked for the lookup opens on an empty config the save asks for, not on off. The caller
// hides the box where ECH cannot apply (Reality) and calls box.sync() after; a hidden box is not read.
function fECH(E, quic) {
  E = E && E.enabled ? E : null;
  const modes = [["off", t("Off")], ["config", t("Pasted config")]].concat(quic ? [] : [["dns", t("From DNS (HTTPS record)")]]);
  const sel = el("select", { id: "f-ech" }, ...modes.map(([v, l]) => el("option", { value: v }, l)));
  const mode = !E ? "off" : E.config ? "config" : "dns";
  sel.value = modes.some(m => m[0] === mode) ? mode : "config";
  const cfg = fText("f-ech-config", t("ECH config (base64 or PEM)"), E && E.config, "AEX+DQBB…");
  const qsn = fInput("f-ech-qsn", t("Query server name (sing-box 1.13+, optional)"), E && E.query_server_name);
  const hint = el("div", { class: "hint full" }, t("The router's DNS looks the config up and keeps it for the record's TTL. Over plain DNS the name ECH hides goes out in the clear; with no answer, the connection fails."));
  const ta = cfg.querySelector("textarea");
  const box = el("div", { id: "f-ech-box" }, el("div", { class: "field" }, el("label", {}, "ECH"), sel), cfg, qsn, hint);
  box.sync = () => {
    const m = sel.value, bad = box.style.display !== "none" && m === "config" && !ta.value.trim();
    cfg.style.display = m === "config" ? "" : "none";
    qsn.style.display = hint.style.display = m === "dns" ? "" : "none";
    ta.dataset.invalid = bad ? "1" : "";
    ta.dataset.invalidLabel = bad ? t("ECH config (base64 or PEM)") : "";
    ta.dataset.invalidWhy = bad ? t("required") : "";
  };
  sel.addEventListener("change", box.sync);
  ta.addEventListener("input", box.sync);
  box.sync();
  return box;
}

// fPins is the server certificate's pins (model TLS.pin_cert_sha256): SHA-256 of the whole certificate,
// as share links carry them (pcs=, pinSHA256). A pin an older WayHop kept in params.pin_sha256 is shown
// here and kept where it is until the field is edited. sing-box checks them from 1.15, in place of the
// certificate's chain and name; the Apply review says what an older core does. A stored pin that is
// not a SHA-256 hash (such a legacy one, as its link held it) is marked but does not hold an unrelated
// save: it is kept as stored, which the daemon accepts, and the Apply review reports it.
function fPins(T, P) {
  const v = [].concat(T.pin_cert_sha256 || [], P.pin_sha256 ? [P.pin_sha256] : []).join(",");
  const box = fInputValidated("f-pins", "Server certificate pin (optional)", v, "SHA-256", x => pinListError(x) ? "SHA-256" : "");
  const inp = box.querySelector("input"), asStored = () => { if (inp.value.trim() === v) inp.dataset.invalid = ""; };
  inp.addEventListener("input", asStored);
  asStored();
  return box;
}

// fKeyPins shows the server's public-key pins (model TLS.pin_pubkey_sha256), which Set up Server adds
// beside its link (QA-138); no share link carries one, so they are seen and removed here, not typed.
// sing-box 1.13+ checks them in place of the chain whatever "Allow insecure TLS" says, so a server
// whose key changed is refused until they go. Only a connection that has one shows the box.
function fKeyPins(T) {
  const v = (T.pin_pubkey_sha256 || []).join(", ");
  if (!v) return null;
  const inp = el("input", { type: "text", id: "f-pinkeys", value: v, readonly: "readonly", style: "font-family:var(--mono);font-size:12px" });
  return el("div", { class: "field", id: "f-pinkeys-box" }, el("label", {}, t("Server public-key pin")),
    el("div", { style: "display:flex;gap:8px" }, inp,
      el("button", { type: "button", class: "btn", "aria-label": t("Remove") + " " + t("Server public-key pin"), onclick: () => { inp.value = ""; inp.dispatchEvent(new Event("input", { bubbles: true })); } }, t("Remove"))),
    el("div", { class: "hint" }, t("sing-box 1.13 and later accept the server only if its public key matches, even with insecure TLS allowed. If the server's certificate changed, remove it and clear the certificate pin too, or run Set up Server again.")));
}

// splitPins and pinListError are model.SplitPinList and model.ParsePinSHA256: pins are separated by
// commas, semicolons or white space; each is exactly 64 hex digits (':' or '-' between them allowed)
// or canonical standard base64 of 32 bytes (44 characters, padded). pinListError names the first that
// is neither, or "".
function splitPins(v) { return String(v).split(/[,;\s]+/).filter(Boolean); }
// pinHex is a pin as 64 lowercase hex digits, the stored form, whichever way it was written.
function pinHex(p) {
  const h = p.replace(/[:-]/g, "").toLowerCase();
  if (/^[0-9a-f]{64}$/.test(h)) return h;
  try { return [...atob(p)].map(c => c.charCodeAt(0).toString(16).padStart(2, "0")).join(""); } catch (e) { return p; }
}
function pinListError(v) {
  return splitPins(v).find(p => {
    const h = p.replace(/[:-]/g, "");
    if (/^[0-9a-f]+$/i.test(h)) return h.length !== 64;
    try { return !(/^[A-Za-z0-9+\/]{43}=$/.test(p) && btoa(atob(p)) === p); } catch (e) { return true; }
  }) || "";
}

// echValue reads fECH's controls into tls.ech: null when the box is absent or hidden (the caller keeps
// what the connection carried), undefined for off. A pasted PEM block or a wrapped value becomes the
// bare base64 body, in the standard alphabet the model stores.
function echValue() {
  const box = document.getElementById("f-ech-box");
  if (!box || box.style.display === "none") return null;
  const v = id => document.getElementById(id).value.trim();
  const m = v("f-ech");
  if (m === "config") return { enabled: true, config: v("f-ech-config").replace(/-----[^-]*-----/g, "").replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/") };
  if (m === "dns") return v("f-ech-qsn") ? { enabled: true, query_server_name: v("f-ech-qsn") } : { enabled: true };
  return undefined;
}

// fMux is multiplex (model.Multiplex, sing-mux) on vless, vmess, trojan and shadowsocks: off, or a
// protocol, the pool, padding and TCP Brutal. A connection without one starts at h2mux with 4
// connections of at least 4 streams, since with no pool sing-mux reuses only an idle connection and
// each concurrent stream dials its own. The hints say what the server must run: a sing-box inbound
// refuses multiplexed connections unless multiplex is on in it (mihomo always takes them), Xray (3x-ui,
// Marzban) drops every one, Vision does not reach the multiplexed streams, and TCP Brutal needs the
// server's kernel module. TCP Brutal holds one connection, so while it is ticked the pool is hidden and
// not saved (the daemon refuses a pool beside it). The switch and the protocol carry "Multiplex" in
// their accessible names: the dialog has the connection's own Protocol too. collect() reads it with
// box.value(), which keeps an imported default protocol ("") unless another is picked, so an untouched
// save changes nothing.
function fMux(M, flow) {
  M = M || {};
  const B = M.brutal || {}, fresh = !M.enabled;
  const num = (id, label, v) => el("div", { style: "min-width:0" }, fInput(id, label, v || "", { type: "number" }));
  const grid = (...kids) => el("div", { style: "display:grid;grid-template-columns:repeat(auto-fit,minmax(96px,1fr));gap:10px" }, ...kids);
  const on = fCheck("f-mux", t("Enabled"), M.enabled), br = fCheck("f-mux-brutal", "TCP Brutal", B.enabled);
  const rates = el("div", {}, grid(num("f-mux-up", t("Upload, Mbps"), B.up_mbps), num("f-mux-down", t("Download, Mbps"), B.down_mbps)),
    el("div", { class: "hint" }, t("TCP Brutal needs Linux on the server, its tcp-brutal module and Brutal in the inbound; otherwise every connection fails.")));
  const vision = el("div", { class: "hint" }, t("Vision does not reach the multiplexed streams."));
  const pool = grid(num("f-mux-maxc", t("Max connections"), fresh ? 4 : M.max_connections), num("f-mux-mins", t("Min streams"), fresh ? 4 : M.min_streams),
    num("f-mux-maxs", t("Max streams"), M.max_streams));
  const body = el("div", {}, fSelect("f-mux-proto", t("Protocol"), ["h2mux", "smux", "yamux"], M.protocol || "h2mux"),
    pool, fCheck("f-mux-pad", t("Padding"), M.padding), br, rates, vision,
    el("div", { class: "hint" }, t("The server needs multiplex switched on in its sing-box inbound, or mihomo; Xray, 3x-ui and Marzban servers drop every connection.")));
  const box = el("div", { id: "f-mux-box" }, el("div", { class: "card-title", style: "margin:16px 0 8px" }, t("Multiplex")), on, body);
  const q = sel => box.querySelector(sel);
  q("#f-mux").setAttribute("aria-label", t("Multiplex") + " " + t("Enabled"));
  q("#f-mux-proto").setAttribute("aria-label", t("Multiplex") + " " + t("Protocol"));
  const sync = () => {
    const brutal = q("#f-mux-brutal").checked;
    body.style.display = q("#f-mux").checked ? "" : "none";
    rates.style.display = brutal ? "" : "none";
    pool.style.display = brutal ? "none" : "";
    vision.style.display = flow && /vision/.test(flow.value) ? "" : "none";
  };
  box.value = () => {
    if (!q("#f-mux").checked) return undefined;
    const v = id => q("#" + id).value.trim(), n = id => parseInt(v(id), 10) || 0;
    const m = { enabled: true }, proto = v("f-mux-proto");
    if (proto !== "h2mux" || M.protocol) m.protocol = proto;
    if (q("#f-mux-pad").checked) m.padding = true;
    if (q("#f-mux-brutal").checked) m.brutal = { enabled: true, up_mbps: n("f-mux-up"), down_mbps: n("f-mux-down") };
    else [["f-mux-maxc", "max_connections"], ["f-mux-mins", "min_streams"], ["f-mux-maxs", "max_streams"]].forEach(([id, k]) => { if (n(id)) m[k] = n(id); });
    return m;
  };
  box.addEventListener("change", sync);
  if (flow) flow.addEventListener("input", sync);
  sync();
  return box;
}

// fHWID is the subscription's x-hwid (competitor gap 25): off, WayHop's own random ID (the daemon makes
// it once and keeps it apart, so off and a custom ID never lose it: a new one takes another device
// slot), or the operator's own, which the daemon refuses unless Remnawave would read it. box.show(s)
// takes {hwid, generated_hwid} as a fetch answers them, box.load(s) the stored ones unless the operator
// already chose; box.body() is its part of POST /api/subscription, empty until either, so a tab whose
// config failed to load cannot switch a working ID off. The ID field is named by the label and the
// mode ("HWID Custom"), and both controls are described by the hint.
function fHWID() {
  let stored = "", gen = "", known = false;
  const sel = el("select", { id: "sub-hwid", "aria-describedby": "sub-hwid-h" }, ...[["off", t("Off")], ["generate", t("Generated")], ["custom", t("Custom")]].map(([v, l]) => el("option", { value: v }, l)));
  const id = el("input", { type: "text", maxlength: "64", spellcheck: "false", "aria-labelledby": "sub-hwid-l sub-hwid", "aria-describedby": "sub-hwid-h", placeholder: "A-Z a-z 0-9 = -, 10-64", style: "margin-top:6px" });
  const sync = () => {
    if (sel.value === "generate") id.value = gen;
    id.readOnly = sel.value !== "custom";
    id.style.display = sel.value === "off" || !id.value && id.readOnly ? "none" : "";
  };
  sel.addEventListener("change", () => { known = true; sync(); });
  const box = el("div", { class: "field" }, el("label", { id: "sub-hwid-l", for: "sub-hwid" }, "HWID"), sel, id,
    el("div", { class: "hint", id: "sub-hwid-h" }, t("Panels with a device limit (Remnawave) answer 404 without it. A generated ID is random and kept: a new one takes another device slot.")));
  box.show = (s) => { stored = id.value = s.hwid || ""; gen = s.generated_hwid || ""; known = true; sel.value = !stored ? "off" : stored === gen ? "generate" : "custom"; sync(); };
  box.load = (s) => { if (!known) box.show(s); };
  box.reset = () => { stored = id.value = ""; known = false; sel.value = "off"; sync(); };
  box.body = () => known ? { hwid_mode: sel.value, hwid: sel.value === "custom" ? id.value.trim() : "" } : {};
  sync();
  return box;
}

async function loadRealityDests() {
  if (REALITY_DESTS_CACHE) return REALITY_DESTS_CACHE;
  try {
    const r = await api.get("/api/reality/dests");
    if (Array.isArray(r) && r.length) REALITY_DESTS_CACHE = r;
  } catch (e) { /* offline / old daemon → keep the REALITY_FRONTS fallback */ }
  return REALITY_DESTS_CACHE;
}

// Reality crypto-field format checks (mirror the generator's validRealityPubKey/validShortID),
// surfaced inline so a truncated/typo'd paste is caught at input — otherwise the generator
// silently degrades the endpoint to plain TLS, which fails against a Reality server with no
// hint why. Return "" when ok, else a short reason.
function b64Bytes(s) {
  try {
    let t = String(s).replace(/-/g, "+").replace(/_/g, "/");
    while (t.length % 4) t += "=";
    return atob(t).length;
  } catch (e) { return -1; }
}

// invalidFieldError names the first field whose own validator is currently unhappy, or "" when the
// form is clean. Save paths call it BEFORE writing: a form that draws a red ✗ and saves anyway has
// told the operator the value is wrong and then kept it, which is worse than not checking at all.
function invalidFieldError(form) {
  const root = form && form.el ? form.el : form;
  if (!root || !root.querySelectorAll) return "";
  const bad = [...root.querySelectorAll('[data-invalid="1"]')][0];
  if (!bad) return "";
  const label = bad.dataset.invalidLabel || "";
  const why = bad.dataset.invalidWhy || t("is not valid");
  if (typeof openFoldsAround === "function") openFoldsAround(bad); // app.js helper; absent in isolated checks
  bad.focus();
  return label ? t("{0}: {1}", label, why) : why;
}

function realityPubkeyError(v) { return b64Bytes(v) === 32 ? "" : t("not a valid x25519 key (base64 of 32 bytes)"); }

function shortIdError(v) { return (/^[0-9a-fA-F]+$/.test(v) && v.length % 2 === 0 && v.length <= 16) ? "" : t("must be hex, even length, ≤16 chars"); }

// awgFieldRefused writes the daemon refusal of an AmneziaWG value (writecheck.awgParamProblem: "Jmin 900 is
// above Jmax 100", "H1: ...") under that field instead of a toast; false when it names none.
function awgFieldRefused(msg, root) {
  const m = /^(J(?:c|min|max)|[SH][1-4])\b/.exec(msg || ""), f = m && root && root.querySelector("#f-awg-" + m[1].toLowerCase());
  return !!f && fieldFromServer(msg, [[/./, f]]);
}

// gateAdd keeps Add off until the router has answered what it can run: pressed a second after the paste, a
// good link was refused, with a Retry that could not be pressed yet. say, when given, is the line beside
// the button that names a real refusal with its way out. One that lacks only sing-box is saved switched
// off: refused, the link had to be found and pasted a second time after the install.
function gateAdd(btn, form, say) {
  form.onSupport(() => {
    const s = form.support(), why = s.busy ? "" : form.supportError(), off = !s.busy && s.needsCore && !why, other = off && s.other();
    btn.className = "btn " + (other ? "btn-ghost" : "btn-primary"); // the one that makes it work is the one to press
    btn.disabled = s.busy || !!say && !!why;
    btn.textContent = s.busy ? t("Checking your router…") : off ? t("Save switched off") : t("Add");
    if (say) say.replaceChildren(...(off ? [s.note, other] : !why ? [] : [why, " ",
      s.verified ? "" : el("button", { class: "btn btn-sm", type: "button", onclick: s.retry }, t("Retry"))]));
  });
}

function openEditEndpoint(ep) {
  const external = ep && ep.engine === "external";
  const byedpi = ep && ep.engine === "byedpi";
  const form = external ? externalForm(ep) : byedpi ? byedpiForm(ep) : manualForm(ep, true);
  // In-flight guard: Save had none, so a double-click sent two POST /api/endpoints with the same
  // revision, the second refused as stale ("changed since it was loaded") after the first had saved.
  let saving = false;
  async function save(ev) {
    if (saving) return;
    const btn = ev && ev.currentTarget;
    if (!external && !byedpi) {
      const unavailable = form.supportError(); if (unavailable) return toast(unavailable, "err");
      if (!checkFields(form.requiredChecks())) return; // written under each missing field, focus on the first
      const invalid = invalidFieldError(form); if (invalid) return toast(invalid, "err");
    }
    const e = form.collect();
    if (external) { if (!e.params.interface) return toast("Bound interface required", "err"); }
    else if (!byedpi && needsServer(e) && (!e.server || !e.port)) return toast("Server and port required", "err");
    // Refused, nothing saved, if this connection was saved by anything else since it was loaded (QA-152).
    saving = true; if (btn) btn.disabled = true;
    try { await api.post("/api/endpoints", e, ifMatch(ep)); back.remove(); await reread(); route(); toast(t("Updated {0}", e.name || e.id), "ok"); afterFix("connection"); }
    catch (err) { if (!(byedpi && byedpiStrategyRefused(err.message, form.el)) && !awgFieldRefused(err.message, form.el)) toast(redactSecrets(err.message), "err"); } // a validation error can echo a credential (e.g. a malformed TUIC uuid); redact like the paste/subscription paths
    finally { saving = false; if (btn) btn.disabled = false; }
  }
  const back = modal({ title: external ? t("Edit external connection") : byedpi ? t("Edit ByeDPI") : t("Edit connection"), body: form.el,
    footer: [el("button", { class: "btn btn-ghost", onclick: () => back.remove() }, t("Cancel")), el("button", { class: "btn btn-primary", onclick: save }, t("Save"))] });
}

// awgImportErrors checks an imported AmneziaWG connection as soon as it is read (POST /api/awg/check)
// and puts what the tunnel cannot come up with above Add, not at the first Apply; warnings wait for
// Check settings in the form. stale says a newer paste has replaced this one.
function awgImportErrors(parsed, where, stale) {
  if (!parsed || parsed.protocol !== "amneziawg") return;
  api.post("/api/awg/check", { params: parsed.params || {} }).then((r) => {
    const errs = (r.findings || []).filter((f) => f.level === "error");
    if (!stale() && errs.length) where.prepend(el("div", { class: "field-err", role: "alert" }, ...errs.map((f) => el("div", {}, f.text))));
  }).catch(() => {});
}

// The importer's own words about a MASQUE connection (internal/importer: errMASQUE, errMASQUEWARP), and
// what the panel says for each.
function masqueTexts() {
  return [
    ["WayHop cannot use MASQUE connections yet: they need sing-box 1.15 or newer. Ask the provider for another kind, for example VLESS or Hysteria2",
      t("WayHop cannot use MASQUE connections yet: they need sing-box 1.15 or newer. Ask the provider for another kind, for example VLESS or Hysteria2.")],
    ["this is a Cloudflare WARP key for MASQUE, which WayHop cannot use yet: make the connection on the Cloudflare WARP tab",
      t("This is a Cloudflare WARP key for MASQUE, which WayHop cannot use yet. Make the connection on the Cloudflare WARP tab.")],
  ];
}

// A link a provider's page made for one app: its address cannot be read here.
function appOnlyLink() { return t("This link is encrypted for one app. Ask your provider for the subscription address itself: it starts with https://."); }

function friendlyImportError(raw, onRetry, onSubscription) {
  raw = String(raw == null ? "" : raw);
  const low = raw.toLowerCase();
  const masque = masqueTexts().find(([en]) => raw.includes(en));
  const web = /unsupported scheme "https?"/.test(low);
  let msg;
  // Said first, before the generic decode/format sentences hide them (U-A2): a whole config pasted as a
  // link, and a link cut off on copy.
  if (masque) msg = masque[1];
  else if (/paste it under subscription|clash|mihomo/.test(low) || low.includes("first path segment in url cannot contain colon")) msg = t("This is a whole configuration, not one link: paste it on the Subscription tab.");
  else if (/^[a-z0-9]+: (unexpected end of json input|unexpected eof)/.test(low)) msg = t("The link is cut off: copy it again in full.");
  // Two refusals the importer words itself; the generic "invalid" headline hid both under details.
  else if (low.includes("several links found")) msg = t("Several links found: paste one link, or add them all at once on the Subscription tab.");
  else if (low.includes("ipv6 address in brackets")) msg = t("Put the IPv6 address in square brackets, for example [2001:db8::1]:443.");
  else if (low.includes("encrypted for one app")) msg = appOnlyLink();
  else if (web) msg = t("This is a web address, not a connection link. If your provider gave it as a subscription, add it on the Subscription tab.");
  else if (low.includes("unsupported scheme") || low.includes("unknown scheme") || (low.includes("unsupported") && low.includes("type"))) msg = t("This connection format is not supported.");
  else if (low.includes("decode") || low.includes("base64")) msg = t("The link could not be decoded.");
  else if (low.includes("missing") || low.includes("required") || /^no \w+ in the link$/.test(low)) {
    msg = t("Required connection information is missing.");
    const what = /missing (\[\w+\] \w+|[\w:]+)|^no (\w+) in the link$/i.exec(raw); // which one: "[Peer] Endpoint", "uuid"
    if (what) msg = msg.replace(/[.。]$/, "") + ": " + (what[1] || what[2]);
  }
  else if (low.includes("incomplete") || low.includes("no host") || low.includes("no server address") || low.includes("no port") || low.includes("invalid port")) msg = t("The link appears incomplete.");
  else if (!raw.trim()) msg = t("The link is empty — paste a share link or a config.");
  // A subscription URL that could not be fetched is a network fault, not a bad config (A-09).
  else if (typeof errHuman === "function" && errHuman(raw)) msg = errHuman(raw).text;
  else msg = t("The imported configuration is invalid.");
  const box = el("div", { class: "import-error", role: "alert" });
  box.appendChild(el("div", { class: "ie-msg" }, msg));
  const acts = el("div", { class: "ie-actions" });
  if (web && onSubscription) acts.appendChild(el("button", { class: "btn btn-sm btn-primary", type: "button", onclick: onSubscription }, t("Open it on the Subscription tab")));
  if (onRetry) acts.appendChild(el("button", { class: "btn btn-sm", type: "button", onclick: onRetry }, t("Paste another link")));
  acts.appendChild(el("button", { class: "btn btn-sm", type: "button", onclick: () => toast(t("Supported: VLESS · VMess · Trojan · AnyTLS · Shadowsocks · Hysteria2 · TUIC · WireGuard · AmneziaWG · OpenVPN · Snell · OpenConnect · SSH"), "info") }, t("View supported formats")));
  box.appendChild(acts);
  const det = el("details", { class: "ie-tech" });
  const safe = redactSecrets(raw); // both the display AND the clipboard get the redacted form
  det.appendChild(el("summary", {}, t("Technical details")));
  det.appendChild(el("pre", { class: "ie-raw" }, safe));
  // Use the shared three-rung copier. The panel normally runs over plain HTTP on a LAN address,
  // where navigator.clipboard is absent; copyText then tries execCommand and finally shows a
  // pre-selected manual-copy field. It also says "Copied" only after a browser API confirms it,
  // instead of claiming success while an un-awaited clipboard promise may still reject.
  det.appendChild(el("button", { class: "btn btn-sm", type: "button", onclick: () => copyText(safe) }, t("Copy technical details")));
  box.appendChild(det);
  return box;
}

// skippedLines says why each subscription line was not imported. The daemon names the reason (an
// option the core cannot carry, a retired engine, a malformed field); a bare count hid all of it.
function skippedLines(errors, summary) {
  const det = el("details", { class: "hint" }, el("summary", { style: "cursor:pointer" }, summary));
  const masque = masqueTexts();
  errors.forEach(e => det.appendChild(el("div", {}, redactSecrets(masque.reduce((s, [en, own]) => s.replace(en, own), String(e))))));
  return det;
}

// subAutoUpdateStep is the import's second next step: how often the daemon re-reads the subscription
// URL (SubscriptionRefreshLoop; POST /api/subscription/autorefresh, the same setting as Settings →
// Subscription auto-refresh). Saved on change. A refresh writes the profile only when the provider's
// list actually changed (store.Reconcile), so a short interval does not wear the router's flash.
function subAutoUpdateStep(hours, sub) {
  const opts = [[0, t("Don't update")], [6, t("Every {0} h", 6)], [12, t("Every {0} h", 12)], [24, t("Every {0} h", 24)]];
  if (hours > 0 && !opts.some(o => o[0] === hours)) opts.push([hours, t("Every {0} h", hours)]);
  const sel = el("select", { class: "inp", id: "sub-auto-update", "data-nodirty": "" },
    opts.map(([v, label]) => el("option", { value: String(v) }, label)));
  sel.value = String(hours || 0);
  const status = el("span", { class: "hint", role: "status" });
  sel.addEventListener("change", async () => {
    const h = parseInt(sel.value, 10) || 0;
    sel.disabled = true; status.textContent = t("Saving…");
    try {
      await api.post("/api/subscription/autorefresh", { sub, hours: h });
      hours = h;
      status.textContent = h ? t("Saved: updated every {0} h", h) : t("Saved: auto-update is off");
    } catch (err) { sel.value = String(hours || 0); status.textContent = ""; toast(err.message, "err"); }
    finally { sel.disabled = false; }
  });
  return el("div", { class: "sub-step" },
    el("label", { for: "sub-auto-update" }, t("Update this subscription automatically")),
    el("div", { class: "sub-step-row" }, sel, status),
    el("div", { class: "hint" }, t("The router re-reads the subscription on this schedule and takes in the provider's changes. Also in Settings.")));
}

function openAddConnection() {
  const content = el("div", { id: "addconn-panel", role: "tabpanel", tabindex: "0" }); // the tabs' panel (aria-controls target)
  const tabEls = {};
  let back;
  // ids: the connection(s) just saved. The first is selected on the page and carries the next step
  // (nothing goes through them yet); after an import of several the step says how many came.
  const done = async (msg, ids, isNew) => {
    ids = (ids || []).filter(Boolean);
    if (ids.length) selectedExitId = ids[0];
    back.remove();
    // A new connection opens with its next step in its detail, which also says it was added:
    // no toast on top of it. A filter that would hide it is cleared.
    connJustAdded = ids.length && isNew ? ids[0] : null;
    connJustMany = connJustAdded && ids.length > 1 ? { ids, msg } : null;
    if (ids.length && /^#connections\?/.test(location.hash)) history.replaceState(null, "", "#connections");
    await reread(); route();
    if (!connJustAdded && msg) toast(msg, "ok");
  };

  // A connection id is derived from protocol+server+port and POST /api/endpoints is an UPSERT, so a
  // second account on a host that already has one lands on the SAME id and replaces it. Measured on a
  // live router: importing a new VLESS link for a server that already had a connection overwrote its
  // uuid and its name, the connection count did not change, and the toast said "Added". The paste tab
  // grew a check for that; the manual tab kept posting blind and saying "Added" for a silent
  // overwrite. One helper now guards both, so the two tabs cannot drift apart again.
  // A pasted WireGuard config has no name of its own and is called after its server: the second one from
  // the same server read exactly like the first in the list and in every menu.
  function freeName(e) {
    const taken = n => ((state.profile && state.profile.endpoints) || []).some(x => x.id !== e.id && x.name === n);
    if (!e.name || !taken(e.name)) return e;
    let n = 2;
    while (taken(e.name + " (" + n + ")")) n++;
    return Object.assign(e, { name: e.name + " (" + n + ")" });
  }
  async function confirmEndpointReplace(e) {
    let replacing = null;
    try {
      // ?lite=1 — this reads endpoints only, and the full form drags every routing list's feed
      // cache along (275 KB on a live router) at the exact moment the user pressed Save.
      const cur = await api.get("/api/profile?lite=1");
      replacing = (((cur && cur.profile) || cur || {}).endpoints || []).find(x => x.id === e.id) || null;
    } catch (_) { /* the check is a courtesy; a failed read must not block the save */ }
    if (!replacing) return { go: true, replacing: null };
    const go = await modalConfirm(t(
      "A connection to {0}:{1} already exists — {2}. Saving REPLACES it: its keys and settings are overwritten and cannot be recovered from here. Replace it?",
      e.server, e.port, replacing.name || replacing.id),
      { danger: true, title: t("Replace {0}?", replacing.name || replacing.id), okLabel: t("Replace «{0}»", replacing.name || replacing.id) });
    return { go, replacing };
  }

  function pasteTab() {
    const ta = el("textarea", { placeholder: t("Paste a vless:// / hysteria2:// / tuic:// link — or a [Interface] WireGuard / AmneziaWG config"),
      onpaste: () => setTimeout(parse, 0) });
    // Typed, dropped or filled by a password manager is pasted too: once the text looks like a link or
    // a config, it is parsed after a short pause, so "Parse" is only the fallback for anything else.
    let typedTimer = 0, lastParsed = "";
    const looksComplete = v => /^[a-z][a-z0-9+.-]*:\/\/\S{6,}$/i.test(v) || /\[Interface\][\s\S]*\[Peer\]/i.test(v);
    ta.addEventListener("input", () => {
      clearTimeout(typedTimer);
      const v = ta.value.trim();
      if (v !== lastParsed) parseBtn.hidden = false; // the text changed since the last parse: Parse is offered again
      if (!looksComplete(v) || v === lastParsed) return;
      typedTimer = setTimeout(() => { if (ta.value.trim() === v && v !== lastParsed) parse(); }, 600);
    });
    const confirm = el("div", {});
    // Generation guard, same shape as the router's routeGen: every paste starts a parse, and
    // /api/import can answer out of order. Paste link A, replace it with B, paste again - if A
    // lands last it overwrites B's confirmation form, and Save then writes the endpoint from A
    // while the textarea above it still reads B. Only the newest parse may touch the DOM.
    let parseGen = 0;
    async function parse() {
      const gen = ++parseGen;
      const link = ta.value.trim();
      lastParsed = link; // the pause-then-parse above skips what was already parsed
      if (!link) { parseBtn.hidden = false; confirm.innerHTML = ""; confirm.appendChild(friendlyImportError("", null)); ta.focus(); return; }
      confirm.innerHTML = ""; confirm.appendChild(el("div", { class: "hint" }, t("parsing…")));
      try {
        const parsed = await api.post("/api/import", { link });
        if (gen !== parseGen) return; // a newer paste superseded us — discard this parse
        confirm.innerHTML = "";
        const form = manualForm(parsed); // editable confirmation — protocol dropdown overrides the type
        awgImportErrors(parsed, confirm, () => gen !== parseGen);
        // A link that parsed is a connection ready to save, so Save sits right under the verdict and
        // the form (uuid, flow, transport, mux...) is folded away as Advanced. It used to open in full,
        // which put the one button a pasted link needs below a screen of fields that link had already
        // filled in. A refusal opens the fold first, so the field the message names is in view.
        const adv = el("details", { class: "import-adv" }, el("summary", {}, t("Advanced")), form.el);
        const refuse = (msg) => { adv.open = true; toast(msg, "err"); };
        const saveBtn = el("button", { class: "btn btn-primary", onclick: async (ev) => {
          const unavailable = form.supportError(); if (unavailable) return refuse(unavailable);
          const missing = form.requiredChecks();
          if (missing.some(([, m]) => m)) { adv.open = true; checkFields(missing); return; } // open the fold so the marked field is in view
          const invalid = invalidFieldError(form); if (invalid) return refuse(invalid);
          const e = freeName(form.collect()); if (needsServer(e) && (!e.server || !e.port)) return refuse("Server and port required");
          const b = ev.currentTarget; if (b.disabled) return; b.disabled = true; // guard against double-submit firing two POSTs before done() removes the modal
          // The id is derived from protocol+server+port at import time, and POST /api/endpoints is an
          // UPSERT — so a second account on a host that already has one lands on the same id and
          // REPLACES it. Measured on a live router: importing a new VLESS link for a server
          // that already had a connection overwrote its uuid and its name, the connection count did
          // not change, and the toast said "Added". Ask first, and then say what actually happened.
          const { go, replacing } = await confirmEndpointReplace(e);
          if (!go) { b.disabled = false; return; }
          try {
            const saved = await api.post("/api/endpoints", e);
            done(replacing ? t("Replaced {0}", replacing.name || replacing.id) : t("Added {0}", e.name || e.id), [(saved && saved.id) || e.id], !replacing);
          } catch (err) { b.disabled = false; adv.open = true; toast(redactSecrets(err.message), "err"); }
        } }, t("Add")); // naming rule: see the comment above modal() in app.js
        const say = el("div", { class: "hint field-warn", role: "status", style: "margin-top:6px" });
        gateAdd(saveBtn, form, say);
        const detProto = String(parsed.protocol || "?").toUpperCase();
        const detEng = parsed.engine && parsed.engine !== "singbox" ? parsed.engine : "";
        const where = parsed.server ? hostPort(parsed.server, parsed.port) : "";
        // Most .ovpn files ask for a login and do not hold it; added without one it never connected.
        const login = parsed.protocol === "openvpn" && parsed.params.auth_user_pass && !parsed.params.username;
        confirm.appendChild(el("div", { class: "toast info", style: "margin:0 0 12px" },
          el("div", {}, login ? t("Detected {0}. Fill in the user name and password from your provider, then add it.", detProto) : detEng
            ? t("Detected {0} · {1} engine. Add it, or open Advanced to check the details.", detProto, detEng)
            : t("Detected {0}. Add it, or open Advanced to check the details.", detProto)),
          (parsed.name || where) ? el("div", { class: "import-what" }, [parsed.name, where].filter(Boolean).join(" · ")) : null));
        confirm.appendChild(el("div", { style: "margin-bottom:12px" }, saveBtn, say));
        confirm.appendChild(adv);
        if (login) { adv.open = true; form.el.querySelector("#f-user").focus(); }
        parseBtn.hidden = true; // parsed: Add is the one action (C3-13)
      } catch (e) {
        if (gen !== parseGen) return; // ...and a superseded parse must not replace a good form with ITS error
        confirm.innerHTML = "";
        parseBtn.hidden = false;
        confirm.appendChild(friendlyImportError(e.message, () => { ta.value = ""; ta.focus(); confirm.innerHTML = ""; },
          () => { show("sub"); const url = panels.sub.querySelector("input"); url.value = link; url.dispatchEvent(new Event("input")); url.focus(); }));
      }
    }
    const parseBtn = el("button", { class: "btn btn-primary", onclick: parse }, "Parse");
    // One file goes through the box above, as a pasted text does; several get a list of their own.
    async function onFiles(files) {
      if (files.length === 1) { ta.value = await files[0].text(); parse(); return; }
      clearTimeout(typedTimer);
      const gen = ++parseGen; // a parse still on its way does not replace the list, and a newer paste does
      ta.value = lastParsed = "";
      parseBtn.hidden = true; // back with the next text (the input listener)
      confirm.replaceChildren(importFilesView(files, done, () => gen === parseGen && back.isConnected));
      associateLabels(confirm);
    }
    const file = el("input", { type: "file", accept: IMPORT_ACCEPT, multiple: "", style: "display:none",
      onchange: ev => { const files = [...(ev.target.files || [])]; ev.target.value = ""; if (files.length) onFiles(files); } });
    const fileBtn = el("button", { class: "btn", onclick: () => file.click() }, "Import file…");
    const node = el("div", {}, el("div", { class: "field" }, el("label", {}, "Paste a share link or config — or import a file"), ta),
      el("div", { style: "display:flex;gap:10px;flex-wrap:wrap;align-items:center" }, parseBtn, fileBtn, el("span", { class: "hint" }, t("Several files at once too, or drop them here."))), file,
      el("div", { style: "margin-top:14px" }, confirm));
    node.onFiles = onFiles;
    return node;
  }
  function manualTab() {
    const form = manualForm(null);
    const addBtn = el("button", { class: "btn btn-primary", onclick: async (ev) => {
      const unavailable = form.supportError(); if (unavailable) return toast(unavailable, "err");
      // As the edit and paste paths do: a field marked invalid (a Reality key, an empty pasted ECH
      // config) is named here, not saved as something else.
      if (!checkFields(form.requiredChecks())) return; // written under each missing field, focus on the first
      const invalid = invalidFieldError(form); if (invalid) return toast(invalid, "err");
      const e = form.collect(); if (needsServer(e) && (!e.server || !e.port)) return toast("Server and port required", "err");
      const b = ev.currentTarget; if (b.disabled) return; b.disabled = true; // guard against double-submit firing two POSTs before done() removes the modal
      const { go, replacing } = await confirmEndpointReplace(e);
      if (!go) { b.disabled = false; return; }
      try { const saved = await api.post("/api/endpoints", e); done(replacing ? t("Replaced {0}", replacing.name || replacing.id) : t("Added {0}", e.name || e.id), [(saved && saved.id) || e.id], !replacing); } catch (err) { b.disabled = false; if (!awgFieldRefused(err.message, form.el)) toast(redactSecrets(err.message), "err"); } // redact: a validation error can echo a credential, like the paste/subscription paths
    } }, t("Add"));
    gateAdd(addBtn, form); // a refusal is written under the type, at the top of this form
    return el("div", {}, form.el, el("div", { style: "margin-top:8px" }, addBtn));
  }
  function byedpiTab() {
    const form = byedpiForm(null);
    const addBtn = el("button", { class: "btn btn-primary", onclick: async (ev) => {
      const e = form.collect();
      const b = ev.currentTarget; if (b.disabled) return; b.disabled = true;
      const { go, replacing } = await confirmEndpointReplace(e);
      if (!go) { b.disabled = false; return; }
      try { const saved = await api.post("/api/endpoints", e); done(replacing ? t("Replaced {0}", replacing.name || replacing.id) : t("Added {0}", e.name || e.id), [(saved && saved.id) || e.id], !replacing); } catch (err) { b.disabled = false; if (!byedpiStrategyRefused(err.message, form.el)) toast(err.message, "err"); }
    } }, "Add");
    return el("div", {}, form.el, el("div", { style: "margin-top:8px" }, addBtn));
  }
  // Cloudflare WARP (PLAN 4.2): the router registers one free WARP device, once, and makes a
  // WireGuard or AmneziaWG connection to the address that answered the handshake fastest. A second
  // press reads the registration back instead of making another account.
  function warpTab() {
    const box = el("div", {});
    const awg = el("input", { type: "checkbox" });
    const terms = el("input", { type: "checkbox" });
    const out = el("div", { style: "margin-top:12px" });
    let st = null;
    const createBtn = el("button", { class: "btn btn-primary", onclick: async (ev) => {
      const b = ev.currentTarget; if (b.disabled) return;
      // At the box it asks to tick (was a toast away from it).
      if (!(st && st.registered) && !terms.checked) return checkFields([[terms, t("Accept Cloudflare's terms first")]]);
      b.disabled = true;
      out.replaceChildren(el("div", { class: "hint" }, t("Registering and trying WARP addresses. This can take up to half a minute.")));
      try {
        const r = await api.post("/api/warp", { accept_terms: terms.checked, awg: awg.checked });
        const best = (r.probes || [])[0];
        out.replaceChildren(el("div", { class: "hint" }, r.answered && best
          ? t("Fastest WARP address: {0}, {1} ms", best.addr, best.ms)
          : t("No WARP address answered from this router: the provider may block WARP. The connection uses the address Cloudflare named.")));
        if (!r.answered && !(await modalConfirm(t("No WARP address answered from this router. Add the connection anyway?"), { title: t("Add Cloudflare WARP?"), okLabel: t("Add") }))) { b.disabled = false; draw(r.warp); return; }
        const e = r.endpoint;
        const { go, replacing } = await confirmEndpointReplace(e);
        if (!go) { b.disabled = false; draw(r.warp); return; }
        const saved = await api.post("/api/endpoints", e);
        done(replacing ? t("Replaced {0}", replacing.name || replacing.id) : t("Added {0}", e.name || e.id), [(saved && saved.id) || e.id], !replacing);
      } catch (err) { b.disabled = false; out.replaceChildren(); toast(redactSecrets(err.message), "err"); load(); }
    } }, t("Create connection"));
    const delBtn = el("button", { class: "btn btn-danger", onclick: async (ev) => {
      const b = ev.currentTarget;
      if (!(await modalConfirm(t("Delete this router's WARP registration at Cloudflare? A connection made from it stops working; delete it on the Connections page."), { danger: true, title: t("Delete the WARP registration?"), okLabel: t("Delete") }))) return;
      b.disabled = true;
      try { draw(await api.post("/api/warp", {}, {}, "DELETE")); toast(t("The WARP registration is deleted"), "ok"); }
      catch (err) { b.disabled = false; toast(err.message, "err"); }
    } }, t("Delete the registration"));
    function draw(s) {
      st = s || {};
      delBtn.disabled = false;
      const termsLink = el("a", { href: st.terms || "https://www.cloudflare.com/application/terms/", target: "_blank", rel: "noopener noreferrer" }, "cloudflare.com/application/terms");
      box.replaceChildren(
        el("div", { class: "hint", style: "margin-bottom:10px" }, t("A free Cloudflare WARP exit: the router registers its own WARP device and makes a WireGuard connection to the WARP address that answers fastest. Sites see a Cloudflare address.")),
        st.registered
          ? el("div", { class: "hint", style: "margin-bottom:10px" }, t("This router is registered with WARP ({0}, since {1}). The connection is made from that registration; no new account.", st.id || "", st.created ? new Date(st.created * 1000).toLocaleDateString() : "?"))
          : el("label", { class: "check", style: "margin-bottom:10px" }, terms, el("span", {}, t("Registering accepts Cloudflare's terms of service:") + " ", termsLink)),
        el("label", { class: "check", style: "margin-bottom:12px" }, awg, el("span", {}, t("AmneziaWG: send junk packets before the handshake (where plain WireGuard is blocked)"))),
        el("div", { style: "display:flex;gap:10px;flex-wrap:wrap" }, createBtn, st.registered ? delBtn : null),
        out);
    }
    function load() { api.get("/api/warp").then(draw).catch(e => box.replaceChildren(errNode(e.message))); }
    load();
    return box;
  }
  function subTab() {
    let found = [];
    const url = el("input", { type: "text", placeholder: "https://provider/subscription" });
    // Provider panels pick the format by User-Agent and some refuse one they do not know (competitor
    // gap 2). The daemon keeps the one a URL was fetched with, so it is shown again here.
    const ua = el("input", { type: "text", placeholder: "wayhop", maxlength: "256", spellcheck: "false" });
    const hw = fHWID();
    // With a subscription stored, a link is either another subscription or a new link for one already
    // here (a provider that reset the token). Hidden until there is a choice to make.
    const target = el("select", { class: "inp", "data-nodirty": "", "aria-label": t("Save the link as") },
      el("option", { value: "new" }, t("A new subscription")));
    const targetField = el("div", { class: "field", hidden: true }, el("label", {}, t("Save the link as")), target);
    let subId = ""; // the subscription the last fetch was saved as
    // Several servers of one provider are one way out to the person who bought it. Left apart they were 73 choices
    // for the exit of a site, the first of them dead, and a group to build by hand on another page.
    const asOne = el("input", { type: "checkbox" }), oneName = el("span", {});
    let groupName = "";
    const oneBox = el("label", { class: "check", hidden: "", style: "margin-top:12px" }, asOne,
      el("span", {}, t("Use them as one connection"), el("small", { class: "hint", style: "display:block" }, oneName)));
    // The User-Agent and HWID shown are those of the chosen target: a stored HWID identifies this router to
    // its own provider and is never offered to another one, so "a new subscription" starts with none.
    const stored = {}; let uaTouched = false;
    ua.addEventListener("input", () => { uaTouched = true; });
    // "A new subscription" leaves the HWID choice unread (mode ""): the daemon then sends none to a new
    // link, and keeps the stored one when the link turns out to be one already stored.
    const showTarget = () => {
      const s = stored[target.value];
      if (!uaTouched) ua.value = (s && s.user_agent) || "";
      if (s) hw.show(s); else hw.reset();
      if (s && (s.user_agent || s.hwid)) adv.open = true; // a setting in force is never folded away
    };
    target.addEventListener("change", showTarget);
    Promise.all([api.get("/api/subscription/info"), api.get("/api/config")]).then(([i, c]) => {
      // A waiting one (a restore brought back its HWID, not its link) is offered too: its link goes there.
      const subs = ((i && i.subscriptions) || []).filter(x => x.configured || x.waiting);
      subs.forEach(x => target.appendChild(el("option", { value: x.id }, t("New link for «{0}»", x.name || x.source || x.id))));
      targetField.hidden = !subs.length;
      if (c && c.subscription) stored[c.subscription.id || "main"] = stored.main = c.subscription;
      ((c && c.more_subscriptions) || []).forEach(x => { stored[x.id] = x; });
      if (subs.length) showTarget(); else if (c && c.subscription) hw.load(c.subscription);
    }).catch(() => {});
    const ta = el("textarea", { placeholder: t("…or paste the subscription text / base64 blob here") });
    // Only the address is asked for; the rest is for a provider that wants more, and opens by itself then.
    const adv = el("details", { class: "form-adv", style: "margin-bottom:12px" }, el("summary", {}, t("Advanced")),
      el("div", { class: "field" }, el("label", {}, t("User-Agent (optional)")), ua,
        el("div", { class: "hint" }, t("Some provider panels choose the format by it, e.g. sing-box or clash.meta."))), hw,
      el("div", { class: "field" }, el("label", {}, "or paste text / base64"), ta));
    const list = el("div", { class: "checks", style: "margin-top:14px" });
    let fetchedUrl = false; // the list came from a URL, so the daemon keeps it and can refresh it
    const importBtn = el("button", { class: "btn btn-primary", disabled: "true", onclick: async (ev) => {
      const chosen = $$("input[data-subpick]:checked", list).map(c => found[+c.value]);
      if (!chosen.length) return toast("Nothing selected", "err");
      const b = ev.currentTarget; if (b.disabled) return; b.disabled = true; // guard against double-submit firing two bulk POSTs
      try {
        const one = asOne.checked && chosen.length > 1 && groupName;
        const r = await bulkAdd(chosen, one ? { name: groupName, type: "urltest", interrupt_on_switch: true } : null);
        await subImported(r.summary, r.ids, r.group, r.group_waits && one);
      } catch (e) { b.disabled = false; toast(redactSecrets(e.message), "err"); }
    } }, "Add selected");
    // The selection line and the import button sit UNDER the list they act on (A-08).
    const { node: goBar, sync: syncSel } = pickBar(list, importBtn, () => { oneBox.hidden = $$("input[data-subpick]:checked", list).length < 2; });
    // subImported replaces the tab with what to do next (A-08): the summary, the way to choosing the sites,
    // the group they are now (made), or "add them to a group" with the likely one preselected (where groups make sense), and the auto-update interval when the list came from a URL. The
    // page behind is brought up to date now; "Done" closes and opens the first imported connection.
    async function subImported(summary, ids, made, waits) {
      try { await loadProfile(); await refreshConnectionsInPlace(); } catch (_) { /* Done reloads */ }
      const finish = () => done("", ids); // the summary is already on screen: no toast after it
      const steps = el("div", { class: "sub-done", role: "status" }, el("div", { class: "conn-next-t" }, summary),
        el("div", { class: "hint" }, t("Next: choose which sites go through the VPN.")));
      const groups = (state.profile && state.profile.groups) || [];
      const grp = el("div", { class: "sub-step" }, el("div", {}, made ? t("They are one connection now, «{0}»: the fastest of them that works carries the traffic.", groupName)
        : waits ? t("The group «{0}» appears once these connections are switched on.", waits) : t("Add the imported connections to an exit group")));
      // Automation item c: the group is remembered for this subscription, so the servers later
      // refreshes bring join it too (never a manual group: there the member is the operator's pick).
      const joinLater = async (g, box) => {
        if (!fetchedUrl || !g || g.type === "selector") return;
        try {
          await api.post("/api/subscription/target", { sub: subId, group: g.id });
          const stop = el("button", { class: "btn btn-sm btn-ghost", type: "button", onclick: async () => {
            stop.disabled = true;
            try { await api.post("/api/subscription/target", { sub: subId, group: "" }); note.replaceChildren(t("New servers will not be added to a group.")); }
            catch (err) { stop.disabled = false; toast(err.message, "err"); }
          } }, t("Don't"));
          const note = el("div", { class: "hint" }, t("New servers this subscription brings later join «{0}» too (Settings › Automation).", g.name || g.id), " ", stop);
          box.appendChild(note);
        } catch (_) { /* the import itself worked; Settings › Automation can set it */ }
      };
      if (made) await joinLater(findGroup(made), grp);
      else if (waits) { /* said above */ }
      else if (groups.length) {
        const first = ids.map(findEndpoint).find(Boolean);
        const guess = first ? connGroupGuess(first) : null;
        const sel = el("select", { class: "inp", "data-nodirty": "", "aria-label": t("Group") },
          groups.map(g => el("option", { value: g.id }, g.name || g.id)));
        if (guess) sel.value = guess.id;
        const add = el("button", { class: "btn btn-sm", type: "button", onclick: async () => {
          add.disabled = true;
          if (await connAddToGroup(sel.value, ids)) {
            const g = findGroup(sel.value);
            row.replaceChildren(el("span", {}, t("Added to «{0}»", (g && (g.name || g.id)) || sel.value)));
            await joinLater(g, row);
            await refreshConnectionsInPlace();
          } else add.disabled = false;
        } }, t("Add to group"));
        const row = el("div", { class: "sub-step-row" }, sel, add);
        grp.appendChild(row);
      } else {
        grp.appendChild(el("div", { class: "sub-step-row" }, el("span", { class: "hint" }, t("There is no exit group yet.")),
          el("a", { class: "btn btn-sm", href: "#failover" }, t("Open Exit groups"))));
      }
      if (made || waits || groups.length || connCouldGroup()) steps.appendChild(grp);
      if (fetchedUrl) {
        let info = null;
        try { info = await api.get("/api/subscription/info" + (subId ? "?sub=" + encodeURIComponent(subId) : "")); } catch (_) { /* the step is left out */ }
        if (info && info.configured) steps.appendChild(subAutoUpdateStep(info.refresh_hours || 0, subId));
      }
      steps.appendChild(el("div", { class: "conn-next-acts" }, chooseSitesLink("btn btn-primary"), el("button", { class: "btn", type: "button", onclick: finish }, t("Done"))));
      root.replaceChildren(steps);
    }
    const fetchBtn = el("button", { class: "btn btn-primary", onclick: async (ev) => {
      const b = ev.currentTarget; if (b.disabled) return; b.disabled = true; // guard against a double-click firing two overlapping fetches that each clear `list` and reassign `found`, desyncing the checkbox indices
      list.innerHTML = ""; importBtn.setAttribute("disabled", "true"); goBar.hidden = oneBox.hidden = true;
      fetchedUrl = !!url.value.trim();
      // Nothing submitted is not the same answer as nothing found. With both fields empty this said
      // "No connections found." — a report on a search that never ran, in the same dialog whose Paste
      // link tab already distinguishes "the link is empty" from "unsupported format".
      if (!url.value.trim() && !ta.value.trim()) {
        list.appendChild(el("div", { class: "hint" },
          t("Nothing to fetch — paste a subscription URL, or the subscription text itself.")));
        b.disabled = false;
        return;
      }
      // The address itself in the box for the text it opens: it was reported as one bad line.
      if (!fetchedUrl && /^\s*https?:\/\/\S+\s*$/i.test(ta.value)) { url.value = ta.value.trim(); ta.value = ""; fetchedUrl = true; }
      try {
        const body = { url: url.value.trim(), text: ta.value, user_agent: ua.value.trim(), ...hw.body() };
        // Always named: before the list of subscriptions arrives (or if it failed) a link is a new one,
        // never a replacement for the first.
        if (fetchedUrl) body.sub = targetField.hidden ? "new" : target.value;
        const r = await api.post("/api/subscription", body);
        subId = r.sub || "";
        if ("hwid" in r) hw.show(r); // the ID the provider was just asked with, e.g. one generated now
        found = r.endpoints || [];
        // The provider's messages (traffic left, expiry) sent as fake servers are shown, not offered,
        // and entries the subscription's filter (Settings) leaves out are counted.
        if (r.info_count > 0) list.appendChild(skippedLines(r.info || [], tn("{0} info line from the provider, not a server|{0} info lines from the provider, not servers", r.info_count)));
        if (r.filtered > 0) list.appendChild(el("div", { class: "hint" }, tn("{0} entry left out by the subscription filter|{0} entries left out by the subscription filter", r.filtered)));
        // The filter lives in Settings; from here it was nowhere to be seen.
        if (fetchedUrl) {
          const card = t("Subscription: filter and auto-refresh");
          list.appendChild(el("div", { class: "hint" }, el("a", { href: "#settings?q=" + encodeURIComponent(card) }, card)));
        }
        if (!found.length) { list.appendChild(r.errors && r.errors.length ? skippedLines(r.errors, t("No connections found ({0} line errors).", r.errors.length)) : el("div", { class: "hint" }, t("No connections found."))); return; }
        if (r.name) list.appendChild(el("div", { class: "hint", style: "color:var(--ink-2);margin-bottom:8px" }, t("From: {0}", r.name)));
        found.forEach((e, i) => list.appendChild(pickRow(e, i, syncSel)));
        if (r.errors && r.errors.length) list.appendChild(skippedLines(r.errors, tn("{0} line skipped|{0} lines skipped", r.errors.length)));
        if (r.notes && r.notes.length) list.appendChild(skippedLines(r.notes, tn("{0} note|{0} notes", r.notes.length))); // e.g. a Clash smux setting sing-box has no field for
        // Ticked where there is no group yet; a router that has one keeps its order, and the step after the import asks.
        const groups = (state.profile && state.profile.groups) || [], taken = groups.map(g => String(g.name || "").toLowerCase());
        const base = [...String(r.name || t("Subscription")).trim()].slice(0, 40).join("");
        groupName = base;
        for (let n = 2; taken.includes(groupName.toLowerCase()); n++) groupName = base + " " + n;
        oneName.textContent = t("WayHop sends the traffic through the fastest of them that works and moves to another when it fails. They become the group «{0}».", groupName);
        asOne.checked = !groups.length;
        goBar.hidden = false;
        syncSel();
      } catch (e) {
        // An address the daemon will not fetch (not http(s), or unparsable) is said under the URL field in
        // the operator's language; it read "subscription url must be an http(s) URL" or Go's parse error.
        if (/^subscription url must be an http\(s\) URL|^bad url: /.test(e.message || "")) {
          fieldError(url, t("Enter the full subscription address: it starts with https:// and has no spaces."));
          url.focus();
        } else if (/encrypted for one app/.test(e.message || "")) {
          fieldError(url, appOnlyLink());
          url.focus();
        } else if (/answered with a web page/.test(e.message || "")) {
          fieldError(url, t("This address opens a web page, not a list of servers. Open it in a browser, copy the subscription link there (a Copy button or an app's button) and paste it here."));
          url.focus();
        } else list.appendChild(el("div", { class: "hint", style: "color:var(--err)" }, errNode(redactSecrets(e.message)))); // a raw fetch error in words, raw under details (U-A10)
        // A panel that refuses the request may want its User-Agent or device ID (HWID), which are in there.
        if (fetchedUrl && /\b40[0134]\b/.test(e.message || "")) adv.open = true;
      }
      finally { b.disabled = false; b.classList.toggle("btn-primary", goBar.hidden); } // then "Add selected" is the one primary
    } }, t("Get the list"));
    const root = el("div", {}, el("div", { class: "field" }, el("label", {}, "Subscription URL"), url), targetField, adv,
      el("div", { style: "display:flex;gap:10px" }, fetchBtn), list, oneBox, goBar);
    return root;
  }

  // What a provider gives comes first and is named by it: a person with a .conf looked for "file", found
  // "Manual" and met a form with keys and ports.
  const tabKeys = [["paste", L("Link or file")], ["sub", "Subscription"], ["manual", L("Fill in by hand")], ["warp", L("Cloudflare WARP (free)")], ["byedpi", L("ByeDPI (no VPN)")]];
  const order = tabKeys.map(([k]) => k);
  const panels = {};
  function show(key) {
    Object.entries(tabEls).forEach(([k, t]) => {
      const sel = k === key;
      t.classList.toggle("active", sel);
      t.setAttribute("aria-selected", sel ? "true" : "false");
      t.tabIndex = sel ? 0 : -1; // roving tabindex: only the active tab is in the tab order
    });
    content.setAttribute("aria-labelledby", "addconn-tab-" + key); // name the panel by its owning tab (ARIA tabs pattern)
    // Each panel is built once and kept: switching tabs used to rebuild the form and silently threw
    // away what had been typed into it (BW-11).
    if (!panels[key]) panels[key] = key === "paste" ? pasteTab() : key === "manual" ? manualTab() : key === "byedpi" ? byedpiTab() : key === "warp" ? warpTab() : subTab();
    content.replaceChildren(panels[key]);
    associateLabels(content); // the tab's fields are injected AFTER modal()'s one-shot associateLabels ran — re-wire them
  }
  // Two rows where five names do not fit in one (a phone's tabs are a grid, elsewhere a flex row).
  const tabBar = el("div", { class: "tabs", role: "tablist", style: "flex-wrap:wrap;row-gap:0;grid-auto-flow:row;grid-template-columns:repeat(auto-fit,minmax(96px,1fr))" }, ...tabKeys.map(([k, label]) => {
    const t = el("div", { class: "tab", id: "addconn-tab-" + k, role: "tab", tabindex: "-1", "aria-controls": "addconn-panel", onclick: () => { show(k); t.focus(); } }, label);
    t.addEventListener("keydown", ev => {
      if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); show(k); }
      else if (ev.key === "ArrowRight" || ev.key === "ArrowLeft") {
        ev.preventDefault();
        const nk = order[(order.indexOf(k) + (ev.key === "ArrowRight" ? 1 : order.length - 1)) % order.length];
        show(nk); tabEls[nk].focus();
      }
    });
    tabEls[k] = t; return t;
  }));
  back = modal({ title: t("Add connection"), body: el("div", {}, tabBar, content) });
  show("paste");
  takeFiles(back, files => { show("paste"); panels.paste.onFiles(files); });
  // modal() focused what existed when it opened: the panel was still empty, so focus landed on the
  // panel box and a paste right after opening went nowhere (A-11). The link field takes it now.
  const firstField = content.querySelector("textarea, input:not([type=hidden]):not([type=file]), select");
  if (firstField) firstField.focus({ preventScroll: true });
}

// execCopy and copyManualModal used to live here. They are copyText's fallback rungs, copyText lives
// in app.js, and app.js loads on every page while this chunk loads only when Connections is opened —
// so on Diagnostics, whose four Copy buttons need nothing else from Connections, pressing Copy raised
// `ReferenceError: execCopy is not defined` and the button did nothing at all: no text, no toast, no
// visible error. Measured on the test router. They now live beside copyText in web/dist/app.js.

// ── Connection forms ──────────────────────────────────────────────────────────────────────────
// manualForm, externalForm and the health-target picker live HERE, not in app.js, and the reason is
// the initial payload: app.js is fetched before the panel is interactive on a router with a slow
// uplink, and these three are reachable only from this page — every caller is in this file. Together
// they were ~9 KB gzip of a budget that had reached 99%.
//
// The opposite case is documented in app.js for execCopy: a Copy control exists on pages reached
// without ever opening Connections, so putting its helper in this chunk threw ReferenceError. The
// test is not "is it about connections" but "can a caller run before this chunk loads". These cannot.

// healthTargetPicker turns the health field into a measured choice.
//
// An anycast probe answers from the edge NEAREST THE EXIT, so it mostly measures how far the exit is
// from you and says little about the path to the services the tunnel carries. Measured on the
// operator's router: through Exit C, Cloudflare answered in 180 ms while Telegram took 444 ms;
// through the Netherlands the same pair was 144 and 210 ms. Same tunnels, different verdict depending
// on what you probe — so the choice deserves numbers rather than a default nobody revisits.
//
// The measurement runs THROUGH THIS CONNECTION (netdiag takes an egress), which is the only way the
// numbers mean anything: a target measured over the WAN says nothing about the tunnel.
function healthTargetPicker(input, endpointID) {
  // Declared INSIDE the function on purpose. A top-level `const` in a chunk collides with the
  // same name in an app.js the browser is still running: with the panel open across an upgrade,
  // the first visit to Connections fetches the new chunk beside the old app.js, and
  // "Identifier 'HEALTH_TARGETS' has already been declared" aborts the chunk — the page renders
  // nothing, with the error only in the console. Reproduced exactly that way while moving these
  // functions here. Function declarations survive the same collision (they may be redeclared);
  // a const cannot, so it lives where no second declaration can reach it.
  // HEALTH_TARGETS is the shortlist offered for a connection's health probe.
  //
  // Every entry was measured from a live router THROUGH two different tunnels before it was
  // put here, because a probe target that is slow or unreachable turns a working tunnel into a dead
  // one on the Failover page. www.kaspi.kz was tried and rejected on that evidence: 718–1961 ms through
  // the tunnels and flatly unreachable through one of them, because it is a full TLS website rather
  // than a probe endpoint. The six below answered through every tunnel tested, in 138–444 ms.
  //
  // The list is a SHORTLIST, not a whitelist: the field stays a free-text input with a datalist, so any
  // target the operator already relies on keeps working and can still be typed.
  const HEALTH_TARGETS = [
    { url: "http://cp.cloudflare.com/generate_204", note: L("Cloudflare · anycast, nearest edge to the exit") },
    { url: "http://detectportal.firefox.com/success.txt", note: L("Mozilla · anycast") },
    { url: "http://nmcheck.gnome.org/check_network_status.txt", note: "GNOME" },
    { url: "http://www.gstatic.com/generate_204", note: L("Google · anycast") },
    { url: "http://connectivitycheck.gstatic.com/generate_204", note: L("Google · Android's own check") },
    { url: "https://web.telegram.org", note: L("Telegram · what the tunnel actually carries") },
  ];
  const list = el("datalist", { id: "f-health-list" });
  const fill = (rows) => {
    list.innerHTML = "";
    rows.forEach(r => list.appendChild(el("option", { value: r.url, label: r.label || t(r.note) })));
  };
  fill(HEALTH_TARGETS);
  input.setAttribute("list", "f-health-list");

  const out = el("span", { class: "hint", style: "margin-left:8px" });
  const btn = el("button", { class: "btn btn-sm", type: "button" }, t("Measure & sort"));
  if (!endpointID) {
    // A connection with no id yet cannot be an egress, so there is nothing to measure through. Say
    // that instead of offering a button that would silently measure the WAN and label it this tunnel.
    btn.disabled = true;
    btn.title = t("Save the connection first — the probe has to run through it.");
  }
  btn.addEventListener("click", async () => {
    btn.disabled = true;
    const original = btn.textContent;
    btn.textContent = t("Measuring…");
    out.textContent = "";
    const scored = [];
    for (const target of HEALTH_TARGETS) {
      try {
        const r = await api.post("/api/netdiag", { target: target.url, egress: endpointID });
        // The daemon answers {reachable, latency_ms}. Reading `ok` instead — the name this code was
        // first written with — made every target report "unreachable" on a router where all six
        // answered in 173–444 ms, because an absent field is falsy and a wrong label is worse than no
        // label: it would have moved the operator off a target that was working.
        const ms = r && (r.latency_ms != null ? r.latency_ms : r.ms);
        const up = !!(r && (r.reachable != null ? r.reachable : r.ok));
        scored.push({ ...target, ms: (up && Number.isFinite(ms)) ? ms : null, failed: false });
      } catch (_) {
        // A request that never completed is not evidence about the target: say so separately.
        scored.push({ ...target, ms: null, failed: true });
      }
    }
    // Unreachable sinks to the bottom rather than sorting as zero, and says so: an empty cell next to
    // a target the operator is about to pick is exactly the trap this button exists to remove.
    scored.sort((a, b) => (a.ms == null) - (b.ms == null) || (a.ms || 0) - (b.ms || 0));
    fill(scored.map(s => ({ url: s.url,
      label: (s.ms != null ? t("{0} ms", s.ms) : s.failed ? t("not measured") : t("unreachable")) + " · " + s.note })));
    const best = scored.find(s => s.ms != null);
    out.textContent = best
      ? t("Fastest through this connection: {0} ({1} ms)", best.url, best.ms)
      : t("None of the shortlist answered through this connection.");
    btn.textContent = original;
    btn.disabled = false;
  });
  return el("div", { style: "display:flex;align-items:center;margin-top:6px" }, btn, out, list);
}

// needsServer: every connection dials a server and port except a Hysteria2 one through a Realm, whose
// rendezvous finds the server (QA-053: all three save paths refused one, so a pasted
// hysteria2+realm:// link could not be imported here and an imported one could not be edited).
function needsServer(e) { return !(e.protocol === "hysteria2" && e.params && e.params.realm); }

// connectionProtocolSupport is how a new connection of proto is carried here: "native" when the
// router (or the add-on core) takes it, "engine" when the router's own AmneziaWG cannot create it and
// WayHop's AmneziaWG engine runs it instead, "" when a save switched on is refused. "engine" is the
// daemon's own save check (engine_plugin in /api/native/capabilities, QA-133), not a second rule.
function connectionProtocolSupport(proto, items, plugins) {
  if (plugins && plugins[proto] && plugins[proto].core) return plugins[proto].carried ? "engine" : ""; // sing-box runs it on OpenWrt
  if (connectionProtocolRequirementIDs(proto).every(id => items[id] && items[id].state === "supported")) return "native";
  return plugins && plugins[proto] && plugins[proto].carried ? "engine" : "";
}

// enginePluginNote says what the daemon answered of WayHop's AmneziaWG engine for a new connection:
// that it runs it and why the router's own does not, with what is left to do - or, when it cannot
// run it either, why. The daemon's words are shown as sent, like a capability's detail.
function enginePluginNote(offer) {
  if (!offer) return "";
  if (offer.core) return offer.carried ? t("Runs inside sing-box, not as an interface of the router's own.") : "";
  const sentence = s => s ? s.charAt(0).toUpperCase() + s.slice(1) + (/[.!?]$/.test(s) ? "" : ".") : "";
  if (!offer.carried) return sentence(offer.blocked || "");
  // KeeneticOS runs AmneziaWG itself; the plugin is for a router that has no such update.
  const own = offer.component
    ? t("Install the WireGuard component in KeeneticOS (System settings, Component options): the next Apply then puts this connection on the router's own AmneziaWG.")
    : !offer.release ? "" : offer.installed
      ? t("Update KeeneticOS to {0} or newer if there is such an update for this router: the next Apply then puts this connection on the router's own AmneziaWG.", offer.release)
      : t("Update KeeneticOS to {0} or newer: the next Apply then puts this connection on the router's own AmneziaWG. Only if there is no such update for this router, install amneziawg-go on the Components page.", offer.release);
  if (own) return (offer.installed ? t("Runs on WayHop's AmneziaWG engine (amneziawg-go), not the router's own.") + " " : "") + own;
  return [t("Runs on WayHop's AmneziaWG engine (amneziawg-go), not the router's own."), sentence(offer.reason || ""),
    offer.installed ? "" : t("Install amneziawg-go on the Components page first."), offer.remedy || ""]
    .filter(Boolean).join(" ");
}

// nativeSupportNote is the protocol selector's hint where the router's own creates a new connection
// of proto. An AmneziaWG one may still run on WayHop's engine: settings newer than the router's own
// AmneziaWG (AmneziaWG 2 on KeeneticOS 4.2 to 5.0, a module older than them on OpenWrt) or amneziawg-go
// chosen below. engine_plugin answers for a connection with no settings, so the hint says when, and the
// Apply review names the engine each connection runs on.
function nativeSupportNote(proto) {
  return proto === "amneziawg"
    ? t("Supported natively, unless its settings need a newer AmneziaWG than the router's or amneziawg-go is chosen below: then WayHop's engine runs it. The Apply review says which.")
    : t("Supported natively: WayHop will use the router backend and can roll this connection back.");
}

// fQUIC is sing-box 1.14's QUIC tuning on Hysteria2 and TUIC (model.QUICTuningOf): the size QUIC starts
// at and whether it probes for larger. On Hysteria2, Chrome's handshake replaces the size.
function fQUIC(P, hy2) {
  return el("div", {},
    fInputValidated("f-quic-size", t("Initial QUIC packet size (bytes)"), P.initial_packet_size, "1200–1452",
      v => /^\d+$/.test(v) && v >= 1200 && v <= 1452 ? "" : "1200–1452"),
    fCheck("f-quic-nopmtud", t("No QUIC path MTU discovery"), P.disable_path_mtu_discovery),
    el("div", { class: "hint" }, t("For PPPoE, LTE or a VPN inside a VPN, where large QUIC packets vanish. Needs sing-box 1.14+."),
      hy2 ? " " + t("The size applies only with the Chrome fingerprint off.") : ""));
}

// manualForm builds the protocol form. Returns {el, collect}. Pass an endpoint to edit.
// saved: ep is a stored connection being edited, not one just pasted.
function manualForm(ep, saved) {
  ep = ep || {};
  const P = ep.params || {}, T = ep.tls || {}, R = ep.transport || {};
  const proto0 = ep.protocol || "vless";
  const dyn = el("div", { id: "f-dyn" });
  const advDyn = el("div", { id: "f-dyn-adv" }); // the protocol's advanced fields (see A in renderDyn)

  function renderDyn(proto) {
    dyn.innerHTML = "";
    advDyn.innerHTML = "";
    const add = (...e) => e.forEach(x => x && dyn.appendChild(x));
    // A marks a field as advanced: renderDyn moves it under the "Advanced" fold at the end (A-15), so
    // the open form is protocol, server and port, then the sign-in the protocol needs.
    const A = x => { if (x && x.dataset) x.dataset.adv = ""; return x; };
    if (proto === "vless") add(fInput("f-uuid", "UUID", P.uuid), fInput("f-flow", "Flow (e.g. xtls-rprx-vision, optional)", P.flow));
    else if (proto === "vmess") add(fInput("f-uuid", "UUID", P.uuid), A(fInput("f-aid", "Alter ID", P.alter_id || 0, { type: "number" })), A(fInput("f-scy", "Security (auto/aes-128-gcm/none)", P.security || "auto")));
    else if (proto === "trojan") add(fInput("f-password", "Password", P.password, { type: "password" }));
    else if (proto === "anytls") add(fInput("f-password", "Password", P.password, { type: "password" }),
      fSniCheck("f-sni", "SNI", T.sni), A(fInput("f-fp", "uTLS fingerprint (chrome…, optional)", T.fingerprint)),
      // Reality uses no pin (and no ECH): their fields are not shown there, and what it carries is kept.
      A(fCheck("f-insecure", "Allow insecure TLS", T.insecure)), T.type !== "reality" && A(fPins(T, P)), T.type !== "reality" && A(fKeyPins(T)), T.type !== "reality" && A(fECH(T.ech, false)));
    else if (proto === "shadowsocks") add(fSelect("f-method", "Method", SS_METHODS, P.method || SS_METHODS[0]), fInput("f-password", "Password", P.password, { type: "password" }));
    else if (proto === "hysteria2") add(fInput("f-password", "Password", P.password, { type: "password" }),
      // Open when set: a server that hops is never called on the Port above.
      P.hop_ports ? fHopPorts(P.hop_ports) : A(fHopPorts("")),
      fSniCheck("f-sni", "SNI", T.sni),
      // A Realm (needs sing-box 1.14) stands in for server and port: the rendezvous finds the server.
      A(fInput("f-realm", "Realm (realm://token@host/name, optional)", P.realm)),
      A(fInput("f-realm-stun", "Realm STUN servers (optional)", Array.isArray(P.realm_stun) ? P.realm_stun.join(",") : P.realm_stun)),
      A(fInput("f-obfs", "Obfs (salamander, optional)", P.obfs)), A(fInput("f-obfspw", "Obfs password", P.obfs_password, { type: "password" })), A(fCheck("f-insecure", "Allow insecure TLS", T.insecure)), A(fPins(T, P)), A(fKeyPins(T)),
      A(fCheck("f-hy2-noparrot", "No Chrome QUIC fingerprint (Ed25519 servers)", P.disable_chrome_parrot)), A(fECH(T.ech, true)), A(fQUIC(P, true)));
    else if (proto === "tuic") add(fInput("f-uuid", "UUID", P.uuid), fInput("f-password", "Password", P.password, { type: "password" }), fSniCheck("f-sni", "SNI", T.sni), A(fInput("f-cc", "Congestion control (bbr/cubic)", P.congestion_control)), A(fCheck("f-insecure", "Allow insecure TLS", T.insecure)), A(fPins(T, P)), A(fKeyPins(T)), A(fECH(T.ech, true)), A(fQUIC(P, false)));
    else if (proto === "wireguard" || proto === "amneziawg") {
      // The keys are checked as typed, as the Reality key is: a bad one was refused only at Add, in a
      // toast in the daemon's English, and the next bad key only after that one was fixed.
      add(fSecretValidated("f-pk", "Private key", P.private_key, "", realityPubkeyError), fInputValidated("f-ppk", "Peer public key", P.peer_public_key, "", realityPubkeyError),
        fSecretValidated("f-psk", "Pre-shared key (optional)", P.pre_shared_key, "", realityPubkeyError), fInput("f-addr", "Local address(es), comma-separated", asList(P.local_address).join(",")));
      // Per-tunnel link tuning (optional; blank = unset = current behavior). Read the
      // top-level Endpoint fields first, falling back to the legacy params.{mtu,
      // persistent_keepalive} so configs imported before these were promoted still show.
      const mtu0 = ep.mtu != null && ep.mtu !== 0 ? ep.mtu : (P.mtu != null ? P.mtu : "");
      const pka0 = ep.persistent_keepalive != null && ep.persistent_keepalive !== 0 ? ep.persistent_keepalive
        : (P.persistent_keepalive != null ? P.persistent_keepalive : "");
      add(A(el("div", { style: "display:flex;gap:12px" },
        el("div", { style: "flex:1;min-width:0" }, fInput("f-mtu", t("MTU"), mtu0, { type: "number", ph: t("e.g. 1420 — blank = auto") })),
        el("div", { style: "flex:1;min-width:0" }, fInput("f-keepalive", t("Persistent keepalive (s)"), pka0, { type: "number", ph: t("e.g. 25 — blank = off") })))));
      if (proto === "amneziawg") {
        // These parameters are what MAKES it AmneziaWG. Without them the tunnel is plain WireGuard, and a
        // peer that expects obfuscation simply will not answer — so "paste a .conf instead", which is what
        // stood here, left anyone entering a config by hand unable to produce a working connection.
        // H1-H4 are text, not numbers: they are 32-bit magic values that routinely exceed 2^31 and may be
        // a "min-max" range, and the .conf importer keeps them as strings for exactly that reason.
        const val = (k) => (P[k] === undefined || P[k] === null ? "" : P[k]);
        const cell = (k, label, opts) => el("div", { style: "min-width:0" },
          fInput("f-awg-" + k, label, val(k), opts || {}));
        // The track minimum is per group so each one lands on a SINGLE row: 3 and 4 fit at 96px, but the
        // five signature boxes needed 5 x 96 + 4 gaps = 520 in a 503px body, so I5 dropped to a row of its
        // own with three empty columns beside it. 84px gives exactly five across and still narrows on a
        // phone, where auto-fit reduces the count on its own.
        const grid = (min, ...kids) => el("div",
          { style: `display:grid;grid-template-columns:repeat(auto-fit,minmax(${min}px,1fr));gap:10px` }, ...kids);
        const group = (title, min, ...kids) => [el("div", { class: "card-title", style: "margin:12px 0 6px" }, title), grid(min, ...kids)];
        const det = el("details", { class: "awg-obf" },
          el("summary", {}, t("Obfuscation (AmneziaWG)")),
          el("div", { class: "hint", style: "margin:6px 0 2px" },
            t("Copy these from the provider's .conf. Leave every box blank for plain WireGuard behaviour.")),
          ...group(t("Junk packets"), 96, cell("jc", "Jc", { type: "number" }),
            cell("jmin", "Jmin", { type: "number" }), cell("jmax", "Jmax", { type: "number" })),
          ...group(t("Junk headers"), 96, cell("s1", "S1", { type: "number" }), cell("s2", "S2", { type: "number" }),
            cell("s3", "S3", { type: "number" }), cell("s4", "S4", { type: "number" })),
          ...group(t("Magic headers"), 96, cell("h1", "H1"), cell("h2", "H2"), cell("h3", "H3"), cell("h4", "H4")),
          ...group(t("Signatures (AmneziaWG 3.x)"), 84, cell("i1", "I1"), cell("i2", "I2"), cell("i3", "I3"),
            cell("i4", "I4"), cell("i5", "I5")));
        // The helper (POST /api/awg/check and /api/awg/ipacket): what is wrong with these values before
        // anything is saved, and a signature packet to start from. The values are read as collect()
        // types them, over what the connection already carries (3.x keys this form has no box for).
        const box = (k) => det.querySelector("#f-awg-" + k);
        const awgParams = () => {
          const p = { ...P };
          for (const k of ["jc", "jmin", "jmax", "s1", "s2", "s3", "s4"]) { const v = box(k).value.trim(); if (v === "") delete p[k]; else p[k] = parseInt(v, 10) || 0; }
          for (const k of ["h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5"]) { const v = box(k).value.trim(); if (v === "") delete p[k]; else p[k] = v; }
          return p;
        };
        const report = el("div", { class: "awg-report", role: "status" });
        const check = el("button", { type: "button", class: "btn btn-ghost btn-sm" }, t("Check settings"));
        check.addEventListener("click", async () => {
          check.disabled = true;
          try {
            const r = await api.post("/api/awg/check", { params: awgParams() });
            const lines = (r.findings || []).map((f) => el("div", { class: f.level === "error" ? "field-err" : "field-warn" }, f.text));
            report.replaceChildren(...(lines.length ? lines : [el("div", { class: "hint" }, t("No problems found."))]),
              ...(r.need ? [el("div", { class: "hint" }, t("Needs AmneziaWG {0}.", r.need))] : []));
          } catch (e) { report.replaceChildren(el("div", { class: "field-err" }, errNode(e.message))); } finally { check.disabled = false; }
        });
        const kind = el("select", { "aria-label": t("Signature shape") },
          el("option", { value: "quic" }, t("QUIC (the start of an HTTP/3 connection)")), el("option", { value: "dns" }, t("DNS query")));
        const domain = el("input", { type: "text", placeholder: t("Domain to ask for"), "aria-label": t("Domain to ask for"), hidden: "" });
        kind.addEventListener("change", () => { domain.hidden = kind.value !== "dns"; });
        const gen = el("button", { type: "button", class: "btn btn-ghost btn-sm" }, t("Make a signature"));
        gen.addEventListener("click", async () => {
          const slot = ["i1", "i2", "i3", "i4", "i5"].map(box).find((b) => !b.value.trim());
          if (!slot) return toast(t("I1-I5 are all filled; clear one first."), "err");
          gen.disabled = true;
          try { slot.value = (await api.post("/api/awg/ipacket", { kind: kind.value, name: domain.value })).value; slot.focus(); } catch (e) { toast(e.message, "err"); } finally { gen.disabled = false; }
        });
        det.append(el("div", { style: "display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-top:10px" }, check, kind, domain, gen),
          el("div", { class: "hint" }, t("Signatures need not match the server: only this side sends them, before the handshake, and the server drops them.")),
          report);
        // Opened when the endpoint already carries any of them, so editing never hides a value in force.
        if (Object.keys(P).some((k) => /^(jc|jmin|jmax|s[1-4]|h[1-4]|i[1-5])$/.test(k))) det.open = true;
        add(det);
        // Which AmneziaWG runs it (Endpoint.awg_userspace). Automatic is the router's own - its kernel
        // module, or KeeneticOS's and OpenWrt's native tunnels - whenever it can carry these settings,
        // and amneziawg-go when they need a newer generation. The router's own may be generation 1 or
        // 2, so the newest one is offered here rather than decided for the operator.
        const eng = el("select", { id: "f-awg-engine" },
          el("option", { value: "auto" }, t("Automatic: the router's own AmneziaWG when it can carry these settings")),
          el("option", { value: "userspace" }, t("amneziawg-go: the newest AmneziaWG, in userspace")));
        eng.value = ep.awg_userspace ? "userspace" : "auto";
        add(A(el("div", { class: "field" }, el("label", {}, t("AmneziaWG engine")), eng,
          el("div", { class: "hint" }, t("amneziawg-go must be installed on the Components page. It is slower than the router's own AmneziaWG and holds 60-120 MB of RAM under load; the Apply review says which one each connection runs on.")))));
      }
    } else if (proto === "snell") {
      // sing-box speaks Snell v4 (optional HTTP obfuscation) and v6 (traffic shaping); each version's
      // own field is the one that applies, the other is ignored on save.
      add(fInput("f-psk", "Pre-shared key", P.psk, { type: "password" }), fSelect("f-snell-ver", "Version", ["4", "6"], String(P.version || 4)),
        A(fSelect("f-snell-obfs", "HTTP obfuscation (v4)", ["none", "http"], P.obfs_mode || "none")),
        A(fInput("f-snell-host", "Obfs host (v4)", P.obfs_host)),
        A(fSelect("f-snell-mode", "Traffic shaping (v6)", ["default", "unshaped", "unsafe-raw"], P.mode || "default")));
    } else if (proto === "openconnect") {
      // No profile format exists, so everything is entered here. The router answers only what these
      // fields hold; a server that asks anything else at sign-in will not connect, and the hint says so.
      add(fSelect("f-oc-flavor", "Server type", ["anyconnect", "gp", "fortinet", "f5", "pulse", "nc"], P.flavor || "anyconnect"),
        fInput("f-user", "Username", P.username), fInput("f-password", "Password", P.password, { type: "password" }),
        fInput("f-oc-group", "Group (optional)", P.auth_group), fInput("f-oc-totp", "TOTP secret (optional)", P.totp_secret),
        A(fInput("f-oc-cert", "Server certificate pin (optional)", P.server_cert)),
        A(fCheck("f-oc-noudp", "TLS only (no DTLS/ESP)", P.no_udp)),
        el("div", { class: "hint" }, t("The router cannot answer an interactive sign-in prompt: the server must accept just these fields.")));
    } else if (proto === "ssh") {
      // Any VPS that takes an SSH login is an exit: a password or a pasted PEM key (with its
      // passphrase when encrypted), and the server's host keys - without them sing-box accepts any
      // server, so the hint says what that costs and the Apply review repeats it. It also says the
      // exit is TCP only (sing-box's ssh outbound has no UDP), before anyone routes calls through it.
      // A key imported from a sing-box config is a list of lines; String() of it would join them
      // with commas, which the next save refuses, so both lists are joined with line breaks.
      add(fInput("f-user", "Username", P.user, { ph: "root" }),
        fInput("f-password", "Password", P.password, { type: "password" }),
        fText("f-ssh-key", "Private key", asList(P.private_key).join("\n"), "-----BEGIN OPENSSH PRIVATE KEY-----"),
        fInput("f-ssh-pass", "Key passphrase (optional)", P.private_key_passphrase, { type: "password" }),
        fText("f-ssh-hostkey", "Host keys (one per line, as ssh-keyscan prints them)", asList(P.host_key).join("\n"), "ssh-ed25519 AAAA…"),
        el("div", { class: "hint full" }, t("TCP only, no UDP (calls, games). Without a host key the router accepts any server, so whoever intercepts the connection can read it.")),
        A(fInput("f-ssh-ver", "Client version (optional)", P.client_version, { ph: "SSH-2.0-OpenSSH_9.6" })));
    } else if (proto === "openvpn") {
      // The certificates and keys come from the pasted .ovpn; the form edits what an operator changes:
      // the transport and the sign-in. A new one without a profile says where it starts.
      add(fSelect("f-ovpn-net", "Transport", ["udp", "tcp"], P.network || "udp"),
        fInput("f-user", "Username", P.username), fInput("f-password", "Password", P.password, { type: "password" }));
      const have = [P.ca && "CA", P.cert && t("client certificate"), P.control_wrap && P.control_wrap.replace(/_/g, "-"),
        P.mode === "static_key" && t("static key")].filter(Boolean);
      add(el("div", { class: "hint" }, have.length
        ? t("From the OpenVPN profile: {0}.", have.join(", "))
        : t("Paste the .ovpn profile under «Link or file»: its certificates and keys come from it. This form edits the server, transport and sign-in.")));
      if (Array.isArray(P.servers) && P.servers.length > 1) {
        add(el("div", { class: "hint" }, t("The profile lists {0} servers; the fields above edit the first, the rest come from the profile.", P.servers.length)));
      }
    } else if (proto === "olcrtc") {
      // Saved by an older build: olcRTC was removed, so the form explains instead of editing.
      add(el("div", { class: "hint full" }, t("olcRTC is no longer supported: the project ended and WayHop removed it. Delete this connection, or keep it disabled.")));
    } else if (proto === "socks" || proto === "http") add(fInput("f-user", "Username (optional)", P.username), fInput("f-password", "Password (optional)", P.password));

    if (["vless", "vmess", "trojan"].includes(proto)) {
      add(el("div", { class: "card-title", style: "margin:16px 0 8px" }, "Security"));
      // Reality borrows a real TLS-1.3 site's SNI as camouflage; a bad/unreachable front
      // silently breaks the connection. Suggest known-good fronts + remind to Check — shown
      // only for Reality (a plain-TLS SNI must be the server's OWN domain, not a front).
      const frontHint = el("div", { class: "hint", id: "f-sni-fronthint", style: "margin:-2px 0 8px;display:none" },
        t("Reality mimics a real site — pick a major TLS-1.3 host (suggestions in the field), then Check it's reachable + TLS 1.3."));
      // Pins are not used with Reality (its own key authenticates the server), so the field is hidden
      // there; what a Reality link brought is kept, and the Apply review says it is unused.
      const pinsBox = fPins(T, P), keyPinsBox = fKeyPins(T);
      add(fSelect("f-sec", "TLS", ["none", "tls", "reality"], T.type || (T.enabled ? "tls" : "none")),
        fSniCheck("f-sni", "SNI", T.sni), frontHint, A(fInput("f-fp", "uTLS fingerprint (chrome…, optional)", T.fingerprint)), A(pinsBox), A(keyPinsBox),
        fInputValidated("f-pbk", "Reality public key", T.public_key, "base64 x25519 (43–44 chars)", realityPubkeyError),
        fInputValidated("f-sid", "Reality short id", T.short_id, "hex, even length, ≤16 (optional)", shortIdError));
      // ECH applies to plain TLS only: sing-box refuses it with Reality. A Reality link's config (v2rayN
      // writes one) is kept switched off, and said here rather than on every Apply.
      const echBox = fECH(T.type === "reality" ? null : T.ech, false);
      const realityECH = T.type === "reality" && T.ech && T.ech.config ? el("div", { class: "hint" }, t("This link's ECH config is not used: sing-box cannot combine ECH with Reality.")) : null;
      add(A(echBox), A(realityECH));
      add(A(el("div", { class: "card-title", style: "margin:16px 0 8px" }, "Transport")));
      add(A(fSelect("f-tt", "Type", ["tcp", "ws", "grpc", "http", "httpupgrade"], R.type || "tcp")),
        A(fInput("f-path", "Path (ws/http)", R.path)), A(fInput("f-host", "Host header (ws/http)", R.host)),
        A(fInput("f-sname", "gRPC service name", R.service_name)));
      // Offer the Reality fronts (datalist) + the hint ONLY when security=reality.
      const frontsDL = el("datalist", { id: "f-sni-fronts" }, ...realityFrontOptions());
      dyn.appendChild(frontsDL);
      // Upgrade the datalist to the server-curated catalog (more + labeled entries) once it loads;
      // harmless if the fetch never resolves (the REALITY_FRONTS fallback is already rendered).
      if (!REALITY_DESTS_CACHE) loadRealityDests().then(() => {
        if (REALITY_DESTS_CACHE && frontsDL.isConnected) {
          while (frontsDL.firstChild) frontsDL.removeChild(frontsDL.firstChild);
          realityFrontOptions().forEach(o => frontsDL.appendChild(o));
        }
      });
      const secSel = dyn.querySelector("#f-sec"), sniInp = dyn.querySelector("#f-sni");
      const syncFronts = () => {
        const on = secSel && secSel.value === "reality";
        if (sniInp) { if (on) sniInp.setAttribute("list", "f-sni-fronts"); else sniInp.removeAttribute("list"); }
        frontHint.style.display = on ? "" : "none";
        pinsBox.style.display = on ? "none" : "";
        if (keyPinsBox) keyPinsBox.style.display = pinsBox.style.display;
        echBox.style.display = secSel && secSel.value === "tls" ? "" : "none";
        if (realityECH) realityECH.style.display = on ? "" : "none";
        echBox.sync();
      };
      if (secSel) secSel.addEventListener("change", syncFronts);
      syncFronts();
    }
    // Multiplex: only these four outbounds have the field, so another protocol has no box and loses it.
    if (["vless", "vmess", "trojan", "shadowsocks"].includes(proto)) add(A(fMux(ep.multiplex, dyn.querySelector("#f-flow"))));
    // Fields marked advanced go under the fold in the order they were built.
    [...dyn.children].filter(n => n.hasAttribute("data-adv")).forEach(n => advDyn.appendChild(n));
    associateLabels(advDyn);
    associateLabels(dyn); // re-wire labels for the freshly-rebuilt protocol fields (a protocol switch bypasses modal()'s one-shot associateLabels)
  }
  renderDyn(proto0);

  const protocolChoices = PROTOCOLS.slice();
  if (proto0 && !protocolChoices.includes(proto0)) protocolChoices.push(proto0);
  const protoSel = el("select", { id: "f-proto", "aria-describedby": "f-proto-support",
    onchange: e => { renderDyn(e.target.value); pathSync(e.target.value); paintProtocolCapabilities(lastProtocolSet, null); } },
    ...protocolChoices.map(p => el("option", { value: p, "data-base-label": p }, p)));
  protoSel.value = proto0;
  const protoSupportText = el("span", {});
  const protoRetry = el("button", { class: "btn btn-sm", type: "button", style: "display:none;margin-left:8px" }, t("Retry"));
  const protoSupport = el("div", { id: "f-proto-support", class: "hint", "aria-live": "polite", style: "margin-top:6px" },
    protoSupportText, protoRetry);
  const serverInp = el("input", { type: "text", id: "f-server", value: ep.server || "" });
  const portInp = el("input", { type: "number", id: "f-port", min: "1", max: "65535", value: ep.port || "" });
  const serverErr = el("span", { class: "hint", style: "color:var(--err);display:block;font-size:.82em" });
  const portErr = el("span", { class: "hint", style: "color:var(--err);display:block;font-size:.82em" });
  serverInp.addEventListener("input", () => { serverErr.textContent = serverInp.value.trim() ? "" : t("required"); });
  portInp.addEventListener("input", () => { const v = parseInt(portInp.value, 10); portErr.textContent = (v >= 1 && v <= 65535) ? "" : t("1–65535"); });
  serverInp.addEventListener("change", () => { // "vpn.example:8443" is a host and a port
    const a = splitAddress(serverInp.value);
    if (!a || !["", "http", "https"].includes(a.scheme) || a.path.length > 1) return;
    serverInp.value = a.host;
    if (a.port) { portInp.value = a.port; portInp.dispatchEvent(new Event("input", { bubbles: true })); }
  });
  // Path to server: set in its own dialog; here only a read-only line (WireGuard / AmneziaWG only).
  const pathLine = ufPathField(ep);
  const pathSync = p => { if (pathLine) ufShow(pathLine, UF_CARRIED.includes(p)); };
  pathSync(proto0);
  // Field order (A-15): the protocol decides every field below it, so it comes first; then where the
  // server is, the name, and the sign-in that protocol needs. Tuning (uTLS, pins, ECH, transport,
  // multiplex, QUIC, MTU, the health-check target) is folded under "Advanced". The fold opens on its
  // own when the connection already carries a value there, so editing never hides a setting in force,
  // and an error on a folded field opens it (openFoldsAround). Open or closed survives a protocol switch.
  const healthInp = el("input", { type: "text", id: "f-health", value: (ep.health && ep.health.url) || "", placeholder: t("http://cp.cloudflare.com/generate_204  ·  or 1.1.1.1 / gateway IP") });
  const advFold = el("details", { class: "form-adv" }, el("summary", {}, t("Advanced")),
    advDyn,
    el("div", { class: "field", style: "margin-top:12px" },
      el("label", {}, "Health-check target (optional — what this tunnel pings to prove it's alive)"),
      healthInp, healthTargetPicker(healthInp, ep.id || "")));
  const advInForce = () => {
    const shown = n => { for (let a = n; a && a !== advFold; a = a.parentElement) if (a.hidden || (a.style && a.style.display === "none")) return false; return true; };
    return [...advFold.querySelectorAll("input, select, textarea")].filter(shown).some(n => {
      if (n.type === "checkbox" || n.type === "radio") return n.checked;
      if (n.tagName === "SELECT") return n.selectedIndex > 0;
      if (n.type === "search" || n.type === "file") return false;
      const v = n.value.trim();
      return v !== "" && v !== "0" && v !== "auto";
    });
  };
  const wrap = el("div", {},
    el("div", { class: "field" }, el("label", {}, "Protocol"), protoSel, protoSupport),
    el("div", { style: "display:flex;gap:12px" },
      el("div", { class: "field", style: "flex:2;min-width:0" }, el("label", {}, "Server"), serverInp, serverErr),
      el("div", { class: "field", style: "flex:1;min-width:0" }, el("label", {}, "Port"), portInp, portErr)),
    el("div", { class: "field" }, el("label", {}, "Name"), el("input", { type: "text", id: "f-name", value: ep.name || "" })),
    dyn,
    advFold,
    pathLine);
  if (ep.protocol && advInForce()) advFold.open = true;

  let lastProtocolSet = null;
  let protocolCapabilitiesVerified = false;
  let needsCore = false, onSupport = () => {}; // gateAdd
  function capabilityReason(item) {
    if (!item) return t("Support was not reported by this router.");
    return [item.detail, item.remedy].filter(Boolean).join(" ");
  }
  // otherWay: the button beside "needs sing-box", where the router could run this connection without it.
  const otherWay = () => needsCore && connRouterCan && protoSel.value === "wireguard"
    ? el("div", { style: "margin-top:6px" }, letRouterRun("btn btn-sm btn-primary", loadProtocolCapabilities)) : "";
  function paintProtocolCapabilities(response, error) {
    const set = response && response.capability_set ? response.capability_set : response;
    const items = set && set.items;
    const demo = !!(response && response.demo);
    const verified = !!items && !set.probe_error && !error;
    lastProtocolSet = verified ? response : null;
    protocolCapabilitiesVerified = verified;
    const plugins = (verified && response.engine_plugin) || {};
    connRouterCan = !!(plugins.wireguard && plugins.wireguard.router);
    connWgLacksCore = !!(plugins.wireguard && plugins.wireguard.core && !plugins.wireguard.carried);
    const requirementsOf = proto => plugins[proto] && plugins[proto].core ? ["engine.singbox"] : connectionProtocolRequirementIDs(proto);
    // Lacking the core alone, a type can still be filled in: it is saved switched off (gateAdd).
    const core = verified && items["engine.singbox"];
    const coreBroken = !!core && core.state !== "unknown" && core.reason_code === "BINARY_NOT_RUNNABLE"; // it is there and cannot start
    const coreGone = proto => !!core && core.state !== "supported" && (core.reason_code === "MISSING_BINARY" || coreBroken) && proto !== "olcrtc" &&
      requirementsOf(proto).includes("engine.singbox") && !connectionProtocolSupport(proto, items, plugins);
    let enabledCount = 0;
    [...protoSel.options].forEach(option => {
      const supported = verified && ((demo && option.value !== "olcrtc") ||
        connectionProtocolSupport(option.value, items, plugins) !== "");
      const needs = !supported && coreGone(option.value);
      option.disabled = !supported && !needs;
      if (!option.disabled) enabledCount++;
      const base = option.dataset.baseLabel || option.value;
      option.textContent = base + (supported ? "" : needs ? t(" — needs sing-box") : verified ? t(" — unavailable on this router") : t(" — support not verified"));
    });
    if (!ep.protocol && verified && protoSel.selectedOptions[0] && protoSel.selectedOptions[0].disabled) {
      const first = [...protoSel.options].find(option => !option.disabled);
      if (first) { protoSel.value = first.value; renderDyn(first.value); pathSync(first.value); }
    }
    protoSel.disabled = !verified || enabledCount === 0;
    protoSel.dataset.capabilityReady = verified ? "true" : "false";
    const selected = protoSel.selectedOptions[0];
    const requirements = requirementsOf(protoSel.value);
    const failed = verified ? requirements.map(id => items[id]).find(item => !item || item.state !== "supported") : null;
    protoSupportText.classList.remove("field-warn");
    needsCore = !demo && coreGone(protoSel.value);
    if (!verified) {
      protoSupportText.textContent = t("WayHop could not verify this router. No new connection type can be selected until the check succeeds.");
      protoRetry.style.display = "inline-flex";
    } else if (demo && selected && !selected.disabled) {
      protoSupportText.textContent = t("Demo mode: this connection is saved for interface preview; no router connection is activated.");
      protoRetry.style.display = "none";
    } else if (selected && selected.disabled || needsCore) {
      const why = [capabilityReason(failed), enginePluginNote(plugins[protoSel.value])].filter(Boolean).join(" ");
      // "Retained" is said of a stored connection only: a link that was just pasted is not saved.
      protoSupportText.textContent = needsCore && coreBroken ? t("sing-box is installed, but it does not start on this router, so {0} cannot run. Save it switched off; Components says why.", protoSel.value.toUpperCase())
        : saved ? t("This saved or imported type is retained but cannot be activated on this router. ") + why
        : needsCore ? t("{0} needs sing-box, which is not installed. The connection is saved switched off and goes on by itself once sing-box is installed.", protoSel.value.toUpperCase())
          : t("This router cannot run {0}: {1}", protoSel.value, why);
      protoSupportText.append(otherWay());
      protoRetry.style.display = "none";
    } else if (connectionProtocolSupport(protoSel.value, items, plugins) === "engine") {
      protoSupportText.textContent = enginePluginNote(plugins[protoSel.value]);
      protoRetry.style.display = "none";
    } else if (protoSel.value === "wireguard" || protoSel.value === "amneziawg") {
      protoSupportText.textContent = nativeSupportNote(protoSel.value);
      protoRetry.style.display = "none";
    } else {
      // Said at the point of choice: with the add-on missing this connection saves but carries nothing.
      const sb = (state.health && state.health.singbox) || {};
      protoSupportText.textContent = sb.available === false
        ? t("Needs the sing-box add-on, which is not installed: it will be saved but will not carry traffic until sing-box is installed on Components.")
        : t("Supported through the optional sing-box compatibility add-on.");
      protoSupportText.classList.toggle("field-warn", sb.available === false);
      protoRetry.style.display = "none";
    }
    onSupport();
  }
  let protocolCheckBusy = false;
  async function loadProtocolCapabilities() {
    if (protocolCheckBusy) return;
    protocolCheckBusy = true;
    protoRetry.disabled = true;
    protoSupportText.textContent = t("Checking router support…");
    onSupport();
    try { paintProtocolCapabilities(await api.get("/api/native/capabilities"), null); }
    catch (e) { paintProtocolCapabilities(null, e); }
    finally { protocolCheckBusy = false; protoRetry.disabled = false; onSupport(); }
  }
  protoRetry.addEventListener("click", loadProtocolCapabilities);
  function supportError() {
    const option = protoSel.selectedOptions[0];
    if (!protocolCapabilitiesVerified) return t("WayHop could not check what this router can run. Try again.");
    if (!option || option.disabled) return protoSupportText.textContent || t("This connection type is unavailable on this router.");
    if (needsCore && saved && ep.enabled !== false) return protoSupportText.textContent; // switched on, the daemon refuses it
    // An OpenVPN connection's certificates exist only in a pasted profile; saved without one it is a
    // connection the next Apply refuses ("missing required ca"), so say where it starts instead.
    if (option.value === "openvpn" && !P.ca && !P.static_key) {
      return t("Paste the .ovpn profile under «Link or file»: its certificates and keys come from it. This form edits the server, transport and sign-in.");
    }
    return "";
  }
  paintProtocolCapabilities(null, null);
  loadProtocolCapabilities();

  function collect() {
    const g = id => { const e = document.getElementById(id); return e ? e.value.trim() : ""; };
    const gc = id => { const e = document.getElementById(id); return e ? e.checked : false; };
    const proto = g("f-proto");
    const out = { id: ep.id || "", name: g("f-name"), protocol: proto, engine: proto === "amneziawg" ? "amneziawg" : proto === "olcrtc" ? "olcrtc" : "singbox", server: g("f-server"), port: parseInt(g("f-port"), 10) || (proto === "openconnect" ? 443 : proto === "ssh" ? 22 : 0), enabled: ep.enabled !== false && !needsCore, params: {} };
    if (!out.id) out.id = (proto + "-" + out.server + "-" + out.port).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
    // Off only for what this router lacks: the daemon switches it on once that is there.
    if (needsCore && ep.enabled !== false || ep.xhttp_held) out.held = {};
    const p = out.params;
    if (["vless", "vmess", "tuic"].includes(proto)) p.uuid = g("f-uuid");
    if (proto === "vless" && g("f-flow")) p.flow = g("f-flow");
    if (proto === "vmess") { p.alter_id = parseInt(g("f-aid"), 10) || 0; p.security = g("f-scy") || "auto"; }
    if (["trojan", "anytls", "hysteria2", "tuic", "shadowsocks", "socks", "http"].includes(proto) && g("f-password")) p.password = g("f-password");
    if (proto === "shadowsocks") p.method = g("f-method");
    if (proto === "hysteria2" && g("f-obfs")) { p.obfs = g("f-obfs"); if (g("f-obfspw")) p.obfs_password = g("f-obfspw"); }
    if (proto === "hysteria2" && gc("f-hy2-noparrot")) p.disable_chrome_parrot = true;
    if (proto === "hysteria2" && g("f-hop")) p.hop_ports = g("f-hop");
    if (proto === "hysteria2" && g("f-realm")) {
      p.realm = g("f-realm"); if (g("f-realm-stun")) p.realm_stun = g("f-realm-stun");
      // No server to name it by, and one rendezvous serves many realms (QA-058): host, made unique.
      if (!ep.id) out.id = rlUniqueId(("hysteria2-realm-" + (p.realm.split("/")[2] || "").replace(/^.*@/, "")).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/-$/, ""));
    }
    if (proto === "tuic" && g("f-cc")) p.congestion_control = g("f-cc");
    if (["hysteria2", "tuic"].includes(proto)) {
      if (g("f-quic-size")) p.initial_packet_size = parseInt(g("f-quic-size"), 10);
      if (gc("f-quic-nopmtud")) p.disable_path_mtu_discovery = true;
    }
    if (["wireguard", "amneziawg"].includes(proto)) {
      p.private_key = g("f-pk"); p.peer_public_key = g("f-ppk"); if (g("f-psk")) p.pre_shared_key = g("f-psk"); if (g("f-addr")) p.local_address = g("f-addr").split(",").map(s => s.trim()).filter(Boolean);
      // A stored single string stays a string when it is unchanged: Save with no edit made a pending
      // "Local address" change out of the shape alone (U-D2).
      const wasAddr = ep.params && ep.params.local_address;
      if (typeof wasAddr === "string" && Array.isArray(p.local_address) && p.local_address.join(",") === wasAddr.split(",").map(s => s.trim()).filter(Boolean).join(",")) p.local_address = wasAddr;
      // Per-tunnel link tuning → top-level Endpoint fields (mtu / persistent_keepalive).
      // Blank/0 omits the field entirely (zero-value = "unset" = current behavior). When
      // the user sets an explicit value, drop any legacy params.{mtu,persistent_keepalive}
      // carried by the keep-map below so there's a single source of truth (the generator
      // reads the top-level field).
      const mtu = parseInt(g("f-mtu"), 10);
      if (mtu > 0) { out.mtu = mtu; delete p.mtu; } else { out.mtu = 0; }
      const pka = parseInt(g("f-keepalive"), 10);
      if (pka > 0) { out.persistent_keepalive = pka; delete p.persistent_keepalive; } else { out.persistent_keepalive = 0; }
    }
    if (proto === "amneziawg") {
      // Same typing rule as internal/importer/conf.go, deliberately: Jc/Jmin/Jmax and S1-S4 are small and
      // become ints, while H1-H4 and I1-I5 stay STRINGS — strconv.Atoi overflows on a 32-bit router build
      // and would zero the header, breaking the handshake. A cleared box removes the key rather than
      // leaving the previous value in place, so blanking a field in the editor actually blanks it.
      for (const k of ["jc", "jmin", "jmax", "s1", "s2", "s3", "s4"]) {
        const v = g("f-awg-" + k);
        if (v === "") delete p[k]; else p[k] = parseInt(v, 10) || 0;
      }
      for (const k of ["h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5"]) {
        const v = g("f-awg-" + k);
        if (v === "") delete p[k]; else p[k] = v;
      }
      // collect() builds the endpoint from the form alone, so a field with no control here is lost on
      // save; the engine choice has one, and only an AmneziaWG connection may carry it.
      if (g("f-awg-engine") === "userspace") out.awg_userspace = true;
    }
    if (["socks", "http"].includes(proto) && g("f-user")) p.username = g("f-user");
    if (proto === "anytls") {
      out.tls = { enabled: true, type: "tls", sni: g("f-sni") || out.server, insecure: gc("f-insecure") };
      if (g("f-fp")) out.tls.fingerprint = g("f-fp");
      if (T.alpn) out.tls.alpn = T.alpn;
    }
    if (proto === "olcrtc") Object.assign(p, P); // a retired connection keeps what it was saved with
    if (proto === "openconnect") {
      if (g("f-oc-flavor") !== "anyconnect") p.flavor = g("f-oc-flavor");
      for (const [id, key] of [["f-user", "username"], ["f-password", "password"], ["f-oc-group", "auth_group"],
        ["f-oc-totp", "totp_secret"], ["f-oc-cert", "server_cert"]]) if (g(id)) p[key] = g(id);
      if (gc("f-oc-noudp")) p.no_udp = true;
    }
    if (proto === "ssh") {
      for (const [id, key] of [["f-user", "user"], ["f-password", "password"], ["f-ssh-key", "private_key"],
        ["f-ssh-pass", "private_key_passphrase"], ["f-ssh-ver", "client_version"]]) if (g(id)) p[key] = g(id);
      // One key per line; blank lines and ssh-keyscan's "# host SSH-2.0-..." banners are not keys.
      const hk = g("f-ssh-hostkey").split("\n").map(s => s.trim()).filter(s => s && s[0] !== "#");
      if (hk.length) p.host_key = hk;
    }
    if (proto === "snell") {
      p.psk = g("f-psk");
      p.version = parseInt(g("f-snell-ver"), 10) || 4;
      if (p.version === 4 && g("f-snell-obfs") === "http") { p.obfs_mode = "http"; if (g("f-snell-host")) p.obfs_host = g("f-snell-host"); }
      if (p.version === 6 && g("f-snell-mode") !== "default") p.mode = g("f-snell-mode");
    }
    if (proto === "openvpn") {
      // Everything the profile carried stays; the form's three fields override their params.
      Object.assign(p, P);
      p.network = g("f-ovpn-net") || "udp";
      // A profile with several remotes is dialled from its server list, never from the Server and
      // Port fields, so an edit there changed nothing the core used (QA-151). As the form says, the
      // fields are the list's first entry; the rest stay as the profile gave them.
      if (Array.isArray(p.servers) && p.servers.length > 1) {
        p.servers = [{ ...p.servers[0], server: out.server, port: out.port, network: p.network }, ...p.servers.slice(1)];
      }
      if (g("f-user")) { p.username = g("f-user"); p.password = g("f-password"); } else { delete p.username; delete p.password; }
    }
    if (document.getElementById("f-sec")) {
      const sec = g("f-sec");
      if (sec === "reality") out.tls = { enabled: true, type: "reality", sni: g("f-sni"), fingerprint: g("f-fp"), public_key: g("f-pbk"), short_id: g("f-sid") };
      else if (sec === "tls") out.tls = { enabled: true, type: "tls", sni: g("f-sni"), fingerprint: g("f-fp") };
      // The form has no ALPN / allow-insecure inputs, so carry them over from the
      // imported config — otherwise an unrelated edit (rename, port change) silently
      // drops them and breaks a tunnel that needed a specific ALPN or self-signed TLS.
      if (out.tls && T.alpn) out.tls.alpn = T.alpn;
      if (out.tls && sec === "tls" && T.insecure) out.tls.insecure = true;
    }
    if (["hysteria2", "tuic"].includes(proto)) { out.tls = { enabled: true, type: "tls", sni: g("f-sni") || out.server, insecure: gc("f-insecure") }; if (T.alpn) out.tls.alpn = T.alpn; }
    if (document.getElementById("f-tt")) {
      const tt = g("f-tt");
      if (tt && tt !== "tcp") { out.transport = { type: tt }; if (g("f-path")) out.transport.path = g("f-path"); if (g("f-host")) out.transport.host = g("f-host"); if (tt === "grpc" && g("f-sname")) out.transport.service_name = g("f-sname"); }
    }
    // What the original TLS block carried and this form has no control for goes back in, as the keep
    // map below does for params (QA-035..037): an HTTPS proxy's whole block (the http form has no TLS
    // fields), Reality on AnyTLS (no security select there), the fragment flags a sing-box import sets,
    // insecure under Reality, uTLS on QUIC. Only into a block of the same type, and only where the form
    // left the key unset, so a value the form does render is never resurrected after being cleared.
    if (proto === "http" && T.enabled) out.tls = Object.assign({}, T);
    else if (out.tls && T.enabled) {
      if (proto === "anytls" && T.type === "reality") Object.assign(out.tls, { type: "reality", public_key: T.public_key, short_id: T.short_id });
      if (T.type === out.tls.type) {
        // cipher_suites too: an imported `cs=` has no control here, and a save without it dropped the
        // parameter silently (BW-04).
        const carry = ["fragment", "record_fragment", "insecure", "cipher_suites"].concat(document.getElementById("f-fp") ? [] : ["fingerprint"]);
        // Pins only where the form has no field for them (certificate pins: HTTPS proxy; key pins: none to show).
        carry.push("pin_cert_may_be_ca", "pin_cert_beside_chain", "pin_cert_may_be_ca_of", "pin_cert_beside_chain_of",
          ...(document.getElementById("f-pins") ? [] : ["pin_cert_sha256"]), ...(document.getElementById("f-pinkeys") ? [] : ["pin_pubkey_sha256"]));
        carry.forEach(k => { if (T[k] !== undefined && out.tls[k] === undefined) out.tls[k] = T[k]; });
      }
    }
    // ECH: from its controls where the form shows them (TLS, not Reality); elsewhere what the block
    // carried goes back, like the keys above - the config a Reality link brought, kept switched off.
    if (out.tls && proto !== "http") {
      const ech = echValue();
      if (ech) out.tls.ech = ech;
      else if (ech === null && T.ech && T.type === out.tls.type) out.tls.ech = T.ech;
      // Certificate pins from their field, cleared ones included; a form without it carries them above.
      // Left as it was, the pins stay as stored, a legacy Hysteria pin in its parameter: the daemon
      // refuses a malformed pin only in the field the form writes, so one kept from a link an older
      // WayHop imported does not hold an unrelated edit, and the Apply review still reports it.
      // Public-key pins from their box, which only shows them: Remove empties it, and the save drops them.
      const keyPinsEl = document.getElementById("f-pinkeys");
      if (keyPinsEl) { const k = splitPins(keyPinsEl.value); if (k.length) out.tls.pin_pubkey_sha256 = k; }
      const pinsEl = document.getElementById("f-pins");
      if (pinsEl && pinsEl.value.trim() === pinsEl.defaultValue) {
        ["pin_cert_sha256", "pin_cert_may_be_ca", "pin_cert_beside_chain", "pin_cert_may_be_ca_of", "pin_cert_beside_chain_of"]
          .forEach(k => { if (T[k] !== undefined) out.tls[k] = T[k]; });
        if (P.pin_sha256) p.pin_sha256 = P.pin_sha256;
      } else if (pinsEl) {
        out.tls.pin_cert_sha256 = splitPins(g("f-pins"));
        // Where the pins came from (model TLS.pin_cert_may_be_ca / _beside_chain) is about the pins a flag
        // came with, not pins typed beside them: it holds while one of those remains, its _of list naming
        // them when they are not all the pins. A legacy Hysteria pin has Hysteria's meaning.
        const now = [...new Set(out.tls.pin_cert_sha256.map(pinHex))];
        const had = flag => T[flag] ? (T[flag + "_of"] || T.pin_cert_sha256 || []).map(pinHex) : [];
        const about = (flag, from) => {
          const left = now.filter(h => from.includes(h));
          delete out.tls[flag]; delete out.tls[flag + "_of"];
          if (left.length) out.tls[flag] = true;
          if (left.length && left.length < now.length) out.tls[flag + "_of"] = left;
        };
        about("pin_cert_may_be_ca", had("pin_cert_may_be_ca"));
        about("pin_cert_beside_chain", had("pin_cert_beside_chain").concat(P.pin_sha256 ? [pinHex(P.pin_sha256)] : []));
      }
    }
    // collect() starts from nothing, so the multiplex is set here or lost: from its box, which only the
    // four protocols that carry one render.
    const muxBox = document.getElementById("f-mux-box");
    const mux = muxBox && muxBox.value();
    if (mux) out.multiplex = mux;
    const healthEl = document.getElementById("f-health");
    const hv = healthEl ? healthEl.value.trim() : null; // null = field not rendered (preserve prior); "" = present-but-cleared (user wants the probe removed)
    if (hv) out.health = { url: hv, interval: (ep.health && ep.health.interval) || 60, tolerance: (ep.health && ep.health.tolerance) || 50 };
    else if (hv === null && ep.health) out.health = ep.health;
    // Carry over EVERY param the form has no input for, so editing (or re-saving an
    // import of) an endpoint never silently drops it. The form only surfaces the common
    // identity/transport fields; protocol params parsed from a link/.conf that have no
    // input must be preserved here or an unrelated edit (rename, port change) — and even
    // the first save after a paste-import — breaks the tunnel. AmneziaWG junk/header
    // params (jc…h4/i1-i5) MUST match the server; WG/AWG mtu + persistent_keepalive,
    // vless packet_encoding, ss udp_over_tcp/plugin(_opts), hy2 hop_interval, and tuic
    // udp_relay_mode/zero_rtt_handshake/udp_over_stream/heartbeat are all round-tripped
    // by the generator and otherwise lost. (New endpoints have empty P → no-op.)
    const keep = {
      // vcn: a link's verify name (Xray's verifyPeerCertByName), and fm: its Xray finalmask (model
      // ParamFinalMask), both kept only to be shared again.
      vless: ["packet_encoding", "vcn", "fm"],
      vmess: ["vcn", "fm"],
      trojan: ["vcn", "fm"],
      anytls: ["vcn", "fm"],
      shadowsocks: ["udp_over_tcp", "plugin", "plugin_opts", "fm"],
      hysteria2: ["up_mbps", "down_mbps", "hop_interval", "hop_interval_max", "bbr_profile",
        "obfs_min_packet_size", "obfs_max_packet_size", "vcn", "fm"],
      tuic: ["udp_relay_mode", "zero_rtt_handshake", "udp_over_stream", "heartbeat", "vcn", "fm"],
      snell: ["userkey", "reuse", "network"],
      // sing-box 1.14's algorithm limits, from an import or the API; the form has no field for them.
      ssh: ["cipher", "mac", "kex_algorithm"],
      // mtu / persistent_keepalive are NOT kept in params here — they are now surfaced as
      // explicit top-level Endpoint fields (out.mtu / out.persistent_keepalive) by the
      // WG/AWG branch above, which is their single source of truth (the generator reads the
      // top-level field). The collect() above migrates any legacy params.mtu into it.
      // peers: a multi-[Peer] wg-quick .conf (importer/conf.go); the form edits the first peer only.
      wireguard: ["reserved", "peers"],
      // ONLY reserved: the sixteen obfuscation fields are all rendered by the AWG form above,
      // whose collect() deletes a cleared key ON PURPOSE ("blanking a field actually blanks it").
      // Listing them here resurrected every cleared value from P - clear h1, Save, and the old
      // h1 came silently back - because a user-deleted key and a never-rendered key both read as
      // undefined. A keep entry is for fields the form does NOT render, and for AWG that is
      // reserved alone.
      // and the AmneziaWG 3.x keys no field renders, which must match the server's (importer/conf.go
      // awgKeys3/awgBools3): a rename used to drop them and the tunnel stopped coming up (QA-021).
      amneziawg: ["reserved", "peers", "header_protection_key", "content_padding_addition", "rekey_after_time",
        "rekey_timeout", "reject_after_time", "keepalive_timeout", "max_handshake_attempts", "random_trailers",
        "disable_cookies"],
    };
    (keep[proto] || []).forEach(k => { if (P[k] !== undefined && p[k] === undefined) p[k] = P[k]; });
    // collect() starts from nothing, so the carrier is set here or lost on every save.
    if (UF_CARRIED.includes(proto) && ep.carrier) out.carrier = ep.carrier; // set in the path dialog
    return out;
  }
  // requiredChecks: the fields a connection of this type cannot work without, as [input, message]
  // pairs for checkFields(). A VLESS without its UUID used to save, and the error surfaced only at
  // Apply, in English, far from the form.
  function requiredChecks() {
    const q = id => wrap.querySelector("#" + id);
    const v = id => { const n = q(id); return n ? n.value.trim() : ""; };
    const proto = v("f-proto");
    const out = [];
    // The same rule the save paths apply (needsServer): a Hysteria2 realm needs neither.
    const e = collect(), srvNeeded = needsServer(e);
    // A server typed with a space, a path or a scheme ("exa mple.com", "https://x/") was saved and
    // failed only at the core; one stored before is left to edit as it is (as the server checks).
    const srv = v("f-server"), srvBad = srv && srv !== String(ep.server || "").trim() && /[\s/?#@\\]/.test(srv);
    if (q("f-server")) out.push([q("f-server"), !srvNeeded ? "" : !srv ? t("Enter the server address.") : srvBad ? t("Enter a host name or an IP address, with no options or spaces.") : ""]);
    // A name typed here that another connection has (case and outer spaces ignored) was saved: two
    // "AmneziaWG NL" then stood in every group, list and rule picker. A name the connection already
    // had (a pasted link's, an older twin) is left as it is.
    const nm = v("f-name"), nmKey = nm.toLowerCase();
    const twin = nm && nmKey !== String(ep.name || "").trim().toLowerCase()
      && ((state.profile && state.profile.endpoints) || []).find(x => x.id !== (e.id || ep.id) && String(x.name || "").trim().toLowerCase() === nmKey);
    if (q("f-name")) out.push([q("f-name"), twin ? t("Another connection is already named {0}.", twin.name) : ""]);
    if (q("f-port")) {
      const raw = v("f-port"), n = Number(raw);
      out.push([q("f-port"), raw ? (Number.isInteger(n) && n >= 1 && n <= 65535 ? "" : t("Enter a port between 1 and 65535."))
        : srvNeeded && !e.port ? t("Enter the server port.") : ""]);
    }
    // WireGuard link tuning: an MTU of 50 was refused at Add in a toast in the daemon's English, and a
    // keepalive of -5 was dropped without a word. An MTU stored before is left as it is (as the daemon).
    const num = (id, lo, hi) => { const raw = v(id), n = Number(raw); return !raw || (Number.isInteger(n) && n >= lo && n <= hi); };
    if (q("f-mtu")) out.push([q("f-mtu"), num("f-mtu", 576, 9200) || v("f-mtu") === String(ep.mtu || (ep.params || {}).mtu || "") ? "" : t("Enter an MTU from 576 to 9200, or leave it blank.")]);
    if (q("f-keepalive")) out.push([q("f-keepalive"), num("f-keepalive", 0, 65535) ? "" : t("Enter the keepalive in seconds, from 0 to 65535, or leave it blank.")]);
    // So was a local address that is not an IP or a prefix ("10.0.0.2/33"); one stored before stays.
    const ipOk = a => { const [ip, len, x] = a.split("/"); if (x != null || (len != null && !/^\d{1,3}$/.test(len))) return false;
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return ip.split(".").every(o => +o <= 255) && !(+len > 32);
      return ip.includes(":") && /^[0-9a-f:.]+$/i.test(ip) && !(+len > 128); };
    const badAddr = v("f-addr") !== asList((ep.params || {}).local_address).join(",") && v("f-addr").split(",").map(s => s.trim()).find(a => a && !ipOk(a));
    if (q("f-addr")) out.push([q("f-addr"), badAddr ? t("{0} is not an IP address or prefix: use a form such as 10.0.0.2/32 or fd00::2/128, several separated by commas.", badAddr) : ""]);
    // Reality chosen with no public key was saved, and the generator then renders plain TLS: a
    // connection that cannot reach a Reality server, with nothing saying why.
    // Pushed whatever the TLS type, so switching away from Reality clears the mark it left.
    if (q("f-pbk")) out.push([q("f-pbk"), v("f-sec") === "reality" && !v("f-pbk") ? t("Enter the Reality public key from your provider.") : ""]);
    if (["vless", "vmess", "tuic"].includes(proto) && q("f-uuid")) out.push([q("f-uuid"), v("f-uuid") ? "" : t("Enter the UUID from your provider.")]);
    // One saved without it before is left to edit as it is.
    if (proto === "openvpn" && q("f-user")) out.push([q("f-user"), P.auth_user_pass && !v("f-user") && (!saved || P.username) ? t("Enter the user name from your provider: this profile signs in with it.") : ""]);
    // An SSH exit with neither a password nor a key was refused at Add in the daemon's English
    // ("missing required password or private_key").
    if (proto === "ssh" && q("f-password")) out.push([q("f-password"), v("f-password") || v("f-ssh-key") ? "" : t("Enter the password or paste the private key.")]);
    // So was a WireGuard/AmneziaWG one with no private key ("missing required private_key").
    if (["wireguard", "amneziawg"].includes(proto) && q("f-pk")) out.push([q("f-pk"), v("f-pk") ? "" : t("Enter the private key of this tunnel.")]);
    // And a Snell one with no pre-shared key ("missing required psk").
    if (proto === "snell" && q("f-psk")) out.push([q("f-psk"), v("f-psk") ? "" : t("Enter the pre-shared key from your provider.")]);
    if (["trojan", "shadowsocks", "hysteria2", "tuic", "anytls"].includes(proto) && q("f-password")) out.push([q("f-password"), v("f-password") ? "" : t("Enter the password.")]);
    return out;
  }
  return { el: wrap, collect, supportError, requiredChecks,
    support: () => ({ busy: protocolCheckBusy, verified: protocolCapabilitiesVerified, needsCore, note: protoSupportText.firstChild ? protoSupportText.firstChild.textContent : "", other: otherWay, retry: loadProtocolCapabilities }),
    onSupport: fn => { onSupport = fn; fn(); } };
}

// byedpiForm edits a ByeDPI connection (engine "byedpi", competitor gap 4): ciadpi runs on the router
// as a local SOCKS proxy, so there is no server; the one setting is its strategy, ciadpi's own flags,
// which the daemon checks on save and refuses with the reason. The presets are upstream's examples.
const BYEDPI_PRESETS = ["--disorder 1 --auto=torst --tlsrec 1+s", "--fake -1 --ttl 8", "--proto=http,tls --disorder 3 --auto=none"];
function byedpiForm(ep) {
  ep = ep || {};
  const P = ep.params || {};
  const name = el("input", { type: "text", id: "f-name", value: ep.name || "ByeDPI" });
  const strat = el("input", { type: "text", id: "f-strategy", value: P.strategy || "", placeholder: BYEDPI_PRESETS[0], spellcheck: "false" });
  // Presets by name, the flags they stand for on hover and in the field once picked (C3-14, A-16: the
  // buttons were the raw ciadpi flags). The names say what each one does to the connection.
  const names = [t("Split and reorder (start here)"), t("Fake first packet"), t("Reorder HTTP and TLS only")];
  const presetBtns = BYEDPI_PRESETS.map((p, i) => el("button", { type: "button", class: "btn btn-sm sx-facet", title: p,
    "aria-pressed": strat.value === p ? "true" : "false", onclick: () => { strat.value = p; syncPresets(); } }, names[i] || p));
  const syncPresets = () => presetBtns.forEach((b, i) => { const on = strat.value.trim() === BYEDPI_PRESETS[i]; b.setAttribute("aria-pressed", on ? "true" : "false"); b.classList.toggle("on", on); });
  strat.addEventListener("input", syncPresets); syncPresets();
  const presets = el("div", { style: "display:flex;flex-wrap:wrap;gap:6px;margin-top:6px" }, ...presetBtns);
  // Whether the ByeDPI component is on the router, with the way to install it when it is not.
  const comp = el("div", { class: "hint", role: "status", style: "margin-bottom:12px" }, t("Checking the ByeDPI component…"));
  api.get("/api/updater/engines").then(d => {
    const e = ((d && d.engines) || []).find(x => x.id === "byedpi");
    const present = !!(e && e.installed && e.installed.present);
    byedpiPresent = present;
    comp.replaceChildren(present ? t("The ByeDPI component is installed.") : t("The ByeDPI component is not installed: this connection cannot run until it is."),
      present ? "" : " ", present ? "" : el("a", { href: "#updater" }, t("Install")));
    comp.style.color = present ? "" : "var(--warn)";
  }, () => { comp.textContent = t("Could not check the ByeDPI component; see Components."); });
  const wrap = el("div", {},
    el("div", { class: "hint", style: "margin-bottom:8px" },
      t("ByeDPI runs on the router as a local proxy that reshapes the start of each connection so DPI cannot read the site name. Send a routing list to it; it needs the ByeDPI component.")),
    comp,
    el("div", { class: "field" }, el("label", {}, t("Name")), name),
    el("div", { class: "field" }, el("label", {}, t("Strategy")), presets, strat,
      el("div", { class: "hint", style: "margin-top:4px" }, t("Pick a preset, or type ciadpi flags. Empty uses the first preset."))));
  function collect() {
    const g = id => { const e = document.getElementById(id); return e ? e.value.trim() : ""; };
    const out = { ...ep, name: g("f-name"), engine: "byedpi", protocol: "socks", server: "", port: 0,
      enabled: ep.enabled !== false, params: { ...P } };
    if (!out.id) {
      const base = (out.name || "byedpi").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "byedpi";
      out.id = rlUniqueId(base.startsWith("byedpi") ? base : "byedpi-" + base); // a second "ByeDPI" replaced the first (QA-058)
    }
    const v = g("f-strategy");
    if (v) out.params.strategy = v; else delete out.params.strategy;
    return out;
  }
  return { el: wrap, collect };
}

// byedpiRefusalText says the daemon's refusal (model/byedpi.go ValidateByeDPIStrategy) in the panel's
// language. QA-239: it stayed English under a translated lead ("ciadpi не примет такую стратегию:
// strategy word "reboot" is not a ciadpi flag"). The word or flag the user typed stays as typed; a
// shape not listed here is shown as sent.
function byedpiRefusalText(s) {
  const why = {
    "the daemon sets where it listens": t("the daemon sets where it listens"),
    "the daemon supervises it": t("the daemon supervises it"),
    "it runs as a SOCKS proxy here": t("it runs as a SOCKS proxy here"),
    "it writes a file": t("it writes a file"),
  };
  // The word comes Go-quoted (%q): «\"1\"» for the "1" the user typed.
  const unq = q => { try { return JSON.parse("\"" + q + "\""); } catch (_) { return q; } };
  let m;
  if ((m = /^strategy word "(.*)" is not a ciadpi flag$/.exec(s))) return t("\"{0}\" is not a ciadpi flag", unq(m[1]));
  if ((m = /^strategy word "(.*)" has a quote: /.exec(s))) return t("\"{0}\" has a quote: each word goes to ciadpi as it is, so leave quotes out", unq(m[1]));
  if ((m = /^strategy word "(.*)" has a character ciadpi flags never use$/.exec(s))) return t("\"{0}\" has a character that ciadpi flags never use", unq(m[1]));
  if ((m = /^strategy flag --(\S+) is not allowed: (.+)$/.exec(s))) return t("--{0} is not allowed: {1}", m[1], why[m[2]] || m[2]);
  if ((m = /^strategy flag --(\S+) takes no value$/.exec(s))) return t("--{0} takes no value", m[1]);
  if ((m = /^strategy flag --(\S+) needs a value$/.exec(s))) return t("--{0} needs a value", m[1]);
  if ((m = /^strategy flag --(\S+) takes inline data only/.exec(s))) return t("--{0} takes inline data only (\":...\"), not a file", m[1]);
  return s;
}

// byedpiStrategyRefused puts the daemon's refusal of a ByeDPI strategy (model/byedpi.go) under the
// form's Strategy field with a translated lead and detail (byedpiRefusalText). It was an English toast
// ending in a hint about drafts. False for any other refusal.
function byedpiStrategyRefused(msg, root) {
  const m = /(strategy (?:word|flag|has)\b.*?)(?:\. Save it disabled.*)?$/.exec(String(msg || ""));
  const input = root && root.querySelector("#f-strategy");
  if (!m || !input) return false;
  fieldError(input, t("ciadpi does not take this strategy: {0}", byedpiRefusalText(m[1])));
  input.focus();
  return true;
}

// externalForm edits an external-interface endpoint (engine="external"). These have
// no protocol/server — they route through an existing kernel interface — so the
// protocol form (which defaults to vless and demands server/port) does not apply.
function externalForm(ep) {
  ep = ep || {};
  const P = ep.params || {};
  const name = el("input", { type: "text", id: "f-name", value: ep.name || "" });
  const iface = el("input", { type: "text", id: "f-iface", value: P.interface || "", placeholder: "awg1" });
  const epip = el("input", { type: "text", id: "f-epip", value: P.endpoint_ip || "", placeholder: t("optional — e.g. {0}", "198.51.100.20") });
  // A native tunnel gets the same health field a proxy connection has, because the monitor already
  // treats it the same: targetsFrom reads e.Health.URL for EVERY enabled endpoint and probes an
  // external one through its kernel interface. Only this dialog omitted the field, so the one shape
  // of connection live routers are actually built from could not be given a probe target —
  // it fell back to the group's, which is what made a tunnel that was fast to the probe and slow to
  // the traffic look like the best exit.
  const health = el("input", { type: "text", id: "f-health", value: (ep.health && ep.health.url) || "",
    placeholder: t("http://cp.cloudflare.com/generate_204  ·  or 1.1.1.1 / gateway IP") });
  const wrap = el("div", {},
    el("div", { class: "hint", style: "margin-bottom:12px" },
      t("Routes through an existing kernel interface (an AmneziaWG / WireGuard tunnel configured outside WayHop). It has no protocol of its own.")),
    el("div", { class: "field" }, el("label", {}, t("Name")), name),
    el("div", { class: "field" }, el("label", {}, t("Bound interface")), iface),
    el("div", { class: "field" }, el("label", {}, t("Endpoint IP (anti-recursion bypass, optional)")), epip),
    el("div", { class: "field" },
      el("label", {}, t("Health-check target (optional — what this tunnel pings to prove it's alive)")),
      health, healthTargetPicker(health, ep.id || "")));
  // An adopted kernel tunnel takes a carrier when it is WireGuard / AmneziaWG (model IsWGFamily).
  const pathLine = ufPathField(ep);
  if (pathLine) wrap.appendChild(pathLine);
  function collect() {
    const g = id => { const e = document.getElementById(id); return e ? e.value.trim() : ""; };
    // protocol, server and port are not on this form; an adopted tunnel's are kept as they were
    // (a rename used to blank them - QA-042), a hand-made one has none.
    const out = { ...ep, name: g("f-name"), engine: "external", protocol: ep.protocol || "", server: ep.server || "",
      port: ep.port || 0, enabled: ep.enabled !== false, params: { ...P } };
    out.params.interface = g("f-iface");
    if (g("f-epip")) out.params.endpoint_ip = g("f-epip"); else delete out.params.endpoint_ip;
    const hv = g("f-health");
    // Same shape manualForm writes, so an endpoint keeps its cadence when only the URL is edited.
    if (hv) out.health = { url: hv, interval: (ep.health && ep.health.interval) || 60, tolerance: (ep.health && ep.health.tolerance) || 50 };
    else delete out.health;
    if (!UF_CARRIED.includes(out.protocol)) delete out.carrier; // the path itself is set in its own dialog
    return out;
  }
  return { el: wrap, collect };
}

/* ---------- Path to server (underlay failover) ----------
 * How one tunnel reaches its own server: straight through the provider, or through other connections
 * ("via connections") with failover between them. A property of the tunnel, so it lives on the
 * tunnel's card (ufPathSection) and is set in its own dialog (openPathEditor); it does not change
 * which sites go through the tunnel. Live state: GET /api/underlay; contract: underlay-failover/API.md. */

// Protocols that can ride over another connection, or carry one (an adopted kernel tunnel too).
const UF_CARRIED = ["wireguard", "amneziawg"];

// The live picture from GET /api/underlay, shared by every panel drawn within a few seconds.
let ufLiveCache = { at: 0, map: null, pending: null };
function ufLiveMap() {
  if (ufLiveCache.map && Date.now() - ufLiveCache.at < 4000) return Promise.resolve(ufLiveCache.map);
  if (ufLiveCache.pending) return ufLiveCache.pending;
  ufLiveCache.pending = api.get("/api/underlay").then(d => {
    const m = {};
    ((d && d.tunnels) || []).forEach(x => { m[x.id] = x; });
    ufLiveCache = { at: Date.now(), map: m, pending: null };
    return m;
  }, () => { ufLiveCache.pending = null; return ufLiveCache.map || {}; });
  return ufLiveCache.pending;
}
function ufLiveForget() { ufLiveCache = { at: 0, map: ufLiveCache.map, pending: null }; }

function ufShow(n, on) { n.hidden = !on; n.style.display = on ? "" : "none"; }

// ufObserve is GET /api/underlay/observe for one tunnel (null on 404 or any error), cached briefly.
const ufObsCache = {};
function ufObserve(id) {
  const c = ufObsCache[id];
  if (c && Date.now() - c.at < 10000) return c.p;
  const p = api.get("/api/underlay/observe?endpoint=" + encodeURIComponent(id)).catch(() => null);
  ufObsCache[id] = { at: Date.now(), p };
  return p;
}

// ufIsWG mirrors model.Endpoint.IsWGFamily: the only endpoints that can carry or be carried.
function ufIsWG(x) {
  if (!x) return false;
  if (x.engine === "amneziawg") return true;
  if (x.engine === "external") return UF_CARRIED.includes(x.protocol);
  return x.protocol === "wireguard";
}

// ufCarrierChoices are the connections `selfId` may go through: WG-family tunnels, not itself, not
// one that itself goes through another (one level only), which also rules out a cycle.
function ufCarrierChoices(selfId) {
  return (state.profile.endpoints || []).filter(x => x.id !== selfId && ufIsWG(x) &&
    !(x.carrier && (x.carrier.paths || []).length));
}

// ufTech is the small technical name under a display name: the router's interface, else the server.
function ufTech(e) {
  if (!e) return "";
  return (e.params && e.params.interface) || e.server || "";
}

// Icons are built as SVG elements (check-dom: no innerHTML). Each is a list of [tag, attributes].
const UF_ICON = {
  router: [["rect", { x: "3", y: "13", width: "18", height: "7", rx: "2" }],
    ["path", { d: "M7 16.5h.01M11 16.5h.01M8 9a6 6 0 0 1 8 0M5.5 6.5a10 10 0 0 1 13 0" }]],
  exit: [["circle", { cx: "12", cy: "12", r: "9" }],
    ["path", { d: "M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18" }]],
};
function ufIcon(parts) {
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("focusable", "false");
  parts.forEach(([tag, attrs]) => {
    const n = document.createElementNS(NS, tag);
    Object.keys(attrs).forEach(k => n.setAttribute(k, attrs[k]));
    svg.appendChild(n);
  });
  return svg;
}

function ufLat(ms) {
  return el("span", { class: "uf-lat " + (ms ? (ms > 200 ? "mid" : "") : "none") }, ms ? t("{0} ms", ms) : "—");
}

function ufPathWord(p) {
  switch (p.state) {
    case "active": return t("in use now");
    case "standby": return t("standby");
    case "failed": return t("not answering");
    case "quarantine": return p.until ? t("quarantined until {0}", ufClock(p.until)) : t("quarantined");
    case "down": return t("interface down");
    default: return p.state || "";
  }
}

function ufConn(kind) { return el("div", { class: "uf-conn " + (kind || ""), "aria-hidden": "true" }, el("span")); }

function ufStation(icon, name, sub, cls) {
  return el("div", { class: "uf-station " + (cls || "") },
    el("div", { class: "uf-dot" }, ufIcon(icon)),
    el("div", { class: "uf-st-n" }, name),
    sub ? el("div", { class: "uf-st-s" }, sub) : null);
}

// ufPathLine is the compact metro line: Router -> the via connection in use (with every alternative
// as a pill that switches to it) -> the tunnel's server. u is the live tunnel or null.
function ufPathLine(e, u, act) {
  const c = e.carrier || {};
  const paths = (u && u.paths) || (c.paths || []).map(id => ({ id, name: (findEndpoint(id) || {}).name || id.replace(/^wan:/, ""), state: "" }));
  const st = u ? u.state : "";
  const serverName = (u && u.exit && u.exit.name) || t("Server");
  const serverSub = (u && u.exit && u.exit.detail) || e.server || "";
  const router = ufStation(UF_ICON.router, t("Router"), "", "ok");
  if (!paths.length) {
    return el("div", { class: "uf-line uf-line-c" }, router, ufConn(""),
      el("div", { class: "uf-hop direct" }, el("div", { class: "uf-t" }, el("b", {}, t("Direct through the provider")))),
      ufConn(""), ufStation(UF_ICON.exit, serverName, serverSub, "ok"));
  }
  const isDown = st === "down", isDirect = st === "direct";
  const active = u ? paths.find(p => p.id === u.active) : null;
  // A path lists either tunnels or provider channels (model.validateCarriers), and the line says which.
  const wanPath = String(paths[0].id).startsWith("wan:");
  const alts = el("div", { class: "uf-alts", role: "group", "aria-label": wanPath ? t("Provider channels") : t("Via connections") });
  paths.forEach(p => {
    const on = active && p.id === active.id;
    const cls = on ? "on" : (p.state === "failed" || p.state === "down") ? "bad" : p.state === "quarantine" ? "q" : "";
    const word = ufPathWord(p);
    const b = el("button", { type: "button", class: "uf-alt " + cls, "aria-pressed": on ? "true" : "false",
      title: p.name + (word ? ": " + word : "") + (p.rtt_ms ? ", " + t("{0} ms", p.rtt_ms) : ""),
      "aria-label": (on ? "" : t("Go through {0}", ufShort(p.name)) + ". ") + p.name + (word ? ": " + word : "") },
      el("i", { "aria-hidden": "true" }), ufShort(p.name),
      p.rtt_ms && !on ? el("small", {}, t("{0} ms", p.rtt_ms)) : null);
    if (!on && u && act) b.addEventListener("click", () => act(p.id, ufShort(p.name)));
    else if (!u) b.disabled = true;
    alts.appendChild(b);
  });
  const d = (u && u.direct) || { allowed: !!c.direct };
  if (d.allowed && d.state !== "blocked") {
    const on = isDirect;
    const b = el("button", { type: "button", class: "uf-alt d" + (on ? " on" : ""), "aria-pressed": on ? "true" : "false",
      title: t("Direct through the provider") }, el("i", { "aria-hidden": "true" }), t("direct"));
    if (!on && u && act) b.addEventListener("click", () => act("direct", t("Direct through the provider")));
    else if (!u) b.disabled = true;
    alts.appendChild(b);
  }
  const title = active ? ufShort(active.name) : isDirect ? t("Direct through the provider") : u ? t("none answers") : ufShort(paths[0].name);
  const hop = el("div", { class: "uf-hop " + (active ? "active" : isDirect ? "warn" : isDown ? "fail" : "") },
    el("div", { class: "uf-k" }, wanPath ? t("Provider channel") : t("Via connection")),
    el("div", { class: "uf-t" }, el("b", { title: active ? active.name : null }, title), active ? ufLat(active.rtt_ms) : null),
    alts);
  const tunOk = !u || u.tunnel_ms > 0;
  return el("div", { class: "uf-line uf-line-c" }, router,
    ufConn(isDown ? "err" : isDirect ? "off" : ""), hop, ufConn(isDown || !tunOk ? "err" : ""),
    ufStation(UF_ICON.exit, serverName, serverSub, tunOk ? "ok" : "err"));
}

// ufPathNote is the one sentence under the line: what happens on a failure, then the last switch.
// The full history lives in Diagnostics.
function ufPathNote(e, u) {
  const has = e.carrier && (e.carrier.paths || []).length;
  if (!has) return t("The tunnel reaches its server straight through the provider.");
  if (!u) return t("Reading the live state…");
  const active = (u.paths || []).find(p => p.id === u.active);
  let s;
  if (active) s = t("If {0} stops answering, the tunnel moves to the next working connection by itself.", ufShort(active.name));
  else if (u.state === "direct") s = t("No via connection answers, so the tunnel goes through the provider for now.");
  else s = t("Nothing carries the tunnel right now.");
  if (u.pinned) s += " " + t("Chosen by hand: it holds until the next failure.");
  const h = (u.history || [])[0];
  if (h) s += " " + t("Last switch: {0}, {1}.", ufClock(h.at), ufHistText(h));
  // The switch history is kept in memory: a daemon restart empties it, and says so here (wave 7).
  else s += " " + t("No switches since the daemon started.");
  return s;
}

// ufPathSection is the "Path to server" section of a tunnel's card. Only WG-family tunnels have one.
function ufPathSection(e) {
  if (!ufIsWG(e)) return null;
  const body = el("div", {});
  const out = el("div", {});
  const setup = el("button", { class: "btn btn-sm", type: "button", "aria-label": t("Set up path") + " " + (e.name || e.id) }, t("Set up path"));
  setup.addEventListener("click", () => openPathEditor(e));
  // (Its own "Test tunnel" button is gone: the card's "Test" runs this too, through sec._test.)
  const retry = el("button", { class: "btn btn-sm", type: "button", hidden: "" }, t("Try preferred now"));
  const acts = el("div", { class: "insp-path-acts" }, retry);
  const sec = el("div", { class: "insp-path" },
    el("div", { class: "insp-path-h" }, el("span", { class: "insp-deps-t" }, t("Path to server")), setup),
    body, acts, out);
  let live = null;
  const draw = u => {
    live = u;
    body.replaceChildren(ufPathLine(e, u, select), el("div", { class: "hint insp-path-note" }, ufPathNote(e, u)));
    const first = u && (u.paths || [])[0];
    ufShow(retry, !!(u && u.state !== "ok" && first));
    if (first) retry.title = t("Try {0} now instead of waiting for the scheduled retry", ufShort(first.name));
  };
  const base = "/api/underlay/" + encodeURIComponent(e.id);
  async function select(pathId, label) {
    try { draw(await api.post(base + "/select", { path: pathId })); ufLiveForget(); toast(t("{0} now goes through {1}", ufShort(e.name || e.id), label), "ok"); }
    catch (err) { toast(err.message, "err"); }
  }
  retry.addEventListener("click", async () => {
    if (retry.disabled) return;
    retry.disabled = true;
    try { draw(await api.post(base + "/retry", {})); ufLiveForget(); }
    catch (err) { toast(err.message, "err"); }
    retry.disabled = false;
  });
  let testing = false;
  sec._test = async () => {
    if (testing || !live) return; // only a tunnel the router actually carries over a path
    testing = true;
    out.replaceChildren(el("div", { class: "uf-diag hint" }, t("Testing the tunnel, up to a minute…")));
    try {
      const r = await ufDiagRun(e.id);
      const act = live && (live.paths || []).find(p => p.id === live.active);
      out.replaceChildren(ufDiagView(r, { carrierName: act ? act.name : "" }));
    } catch (err) { out.replaceChildren(el("div", { class: "uf-diag hint uf-diag-err" }, errNode(err.message))); }
    testing = false;
  };
  draw(null);
  ufLiveMap().then(m => { if (m && m[e.id]) draw(m[e.id]); else if (!(e.carrier && (e.carrier.paths || []).length)) draw(null); });
  return sec;
}

// ufPathSummary is the one-line "RU -> NL -> direct" form of a saved path.
function ufPathSummary(ep) {
  const c = ep && ep.carrier;
  if (!c || !(c.paths || []).length) return t("Direct through the provider");
  const names = c.paths.map(id => ufShort((findEndpoint(id) || {}).name || id));
  if (c.direct) names.push(t("direct"));
  return names.join(" → ");
}

// ufPathField is the read-only line the big edit dialog shows instead of an editor: the path is set
// in its own dialog, which this button opens (closing the edit dialog first; its edits are dropped).
function ufPathField(ep) {
  if (!ep || !ep.id || !ufIsWG(ep)) return null;
  const btn = el("button", { class: "btn btn-sm btn-ghost", type: "button" }, t("Set up"));
  btn.addEventListener("click", () => {
    const b = btn.closest(".modal-backdrop");
    if (b) b.remove();
    openPathEditor(findEndpoint(ep.id) || ep);
  });
  return el("div", { class: "field uf-ed-line" },
    el("span", { class: "uf-ed-k" }, t("Path to server") + ": "), el("span", {}, ufPathSummary(ep)), " ", btn);
}

// ufPathForm is the body of the path dialog. read() returns the Endpoint.carrier to save, or null for
// "Direct through the provider" (the field is then omitted and the profile stays as before).
// wan is GET /api/wan: on OpenWrt the provider channels (Multi-WAN) are a third way to the server, and a
// carrier lists either channels ("wan:<name>") or other tunnels, never both (model/carrier.go).
function ufPathForm(ep, live, wan) {
  ep = ep || {};
  const c0 = ep.carrier || null;
  const selfId = ep.id || "";
  const ks = !!(live && live.direct && live.direct.state === "blocked");
  const radioName = "uf-mode-" + (selfId || "new");
  const rDirect = el("input", { type: "radio", name: radioName, value: "direct" });
  const rVia = el("input", { type: "radio", name: radioName, value: "via" });
  const rWan = el("input", { type: "radio", name: radioName, value: "wan" });
  const ups = (wan && wan.supported && wan.uplinks) || [];
  const isWan = id => String(id).startsWith("wan:");
  const c0Wan = !!(c0 && (c0.paths || []).length && isWan(c0.paths[0]));
  (c0 && (c0.paths || []).length ? (c0Wan ? rWan : rVia) : rDirect).checked = true;
  const list = el("div", { class: "uf-ed-list", role: "list" });
  const addSel = el("select", { "aria-label": t("Via connection to add") });
  const addBtn = el("button", { class: "btn btn-sm", type: "button" }, t("+ Add via connection"));
  const direct = el("input", { type: "checkbox" });
  direct.checked = ks ? false : (c0 ? !!c0.direct : true);
  direct.disabled = ks;
  const probe = el("input", { type: "text", value: (c0 && c0.probe) || "", placeholder: t("e.g. 10.0.0.1") });
  // Limits mirror model/carrier.go (retry 60-86400 s, quarantine 30-86400 s, blank = default).
  const retry = el("input", { type: "number", min: "60", max: "86400", step: "60", value: c0 && c0.retry ? String(c0.retry) : "", placeholder: "1800" });
  const quarantine = el("input", { type: "number", min: "30", max: "86400", step: "30", value: c0 && c0.quarantine ? String(c0.quarantine) : "", placeholder: "900" });
  const nowLine = el("div", { class: "uf-ed-now", hidden: "" });
  const viaBox = el("div", { class: "uf-ed-via" });
  const empty = el("div", { class: "hint" }, t("Add at least one connection to go through."));
  const retryL = el("label"), quarL = el("label"), advHint = el("div", { class: "hint" }); // worded per mode in sync()
  const noMore = el("div", { class: "hint" }, t("No other WireGuard / AmneziaWG tunnel to add"));
  // The hops as a field: moving, adding or removing one changes no other input, so Escape closed the
  // dialog and dropped a new order without "Close without saving?". The dialog compares fields.
  const order = el("input", { type: "hidden", value: "" });
  const addRow = el("div", { class: "uf-ed-add" }, addSel, addBtn, order);
  const ndmOf = {}; // endpoint id -> the router's interface name (observe), for the dropdown
  let dragRow = null;
  // No other WireGuard / AmneziaWG connection and no saved path: "Through other connections" cannot
  // be chosen, and says why and how to get one, instead of opening an empty list.
  const noCarriers = !ufCarrierChoices(selfId).length && !((c0 && c0.paths) || []).length;

  const ids = () => [...list.children].map(r => r.getAttribute("data-id"));
  const sync = () => {
    const rows = [...list.children];
    const o = ids().join(",");
    if (order.value !== o) { order.value = o; order.dispatchEvent(new Event("input", { bubbles: true })); }
    rows.forEach((r, i) => {
      r._up.disabled = i === 0;
      r._dn.disabled = i === rows.length - 1;
      r._n.textContent = String(i + 1);
    });
    ufShow(empty, rows.length === 0);
    // One list serves both modes; in "a chosen provider channel" it holds channels, not connections.
    empty.textContent = rWan.checked ? t("Add at least one provider channel to use.") : t("Add at least one connection to go through.");
    addBtn.textContent = rWan.checked ? t("+ Add channel") : t("+ Add via connection");
    addSel.setAttribute("aria-label", rWan.checked ? t("Provider channel to add") : t("Via connection to add"));
    retryL.textContent = rWan.checked ? t("Try the first channel again every (s)") : t("Try the first connection again every (s)");
    quarL.textContent = rWan.checked ? t("Keep a failed channel out for (s)") : t("Keep a failed connection out for (s)");
    advHint.textContent = rWan.checked ? t("Blank = 1800 s and 900 s. Two missed probes in a row (about 60 s) move the tunnel to the next channel.")
      : t("Blank = 1800 s and 900 s. Two missed probes in a row (about 60 s) move the tunnel to the next connection.");
    ufShow(viaBox, rVia.checked || rWan.checked);
    ufShow(wanHint, rWan.checked);
    [rDirect, rVia, rWan].forEach(r => { const l = r.closest("label"); if (l) l.classList.toggle("on", r.checked); });
  };
  const refill = () => {
    const have = new Set(ids());
    addSel.textContent = "";
    if (rWan.checked) {
      ups.filter(u => !have.has(u.id)).forEach(u => addSel.appendChild(el("option", { value: u.id },
        [u.name, u.device, u.up ? "" : t("down")].filter(Boolean).join(" · "))));
      ufShow(addRow, addSel.options.length > 0);
      ufShow(noMore, false);
      return;
    }
    const choices = ufCarrierChoices(selfId).filter(x => !have.has(x.id));
    // Name, the router's interface and the measured delay: every candidate is a WG/AWG tunnel, so the
    // protocol says nothing.
    choices.forEach(x => {
      const h = healthMap[x.id], ndm = ndmOf[x.id] || ufTech(x);
      addSel.appendChild(el("option", { value: x.id }, [ufShort(x.name || x.id), ndm,
        h && h.state === "alive" && h.latency_ms ? t("{0} ms", h.latency_ms) : "",
        x.enabled === false ? t("off") : ""].filter(Boolean).join(" · ")));
    });
    ufShow(addRow, choices.length > 0);
    ufShow(noMore, !choices.length && !ids().length);
  };
  const rowFor = id => {
    const u = isWan(id) ? ups.find(x => x.id === id) || { name: id.slice(4) } : null;
    const e = u ? { name: u.name, params: { interface: u.device || "" } } : findEndpoint(id);
    const nm = ufShort((e && e.name) || nameOf(id) || id);
    const h = healthMap[id];
    const up = el("button", { class: "btn btn-sm", type: "button", title: t("Move up (higher priority)"), "aria-label": t("Move up") + " " + nm }, "▲");
    const dn = el("button", { class: "btn btn-sm", type: "button", title: t("Move down (lower priority)"), "aria-label": t("Move down") + " " + nm }, "▼");
    const rm = el("button", { class: "btn btn-sm", type: "button", title: t("Remove"), "aria-label": t("Remove") + " " + nm }, "✕");
    const num = el("span", { class: "uf-ed-i" });
    const isNow = live && live.active === id;
    const row = el("div", { class: "uf-ed-row", role: "listitem", draggable: "true", "data-id": id },
      el("span", { class: "uf-ed-grip", "aria-hidden": "true", title: t("Drag to reorder") }, "⠿"),
      num,
      el("span", { class: "uf-ed-n", title: (e && e.name) || id }, nm, e ? el("small", { class: "uf-ndm" }, ufTech(e)) : null),
      !e ? el("span", { class: "uf-ed-miss" }, t("not found")) : null,
      h && h.state === "alive" && h.latency_ms ? el("small", { class: "uf-ed-ms" }, t("{0} ms", h.latency_ms)) : null,
      isNow ? el("span", { class: "pill st ok" }, t("now")) : null,
      el("span", { class: "uf-ed-ord" }, up, dn, rm));
    row._up = up; row._dn = dn; row._n = num;
    up.addEventListener("click", () => { if (row.previousElementSibling) list.insertBefore(row, row.previousElementSibling); sync(); if (!up.disabled) up.focus(); else dn.focus(); });
    dn.addEventListener("click", () => { if (row.nextElementSibling) list.insertBefore(row.nextElementSibling, row); sync(); if (!dn.disabled) dn.focus(); else up.focus(); });
    rm.addEventListener("click", () => { row.remove(); sync(); refill(); if (!addSel.disabled && addRow.style.display !== "none") addSel.focus(); });
    row.addEventListener("dragstart", ev => {
      dragRow = row; row.classList.add("dragging");
      try { ev.dataTransfer.effectAllowed = "move"; ev.dataTransfer.setData("text/plain", id); } catch (_) {}
    });
    row.addEventListener("dragend", () => { row.classList.remove("dragging"); dragRow = null; sync(); });
    row.addEventListener("dragover", ev => {
      if (!dragRow || dragRow === row) return;
      ev.preventDefault();
      const r = row.getBoundingClientRect();
      list.insertBefore(dragRow, ev.clientY > r.top + r.height / 2 ? row.nextSibling : row);
    });
    row.addEventListener("drop", ev => { if (dragRow) ev.preventDefault(); });
    return row;
  };
  addBtn.addEventListener("click", () => {
    if (!addSel.value) return;
    list.appendChild(rowFor(addSel.value));
    sync(); refill();
    if (addRow.style.display !== "none") addSel.focus();
  });
  // A carrier is one kind: switching between tunnels and channels starts the list over.
  [rDirect, rVia, rWan].forEach(r => r.addEventListener("change", () => {
    [...list.children].forEach(row => { if (isWan(row.getAttribute("data-id")) !== rWan.checked) row.remove(); });
    sync(); refill();
  }));
  ((c0 && c0.paths) || []).forEach(id => list.appendChild(rowFor(id)));

  const wanHint = el("div", { class: "hint" }, t("Only the tunnel's own packets to its server change channel; everything else follows the router's default route. Without a working channel the tunnel uses that default route too, if allowed below."));
  const ksHint = el("div", { class: "hint" }, t("Not available: the kill switch forbids leaving through the provider."));
  ufShow(ksHint, ks);
  const adv = el("details", { class: "uf-ed-adv" },
    el("summary", {}, t("Advanced")),
    el("div", { class: "field" }, el("label", {}, t("Address inside the tunnel, e.g. the server's tunnel IP")), probe,
      el("div", { class: "hint" }, t("Not the health-check target: this address must answer through the tunnel itself. Blank = taken from the tunnel's allowed IPs."))),
    el("div", { class: "uf-ed-nums" },
      el("div", { class: "field uf-ed-num" }, retryL, retry),
      el("div", { class: "field uf-ed-num" }, quarL, quarantine)),
    advHint);
  viaBox.append(
    wanHint,
    el("div", { class: "hint" }, t("Order matters: the first working one is used. Drag a row or use the arrows to change it.")),
    list, empty, noMore, addRow,
    el("label", { class: "check" + (ks ? " disabled" : "") }, direct,
      el("span", {}, t("If none of them answers, go directly through the provider"))),
    ksHint,
    adv);
  // The probe and the timers, checked as model.CarrierSettingsProblem does: they used to be saved as
  // typed ("abc", retry 10) and refused only at Apply. A wrong one opens Advanced to show it.
  const checks = () => {
    const pv = probe.value.trim(), rv = retry.value.trim(), qv = quarantine.value.trim(), rn = Number(rv), qn = Number(qv);
    const ip = /^(\d{1,3}\.){3}\d{1,3}$/.test(pv) ? pv.split(".").every(o => +o <= 255) : /^[0-9a-f:.]+$/i.test(pv) && pv.includes(":");
    const rErr = rv && !(Number.isInteger(rn) && rn >= 60 && rn <= 86400) ? t("Enter 60 to 86400 seconds, or leave it empty for 1800.") : "";
    const qErr = qv && !(Number.isInteger(qn) && qn >= 30 && qn <= 86400) ? t("Enter 30 to 86400 seconds, or leave it empty for 900.") : "";
    const order = !rErr && !qErr && (rv ? rn : 1800) < (qv ? qn : 900) ? t("The retry has to be at least as long as the quarantine.") : "";
    const out = [[probe, pv && !ip ? t("Enter an IP address, e.g. the server's address inside the tunnel.") : ""], [retry, rErr || order], [quarantine, qErr]];
    if (out.some(x => x[1])) adv.open = true;
    return out;
  };

  const node = el("div", { class: "uf-ed" },
    el("div", { class: "hint", style: "margin:0 0 10px" },
      t("How the tunnel reaches its own server. This does not change which sites go through it.")),
    nowLine,
    el("div", { class: "uf-ed-radio", role: "radiogroup", "aria-label": t("Path to server") },
      el("label", {}, rDirect, el("span", {}, t("Direct through the provider"))),
      noCarriers
        ? disabledWithReason(el("label", {}, rVia, el("span", {}, t("Through other connections"))),
          t("There is no other WireGuard / AmneziaWG connection to go through."),
          { label: t("+ Add connection"), onclick: async ev => {
            // Close this dialog the way the user would (it asks about unsaved edits), then open Add.
            const bd = ev.currentTarget.closest(".modal-backdrop");
            if (bd && bd.dismiss) { await bd.dismiss(); if (document.contains(bd)) return; }
            openAddConnection();
          } })
        : el("label", {}, rVia, el("span", {}, t("Through other connections"))),
      ups.length || c0Wan ? el("label", {}, rWan, el("span", {}, t("Through a chosen provider channel"))) : null),
    viaBox);
  sync(); refill();

  // The router's names for the dropdown, and what the router does with this tunnel now.
  ufCarrierChoices(selfId).forEach(x => ufObserve(x.id).then(o => { if (o && o.ndm) { ndmOf[x.id] = o.ndm; refill(); } }));
  if (selfId) ufObserve(selfId).then(o => {
    if (!o) return;
    if (o.probe && o.probe_source !== "configured") probe.placeholder = t("auto: {0}", o.probe);
    nowLine.textContent = "";
    const viaName = ufShort(o.via_name || o.via);
    nowLine.append(el("b", {}, t("Now on the router:") + " "),
      o.via ? t("through {0}", viaName) + (o.via_endpoint && ids().includes(o.via_endpoint) ? "" : " " + t("(set outside WayHop)"))
        : t("direct through the provider"));
    if (o.via && o.agree === false) nowLine.append(el("div", { class: "uf-ed-warn" },
      t("The host route goes through {0}, not through {1}: the two disagree.", o.route_dev || "?", o.via)));
    if (o.via_endpoint && !ids().includes(o.via_endpoint) && findEndpoint(o.via_endpoint)) {
      const take = el("button", { class: "btn btn-sm", type: "button" }, t("Use it as the first connection"));
      take.addEventListener("click", () => {
        rVia.checked = true;
        list.insertBefore(rowFor(o.via_endpoint), list.firstChild);
        sync(); refill(); take.remove();
      });
      nowLine.append(" ", take);
    } else if (o.via && !o.via_endpoint) {
      nowLine.append(el("div", { class: "hint" }, t("That tunnel is not a WayHop connection yet: add it on Connections to go through it.")));
    }
    nowLine.hidden = false;
  });

  const read = () => {
    const paths = ids();
    if (!(rVia.checked || rWan.checked) || !paths.length) return null;
    const out = { ...(c0 || {}), paths, direct: direct.checked };
    const pv = probe.value.trim();
    if (pv) out.probe = pv; else delete out.probe;
    const rv = parseInt(retry.value, 10);
    if (rv > 0) out.retry = rv; else delete out.retry;
    const qv = parseInt(quarantine.value, 10);
    if (qv > 0) out.quarantine = qv; else delete out.quarantine;
    return out;
  };
  return { node, read, via: () => (rVia.checked || rWan.checked) && ids().length > 0, wantsVia: () => rVia.checked || rWan.checked, wanMode: () => rWan.checked, checks, probe, retry, quarantine,
    addSel: () => (addRow.style.display !== "none" && addSel.options.length ? addSel : null), noCarriers: noCarriers && !ups.length };
}

// openPathEditor is the focused "Path to server" dialog. It saves through the ordinary endpoint
// save (POST /api/endpoints, If-Match), changing only the carrier field.
async function openPathEditor(e) {
  const live = ((await ufLiveMap()) || {})[e.id] || null;
  const wan = await api.get("/api/wan").catch(() => null);
  const f = ufPathForm(e, live, wan);
  const short = ufShort(e.name || e.id);
  const saveBtn = el("button", { class: "btn btn-primary", type: "button" }, t("Save path"));
  // With nothing to go through and no path saved, Save could only write what is already there.
  const saveSlot = f.noCarriers && !(e.carrier && (e.carrier.paths || []).length)
    ? disabledWithReason(saveBtn, t("Nothing to change: the tunnel already goes directly."))
    : saveBtn;
  const back = modal({ title: t("{0}: path to server", short), body: f.node,
    footer: [el("button", { class: "btn btn-ghost", type: "button", onclick: () => back.remove() }, t("Cancel")), saveSlot] });
  saveBtn.addEventListener("click", async () => {
    if (saveBtn.disabled) return;
    if (f.wantsVia() && !f.via()) {
      // Said at the picker the channel or connection is added from (was a toast away from it).
      const msg = f.wanMode() ? t("Add at least one provider channel, or choose Direct through the provider.")
        : t("Add at least one connection to go through, or choose Direct through the provider.");
      const sel = f.addSel();
      return sel ? checkFields([[sel, msg]]) : toast(msg, "err");
    }
    if (f.wantsVia() && !checkFields(f.checks())) return;
    const carrier = f.read();
    const out = { ...e };
    if (carrier) out.carrier = carrier; else delete out.carrier;
    saveBtn.disabled = true;
    try {
      await api.post("/api/endpoints", out, ifMatch(e));
      back.remove();
      ufLiveForget();
      if (!await refreshConnectionsInPlace()) { await reread(); route(); }
      toast(t("Path saved for {0}", short), "ok");
    } catch (err) {
      saveBtn.disabled = false;
      // The daemon's refusal of the probe or a timer goes under that field (model.CarrierSettingsProblem).
      if (!fieldFromServer(err.message, [[/carrier probe/, f.probe], [/carrier retry/, f.retry], [/carrier quarantine/, f.quarantine]]))
        toast(redactSecrets(err.message), "err");
    }
  });
}
