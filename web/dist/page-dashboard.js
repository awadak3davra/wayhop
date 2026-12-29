// page-dashboard.js — the Dashboard's lower blocks: exit tiles, routing lists, live connections, top
// talkers. Loaded by renderDashboard after the health line is on screen (loadChunk).

// dashboardMore fills the place renderDashboard left for these blocks and paints them.
function dashboardMore(box, setup) {
  setup.id = "dash-setup";
  paintSetup();
  const strip = routingStripCard();
  if (strip) box.appendChild(strip);
  box.appendChild(el("div", { class: "dashboard-activity" }, talkersCard(), connectionsCard()));
  i18nApply(box);
  paintDashRouting(); // the lists' marks, once per render
  paintConnections(); // the live connections (empty when neither the kernel nor the core answers)
  paintExitGrid();    // the exit tiles (name, public address, flag, provider, lists)
}
// dashboardTick: every health poll repaints what health decides (no-op off the Dashboard).
function dashboardTick() {
  paintSetup();
  paintDashLists();
  paintConnections();
  exitGridTick();
  fastestTick().then(info => { if (info) { paintHero(); paintDashLists(); } });
}

// setupSteps is what is left to do before WayHop carries the first site, in the order to do it; null once
// a configuration was applied and kept (or before the router has said whether one was). Judged only
// from what the page already reads.
// setupSteps(true) is the one step that may be left after that: the lists are in place and no device follows
// them, because nobody chose a routing mode.
function setupSteps(after) {
  const as = state.applyState || {}, rs = as.routing, p = state.profile || {}, eps = p.endpoints || [];
  if (!rs || !after && rs.restorable && eps.length) return null;
  const out = o => o && o !== "direct" && o !== "block";
  const on = eps.some(e => e.enabled), has = eps.length > 0;
  const sites = (p.routing_lists || []).some(l => l.enabled && out(l.outbound)) || (p.rules || []).some(r => !r.disabled && out(r.outbound));
  const sb = state.health && !state.health.demo && state.health.singbox || {};
  // One that needs the core is saved switched off while the core is missing, so it counts here too.
  const needs = eps.some(e => foGroupNeedsCore({ members: [e.id] }, 1)), hybrid = rs.proxy_only && rs.suggest_core;
  // Saved off for want of sing-box: it goes on by itself with the install, so there is nothing to turn on.
  const waits = sb.available === false && !on && eps.some(e => e.held);
  const steps = [{ id: "add", done: has, title: t("Add your VPN connection"),
    text: t("A link, a .conf file or a subscription address from your provider."), label: t("Add a connection"), go: () => setupAdd() }];
  // Installed and unable to start is worse than missing: nothing here said so.
  if (sb.start_failed && (needs || hybrid)) steps.push({ id: "core", done: false, title: t("sing-box does not start"),
    text: t("It is installed, but it does not run on this router. Components says why."), label: t("Open Components"), go: () => { location.hash = "#updater"; } });
  else if (sb.available === false && (needs || hybrid)) steps.push({ id: "core", done: false, title: t("Install sing-box"),
    text: waits ? t("Your connection runs on this program and switches on by itself once it is installed.") : needs ? t("Your connection runs on this program.") : t("This router sends sites through the VPN with this program."), label: t("Install sing-box"), go: () => { location.hash = "#updater"; } });
  const noCore = steps.length < 2 ? "" : sb.start_failed ? t("sing-box does not start") : t("Install sing-box first.");
  if (has && !on && !waits) steps.push({ id: "on", done: false, title: t("Turn your connection on"), wait: noCore,
    text: t("It was saved switched off."), label: t("Turn on"), go: btn => setupOn(btn, eps) });
  // A list chosen before any connection is on is saved as "Direct", past the VPN (rlDefaultExit).
  const notOn = on ? "" : waits ? noCore : has ? t("Turn your connection on first.") : t("Add a connection first.");
  steps.push({ id: "sites", done: sites, title: t("Choose which sites go through it"),
    text: t("Ready-made lists (YouTube, Telegram and others) or your own sites. Everything else goes as before."), label: t("Choose sites"), wait: notOn, go: () => { location.hash = "#routing"; } });
  // Before the first Apply its review takes the mode by itself (modeSettles).
  if (rs.proxy_only && !(rs.mode_unset && setupLeft())) steps.push({ id: "mode", done: false, title: t("Switch your lists on for all devices"),
    text: !rs.suggest_core ? t("The router then sends the sites in your lists through the VPN. Everything else keeps its usual path.")
      : t("All traffic then passes through WayHop, and your lists decide what goes through the VPN."),
    label: t("Switch on"), wait: hybrid ? noCore : "", go: btn => setupMode(btn, rs.suggest_mode || "hybrid", after), // hybrid is refused without the core
    more: el("a", { class: "conn-link", href: "#settings?q=" + encodeURIComponent(t("Routing mode")) }, t("Other modes")) });
  steps.push({ id: "apply", done: false, title: t("Review & Apply"), wait: notOn ? notOn : !sites ? t("Choose sites first.") : "",
    text: t("Nothing changes on the router until then. «Test safely» tries it and goes back by itself unless you keep it."), label: t("Review & Apply"), go: () => openReviewChanges() });
  return !after ? steps : rs.mode_unset && on && sites ? steps.filter(s => s.id === "mode") : null;
}
// setupAdd opens the add dialog over the Dashboard: the step used to lead to a page with one more button.
async function setupAdd() {
  try { await loadChunk("page-connections"); window.openAddConnection(); }
  catch (e) { toast(errSaid(e.message), "err"); }
}
// setupOn turns the one connection on from here; with several the page is where to choose.
async function setupOn(btn, eps) {
  if (eps.length !== 1) { location.hash = "#connections"; return; }
  btn.disabled = true;
  await toggleEndpoint(eps[0], null); // says itself why it was refused
  btn.disabled = false;
  paintSetup();
}
// setupMode takes the routing mode the daemon suggests; the change waits for Apply like any other.
async function setupMode(btn, mode, review) {
  btn.disabled = true;
  try {
    const cfg = await api.get("/api/config");
    await api.put("/api/config", Object.assign(cfg, { routing_mode: mode }), { "If-Match": cfg.rev });
    await refreshApplyState();
    if (review) openReviewChanges(); // no Apply step stands below it then
  } catch (e) { toast(errSaid(e), "err"); btn.disabled = false; }
  paintSetup();
}
// previousLine is the way back after "Apply & Save", for a day: the settings the last Apply replaced
// return as pending changes, so the review shows what goes back before the router is touched.
function previousLine() {
  const btn = el("button", { class: "btn-link", type: "button" }, t("Put back the settings from before it"));
  btn.addEventListener("click", async () => {
    if (state.applyState.pending && !await modalConfirm(t("Changes you have not applied yet will be lost."), { title: t("Put back the earlier settings?"), okLabel: t("Put back"), focusCancel: true })) return;
    btn.disabled = true;
    try {
      await api.post("/api/apply/previous", {});
      await reread();
      await refreshApplyState();
      openReviewChanges();
    } catch (e) { toast(errSaid(e), "err"); }
    btn.disabled = false;
  });
  return el("div", { class: "hint dash-previous" }, t("Something stopped working after the last change?"), " ", btn);
}
// restoredCard tells of a settings file that was lost or damaged, and what took its place at the start:
// the last changes may be missing, and an edit made by hand was not taken.
function restoredCard(events) {
  const btn = el("button", { class: "btn btn-sm", type: "button" }, t("Got it"));
  btn.addEventListener("click", async () => {
    btn.disabled = true;
    try { await api.post("/api/state/restored/seen", {}); state.applyState.restored = null; paintSetup(); }
    catch (e) { toast(errSaid(e), "err"); btn.disabled = false; }
  });
  const rows = events.map(e => {
    const why = e.why === "missing" ? t("the file was gone") : e.why === "empty" ? t("the file was empty") : e.line ? t("a mistake in line {0}", e.line) : t("the file was damaged");
    const when = e.from ? fmtStamp(e.from * 1000) : "";
    if (e.file === "apply-state.json") return el("p", {}, t("WayHop could not read what was applied last ({0}), and there was no copy. Until you press “Review & Apply”, nothing goes through the VPN and lists with a kill switch stay blocked.", why));
    return el("p", {}, e.file === "config.json" ? t("WayHop could not read its settings ({0}). It runs with the copy it saved last ({1}).", why, when)
      : when ? t("WayHop could not read the connections and lists ({0}). It took the ones applied last ({1}); changes made after that are gone.", why, when)
      : t("WayHop could not read the connections and lists ({0}), and there was no copy. Restore a backup or add them again.", why),
      e.aside ? " " + t("The damaged file is kept: {0}", e.aside) : null);
  });
  return el("div", { class: "card", role: "status" }, el("div", { class: "card-title" }, t("A settings file was lost or damaged")), ...rows, btn);
}
function paintRestored(box) {
  const ev = (state.applyState || {}).restored, was = document.getElementById("dash-restored");
  if (!ev || !ev.length) { if (was) was.remove(); return; }
  if (was) return;
  const card = restoredCard(ev);
  card.id = "dash-restored";
  box.before(card);
}
let setupDrawn = null;
function paintSetup() {
  const box = document.getElementById("dash-setup");
  if (!box) return;
  paintRestored(box);
  const steps = state.testWindow ? null : setupSteps() || setupSteps(true); // the Test banner says what to do while one runs
  const prev = !steps && !state.testWindow && state.applyState.previous;
  const key = steps ? JSON.stringify(steps.map(s => [s.id, s.done, s.wait || "", s.text])) : prev ? prev.rev : "";
  if (box.firstChild ? key === setupDrawn : !key) return;
  setupDrawn = key;
  if (!steps) { box.replaceChildren(...(prev ? [previousLine()] : [])); return; }
  const next = steps.find(s => !s.done);
  const list = el("ol", { class: "fr-steps setup-steps" }, ...steps.map((s, i) => {
    const btn = s.done ? null : el("button", { class: "btn btn-sm" + (s === next ? " btn-primary" : ""), type: "button", onclick: ev => s.go(ev.currentTarget) }, s.label);
    return el("li", { class: "fr-step" + (s.done ? " done" : ""), "aria-current": s === next ? "step" : null },
      s.done ? el("span", { class: "fr-num", role: "img", "aria-label": t("done") }, "✓") : el("span", { class: "fr-num", "aria-hidden": "true" }, String(i + 1)),
      el("div", { class: "fr-step-body" }, el("div", { class: "fr-step-t" }, s.title),
        s.done ? null : el("div", { class: "fr-step-d" }, s.text, s.more ? " " : null, s.more || null)),
      btn && s.wait ? disabledWithReason(btn, s.wait) : btn);
  }));
  const found = el("div", { class: "hint" });
  box.replaceChildren(el("div", { class: "card" }, el("div", { class: "card-title" }, t("Set up WayHop")), found, list));
  // Tunnels the router already carries can be taken over instead of typed in again.
  if (steps[0].id === "add" && !steps[0].done) api.get("/api/vpn/discover").then(d => {
    const v = (d && d.vpns) || [];
    if (v.length) found.textContent = tn("This router already carries {0} connection WayHop can import: {1}.|This router already carries {0} connections WayHop can import: {1}.", v.length, v.map(x => x.name || x.iface).join(", "));
  }).catch(() => {});
}

// exitLists is what goes through one connection now: the lists aimed at it or at a group that picked it
// (any member, while the group's choice is not known), and "everything else" when it is the default route.
function exitLists(id) {
  const p = state.profile, now = failoverState.elected || {};
  const takes = (target, depth) => {
    if (target === id) return true;
    const g = depth < 5 && findGroup(target);
    if (!g) return false;
    return now[g.id] ? takes(now[g.id], depth + 1) : (g.members || []).some(m => takes(m, depth + 1));
  };
  // A list the router keeps on its fastest tunnel has a choice of its own.
  const own = {};
  ((state.fastestInfo && state.fastestInfo.lists) || []).forEach(s => { if (s.active && s.applied && s.current) own[s.id] = s.current; });
  const out = (p.routing_lists || []).filter(l => l.enabled && (own[l.id] ? own[l.id] === id : takes(l.outbound, 0)))
    .map(l => ({ id: l.id, label: l.name || l.id, via: l.outbound === id || own[l.id] ? "" : l.outbound }));
  if ((p.rules || []).some(r => r.default && takes(r.outbound, 0))) out.push({ id: "", label: t("everything else"), via: "" });
  return out;
}
// listLink opens a routing list on the Routing page; without an id, the page itself.
function listLink(id, label, title) {
  return el("a", { class: "conn-link", href: "#routing", "data-open": id || "", title: title || t("Open this list on the Routing page"),
    onclick: ev => { if (id) { ev.preventDefault(); dashOpenItem(id, true); } } }, label);
}
// exitLink opens a connection or a group by its tag; text without one ("direct", a KeeneticOS policy).
function exitLink(tag, label) {
  if (!findEndpoint(tag) && !findGroup(tag)) return label;
  return el("a", { class: "conn-link", href: findEndpoint(tag) ? "#connections" : "#failover", "data-open": tag, title: t("Open its details"),
    onclick: ev => { ev.preventDefault(); dashOpenItem(tag); } }, label);
}
// exitNodes is a live connection's exit in words, each part a link: "Auto → Reality DE" for a group and
// the connection it uses, a fastest list's own exit ("list:<id>") by its connection.
function exitNodes(label) {
  if (label === "core") return [t("the proxy core")];
  if (label === "router") return [t("the router itself")];
  if (!label || label === "direct") return [t("direct")];
  const out = [];
  // The core names the outbound first, then the groups that chose it.
  label.split("→").reverse().forEach(part => {
    const { tag, iface } = splitExit(part.trim());
    const ep = iface && (state.profile.endpoints || []).find(e => ifaceOfEndpoint(e.id) === iface);
    if (!tag.startsWith("list:")) out.push(exitLink(tag, tag === "direct" ? t("direct") : nameOf(tag)));
    if (iface && !(ep && ep.id === tag)) out.push(ep ? exitLink(ep.id, nameOf(ep.id)) : iface);
  });
  return out.flatMap((n, i) => i ? [" → ", n] : [n]);
}

// paintExitGrid fills the dashboard's per-egress exit grid from /api/exit-ips: one tile per enabled
// tunnel with its name (top), the public WAN exit IP (center) beside its country flag, and the
// provider (bottom). Hidden when no exits are available (demo / core down / no endpoints). Async +
// cached server-side, so it's cheap to call on each dashboard render.
const EXITS_VISIBLE = 10; // two rows of five at 947px

let exitGridAll = false;

// What the exit tiles on screen say, by exit. They were painted once per visit: on a Dashboard left open a
// connection that had stopped went on reading as working, and one that was back as broken with its old reason.
let exitGridNow = { ids: [], said: "", more: false, at: 0 };
const exitGridSaid = ids => ids.map(id => {
  const s = findEndpoint(id) ? exitState(id) : { kind: (healthMap[id] || {}).state };
  return [id, s.kind, s.reason || ""].join(" ");
}).join("\n");
// exitGridTick repaints them when that changed, and looks again now and then for an address still missing.
function exitGridTick() {
  const g = exitGridNow;
  if (!g.at || !document.getElementById("exit-grid")) return;
  if (exitGridSaid(g.ids) !== g.said || g.more && Date.now() - g.at > 30000) paintExitGrid();
}

// routerTile: the router's whole internet traffic, beside what each VPN connection carries of it. The
// figures come with the system poll (app.js paintThroughput), which also shows it once the uplink is known.
function routerTile() {
  const s = ifaceSeries[graphWan];
  return el("div", { class: "exit-tile", id: "router-tile", hidden: graphWan ? null : "",
    title: t("Everything the router sends and receives through the provider, its VPN tunnels included.") },
    el("div", { class: "exit-name" }, t("Router, all traffic")),
    el("div", { class: "exit-mid" }, el("span", { class: "exit-ip" }, "…")),
    el("div", { class: "exit-prov" }, t("VPN included")),
    el("div", { class: "exit-rate" }, el("span", { class: "exit-swatch", style: "background:" + WAN_COLOR, title: t("Line colour on the graph") }),
      el("span", { class: "exit-rate-v", "data-iface": graphWan }, s && s.length ? fmtRate(s[s.length - 1].r) : "—")));
}

function paintExitGrid() {
  const grid = document.getElementById("exit-grid");
  if (!grid) return;
  const show = vis => { grid.style.display = vis ? "" : "none"; };
  const now = exitGridNow = { ids: exitGridNow.ids, said: exitGridSaid(exitGridNow.ids), more: false, at: Date.now() };
  // Fetch the exit list and the live per-endpoint health together so each tile is outlined green
  // (up) / red (down) by its endpoint's current state; an unknown/unprobed state stays neutral.
  Promise.all([
    api.get("/api/exit-ips"),
    api.get("/api/health/endpoints").catch(() => []),
  ]).then(([d, health]) => {
    if (now !== exitGridNow) return; // a later call answers
    const exits = (d && d.available && Array.isArray(d.exits)) ? d.exits : [];
    const held = grid.contains(document.activeElement) && document.activeElement.getAttribute("data-exit");
    now.ids = exits.map(x => x.id);
    now.said = exitGridSaid(now.ids);
    now.more = !exits.length || exits.some(x => !x.ip && findEndpoint(x.id) && exitState(x.id).kind !== "down");
    if (!exits.length) { grid.replaceChildren(routerTile()); show(!!graphWan); return; }
    const stateById = {};
    (health || []).forEach(h => { if (h && h.id) stateById[h.id] = h.state; });
    grid.replaceChildren(routerTile());
    // Every address is primary dashboard information. Keep all cards in one responsive surface:
    // CSS distributes them across the available width and centres any partially-filled final row.
    // The old four-card <details> fold created a second, narrow grid when opened, which is precisely
    // the awkward left-aligned stack this layout is meant to avoid.
    // Past ten (a subscription, mostly failed) the grid is in healthOrder and shows what carries
    // traffic or works; one button unhides the rest in this same grid, so the graph stays in view.
    const kindOf = id => findEndpoint(id) ? exitState(id).kind : ({ alive: "ok", down: "down" })[stateById[id]] || "checking";
    let order = exits, shown = exits.length;
    if (exits.length > EXITS_VISIBLE) {
      // Active: a group's elected member or a rule's own exit.
      const active = Object.values(failoverState.elected || {}).concat((state.profile.rules || []).map(r => r.outbound));
      const ids = healthOrder(exits.map(x => x.id), active, kindOf);
      const byId = new Map(exits.map(x => [x.id, x]));
      order = ids.map(id => byId.get(id));
      shown = Math.min(healthyHead(ids, active, kindOf) || EXITS_VISIBLE, EXITS_VISIBLE);
    }
    const folded = [];
    order.forEach((x, xi) => {
      const flag = flagOf(x.cc);
      const provider = x.isp || x.asn || countryName(x.cc, x.country);
      // The tile speaks exitState's words, like the rows and the health chip above it (D3-01): an exit
      // that does not work says so and why where the speed would be, and its outline is the only
      // status colour. The swatch beside a working exit's speed is its graph line, not a status.
      const es = findEndpoint(x.id) ? exitState(x.id) : null;
      const st = es ? (es.kind === "ok" ? "alive" : es.kind === "down" ? "down" : "") : stateById[x.id]; // alive | down | unknown | undefined
      const cls = "exit-tile" + (st === "alive" ? " ok" : st === "down" ? " down" : "");
      // Fold the graph legend into the tile: every exit gets a colour-dot matching its graph line + its
      // live throughput (data-iface, refreshed by updateExitRates each tick). Kernel-interface exits key
      // on their iface (rate from /proc counters); proxy exits (VLESS/SOCKS — no kernel iface) key on the
      // endpoint id, whose rate comes from the Clash-derived per-outbound map (pushOutboundRates).
      const key = ifaceOfEndpoint(x.id) || x.id;
      // Register the key up front so its dot colour is a stable palette slot from the very first paint
      // (ifaceColor falls back to palette-0 for an unregistered key). The empty series draws no line —
      // drawGraph needs an in-window sample — and the push fns dedup on ifaceSeries, so no double-add.
      if (!ifaceSeries[key]) { ifaceSeries[key] = []; ifaceOrder.push(key); }
      const ser = ifaceSeries[key];
      const rateRow = st === "down"
        ? el("div", { class: "exit-rate exit-rate-down" },
          el("span", { class: "exit-rate-v" }, es ? t("Not working · {0}", es.reason || t("no response")) : t("not answering")))
        : el("div", { class: "exit-rate" },
          el("span", { class: "exit-swatch", style: "background:" + ifaceColor(key), title: t("Line colour on the graph") }),
          el("span", { class: "exit-rate-v", "data-iface": key }, ser && ser.length ? fmtRate(ser[ser.length - 1].r) : "—"));
      // Always render the provider line (nbsp placeholder when unknown, e.g. a tunnel with no exit address) so every
      // tile has the same row structure and therefore the same height — no "floating" on content.
      // The tile opens its connection's details (D3-05); under it, the lists that go through it.
      const label = x.name || x.id || "";
      const lists = el("div", { class: "exit-lists", "data-live": "1" });
      let drawn = null;
      lists._live = () => {
        const all = exitLists(x.id), key = JSON.stringify(all);
        if (key === drawn) return;
        drawn = key;
        const head = all.length > 3 ? all.slice(0, 2) : all;
        lists.replaceChildren(el("span", {}, all.length ? t("Lists") + ":" : t("No list uses it")),
          ...head.map(l => listLink(l.id, l.label, l.via ? t("via {0}", nameOf(l.via)) : "")),
          ...(all.length > head.length ? [el("a", { class: "conn-link", href: "#connections", title: all.slice(2).map(l => l.label).join(", "),
            onclick: ev => { ev.preventDefault(); dashOpenItem(x.id); } }, "+" + (all.length - head.length))] : []));
      };
      lists._live();
      const tile = el("div", { class: cls }, el("a", { class: "exit-open", href: "#connections", "data-exit": x.id,
        title: (es ? es.text : st === "alive" ? t("working") : st === "down" ? t("not answering") : "") || t("Open its details"),
        onclick: ev => { if (findEndpoint(x.id)) { ev.preventDefault(); dashOpenItem(x.id); } } },
        el("div", { class: "exit-name", title: label }, ufShort(label)),
        el("div", { class: "exit-mid" },
          flag ? el("span", { class: "exit-flag", title: countryName(x.cc, x.country) }, flag) : null,
          el("span", { class: "exit-ip" }, x.ip || "")),
        el("div", { class: "exit-prov" }, provider || " "),
        rateRow), findEndpoint(x.id) ? lists : null);
      if (xi >= shown) folded.push(tile);
      grid.appendChild(tile);
    });
    if (folded.length) {
      const more = el("button", { class: "btn btn-sm", type: "button" });
      const set = () => {
        folded.forEach(n => { n.hidden = !exitGridAll; });
        more.textContent = exitGridAll ? t("Show working exits only") : t("Show all {0}", order.length);
        more.setAttribute("aria-expanded", String(exitGridAll));
      };
      more.onclick = () => { exitGridAll = !exitGridAll; set(); };
      set();
      grid.appendChild(el("div", { class: "exit-more" }, more));
    }
    show(true);
    if (held) { const a = [...grid.querySelectorAll("[data-exit]")].find(n => n.getAttribute("data-exit") === held); if (a) a.focus(); }
  }).catch(() => { if (now === exitGridNow) { now.more = true; grid.replaceChildren(routerTile()); show(!!graphWan); } });
}

// groupConnsByIP aggregates a normalized connection list ({ip,port,proto,up,down,exit})
// into per-destination-IP groups — each carrying its used ports (with per-port conn
// count + bytes), total bytes, exits and connection count. Backs the "summarize live
// connections by IP" view: one row per remote IP, the ports it used listed beneath.
function groupConnsByIP(rows) {
  const byIP = new Map();
  rows.forEach(r => {
    const ip = r.ip || "—";
    let g = byIP.get(ip);
    if (!g) { g = { ip, up: 0, down: 0, conns: 0, exits: new Set(), ports: new Map(), hosts: new Set(), lists: new Set(), devices: new Set() }; byIP.set(ip, g); }
    g.up += r.up || 0; g.down += r.down || 0; g.conns++;
    if (r.exit) g.exits.add(r.exit);
    if (r.host) g.hosts.add(r.host);
    if (r.device) g.devices.add(r.device);
    (r.lists || []).forEach(l => g.lists.add(l));
    if ((r.lists || []).length > 1) g.unsure = true;
    if (r.coreID) (g.coreIDs || (g.coreIDs = [])).push(r.coreID);
    if (r.port) {
      const key = r.port + (r.proto ? "/" + r.proto : "");
      const p = g.ports.get(key) || { n: 0, up: 0, down: 0 };
      p.n++; p.up += r.up || 0; p.down += r.down || 0;
      g.ports.set(key, p);
    }
  });
  return [...byIP.values()].sort((a, b) => (b.up + b.down) - (a.up + a.down));
}

// connGroupItem renders one destination-IP group: the IP + aggregate (exits, bytes,
// conn count) on top, and the set of used ports beneath (proto-tagged, ×N when reused;
// per-port conns + bytes on hover) — the by-IP summary form of connItem.
function connGroupItem(g) {
  const some = (set, n) => [...set].slice(0, n).join(", ") + (set.size > n ? " +" + (set.size - n) : "");
  const sep = "  ·  ", sub = [];
  if (g.exits.size === 1 && g.exits.has("direct")) sub.push(t("direct"), sep); // "via direct" is no path
  else if (g.exits.size) {
    const [a, b] = t("via {0}", "\u0000").split("\u0000");
    sub.push(a, ...[...g.exits].flatMap((x, i) => i ? [", ", ...exitNodes(x)] : exitNodes(x)), b || "", sep);
  }
  // The routing list that sent it there. The kernel's mark names only the exit: where several of its lists
  // could hold this address they are offered as "one of".
  const lists = [...g.lists].map(id => (state.profile.routing_lists || []).find(l => l.id === id)).filter(Boolean);
  if (lists.length) {
    const shown = lists.slice(0, 3);
    sub.push(g.unsure ? t("one of the lists") + ": " : t("List") + ": ",
      ...shown.flatMap((l, i) => i ? [", ", listLink(l.id, l.name || l.id)] : [listLink(l.id, l.name || l.id)]),
      lists.length > shown.length ? " +" + (lists.length - shown.length) : "", sep);
  }
  if (g.devices.size) sub.push(t("Device") + ": " + some(g.devices, 2), sep);
  sub.push("↓" + fmtBytes(g.down) + " ↑" + fmtBytes(g.up) + sep + tn("{0} conn|{0} conns", g.conns));
  const name = g.hosts.size ? some(g.hosts, 1) : "";
  const chips = [...g.ports.entries()]
    .sort((a, b) => (parseInt(a[0]) || 0) - (parseInt(b[0]) || 0))
    .map(([key, p]) => el("span", {
      class: "conn-port",
      title: key + "  ·  " + tn("{0} conn|{0} conns", p.n) + "  ·  ↓" + fmtBytes(p.down) + " ↑" + fmtBytes(p.up),
    }, p.n > 1 ? key + " ×" + p.n : key));
  return el("div", { class: "conn-group" },
    el("div", { class: "conn-item" },
      el("div", { class: "conn-main" },
        el("div", { class: "conn-host", title: [...g.hosts, g.ip].join("\n") }, name || g.ip, name ? el("small", {}, " " + g.ip) : null),
        el("div", { class: "conn-sub" }, ...sub)),
      el("div", { class: "conn-age" }, tn("{0} port|{0} ports", g.ports.size), connCloseButton(g))),
    g.ports.size ? el("div", { class: "conn-ports" }, chips) : null);
}

// connCloseButton closes a destination's connections that the proxy core carries: the apps reconnect
// and the new connections follow the current rules. A flow the kernel carries alone has no core id
// and nothing to close it with, so a group of only those gets no button.
function connCloseButton(g) {
  const ids = g.coreIDs || [];
  if (!ids.length) return null;
  const label = t("Close connections through the proxy core");
  const btn = el("button", { class: "btn-icon", type: "button", title: label, "aria-label": label }, "×");
  btn.addEventListener("click", async (ev) => {
    ev.stopPropagation();
    btn.disabled = true;
    let closed = 0;
    for (const id of ids) {
      try { await api.del("/api/connections/" + encodeURIComponent(id)); closed++; } catch (_) {}
    }
    toast(t("Closed {0} of {1} connections", closed, ids.length), closed === ids.length ? "ok" : "err");
    paintConnections();
  });
  return btn;
}

function connectionsCard() {
  // Collapsed by default — the connection table is long and secondary on the dashboard, so it
  // shouldn't take up space until asked for. The header stays a live summary (count + per-exit
  // split via #conns-sum, kept updated even while collapsed); a click on the header toggles the
  // list open/closed and the choice persists per-browser (localStorage).
  const card = el("div", { class: "card conns-card" });
  const chev = el("span", { class: "chev" }, "▸");
  const head = el("div", { class: "card-head conns-head", role: "button", tabindex: "0", title: t("Show / hide live connections") },
    el("div", { class: "conns-head-l" }, chev, el("div", { class: "card-title" }, "Live connections")),
    el("div", { class: "hint", id: "conns-sum" }, "checking…"));
  const list = el("div", { class: "conns-list", id: "conns-list" });
  const setOpen = (on) => {
    card.classList.toggle("open", on);
    chev.textContent = on ? "▾" : "▸";
    head.setAttribute("aria-expanded", on ? "true" : "false");
    try { localStorage.setItem("wr.conns.open", on ? "1" : "0"); } catch (_) {}
    // The rows a collapsed tick skipped (connRowsWanted).
    const paint = on && connRowsPending.get(list);
    if (paint) paint();
  };
  const toggle = () => setOpen(!card.classList.contains("open"));
  head.addEventListener("click", toggle);
  head.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); toggle(); } });
  card.append(head, list);
  let open = false; try { open = localStorage.getItem("wr.conns.open") === "1"; } catch (_) {}
  setOpen(open); // default: collapsed
  return card;
}

function talkersCard() {
  const card = el("div", { class: "card" });
  card.appendChild(el("div", { class: "card-title", style: "margin-bottom:12px" }, "Top talkers"));
  card.appendChild(el("div", { class: "talkers-list", id: "talkers-list" }));
  return card;
}

// exitsSummary turns the per-exit byte totals into a short "direct 1.2G · NL 300M" line.
function exitsSummary(exits) {
  if (!exits) return "";
  // One total per group or list: the elected link in the label changes with every switch, and the
  // totals split by it read as two exits.
  const byTag = {};
  Object.entries(exits).forEach(([label, bytes]) => {
    const tag = splitExit(label).tag;
    byTag[tag] = (byTag[tag] || 0) + bytes;
  });
  delete byTag.router; // the tunnels' own packets: what is inside them is counted by its exit
  return Object.entries(byTag).sort((a, b) => b[1] - a[1]).slice(0, 3)
    .map(([tag, bytes]) => exitLabel(tag) + " " + fmtBytes(bytes)).join("  ·  ");
}

// connRowsWanted says whether this tick should build the rows. The card is collapsed by default, and
// rebuilding up to 40 groups into a hidden list every 5 s was wasted work, so a collapsed card gets
// only its summary; the latest repaint is kept and run when the card opens (setOpen).
const connRowsPending = new WeakMap();

function connRowsWanted(list, repaint) {
  const card = list.closest(".conns-card");
  if (!card || card.classList.contains("open")) { connRowsPending.delete(list); return true; }
  connRowsPending.set(list, repaint);
  return false;
}

// renderConnList paints the REAL connection table from the /api/conntrack payload, with the
// live count vs the conntrack limit and a per-exit traffic split in the header.
function renderConnList(list, data) {
  const sum = document.getElementById("conns-sum");
  const conns = (data && data.conns) || [];
  const rows = connRowsWanted(list, () => renderConnList(list, data));
  if (rows) list.innerHTML = "";
  if (!conns.length) { if (rows) list.appendChild(el("div", { class: "empty" }, t("No active connections"))); if (sum) sum.textContent = ""; return; }
  if (sum) {
    let s = (data.total || conns.length) + " " + t("active");
    if (data.max && data.total != null) s += "  ·  " + t("{0}% of {1}", Math.round((data.total / data.max) * 100), data.max);
    const ex = exitsSummary(data.exits);
    if (ex) s += "  ·  " + ex;
    sum.textContent = s;
  }
  if (!rows) return;
  const device = {};
  (data.clients || []).forEach(c => { device[c.ip] = c.router ? t("the router itself") : c.name; });
  const groups = groupConnsByIP(conns.map(c => ({ ip: c.dst, port: c.dport, proto: c.proto, up: c.up_bytes, down: c.down_bytes, exit: c.exit, coreID: c.core_id,
    host: c.host, lists: c.lists, device: device[c.src] || c.src })));
  groups.slice(0, 40).forEach(g => list.appendChild(connGroupItem(g)));
}

// renderConnListClash — demo / off-router fallback (sing-box connections array).
function renderConnListClash(list, conns) {
  const sum = document.getElementById("conns-sum");
  const rows = connRowsWanted(list, () => renderConnListClash(list, conns));
  if (rows) list.innerHTML = "";
  if (!conns.length) { if (rows) list.appendChild(el("div", { class: "empty" }, t("No active connections"))); if (sum) sum.textContent = ""; return; }
  if (sum) sum.textContent = conns.length + " " + t("active");
  if (!rows) return;
  const groups = groupConnsByIP(conns.map(c => {
    const m = c.metadata || {};
    return { ip: m.destinationIP || m.host, port: m.destinationPort, proto: "", up: c.upload, down: c.download, exit: (c.chains && c.chains.length) ? c.chains[c.chains.length - 1] : "", coreID: c.id };
  }));
  groups.slice(0, 40).forEach(g => list.appendChild(connGroupItem(g)));
}

// Top talkers ("which device is using my bandwidth"): the /api/conntrack payload already
// aggregates per LAN client (name from DHCP leases + total up/down + conn count). Ranked
// with a proportional bar. Real — includes the kernel fast-path, unlike the Clash view.
function paintTopTalkers(list, data) {
  const all = (data && data.clients) || [], clients = all.filter(c => !c.router);
  const bytes = c => (c.up_bytes || 0) + (c.down_bytes || 0);
  const own = all.reduce((n, c) => n + (c.router ? bytes(c) : 0), 0);
  // The router is not a device: its tunnels carry what the devices send, and above them it dwarfed them all.
  const ownLine = () => { if (own) list.appendChild(el("div", { class: "hint", style: "margin-top:8px",
    title: t("What a device sends through a tunnel is counted for the device too.") }, t("The router itself, with its VPN tunnels: {0}", fmtBytes(own)))); };
  list.innerHTML = "";
  if (!clients.length) { list.appendChild(el("div", { class: "empty" }, t("No traffic"))); ownLine(); return; }
  // Ranked, and SAY it is ranked. Showing 8 of a real LAN's clients under a bare "Top talkers"
  // heading is the same partial-as-complete defect this audit keeps finding: the reader cannot tell
  // whether 8 is everyone or the first page of thirty.
  const top = clients;
  const max = bytes(top[0]) || 1;
  const rows = [];
  top.forEach(c => {
    const total = bytes(c);
    rows.push(el("div", { class: "talker" },
      el("div", { class: "talker-row" },
        el("span", { class: "talker-host", title: c.ip + "  ·  " + tn("{0} conn|{0} conns", c.conns || 0) }, c.name || c.ip),
        el("span", { class: "talker-bytes" }, fmtBytes(total))),
      el("div", { class: "talker-bar" }, el("span", { class: "talker-bar-fill", style: "width:" + Math.max(2, Math.round(total / max * 100)) + "%" }))));
  });
  foldList(list, rows, 5); // the shared top-5 + "Show all N"
  ownLine();
}

// paintTopTalkersClash — demo / off-router fallback (aggregate sing-box conns by host).
function paintTopTalkersClash(list, conns) {
  list.innerHTML = "";
  if (!conns.length) { list.appendChild(emptyBlock(t("No traffic"))); return; }
  const byHost = {};
  conns.forEach(c => {
    const h = (c.metadata && (c.metadata.host || c.metadata.destinationIP)) || "—";
    const e = byHost[h] || (byHost[h] = { host: h, total: 0, chain: "" });
    e.total += (c.upload || 0) + (c.download || 0);
    if (!e.chain && c.chains && c.chains.length) e.chain = c.chains.join(" → ");
  });
  const ranked = Object.values(byHost).sort((a, b) => b.total - a.total);
  const talkers = ranked;
  const max = talkers[0].total || 1;
  const rows = [];
  talkers.forEach(t => rows.push(el("div", { class: "talker" },
    el("div", { class: "talker-row" },
      el("span", { class: "talker-host", title: t.host + (t.chain ? "  ⇢ " + t.chain : "") }, t.host),
      el("span", { class: "talker-bytes" }, fmtBytes(t.total))),
    el("div", { class: "talker-bar" }, el("span", { class: "talker-bar-fill", style: "width:" + Math.max(2, Math.round(t.total / max * 100)) + "%" })))));
  foldList(list, rows, 5);
}

let connInFlight = false; // in-flight guard for paintConnections' /api/conntrack fetch — don't stack requests on a slow link

function paintConnections() {
  const list = document.getElementById("conns-list"), tlist = document.getElementById("talkers-list");
  if (!list && !tlist) return;
  if (connInFlight) return; // a prior conntrack fetch is still outstanding (slow link) — skip this tick rather than stacking overlapping requests
  connInFlight = true;
  // Prefer the REAL kernel connection table (/api/conntrack) — it sees every flow incl. the
  // fast-path. Off-router / demo (available:false) falls back to the sing-box Clash view.
  api.get("/api/conntrack").then(data => {
    if (!data || !data.available) {
      return api.get("/api/connections").then(cd => {
        const conns = (cd && cd.connections) || [];
        if (list) renderConnListClash(list, conns);
        if (tlist) paintTopTalkersClash(tlist, conns);
      });
    }
    if (list) renderConnList(list, data);
    if (tlist) paintTopTalkers(tlist, data);
  }).catch(() => {
    if (list) { list.innerHTML = ""; connRowsPending.delete(list); list.appendChild(el("div", { class: "empty" }, "—")); }
    if (tlist) { tlist.innerHTML = ""; tlist.appendChild(el("div", { class: "empty" }, "—")); }
  }).finally(() => { connInFlight = false; });
}

// Dashboard routing-list reachability strip: routing is the device's core job, yet
// per-list source health lived only on the Routing page. Render one compact chip per
// list (status icon SHAPE + colour + the list name + its egress), painted by
// paintDashRouting() from /api/routing/status. Returns null when there are no lists
// (don't clutter the dashboard). Manual no-source lists report OK.
function routingStripCard() {
  const lists = state.profile.routing_lists || [];
  if (!lists.length) return null;
  const card = el("div", { class: "card" });
  card.appendChild(el("div", { class: "card-head" },
    el("div", { class: "card-title" }, "Routing lists"),
    el("div", { class: "hint", id: "dashrl-sum" }, "checking…")));
  const strip = el("div", { class: "rl-strip" });
  lists.forEach(rl => {
    const off = !rl.enabled;
    strip.appendChild(el("div", { class: "rl-chip" + (off ? " rl-chip-off" : ""), "data-dashrl": rl.id },
      el("span", { class: "rl-ico", style: "color:var(--ink-2)" }, off ? "○" : "…"),
      el("a", { class: "rl-chip-name", href: "#routing", "data-open": rl.id, onclick: ev => { ev.preventDefault(); dashOpenItem(rl.id, true); } }, rl.name || rl.id),
      el("span", { class: "rl-chip-via" }, "→ ", rl.outbound === "block" ? t("block") : exitLink(rl.outbound, exitLabel(rl.outbound))),
      el("span", { class: "rl-note" })));
  });
  // The head already carries the verdict this card exists to give ("29 OK"), so at real scale the
  // chips below it are enumeration, not summary: on the Keenetic's 29 lists they wrap to 225px and
  // push the dashboard past two screens, where the demo's four sit on one line. Fold the enumeration
  // and keep the verdict. The chips stay in the DOM either way, so paintDashRouting still finds every
  // [data-dashrl] and a closed card is as current as an open one.
  // Lists in fastest mode get one short line each ("Telegram → czech 69 ms"), filled once read.
  const fastBox = el("div", { class: "hint dashrl-fast" });
  card.appendChild(fastBox);
  loadFastestInfo().then(info => {
    fastestLines(info).forEach(line => fastBox.appendChild(el("div", {}, "⚡ " + line)));
  });
  if (lists.length > 8) {
    const det = el("details", { class: "dashrl-det" },
      el("summary", { class: "hint" }, t("Show all {0}", lists.length)));
    det.appendChild(strip);
    card.appendChild(det);
  } else {
    card.appendChild(strip);
  }
  return card;
}

let dashListStatus = null; // the last /api/routing/status of the Dashboard on screen

async function paintDashRouting() {
  dashListStatus = null;
  if (!document.querySelector("[data-dashrl]")) return;
  try { dashListStatus = await api.get("/api/routing/status") || []; } catch (_) { return; }
  paintDashLists();
}

// paintDashLists colours the strip from what is known now. Every health poll calls it: an exit found dead
// after the lists were read left its list green for as long as the page stayed open.
const dashFeedSize = (rl, kind) => Array.isArray(rl[kind + "_cache"]) ? rl[kind + "_cache"].length : rl[kind + "_cache_count"] || 0;
function paintDashLists() {
  const chips = document.querySelectorAll("[data-dashrl]");
  if (!chips.length || !dashListStatus) return;
  const byId = {}; dashListStatus.forEach(s => { byId[s.id] = s; });
  let ok = 0, down = 0, off = 0;
  const bad = [];
  chips.forEach(d => {
    const ico = d.querySelector(".rl-ico"), note = d.querySelector(".rl-note");
    if (!ico || !note) return;
    if (d.classList.contains("rl-chip-off")) { off++; ico.textContent = "○"; ico.style.color = "var(--ink-2)"; return; }
    const s = byId[d.getAttribute("data-dashrl")];
    // A list takes its exit's health: its source answering says nothing about whether its traffic
    // gets anywhere, and a green "OK" beside a red group was the review's first finding.
    const rl = (state.profile.routing_lists || []).find(l => l.id === d.getAttribute("data-dashrl"));
    if (rl && dashListExitDead(rl)) {
      down++; bad.push(rl.name || rl.id);
      ico.textContent = "✕"; ico.style.color = "var(--err)";
      d.title = listExitReason(rl);
      note.textContent = t("exit not working");
      return;
    }
    // A feed that never came leaves the list empty, whatever its address answers now.
    if (rl && (rl.cidr_source || rl.domain_source) && !(dashFeedSize(rl, "cidr") + dashFeedSize(rl, "domain"))) {
      down++; bad.push(rl.name || rl.id);
      ico.textContent = "✕"; ico.style.color = "var(--err)";
      d.title = note.textContent = t("not downloaded");
      return;
    }
    if (!s) return; // leave the muted "…" until first probe lands
    if (s.past) {
      down++; if (rl) bad.push(rl.name || rl.id);
      ico.textContent = "✕"; ico.style.color = "var(--err)";
      d.title = errSaid(s.error); note.textContent = t("goes past its exit");
      return;
    }
    if (s.ok || s.kept) { ok++; ico.textContent = "✓"; ico.style.color = "var(--ok)"; d.title = s.kept ? t("The list keeps working with what it downloaded before. WayHop asks the source again by itself.") : s.status ? t("reachable (HTTP {0})", s.status) : t("OK"); note.textContent = ""; }
    else { down++; if (rl) bad.push(rl.name || rl.id); ico.textContent = "✕"; ico.style.color = "var(--err)"; d.title = s.error || t("error"); note.textContent = s.status ? "HTTP " + s.status : t("unreachable"); }
  });
  dashHealth.lists = { ok, down, off, bad };
  paintDashHealth();
  const sum = document.getElementById("dashrl-sum");
  if (sum) {
    const parts = [];
    if (ok) parts.push(t("{0} OK", ok));
    if (down) parts.push(t("{0} down", down));
    if (off) parts.push(t("{0} off", off));
    // The shared status pill: "11 OK" reads as a state, coloured by the worst one.
    sum.replaceChildren(parts.length ? statusPill(down ? "err" : ok ? "ok" : "idle", parts.join(" · ")) : "—");
    sum.style.color = "";
  }
}
