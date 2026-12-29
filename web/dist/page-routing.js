// page-routing.js — route-scoped chunk for the routing page.
//
// Loaded by loadChunk() the first time that route is opened, NOT from index.html, so its bytes
// stay out of the initial payload the perf budget measures. A classic script, like app.js: these
// declarations become globals and app.js has already defined el/t/api/state by the time this runs.
//
// Everything here is reachable ONLY from this page's renderer — attributed by walking the call
// graph from every render* entry point, counting an identifier anywhere in a body (strings
// included) as a reference, so the shared set is over-estimated and this set is not.
// rlCached — how many entries a list's feed has fetched, from whichever form the profile arrived in.
//
// The panel loads the profile with ?lite=1, which sends `cidr_cache_count` instead of the array
// itself: the caches are the only large thing in the profile (15 866 CIDRs in one list on the
// operator's router) and this count is the only thing the UI ever wanted from them. The array is
// still read when present, so a profile object obtained the full way — a restore preview, a test
// fixture, a future caller — reports the same number rather than silently showing "not fetched yet"
// over a list holding thousands of entries.
function rlCached(rl, kind) {
  const arr = rl[kind + "_cache"];
  if (Array.isArray(arr)) return arr.length;
  return rl[kind + "_cache_count"] || 0;
}

function rlFirstTunnel() {
  const e = state.profile.endpoints.find(x => x.enabled);
  if (e) return e.id;
  if (state.profile.groups.length) return state.profile.groups[0].id;
  return "direct";
}

function rlOutboundFor(suggest) { return suggest === "block" ? "block" : suggest === "direct" ? "direct" : rlDefaultExit(); }

// rlNeeds is the set of protocols with no native path here (the daemon's capability probe), read
// once per page load. Until it answers, the Go floor (generator.singboxRequiredProtos) stands in, so
// a list added in the first second is judged the same way.
let rlNeeds = new Set(["vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "anytls", "openvpn", "snell", "openconnect", "ssh", "socks", "http"]);
let rlNeedsP = null;
function rlLoadNeeds() {
  rlNeedsP = rlNeedsP || api.get("/api/native/capabilities")
    .then(c => { if (c && Array.isArray(c.singbox_required)) rlNeeds = new Set(c.singbox_required.map(x => String(x).toLowerCase())); })
    .catch(() => {});
  return rlNeedsP;
}
function rlCoreAvailable() { return !!(state.health && state.health.singbox && state.health.singbox.available); }

// rlExitWorks says whether an exit can carry a list on this router now: an enabled connection whose
// protocol has a native path or whose engine (sing-box) is installed, or a group with at least one
// such member. A new list used to land on the first enabled connection, which on the review's router
// was "Reality DE": it needs the missing sing-box, so the list was saved routed nowhere, silently.
function rlExitWorks(id, depth) {
  if (!id || id === "direct" || id === "block" || String(id).startsWith("ndm-policy:")) return true;
  if ((depth || 0) > 4) return false;
  const p = state.profile || {};
  const ep = (p.endpoints || []).find(e => e.id === id);
  if (ep) return !!ep.enabled && (rlCoreAvailable() || !rlNeeds.has(String(ep.protocol || "").toLowerCase()) || ep.engine === "amneziawg" || ep.engine === "external");
  const g = (p.groups || []).find(x => x.id === id);
  if (g) return (g.members || []).some(m => rlExitWorks(m, (depth || 0) + 1));
  return false;
}

// rlDefaultExit is where a NEW list goes unless the operator picks otherwise: the main exit (the
// default route's), then the first exit group that can work, then the first connection that can,
// and only then the old first-enabled guess.
function rlDefaultExit() {
  const p = state.profile || {};
  const def = (p.rules || []).find(r => r.default && r.outbound && r.outbound !== "block" && r.outbound !== "direct");
  if (def && rlExitWorks(def.outbound)) return def.outbound;
  const g = (p.groups || []).find(x => rlExitWorks(x.id));
  if (g) return g.id;
  const e = (p.endpoints || []).find(x => x.enabled && rlExitWorks(x.id));
  if (e) return e.id;
  return rlFirstTunnel();
}

// rlMarkExits labels, in a route <select>, the exits that cannot work here, so a choice that would
// carry nothing is visible at the point of choice rather than after Apply.
function rlMarkExits(sel) {
  [...sel.options].forEach(o => {
    if (!rlExitWorks(o.value) && !o.dataset.rlMarked) {
      o.dataset.rlMarked = "1";
      o.textContent += " — " + t("needs sing-box");
    }
  });
  return sel;
}

// rlExitLine says under a list's exit that it is dead, with the way to it. The Dashboard counted the list as
// one with a problem and sent the reader here, where its row was green and said nothing. A list that names more
// tunnels and does not choose between them gets that choice with one press.
function rlExitLine(rl) {
  const n = el("div", { class: "hint field-warn rl-exit", role: "status", "data-live": "", hidden: "" });
  n._live = () => {
    const dead = dashListExitDead(rl), x = listExit(rl), more = dead && !failoverState.local_fault && rlSpare(rl);
    const key = dead ? [x, listExitReason(rl), more].join("|") : "";
    if (n._key === key) return;
    n._key = key;
    n.hidden = !dead;
    n.replaceChildren(...(dead ? [listExitReason(rl) + " ",
      el("a", { class: "conn-link", href: findGroup(x) ? "#failover" : "#connections", onclick: ev => { ev.preventDefault(); dashOpenItem(x); } }, t("Open «{0}»", nameOf(x) || x)),
      more ? el("button", { class: "btn btn-sm rl-exit-more", type: "button", onclick: () => {
        const was = rl.fastest;
        rl.fastest = Object.assign({}, was, { enabled: true });
        n._live();
        saveRoutingList(rl, t("«{0}» will go through the fastest working one of its tunnels", rl.name || rl.id), () => { rl.fastest = was; n._live(); });
      } }, t("Use the list's other tunnels")) : ""] : []));
  };
  n._live();
  return n;
}
// rlSpare: the list names other tunnels, the router could move it between them, and nothing told it to.
function rlSpare(rl) {
  const f = state.fastestInfo || {};
  return !!f.supported && !(rl.fastest && rl.fastest.enabled) &&
    rlExpandCandidates(rl.candidates || []).filter(id => (f.linked || []).includes(id)).length > 1;
}

// rlKeepsFormat is the daemon's rule for a rule-set format carried to a new URL
// (model.CarriedRuleSetFormat, QA-150): kept when the new URL's file name has no extension (a mirror,
// a query-string feed: dropped, the generator would skip the list) or names the same format; dropped,
// to be inferred from the URL again, when it names the other format or is a plain-text list (.lst),
// which would otherwise be loaded as what it is not and stop the core.
function rlKeepsFormat(format, url) {
  const name = String(url || "").split(/[?#]/)[0].replace(/^[a-z][a-z0-9+.-]*:\/\/[^/]*/i, "").split("/").pop();
  const dot = name.lastIndexOf("."), ext = dot < 0 ? "" : name.slice(dot).toLowerCase();
  const kind = dot < 0 ? "" : ext === ".srs" ? "binary" : ext === ".json" ? "source" : "text";
  return kind === "" || kind === format;
}

function rlSlug(s) {
  // A name in a non-Latin script (Cyrillic, CJK, etc.) strips to an empty body —
  // fall back to "list" so it isn't just "rl-". Uniqueness is then enforced by
  // rlUniqueId so two such lists don't collide to one id.
  const body = (s || "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
  return "rl-" + (body || "list");
}

// The lists ticked for a group change. Kept by id outside the rows so a re-render does not lose them.
const rlSelected = new Set();

// routingBulkBar is the batch bar above the lists (UI review cycle 2, B-R3; RULES T2-T4, T10, O1): it
// appears once a list is ticked and holds every action for the selection, Switch on, Switch off, Set
// route…, Set download…, Delete and Cancel. While it is up, each row's own controls (its on/off box,
// its route select and its "…" menu) are disabled, so one change never mixes a row and the selection;
// Esc or Cancel clears the selection. The tri-state "select all" lives in the table header.
function routingBulkBar(lists) {
  const ids = lists.map(l => l.id);
  for (const id of Array.from(rlSelected)) if (!ids.includes(id)) rlSelected.delete(id);
  const all = el("input", { type: "checkbox", "aria-label": t("Select all lists") });
  const count = el("span", { class: "rl-bulk-n", role: "status" });
  const btn = (label, onclick, cls) => el("button", { class: "btn btn-sm" + (cls ? " " + cls : ""), type: "button", onclick }, label);
  const on = btn(t("Switch on"), () => rlBulkEnable(true));
  const off = btn(t("Switch off"), () => rlBulkEnable(false));
  const route = btn(t("Set route…"), () => rlBulkPickExit("outbound"));
  const dl = btn(t("Set download…"), () => rlBulkPickExit("download_via"));
  const del = btn(t("Delete"), () => rlBulkDelete(), "btn-danger");
  const cancel = btn(t("Cancel"), () => { rlSelected.clear(); sync(); }, "btn-ghost");
  const rowOff = t("Clear the selection to change one list");
  const sync = () => {
    const n = rlSelected.size;
    const vis = shown().length;
    all.checked = n > 0 && n >= vis;
    all.indeterminate = n > 0 && n < vis;
    count.textContent = n ? tn("{0} list selected|{0} lists selected", n) : "";
    const picked = lists.filter(l => rlSelected.has(l.id));
    // An action that would change nothing is off, with the reason as its title.
    on.disabled = !picked.some(l => !l.enabled);
    on.title = on.disabled ? t("Every selected list is already on") : "";
    off.disabled = !picked.some(l => l.enabled);
    off.title = off.disabled ? t("Every selected list is already off") : "";
    dl.disabled = !picked.some(l => l.source || l.cidr_source || l.domain_source);
    dl.title = dl.disabled ? t("None of the selected lists downloads anything") : "";
    bar.hidden = n === 0;
    document.querySelectorAll("[data-rlsel]").forEach(cb => { cb.checked = rlSelected.has(cb.getAttribute("data-rlsel")); });
    // Batch mode: the rows' own actions wait (RULES T3).
    document.querySelectorAll("[data-rlframe]").forEach(row => {
      row.querySelectorAll(".rl-more, .rl-cell select").forEach(c => {
        c.disabled = n > 0;
        if (n > 0) c.title = rowOff; else if (c.title === rowOff) c.removeAttribute("title");
      });
      const sw = row.querySelector("[data-rlswitch]");
      if (sw) {
        if (n > 0) { sw.setAttribute("aria-disabled", "true"); sw.setAttribute("tabindex", "-1"); sw.title = rowOff; }
        else if (sw.getAttribute("aria-disabled") === "true") { sw.removeAttribute("aria-disabled"); sw.setAttribute("tabindex", "0"); sw.removeAttribute("title"); }
      }
    });
  };
  // "All" means every list the filter leaves showing: a change must never reach a row the operator
  // cannot see.
  const shown = () => ids.filter(id => {
    const row = document.querySelector('[data-rlframe="' + CSS.escape(id) + '"]');
    return !row || row.style.display !== "none";
  });
  all.onchange = () => { rlSelected.clear(); if (all.checked) shown().forEach(id => rlSelected.add(id)); sync(); };
  window.rlBulkSync = sync;
  const bar = el("div", { class: "rl-bulk", hidden: "", role: "toolbar", "aria-label": t("Actions for the selected lists") },
    count, on, off, route, dl, del, cancel);
  bar.selectAll = all; // renderRouting puts it in the table header
  rlBindDocument();
  setTimeout(sync, 0);
  return bar;
}

// Esc clears the selection (RULES T4), unless a dialog or menu is open: those take Esc first. The
// page-wide listeners are bound once, by the first render (not at load: harnesses run this chunk).
let rlDocBound = false;
function rlBindDocument() {
  if (rlDocBound) return;
  rlDocBound = true;
  document.addEventListener("keydown", ev => {
    if (ev.key !== "Escape" || ev.defaultPrevented || !rlSelected.size) return;
    if (document.querySelector(".modal-backdrop")) return;
    if (!document.querySelector(".rl-bulk:not([hidden])")) return;
    rlSelected.clear();
    if (window.rlBulkSync) window.rlBulkSync();
  });
  document.addEventListener("wh:pending-painted", () => { if (rlFilterSync) rlFilterSync(); });
}

// rlPicked is the ticked lists, in the stored order.
function rlPicked() { return (state.profile.routing_lists || []).filter(l => rlSelected.has(l.id)); }

// rlBulkEnable switches every ticked list on or off, one PATCH each (the row's own write), and says
// how many changed. A list the server refuses keeps its state and is named.
async function rlBulkEnable(want) {
  if (applyInFlight) { toast(t("Apply in progress — finish it first"), "err"); return; }
  let done = 0; const failed = [], changed = [];
  for (const rl of rlPicked()) {
    if (!!rl.enabled === want) continue;
    try {
      keepRev(rl, await api.post("/api/routing/" + encodeURIComponent(rl.id), { enabled: want }, 0, "PATCH"));
      rl.enabled = want; done++; changed.push(rl.id);
      _pendingLocal.add("routing_list:" + rl.id);
    } catch (e) { failed.push((rl.name || rl.id) + ": " + e.message); }
  }
  rlSelected.clear();
  updateDirty();
  route();
  // Undo switches the same lists the other way (C3B-R4: switching many lists off is the riskier
  // group change, and a single delete already had its undo).
  // L(): a key handed on in a variable is invisible to the i18n harvest, and these four had no
  // translations ("2 lists switched off." in a Russian panel).
  rlBulkSummary(done, failed, want ? L("{0} list switched on|{0} lists switched on") : L("{0} list switched off|{0} lists switched off"),
    changed.length ? () => rlBulkRevert(changed.map(id => [id, { enabled: !want }])) : null);
}

// rlBulkSummary says how a group change went. undo (optional) is offered as "Undo" on the toast, the word every other undo toast uses.
function rlBulkSummary(done, failed, key, undo) {
  // A refusal of one list used to drop the Undo of the lists that did change.
  if (failed.length) {
    toast(tn(key, done) + ". " + t("Refused: {0}", failed.join("; ")), "err", undo ? { label: t("Undo"), onclick: undo } : null);
    if (done) paintPendingMarks();
  } else if (undo) {
    toast(tn(key, done) + ". " + t("Saved. Takes effect after «Review and apply»."), "ok", { label: t("Undo"), onclick: undo });
    paintPendingMarks();
  } else { toastSavedPendingApply(tn(key, done)); paintPendingMarks(); }
}

// rlBulkRevert writes back the fields a group change replaced: [[id, {field: old value}], ...]. Each
// list is saved whole against its current revision, as the row's own save does.
async function rlBulkRevert(prev) {
  let n = 0; const failed = [];
  for (const [id, fields] of prev) {
    const rl = (state.profile.routing_lists || []).find(l => l.id === id);
    if (!rl) continue;
    const before = Object.assign({}, rl);
    Object.assign(rl, fields);
    try { keepRev(rl, await api.post("/api/routing", rl, ifMatch(rl))); n++; _pendingLocal.add("routing_list:" + id); }
    catch (e) { Object.assign(rl, before); failed.push((rl.name || id) + ": " + e.message); }
  }
  updateDirty();
  route();
  if (failed.length) toast(t("Refused: {0}", failed.join("; ")), "err");
  else toastSavedPendingApply(tn("{0} list put back|{0} lists put back", n));
}

// rlDownloadWarn returns the note under a "download via" select that says when the chosen exit
// cannot carry the download (a proxy, or a group of proxies only), so the feed goes over the
// provider (C5-30), with the tunnels that can carry it. The list dialog had it; the bulk "Set
// download…" dialog offered the same proxies with no word, and set them on every ticked list.
function rlDownloadWarn(dlSel) {
  const dlWarn = el("div", { class: "cs-warning rl-dl-warn", role: "note", hidden: true });
  const paint = () => {
    const v = dlSel.value, p = (typeof state !== "undefined" && state.profile) || {};
    const ep = (p.endpoints || []).find(e => e.id === v), g = (p.groups || []).find(x => x.id === v);
    let proxyOnly = false;
    if (ep) proxyOnly = !rlFeedCarried(ep);
    else if (g) {
      const mem = (g.members || []).filter(m => m !== "direct").map(m => (p.endpoints || []).find(e => e.id === m)).filter(Boolean);
      proxyOnly = !(g.members || []).includes("direct") && mem.length > 0 && !mem.some(rlFeedCarried);
    }
    dlWarn.textContent = "";
    dlWarn.hidden = !proxyOnly;
    dlWarn.style.display = proxyOnly ? "" : "none";
    if (!proxyOnly) return;
    const tunnels = (p.endpoints || []).filter(e => e.enabled && rlFeedLink(e)).map(e => "«" + (e.name || e.id) + "»");
    dlWarn.append("⚠ ", tunnels.length
      ? t("{0} cannot carry the download, so it goes over your provider. A tunnel can: {1}.", (ep || g).name || v, tunnels.join(", "))
      : t("{0} cannot carry the download, so it goes over your provider.", (ep || g).name || v));
  };
  dlSel.addEventListener("change", paint);
  paint();
  return dlWarn;
}

// rlBulkPickExit asks for one exit in a small dialog and sets it on every ticked list: where their
// traffic goes (outbound) or what their source is downloaded through (download_via). The picker
// starts empty and its button stays off until an exit is chosen (B-R2: a preselected "Direct" once
// sent every ticked list around the tunnel in one click).
function rlBulkPickExit(field) {
  const route = field === "outbound";
  // A list of hand-typed entries has nothing to download, and bulkSetExit leaves it out. The dialog
  // counted and named it anyway, and the toast said "1 list changed" with no word on the other.
  const hasSource = l => !!(l.source || l.cidr_source || l.domain_source);
  const all = rlPicked(), picked = route ? all : all.filter(hasSource);
  const skipped = route ? [] : all.filter(l => !hasSource(l)).map(l => l.name || l.id);
  const skipNote = skipped.length ? t("Left out, nothing to download (entries typed in by hand): {0}", skipped.join(", ")) : "";
  if (!picked.length) { toast(skipNote, "info"); return; }
  const sel = route ? addKeeneticPolicies(rlMarkExits(routingOutboundSelect("", true))) : routingOutboundSelect("", false);
  sel.insertBefore(el("option", { value: "", disabled: "" }, t("Choose an exit…")), sel.firstChild);
  sel.value = "";
  sel.title = "";
  const id = "rl-bulk-exit-" + field;
  sel.id = id;
  const go = el("button", { class: "btn btn-primary", type: "button", disabled: "" }, route ? t("Set route") : t("Set download"));
  sel.addEventListener("change", () => { go.disabled = !sel.value; });
  const names = picked.map(l => l.name || l.id);
  const back = modal({
    title: route ? tn("Route {0} list via|Route {0} lists via", picked.length) : tn("Download {0} list via|Download {0} lists via", picked.length),
    body: el("div", {},
      el("div", { class: "field" }, el("label", { for: id }, route ? t("Route matching traffic via") : t("Download the list via")), sel),
      route ? null : rlDownloadWarn(sel),
      el("div", { class: "hint" }, names.join(", ")),
      skipNote ? el("div", { class: "hint" }, skipNote) : null),
    footer: el("div", { style: "display:flex;gap:10px;justify-content:flex-end" },
      el("button", { class: "btn", type: "button", onclick: () => back.close() }, t("Cancel")), go),
  });
  go.onclick = () => {
    const v = sel.value;
    if (!v) return;
    back.close();
    bulkSetExit(field, route ? v : (v === "direct" ? "" : v));
  };
}

// bulkSetExit writes one field of every ticked list, one save each (the same checked save a single
// dropdown makes), and says how many went through. A list the server refuses keeps its old value.
async function bulkSetExit(field, value) {
  if (applyInFlight) { toast(t("Apply in progress — finish it first"), "err"); return; }
  let done = 0; const failed = [], undo = [];
  for (const rl of rlPicked()) {
    if (field === "download_via" && !(rl.source || rl.cidr_source || rl.domain_source)) continue; // nothing to download
    const prev = rl[field], prevC = rl.candidates;
    if (prev === value) continue;
    rl[field] = value;
    // As the row's select: with several tunnels the outbound is the first of them (the server keeps
    // outbound = candidates[0]), so the chosen one moves to the front and the others stay.
    if (field === "outbound" && Array.isArray(rl.candidates) && rl.candidates.length) {
      rl.candidates = rlTunnelLike(value) ? [value].concat(rl.candidates.filter(c => c !== value)) : [];
    }
    try {
      keepRev(rl, await api.post("/api/routing", rl, ifMatch(rl))); done++; _pendingLocal.add("routing_list:" + rl.id);
      undo.push([rl.id, field === "outbound" ? { outbound: prev, candidates: prevC } : { [field]: prev }]);
    }
    catch (e) { rl[field] = prev; rl.candidates = prevC; failed.push((rl.name || rl.id) + ": " + e.message); }
  }
  rlSelected.clear();
  updateDirty();
  route();
  rlBulkSummary(done, failed, field === "outbound" ? L("{0} list rerouted|{0} lists rerouted") : L("{0} list changed|{0} lists changed"),
    undo.length ? () => rlBulkRevert(undo) : null);
}

// rlBulkDelete deletes every ticked list after one confirm that names them (RULES T10), then offers
// Undo like a single delete does.
async function rlBulkDelete() {
  if (applyInFlight) { toast(t("Apply in progress — finish it first"), "err"); return; }
  const picked = rlPicked();
  if (!picked.length) return;
  // DNS rules that match on a picked list are named in this one question. Asked after the deletes,
  // they were a second dialog right after the first, with the unused lists already gone by then.
  const dnsRules = (state.profile && state.profile.dns && state.profile.dns.rules) || [];
  const rulesOf = l => dnsRules.filter(r => (r.rule_sets || []).includes(l.id)).map(r => r.name || r.id);
  const used = picked.filter(l => rulesOf(l).length);
  const names = picked.map(l => (l.name || l.id) + (rulesOf(l).length ? " · " + t("DNS rules that use it:") + " " + rulesOf(l).join(", ") : ""));
  if (!await modalConfirm(t("Their sites and addresses go back to the default route. You can undo this for a few seconds.")
      + (used.length ? " " + t("DNS rules still use these lists. Remove the lists from those rules (a rule that matches nothing else is deleted) and delete them?") : ""),
    { danger: true, title: tn("Delete {0} routing list?|Delete {0} routing lists?", picked.length),
      okLabel: used.length ? t("Remove from rules and delete") : tn("Delete {0} list|Delete {0} lists", picked.length),
      dependents: names, dependentsTitle: t("Lists to delete:") })) return;
  await rlDeleteLists(picked, new Set(used.map(l => l.id)));
}

// rlDeleteLists deletes lists one by one, in the stored order, keeping each answer's undo token. A
// list a DNS rule still uses is asked about once for all of them (remove it from those rules and
// delete, or keep it). detachIds (optional) are the lists the caller's own confirmation already named
// with their DNS rules: those go with ?detach=1 at once. That consent is per list (one the dialog did
// not name is still asked about), and the detach also takes the list out of a switched-off rule,
// which a plain delete, never refused for those, left holding the id of a list that is gone.
// Then one toast says what went, with "Undo" for ~10 s.
async function rlDeleteLists(lists, detachIds) {
  const tokens = [], gone = [], inUse = [], failed = [];
  const del = async (rl, detach) => {
    const r = await api.del("/api/routing/" + encodeURIComponent(rl.id) + (detach ? "?detach=1" : ""));
    if (r && r.undo) tokens.push(r.undo);
    gone.push(rl.name || rl.id);
  };
  for (const rl of lists) {
    try { await del(rl, !!(detachIds && detachIds.has(rl.id))); }
    catch (e) {
      const data = e && e.data;
      if (data && data.code === "ROUTING_LIST_IN_USE") inUse.push({ rl, rules: (data.dependents || []).map(d => d.name || d.id) });
      else failed.push((rl.name || rl.id) + ": " + e.message);
    }
  }
  if (inUse.length) {
    // A DNS rule still matches on these lists. Offer the way out instead of naming the rule and
    // leaving the operator to find it: take the list out of those rules (a rule that matched on
    // nothing else goes with it) and delete. Undo puts the rules back too.
    const one = inUse.length === 1 ? inUse[0] : null;
    const msg = one
      ? t("DNS rules still use {0}: {1}. Remove the list from those rules (a rule that matches nothing else is deleted) and delete the list?", one.rl.name || one.rl.id, one.rules.join(", "))
      : t("DNS rules still use these lists. Remove the lists from those rules (a rule that matches nothing else is deleted) and delete them?");
    if (await modalConfirm(msg, { danger: true,
      title: one ? t("Delete routing list {0}?", one.rl.name || one.rl.id) : tn("Delete {0} routing list?|Delete {0} routing lists?", inUse.length),
      okLabel: t("Remove from rules and delete"),
      dependents: inUse.map(x => (one ? "" : (x.rl.name || x.rl.id) + ": ") + x.rules.join(", ")), dependentsTitle: t("DNS rules that use it:") })) {
      for (const x of inUse) {
        try { await del(x.rl, true); } catch (e2) { failed.push((x.rl.name || x.rl.id) + ": " + e2.message); }
      }
    }
  }
  rlSelected.clear();
  if (gone.length) { await reread(); route(); }
  const what = gone.length === 1 ? t("Deleted «{0}»", gone[0]) : tn("{0} list deleted|{0} lists deleted", gone.length);
  const undo = gone.length && tokens.length === gone.length ? { label: t("Undo"), onclick: () => rlUndoDelete(tokens, gone) } : null;
  // A refusal of one list is said together with what did go, and keeps the Undo for those.
  if (failed.length) { toast((gone.length ? what + ". " : "") + t("Refused: {0}", failed.join("; ")), "err", undo); return; }
  if (!gone.length) return;
  toast(what + ". " + t("Saved. Takes effect after «Review and apply»."), "ok", undo);
}

// rlUndoDelete puts deleted lists back through POST /api/routing/restore: same id, position, route,
// sources and fetched entries, and the DNS rules a detach changed (internal/server/routingundo.go).
async function rlUndoDelete(tokens, names) {
  try {
    await api.post("/api/routing/restore", { tokens });
    await reread();
    route();
    toastSavedPendingApply(names.length === 1 ? t("Restored «{0}»", names[0]) : tn("{0} list restored|{0} lists restored", names.length));
  } catch (e) { toast(e && e.status === 410 ? t("Too late to undo: the deleted list is no longer kept.") : e.message, "err"); }
}

// rlFilterBar is the search field and the state chips above the lists (wave 6). The search reads the
// name, the id, the sources, the exit, the entry count line and the manual entries themselves (so a
// domain finds the list holding it); the chips narrow to On / Off / Awaiting apply / With an error.
// Hidden lists leave the selection: a group change never reaches a row the operator cannot see.
let rlFilterState = { q: "", chip: "" };
let rlFilterSync = null;
let rlFilterEntry = -1;
function rlFilterBar(table, lists) {
  // The search and chip survive a redraw of the page (a save, an Undo) but not leaving it: the state
  // lived for the whole session, so the Dashboard's lists chip left Routing showing 1 of 3 lists on
  // every later visit from the menu, with the other lists looking gone.
  if (rlFilterEntry !== routeEnteredAt) { rlFilterEntry = routeEnteredAt; rlFilterState = { q: "", chip: "" }; }
  // A deep link (#routing?q=<list>, e.g. from the Dashboard's lists chip) opens the page searched for
  // that list. Read once and drop it from the address so a later visit starts unfiltered.
  const hq = new URLSearchParams((location.hash.split("?")[1]) || "").get("q");
  if (hq) {
    rlFilterState.q = hq;
    if (/^#routing\?/.test(location.hash)) history.replaceState(null, "", "#routing");
  }
  const find = el("input", { type: "search", class: "rl-find", value: rlFilterState.q,
    placeholder: t("Search {0} lists — name, entry, source or exit", lists.length) });
  find.setAttribute("aria-label", t("Filter routing lists"));
  const count = el("div", { class: "hint rl-find-n", role: "status" });
  const rowOf = rl => table.querySelector('[data-rlframe="' + CSS.escape(rl.id) + '"]');
  const pending = rl => { const m = rowOf(rl) && rowOf(rl).querySelector(".pend-mark"); return !!(m && !m.hidden); };
  const failing = rl => { const sw = rowOf(rl) && rowOf(rl).querySelector("[data-rlswitch]"); return !!(sw && sw.classList.contains("src-err") || rl.enabled && (routingFeedInfo(rl.id) || {}).error) || dashListExitDead(rl); };
  const CHIPS = [["on", t("Turned on"), rl => !!rl.enabled], ["off", t("Turned off"), rl => !rl.enabled],
    ["pending", t("Awaiting apply"), pending], ["error", t("With an error"), failing]];
  const chipBtns = CHIPS.map(([id, label]) => {
    const b = el("button", { class: "btn btn-sm sx-facet", type: "button", "aria-pressed": "false",
      onclick: () => { rlFilterState.chip = rlFilterState.chip === id ? "" : id; apply(); } }, label, " ", el("span", { class: "rl-chip-n" }));
    b.dataset.chip = id;
    return b;
  });
  const apply = () => {
    if (!document.contains(table)) return;
    const q = rlFilterState.q = find.value.trim().toLowerCase();
    const chip = CHIPS.find(c => c[0] === rlFilterState.chip);
    let shown = 0;
    lists.forEach(rl => {
      const row = rowOf(rl);
      if (!row) return;
      const sub = row.querySelector(".sub");
      const hay = [rl.name, rl.id, rl.source, rl.cidr_source, rl.domain_source, nameOf(rl.outbound) || rl.outbound,
        sub && sub.textContent, (rl.manual || []).join(" ")].filter(Boolean).join(" ").toLowerCase();
      const hit = (!q || hay.includes(q)) && (!chip || chip[2](rl));
      row.style.display = hit ? "" : "none";
      if (hit) shown++;
      else rlSelected.delete(rl.id);
    });
    chipBtns.forEach((b, i) => {
      const pressed = rlFilterState.chip === CHIPS[i][0];
      b.classList.toggle("on", pressed);
      b.setAttribute("aria-pressed", pressed ? "true" : "false");
      b.querySelector(".rl-chip-n").textContent = String(lists.filter(CHIPS[i][2]).length);
    });
    if (window.rlBulkSync) window.rlBulkSync();
    count.textContent = (q || chip)
      ? t("{0} of {1} lists — reordering is disabled while filtered", shown, lists.length)
      : t("{0} lists, evaluated in this order", lists.length);
  };
  find.addEventListener("input", apply);
  rlFilterSync = apply;
  setTimeout(apply, 0);
  return el("div", { class: "rl-findbar" }, find,
    el("div", { class: "sx-facets", role: "group", "aria-label": t("Show lists") }, ...chipBtns), count);
}

// rlRememberExit makes an "add a list" route picker start on the exit chosen last in this browser
// session (RULES O5), when that exit is still offered and can carry a list; otherwise it keeps its
// default. A policy option arrives later (addKeeneticPolicies), so the stored value is tried again
// then, unless the operator has picked something meanwhile. sessionStorage may be unavailable
// (private mode, blocked storage): the picker then simply keeps its default.
const RL_LAST_EXIT = "wayhop.routing.lastExit";
// rlDirectNote says, under a list's exit, that nothing is switched on to send it through: the choice then
// falls to "Direct", and a list saved so stays past the VPN after the connection is turned on.
function rlDirectNote(sel) {
  const n = el("div", { class: "hint field-warn", role: "status", hidden: "" }, t("No connection is switched on, so this list goes out directly, not through a VPN."), " ",
    el("a", { class: "conn-link", href: "#connections" }, t("Open Connections")));
  const sync = () => { n.hidden = sel.value !== "direct" || (state.profile.endpoints || []).some(e => e.enabled); };
  sel.addEventListener("change", sync); sync();
  if (state.ndmPoliciesP) state.ndmPoliciesP.then(sync); // rlRememberExit may pick a policy then, with no event
  return n;
}
function rlRememberExit(sel) {
  let want = "";
  try { want = sessionStorage.getItem(RL_LAST_EXIT) || ""; } catch (_) { want = ""; }
  let touched = false;
  const pick = () => {
    if (touched || !want || !rlExitWorks(want)) return;
    if ([...sel.options].some(o => o.value === want && !o.disabled)) {
      sel.value = want;
      const o = sel.options[sel.selectedIndex];
      sel.title = o ? o.textContent : ""; // as routingOutboundSelect's own title sync, without a change event

    }
  };
  pick();
  if (state.ndmPoliciesP) state.ndmPoliciesP.then(pick);
  sel.addEventListener("change", () => {
    touched = true;
    try { sessionStorage.setItem(RL_LAST_EXIT, sel.value); } catch (_) {}
  });
  return sel;
}

function routingRow(rl, idx, total) {
  // The switch IS the status light. It is already the one control every row has in the same place,
  // so colouring it says "on and working" (green) or "on and its source is failing" (red) without
  // adding a second thing to look at; switched off it stays the neutral grey of a control that is
  // simply off. paintRoutingStatus writes the class; the accessible name carries the words.
  // A checkbox, not a switch: the click saves the list but it takes effect only with the next Apply,
  // and the "awaiting apply" marker by the name says so until then (UI review cycle 2, B-R1).
  // While the batch bar is up the box is aria-disabled (routingBulkBar) and a click does nothing.
  const tog = checkEl(rl.enabled, (s) => { if (s.getAttribute("aria-disabled") !== "true") toggleRoutingList(rl, s); }, t("Use list {0}", rl.name || rl.id) + switchWord(rl.enabled));
  tog.setAttribute("data-rlswitch", rl.id);
  // The on/off box carries its word under it (C4B-R1): two bare boxes 50px apart, selection and use,
  // read as one control twice. The word follows aria-checked, so a failed save that flips the box
  // back flips the word too; it is hidden from assistive tech, the box's own name says the same.
  const onWord = el("span", { class: "hint rl-onword", "aria-hidden": "true",
    style: "font-size:var(--fs-caption);line-height:1;cursor:pointer;user-select:none",
    onclick: () => tog.click() }, rl.enabled ? t("on") : t("off"));
  if (typeof MutationObserver === "function") {
    new MutationObserver(() => { onWord.textContent = tog.getAttribute("aria-checked") === "true" ? t("on") : t("off"); })
      .observe(tog, { attributes: true, attributeFilter: ["aria-checked"] });
  }
  const onCell = el("span", { class: "rl-oncell", style: "display:flex;flex-direction:column;align-items:center;gap:3px;min-width:0" }, tog, onWord);
  const mcount = (rl.manual || []).length;
  // What this list actually CONTAINS right now. A feed that has never been fetched holds nothing, and
  // saying "0 manual entries" hid that behind a true-but-irrelevant fact until Apply refused it.
  const feed = rl.cidr_source || rl.domain_source;
  const fetched = rlCached(rl, "cidr") + rlCached(rl, "domain");
  // The second line is only what the list holds (a count, or "rule-set" with its address on hover);
  // where it comes from and how it is downloaded live in the edit dialog.
  const src = rl.source
    ? el("span", { class: "addr", title: rl.source }, t("rule-set"))
    : feed
      ? el("span", { class: "addr" + (fetched ? "" : " rl-unfetched"), title: feed, "data-rlfeedcount": rl.id },
        fetched ? t("{0} entries from the feed", fetched) : t("not fetched yet — click ↻ Refresh sources"))
      : el("span", { class: "addr" }, mcount === 1 ? t("{0} manual entry", mcount) : t("{0} manual entries", mcount));
  // Mutate rl in place (it IS the state.profile.routing_lists element) so the two
  // dropdowns compose: without this, the 2nd save spreads the stale closure and
  // reverts the 1st change, because saveRoutingList intentionally doesn't reload.
  // Marked like the dialogs' selects (rlMarkExits): the row offered "Reality DE" with no "needs
  // sing-box" where the list dialog, the new-list form and the bulk route said it.
  const routeSel = addKeeneticPolicies(rlMarkExits(routingOutboundSelect(rl.outbound, true)));
  routeSel.setAttribute("aria-label", t("Route matching traffic via")); // programmatic name — the row has no per-select <label>
  // With several tunnels the row's select is the FIRST of them (the server keeps outbound = candidates[0]);
  // picking another one here makes it first and keeps the rest.
  routeSel.onchange = () => {
    const prev = rl.outbound, prevC = rl.candidates, next = routeSel.value;
    rl.outbound = next;
    if (Array.isArray(rl.candidates) && rl.candidates.length) {
      rl.candidates = rlTunnelLike(next) ? [next].concat(rl.candidates.filter(c => c !== next)) : [];
    }
    // The list by name and the route as the select shows it (C5-20), not the raw id ("direct").
    const shown = (routeSel.selectedOptions && routeSel.selectedOptions[0] && routeSel.selectedOptions[0].textContent.trim()) || targetLabel(next);
    saveRoutingList(rl, t("«{0}»: route → {1}", rl.name || rl.id, shown), () => { if (rl.outbound === next) { rl.outbound = prev; rl.candidates = prevC; routeSel.value = prev; } });
  }; // revert only if a newer edit hasn't superseded this one
  // (The "Download via" select left the row: it is set in the edit dialog, and for several lists at
  // once in the selection bar.)
  // Per-list source status is carried by the ROW's border (see .rlrow.framed) rather than by a dot
  // that had to float after a name of unpredictable length. This node is what paintRoutingStatus
  // still writes the accessible name to — colour alone is not a state anyone can read.
  const dot = el("span", { class: "rl-state", "data-rlstatus": rl.id, title: t("checking…"), role: "img", "aria-label": t("checking…") });
  const err = el("div", { class: "hint", "data-rlerr": rl.id, style: "color:var(--err);display:none;margin-top:3px;word-break:break-word" });
  // Scope badge: shown when the list is limited to specific device groups (not all clients). "except"
  // uses a ≠ prefix + its own tooltip so "only Kids" and "everyone except Kids" read differently.
  const scopeNames = (rl.scope_groups || []).map(deviceGroupName).join(", ") || t("groups");
  const scopeTag = (rl.scope_mode === "only" || rl.scope_mode === "except")
    ? el("span", { class: "badge", style: "margin-left:6px", title: rl.scope_mode === "except" ? t("All devices except these groups") : t("Only these device groups") },
      (rl.scope_mode === "except" ? "👥≠ " : "👥 ") + scopeNames)
    : null;
  // Cells map 1:1 to the .rlhead columns:
  // [select] [#] [toggle] [list+count] [route via] [matched] [… menu].
  //
  // The position is rendered rather than implied. Order decides which list wins an overlap, and a
  // page that only offered up/down arrows made the reader count rows to work out what "first" meant.
  // A disabled list keeps its number — it is still in the sequence, just skipped.
  // The selection box is the FIRST column, under the header's tri-state "select all", and apart from
  // the on/off box: two boxes 50px apart in the name column read as one control (C3B-R1, RULES T2).
  return el("div", { class: "rlrow framed" + (rl.enabled ? "" : " off"), "data-rlframe": rl.id },
    el("div", { class: "rl-selcell" },
      // The label is the finger's 44px target on a touch screen (.rl-pick, wave 7); the box stays 20px.
      el("label", { class: "rl-pick" }, el("input", { type: "checkbox", "data-rlsel": rl.id, checked: rlSelected.has(rl.id) ? "" : null,
        "aria-label": t("Select {0}", rl.name || rl.id),
        onchange: (ev) => { if (ev.target.checked) rlSelected.add(rl.id); else rlSelected.delete(rl.id); if (window.rlBulkSync) window.rlBulkSync(); } }))),
    el("div", { class: "rl-num" + (rl.enabled ? "" : " off"),
      title: rl.enabled ? t("Position {0} in match order", idx + 1) : t("Position {0}, currently skipped", idx + 1) },
      String(idx + 1)),
    onCell,
    el("div", { class: "rl-list" },
      el("div", { class: "name", style: "overflow-wrap:anywhere" }, // a name of one long word stays in its column
        rl.name || rl.id, dot, scopeTag, pendingMark("routing_list:" + rl.id)),
      el("div", { class: "sub" }, src),
      // The feed's own line (C4B-U2/U5): last and next download, a failing source, what the
      // auto-apply did with the last update. Painted by paintRoutingFeeds from GET /api/routing/feeds.
      feed && !rl.source ? el("div", { class: "hint rl-feedline", "data-rlfeedline": rl.id, hidden: true }) : null,
      err),
    // The active tunnel of a list in fastest mode rides under its route select (paintFastestRows): the
    // row grid's column tracks are measured by the layout gates, so it is a second line, not a column.
    el("div", { class: "rl-cell", "data-col": t("route via") }, routeSel, rlExitLine(rl),
      el("div", { class: "rl-fast", "data-rlfast": rl.id })),
    el("div", { class: "rl-cell rl-traffic", "data-col": t("matched"), "data-rltraffic": rl.id },
      el("span", { class: "rl-tr-none" }, t("checking…"))),
    el("div", { class: "acts" }, rlRowMenu(rl, idx, total)));
}

// rlRowMenu holds a row's secondary actions: edit, move up / down (order decides which list wins a
// match), delete (which asks first, in delRoutingList).
function rlRowMenu(rl, idx, total) {
  const name = rl.name || rl.id;
  const move = (dir, word) => {
    const at = dir < 0 ? idx === 0 : idx === total - 1;
    const b = el("button", { class: "btn btn-sm", type: "button", "data-ord-move": "",
      "aria-label": word + " " + name + " " + t("(position {0} of {1})", idx + 1, total),
      onclick: () => moveRoutingList(idx, idx + dir) }, word);
    if (at || !(total > 1)) b.disabled = true;
    return b;
  };
  const moves = [move(-1, t("Move up")), move(1, t("Move down"))];
  const more = el("button", { class: "btn btn-sm btn-ghost rl-more", type: "button",
    "aria-label": t("More actions for {0}", name), title: t("Edit, move or delete") }, "…");
  // While a filter chip hides rows the order cannot change (moveRoutingList refuses): the moves are
  // hidden then, checked as the menu opens since the chip changes without a re-render (U-B2).
  const syncMoves = () => {
    const filtered = renderedRoutingOrder().length !== ((state.profile && state.profile.routing_lists) || []).length;
    moves.forEach(b => { b.hidden = filtered; });
  };
  more.addEventListener("click", syncMoves);
  more.addEventListener("keydown", syncMoves);
  return menuButton(more, [
    el("button", { class: "btn btn-sm", type: "button", "aria-label": t("Edit") + " " + name, onclick: () => openRoutingList(rl) }, t("Edit")),
    ...moves,
    el("button", { class: "btn btn-danger btn-sm", type: "button", "aria-label": t("Delete") + " " + name, onclick: () => delRoutingList(rl) }, t("Delete")),
  ], "down");
}

async function saveRoutingList(rl, msg, revert) {
  if (applyInFlight) { toast(t("Apply in progress — finish it first"), "err"); if (revert) revert(); return; } // don't mutate the staged config mid-Apply (mirrors toggleRoutingList); revert the optimistic dropdown change
  try {
    // The whole list goes back, so it must still be the list as saved (QA-152).
    keepRev(rl, await api.post("/api/routing", rl, ifMatch(rl)));
    updateDirty(); // the route-via / download-via change is STAGED — light Apply/Save (mirrors toggleRoutingList)
    // The same saved-not-applied notice as the checkbox (B-R1): the bare "route → X" read as done.
    paintPendingMarks("routing_list:" + rl.id);
    toastSavedPendingApply(msg);
  } catch (e) {
    // The caller mutated rl (the live state.profile element) + the <select> optimistically before
    // this POST. On rejection, roll both back so the UI, client state, and server agree — otherwise
    // the dropdown keeps a value the server refused and a later Apply could persist it.
    if (revert) revert();
    toast(e.message, "err");
  }
}

// delRoutingList deletes one list at once and offers "Undo" for ~10 s instead of asking first
// (UI review cycle 2, B-R10; RULES R5, O3): the undo puts it back exactly. A list a DNS rule still
// uses is still asked about, because that delete changes the rules too (rlDeleteLists).
async function delRoutingList(rl) {
  if (applyInFlight) { toast(t("Apply in progress — finish it first"), "err"); return; }
  await rlDeleteLists([rl]);
}

// ---------- Device groups (per-device routing scope) ----------
function deviceGroups() { return (state.profile && state.profile.device_groups) || []; }

function deviceGroupName(id) { const g = deviceGroups().find(x => x.id === id); return g ? (g.name || g.id) : id; }

// Deleting a device group does not stop at the group. The daemon prunes its id from every routing
// list that scoped to it, and a list left holding no groups falls back to scope_mode "" — which
// means ALL clients. So a list that applied to one laptop can come out of this dialog applying to
// the whole LAN, silently: measured on the demo, a list stored as
// {"scope_mode":"only","scope_groups":["kids"]} reads back as {} after the group is deleted.
//
// The old wording named only the object being deleted, which is the narrower statement. The panel
// already refuses to SAVE a scoped list with zero groups ("Pick at least one device group, or
// choose All devices"), so it should not create that state on the operator's behalf without saying
// so. Pruning stays the daemon's job — a dangling scope would be worse — but the dialog now says
// which lists lose their scope and what that means for who they apply to.
async function delDeviceGroup(g, rerender) {
  const scoped = (state.profile.routing_lists || []).filter(rl => (rl.scope_groups || []).includes(g.id));
  const losing = scoped.filter(rl => (rl.scope_groups || []).length === 1);
  const keeping = scoped.filter(rl => (rl.scope_groups || []).length > 1);
  const nameOfList = rl => rl.name || rl.id;
  // QA-246: the question is the dialog's title; the body began with it again.
  let msg = "";
  if (losing.length) {
    // One sentence has to hold for both modes: "only" widens from these devices to all, "except"
    // widens from all-but-these to all. Losing the scope lands both on "every device", so that is
    // what it says — claiming "applies to everyone now" only of an only-list would be backwards.
    msg += tn("{0} routing list is scoped to this group and no other: {1}. Deleting it removes its device scope, so it will apply to EVERY device on the network.|{0} routing lists are scoped to this group and no other: {1}. Deleting it removes their device scope, so they will apply to EVERY device on the network.",
      losing.length, losing.map(nameOfList).join(", "));
  }
  if (keeping.length) {
    msg += (msg ? "\n\n" : "") + tn("{0} more list references it alongside other groups and will keep those: {1}.|{0} more lists reference it alongside other groups and will keep those: {1}.",
      keeping.length, keeping.map(nameOfList).join(", "));
  }
  if (!await modalConfirm(msg, { danger: true, title: t("Delete device group {0}?", g.name || g.id), okLabel: t("Delete device group «{0}»", g.name || g.id),
    dependents: scoped.map(nameOfList), dependentsTitle: t("Routing lists scoped to it:") })) return;
  // QA-246: "Deleted" alone read as done; like the group's save (d68292bf) it waits for Apply.
  try { await api.del("/api/device-groups/" + encodeURIComponent(g.id)); await reread(); if (rerender) rerender(); toastSavedPendingApply(t("Deleted")); }
  catch (e) { toast(e.message, "err"); }
}

// openDeviceGroups: manage the named device groups a routing list can be limited to.
function openDeviceGroups() {
  // One dialog: the list and the editor take turns in it. Edit and "+ Add" used to open a second
  // dialog over this one (about 11 clicks to a first group, per the review); with no group yet the
  // editor is what opens.
  const host = el("div", {});
  const showList = () => {
    host.replaceChildren();
    const listWrap = el("div", {});
    const groups = deviceGroups();
    if (!groups.length) listWrap.appendChild(el("div", { class: "hint", style: "margin:8px 0" }, t("No device groups yet. Create one, then scope a routing list to it.")));
    groups.forEach(g => {
      const who = el("span", { class: "addr" }, tn("{0} device|{0} devices", (g.members || []).length));
      lanDevices().then(devs => { const names = (g.members || []).map(m => deviceName(m, devs)); if (names.length) who.textContent = names.join(", "); }, () => {});
      listWrap.appendChild(el("div", { class: "conn" },
        el("div", { class: "body" },
          el("div", { class: "name" }, g.name || g.id),
          el("div", { class: "sub", translate: "no" }, who)),
        el("div", { class: "acts" },
          el("button", { class: "btn btn-sm", onclick: () => edit(g) }, t("Edit")),
          el("button", { class: "btn btn-danger btn-sm", "aria-label": t("Delete") + " " + (g.name || g.id), onclick: () => delDeviceGroup(g, showList) }, t("Delete")))));
    });
    host.append(
      el("div", { class: "hint", style: "margin-bottom:10px" }, t("Named sets of devices (by MAC or IP) that a routing list can apply to — or be blocked for.")),
      listWrap,
      el("div", { style: "margin-top:12px" }, addButton(t("+ Add device group"), () => edit(null))));
  };
  // The inline editor closes on Save (already stored) or Cancel (dropped on purpose): either way the
  // dialog holds no unsaved edit after it, so closing it must not ask "Close without saving?" (U-B3).
  let back = null;
  const edit = (g) => openDeviceGroup(g, null, { host, close: () => { showList(); if (back) back.markClean(); } });
  back = modal({ title: t("Device groups"), body: host });
  if (deviceGroups().length) showList(); else edit(null);
}

// lanDevices: what the router sees on the home network now ({ hostname, mac, ip }).
async function lanDevices() { return ((await api.get("/api/devices")) || {}).devices || []; }

// deviceName: how a group member is called. A group stores addresses only, and a year later nobody
// knows whose "72:6e:46:…" is: the router still does while the device has a lease.
function deviceName(m, devs) {
  const mac = (m.mac || "").toLowerCase();
  const d = devs.find(x => mac ? (x.mac || "").toLowerCase() === mac : !!m.ip && x.ip === m.ip);
  return (d && d.hostname) || m.mac || m.ip;
}

// openDeviceGroup: create/edit one group: a name, and members picked from the live device list or typed
// as a MAC/IP. onSaved(id) tells the form that opened it. inline = { host, close } draws it inside an
// element of an already-open dialog instead of opening a dialog over that one; close() is called on
// Cancel and after a save. Returns its save: true once the group is stored.
function openDeviceGroup(g, onSaved, inline) {
  const editing = !!g;
  g = g || { id: "", name: "", members: [] };
  let members = (g.members || []).map(m => ({ mac: m.mac || "", ip: m.ip || "" })), devs = null;
  const name = el("input", { type: "text", value: g.name || "", placeholder: t("e.g. {0}", t("Kids")) });
  const has = (mac, ip) => members.some(m => (mac && m.mac.toLowerCase() === mac.toLowerCase()) || (ip && m.ip === ip));
  const memWrap = el("div", { style: "max-height:30vh;overflow:auto;margin:6px 0" });
  const pickWrap = el("div", { style: "max-height:24vh;overflow:auto" }, el("div", { class: "hint" }, t("loading devices…")));
  // The members as a field, so the dialog sees ✕ and a picked device as edits: removing one changed
  // no input, and Escape dropped it without "Close without saving?".
  const memSig = el("input", { type: "hidden" });
  // A new group is called after its devices until the user types a name: "TV" needs no inventing.
  let auto = "";
  const edited = () => {
    if (!editing && name.value.trim() === auto) name.value = auto = members.map(m => deviceName(m, devs || [])).slice(0, 3).join(", ");
    renderMembers(); renderPicks(); memSig.dispatchEvent(new Event("input", { bubbles: true }));
  };
  const renderMembers = () => {
    memWrap.innerHTML = "";
    memSig.value = JSON.stringify(members); memWrap.appendChild(memSig);
    if (!members.length) { memWrap.appendChild(el("div", { class: "hint" }, t("No devices yet — pick one below or add a MAC/IP."))); return; }
    members.forEach((m, i) => {
      // QA-245: the line under the name does not repeat it ("aa:bb:… / aa:bb:…").
      const label = deviceName(m, devs || []), sub = [m.mac, m.ip].filter(x => x && x !== label).join(" · ");
      memWrap.appendChild(el("div", { class: "conn" },
        el("div", { class: "body" }, el("div", { class: "name", translate: "no" }, label), sub ? el("div", { class: "sub" }, el("span", { class: "addr" }, sub)) : null),
        el("div", { class: "acts" }, el("button", { class: "btn btn-sm btn-ghost", title: t("Remove"), "aria-label": t("Remove") + " " + label, onclick: () => { members.splice(i, 1); edited(); } }, "✕"))));
    });
  };
  const renderPicks = () => {
    if (!devs) return;
    pickWrap.innerHTML = "";
    const free = devs.filter(d => !has(d.mac, d.ip));
    if (!free.length) { pickWrap.appendChild(el("div", { class: "hint" }, devs.length ? t("Already added") : t("No devices seen on the LAN right now."))); return; }
    free.forEach(d => {
      // Use the same visible primary label as the accessible name. A hostname is preferred;
      // IP/MAC are fallbacks only when the device has no human name, avoiding gratuitous raw IDs.
      const deviceLabel = d.hostname || d.ip || d.mac || t("Device");
      pickWrap.appendChild(el("div", { class: "conn" },
        el("div", { class: "body" }, el("div", { class: "name", translate: "no" }, deviceLabel),
          el("div", { class: "sub" }, el("span", { class: "addr" }, [d.mac, d.ip].filter(Boolean).join(" · ")))),
        el("div", { class: "acts" }, el("button", { class: "btn btn-sm", type: "button", "aria-label": t("Add") + " " + deviceLabel, onclick: () => { members.push({ mac: (d.mac || "").toLowerCase(), ip: d.ip || "" }); edited(); } }, "+"))));
    });
  };
  renderMembers();
  lanDevices().then(r => { devs = r; renderMembers(); renderPicks(); })
    .catch(() => { pickWrap.innerHTML = ""; pickWrap.appendChild(el("div", { class: "hint" }, t("Couldn't load the device list."))); });
  const manIn = el("input", { type: "text", placeholder: t("MAC (aa:bb:…) or IP") });
  // Anything that is not a 6-byte MAC used to be filed as an IP, whatever it was: typing
  // "not-a-device" added a chip and the field said nothing, and only Save came back with "invalid
  // IP/CIDR" from the server. The rule is checkable where it is typed, so it is checked there - the
  // connection dialog marks a bad Reality key the same way rather than waiting for the save.
  //
  // Deliberately permissive about IPv6: any hex-and-colon form passes here. Rejecting a valid address
  // the router would have accepted is the worse failure, and the server stays the authority either way.
  const looksLikeAddress = (v) => {
    const slash = v.indexOf("/");
    const addr = slash < 0 ? v : v.slice(0, slash);
    const len = slash < 0 ? "" : v.slice(slash + 1);
    if (slash >= 0 && !/^[0-9]{1,3}$/.test(len)) return false;
    if (/^[0-9]{1,3}(\.[0-9]{1,3}){3}$/.test(addr)) {
      return addr.split(".").every(o => Number(o) <= 255) && (len === "" || Number(len) <= 32);
    }
    if (addr.includes(":") && /^[0-9a-fA-F:]+$/.test(addr)) return len === "" || Number(len) <= 128;
    return false;
  };
  const addManual = () => {
    const v = manIn.value.trim(); if (!v) return true;
    const isMAC = /^[0-9a-fA-F]{2}([:-][0-9a-fA-F]{2}){5}$/.test(v);
    // Said at the field it was typed in; a MAC is kept in the colon form the hint shows (a dash form
    // was listed as typed, though the planes render it with colons: pbr.canonicalMACs).
    if (!isMAC && !looksLikeAddress(v)) return fieldError(manIn, t("{0} is neither a MAC (aa:bb:cc:dd:ee:ff) nor an IP address", JSON.stringify(v))), false;
    const m = isMAC ? { mac: v.toLowerCase().replace(/-/g, ":"), ip: "" } : { mac: "", ip: v };
    if (has(m.mac, m.ip)) return fieldError(manIn, t("Already added")), false;
    members.push(m); manIn.value = ""; edited(); return true;
  };
  let busy = false;
  async function save(btn) {
    if (busy || !addManual()) return false; // an address typed and not yet added belongs to the group too
    // A second "Kids" could not be told apart in the device picker of a list (the daemon refuses it too).
    const nm = name.value.trim().toLowerCase();
    const twin = nm && nm !== (g.name || "").trim().toLowerCase() && (state.profile.device_groups || []).find(x => x.id !== g.id && (x.name || "").trim().toLowerCase() === nm);
    if (!checkFields([[name, members.length && !nm ? t("Name required") : twin ? t("Another device group is already named {0}.", twin.name.trim()) : ""], [manIn, members.length ? "" : t("Add at least one device")]])) return false;
    busy = true; // in-flight guard: no duplicate POST from a double-click (mirrors the group editors)
    if (btn) btn.disabled = true;
    const dbody = { id: g.id || rlUniqueId(rlSlug(name.value)), name: name.value.trim(), members: members.map(m => { const o = {}; if (m.mac) o.mac = m.mac; if (m.ip) o.ip = m.ip; return o; }) };
    try {
      await api.post("/api/device-groups", dbody); await reread(); close();
      // Inside the form of a list there is more to do before anything can be applied.
      if (onSaved) onSaved(dbody.id); else toastSavedPendingApply(editing ? dbody.name : t("Added {0}", dbody.name)); // waits for Apply like a list
      return true;
    } catch (e) {
      busy = false; if (btn) btn.disabled = false;
      const dup = /^A device group named "(.*)" already exists/.exec(e.message);
      if (dup) checkFields([[name, t("Another device group is already named {0}.", dup[1])]]); else toast(e.message, "err");
      return false;
    }
  }
  const body = el("div", {},
    el("div", { class: "field" }, el("label", {}, t("Name")), name),
    el("div", { class: "field" }, el("label", {}, t("Devices in this group")), memWrap),
    el("div", { class: "field" }, el("label", {}, t("Pick from devices on the network")), pickWrap),
    el("div", { class: "field" }, el("label", {}, t("Add by MAC or IP")), el("div", { style: "display:flex;gap:8px" }, manIn, el("button", { class: "btn", type: "button", onclick: addManual }, t("Add"))),
      el("div", { class: "hint", style: "margin-top:6px" }, t("MAC matches most reliably — but turn off the device's Private/Random Wi-Fi address for this network, or its MAC will change and drop out of the group."))));
  const cancelBtn = el("button", { class: "btn btn-ghost", type: "button", onclick: () => close() }, t("Cancel"));
  const saveBtn = el("button", { class: "btn btn-primary", type: "button", onclick: (e) => save(e.currentTarget) }, editing ? t("Save") : t("Create"));
  let back = null;
  const close = () => { if (inline) inline.close(); else if (back) back.remove(); };
  if (inline) {
    inline.host.replaceChildren(
      el("div", { class: "card-title", style: "margin-bottom:var(--sp-2)" }, editing ? t("Edit device group") : t("New device group")),
      body, el("div", { class: "acts", style: "margin-top:var(--sp-3)" }, cancelBtn, saveBtn));
    name.focus();
    return save;
  }
  back = modal({ title: editing ? t("Edit device group") : t("New device group"), body, footer: [cancelBtn, saveBtn] });
  return save;
}

// moveRoutingList persists a new order through the endpoint that validates it. The visible order
// is the ENABLED-list order the page renders, so the ids sent back are rebuilt from the full stored
// list — sending only what is on screen would look like a request to drop the rest.
async function moveRoutingList(from, to) {
  const all = (state.profile.routing_lists || []).map(x => x.id);
  const shown = renderedRoutingOrder();
  if (shown.length !== all.length) {
    // Defensive: the page currently renders every list. If that ever changes, refuse rather than
    // submit an order that the store would read as "these are all the lists there are".
    toast(t("Cannot reorder while the list is filtered — clear the filter and try again."), "err");
    return;
  }
  const next = moveInArray(shown, from, to);
  try {
    await api.post("/api/routing/reorder", { ids: next });
    await reread();
    route();
  } catch (e) { toast(e.message, "err"); }
}

// renderedRoutingOrder is the order the user is actually looking at.
// A row the search or a chip hides is left out, so moving while filtered is refused as the filter's
// count line says.
function renderedRoutingOrder() {
  return [...document.querySelectorAll("[data-rlstatus]")]
    .filter(n => { const row = n.closest("[data-rlframe]"); return !row || row.style.display !== "none"; })
    .map(n => n.getAttribute("data-rlstatus"));
}

// fill starts a new list with something in it: a site Diagnostics sent here, and the exit that opened it.
function openRoutingList(rl, fill) {
  const editing = !!rl;
  // The capability answer was asked for when the page rendered; until it lands the Go floor stands in.
  rl = rl || Object.assign({ id: "", name: "", source: "", manual: [], outbound: rlDefaultExit(), download_via: "", enabled: true, refresh_hours: 0 }, fill);
  const name = el("input", { type: "text", value: rl.name || "", placeholder: t("e.g. Work") });
  const mode = el("select", {},
    el("option", { value: "url" }, "From URL (sing-box rule-set .srs / .json)"),
    el("option", { value: "manual" }, "Manual domains / IPs"));
  const source = el("input", { type: "text", value: rl.source || "", placeholder: "https://…/list.srs" });
  const manual = el("textarea", { rows: "6", class: "rl-ta", placeholder: t("one per line:\n{0}", "example.com\nopenai.com\n104.18.0.0/16") }, asList(rl.manual).join("\n"));
  const routeSel = addKeeneticPolicies(rlMarkExits(routingOutboundSelect(rl.outbound, true)));
  if (!editing && !(fill && fill.outbound)) rlRememberExit(routeSel); // a new list starts on the exit picked last (O5)
  const dlSel = routingOutboundSelect(rl.download_via || "direct", false);
  // C5-30: when the chosen exit cannot carry the download (no link and nothing sing-box can lend), the
  // feed goes over the provider; said at the field in one line, with the tunnels that can carry it.
  const dlWarn = rlDownloadWarn(dlSel);
  const srcField = el("div", { class: "field" }, el("label", {}, "Rule-set URL"), source);
  const manField = el("div", { class: "field" }, el("label", {}, "Domains / IP-CIDRs (one per line)"), manual);
  // Optional auto-refresh CIDR feed (kernel modes hybrid/fast) — independent of the
  // url/manual mode above; its result is cached and unioned with any Manual entries.
  const cidrSrc = el("input", { type: "text", value: rl.cidr_source || "", placeholder: "asn:64512,64513  or  https://…/cidrs.txt" });
  const cidrHours = el("select", {},
    el("option", { value: "6" }, "Every 6 hours"),
    el("option", { value: "12" }, "Every 12 hours"),
    el("option", { value: "0" }, "Daily (default)"),
    el("option", { value: "48" }, "Every 2 days"),
    el("option", { value: "72" }, "Every 3 days"),
    el("option", { value: "168" }, "Weekly"));
  cidrHours.value = String(rl.refresh_hours || 0);
  if (cidrHours.value !== String(rl.refresh_hours || 0)) {
    // An API-set value outside the preset options (e.g. 24, 96) — inject it so the select doesn't
    // render blank and a Save doesn't silently reset the stored interval to 0.
    cidrHours.appendChild(el("option", { value: String(rl.refresh_hours) }, t("Every {0} hours", rl.refresh_hours)));
    cidrHours.value = String(rl.refresh_hours);
  }
  // The cached-count note is its OWN text node (not concatenated into the hint) so i18nApply can
  // match the static hint sentence as a dictionary key regardless of cache state.
  const cachedCIDRs = rlCached(rl, "cidr");
  const cachedNote = cachedCIDRs ? el("span", {}, " " + t("Cached: {0} CIDRs.", cachedCIDRs)) : null;
  // This .field packs two controls, so associateLabels can't wire the two <label>s 1:1 — give each an explicit name.
  cidrSrc.setAttribute("aria-label", t("Auto-refresh CIDR source (optional, kernel modes)"));
  cidrHours.setAttribute("aria-label", t("Download updates"));
  // "Apply updates automatically" (wave 9, C4B-U3): a downloaded update goes into service by itself,
  // guarded and checked (server/feedauto.go), or waits in Review & Apply. Unset follows the default:
  // on for a list from the ready-made catalogue, off for a feed typed in (GET /api/routing/feeds says
  // which this list is).
  const feedInfo = (typeof routingFeedInfo === "function" && rl.id) ? routingFeedInfo(rl.id) : null;
  const autoDefault = feedInfo ? !!feedInfo.auto_apply_default : false;
  const autoCb = el("input", { type: "checkbox" });
  autoCb.checked = typeof rl.auto_apply === "boolean" ? rl.auto_apply : autoDefault;
  const autoField = el("div", { class: "field rl-autoapply" },
    el("label", { class: "check" }, autoCb, el("span", {}, t("Apply updates automatically"))),
    el("div", { class: "hint" }, t("A downloaded update goes into service by itself and is checked for a minute. Nothing restarts, whatever its size. An empty or unusual update, or one during a Safe Test, waits for your review. Off: every update waits in «Review and apply».")));
  const syncAutoField = () => { autoField.hidden = !(cidrSrc.value.trim() || rl.domain_source); };
  cidrSrc.addEventListener("input", syncAutoField);
  syncAutoField();
  const cidrField = el("div", { class: "field" },
    el("label", {}, "Auto-refresh CIDR source (optional, kernel modes)"),
    cidrSrc,
    el("label", { style: "margin-top:8px" }, t("Download updates")),
    cidrHours,
    el("div", { class: "hint" }, t("Keep this list's IP-CIDRs current from a feed: asn:N,N (RIPEstat announced prefixes) or an https text list. Cached + unioned with Manual entries; active in hybrid/fast. Downloads on the interval above (min 6h; flash is rewritten only when the list actually changes). A downloaded update goes into service by itself when «Apply updates automatically» is ticked, otherwise with «Review and apply»."), cachedNote),
    autoField);
  // A list can have both a URL and manual entries (the model takes both, and lists from the API or a
  // backup do). Such a list opens in URL mode, and its manual entries were hidden and saved as []
  // on any edit (QA-154). They stay shown and saved beside the URL.
  const both = !!(rl.source && asList(rl.manual).length);
  function applyMode() {
    srcField.style.display = mode.value === "url" ? "" : "none";
    manField.style.display = mode.value === "manual" || both ? "" : "none";
  }
  // A new list opens on hand-typed entries: "send this site through the VPN" is the common reason to
  // make one, and it used to open on a rule-set URL field most people have nothing to put in.
  mode.value = rl.source ? "url" : "manual";
  mode.onchange = applyMode; applyMode();

  // Device scope — which devices this list applies to (everyone, or only chosen device groups).
  const scopeSel = el("select", {}, el("option", { value: "all" }, t("All devices")), el("option", { value: "only" }, t("Only selected groups")), el("option", { value: "except" }, t("All except selected groups")));
  scopeSel.value = (rl.scope_mode === "only" || rl.scope_mode === "except") ? rl.scope_mode : "all";
  const scopeGroupsWrap = el("div", { style: "margin-top:8px" });
  // scoped: the ticked groups, kept while the select goes from "only" to "except". groupSave: the save of
  // a new group being filled in here, which the save of the list does first.
  const scoped = new Set(rl.scope_groups || []);
  let groupSave = null;
  const renderScopeGroups = () => {
    scopeGroupsWrap.style.display = scopeSel.value === "all" ? "none" : "";
    if (groupSave) return;
    scopeGroupsWrap.innerHTML = "";
    if (scopeSel.value === "all") return;
    const groups = deviceGroups();
    if (!groups.length) scopeGroupsWrap.appendChild(el("div", { class: "hint" }, t("No device groups yet.")));
    groups.forEach(g => {
      const cb = el("input", { type: "checkbox", value: g.id, onchange: () => scoped[cb.checked ? "add" : "delete"](g.id) });
      if (scoped.has(g.id)) cb.checked = true;
      scopeGroupsWrap.appendChild(el("label", { class: "check" }, cb, el("span", {}, g.name || g.id)));
    });
    scopeGroupsWrap.appendChild(el("button", { class: "btn btn-sm", type: "button", style: "margin-top:6px", onclick: () => {
      fieldError(scopeSel, "");
      groupSave = openDeviceGroup(null, id => { scoped.add(id); renderScopeGroups(); }, { host: scopeGroupsWrap, close: () => { groupSave = null; renderScopeGroups(); } });
    } }, t("+ New group")));
  };
  scopeSel.onchange = renderScopeGroups; renderScopeGroups();
  const scopeField = el("div", { class: "field" }, el("label", {}, t("Applies to")), scopeSel, scopeGroupsWrap,
    el("div", { class: "hint" }, t("Limit this list to certain devices — e.g. route or block it only for the kids' devices. All devices = everyone (default).")));
  // TLS fragmentation (sing-box route options): only a list routed direct uses it, so the field shows
  // only then, and leaving direct clears it rather than keeping a hidden setting.
  const fragSel = el("select", {}, el("option", { value: "" }, t("Off")),
    el("option", { value: "record" }, t("TLS records")), el("option", { value: "handshake" }, t("TCP segments")));
  fragSel.value = rl.tls_fragment || "";
  const fragField = el("div", { class: "field" }, el("label", {}, t("Split the TLS handshake")), fragSel,
    el("div", { class: "hint" }, t("Against DPI that reads the site name in the TLS handshake. Try TLS records first; works only in tun or hybrid mode.")));
  const syncFrag = () => { fragField.style.display = routeSel.value === "direct" ? "" : "none"; };
  routeSel.addEventListener("change", syncFrag); syncFrag();
  const fast = fastestEditor(rl, routeSel);
  // FakeIP (KeeneticOS, fast mode): the list's names get addresses of their own, so sites that share a
  // CDN address with them are not routed along. PBR status supplies the same mode and plane the page
  // status pill reads; "native" is its KeeneticOS plane. An unchecked, unsupported option stays hidden.
  // A saved true remains visible but disabled, with the reason, and Save must not silently erase it.
  const fakeCb = el("input", { type: "checkbox" });
  fakeCb.checked = !!rl.fake_ip;
  const fakeHint = el("div", { class: "hint" }, t("Each name gets an address of its own, so other sites on the same CDN address are not sent through the tunnel. KeeneticOS, fast mode. Traceroute shows the substitute address; a device with its own DNS over HTTPS bypasses it."));
  const fakeScopeHint = el("div", { class: "hint" }, t("FakeIP is available only when this list applies to all devices."));
  const fakeNoEffect = el("div", { class: "hint" }, t("Saved, but has no effect here: FakeIP requires KeeneticOS, fast mode, all devices and a non-direct, non-block exit."));
  const fakeField = el("div", { class: "field" },
    el("label", { class: "check" }, fakeCb, el("span", {}, t("Route these names exactly (FakeIP)"))),
    fakeHint, fakeScopeHint, fakeNoEffect);
  let fakeStatus;
  const fakeSupported = () => !!(fakeStatus && fakeStatus.plane === "native" && fakeStatus.mode === "fast");
  // The compiler gives FakeIP only to a list whose exit is a kernel interface (pbr.go: never an NDM access
  // policy, never a proxy the core carries): offering it elsewhere saved a setting that did nothing.
  const kernelExit = (id, depth = 0) => {
    if (!id || depth > 8 || String(id).startsWith("ndm-policy:")) return false;
    const ep = findEndpoint(id);
    if (ep) return ep.engine === "external" || ep.protocol === "amneziawg" || ep.protocol === "wireguard";
    const g = findGroup(id);
    return !!g && (g.members || []).length > 0 && (g.members || []).every(m => kernelExit(m, depth + 1));
  };
  const fakeCanWork = () => fakeSupported() && routeSel.value !== "direct" && routeSel.value !== "block" &&
    kernelExit(routeSel.value) && scopeSel.value === "all";
  const syncFake = () => {
    const supported = fakeSupported(), routed = routeSel.value !== "direct" && routeSel.value !== "block";
    const scoped = scopeSel.value !== "all", workable = fakeCanWork();
    fakeField.style.display = fakeStatus === undefined ? "none" : workable || (supported && routed && scoped) || rl.fake_ip ? "" : "none";
    // A stored value that does nothing here can still be cleared, never newly set.
    fakeCb.disabled = !workable && !rl.fake_ip;
    fakeHint.style.display = workable ? "" : "none";
    fakeScopeHint.style.display = supported && routed && scoped && !rl.fake_ip ? "" : "none";
    fakeNoEffect.style.display = !workable && rl.fake_ip ? "" : "none";
  };
  routeSel.addEventListener("change", syncFake);
  scopeSel.addEventListener("change", syncFake);
  syncFake();
  // The list's names looked up through its own exit (model.RoutingList.OwnDNS). Why an exit cannot have it
  // comes from the daemon in one sentence per exit, "" for one it does not name.
  const ownCb = el("input", { type: "checkbox" });
  ownCb.checked = !!rl.own_dns;
  const ownWhy = el("div", { class: "hint" });
  const ownField = el("div", { class: "field" },
    el("label", { class: "check" }, ownCb, el("span", {}, t("Look up this list's names through its own exit"))),
    el("div", { class: "hint" }, t("Sites then answer with addresses near that exit. The question goes to your default DNS resolver, through the same tunnel as the list.")),
    ownWhy);
  let ownExits = {};
  const ownRouted = () => routeSel.value !== "direct" && routeSel.value !== "block";
  const syncOwn = () => {
    ownField.style.display = ownRouted() ? "" : "none";
    const said = ownExits[routeSel.value in ownExits ? routeSel.value : ""] || "";
    const why = scopeSel.value !== "all" ? t("This works only for a list that applies to all devices.") : said && (errHuman(said) || { text: said }).text;
    ownWhy.textContent = why; ownWhy.style.display = why ? "" : "none";
    ownCb.disabled = !!why && !ownCb.checked; // a saved tick can still be cleared
  };
  [routeSel, scopeSel, ownCb].forEach(x => x.addEventListener("change", syncOwn));
  syncOwn();
  if (typeof api.get === "function") {
    api.get("/api/dns").then(async d => { await errWords(); ownExits = (d && d.list_exits) || {}; syncOwn(); }).catch(() => {});
    api.get("/api/pbr/status").then(st => { fakeStatus = st || null; syncFake(); })
      .catch(() => { fakeStatus = null; syncFake(); });
  } else { fakeStatus = null; syncFake(); }

  async function save(btn) {
    const lines = manual.value.split("\n").map(s => s.trim()).filter(Boolean);
    // Pure form checks first, each written under its own field: a list with no name, or one that
    // matches nothing (no URL, no entries, no feed) used to save silently or toast far from the field.
    // A second list under a taken name was created as is: the dashboard, the bot and "Set route"
    // then named two lists the same and nothing told them apart. A list keeping its own name is not
    // refused (the daemon's duplicateListName agrees), so lists that already share one stay editable.
    const nm = name.value.trim().toLowerCase();
    const twin = nm && nm !== (rl.name || "").trim().toLowerCase() && (state.profile.routing_lists || []).find(x => x.id !== rl.id && (x.name || "").trim().toLowerCase() === nm);
    const nameBad = !nm ? t("Give the list a name.") : twin ? t("Another list is already named {0}.", twin.name.trim()) : "";
    const noFeed = !cidrSrc.value.trim() && !rl.domain_source;
    const ready = mode.value === "manual" && lines.find(x => /^https?:\/\/\S+\.(srs|json)(\?\S*)?$/i.test(x));
    const entriesBad = ready ? t("{0} is the address of a ready list, not of a site. Choose «From URL» under Source to use it.", ready)
      : mode.value === "manual" && !lines.length && noFeed ? t("Add at least one domain or IP address, one per line.") : "";
    const sourceBad = mode.value === "url" && !source.value.trim() ? t("Enter the URL of the list.") : "";
    if (nameBad || entriesBad || sourceBad) return checkFields([[name, nameBad], [source, sourceBad], [manual, entriesBad]]);
    const body = { id: rl.id || rlUniqueId(rlSlug(name.value)), name: name.value.trim(), outbound: routeSel.value,
      download_via: dlSel.value === "direct" ? "" : dlSel.value, enabled: rl.enabled };
    if (mode.value === "url") { body.source = source.value.trim(); body.manual = both ? lines : []; }
    else { body.manual = lines; body.source = ""; }
    // Independent kernel-CIDR auto-refresh feed (the store preserves the system cache on a
    // same-source edit and drops it when this changes). Omit cidr_cache — server-managed.
    body.cidr_source = cidrSrc.value.trim();
    // Carry the per-list auto-update cadence through UNCONDITIONALLY (0 = daily default). It drives
    // BOTH the CIDR auto-refresh cadence and a URL list's sing-box rule_set update_interval, so
    // zeroing it when cidr_source is empty would destroy a Source-only list's custom interval on
    // any edit — and omitting it entirely lets the whole-struct Upsert zero it (the original bug).
    body.refresh_hours = parseInt(cidrHours.value, 10) || 0;
    // Written only when it says something the default does not, or was already set: a catalogue list
    // nobody touched keeps following the default (model.RoutingList.AutoApply).
    if ((body.cidr_source || rl.domain_source) && (typeof rl.auto_apply === "boolean" || autoCb.checked !== autoDefault)) body.auto_apply = autoCb.checked;
    // Preserve the domain feed on edit for the same reason, with a sharper consequence. The form
    // has no input for domain_source, and the store reads a MISSING one as a CHANGED one: it then
    // drops domain_cache and domain_refreshed along with it. So renaming a list, or changing its
    // outbound, used to delete both the feed URL and every domain it had fetched — the list stayed
    // in the panel and quietly stopped matching anything, with nothing left to refill it.
    if (rl.domain_source) body.domain_source = rl.domain_source;
    // Preserve the explicit rule-set format on edit — the form has no input for it, so
    // dropping it makes a list whose URL extension doesn't reveal the format (a .json
    // source, or a query-string URL) silently re-infer wrong and fail to load. Catalog
    // presets all set format:"binary". (Empty = generator infers from the URL.)
    // On a new URL the format stays only while rlKeepsFormat says so: kept, a preset moved to a .json
    // list was read as binary, and a rule set that fails to load stops the whole core (QA-150).
    if (rl.format && body.source && (body.source === (rl.source || "").trim() || rlKeepsFormat(rl.format, body.source))) body.format = rl.format;
    body.tls_fragment = routeSel.value === "direct" ? fragSel.value : "";
    // In an ineligible form the checkbox can only clear a stored value.
    body.fake_ip = fakeCanWork() ? fakeCb.checked : !!rl.fake_ip && fakeCb.checked;
    body.own_dns = ownRouted() && ownCb.checked;
    // Device scope: "" (all clients) or "only" + the checked device-group ids.
    body.scope_mode = (scopeSel.value === "only" || scopeSel.value === "except") ? scopeSel.value : "";
    if (body.scope_mode) {
      if (groupSave && !(await groupSave())) return;
      body.scope_groups = $$("input[type=checkbox]:checked", scopeGroupsWrap).map(c => c.value);
      if (!body.scope_groups.length) {
        adv.open = true;
        const box = $$("input[type=checkbox]", scopeGroupsWrap)[0];
        // QA-244: with no device group yet there is no box, and the refusal was a toast away from the
        // form; it is said at the scope select, beside "No device groups yet" and "+ New group".
        return checkFields([[box || scopeSel, t("Pick at least one device group, or choose All devices")]]);
      }
    } else { body.scope_groups = []; }
    const fastErr = fast.collect(body);
    if (fastErr) return checkFields([fastErr]);
    if (btn) { if (btn.disabled) return; btn.disabled = true; } // in-flight guard — no duplicate POST from a double-click (mirrors the group editors)
    // An edit is refused, nothing saved, if the list was saved by anything else since it was loaded (QA-152).
    try {
      const r = await api.post("/api/routing", body, ifMatch(rl)); back.remove(); await reread(); route();
      // Saved, not applied, said the way every other Routing save says it (B-R1): "Saved Streaming
      // unblock" read as done while the row said "awaiting apply".
      // A link pasted from the browser is kept as its site (model.TypedEntries): say which, as the form is closed.
      const sites = ((r && r.manual) || []).filter(x => !lines.includes(x));
      toastSavedPendingApply((editing ? body.name : t("Added {0}", body.name)) + (sites.length ? ": " + sites.slice(0, 5).join(", ") + (sites.length > 5 ? " …" : "") : ""));
      if (r && r.unmatchable_entries && r.unmatchable_entries.length) unmatchableToast(r.unmatchable_entries);
    }
    catch (e) {
      if (btn) btn.disabled = false;
      // A source address that cannot be fetched (server: "The [CIDR |domain ]source "x" must be ..."), in
      // the operator's language: under the URL field for the list's own source, else a toast.
      const bad = /^The (CIDR |domain )?source (".*?") must be /.exec(e.message || "");
      if (bad) {
        // The CIDR source also takes asn:N,N, which the URL sentence did not mention; it is said under
        // its own field (it was a toast that sent an asn: typo looking for an https address).
        if (bad[1] === "CIDR ") { fieldError(cidrSrc, t("{0} cannot be used: enter asn: and AS numbers separated by commas (asn:64512,64513), or a full https:// or http:// address without spaces.", bad[2])); openFoldsAround(cidrSrc); cidrSrc.focus(); return; }
        const say = t("The address {0} cannot be downloaded: enter a full https:// or http:// address without spaces, such as https://example.com/list.srs.", bad[2]);
        if (!bad[1] && mode.value === "url") { fieldError(source, say); source.focus(); } else toast(say, "err");
        return;
      }
      // A refusal that names a field is written under that field; anything else stays a toast.
      const dup = /^A list named "(.*)" already exists/.exec(e.message);
      if (dup) return checkFields([[name, t("Another list is already named {0}.", dup[1])]]);
      if (!fieldFromServer(e.message, [[/names up through|looked up through|asked through/, ownCb], [/^Entr(y|ies) /, mode.value === "manual" || both ? manual : null], [/\bname\b/i, name], [/\bsource\b|\burl\b/i, mode.value === "url" ? source : null],
        [/\bmanual\b|\bentr(y|ies)\b|\bdomain\b/i, mode.value === "manual" ? manual : null]])) toast(e.message, "err");
    }
  }
  // Name, entries and where they go are the whole of the common case. The rest (a CIDR feed, a device
  // scope, the download path) is folded away, and opens by itself for a list that already uses any of
  // it, so nothing that is set is ever hidden.
  const adv = el("details", { class: "form-adv" }, el("summary", {}, t("Advanced")),
    scopeField,
    cidrField,
    fakeField,
    el("div", { class: "field" }, el("label", {}, "Download the list via"), dlSel, dlWarn,
      el("div", { class: "hint full" }, t("Feeds and rule sets leave through this connection. If it is down the list keeps what it has and tries again, and never falls to your provider, unless this is an exit group ending in direct. Through a proxy connection they need sing-box installed."))),
    el("div", { class: "hint" }, "With «Direct», a source that does not open is asked for once more through the list's own connection. Choose a tunnel to always download through it."));
  adv.open = !!(rl.cidr_source || rl.download_via || rl.fake_ip || rl.scope_mode === "only" || rl.scope_mode === "except");
  const body = el("div", {},
    el("div", { class: "field" }, el("label", {}, "Name"), name),
    el("div", { class: "field" }, el("label", {}, "Source"), mode),
    srcField, manField,
    el("div", { class: "field" }, el("label", {}, "Route matching traffic via"), routeSel, rlDirectNote(routeSel)),
    fast.node,
    ownField,
    fragField,
    adv);
  const back = modal({ title: editing ? "Edit routing list" : "New routing list", body,
    footer: [el("button", { class: "btn btn-ghost", onclick: () => back.remove() }, "Cancel"),
    el("button", { class: "btn btn-primary", onclick: (e) => save(e.currentTarget) }, editing ? "Save" : "Create")] });
}

// The router's own KeeneticOS access policies as list exits (competitor gap 6): NDM then routes the
// list by the policy's ladder, fail-back and drop. Asked once per load, shared by every select on the
// page; a router that is not KeeneticOS answers an empty list and the selects stay as they are.
function addKeeneticPolicies(sel) {
  state.ndmPoliciesP = state.ndmPoliciesP || api.get("/api/keenetic/policies")
    .then(ps => (state.ndmPolicies = ps || []))
    .catch(e => { if (e.status !== 422) toast(e.message, "err"); return (state.ndmPolicies = []); });
  state.ndmPoliciesP.then(ps => ps.forEach(pol => {
    const v = "ndm-policy:" + pol.name, label = "⌂ " + (pol.description || pol.name) + " · " + t("Keenetic access policy");
    const have = [...sel.options].find(o => o.value === v); // routingOutboundSelect's "⚠ unavailable" until now
    if (have) have.textContent = label; else sel.appendChild(el("option", { value: v }, label));
  }));
  return sel;
}

// RL_POPULAR is the order the catalogue opens with: the services people come to unblock, each with
// its kernel (IP-list) twin beside it, ahead of the technical network lists. The review found
// YouTube and Telegram under fourteen hosting-network lists.
const RL_POPULAR = ["svc-youtube", "svc-telegram", "cidr-telegram", "svc-meta", "cidr-meta", "svc-discord",
  "cidr-discord", "svc-discord-voice", "svc-twitter", "cidr-twitter", "svc-tiktok", "svc-ai", "svc-telegram-calls",
  "svc-google-meet", "cidr-google-meet", "svc-roblox", "cidr-roblox", "svc-netflix", "svc-spotify", "ru-bundle", "cidr-antifilter"];

// rlProxyOnlyNote: on a new OpenWrt install the mode only offers a proxy, so every list is saved and applied
// and no device is routed; this page said nothing. Live: /api/state may answer after the page is drawn.
function rlProxyOnlyNote() {
  const box = el("div", { class: "warn-block", role: "status", "data-live": "1" },
    el("div", { class: "warn-block-t" }, t("Your lists do not work yet: WayHop only offers a proxy now, and your devices go out directly.")),
    el("a", { class: "btn btn-sm", href: "#settings?q=" + encodeURIComponent(t("Routing mode")) }, t("Choose how lists work")));
  let asked = false;
  box._live = () => {
    const r = (state.applyState || {}).routing, sb = (state.health || {}).singbox || {};
    box.hidden = !(r && r.enabled && r.proxy_only) || modeSettles(); // the first Apply sees to it
    // One press, where the router can take the mode: hybrid is refused without the core.
    if (box.hidden || asked || !r.suggest_mode || r.suggest_core && sb.available === false) return;
    asked = true;
    loadChunk("page-errors").then(() => box.insertBefore(window.cureButton(() => (state.profile.routing_lists || []).length && openReviewChanges(), { action: "set_routing_mode", id: r.suggest_mode, label: t("Switch on") }), box.lastChild), () => { asked = false; });
  };
  box._live();
  return box;
}

// rlEmptyState is the page before its first list: the ready-made lists first, where YouTube with all its
// addresses is one click away. Its one button opened the blank form, and youtube.com was typed by hand.
function rlEmptyState() {
  const box = emptyState(t("No routing lists yet"), t("Pick a ready-made list or type your own sites, and choose the connection they go through. Everything else goes as before."), null,
    { label: t("Ready-made lists (YouTube, Telegram…)"), onclick: () => openRoutingCatalog() });
  box.appendChild(el("button", { class: "btn", type: "button", onclick: () => openRoutingList(null) }, t("My own sites")));
  return box;
}

async function openRoutingCatalog() {
  let presets;
  try { [presets] = await Promise.all([api.get("/api/routing/catalog"), rlLoadNeeds()]); }
  catch (e) { return toast(e.message, "err"); }
  const have = new Set((state.profile.routing_lists || []).map(rl => rl.id));
  const kindWord = p => p.kind === "domain" ? t("sites") : p.kind === "ip" ? t("addresses") : t("sites and addresses");
  // The engine's presence decides which half of the catalog is usable at all.
  const coreAvailable = rlCoreAvailable();
  const popRank = (p) => { const i = RL_POPULAR.indexOf(p.id); return i < 0 ? RL_POPULAR.length : i; };
  // A rule-set preset matches domains, which only the proxy core can do. Adding one without an engine
  // produces a saved list that blocks every Apply. They are not listed one greyed row each (35 of 49
  // on the review's router): they fold into one row that says what they need and installs it.
  const usable = presets.filter(p => !(p.requires_core && !coreAvailable));
  const blocked = presets.filter(p => p.requires_core && !coreAvailable).sort((a, b) => popRank(a) - popRank(b));

  // Where the lists added here go: asked once, here, before adding, instead of after (the list used
  // to land on the first enabled connection and had to be re-routed in its own dialog). A preset
  // that suggests direct or block keeps its suggestion.
  const routeSel = rlRememberExit(addKeeneticPolicies(rlMarkExits(routingOutboundSelect(rlDefaultExit(), true))));
  routeSel.setAttribute("aria-label", t("Send added lists through"));
  const search = el("input", { type: "search", placeholder: t("Search lists"), "aria-label": t("Search lists") });
  const list = el("div", { class: "rl-cat" });
  const none = el("div", { class: "hint filter-none", role: "status", hidden: "" }, t("Nothing found"));
  const head = el("div", { class: "rl-cat-head" },
    el("div", { class: "field" }, el("label", {}, t("Send added lists through")), routeSel, rlDirectNote(routeSel)),
    el("div", { class: "field" }, search));

  // Several lists in one visit (C3B-R2, RULES O1/C1): a box per list and one sticky "Add selected (N)"
  // that keeps the dialog open; the per-list "+ Add" is secondary, and an added list says "Added" in
  // place of its button. The page behind is re-rendered once, when the dialog closes.
  const picked = new Set();
  const addedNow = new Set();
  const addSel = el("button", { class: "btn btn-primary", type: "button", disabled: "" });
  const syncPicked = () => {
    const n = picked.size;
    addSel.disabled = n === 0;
    addSel.textContent = n ? t("Add selected ({0})", n) : t("Add selected");
  };
  // An add goes on after the dialog is closed (its feed may take a minute): the page behind then has to be
  // drawn once more, or it goes on saying "No routing lists yet".
  let adding = 0;
  const redraw = () => { if (/^#routing/.test(location.hash) && !document.querySelector(".modal-backdrop")) route(); };
  const addOne = async (p, btn) => {
    adding++;
    try { return await addPreset(p, null, routeSel.value, btn, { keepOpen: true }); }
    finally { adding--; if (!document.contains(back)) redraw(); }
  };
  const markAdded = (p, acts) => {
    have.add(p.id); addedNow.add(p.id); picked.delete(p.id);
    // Each add is saved as it happens: nothing in the dialog is unsaved after it (U-B3).
    back.markClean(); // markAdded runs from a click, after `back` below exists
    if (acts) { acts.textContent = ""; acts.appendChild(el("span", { class: "pill ok", style: "margin:0" }, el("span", { class: "dot" }), t("Added"))); }
    const box = list.querySelector('[data-rlcat="' + CSS.escape(p.id) + '"]');
    if (box) { box.checked = false; box.disabled = true; }
    syncPicked();
  };
  const actsOf = new Map();
  const row = (p) => {
    const added = have.has(p.id);
    const acts = el("div", { class: "acts" },
      added ? el("span", { class: "pill ok", style: "margin:0" }, el("span", { class: "dot" }), t("Added"))
        : el("button", {
          class: "btn btn-sm", type: "button", "aria-label": t("Add") + " " + p.name,
          onclick: async (ev) => { if (await addOne(p, ev.currentTarget)) markAdded(p, acts); },
        }, t("+ Add")));
    actsOf.set(p.id, acts);
    const box = el("input", { type: "checkbox", "data-rlcat": p.id, disabled: added ? "" : null, "aria-label": t("Select {0}", p.name),
      onchange: (ev) => { if (ev.target.checked) picked.add(p.id); else picked.delete(p.id); syncPicked(); } });
    return el("div", { class: "conn rl-cat-row", "data-q": (p.name + " " + (p.description || "") + " " + p.id).toLowerCase() },
      el("label", { class: "rl-pick rl-cat-pick" }, box),
      el("div", { class: "body" },
        el("div", { class: "name" }, p.name),
        el("div", { class: "sub" }, el("span", { class: "addr", title: p.cidr_source || p.source }, p.description))),
      el("div", { class: "preset-tags" }, el("span", { class: "badge proto" }, kindWord(p))),
      acts);
  };
  addSel.onclick = async () => {
    if (addSel.disabled) return;
    addSel.disabled = true;
    const byId = new Map(usable.map(p => [p.id, p]));
    for (const id of [...picked]) {
      const p = byId.get(id);
      if (p && await addOne(p, null)) markAdded(p, actsOf.get(id));
    }
    syncPicked();
  };
  syncPicked();
  const section = (title, items) => items.length
    ? el("div", { class: "rl-cat-sec" }, el("div", { class: "card-title", style: "margin:10px 0 6px" }, title), ...items.map(row)) : null;

  const popular = usable.filter(p => RL_POPULAR.includes(p.id)).sort((a, b) => popRank(a) - popRank(b));
  const rest = usable.filter(p => !RL_POPULAR.includes(p.id));
  const groups = {};
  rest.forEach(p => { (groups[p.category] = groups[p.category] || []).push(p); });
  const popSec = section(t("Popular"), popular);
  if (popSec) list.appendChild(popSec);
  Object.keys(groups).forEach(cat => list.appendChild(section(cat, groups[cat])));
  let fold = null;
  if (blocked.length) {
    const names = blocked.slice(0, 4).map(p => p.name).join(", ");
    fold = el("details", { class: "rl-cat-blocked" },
      el("summary", {},
        el("span", {}, tn("{0} more list needs sing-box|{0} more lists need sing-box", blocked.length)),
        el("span", { class: "hint" }, " · " + names + (blocked.length > 4 ? ", …" : ""))),
      el("div", { class: "hint full" }, t("These match domains with sing-box rule-sets, which only the sing-box engine can read. Install it in Components, or pick an IP-list version above.")),
      el("div", { class: "acts", style: "margin:var(--sp-2) 0" },
        el("a", { class: "btn btn-sm btn-primary", href: "#updater", onclick: () => back.remove() }, t("Install sing-box"))),
      ...blocked.map(p => el("div", { class: "conn", "data-q": (p.name + " " + (p.description || "") + " " + p.id).toLowerCase() },
        el("div", { class: "body" }, el("div", { class: "name" }, p.name),
          el("div", { class: "sub" }, el("span", { class: "addr", title: p.source }, p.description))),
        el("div", { class: "preset-tags" }, el("span", { class: "badge proto" }, kindWord(p)), el("span", { class: "badge" }, t("needs sing-box"))))));
    list.appendChild(fold);
  }
  list.appendChild(none);
  search.addEventListener("input", () => {
    const q = search.value.trim().toLowerCase();
    let shown = 0;
    list.querySelectorAll(".conn").forEach(r => { const hit = !q || r.dataset.q.includes(q); r.hidden = !hit; if (hit) shown++; });
    list.querySelectorAll(".rl-cat-sec").forEach(sec => { sec.hidden = ![...sec.querySelectorAll(".conn")].some(r => !r.hidden); });
    if (fold) {
      const any = [...fold.querySelectorAll(".conn")].some(r => !r.hidden);
      fold.hidden = !any;
      if (q && any) fold.open = true;
    }
    none.hidden = !q || shown > 0;
  });
  const via = el("span", { class: "hint rl-cat-via" });
  const syncVia = () => { via.textContent = t("through {0}", t((routeSel.options[routeSel.selectedIndex] || {}).textContent || routeSel.value)); };
  routeSel.addEventListener("change", syncVia);
  syncVia();
  const back = modal({ title: t("Ready-made lists"), body: el("div", {}, head, list),
    footer: el("div", { class: "rl-cat-foot" }, via,
      el("button", { class: "btn btn-ghost", type: "button", onclick: () => back.remove() }, t("Done")), addSel) });
  // The page behind shows the added lists once the dialog is gone (route() itself closes dialogs, so
  // it cannot run while this one is open). What was added waits for Apply, said once with the button to
  // it, unless an error (a feed that did not load) is still on screen: this notice would replace it.
  const mo = new MutationObserver(() => {
    if (document.contains(back)) return;
    mo.disconnect();
    if (adding) loadProfile().then(redraw).catch(() => {});
    if (!addedNow.size) return;
    route();
    const one = addedNow.size === 1 && (state.profile.routing_lists || []).find(l => addedNow.has(l.id));
    if (!document.querySelector("#toasts .toast.err")) toastSavedPendingApply(one ? t("Added {0}", one.name) : t("Added {0} lists", addedNow.size));
  });
  mo.observe(document.body, { childList: true });
  setTimeout(() => search.focus(), 0);
}

// refusedLines names, by list, the lines a refreshed feed loaded without as too broad for any list
// (QA-111): not failures, and the refresh answers them apart. name(id), if given, names the list.
// Also called by app.js's refreshCidrSources, whose button only this page renders.
function refusedLines(r, name) {
  const of = id => name ? name(id) : ((state.profile.routing_lists || []).find(l => l.id === id) || {}).name || id;
  return Object.entries((r && r.refused) || {}).map(([id, x]) =>
    t("{0}: refused as too broad: {1}", of(id), x.slice(0, 3).join(", ") + (x.length > 3 ? " +" + (x.length - 3) : "")));
}

// opts.keepOpen (the catalogue's multi-add): the dialog stays, the page is not re-rendered, and the
// answer says whether the list was added.
async function addPreset(p, back, via, btn, opts) {
  opts = opts || {};
  // The catalog knows how fast each feed moves, so a preset arrives already set to re-fetch at that
  // cadence instead of inheriting one default for all of them. It is an ordinary list field
  // afterwards — editable in the list's own dialog, and clamped by the refresh loop either way.
  // `via` is the exit chosen in the catalogue; a preset that suggests direct or block keeps that.
  const outbound = p.suggest === "block" || p.suggest === "direct" ? p.suggest : (via || rlOutboundFor(p.suggest));
  // A list of the operator's own may already carry the preset's name, which the daemon would refuse
  // (duplicateListName): the preset then takes the first free number, as an import does.
  const taken = nm => (state.profile.routing_lists || []).some(x => x.id !== p.id && (x.name || "").trim().toLowerCase() === nm.toLowerCase());
  const said = t(p.name); // the catalogue showed it in the panel's language
  let name = said;
  for (let i = 2; taken(name); i++) name = said + " " + i;
  const body = { id: p.id, name, source: p.source || "", cidr_source: p.cidr_source || "",
    domain_source: p.domain_source || "",
    format: p.format || "", manual: [], outbound, download_via: "",
    refresh_hours: p.refresh_hours || 0, enabled: true };
  if (btn) { if (btn.disabled) return false; btn.disabled = true; }
  try {
    await api.post("/api/routing", body);
    if (back && !opts.keepOpen) back.remove();
    // No button here: the catalogue is still open, and says it with the button when it closes.
    toast(t("Added {0} → {1}", name, nameOf(body.outbound) || body.outbound) + ". " + t("Saved. Takes effect after «Review and apply»."), "ok");
    // A preset is a FEED, and a feed that has never been fetched is an empty list: Apply refuses it
    // ("CIDR source has no reviewed CIDR cache"), which is a dead end reached one screen after the
    // one that caused it. Fetch it now, as part of adding it, so the list arrives with its contents.
    if (body.cidr_source || body.domain_source) {
      toast(t("Fetching {0}…", p.name), "info");
      // This list only (QA-032): refetching every feed kept Apply blocked for tens of seconds, and its
      // per-feed failures arrive in a 200 that was never read, so a failed fetch went unsaid.
      try {
        const r = await api.post("/api/routing/refresh", { id: body.id });
        if (r && r.errors && r.errors.length) { await errWords(); toast(t("{0} was added but its source could not be fetched: {1}", p.name, redactSecrets(errSaid(r.errors.join("; ")))), "err"); }
        refusedLines(r, () => p.name).forEach(m => toast(m, "info")); // loaded, without lines no list may carry
      } catch (e) { toast(t("{0} was added but its source could not be fetched: {1}", p.name, e.message), "err"); }
    }
    await reread();
    if (!opts.keepOpen) route();
    return true;
  } catch (e) { if (btn) btn.disabled = false; toast(e.message, "err"); return false; }
}

// rlImportSkipLines lists the first few entries an import did not carry, each with its reason in
// plain words; the count says how many more there are (U-F4).
const RL_IMPORT_SKIP_REASONS = {
  invalid: L("not a valid name, address or network"),
  geosite: L("geosite: tags are not supported"),
  geoip: L("geoip: tags are not supported"),
  leading_dot: L("a name that starts with a dot matches nothing"),
  disabled: L("in a switched-off block"),
  no_block: L("outside any /target block: a blank line ends a block"),
  no_target: L("names with no /target at the end of the line"), // QA-248
  too_broad: L("too broad: it would send most of the internet into the list"),
  not_routable: L("not a routable address"),
  private: L("a private or local network"),
};
function rlImportSkipLines(list, total) {
  const items = (Array.isArray(list) ? list : []).slice(0, 5);
  if (!items.length) return null;
  const ul = el("ul", { class: "rl-import-skips", style: "margin:4px 0 0 16px;padding:0" },
    ...items.map(x => el("li", {}, (x.line ? t("line {0}", x.line) + ": " : ""), el("code", {}, String(x.entry || "")),
      " (" + (RL_IMPORT_SKIP_REASONS[x.reason] ? t(RL_IMPORT_SKIP_REASONS[x.reason]) : String(x.reason || "")) + ")")));
  if (total > items.length) ul.appendChild(el("li", {}, t("and {0} more", total - items.length)));
  return ul;
}

// Routing lists from what the operator already runs (competitor gap 14): the Keenetic's own FQDN
// object-groups, or a HydraRoute Neo domain.conf / ip.list pasted in. The server only parses, and
// changes nothing; each chosen group becomes an ordinary list through POST /api/routing, as a preset
// does. The Keenetic half asks once on open and stays hidden where the router is not a Keenetic
// (the server answers 422), so no platform guess is needed here.
async function openRoutingImport() {
  const rows = el("div", {});
  const picked = new Map(); // checkbox -> the server's suggested list
  const routeSel = rlRememberExit(addKeeneticPolicies(rlMarkExits(routingOutboundSelect(rlOutboundFor("proxy"), true))));
  const show = (res) => {
    rows.textContent = "";
    picked.clear();
    // The heading names the router's own lists; a paste's results replace them and must not sit under it.
    keen.hidden = res.source !== "keenetic";
    (res.groups || []).forEach(g => {
      const s = g.suggested;
      const ok = !!(s && (s.manual || []).length);
      const box = el("input", { type: "checkbox", checked: ok || undefined, disabled: !ok || undefined });
      if (ok) picked.set(box, s);
      const bits = [t("{0} names, {1} networks", (g.domains || []).length, (g.cidrs || []).length)];
      if (g.route) bits.push(t("was routed via {0}", g.route));
      const skipped = g.skipped_total || (g.skipped || []).length;
      if (skipped) bits.push(t("{0} skipped", skipped));
      // The daemon's model.Validate words, in English on the row: "needs a source URL, a CIDR source, a
      // domain source, or manual entries" for a group whose every line was skipped.
      if (g.refused) bits.push(/^needs a source URL, a CIDR source/.test(g.refused) ? t("nothing in it can be imported")
        : ((typeof errHuman === "function" && errHuman(g.refused)) || {}).text || g.refused);
      rows.appendChild(el("label", { class: "conn" }, box,
        el("div", { class: "body" }, el("div", { class: "name" }, ok ? s.name : (g.description || g.name)),
          el("div", { class: "sub" }, bits.join(" · ")), rlImportSkipLines(g.skipped, skipped))));
    });
    // Lines that belong to no group (U-F4): the server reports them, the dialog said nothing.
    const orphan = res.skipped_total || (res.skipped || []).length;
    if (orphan) {
      rows.appendChild(el("div", { class: "hint", role: "status" },
        tn("{0} line was not imported because it belongs to no list:|{0} lines were not imported because they belong to no list:", orphan), rlImportSkipLines(res.skipped, orphan)));
    }
    if (!picked.size) rows.appendChild(el("div", { class: "hint" }, t("Nothing to import")));
  };
  const keen = el("div", { hidden: true }, el("div", { class: "card-title" }, t("This Keenetic's own lists")));
  const text = el("textarea", { rows: 5, placeholder: t("Paste a HydraRoute domain.conf or ip.list") });
  const read = el("button", { class: "btn btn-sm", onclick: async () => {
    // QA-248: an empty paste was the daemon's English toast, the last result still shown above.
    if (!text.value.trim()) return checkFields([[text, t("Paste a HydraRoute domain.conf or ip.list")]]);
    try { show(await api.post("/api/routing/import/hydraroute", { text: text.value })); }
    catch (e) { toast(e.message, "err"); }
  } }, t("Read"));
  async function add(btn) {
    const lists = [...picked].filter(([box]) => box.checked).map(([, s]) => s);
    if (!lists.length) return toast(t("Nothing to import"), "err");
    if (btn.disabled) return;
    btn.disabled = true;
    let n = 0;
    // A refused list is said in the one closing message: its own error toast was replaced by the next
    // one and then by "Added N lists", so a partly failed import read as a full success.
    const refused = [];
    // A list name is one list's (duplicateListName): importing "Telegram" again was refused in the
    // daemon's English, so a taken name gets the first free number, "Telegram 2".
    const taken = nm => (state.profile.routing_lists || []).some(x => (x.name || "").trim().toLowerCase() === nm.toLowerCase());
    for (const s of lists) {
      let name = s.name.trim();
      for (let i = 2; taken(name); i++) name = s.name.trim() + " " + i;
      const body = { id: rlUniqueId(rlSlug(name)), name, manual: s.manual, outbound: routeSel.value, enabled: true };
      // One at a time, each against the profile the previous one changed, so ids stay unique.
      try { await api.post("/api/routing", body); n++; await reread(); }
      catch (e) { refused.push(s.name + ": " + e.message); }
    }
    back.remove();
    if (refused.length) toast((n ? t("Added {0} lists", n) + ". " : "") + t("Refused: {0}", refused.join("; ")), "err");
    // QA-249: "Added 3 lists" read as done; the lists wait for Apply, as every other add says.
    else if (n) toastSavedPendingApply(t("Added {0} lists", n));
    route();
  }
  const body = el("div", {}, keen, rows,
    el("div", { class: "field" }, text, read),
    el("div", { class: "field" }, el("label", {}, t("Route matching traffic via")), routeSel));
  const back = modal({ title: t("Import routing lists"), body,
    footer: [el("button", { class: "btn btn-ghost", onclick: () => back.remove() }, t("Cancel")),
      el("button", { class: "btn btn-primary", onclick: (e) => add(e.currentTarget) }, t("Add selected"))] });
  try { show(await api.get("/api/routing/import/keenetic")); }
  catch (e) { if (e.status !== 422) toast(e.message, "err"); }
}

// ---------- Fastest tunnel per list ----------
// A list with two or more tunnels may leave by the fastest WORKING one, measured to its own
// destinations (KeeneticOS kernel plane; listfastest.go). The editor collects the tunnels and the
// policy, the row shows the active tunnel, and the panel shows the measurements and the journal.

// rlFeedLink mirrors pbr.KernelDevice: whether a list feed can be bound to this exit's network link
// (an adopted router tunnel, AmneziaWG, WireGuard).
function rlFeedLink(e) {
  if (!e) return false;
  if (e.engine === "external") return !!(e.params && e.params.interface);
  return e.engine === "amneziawg" || e.protocol === "wireguard";
}
// rlFeedCarried: whether a download can go through this exit: by its link, or lent by sing-box for the length
// of it (server/feedcore.go).
function rlFeedCarried(e) {
  return rlFeedLink(e) || !!e && (!e.engine || e.engine === "singbox") && e.protocol !== "openvpn" && e.protocol !== "openconnect";
}
// rlTunnelLike: an outbound that can be one of several tunnels (not direct/block or an NDM policy).
function rlTunnelLike(id) { return !!id && id !== "direct" && id !== "block" && !String(id).startsWith("ndm-policy:"); }

// rlExpandCandidates mirrors model.ListCandidates: groups expanded in order, duplicates dropped.
function rlExpandCandidates(ids) {
  const p = state.profile || {}, out = [], seen = new Set();
  const walk = (id, visiting) => {
    if (!rlTunnelLike(id) || visiting.has(id)) return;
    if ((p.endpoints || []).some(e => e.id === id)) { if (!seen.has(id)) { seen.add(id); out.push(id); } return; }
    const g = (p.groups || []).find(x => x.id === id);
    if (g) { visiting.add(id); (g.members || []).forEach(m => walk(m, visiting)); visiting.delete(id); }
  };
  (ids || []).forEach(id => walk(id, new Set()));
  return out;
}

// The server's own line about what the choice covers (fastestNamesNote), for the i18n gate.
const FASTEST_NOTE = L("On this router the choice steers the list's addresses (IP and CIDR entries). Names in the list are matched by the proxy core and keep the first tunnel.");
const FASTEST_MODE_WORDS = { auto: "auto", pinned: "pinned", fallback: "fallback", all_down: "all down", targets_down: "targets unreachable" };
function fastestModeBadge(mode) {
  const cls = mode === "all_down" ? "badge rl-fast-err" : mode === "pinned" || mode === "fallback" || mode === "targets_down" ? "badge rl-fast-warn" : "badge";
  return el("span", { class: cls }, t(FASTEST_MODE_WORDS[mode] || "auto"));
}

// fastestEditor is the editor's "tunnels + fastest" block under the route select.
function fastestEditor(rl, routeSel) {
  const pol = Object.assign({ enabled: false, targets: [], interval_sec: 0, switch_delta_ms: 0, switch_delta_pct: 0,
    min_dwell_sec: 0, on_all_down: "", reset_on_switch: false, notify: false }, rl.fastest || {});
  const extra = new Set((rl.candidates || []).slice(1));
  const tunnels = el("div", { class: "rl-fast-tunnels" });
  const fastCb = el("input", { type: "checkbox" });
  fastCb.checked = !!pol.enabled;
  const fastHint = el("div", { class: "hint" });
  const num = (v, min, max, ph) => el("input", { type: "number", min: String(min), max: String(max), placeholder: ph, value: v ? String(v) : "", style: "max-width:110px" });
  const interval = num(pol.interval_sec, 30, 600, "60");
  const dms = num(pol.switch_delta_ms, 0, 5000, "30");
  const dpct = num(pol.switch_delta_pct, 0, 500, "20");
  const dwell = num(pol.min_dwell_sec, 0, 86400, "120");
  interval.setAttribute("aria-label", t("Measure every (seconds)"));
  dms.setAttribute("aria-label", t("Switch threshold, ms"));
  dpct.setAttribute("aria-label", t("Switch threshold, %"));
  dwell.setAttribute("aria-label", t("Minimum time on a tunnel (seconds)"));
  const tgtMode = el("select", {}, el("option", { value: "auto" }, t("Automatic")), el("option", { value: "custom" }, t("My own")));
  tgtMode.value = (pol.targets || []).length ? "custom" : "auto";
  const tgts = el("textarea", { rows: "3", class: "rl-ta", placeholder: "149.154.167.51:443\nwww.example.com:443" }, (pol.targets || []).join("\n"));
  tgts.setAttribute("aria-label", t("Probe targets (host:port, up to 3)"));
  const autoNote = el("div", { class: "hint" });
  const pickAuto = el("button", { class: "btn btn-sm", type: "button" }, t("Pick automatically"));
  pickAuto.onclick = async () => {
    tgtMode.value = "auto"; syncTargets();
    if (!rl.id) { autoNote.textContent = t("Targets are picked from the list's own addresses after it is saved."); return; }
    try {
      const d = await api.get("/api/lists/" + encodeURIComponent(rl.id) + "/fastest");
      autoNote.textContent = t("Automatic targets: {0}", (d.auto_targets ? d.targets : []).join(", ") || "—");
    } catch (e) { autoNote.replaceChildren(errNode(e.message)); }
  };
  const syncTargets = () => { tgts.style.display = tgtMode.value === "custom" ? "" : "none"; };
  tgtMode.onchange = syncTargets; syncTargets();
  const allDown = el("select", {}, el("option", { value: "wan" }, t("Through the provider")),
    el("option", { value: "block" }, t("Block")), el("option", { value: "keep" }, t("Keep the last tunnel")));
  allDown.value = pol.on_all_down || "wan";
  // What "fastest" means for this list. Left on Automatic, a media list (Telegram, Instagram,
  // YouTube) chooses by both, any other list by delay.
  const modeSel = el("select", {}, el("option", { value: "" }, tpMediaList(rl && rl.id, rl && rl.name) ? t("Automatic (both)") : t("Automatic (delay)")), el("option", { value: "latency" }, t("Delay (latency)")),
    el("option", { value: "throughput" }, t("Download speed")), el("option", { value: "mixed" }, t("Both: drop the slow to answer, then the highest speed")));
  modeSel.value = pol.mode || "";
  const resetCb = el("input", { type: "checkbox" }); resetCb.checked = !!pol.reset_on_switch;
  const notifyCb = el("input", { type: "checkbox" }); notifyCb.checked = !!pol.notify;
  const adv = el("details", { class: "form-adv" }, el("summary", {}, t("Fine tuning")),
    el("div", { class: "field" }, el("label", {}, t("Choose by")), modeSel,
      el("div", { class: "hint" }, t("Automatic: both for Telegram, Instagram and YouTube lists, delay for the rest. Speed is what Measure speed last found; older than 24 hours it is not used."))),
    el("div", { class: "field" }, el("label", {}, t("Probe targets")), tgtMode, pickAuto, tgts, autoNote,
      el("div", { class: "hint" }, t("Up to three host:port destinations that stand for this list. Automatic: built-in ones for well-known lists, else addresses or names from the list."))),
    el("div", { class: "field" }, el("label", {}, t("Measure every (seconds)")), interval),
    el("div", { class: "field" }, el("label", {}, t("Switch when faster by")),
      el("div", { style: "display:flex;gap:8px;align-items:center;flex-wrap:wrap" }, dms, el("span", {}, t("ms and")), dpct, el("span", {}, "%"))),
    el("div", { class: "field" }, el("label", {}, t("Minimum time on a tunnel (seconds)")), dwell),
    el("div", { class: "field" }, el("label", {}, t("When every tunnel is down")), allDown),
    el("label", { class: "check" }, resetCb, el("span", {}, t("Reset connections on switch"))),
    el("label", { class: "check" }, notifyCb, el("span", {}, t("Notify in Telegram"))));
  const fastRow = el("label", { class: "check" }, fastCb, el("span", {}, t("Fastest tunnel for this list")));
  const node = el("div", { class: "field rl-fast-edit" },
    el("label", {}, t("More tunnels for this list")), tunnels,
    el("div", { class: "hint" }, t("The list may leave by any of these. Without the option below the first one is used.")),
    fastRow, fastHint, adv);
  // linked: the tunnels with an interface of their own, which a list's table can be pointed at (null
  // until the router said). note: what the choice covers on a router whose kernel plane routes
  // addresses only (OpenWrt), in the router's own words.
  let supported = true, why = "", linked = null, note = "";
  // More tunnels are ticked to have somewhere to go when the first one dies, and without the box below they
  // did nothing. The first one ticked ticks it too; a choice made before stays as it was.
  let chosen = !!rl.fastest || extra.size > 0;
  // A subscription brings dozens: laid out one by one they pushed the rest of the form out of sight.
  let unfolded = extra.size > 0;
  const sync = () => {
    const first = routeSel.value;
    tunnels.innerHTML = "";
    if (!rlTunnelLike(first)) {
      tunnels.appendChild(el("div", { class: "hint" }, t("Direct, block and access policies have no alternatives.")));
    } else {
      const p = state.profile;
      const opts = (p.endpoints || []).filter(e => e.enabled).map(e => [e.id, e.name || e.id])
        .concat((p.groups || []).map(g => [g.id, "▣ " + (g.name || g.id)]));
      // With one tunnel there is nothing to choose from, and a first list was asked about it anyway.
      node.hidden = opts.length < 2 && !extra.size && !pol.enabled;
      const tiles = opts.filter(([id]) => id !== first).map(([id, label]) => {
        const cb = el("input", { type: "checkbox", value: id });
        cb.checked = extra.has(id);
        cb.onchange = () => { if (cb.checked) extra.add(id); else extra.delete(id); sync();
          if (cb.checked && !chosen && !fastCb.disabled) { chosen = fastCb.checked = true; sync(); } };
        return el("label", { class: "check" }, cb, el("span", {}, label));
      });
      if (tiles.length <= 12) tiles.forEach(x => tunnels.appendChild(x));
      else {
        const fold = el("details", { class: "form-adv", open: unfolded ? "" : null, style: "margin:0;border:0;padding:0" },
          el("summary", {}, t("Show all {0}", tiles.length)), el("div", { class: "rl-fast-tunnels" }, ...tiles));
        fold.addEventListener("toggle", () => { unfolded = fold.open; });
        tunnels.appendChild(fold);
      }
    }
    const cands = rlTunnelLike(first) ? rlExpandCandidates([first].concat([...extra])) : [];
    const n = cands.length;
    const nLinked = linked ? cands.filter(id => linked.has(id)).length : n;
    const can = n >= 2 && nLinked >= 2 && supported;
    // "Block" holds with one tunnel too: the box stays ticked, or saving another change would drop it
    // unseen, and can be unticked.
    const holds = !can && supported && n > 0 && pol.enabled && pol.on_all_down === "block";
    fastCb.disabled = !can && !holds;
    fastRow.classList.toggle("off", !can && !holds);
    if (holds) fastHint.textContent = t("One tunnel is left, so there is nothing to choose from. While it is down, the list stays blocked. Untick to send the list through the provider then.");
    else if (n < 2) fastHint.textContent = t("Needs at least two tunnels.");
    else if (!supported) fastHint.textContent = t(why || "Not available on this router.");
    else if (nLinked < 2) fastHint.textContent = t("Needs at least two tunnels with an interface of their own on the router (WireGuard, AmneziaWG). Tunnels that run inside the proxy core cannot be switched between.");
    else fastHint.textContent = t("Measures each tunnel to this list's own destinations and uses the fastest working one.") + (note ? " " + t(note) : "");
    if (!can && !holds) fastCb.checked = false;
    adv.style.display = fastCb.checked ? "" : "none";
  };
  fastCb.onchange = () => { chosen = true; sync(); };
  routeSel.addEventListener("change", sync);
  sync();
  const info = state.fastestInfo ? Promise.resolve(state.fastestInfo) : (typeof loadFastestInfo === "function" ? loadFastestInfo() : Promise.resolve(null));
  info.then(d => {
    if (!d) return;
    if (d.supported === false) { supported = false; why = d.reason || ""; }
    if (Array.isArray(d.linked)) linked = new Set(d.linked);
    note = d.note || "";
    sync();
  });
  adv.open = !!(pol.mode || (pol.targets || []).length || pol.interval_sec || pol.switch_delta_ms || pol.switch_delta_pct || pol.min_dwell_sec || pol.on_all_down || pol.reset_on_switch || pol.notify);

  // collect writes candidates/fastest into the request body; a refusal is returned as the
  // [input, message] pair checkFields() marks (these were toasts away from the fields), else "".
  function collect(body) {
    const first = routeSel.value;
    const more = rlTunnelLike(first) ? [...extra].filter(x => x !== first) : [];
    body.candidates = more.length ? [first].concat(more) : [];
    if (!fastCb.checked && !rl.fastest) return "";
    // Unticked, the fine-tuning block is hidden (sync): its fields are not checked, or a refusal
    // landed on an input nobody can see and Save did nothing visible. The stored block is kept,
    // switched off.
    if (!fastCb.checked) { body.fastest = Object.assign({}, rl.fastest, { enabled: false }); return ""; }
    const targets = tgtMode.value === "custom" ? tgts.value.split("\n").map(s => s.trim()).filter(Boolean) : [];
    if (targets.length > 3) return [tgts, t("At most three probe targets.")];
    if (targets.some(x => !/^[^\s:]+:\d{1,5}$|^\[[0-9a-fA-F:]+\]:\d{1,5}$/.test(x))) return [tgts, t("A probe target is host:port, e.g. www.example.com:443.")];
    // Whole numbers only: parseInt took "45.7" as 45 and "abc" as the default without a word.
    const whole = inp => inp.value.trim() === "" ? 0 : Number(inp.value.trim());
    const iv = whole(interval);
    if (!Number.isInteger(iv) || (iv && (iv < 30 || iv > 600))) return [interval, t("Measure every 30 to 600 seconds.")];
    // The other bounds of model.FastestPolicyProblem: a -1 dwell was saved and failed the next Apply.
    const dw = whole(dwell), ms = whole(dms), pct = whole(dpct);
    if (!Number.isInteger(dw) || dw < 0 || dw > 86400) return [dwell, t("Minimum time on a tunnel: 0 to 86400 seconds.")];
    if (!Number.isInteger(ms) || ms < 0 || ms > 5000) return [dms, t("Switch thresholds: 0 to 5000 ms and 0 to 500 %.")];
    if (!Number.isInteger(pct) || pct < 0 || pct > 500) return [dpct, t("Switch thresholds: 0 to 5000 ms and 0 to 500 %.")];
    body.fastest = Object.assign({}, rl.fastest || {}, {
      enabled: fastCb.checked, targets, mode: modeSel.value || undefined,
      interval_sec: iv, switch_delta_ms: ms, switch_delta_pct: pct,
      min_dwell_sec: dw, on_all_down: allDown.value === "wan" ? "" : allDown.value,
      reset_on_switch: resetCb.checked, notify: notifyCb.checked,
    });
    return "";
  }
  return { node, collect };
}

// paintFastestRows writes the active tunnel under each fastest list's route select.
function paintFastestRows(info) {
  const by = {};
  ((info && info.lists) || []).forEach(s => { by[s.id] = s; });
  document.querySelectorAll("[data-rlfast]").forEach(box => {
    const s = by[box.getAttribute("data-rlfast")];
    box.innerHTML = "";
    if (!s || !s.active) return;
    const parts = [el("span", { class: "rl-fast-ico", "aria-hidden": "true" }, "⚡")];
    if (!s.applied) parts.push(el("span", { class: "hint" }, t("fastest: after Apply")));
    else if (s.mode === "all_down") parts.push(fastestModeBadge("all_down"));
    else {
      parts.push(el("span", { class: "rl-fast-now" }, s.current_name || "—"));
      if (s.rtt_ms) parts.push(el("span", { class: "hint" }, t("{0} ms", s.rtt_ms)));
      parts.push(fastestModeBadge(s.mode || "auto"));
      if (s.since) parts.push(el("span", { class: "hint" }, t("since {0}", fmtClock(s.since))));
    }
    box.appendChild(el("button", { class: "rl-fast-link", type: "button", title: t("Open the list's measurements"),
      onclick: () => openFastestPanel(s.id) }, ...parts));
  });
}

// openFastestPanel shows one list's measurements, its controls and its journal.
async function openFastestPanel(id) {
  let d;
  try { d = await api.get("/api/lists/" + encodeURIComponent(id) + "/fastest"); await loadThroughput(); }
  catch (e) { toast(e.message, "err"); return; }
  const body = el("div", { class: "rl-fast-panel" });
  const back = modal({ title: t("Fastest tunnel: {0}", d.name || d.id), body,
    footer: [el("button", { class: "btn btn-ghost", onclick: () => back.remove() }, t("Close"))] });
  const reload = async () => { back.remove(); await loadFastestInfo(); paintFastestRows(state.fastestInfo); openFastestPanel(id); };
  const staged = async (path, payload, msg) => {
    try {
      await api.post("/api/lists/" + encodeURIComponent(id) + "/fastest/" + path, payload || {});
      await reread(); updateDirty();
      toast(msg + " — " + t("staged: Review and Apply to run it"), "ok");
      reload();
    } catch (e) { toast(e.message, "err"); }
  };
  // Head: where it goes now and why.
  const head = el("div", { class: "row-between", style: "gap:var(--sp-3);flex-wrap:wrap;align-items:center" });
  if (!d.applied) head.appendChild(el("div", { class: "hint" }, t("The router does not run this yet: Review and Apply.")));
  else head.appendChild(el("div", {},
    el("strong", {}, d.current_name || "—"), " ",
    d.rtt_ms ? el("span", { class: "hint" }, t("{0} ms", d.rtt_ms) + " ") : null,
    fastestModeBadge(d.mode || "auto"), " ",
    d.since ? el("span", { class: "hint" }, t("since {0}", fmtClock(d.since))) : null));
  const probeBtn = el("button", { class: "btn btn-sm", type: "button" }, t("Probe now"));
  // Nothing measures a list the router does not run (the line beside it says so): no "Measuring within 20 s".
  probeBtn.disabled = !d.applied;
  probeBtn.onclick = async () => {
    probeBtn.disabled = true;
    try { const r = await api.post("/api/lists/" + encodeURIComponent(id) + "/fastest/probe", {}); toast(t("Measuring within {0} s", r.within_s || 20), "ok"); setTimeout(() => { if (document.body.contains(body)) reload(); }, ((r.within_s || 20) + 4) * 1000); }
    catch (e) { probeBtn.disabled = false; toast(e.message, "err"); }
  };
  head.appendChild(probeBtn);
  // Every tunnel of the list, one after another; the list's own media sources first for a media list.
  head.appendChild(tpButton("list", id, "btn btn-sm", d.name || d.id));
  body.setAttribute("data-tp-live", "1");
  body._tpLive = done => { if (done && document.body.contains(body)) reload(); };
  body.appendChild(head);
  body.appendChild(el("div", { class: "hint" }, d.election === "mixed" ? t("Chooses by both: tunnels much slower to answer are dropped, then the highest measured speed wins.")
    : d.election === "throughput" ? t("Chooses by the highest measured download speed.") : t("Chooses by the lowest delay.")));
  if (d.election_now === "delay") body.appendChild(el("div", { class: "hint" }, t("By delay for now: {0} of {1} live tunnels have a fresh speed measurement, and speed is compared only between measured ones.", d.sampled || 0, d.sampled_of || 0)));
  else if (d.election_now === "throughput") body.appendChild(el("div", { class: "hint" }, d.sample_class === "media"
    ? t("Speeds compared are those of the Telegram media file.") : t("Speeds compared are those of the test servers.")));
  if (d.pin_dead) body.appendChild(el("div", { class: "hint", style: "color:var(--warn)" }, t("The pinned tunnel is unavailable: automatic choice meanwhile.")));
  if (d.calm) body.appendChild(el("div", { class: "hint", style: "color:var(--warn)" }, t("Frequent switches: the list waits four times longer before the next one.")));
  if ((d.dead_targets || []).length) body.appendChild(el("div", { class: "hint", style: "color:var(--warn)" },
    t("A target answers through no tunnel, so measuring it says nothing: {0}", d.dead_targets.join(", "))));
  if (d.pinned) body.appendChild(el("div", { class: "row-between", style: "gap:8px;align-items:center;margin-top:8px" },
    el("span", {}, t("Pinned to {0}", (d.candidates.find(c => c.id === d.pinned) || {}).name || d.pinned) + " " +
      (d.pinned_until ? t("until {0}", new Date(d.pinned_until * 1000).toLocaleString(lang())) : t("until cancelled"))),
    el("button", { class: "btn btn-sm", type: "button", onclick: () => staged("unpin", {}, t("Unpinned")) }, t("Unpin"))));

  // Matrix: tunnel x target.
  const targets = d.targets || [];
  let best = "", bestScore = Infinity;
  Object.entries(d.measurements || {}).forEach(([c, m]) => { if (m.alive && m.score_ms < bestScore) { best = c; bestScore = m.score_ms; } });
  const tbl = el("table", { class: "tbl rl-fast-matrix" });
  tbl.appendChild(el("thead", {}, el("tr", {}, el("th", {}, t("Tunnel")), ...targets.map(x => el("th", { class: "mono" }, x)),
    el("th", {}, t("Score")), el("th", {}, t("Speed")), el("th", {}, ""))));
  const tb = el("tbody", {});
  // The Speed column shows the figures the list compares: the Telegram media file's while those elect it.
  const tpClass = d.election_now === "throughput" && d.sample_class === "media" ? "media" : "";
  (d.candidates || []).forEach(c => {
    const row = (d.matrix || {})[c.id] || {};
    const m = (d.measurements || {})[c.id];
    const cells = targets.map(x => {
      const cell = row[x];
      if (!cell) return el("td", { class: "hint" }, "—");
      return el("td", { class: cell.ok ? "" : "rl-fast-bad", title: t("measured at {0}", fmtClock(cell.at)) },
        cell.ok ? t("{0} ms", cell.median_ms) : t("no answer"), cell.loss_pct && cell.ok ? el("span", { class: "hint" }, " · " + t("{0}% lost", cell.loss_pct)) : null);
    });
    const pinSel = el("select", { class: "rl-sel", style: "max-width:140px" },
      el("option", { value: "" }, t("Pin…")), el("option", { value: "15" }, t("for 15 min")), el("option", { value: "60" }, t("for 1 hour")), el("option", { value: "0" }, t("until cancelled")));
    pinSel.setAttribute("aria-label", t("Pin {0}", c.name));
    pinSel.onchange = () => { if (pinSel.value === "") return; staged("pin", { candidate: c.id, minutes: parseInt(pinSel.value, 10) }, t("Pinned to {0}", c.name)); };
    const exBtn = el("button", { class: "btn btn-sm", type: "button" }, c.excluded ? t("Include") : t("Exclude"));
    exBtn.onclick = () => staged("exclude", { candidate: c.id, excluded: !c.excluded }, c.excluded ? t("Included {0}", c.name) : t("Excluded {0}", c.name));
    tb.appendChild(el("tr", { class: (c.id === best ? "rl-fast-best" : "") + (c.excluded ? " off" : "") },
      el("td", {}, c.name, c.id === d.current ? el("span", { class: "badge", style: "margin-left:6px" }, t("now")) : null,
        c.excluded ? el("span", { class: "hint" }, " " + t("excluded")) : null),
      ...cells,
      el("td", {}, m ? (m.alive ? t("{0} ms", m.score_ms) : t("down")) : "—"),
      el("td", { style: "white-space:nowrap" }, tpSpan(c.id, tpClass) || el("span", { class: "hint" }, "—")),
      // A tunnel inside the proxy core has no interface to point the list's table at: no pin control.
      el("td", { style: "white-space:nowrap" }, c.no_link ? null : pinSel, c.no_link ? null : " ", exBtn)));
  });
  tbl.appendChild(tb);
  body.appendChild(el("div", { class: "tbl-wrap", style: "margin-top:var(--sp-3);overflow-x:auto" }, tbl));
  body.appendChild(el("div", { class: "hint" }, d.last_cycle ? t("Last measured at {0}.", fmtClock(d.last_cycle)) : t("Not measured yet.")));

  // Journal: last 50 events, newest first, filter by reason, copy.
  const evs = (d.events || []).slice().reverse();
  const reasons = [...new Set(evs.map(e => e.reason))];
  const filt = el("select", { class: "rl-sel", style: "max-width:180px" }, el("option", { value: "" }, t("All reasons")),
    ...reasons.map(r => el("option", { value: r }, t(fastestReasonWord(r)))));
  filt.setAttribute("aria-label", t("Filter by reason"));
  const feed = el("div", { class: "rl-fast-log" });
  const name = cid => ((d.candidates || []).find(c => c.id === cid) || {}).name || cid || "—";
  const line = e => fmtClock(e.at) + "  " + name(e.from) + " → " + name(e.to) + "  " + t(fastestReasonWord(e.reason)) +
    (e.rtt_from || e.rtt_to ? "  (" + (e.rtt_from || "—") + " → " + (e.rtt_to || "—") + " ms)" : "");
  const paint = () => {
    feed.innerHTML = "";
    const shown = evs.filter(e => !filt.value || e.reason === filt.value);
    if (!shown.length) { feed.appendChild(el("div", { class: "hint" }, t("No events yet."))); return; }
    shown.forEach(e => feed.appendChild(el("div", { class: "mono" }, line(e))));
  };
  filt.onchange = paint; paint();
  const copy = el("button", { class: "btn btn-sm", type: "button", onclick: () => copyText(evs.filter(e => !filt.value || e.reason === filt.value).map(line).join("\n")) }, t("Copy log"));
  body.appendChild(el("div", { class: "row-between", style: "gap:8px;align-items:center;margin-top:var(--sp-3)" },
    el("div", { class: "card-title" }, t("Journal")), el("div", { style: "display:flex;gap:8px" }, filt, copy)));
  body.appendChild(feed);
}

function fastestReasonWord(r) {
  return ({ elected: "elected", faster: "faster", dead: "tunnel down", recovered: "recovered", pinned: "pinned",
    unpinned: "unpinned", all_down: "all down", manual: "excluded by you", flapping: "frequent switches",
    targets_down: "targets unreachable" })[r] || r;
}

// routeHintsCard: sites whose direct connections hang (GET /api/routehints, server/routehints.go),
// each checked directly and through an exit a few times an hour, with a click to add it to a list.
// A fold read when opened, so the page costs no request for it until somebody looks; once opened it
// opens by itself on the next visit.
const RL_HINTS_OPEN = "wayhop.routing.hints";
function routeHintsCard() {
  const box = el("details", { class: "card rh-card" }, el("summary", { class: "card-title" }, t("Sites that do not open directly")));
  const body = el("div", {});
  box.appendChild(body);
  const post = async (path, data, after) => {
    try { const r = await api.post(path, data); if (after) after(r); } catch (e) { toast(e.message, "err"); }
    load();
  };
  const row = (h, lists) => {
    const word = h.state === "blocked" ? t("Does not open directly; opens through {0}.", h.exit_name)
      : h.state === "opens" ? t("Opens directly: nothing to do.")
        : h.state === "fails" ? t("Fails directly and through {0}.", h.exit_name) : t("Not checked yet.");
    const pick = el("select", { "aria-label": t("Add to list"), style: "width:auto;max-width:260px" }, ...lists.map(l => el("option", { value: l.id }, l.name || l.id)));
    const add = el("button", { type: "button", class: "btn btn-sm" }, t("Add to list"));
    add.addEventListener("click", () => post("/api/routehints/add", { key: h.key, list: pick.value },
      async () => { toastSavedPendingApply(t("Added to «{0}»", pick.selectedOptions[0].textContent)) /* no full stop: toastSavedPendingApply adds one */; await reread(); route(); }));
    const check = el("button", { type: "button", class: "btn btn-ghost btn-sm" }, t("Check"));
    check.addEventListener("click", () => { check.disabled = true; post("/api/routehints/check", { key: h.key }); });
    const aside = el("button", { type: "button", class: "btn btn-ghost btn-sm" }, t("Set aside"));
    // QA-247: the row left without a word and for good (only config.json held the key); now it says so,
    // with the Undo a misclick needs.
    aside.addEventListener("click", () => post("/api/routehints/ignore", { key: h.key },
      () => toast(t("Set aside: {0}", h.name || h.addrs.join(", ")), "ok",
        { label: t("Undo"), onclick: () => post("/api/routehints/ignore", { key: h.key, restore: true }) })));
    return el("div", { class: "rh-row", style: "padding:8px 0;display:grid;gap:4px" },
      el("div", {}, el("strong", {}, h.name || h.addrs.join(", ")), " ", el("span", { class: "hint" }, tn("{0} hung connection|{0} hung connections", h.hung))),
      el("div", { class: "hint" }, word),
      el("div", { style: "display:flex;flex-wrap:wrap;gap:8px;align-items:center" },
        ...(lists.length && h.state !== "opens" ? [pick, add] : []), check, aside));
  };
  async function load() {
    let r;
    try { r = await api.get("/api/routehints"); } catch (e) { body.replaceChildren(el("div", { class: "field-err" }, errNode(e.message))); return; }
    const lists = (state.profile.routing_lists || []).filter(l => l.outbound !== "direct" && l.outbound !== "block");
    const turn = (off) => el("button", { type: "button", class: "btn btn-ghost btn-sm" }, off ? t("Turn on") : t("Turn off hints"));
    if (r.off) {
      const on = turn(true); on.addEventListener("click", () => post("/api/routehints/ignore", { off: false }));
      body.replaceChildren(el("div", { class: "hint" }, t("Hints are off.")), on);
      return;
    }
    const off = turn(false); off.addEventListener("click", () => post("/api/routehints/ignore", { off: true }));
    body.replaceChildren(
      ...(r.hints.length ? r.hints.map(h => row(h, lists)) : [el("div", { class: "hint" }, t("Nothing found: direct connections open normally."))]),
      ...(r.named ? [] : [el("div", { class: "hint" }, t("Names come from the DNS resolver of WayHop. Without it only addresses are shown."))]),
      el("div", { class: "hint" }, t("Checks left this hour: {0}", r.checks_left), " ", off));
  }
  box.addEventListener("toggle", () => { localStorage.setItem(RL_HINTS_OPEN, box.open ? "1" : "0"); if (box.open) load(); });
  if (localStorage.getItem(RL_HINTS_OPEN) === "1") box.open = true;
  return box;
}
