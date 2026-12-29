// page-failover.js — route-scoped chunk for the failover page.
//
// Loaded by loadChunk() the first time that route is opened, NOT from index.html, so its bytes
// stay out of the initial payload the perf budget measures. A classic script, like app.js: these
// declarations become globals and app.js has already defined el/t/api/state by the time this runs.
//
// The failover-group dialogs and the member list they share. renderFailover stays in app.js; the
// only ways into these are its "+ New group" button and each group card's Edit, both drawn by that
// page after this chunk has loaded. They moved here with the QA-149 and QA-152 fixes, whose own
// bytes did not fit the initial payload.

// memberPicker builds the failover-group member list: a checkbox row per endpoint with ▲/▼ arrows
// that reorder the rows. DOM order IS the saved preference order (both group modals collect checked
// members via $$("input:checked").map(value) in DOM order), so moving a row changes its priority.
// The arrows preventDefault+stopPropagation so a click never toggles that row's checkbox.
// rows: [{ e, checked }] already in the desired initial order.
function memberPicker(rows) {
  const box = el("div", { class: "checks checks-members" });
  // The order as a field, so the dialog sees a move as an edit: ▲/▼ touch no input, and Escape
  // dropped a new order of an "in order" group without "Close without saving?".
  const order = el("input", { type: "hidden", value: rows.map(({ e }) => e.id).join(",") });
  box.appendChild(order);
  // A protocol badge tells members apart only when they differ; five identical "amneziawg" badges say nothing.
  const protos = new Set(rows.map(({ e }) => e.protocol || ""));
  rows.forEach(({ e, checked }) => {
    const cb = el("input", { type: "checkbox", value: e.id });
    if (checked) cb.setAttribute("checked", "true");
    const up = el("button", { class: "btn btn-sm", type: "button", title: "Move up (higher priority)", "aria-label": "Move up", style: "padding:1px 8px;line-height:1.2" }, "▲");
    const dn = el("button", { class: "btn btn-sm", type: "button", title: "Move down (lower priority)", "aria-label": "Move down", style: "padding:1px 8px;line-height:1.2" }, "▼");
    // A member is picked on what it IS and how it is DOING, and the row said only the first. The
    // live state comes from the same healthMap the exits list reads, so "which of these is actually
    // up right now" is answered where the choice is made rather than one page away. The word beside
    // the dot carries the state for anyone who cannot use its colour.
    // One vocabulary with the list, the cards and the Dashboard (exitState): a member that cannot run
    // says why here, where it is picked, not only one page away.
    let dotCls = "muted", note = "";
    const st = e.member ? null : exitState(e.id);
    if (e.member) { note = t(e.member); } // a member that is not a connection (QA-149): what it is
    else if (st.kind === "off") { note = st.short; }
    else if (st.kind === "down") { dotCls = "err"; note = st.text; }
    else if (st.kind === "ok") { dotCls = st.cls; note = st.short; }
    else { note = st.short; }
    const row = el("label", { class: "check member-row" }, cb,
      el("span", { class: "insp-dot " + dotCls, "aria-hidden": "true" }),
      el("span", { class: "member-n", title: e.name || e.id }, ufShort(e.name || e.id),
        ufShort(e.name || e.id) !== (e.name || e.id) && ufTechName(e) ? el("small", { class: "uf-ndm" }, ufTechName(e)) : null),
      el("span", { class: "member-m" }, note),
      e.protocol && protos.size > 1 ? el("span", { class: "badge proto member-p" }, e.protocol) : el("span", { class: "member-p" }),
      el("span", { class: "member-ord" }, up, dn));
    // A switched-off connection cannot be a member (the save is refused): shown, not pickable (U-B6).
    // One already in the group stays clickable so it can be unticked.
    if (!e.member && e.enabled === false && !checked) {
      cb.disabled = true;
      row.style.opacity = "0.6";
      row.title = t("It is switched off: a group cannot hold it.");
    }
    row._up = up; row._dn = dn;
    const move = (dir) => (ev) => {
      ev.preventDefault(); ev.stopPropagation();
      if (dir < 0 && row.previousElementSibling && row.previousElementSibling._up) box.insertBefore(row, row.previousElementSibling);
      else if (dir > 0 && row.nextElementSibling) box.insertBefore(row.nextElementSibling, row);
      syncEnds();
      order.value = [...box.children].filter(r => r._up).map(r => r.querySelector("input[type=checkbox]").value).join(",");
      order.dispatchEvent(new Event("input", { bubbles: true }));
    };
    up.onclick = move(-1);
    dn.onclick = move(1);
    box.appendChild(row);
  });
  // The top row cannot move up and the bottom row cannot move down. move() already guards on the
  // sibling, so both clicks were harmless - and silent, which is the defect: a control that looks
  // live and answers nothing teaches the operator that these arrows are unreliable, on the one screen
  // where order IS the configuration. Measured on the demo: clicking the top ▲ and the bottom ▼ left
  // the row order byte-identical with nothing said. Re-run after every move, because which row sits
  // at an end changes with each one.
  const syncEnds = () => {
    const rows = [...box.children].filter(r => r._up);
    rows.forEach((r, i) => {
      if (r._up) r._up.disabled = i === 0;
      if (r._dn) r._dn.disabled = i === rows.length - 1;
    });
  };
  syncEnds();
  // The arrows show only where the order decides (in order, manual); a fastest group picks by
  // measurement, so arrows there promised a control that does nothing.
  box.setOrderable = on => box.querySelectorAll(".member-ord").forEach(n => { n.hidden = !on; n.style.display = on ? "" : "none"; });
  return box;
}

// What the ▲/▼ order does is said per group type under the Type control (groupDialog syncType); the
// one footnote that used to cover all three types told an "in order" group its order was ignored.

// dialogNotes moves a form's explanatory prose out from between its controls and into the footer,
// where it becomes one line that follows what the operator is touching: any section carrying
// data-note shows its note on focus or hover, and the default note holds the rest of the time.
//
// In the failover dialog those three paragraphs took more vertical room than the member list they
// were explaining, which is the part of it you actually work in. Notes passed in are already
// translated — they are read from the attribute, not re-localized later.
function dialogNotes(defaultNote) {
  const line = el("div", { class: "hint foot-note", role: "status" }, defaultNote);
  const show = ev => {
    const sec = ev.target && ev.target.closest ? ev.target.closest("[data-note]") : null;
    const next = sec ? sec.getAttribute("data-note") : defaultNote;
    if (line.textContent !== next) line.textContent = next;
  };
  return {
    wire(body) {
      body.addEventListener("focusin", show);
      body.addEventListener("mouseover", show);
      body.addEventListener("mouseleave", () => { line.textContent = defaultNote; });
      return body;
    },
    footer(...actions) {
      return el("div", { class: "foot-notes" }, line, el("div", { class: "foot-actions" }, ...actions));
    },
  };
}

// testTuningFields builds the shared "health & flap tuning" block for a group's Test config —
// probe URL, interval (s), and TOLERANCE (ms). tolerance is the anti-flap deadband sing-box gives
// for free: a higher value keeps the active exit stickier on a jittery/DPI link (stops exit
// ping-pong), a lower interval detects a dead exit faster (the daemon floors it to 5s). Returns the
// DOM node + read() yielding a complete model.Health (defaults filled, so no field is dropped).
// opts.keepAbsent (an edit): a field the stored test does not have stays absent while its input
// still shows the default, and no stored test stays no test, so Edit then Save with no change is no
// change (U-F3, the group twin of U-D2).
function testTuningFields(test, opts) {
  const stored = test;
  const keepAbsent = !!(opts && opts.keepAbsent);
  test = test || {};
  const url = el("input", { type: "text", value: test.url || "", placeholder: "http://cp.cloudflare.com/generate_204" });
  // backup_urls: asked when the address above does not answer; empty means what model.Health.BackupURLs says.
  const backup = el("textarea", { rows: "2", placeholder: "http://www.gstatic.com/generate_204\nhttps://1.1.1.1/" });
  backup.value = (test.backup_urls || []).join("\n");
  const backups = () => backup.value.split(/\s+/).filter(Boolean);
  const interval = el("input", { type: "number", min: "5", max: "3600", step: "5", value: String(test.interval || 60) });
  const tolerance = el("input", { type: "number", min: "0", step: "10", value: String(test.tolerance != null ? test.tolerance : 50) });
  // fail_cycles: how many probe cycles in a row the current exit may fail before the group leaves it
  // (0/absent = the daemon default 3; a link that is down switches at once regardless).
  const failCycles = el("input", { type: "number", min: "1", max: "10", step: "1", value: String(test.fail_cycles > 0 ? test.fail_cycles : 3) });
  // data_check: off unless asked for, it costs traffic (server/datacheck.go). Not for a manual group.
  const data = el("input", { type: "checkbox" });
  if (test.data_check) data.checked = true;
  let dataField = null;
  let tolField = null; // shown only for a fastest group, the one type that compares delays (G3-05)
  // The tuning note rides along as data-note instead of a paragraph under the fields: the dialog's
  // footer shows it while these inputs are in use (see dialogNotes).
  const node = el("div", { "data-note": t("A higher tolerance keeps the group on its connection longer on an unsteady line (try 100–150 ms). The connection in use is checked every 10 seconds in any case: the interval is for the ones in reserve, and each check costs a few kilobytes.") },
    el("div", { class: "field" }, el("label", {}, t("Health check URL")), url),
    el("div", { class: "field" }, el("label", {}, t("Backup check addresses (one per line)")), backup,
      el("small", { class: "hint" }, t("Asked when the address above does not answer: a connection works if any of them answers. Empty: the standard address has two built-in backups, your own address has none."))),
    el("div", { style: "display:flex;gap:12px;flex-wrap:wrap" },
      el("div", { class: "field", style: "flex:1;min-width:120px" }, el("label", {}, t("Probe interval (s)")), interval),
      tolField = el("div", { class: "field", style: "flex:1;min-width:120px" }, el("label", {}, t("Flap tolerance (ms)")), tolerance),
      el("div", { class: "field", style: "flex:1;min-width:120px", title: t("How many checks in a row the current connection may fail before the group leaves it. A connection whose link is down is left at once.") },
        el("label", {}, t("Failed checks before switching")), failCycles)),
    dataField = el("label", { class: "check", style: "margin:0 0 12px" }, data,
      el("span", {}, t("Also check that data gets through"),
        el("small", { class: "hint", style: "display:block" }, t("Some tunnels answer short checks but stop after the first kilobytes. When the connection in use stays idle for an hour or gets no replies, the router downloads 64 KB through it. For WireGuard and AmneziaWG connections; the traffic counts towards the monthly limit of speed measurements.")))));
  const read = () => {
    const iv = parseInt(interval.value, 10);
    const tol = parseInt(tolerance.value, 10);
    const fc = parseInt(failCycles.value, 10);
    const out = Object.assign({}, test, {
      url: url.value.trim() || "http://cp.cloudflare.com/generate_204",
      interval: Number.isFinite(iv) && iv > 0 ? iv : 60,
      tolerance: Number.isFinite(tol) && tol >= 0 ? tol : 50,
    });
    // The default (3) is stored as absent so an untouched group stays byte-identical.
    if (Number.isFinite(fc) && fc >= 1 && fc <= 10 && fc !== 3) out.fail_cycles = fc; else delete out.fail_cycles;
    const more = backups();
    if (more.length) out.backup_urls = more; else delete out.backup_urls;
    if (data.checked) out.data_check = true; else delete out.data_check;
    if (keepAbsent) {
      if (test.url == null && !url.value.trim()) delete out.url;
      if (test.interval == null && out.interval === 60) delete out.interval;
      if (test.tolerance == null && out.tolerance === 50) delete out.tolerance;
      if (stored == null && !Object.keys(out).length) return undefined;
    }
    return out;
  };
  // setType: the tolerance compares the delays of two working members, which only a fastest group does.
  const setType = v => {
    if (tolField) tolField.hidden = v !== "urltest";
    if (dataField) { dataField.hidden = v === "selector"; dataField.style.display = dataField.hidden ? "none" : ""; }
  };
  // problems: a value read() would quietly replace with its default (a -5 interval saved as 60) is said
  // at its field instead, before Save. An emptied box still means the default.
  const problems = () => {
    const bad = (inp, ok) => inp.value.trim() !== "" && !ok(Number(inp.value));
    const out = [];
    // 5 s at least, as the server holds it (minGroupProbeInterval): 1 to 4 was refused there in English.
    // And an hour at most (maxGroupProbeInterval): 99999999 was saved, a group that never checked again.
    if (bad(interval, v => Number.isInteger(v) && v >= 5 && v <= 3600)) out.push([interval, t("Enter a whole number of seconds from 5 to 3600")]);
    // The core is handed the probe URL verbatim: one it cannot fetch fails every probe of every member.
    const u = url.value.trim(), full = /^https?:\/\/[^\s/?#]+\S*$/i;
    if (backups().length > 3 || backups().some(b => !full.test(b))) out.push([backup, t("Enter at most 3 full addresses such as https://1.1.1.1/, one per line.")]);
    if (u && !full.test(u)) out.push([url, t("Enter a full address such as http://cp.cloudflare.com/generate_204, with no spaces.")]);
    // QA-260: at most 65535 (the core's uint16): 100000 was saved and broke the next Apply.
    if (!tolField.hidden && bad(tolerance, v => Number.isInteger(v) && v >= 0 && v <= 65535)) out.push([tolerance, t("Enter 0 to 65535 ms")]);
    if (bad(failCycles, v => Number.isInteger(v) && v >= 1 && v <= 10)) out.push([failCycles, t("Enter 1 to 10")]);
    return out;
  };
  return { node, read, setType, problems, url, interval };
}

// allDownField is the ONE choice for what a group does when every member is down: straight through
// the provider, or block (the kill switch, model.Group.KillSwitch). It replaced a fixed, uneditable
// "WAN (direct) — last resort" row under the members plus a separate kill-switch checkbox far below,
// which together contradicted the card ("nothing left to fall to"). The card words the saved choice
// with the same phrases (app.js foAllDownWord).
// One radio name per dialog (G3-07): two open dialogs shared "fo-alldown" and the first lost its choice.
// type: the group's type select. A manual group never falls anywhere (its card says traffic through it
// stops), so the choice is hidden there instead of being offered and ignored (C5-22).
function allDownField(killSwitch, type) {
  allDownField.seq = (allDownField.seq || 0) + 1;
  const name = "fo-alldown-" + allDownField.seq;
  const mk = (value, label, hint) => {
    const r = el("input", { type: "radio", name, value });
    if ((value === "block") === !!killSwitch) r.setAttribute("checked", "true");
    return { r, node: el("label", { class: "check" }, r, el("span", {}, label, el("small", { class: "hint", style: "display:block" }, hint))) };
  };
  const direct = mk("direct", t("stay on the last connection"), t("Its sites do not open until a member is back. If the router drops the tunnel itself, the traffic leaves through the provider, unprotected."));
  const block = mk("block", t("block the traffic (kill switch)"), t("Nothing leaks to the open internet: the traffic stops until a member is back."));
  const node = el("fieldset", { class: "field fo-alldown", style: "border:0;padding:0;margin:0 0 12px" },
    el("legend", { style: "font-weight:600;margin-bottom:6px" }, t("If every member fails")), direct.node, block.node);
  if (type) {
    const sync = () => { node.hidden = type.value === "selector"; node.style.display = node.hidden ? "none" : ""; };
    type.addEventListener("change", sync); sync();
  }
  return { node, read: () => !!block.r.checked };
}

// interruptField is "Drop old connections after a switch" (model.Group.InterruptOnSwitch, G4-05): without
// it apps stay pinned to the dead exit until they time out. A checkbox, not a toggle: it waits for Save.
// New fastest/in-order groups start with it on, manual ones off; a stored group keeps its value.
function interruptField(g, type) {
  const cb = el("input", { type: "checkbox" });
  let touched = false;
  cb.addEventListener("change", () => { touched = true; });
  if (g ? !!g.interrupt_on_switch : type.value !== "selector") cb.checked = true;
  // A new group follows its type until the operator touches the box.
  if (!g) type.addEventListener("change", () => { if (!touched) cb.checked = type.value !== "selector"; });
  const node = el("label", { class: "check fo-interrupt", style: "margin:0 0 12px" }, cb,
    el("span", {}, t("Drop old connections after a switch"),
      el("small", { class: "hint", style: "display:block" }, t("Apps reconnect through the new exit instead of hanging on the dead one; long downloads restart."))));
  return { node, read: () => cb.checked };
}

// failbackField is the "in order" failback hold (model.Health.FailbackMin, A4-03): the router returns to
// the first member only after it has worked this many minutes, so a flapping link does not pull the
// traffic back and forth. Shown only for an in-order group.
function failbackField(test, type) {
  const cur = test && test.failback_min > 0 ? test.failback_min : 5;
  const inp = el("input", { type: "number", min: "1", max: "120", step: "1", value: String(cur), style: "width:6em", "aria-label": t("Minutes before returning to the first member") });
  const node = el("div", { class: "field fo-failback" },
    // No literal "N" beside the box (C5-23): the label names what the number is.
    el("label", {}, t("Minutes of stable work before returning to the first member")), inp,
    el("small", { class: "hint", style: "display:block" }, t("Default 5. Stops the group from flapping between members on an unstable link.")));
  const sync = () => { node.hidden = type.value !== "fallback"; node.style.display = node.hidden ? "none" : ""; };
  type.addEventListener("change", sync); sync();
  // read: minutes (1..120), or null when the field is not shown or invalid.
  const read = () => {
    if (type.value !== "fallback") return null;
    const v = parseInt(inp.value, 10);
    return Number.isFinite(v) && v >= 1 && v <= 120 ? v : null;
  };
  return { node, read, input: inp };
}

// electionField is "Choose by" for a urltest group: delay (as always), measured download speed, or
// both. It shows only for urltest, the one type that chooses by a measurement.
function electionField(type, value) {
  const sel = el("select", {}, el("option", { value: "" }, t("Delay (latency)")),
    el("option", { value: "throughput" }, t("Download speed")),
    el("option", { value: "mixed" }, t("Both: drop the slow to answer, then the highest speed")));
  sel.value = value === "throughput" || value === "mixed" ? value : "";
  const node = el("div", { class: "field", "data-note": t("Speed is what Measure speed last found for each member; a measurement older than 24 hours is not used, and the group then chooses by delay. Applies where the router itself switches the group (KeeneticOS).") },
    el("label", {}, t("Choose by")), sel);
  const sync = () => { node.style.display = type.value === "urltest" ? "" : "none"; };
  type.addEventListener("change", sync); sync();
  return { node, read: () => (type.value === "urltest" ? sel.value : "") };
}

// The create and edit dialogs are ONE dialog (groupDialog): the review found "Make default route" in
// the create dialog and not in the edit one, members unticked by default, order arrows on groups whose
// order decides nothing, and no word that a member needs the missing proxy core until the group card
// said "Not working". Both entry points keep their names: the page and the gates call them.
function openNewGroup() { return groupDialog(null); }

// openEditGroup edits an existing failover group's settings. It re-posts the SAME group (POST
// /api/groups upserts by id) with the editable fields, preserving every other field (test config,
// etc.) verbatim so an edit never silently drops it.
function openEditGroup(g) { return groupDialog(g); }

function groupDialog(g) {
  const edit = !!g;
  if (!edit && !state.profile.endpoints.length) { toast("Add some connections first", "err"); return; }
  const name = el("input", { type: "text", value: edit ? (g.name || "") : "", placeholder: t("e.g. Europe") });
  const type = el("select", {},
    el("option", { value: "urltest" }, t("fastest")),
    el("option", { value: "fallback" }, t("in order")),
    el("option", { value: "selector" }, t("manual")));
  type.value = edit ? (g.type || "urltest") : "urltest";
  // The type is three radio cards, each with what it does (G3-05, G-09: a select hid the choice). The
  // select stays as the value holder every sync below already reads; the cards drive it.
  groupDialog.seq = (groupDialog.seq || 0) + 1;
  const typeName = "fo-type-" + groupDialog.seq;
  const TYPES = [["urltest", t("fastest"), t("The fastest working connection carries the traffic.")],
    ["fallback", t("in order"), t("The first working connection in your order carries it.")],
    ["selector", t("manual"), t("The connection you put at the top carries it; no switching.")]];
  const typeCards = el("div", { class: "fo-type-cards", role: "radiogroup", "aria-label": t("Type") },
    ...TYPES.map(([v, label, hint]) => {
      const r = el("input", { type: "radio", name: typeName, value: v });
      if (type.value === v) r.setAttribute("checked", "true");
      r.addEventListener("change", () => { if (r.checked) { type.value = v; type.dispatchEvent(new Event("change")); } });
      return el("label", { class: "fo-type-card" }, r, el("span", {}, el("b", {}, label), el("small", { class: "hint", style: "display:block" }, hint)));
    }));
  type.hidden = true;
  // One plain line under the type, following it.
  const typeHint = el("div", { class: "hint" });
  let rows;
  if (edit) {
    const have = new Set(g.members || []);
    // Current members first (in saved preference order), checked, then the remaining endpoints.
    //
    // A member is not always a connection: a group can hold another group or `direct` (the model takes
    // both). Those were left out of the list, and Save wrote back only what the list showed checked, so
    // saving without a change turned [vless-de, auto, direct] into [vless-de] (QA-149). They are listed
    // in their place, checked, and say what they are; unchecking one is how to drop it.
    const ordered = (g.members || []).map(m => findEndpoint(m) ||
      { id: m, name: nameOf(m), enabled: true, member: findGroup(m) ? "nested group" : m === "direct" ? "direct" : "" })
      .concat(state.profile.endpoints.filter(e => !have.has(e.id)));
    rows = ordered.map(e => ({ e, checked: have.has(e.id) }));
  } else {
    // A new group starts with the connections that can serve in it ticked: switched on and not known
    // to be down. Unticking is one click; finding and ticking each of them was one click per member.
    rows = state.profile.endpoints.map(e => ({ e, checked: !!e.enabled && (healthMap[e.id] || {}).state !== "down" }));
  }
  const checks = memberPicker(rows);
  const picked = () => $$("input[type=checkbox]:checked", checks).map(c => c.value);
  // Said where the members are chosen, not later on the card: a member that needs the proxy core
  // while the core is not installed cannot carry anything.
  const coreMsg = el("span", {});
  const coreWarn = el("div", { class: "hint field-warn", role: "status" }, coreMsg, " ",
    el("a", { class: "btn-link", href: "#updater", onclick: ev => { const m = ev.currentTarget.closest(".modal-backdrop"); if (m) m.remove(); } }, t("Install")));
  // One member that is no group itself: a group looks like a reserve and has none.
  const oneWarn = el("div", { class: "hint field-warn", role: "status", hidden: "" }, t("Only one connection: if it stops, there is nothing to switch to. Add a second one."));
  const syncCore = () => {
    const sb = (state.health && state.health.singbox) || {};
    const members = picked();
    oneWarn.hidden = members.length !== 1 || !!findGroup(members[0]);
    const needs = members.length > 0 && typeof foGroupNeedsCore === "function" && foGroupNeedsCore({ members }, 1);
    // Which ones, and the way out, beside the warning.
    const who = needs ? members.filter(id => foGroupNeedsCore({ members: [id] }, 1)).map(id => nameOf(id) || id) : [];
    coreMsg.textContent = needs && sb.available === false
      ? t("{0} need the proxy core (sing-box), which is not installed: this group will not work until it is.", who.join(", ")) : "";
    coreWarn.hidden = !coreMsg.textContent;
  };
  // What the member order means, for THIS type, next to the type (it used to be one footnote for all
  // three, telling an "in order" group that proxies ignore its order).
  //   fastest:  the order only breaks a tie;
  //   in order: the order decides — the first working member is used;
  //   manual:   the member at the top is the one used.
  // Only when an "in order" group really cannot keep the order — a ticked proxy member, carried by the
  // core, which has no strict-order mode — is that said, naming those members.
  const syncType = () => {
    membersLabel.textContent = type.value === "urltest" ? t("Members") : t("Members (priority order)");
    if (tuning && tuning.setType) tuning.setType(type.value);
    typeHint.textContent = type.value === "fallback" ? t("Uses the first working connection in your order: ▲/▼ decide which one.")
      : type.value === "selector" ? t("Uses the connection at the top of the list (▲/▼); it does not switch by itself.")
        : t("Uses the fastest working connection. The order only breaks a tie.");
    // Order arrows only where the order decides: a fastest group picks by measurement.
    if (checks.setOrderable) checks.setOrderable(type.value !== "urltest");
    // No "the proxy core cannot keep the order" warning any more: an in-order group the core carries is
    // a selector the daemon moves in the operator's order (server/coreorder.go), like the kernel's.
    orderWarn.hidden = true;
  };
  const orderWarn = el("div", { class: "hint field-warn", role: "status", hidden: "" });
  const membersLabel = el("label", {}, t("Members (priority order)"));
  let tuning = null;
  checks.addEventListener("change", () => {
    syncCore(); syncType();
    const fb = $$("input[type=checkbox]", checks)[0]; if (fb && fb._fieldErr) fieldError(fb, "");
  });
  type.addEventListener("change", syncType);
  syncType();
  syncCore();
  const election = electionField(type, edit ? g.election_mode : "");
  tuning = testTuningFields(edit ? g.test : undefined, { keepAbsent: edit });
  if (tuning.setType) tuning.setType(type.value);
  const defRule = ((state.profile && state.profile.rules) || []).find(r => r.default && !r.disabled);
  const wasDefault = !!(edit && defRule && defRule.outbound === g.id);
  const asDefault = el("input", { type: "checkbox" });
  if (wasDefault) asDefault.setAttribute("checked", "true");
  const allDown = allDownField(edit && g.kill_switch, type);
  const interrupt = interruptField(edit ? g : null, type);
  const failback = failbackField(edit ? g.test : null, type);

  async function save(btn) {
    const members = picked();
    if (!name.value.trim()) return typeof checkFields === "function" ? checkFields([[name, t("Name required")]]) : toast("Name required", "err");
    // Said under the member list (was a toast away from it); with no connection at all there is no box.
    const firstBox = $$("input[type=checkbox]", checks)[0];
    if (!members.length) return firstBox ? checkFields([[firstBox, t("Pick at least one member")]]) : toast(t("Pick at least one member"), "err");
    if (type.value === "fallback" && failback.read() == null) {
      return typeof checkFields === "function" ? checkFields([[failback.input, t("Enter 1 to 120 minutes")]]) : toast(t("Enter 1 to 120 minutes"), "err");
    }
    const tp = tuning.problems();
    if (tp.length) return typeof checkFields === "function" ? checkFields(tp) : toast(tp[0][1], "err");
    if (btn) { if (btn.disabled) return; btn.disabled = true; } // in-flight guard — no duplicate POST from a double-click
    let out;
    if (edit) {
      // Spread g first so unedited fields round-trip unchanged; test is rebuilt from the tuning
      // block (seeded from g.test, so untouched values round-trip and no Health field is dropped).
      out = { ...g, name: name.value.trim(), type: type.value, members, kill_switch: allDown.read(), test: tuning.read() };
      if (election.read()) out.election_mode = election.read(); else delete out.election_mode;
    } else {
      // rlUniqueId walks endpoint/group/rule/list ids so a new group whose name slugs to an existing
      // group's id gets a fresh id instead of silently OVERWRITING that group (UpsertGroup is by-id).
      const id = rlUniqueId("grp-" + name.value.trim().toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, ""));
      // kill_switch is omitted when unchecked (omitempty / false = WAN fallback when all are down).
      out = { id, name: name.value.trim(), type: type.value, members, test: tuning.read() };
      if (election.read()) out.election_mode = election.read();
      if (allDown.read()) out.kill_switch = true;
    }
    if (interrupt.read()) out.interrupt_on_switch = true; else delete out.interrupt_on_switch;
    // The failback hold is stored only for an in-order group and only when it is not the default (5),
    // so an untouched group stays byte-identical; another type keeps whatever it had.
    if (type.value === "fallback") {
      const fb = failback.read();
      if (fb && fb !== 5) out.test = Object.assign(out.test || {}, { failback_min: fb });
      else if (out.test) delete out.test.failback_min;
    }
    if (!out.test) delete out.test; // no stored test and nothing set: stays absent (U-F3)
    try {
      if (edit) await api.post("/api/groups", out, ifMatch(g)); // refused if g changed since it was loaded (QA-152)
      else await api.post("/api/groups", out);
    } catch (e) {
      if (btn) btn.disabled = false; // nothing saved — the dialog stays open for a retry
      // A name another group has is said under the name, in the operator's language.
      if (!(typeof fieldFromServer === "function" && fieldFromServer(e.message, [[/^A group named /, name], [/^the probe URL /, tuning.url], [/^the probe interval /, tuning.interval]]))) toast(e.message, "err");
      return;
    }
    back.remove(); await reread(); route();
    // Saved, not applied, as the lists and device groups say it.
    toastSavedPendingApply(edit ? out.name : t("Created {0}", out.name));
    // The default route is a separate, confirmed step (setDefault / unsetDefault name the risk and
    // the way back); the group is saved either way, so a refusal there costs nothing here.
    if (asDefault.checked && !wasDefault) await setDefault(out);
    else if (!asDefault.checked && wasDefault) await unsetDefault(out, null);
    else if (!edit) groupNextStep(out);
  }

  // No standing footnote about the order: the hint under the type says what the order means for the
  // type chosen (syncType), and the footer line only explains what is being touched.
  // The subscriptions whose servers join this group by themselves (Settings › Automation): said here,
  // where the members are, so a member that appears after a refresh is not a surprise.
  const fedBy = el("div", { class: "hint", hidden: "" });
  if (edit) api.get("/api/subscription/info").then(info => {
    const names = ((info && info.subscriptions) || []).filter(x => x.target_group === g.id).map(x => "«" + (x.name || x.source || t("Subscription")) + "»");
    if (names.length) { fedBy.textContent = t("New servers of {0} join this group by themselves.", names.join(", ")); fedBy.hidden = false; }
  }).catch(() => {});
  const notes = dialogNotes("");
  const body = notes.wire(el("div", {},
    el("div", { class: "field" }, el("label", {}, "Group name"), name),
    el("div", { class: "field" }, el("label", {}, "Type"), type, typeCards, typeHint),
    election.node,
    el("div", { class: "field" }, membersLabel, checks, oneWarn, coreWarn, orderWarn, fedBy),
    allDown.node,
    interrupt.node,
    failback.node,
    // The probe settings are folded: defaults serve almost every group (G3-05, G-09).
    el("details", { class: "fo-probe" }, el("summary", {}, t("Health check")), tuning.node),
    el("label", { class: "check", "data-note": t("Asks first: everything no list sends elsewhere then goes through this group.") },
      asDefault, el("span", {}, t("Set as default route (all traffic)")))));
  const back = modal({ title: edit ? t("Edit exit group") : "New exit group", body, fixed: true,
    footer: notes.footer(el("button", { class: "btn btn-ghost", onclick: () => back.remove() }, "Cancel"),
      el("button", { class: "btn btn-primary", onclick: (e) => save(e.currentTarget) }, edit ? "Save" : "Create")) });
}

// groupNextStep says what a new group is for, right after it exists: nothing routes through it yet.
function groupNextStep(g) {
  nextStepDialog(t("Group «{0}» created", g.name),
    t("Nothing goes through it yet. Point a routing list at it, or make it the default route for everything else."),
    [{ label: t("Open Routing"), href: "#routing" },
      { label: t("Make it the default route"), onclick: () => setDefault(g) }]);
}
