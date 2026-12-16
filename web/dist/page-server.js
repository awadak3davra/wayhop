// page-server.js — route-scoped chunk for the server page.
//
// Loaded by loadChunk() the first time that route is opened, NOT from index.html, so its bytes
// stay out of the initial payload the perf budget measures. A classic script, like app.js: these
// declarations become globals and app.js has already defined el/t/api/state by the time this runs.
//
// Everything here is reachable ONLY from this page's renderer — attributed by walking the call
// graph from every render* entry point, counting an identifier anywhere in a body (strings
// included) as a reference, so the shared set is over-estimated and this set is not.
// mono moved to app.js: page-diagnostics.js calls it too, and a chunk is loaded only when its route
// is opened — so opening Diagnostics without having visited this page first threw
// `ReferenceError: mono is not defined` and killed the whole battery render. See app.js.

function serverCard(sv) {
  const inst = (sv.installed || []);
  const meta = inst.length
    ? inst.map(p => el("span", { class: "badge proto" }, SERVER_OPT_NAME[p] || p))
    : [el("span", { class: "hint" }, t("nothing set up by WayHop yet"))];
  return el("div", { class: "card" },
    el("div", { class: "conn" },
      el("div", { class: "body" },
        el("div", { class: "name" }, sv.name || sv.host,
          sv.hardened ? el("span", { class: "pill ok pill--dot", title: t("Key-only login"), role: "img", "aria-label": t("Key-only login") }, el("span", { class: "dot" })) : null),
        el("div", { class: "sub" }, ...meta, el("span", { class: "addr" }, (sv.user || "root") + "@" + sv.host + ":" + (sv.port || 22))),
        // Only what WayHop itself did is stated: it disabled password login (hardened). Otherwise it
        // has never looked, so the card says "not checked" rather than "password login still enabled".
        // The last "Check access" answer (S4-01) is its own line, kept for this tab: a passing check by
        // password also settles "Password login", so "not checked" is dropped then.
        el("div", { class: "stats" }, sv.hardened ? el("b", {}, t("🔒 hardened — password login disabled"))
          : serverAccessPasswordOK(sv) ? null : el("span", { class: "hint" }, t("Password login: not checked")),
          serverAccessResult.has(sshSessionKey(sv)) ? null
            : (sshSession.get(sshSessionKey(sv)) || {}).verified ? el("span", { class: "hint", style: "margin-left:10px" }, t("signed in for this session"))
            : sshSession.has(sshSessionKey(sv)) ? el("span", { class: "hint", style: "margin-left:10px" }, t("sign-in entered, not checked yet")) : null),
        serverAccessLine(sv)),
      // Every row action names its object, the way Delete below already did.
      //
      // With one server there is one "Set up" and nothing to confuse it with; with four there are four
      // identical "Set up", "Secure" and "Versions" and no way to tell which box each acts on. The page
      // had never been seen with more than zero servers — no seed created one — so the duplication only
      // appeared once the stress seed started making records, and the button-names gate found it
      // immediately. Same shape as AUD-01: visible label unchanged, accessible name carries the object.
      el("div", { class: "acts" }, ...serverActs(sv))),
    serverJustAdded === sv.id ? serverNextNote(sv) : null);
}

// serverStep: the next recommended step for this server's state (S3-01, S-04). Without a sign-in the
// server accepted, check access; signed in but still taking passwords, secure it; secured, set up VPN.
function serverStep(sv) {
  if (sv.hardened) return "setup";
  const known = sshSession.get(sshSessionKey(sv));
  return known && known.verified ? "secure" : "access";
}
// serverActs: the step is the one primary button, the other two routine actions sit beside it, and
// Versions and Delete are under "More" (a red Delete among routine actions read as one of them).
function serverActs(sv) {
  const who = sv.name || sv.host || sv.id;
  const step = serverStep(sv);
  const btn = (key, label, fn) => el("button", { class: "btn btn-sm" + (key === step ? " btn-primary" : ""),
    "aria-label": label + " " + who, onclick: () => fn(sv) }, label);
  const access = btn("access", t("Check access"), checkAccess);
  const secure = btn("secure", sv.hardened ? t("Re-key") : t("Secure"), openHarden);
  const setup = btn("setup", t("Set up VPN"), openProvision);
  const order = step === "access" ? [access, secure, setup] : step === "secure" ? [secure, setup, access] : [setup, secure, access];
  return [...order, foMoreMenu(who,
    el("button", { class: "btn", "aria-label": t("Versions") + " " + who, onclick: () => openVersions(sv) }, t("Versions")),
    el("button", { class: "btn btn-danger", "aria-label": t("Delete") + " " + who, onclick: () => delServer(sv) }, t("Delete")))];
}
// After Add, the new server's card says what comes next, in place of a dialog over the page (S3-01).
let serverJustAdded = null;
function serverNextNote(sv) {
  const known = sshSession.get(sshSessionKey(sv));
  return el("div", { class: "conn-next", role: "status", style: "margin-top:10px" },
    el("div", { class: "conn-next-t" }, t("“{0}” is saved.", sv.name || sv.host)),
    el("div", { class: "hint" }, known
      ? t("Next: check access with the sign-in you entered, then secure it so only a key can sign in.")
      : t("No password or key was entered, so nothing has signed in to it yet. Check access first: WayHop asks for the sign-in once and keeps it in this browser tab.")),
    el("div", { class: "conn-next-acts" },
      el("button", { class: "btn btn-sm btn-ghost", type: "button", onclick: ev => { serverJustAdded = null; ev.currentTarget.closest(".conn-next").remove(); } }, t("Close"))));
}

// serverAccessResult keeps, for this browser tab only, the last "Check access" answer per server:
// { ok, user, mode, at, error }. Nothing secret is in it, and nothing goes to the router.
const serverAccessResult = new Map();
function serverAccessPasswordOK(sv) {
  const r = serverAccessResult.get(sshSessionKey(sv));
  return !!(r && r.ok && r.mode === "password");
}
function serverAccessLine(sv) {
  const r = serverAccessResult.get(sshSessionKey(sv));
  if (!r) return null;
  const at = new Date(r.at).toLocaleTimeString(lang(), { hour: "2-digit", minute: "2-digit" });
  if (r.ok) {
    return el("div", { class: "stats", role: "status" }, el("span", { class: "pill ok" }, t("Access works")), " ",
      el("span", {}, (r.mode === "key" ? t("{0} by SSH key, {1}", r.user, at) : t("{0} by password, {1}", r.user, at))));
  }
  return el("div", { class: "stats", role: "status" }, el("span", { class: "pill err" }, t("No access")), " ",
    el("span", {}, t("{0}, {1}", r.error || t("could not sign in"), at)));
}

async function delServer(sv) {
  if (!await modalConfirm(t("Remove “{0}” from your servers list? The server itself is not touched.", sv.name || sv.host),
    { danger: true, title: t("Remove server {0}?", sv.name || sv.host), okLabel: t("Remove «{0}» from the list", sv.name || sv.host) })) return;
  const name = sv.name || sv.host;
  // The record as the list gave it: POST /api/servers stores every field it is sent (id, installed,
  // hardened, note, created_at, last_job), so Undo puts back the same record (S4-02).
  const snap = { id: sv.id, name: sv.name, host: sv.host, port: sv.port, user: sv.user, installed: sv.installed || [],
    hardened: !!sv.hardened, note: sv.note || "", created_at: sv.created_at || "", last_job: sv.last_job || "" };
  try {
    await api.del("/api/servers/" + encodeURIComponent(sv.id));
    toast(t("{0} deleted", name), "ok", { label: t("Undo"), onclick: async () => {
      try { await api.post("/api/servers", snap); toast(t("{0} restored", name), "ok"); route(); }
      catch (err) { toast(t("Could not restore {0}: {1}", name, err.message), "err"); }
    } });
    route();
  }
  catch (e) { toast(e.message, "err"); }
}

// sshSession remembers, for THIS browser tab only, how each server was signed in to last (password or
// key, and the secret), so Set up, Secure and Versions do not ask again one after another. It is a
// variable in memory: never sent anywhere but the request it is for, never written to storage, gone
// on reload or sign-out. Saved only after the server accepted it (a finished job), never on typing.
const sshSession = new Map();
function sshSessionKey(sv) { return sv ? (sv.id || ((sv.user || "root") + "@" + sv.host + ":" + (sv.port || 22))) : ""; }

// Reusable SSH-credentials block (host/port/user + password|key tabs). Never stored on the router.
function credsBlock(sv) {
  const host = el("input", { type: "text", value: (sv && sv.host) || "", placeholder: t("{0} or {1}", "203.0.113.10", "vps.example.com") });
  const port = el("input", { type: "number", value: String((sv && sv.port) || 22) });
  const user = el("input", { type: "text", value: (sv && sv.user) || "root" });
  const pw = el("input", { type: "password", placeholder: t("SSH password") });
  const key = el("textarea", { placeholder: "-----BEGIN OPENSSH PRIVATE KEY-----", style: "min-height:80px" });
  const pwWrap = el("div", { class: "field", id: "creds-panel-pw", role: "tabpanel", "aria-labelledby": "creds-tab-pw" }, el("label", {}, t("Password")), pw);
  const keyWrap = el("div", { class: "field", id: "creds-panel-key", role: "tabpanel", "aria-labelledby": "creds-tab-key", style: "display:none" }, el("label", {}, t("SSH private key (paste)")), key);
  let mode = "password";
  // Proper ARIA tab pattern (role=tab/tablist + aria-selected + aria-controls + roving tabindex + arrow-key nav),
  // mirroring the Add-connection tabs — so a screen-reader user hears which credential method is selected and that
  // the panel changed, instead of two generic role=button controls.
  const pwTab = el("div", { class: "tab active", id: "creds-tab-pw", role: "tab", "aria-selected": "true", "aria-controls": "creds-panel-pw", tabindex: "0" }, t("Password"));
  const keyTab = el("div", { class: "tab", id: "creds-tab-key", role: "tab", "aria-selected": "false", "aria-controls": "creds-panel-key", tabindex: "-1" }, t("SSH key"));
  const showMode = (m) => {
    mode = m; const isPw = m === "password";
    pwTab.classList.toggle("active", isPw); keyTab.classList.toggle("active", !isPw);
    pwTab.setAttribute("aria-selected", isPw ? "true" : "false"); keyTab.setAttribute("aria-selected", isPw ? "false" : "true");
    pwTab.tabIndex = isPw ? 0 : -1; keyTab.tabIndex = isPw ? -1 : 0;
    pwWrap.style.display = isPw ? "" : "none"; keyWrap.style.display = isPw ? "none" : "";
  };
  const wireCredTab = (tab, m, other) => {
    tab.addEventListener("click", () => { showMode(m); tab.focus(); });
    tab.addEventListener("keydown", ev => {
      if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); showMode(m); }
      else if (ev.key === "ArrowRight" || ev.key === "ArrowLeft") { ev.preventDefault(); showMode(m === "password" ? "key" : "password"); other.focus(); }
    });
  };
  wireCredTab(pwTab, "password", keyTab);
  wireCredTab(keyTab, "key", pwTab);
  // Signed in earlier in this tab: the same method and secret are filled in, and the dialog says so.
  const known = sv ? sshSession.get(sshSessionKey(sv)) : null;
  const sessionNote = el("div", { class: "hint" });
  // What is typed is kept for this tab at once, checked or not: the field promises "the next action
  // does not ask again", and keeping it only after a finished job broke that promise whenever the
  // first dialog was closed before running anything (the review: Set up, typed, closed; Secure asked
  // again). A sign-in the server has not accepted yet is said to be unchecked.
  const keepTyped = () => {
    if (!sv) return;
    const secret = mode === "password" ? pw.value : key.value;
    const k = sshSessionKey(sv), prev = sshSession.get(k);
    if (!secret) { if (prev && !prev.verified) sshSession.delete(k); return; }
    if (prev && prev.mode === mode && (mode === "password" ? prev.password : prev.key) === secret) return;
    sshSession.set(k, { mode, password: mode === "password" ? secret : "", key: mode === "key" ? secret : "", verified: false });
  };
  pw.addEventListener("input", keepTyped);
  key.addEventListener("input", keepTyped);
  if (known) {
    showMode(known.mode);
    if (known.mode === "key") key.value = known.key; else pw.value = known.password;
    sessionNote.append(known.verified === false
      ? (known.mode === "key" ? t("Using the SSH key entered earlier in this tab (not checked yet).") : t("Using the password entered earlier in this tab (not checked yet)."))
      : (known.mode === "key" ? t("Using the SSH key from earlier in this session.") : t("Using the password from earlier in this session.")));
  } else sessionNote.hidden = true;
  // One statement about the sign-in everywhere (S3-03), with the way to drop it at once.
  const forget = el("button", { class: "btn-link", type: "button", onclick: () => {
    if (sv) sshSession.delete(sshSessionKey(sv)); pw.value = ""; key.value = ""; sessionNote.hidden = true; pw.focus();
  } }, t("Forget it"));
  const node = el("div", { "data-on-discard": "" },
    el("div", { style: "display:flex;gap:12px;flex-wrap:wrap" },
      el("div", { class: "field", style: "flex:2;min-width:0" }, el("label", {}, t("Host / IP")), host),
      el("div", { class: "field", style: "flex:1;min-width:0" }, el("label", {}, t("SSH port")), port)),
    el("div", { class: "field" }, el("label", {}, t("SSH user")), user),
    el("div", { class: "tabs", role: "tablist" }, pwTab, keyTab), pwWrap, keyWrap, sessionNote,
    el("div", { class: "hint lock" }, t("🔒 Not stored on the router; this browser tab keeps it until you reload."), " ", forget));
  // A dialog closed without acting takes back what was typed into it and not yet accepted by the
  // server: the sign-in this tab had before the dialog opened is what stays (modal userClose).
  node._onDiscard = () => {
    if (!sv) return;
    const k = sshSessionKey(sv), cur = sshSession.get(k);
    if (cur && cur.verified) return;
    if (known) sshSession.set(k, known); else sshSession.delete(k);
  };
  // checks: the address fields as [input, message] pairs for checkFields(); withSecret adds the
  // password or key the chosen sign-in needs (an action that logs in cannot run without it).
  const checks = (withSecret) => {
    const pv = port.value.trim(), pn = Number(pv);
    // The daemon's own shape for both (netdiag.ValidTarget): no leading "-", so neither reads as an
    // ssh option. A user it refused ("ro ot", "root@x") was its English words in a toast.
    const shape = v => /^[A-Za-z0-9._:[\]][A-Za-z0-9._:[\]-]{0,252}$/.test(v);
    const uv = user.value.trim();
    const out = [
      // The shape at the field: the daemon's refusal of "bad host!!" came back as a toast, field unmarked.
      [host, !host.value.trim() ? t("Enter the server address.")
        : shape(host.value.trim()) ? "" : t("Enter a host name or an IP address, with no options or spaces.")],
      [port, !pv || (Number.isInteger(pn) && pn >= 1 && pn <= 65535) ? "" : t("Enter a port between 1 and 65535.")],
      [user, !uv ? t("Enter the user name.") : shape(uv) ? "" : t("Enter a user name of letters, digits, dots, dashes or underscores, without @ or spaces.")],
    ];
    if (withSecret) out.push(mode === "password" ? [pw, pw.value ? "" : t("Enter the SSH password.")] : [key, key.value.trim() ? "" : t("Paste the SSH private key.")]);
    return out;
  };
  const get = () => ({ host: host.value.trim(), port: parseInt(port.value, 10) || 22, user: user.value.trim(), password: mode === "password" ? pw.value : "", key: mode === "key" ? key.value : "" });
  // remember: the server accepted this sign-in (a job finished). override replaces it, e.g. with the
  // key a lockdown just made the only way in.
  const remember = (override) => {
    if (!sv) return;
    const cr = get();
    sshSession.set(sshSessionKey(sv), Object.assign({ verified: true }, override || { mode, password: cr.password, key: cr.key }));
  };
  // hasSecret: a password or key is filled in for the chosen sign-in.
  const hasSecret = () => !!(mode === "password" ? pw.value : key.value.trim());
  // focusFirstEmpty: the dialog opens on the first field still to fill (S3-02: it focused the filled
  // Host, so typing the password went into the address). Called once the dialog is on screen.
  const focusFirstEmpty = () => setTimeout(() => { const f = checks(true).find(([, m]) => m); if (f && f[0].isConnected) f[0].focus(); }, 0);
  return { node, checks, get, remember, hasSecret, focusFirstEmpty };
}

// Setup-options picker — the list of what WayHop can install, with details.
// Recommended protocols (the suggested defaults) are surfaced first; the rest are
// grouped under "Also available". A single self-signed-TLS caveat is shown once for
// the group of protocols whose option data says they use a self-signed certificate.
async function optionPicker(preselect) {
  if (!serverOptionsCache) { try { serverOptionsCache = await api.get("/api/server/options"); } catch (_) { serverOptionsCache = []; } }
  const opts = serverOptionsCache || [];
  const inputs = {};
  const wrap = el("div", {});

  const isOn = o => (preselect && preselect.length) ? preselect.includes(o.id) : o.recommended;
  const addGroup = (label, list, sub) => {
    if (!list.length) return;
    wrap.appendChild(el("div", { class: "hint", style: "margin:2px 0 8px;font-weight:600;color:var(--ink-2)" },
      label, sub ? el("span", { style: "font-weight:400;margin-left:6px" }, sub) : null));
    const grid = el("div", { class: "install-grid", style: "margin-bottom:14px" });
    list.forEach(o => {
      const { cb, card } = protoCard(o, isOn(o));
      inputs[o.id] = cb;
      grid.appendChild(card);
    });
    wrap.appendChild(grid);
  };

  const recommended = opts.filter(o => o.recommended);
  const others = opts.filter(o => !o.recommended);

  addGroup(t("Recommended"), recommended, t("— suggested defaults, hardest to detect"));

  // One shared caveat for the self-signed-TLS protocols (driven by option data, not
  // by hard-coded names), placed just above the group that contains them. When there
  // are no recommended protocols, the self-signed ones may sit in "Available", so key
  // the caveat off whichever list will actually be rendered as "others".
  if (others.some(usesSelfSignedTLS)) {
    wrap.appendChild(el("div", { class: "card", style: "margin:0 0 12px;padding:10px 12px;border-left:3px solid var(--warn)" },
      el("div", { class: "hint", style: "color:var(--ink-2);line-height:1.5" },
        el("b", { style: "color:var(--warn)" }, t("Self-signed TLS")),
        " " + t("— the protocols tagged below provision with a self-signed certificate. That's fine for personal use; for active-probing resistance, bring your own domain + a real cert."))));
  }

  // Group the rest under "Also available" — or just "Available" when there were no
  // recommended ones to contrast against, so the label never reads oddly.
  addGroup(recommended.length ? t("Also available") : t("Available"), others);

  return { node: wrap, get: () => Object.keys(inputs).filter(id => inputs[id].checked) };
}

// Smart console: polls a job and renders steps (✓/✗/…/∅) + a verbose log.
function smartConsole() {
  const steps = el("div", { class: "wr-steps" });
  const log = el("pre", { class: "wr-console" });
  const logBox = el("details", { class: "wr-logbox" }, el("summary", { class: "hint" }, t("verbose log")), log);
  const node = el("div", { style: "margin-top:14px;display:none" }, steps, logBox);
  let timer = null, stopped = false;
  const ICON = { ok: "✓", error: "✗", skipped: "∅", running: "…" };
  const CLS = { ok: "ok", error: "err", skipped: "muted", running: "run" };
  function paint(v) {
    steps.innerHTML = "";
    (v.steps || []).forEach(st => {
      steps.appendChild(el("div", { class: "wr-step " + (CLS[st.state] || "run") },
        el("span", { class: "ic" }, ICON[st.state] || "…"),
        el("div", {},
          el("div", { class: "nm" }, t(st.name) + (st.detail ? " — " + t(st.detail) : "")),
          st.hint ? el("div", { class: "err-hint" }, t(st.hint)) : null)));
    });
    log.textContent = (v.console || []).join("\n");
    log.scrollTop = log.scrollHeight;
  }
  async function run(jobId, onDone) {
    if (timer !== null) { clearInterval(timer); timer = null; } // clear any leftover timer from a prior job
    stopped = false; // reset so a SECOND job (re-run / next step) resumes polling — else it froze on the first snapshot and onDone never fired
    node.style.display = "";
    let fails = 0;
    const poll = async () => {
      if (!document.body.contains(node)) { stop(); return; } // modal closed
      try {
        const v = await api.get("/api/server/job/" + jobId);
        fails = 0;
        paint(v);
        if (v.done) { stop(); if (onDone) onDone(v); }
      } catch (_) {
        // Tolerate transient fetch failures (flaky router link): only give up after several in a row —
        // otherwise a single blip permanently freezes the console and onDone never fires.
        if (++fails >= 5) {
          stop();
          // Surface the give-up so the caller's onDone re-enables its action button (every caller
          // keys off v.ok and re-enables in onDone) and toasts the failure — otherwise the button
          // stays disabled forever and the console freezes on its last snapshot. A synthetic terminal
          // value keeps the onDone contract (done + ok=false).
          if (onDone) onDone({ ok: false, done: true });
        }
      }
    };
    await poll();
    // stopped may be true if the job finished (or errored) during the first poll;
    // only start the repeating timer when the job is still in progress.
    if (!stopped) timer = setInterval(poll, 600);
  }
  function stop() { if (timer !== null) { clearInterval(timer); timer = null; } stopped = true; }
  return { node, run, stop };
}

function downloadText(filename, text) {
  const blob = new Blob([text], { type: "application/octet-stream" });
  const url = URL.createObjectURL(blob);
  const a = el("a", { href: url, download: filename });
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

function openAddServer() {
  const name = el("input", { type: "text", placeholder: t("e.g. {0}", "NL VPS") });
  const c = credsBlock(null);
  const save = el("button", { class: "btn btn-primary" }, t("Add"));
  const back = modal({
    title: t("Add a server"),
    body: el("div", {}, el("div", { class: "field" }, el("label", {}, t("Name (optional)")), name), c.node),
    footer: save,
  });
  save.addEventListener("click", async () => {
    const cr = c.get();
    // Written under the field (and focus moved there), not a toast that sat beside "Server saved".
    if (!checkFields(c.checks(false))) return;
    try {
      const rec = { name: name.value.trim(), host: cr.host, port: cr.port, user: cr.user };
      let sv;
      try { sv = await api.post("/api/servers", rec); }
      catch (e) {
        // A server for this host:port is already saved: the add replaces it only when the operator says so.
        if (e.status !== 409 || !e.data || e.data.code !== "SERVER_EXISTS") throw e;
        const ex = e.data.existing || {};
        const hp = String(cr.host).includes(":") ? "[" + cr.host + "]:" + cr.port : cr.host + ":" + cr.port;
        if (!await modalConfirm(t("A server for {0} already exists ({1}). Replace it?", hp, ex.name || ex.host || ""),
          { title: t("Replace server {0}?", ex.name || hp), okLabel: t("Replace") })) return;
        sv = await api.post("/api/servers?replace=1", rec);
      }
      // The password or key typed here is kept for this tab (never sent to the router's storage), so
      // the next step — checking the sign-in, then securing — runs without asking for it again.
      if (c.hasSecret()) sshSession.set(sshSessionKey(sv), { mode: cr.key ? "key" : "password", password: cr.password, key: cr.key, verified: false });
      // The new card says what comes next (serverNextNote) and has that step as its primary button;
      // a dialog with four buttons over the page used to (S3-01).
      serverJustAdded = sv.id;
      back.remove(); route();
    } catch (e) { toast(e.message, "err"); }
  });
}

// checkAccess signs in to the server over SSH once (the version check is the lightest job that does)
// and says whether it worked. With a sign-in kept for this tab it starts at once; without one it asks
// for it here. A success makes the kept sign-in "checked" and offers to secure the server.
function checkAccess(sv) {
  const c = credsBlock(sv);
  const con = smartConsole();
  const go = el("button", { class: "btn btn-primary" }, t("Check access"));
  const verdict = el("div", { class: "hint", role: "status", style: "margin-top:10px" });
  const next = el("button", { class: "btn", style: "display:none" }, "🔒 " + t("Secure it"));
  const back = modal({
    title: t("Check access to {0}", sv.name || sv.host),
    body: el("div", {}, c.node, con.node, verdict),
    footer: el("div", { style: "display:flex;gap:10px;flex-wrap:wrap" }, next, go),
  });
  c.focusFirstEmpty();
  next.onclick = () => { back.remove(); openHarden(sv); };
  const run = async () => {
    if (!checkFields(c.checks(true))) return;
    go.disabled = true; go.textContent = t("Signing in…");
    verdict.className = "hint"; verdict.textContent = t("Signing in to {0}…", sv.host);
    try {
      const r = await api.post("/api/server/check-versions", { server_id: sv.id, ...c.get() });
      con.run(r.job_id, v => {
        go.disabled = false; go.textContent = t("Check again");
        const cred = c.get() || {};
        serverAccessResult.set(sshSessionKey(sv), { ok: !!v.ok, user: cred.user || sv.user || "root",
          mode: cred.key ? "key" : "password", at: Date.now(),
          error: v.ok ? "" : t("could not sign in: check the address, user and password or key") });
        if (v.ok) {
          c.remember();
          verdict.textContent = t("Signed in to {0}: access works.", sv.host);
          next.style.display = "";
          next.className = "btn btn-primary"; go.className = "btn";
          route();
        } else {
          verdict.className = "hint upd-err";
          verdict.textContent = t("Could not sign in to {0}: check the address, user and password or key. The console below says where it stopped.", sv.host);
        }
      });
    } catch (e) {
      go.disabled = false; go.textContent = t("Check access");
      verdict.className = "hint upd-err"; verdict.replaceChildren(errNode(e.message));
    }
  };
  go.addEventListener("click", run);
  if (sshSession.has(sshSessionKey(sv))) run();
}

async function openProvision(sv) {
  const c = credsBlock(sv);
  const picker = await optionPicker(sv && sv.installed);
  const con = smartConsole();
  const runBtn = el("button", { class: "btn btn-primary" }, t("Set up"));
  const previewBtn = el("button", { class: "btn btn-sm" }, t("Preview script"));
  const checkBtn = el("button", { class: "btn btn-sm" }, t("Check reachability"));
  // The answer has to survive being looked away from. This probe takes about 12 seconds against a
  // dead host (see below), and it reported ONLY through a toast — which expires. Measured on the
  // demo against 203.0.113.10: press, wait, and by the time the verdict arrives and fades there is
  // nothing on the dialog saying whether the host answered. The toast stays (it is the page-level
  // half and survives a re-render); this is the half that stays put.
  const checkOut = el("span", { class: "hint", style: "align-self:center" });
  const linksOut = el("div", {}); // links a run hands back for people (MTProto's tg://proxy)
  // Three steps, one screen each (S3-04, S-05): sign-in, what to set up, then the script and the run.
  // It was one long dialog with the protocol catalogue between the sign-in and the button.
  const STEPS = [t("Access"), t("What to set up"), t("Script and install")];
  const panes = [
    el("div", {}, c.node, el("div", { style: "display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-top:8px" }, checkBtn, checkOut)),
    el("div", { hidden: "" }, picker.node),
    el("div", { hidden: "" }, el("div", { class: "hint", style: "margin-bottom:8px" }, t("WayHop signs in, runs the install script and adds the client to Connections. Preview the script first if you want to read it.")),
      el("div", { style: "display:flex;gap:10px;flex-wrap:wrap" }, previewBtn), con.node, linksOut),
  ];
  const stepper = el("ol", { class: "wiz-steps", "aria-label": t("Steps") });
  const backBtn = el("button", { class: "btn", type: "button" }, t("Back"));
  const nextBtn = el("button", { class: "btn btn-primary", type: "button" }, t("Next"));
  let step = 0;
  const show = n => {
    step = n;
    panes.forEach((p, i) => { p.hidden = i !== n; });
    stepper.replaceChildren(...STEPS.map((label, i) => el("li", { class: i === n ? "on" : i < n ? "done" : "", "aria-current": i === n ? "step" : null }, (i + 1) + ". " + label)));
    backBtn.hidden = n === 0;
    nextBtn.hidden = n === STEPS.length - 1;
    runBtn.hidden = n !== STEPS.length - 1;
  };
  backBtn.addEventListener("click", () => show(Math.max(0, step - 1)));
  nextBtn.addEventListener("click", () => {
    // Each step checks what it asked for before the next one opens.
    if (step === 0 && !checkFields(c.checks(true))) return;
    if (step === 1 && !picker.get().length) return toast(t("Pick at least one option"), "err");
    show(step + 1);
  });
  const back = modal({
    title: t("Set up {0}", (sv && (sv.name || sv.host)) || t("server")),
    body: el("div", {}, stepper, ...panes),
    footer: el("div", { style: "display:flex;gap:10px;flex-wrap:wrap;justify-content:flex-end" }, backBtn, nextBtn, runBtn),
  });
  show(0);
  c.focusFirstEmpty();
  checkBtn.addEventListener("click", async () => {
    const cr = c.get();
    if (!checkFields(c.checks(false).slice(0, 2))) return; // address and port, written under the field
    // A dead host answers this in about 12 seconds (ping timeout plus the TCP connect), and for all
    // that time the only sign of life was a greyed button. runBtn one handler below already says
    // "Working…" for the same reason; the slower of the two was the silent one. Measured against the
    // fixture's 198.51.100.21: 11.6s to "unreachable".
    const checkLabel = checkBtn.textContent;
    checkBtn.disabled = true;
    checkBtn.textContent = t("Checking…");
    checkOut.className = "hint";
    // The seconds count up beside the button, and the wait has a deadline: past it the dialog says
    // the host did not answer instead of sitting on "Checking…".
    const started = Date.now();
    const tick = () => { checkOut.textContent = t("Checking {0}:{1}… {2} s", cr.host, cr.port, Math.round((Date.now() - started) / 1000)); };
    tick();
    const timer = setInterval(tick, 1000);
    const CHECK_DEADLINE_MS = 25000;
    try {
      const r = await Promise.race([api.post("/api/server/check", { host: cr.host, port: cr.port }),
        new Promise((_, rej) => setTimeout(() => rej(new Error(t("No answer in {0} s: SSH port {1} on {2} does not answer.", CHECK_DEADLINE_MS / 1000, cr.port, cr.host))), CHECK_DEADLINE_MS))]);
      const verdict = r.reachable
        ? t("{0} — ping {1}, SSH port {2} {3}", t("✓ reachable"), r.ping_ok ? t("{0} ms", r.ping_ms != null ? Math.round(r.ping_ms) : "?") : t("no reply"), r.port, r.port_open ? t("open") : t("closed"))
        : t("✗ SSH port {0} on {1} does not answer, and the host does not reply to ping.", r.port, cr.host);
      checkOut.textContent = verdict;
      checkOut.className = "hint" + (r.reachable ? "" : " upd-err");
    } catch (e) { checkOut.replaceChildren(errNode(e.message)); checkOut.className = "hint upd-err"; } finally { clearInterval(timer); checkBtn.disabled = false; checkBtn.textContent = checkLabel; }
  });
  previewBtn.addEventListener("click", async () => {
    const opts = picker.get(); if (!opts.length) return toast(t("Pick at least one option"), "err");
    try { const r = await api.post("/api/server/script", { protocols: opts, host: c.get().host }); modal({ title: t("Install script (review)"), body: mono(r.script) }); }
    catch (e) { toast(e.message, "err"); }
  });
  runBtn.addEventListener("click", async () => {
    const cr = c.get(), opts = picker.get();
    if (!checkFields(c.checks(true))) return; // this step signs in over SSH: the password or key is asked here
    if (!opts.length) return toast(t("Pick at least one option"), "err");
    runBtn.disabled = true; runBtn.textContent = t("Working…");
    try {
      const r = await api.post("/api/server/provision", { server_id: sv && sv.id, name: sv && sv.name, ...cr, protocols: opts });
      con.run(r.job_id, v => {
        runBtn.disabled = false; runBtn.textContent = t("Set up again");
        if (v.ok) c.remember(); // signed in: Secure and Versions will not ask again in this tab
        // A run that delivered SOME of what was asked for used to render as plain success: ok is
        // true as soon as one protocol comes up, so "ask for three, get one" read as Done.
        const res = v.result || {};
        const req = (res.requested_protocols || []).length;
        const got = (res.provisioned_protocols || []).length;
        const links = res.share_links || [];
        if (v.ok && res.partial) {
          toast(t("Partly set up — {0} of {1} ready, the rest failed. See the console.", got, req), "err");
        } else if (v.ok) toast(links.length && !(res.added_endpoints || []).length ? t("Done — the link is below") : t("Done — client added to Connections"), "ok");
        else toast(t("Finished with errors — see console"), "err");
        // A tg://proxy link is for a phone, not a connection: shown here, with its code, and nowhere else.
        linksOut.innerHTML = "";
        links.forEach(l => {
          const field = el("input", { type: "text", readonly: "true", value: l.link, "aria-label": l.name, style: "font-family:var(--mono);font-size:12px;flex:1;min-width:0" });
          linksOut.appendChild(el("div", { class: "card", style: "margin-top:12px" },
            el("div", { class: "card-title", style: "margin-bottom:6px" }, l.name),
            el("div", { class: "hint", style: "margin-bottom:8px" }, t("Open it on the phone: scan the code, or copy the link into Telegram.")),
            l.qr_svg ? el("img", { src: "data:image/svg+xml;charset=utf-8," + encodeURIComponent(l.qr_svg), alt: t("QR code of the link"), width: "164", height: "164" }) : "",
            el("div", { style: "display:flex;gap:8px;margin-top:8px" }, field,
              el("button", { class: "btn btn-sm", onclick: () => copyText(l.link) }, t("Copy")))));
        });
        // Below the protocol list and the console: bring it into view, or "the link is below" points nowhere.
        if (links.length) linksOut.scrollIntoView({ block: "nearest" });
      });
    } catch (e) { runBtn.disabled = false; runBtn.textContent = t("Set up"); toast(e.message, "err"); }
  });
}

async function openHarden(sv) {
  const c = credsBlock(sv);
  const con = smartConsole();
  let installedKey = null, keyFile = "wr-key";
  const genBtn = el("button", { class: "btn btn-primary" }, t("Generate & install key"));
  const dlBtn = el("button", { class: "btn btn-sm", style: "display:none" }, "⤓ " + t("Download key"));
  const savedCb = el("input", { type: "checkbox" });
  const savedWrap = el("label", { class: "check", style: "display:none" }, savedCb, el("span", {}, t("I've downloaded the key and can log in with it")));
  const lockBtn = el("button", { class: "btn btn-danger", style: "display:none;margin-top:10px" }, t("Disable password login"));
  const back = modal({
    title: t("Secure {0}", (sv && (sv.name || sv.host)) || t("server")),
    body: el("div", {}, c.node,
      el("div", { class: "hint", style: "margin-top:6px" }, t("Step 1 installs a fresh SSH key and lets you download it. Step 2 (optional) disables password login so only the key works — do this only after you've saved and tested the key; it's your only way back in.")),
      con.node,
      el("div", { style: "margin-top:12px;display:flex;gap:12px;align-items:center;flex-wrap:wrap" }, dlBtn, savedWrap),
      lockBtn),
    footer: genBtn,
  });
  genBtn.addEventListener("click", async () => {
    const cr = c.get();
    if (!checkFields(c.checks(true))) return; // signs in over SSH: the password or key is asked here
    genBtn.disabled = true; genBtn.textContent = t("Working…");
    try {
      const r = await api.post("/api/server/harden/keys", { server_id: sv && sv.id, ...cr });
      con.run(r.job_id, v => {
        genBtn.disabled = false; genBtn.textContent = t("Re-generate key");
        if (v.ok && v.result && v.result.private_key) {
          installedKey = v.result.private_key; keyFile = v.result.filename || "wr-key";
          c.remember();
          dlBtn.style.display = ""; savedWrap.style.display = "inline-flex";
          dlBtn.onclick = () => downloadText(keyFile, installedKey);
          toast(t("Key installed — download it now"), "ok");
        } else toast(t("Key install failed — see console"), "err");
      });
    } catch (e) { genBtn.disabled = false; genBtn.textContent = t("Generate & install key"); toast(e.message, "err"); }
  });
  savedCb.addEventListener("change", () => { lockBtn.style.display = savedCb.checked ? "" : "none"; });
  lockBtn.addEventListener("click", async () => {
    if (!installedKey) return toast(t("Generate a key first"), "err");
    if (!await modalConfirm(t("Disable password login on {0}?\n\nMake sure you downloaded the key and it works — afterwards only the key can log in.", sv ? sv.host : t("this server")),
      { danger: true, title: t("Disable password login?"), okLabel: t("Disable password login") })) return;
    lockBtn.disabled = true; lockBtn.textContent = t("Working…");
    try {
      const cr = c.get();
      const r = await api.post("/api/server/harden/lockdown", { server_id: sv && sv.id, host: cr.host, port: cr.port, user: cr.user, key: installedKey });
      con.run(r.job_id, v => {
        lockBtn.disabled = false; lockBtn.textContent = t("Disable password login");
        // From now on only the new key signs in, so that is what this tab remembers.
        if (v.ok) { c.remember({ mode: "key", password: "", key: installedKey }); toast(t("Server hardened — key-only login"), "ok"); back.remove(); route(); }
        else toast(t("Lockdown failed — password login unchanged"), "err");
      });
    } catch (e) { lockBtn.disabled = false; lockBtn.textContent = t("Disable password login"); toast(e.message, "err"); }
  });
}

function renderVersionTable(box, result, sv, c, con) {
  box.innerHTML = "";
  const binaries = result && result.binaries;
  // Rendered on the job-done callback — AFTER route()/modal() i18nApply — so these
  // strings must go through t() explicitly to localize (i18nApply won't revisit them).
  if (result && result.arch) box.appendChild(el("div", { class: "hint", style: "margin-bottom:var(--sp-2)" }, t("architecture: {0}", result.arch)));
  if (result && result.curl === false) box.appendChild(el("div", { class: "hint", style: "color:var(--warn);margin-bottom:var(--sp-2)" }, t("⚠ curl not found on the server — sing-box binary updates require curl (apt install curl)")));
  if (!binaries || !binaries.length) { box.appendChild(el("div", { class: "hint" }, t("No managed binaries found on this server."))); return; }
  const th = lbl => el("th", { style: "padding:8px 10px;text-align:left;border-bottom:1px solid var(--divider)" }, t(lbl));
  const table = el("table", { class: "rm-table" },
    el("thead", {}, el("tr", {}, th("Binary"), th("Installed"), th("Latest"), th(""))),
    el("tbody", {}, ...binaries.map(b => {
      const avail = !!b.update_available;
      const latest = b.managed === "apt" ? t("apt-managed") : (b.latest || (b.latest_error ? t("unknown") : "—"));
      const status = avail
        ? el("span", { class: "badge badge-ok" }, t("update → {0}", b.latest))
        : (b.managed === "apt" ? el("span", { class: "hint" }, t("via apt"))
          : el("span", { class: "pill muted" }, el("span", { class: "dot" }), b.latest_error ? t("check failed") : t("up to date")));
      const curlOk = result && result.curl !== false;
      let act = null;
      if (b.managed === "github" && avail) act = curlOk
        ? el("button", { class: "btn btn-primary btn-sm", onclick: (e) => updateBinary(sv, c, con, b, b.latest_tag || b.latest, e.currentTarget) }, t("Update"))
        : el("button", { class: "btn btn-primary btn-sm", disabled: true, title: t("curl not found on the server — install curl first (apt install curl)") }, t("Update"));
      else if (b.managed === "apt") act = el("button", { class: "btn btn-sm", onclick: (e) => updateBinary(sv, c, con, b, "", e.currentTarget) }, t("apt upgrade"));
      return el("tr", {},
        el("td", { "data-label": t("Binary") }, b.name),
        el("td", { "data-label": t("Installed") }, b.installed || "?"),
        el("td", { "data-label": t("Latest") }, latest),
        el("td", { "data-label": "", class: "rm-r" }, el("div", { style: "display:flex;gap:8px;align-items:center;justify-content:flex-end;flex-wrap:wrap" }, status, act)));
    })));
  box.appendChild(table);
}

async function updateBinary(sv, c, con, b, version, btn) {
  if (btn && btn.disabled) return; // in-flight guard — this restarts the remote service; no double-submit
  const what = b.managed === "apt" ? t("{0} via apt upgrade", b.name) : t("{0} → {1}", b.name, version);
  if (!await modalConfirm(t("Update {0} on {1}?\n\nThe service will briefly restart. The old binary is backed up on the server as <path>.wayhop.bak.", what, sv ? sv.host : t("the server")),
    { danger: true, title: t("Update and restart {0}?", b.name), okLabel: t("Update and restart") })) return;
  const cr = c.get();
  if (!checkFields(c.checks(true))) return; // signs in over SSH
  if (btn) btn.disabled = true;
  try {
    const r = await api.post("/api/server/update-binary", { server_id: sv && sv.id, ...cr, binary: b.key, version: version || "", confirm: true });
    con.run(r.job_id, v => {
      if (btn) btn.disabled = false;
      if (v.ok) c.remember();
      if (v.ok) toast(v.result && v.result.new_version ? t("{0} updated → {1}", b.name, v.result.new_version) : t("{0} updated", b.name), "ok");
      else toast(t("Update failed — see console"), "err");
    });
  } catch (e) { if (btn) btn.disabled = false; toast(e.message, "err"); }
}

// The provisioning catalogue comes from the daemon (internal/initserver/options.go) in English and
// protoCard passes each line through t(). Listed here so the i18n gate sees them as UI strings; keep
// this list in step with options.go.
const SERVER_OPTION_TEXTS = [
  L("The connection WayHop adds also gets the certificate's public-key pin, printed beside the link: on sing-box 1.13 and later the router checks the server by that key, on 1.15 by the whole certificate too, and on 1.12 it accepts any certificate, as the insecure flag says."),
  L("Censorship-resistant WireGuard with a junk-padded handshake."),
  L("WireGuard fork that pads/obfuscates the handshake (Jc/Jmin/Jmax/S1/S2/H1-H4) to defeat DPI and TSPU."),
  L("Best choice where plain WireGuard is throttled or whitelisted (e.g. RU)."),
  L("Server listens on UDP :51820; wayhop generates the matching client automatically."),
  L("Standard, interoperable WireGuard — fast and universally supported."),
  L("Vanilla WireGuard (no DPI-obfuscation overhead), so any stock WireGuard client — mobile apps, in-kernel wg, routers — imports the generated .conf directly."),
  L("Best where WireGuard isn't blocked and you want maximum throughput and broad client compatibility; choose AmneziaWG instead where plain WireGuard is throttled or whitelisted."),
  L("Server listens on UDP :51821 (subnet 10.14.14.0/24, distinct from AmneziaWG's :51820) so both can run side by side; wayhop generates the matching client automatically."),
  L("TLS-camouflaged proxy that borrows a real site's certificate."),
  L("sing-box VLESS with Reality: the TLS handshake impersonates a real HTTPS site (www.microsoft.com), so it looks like ordinary web traffic."),
  L("Runs over TCP :443 with xtls-rprx-vision flow — strong against active probing."),
  L("No domain or certificate of your own required."),
  L("Classic V2Ray protocol over WebSocket + TLS (self-signed)."),
  L("sing-box VMess inbound on TCP :8443, WebSocket transport (path /wayhop) wrapped in TLS."),
  L("TLS uses a self-signed certificate (SNI wayhop.local); the client link carries allowInsecure=1 and the certificate's pin (pcs, a hash of the whole certificate)."),
  L("Per-server uuid is generated once and persisted — re-running the installer never rotates it."),
  L("TLS proxy that mimics plain HTTPS, authenticated by a password."),
  L("sing-box Trojan inbound on TCP :8444 behind TLS (self-signed cert, SNI wayhop.local)."),
  L("The client link carries insecure=1 (skip-cert-verify) and the self-signed cert's pin (pcs, a hash of the whole certificate); bring your own domain + real cert for active-probing resistance."),
  L("Per-server password is generated once and persisted across re-runs."),
  L("Lightweight AEAD proxy (2022-blake3-aes-256-gcm)."),
  L("sing-box Shadowsocks inbound on TCP/UDP :8388 using the modern 2022-blake3-aes-256-gcm cipher."),
  L("No TLS layer — Shadowsocks is its own AEAD encryption; the 32-byte PSK is generated once and persisted."),
  L("The client link is the standard SIP002 ss:// form, importable as-is."),
  L("High-throughput QUIC proxy that shrugs off lossy links."),
  L("sing-box Hysteria2 inbound on UDP :8445 over QUIC + TLS (self-signed cert, SNI wayhop.local, ALPN h3)."),
  L("Excellent on high-loss / high-latency networks; the client link carries insecure=1 and the self-signed cert's pin (pinSHA256, a hash of the whole certificate)."),
  L("Per-server password is generated once and persisted; the UDP port is opened in iptables best-effort."),
  L("QUIC-based proxy (TUIC v5) with BBR congestion control."),
  L("sing-box TUIC v5 inbound on UDP :8446 over QUIC + TLS (self-signed cert, SNI wayhop.local, ALPN h3)."),
  L("Low-latency UDP-native proxy; the client link carries congestion_control=bbr, insecure=1 and the self-signed cert's pin (pcs, a hash of the whole certificate)."),
  L("Per-server uuid + password are generated once and persisted; the UDP port is opened in iptables best-effort."),
  L("TLS proxy that pads away the TLS-in-TLS pattern DPI looks for."),
  L("sing-box AnyTLS inbound on TCP :8447 behind TLS (self-signed cert, SNI wayhop.local); needs sing-box 1.12 or newer on the server."),
  L("Pads and splits records so the inner TLS handshake does not show through the outer one; the client link carries insecure=1 and the self-signed cert's pin (pcs, a hash of the whole certificate)."),
  L("Surge's lean proxy (Snell v6) with traffic shaping derived from its key."),
  L("sing-box Snell v6 inbound on TCP :8448; UDP is carried over the same TCP connection. No certificate and no obfuscation settings."),
  L("Needs sing-box 1.14 or newer on the server and on this router; the client config is a Surge line, importable as-is."),
  L("The pre-shared key (24 random bytes) is generated once and persisted across re-runs."),
  L("MTProto (Telegram proxy)"),
  L("A Telegram proxy for phones: a tg://proxy link that works on mobile data, no VPN app."),
  L("Not a connection for this router: the result is a link to open on the phone (Telegram -> Settings -> Data and Storage -> Proxy)."),
  L("The secret is generated once and persisted, so re-running keeps the link working; runs as its own user under systemd."),
];
