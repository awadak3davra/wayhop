// page-api.js - route-scoped chunk: API tokens and the API description in Settings, Panel access.
//
// Loaded by loadChunk() from accountCard when a password is set, so none of it counts towards the
// initial payload. A classic script like app.js: el/t/api/toast are already defined when it runs.
// The daemon side is internal/server/apitoken.go; the scopes are decided there, not here.

// The daemon's refusals to the forms of Panel access, in the reader's language (errHuman in app.js); the
// change-password form is there too. Here because this chunk loads whenever those forms are shown.
ERR_KINDS.unshift(
  [/^the current password is not correct/, L("The current password is not correct.")],
  [/^too many attempts; try again in/, L("Too many attempts. Try again in a few minutes.")],
  [/acme\.domain ".*" must be a name under/, L("Enter the full name from duckdns.org, such as myhome.duckdns.org.")],
  [/is not a DuckDNS token/, L("Enter the token exactly as duckdns.org shows it: 36 characters.")]);

// Settings hides the label of a field inside a row (.sx-ctl in styles.css), and an empty box then says
// nothing about what goes into it: this one stays visible.
function shownLabel(text) { return el("label", { style: "display:block" }, text); }

// A user name as the daemon takes it: letters, digits and . _ - .
const usernameProblem = v => /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(v) ? "" : t("Letters, digits, dot, dash or underscore, up to 64, starting with a letter or digit.");

// setPasswordForm turns a passwordless panel into a protected one. It posts to the same setup route
// the first run uses — which is reachable precisely because no password exists yet.
function setPasswordForm() {
  const frag = document.createDocumentFragment();
  const user = el("input", { type: "text", autocomplete: "username", autocapitalize: "none", spellcheck: "false", maxlength: "64", value: "admin" });
  const pass = el("input", { type: "password", autocomplete: "new-password", maxlength: "256" });
  const again = el("input", { type: "password", autocomplete: "new-password", maxlength: "256" });
  const errors = el("div", { class: "settings-errors", role: "alert" });
  const save = el("button", { class: "btn btn-primary btn-sm" }, t("Set a password"));
  save.addEventListener("click", async () => {
    errors.textContent = "";
    if (!checkFields([[user, usernameProblem(user.value)], [pass, newPasswordProblem(pass.value)],
      [again, pass.value !== again.value ? t("The passwords do not match.") : ""]])) return;
    save.disabled = true;
    try {
      await api.post("/api/auth/setup", { username: user.value, password: pass.value });
      // The panel now has a session — reload so every later request carries its CSRF token.
      location.reload();
    } catch (e) { errors.replaceChildren(errNode(e.message)); save.disabled = false; }
  });
  [el("div", { class: "field" }, el("label", {}, t("Username")), user),
    el("div", { class: "field" }, el("label", {}, t("Password")), pass),
    el("div", { class: "field" }, el("label", {}, t("Confirm password")), again),
    el("div", { class: "hint" }, t("Use at least 12 characters.")),
    errors, el("div", { class: "acts" }, save)].forEach(n => frag.appendChild(n));
  return frag;
}

// proxyAccessRow is the box that lets KeenDNS in, on a panel nobody signs in to: it cannot be ticked, with
// the reason and the way to a password beside it. A router that has both already is warned and may clear it.
function proxyAccessRow(row, box, status) {
  if (!status || (status.configured && !status.bypass)) return row;
  const why = t("This panel has no password. Set one first, or anyone on the internet could control your router.");
  if (box.checked) return el("div", {}, row, el("div", { class: "upd-target-warn", role: "note" }, why));
  return disabledWithReason(row, why, status.passwordless ? { label: t("Set a password"), onclick: () => {
    const field = $('#view input[autocomplete="new-password"]');
    if (field) { openFoldsAround(field); field.focus(); }
  } } : null);
}

// fsTargetNote says under the fail-safe's target that it did not answer the one ping of this save.
function fsTargetNote(input, silent) {
  const old = input.parentNode.querySelector(".fs-silent");
  if (old) old.remove();
  if (silent) input.after(el("div", { class: "upd-target-warn fs-silent", role: "status", style: "margin-top:6px" },
    t("{0} does not answer from this router, so every change would be undone. Use 1.1.1.1.", input.value.trim())));
}

// resetSettings is "Reset to defaults" in Settings: the copy to go back to comes first, secrets included,
// since the reset clears them too.
async function resetSettings() {
  if (!await modalConfirm(t("Settings on this page go back to their defaults. Kept as they are: the routing mode, the panel's address and allowed hosts, the panel sign-in, the Telegram bot (token, chats, alerts, quiet hours) and its LAN bridge, and the subscription settings. Connections, groups and routing lists are not touched."),
    { danger: true, title: t("Reset to defaults") + "?", okLabel: t("Reset settings to defaults"),
      extra: el("p", { style: "margin:-4px 0 16px" },
        el("button", { class: "btn btn-sm", type: "button", onclick: e => saveFile(e.currentTarget, "/api/config/export?secrets=1", "wayhop-settings") }, t("Download my settings first")),
        el("small", { class: "hint", style: "display:block;margin-top:4px" }, t("The file holds passwords and keys: keep it private."))) })) return;
  try {
    const r = await api.post("/api/config/reset", {});
    toast((r.restart_needed ? t("Reset to defaults — restart WayHop to apply.") : t("Reset to defaults."))
      + (r.telegram_bridge_disabled ? " " + t("The Telegram bridge was switched off: WayHop itself uses its port now.") : ""), "ok");
    route();
  } catch (e) { toast(e.message, "err"); }
}

// changePasswordForm asks for the current password even though the caller is already signed in: a
// session is a bearer token, and one that leaked must not be a lever for taking the account over.
// The daemon enforces that too — this form is not the check, it is the way to answer it.
function changePasswordForm(principal) {
  const frag = document.createDocumentFragment();
  const current = el("input", { type: "password", autocomplete: "current-password", maxlength: "256" });
  const next = el("input", { type: "password", autocomplete: "new-password", maxlength: "256" });
  const again = el("input", { type: "password", autocomplete: "new-password", maxlength: "256" });
  const user = el("input", { type: "text", autocomplete: "username", autocapitalize: "none", spellcheck: "false", maxlength: "64", value: principal });
  const errors = el("div", { class: "settings-errors", role: "alert" });
  const save = el("button", { class: "btn btn-primary btn-sm" }, t("Change password"));
  // The daemon's policy, checked here first so each problem sits under its field instead of one "does not
  // meet the policy" for the whole form.
  const policy = () => {
    const nv = next.value;
    return [
      [current, !current.value ? t("Enter the current password.") : ""],
      [next, newPasswordProblem(nv) || (nv === current.value ? t("The new password is the same as the current one.") : "")],
      [again, again.value !== nv ? t("The passwords do not match.") : ""],
      [user, usernameProblem(user.value)],
    ];
  };
  // Each field clears its own message once it is fixed, without waiting for the next Save.
  [current, next, again, user].forEach(inp => inp.addEventListener("input", () => {
    if (inp.getAttribute("aria-invalid") !== "true") return;
    const row = policy().find(([i]) => i === inp);
    fieldError(inp, row ? row[1] : "");
  }));
  save.addEventListener("click", async () => {
    errors.textContent = "";
    if (!checkFields(policy())) return;
    save.disabled = true;
    try {
      const r = await api.post("/api/auth/password", {
        username: user.value !== principal ? user.value : "",
        current_password: current.value, new_password: next.value,
      });
      // Every other session died with the old password; this one was reissued under a new token, so
      // the panel has to carry the new CSRF token from here on.
      authCSRFToken = r.csrf_token || "";
      current.value = next.value = again.value = "";
      toast(t("Password changed. Any other signed-in device was signed out."), "ok");
      route();
    } catch (e) {
      save.disabled = false;
      // A wrong current password is the common refusal: it belongs under that field.
      if (!fieldFromServer(e.message, [[/current password/i, current], [/policy/i, next]])) errors.replaceChildren(errNode(e.message));
    }
  });
  [el("div", { class: "field" }, el("label", {}, t("Current password")), current),
    el("div", { class: "field" }, el("label", {}, t("New password")), next),
    el("div", { class: "field" }, el("label", {}, t("Confirm new password")), again),
    el("div", { class: "field" }, el("label", {}, t("Username")), user),
    el("div", { class: "hint" }, t("At least 12 characters. Changing it signs out every other device.")),
    errors, el("div", { class: "acts" }, save)].forEach(n => frag.appendChild(n));
  return frag;
}

// panelTLSRestoreAsk offers a restored backup's panel HTTPS (internal/server/panelbackup.go): it changes
// which names the panel answers to and where browsers are sent, so it is put back only on a yes.
async function panelTLSRestoreAsk(panelTLS, offer) {
  const names = (offer.names || []).join(", ") + (offer.service ? " (" + offer.service + ")" : "");
  if (!await modalConfirm(t("The backup also holds the panel's HTTPS certificate for {0}. Put it back? Only for a backup of your own router: browsers will be sent to that name.", names),
    { title: t("Panel HTTPS"), okLabel: t("Restore the certificate") })) return;
  try {
    const p = await api.post("/api/backup/panel-tls", { panel_tls: panelTLS });
    if (p.panel_tls === "restored") toast(t("The panel's HTTPS certificate was restored too."), "ok");
    if (p.panel_tls_note) { await errWords(); toast(t("The panel's HTTPS certificate was not restored: {0}", errSaid(p.panel_tls_note)), "err"); }
  } catch (e) { toast(e.message, "err"); }
}

// subsRestoreAsk offers the subscription links of a restored settings file (internal/server/subrestore.go):
// whoever runs a link can change the connections of this router, so they are added only on a yes.
async function subsRestoreAsk(file, links) {
  if (!await modalConfirm(t("The file also holds subscription links: {0}. Add them? Only from a file of your own: this router will download servers from there.",
    links.map(l => l.name ? l.name + " (" + l.source + ")" : l.source).join(", ")),
    { title: t("Subscription links"), okLabel: t("Add the links") })) return;
  try {
    const r = await api.post("/api/subscription/restore", { subscription: file.subscription, more_subscriptions: file.more_subscriptions });
    toast(t("Subscription links added: {0}.", r.added) + (r.skipped ? " " + t("Not added: {0}.", r.skipped) : ""), r.skipped ? "err" : "ok");
  } catch (e) { toast(e.message, "err"); }
}

// panelTLSLeftOut says why a restored backup's panel HTTPS is not offered (offerPanelTLS in panelbackup.go).
function panelTLSLeftOut(e) {
  return t("The panel's HTTPS certificate was not restored: {0}", e.code === "kept" ? t("This router keeps its own panel HTTPS setting.")
    : panelOwnSaid(e.code === "cert_missing" || e.code === "key_missing" ? "cert_bad" : e.code, e.at) || errSaid(e.error));
}

// tunnelZoneSel offers who runs WireGuard and AmneziaWG on OpenWrt (internal/server/tunnelzone.go): WayHop, or
// the router itself in a firewall zone that fits. Null where there is nothing to choose.
function tunnelZoneSel(cfg, st) {
  if (!st || !st.supported) return null;
  const now = cfg.native_firewall_zone || "", names = st.zones.filter(z => z.fits || z.name === now).map(z => z.name);
  const sel = el("select", { id: "settings-tunnel-zone", "aria-describedby": "settings-tunnel-zone-hint" },
    el("option", { value: "" }, t("WayHop: sing-box and its AmneziaWG engine")),
    ...names.map(z => el("option", { value: z }, t("The router itself, firewall zone {0}", z))));
  if (now && !names.includes(now)) sel.appendChild(el("option", { value: now }, t("The router itself, firewall zone {0} (not on this router)", now)));
  sel.value = now;
  sel.disabled = !now && (!names.length || !st.wireguard && !st.amneziawg);
  return sel;
}
function tunnelZoneHint(st, bringWG) {
  const need = st.wireguard ? "" : st.wireguard_need, bring = need && el("button", { class: "btn btn-sm", type: "button", style: "margin-top:6px", onclick: async ev => {
    const b = ev.currentTarget; b.disabled = true;
    if (await bringWG(st)) route(); else b.disabled = false;
  } }, need === "install" ? t("Install WireGuard on the router") : t("Restart the network service"));
  const one = st.wireguard !== st.amneziawg ? ["WireGuard", "AmneziaWG"] : null;
  if (one && st.amneziawg) one.reverse();
  return el("div", { id: "settings-tunnel-zone-hint", class: "hint", style: "margin-top:6px" },
    t("The router's own interfaces need no sing-box and take less memory. WayHop makes them in the router's settings and removes them when you switch back. Takes effect on the next Apply."),
    need === "restart" ? " " + t("WireGuard is installed, but the router has not read it yet: for that its network service has to restart. Every connection drops for a few seconds.")
      : !st.wireguard && !st.amneziawg ? " " + t("The router cannot run them yet: it has no packages for WireGuard (kmod-wireguard, wireguard-tools) or AmneziaWG.")
      : !st.zones.some(z => z.fits) ? " " + t("No firewall zone here fits: it has to be closed from outside, hide the home network (masquerading) and be open to it, as the standard zone wan is.")
      : one ? " " + t("Only {0} for now: the router has no packages for {1}.", ...one) : "", bring && el("div", {}, bring));
}

// rememberedFill lists the browsers that sign in without the password (internal/server/authremember.go).
function rememberedFill(slot) {
  api.get("/api/auth/remembered").then(st => rememberedDraw(slot, st.browsers || [], st.unsaved)).catch(e => slot.replaceChildren(errNode(e.message)));
}

function rememberedDraw(slot, browsers, unsaved) {
  const box = el("div", {});
  box.appendChild(el("div", { class: "card-title", style: "margin:16px 0 6px" }, t("Remembered browsers")));
  box.appendChild(el("div", { class: "hint", style: "margin-bottom:8px" },
    t("They open this panel without the password for 30 days after the last visit. Changing the password forgets them all.")));
  if (unsaved) box.appendChild(errNode(t("The router's storage could not be written. A browser you forgot stays signed out only until WayHop restarts, then it gets in without the password. Repair the storage, then open this page again.")));
  if (!browsers.length) box.appendChild(el("div", { class: "hint" }, t("None. Tick “Remember this browser” when you sign in.")));
  browsers.forEach(b => {
    const name = b.label || t("Unknown browser");
    const del = el("button", { class: "btn btn-sm btn-danger" }, t("Forget"));
    del.addEventListener("click", async () => {
      if (!await modalConfirm(b.current ? t("Forget this browser? You will be signed out now.") : t("Forget {0}? It will need the password next time.", name),
        { danger: true, okLabel: t("Forget") })) return;
      del.disabled = true;
      try { await api.post("/api/auth/remembered/" + encodeURIComponent(b.id), {}, {}, "DELETE"); }
      catch (e) { del.disabled = false; toast(e.message, "err"); return; }
      if (b.current) location.reload(); else rememberedFill(slot);
    });
    box.appendChild(el("div", { class: "row-between", style: "padding:6px 0;border-bottom:1px solid var(--border)" },
      el("div", {},
        el("div", {}, el("strong", {}, name), " ", b.current ? el("span", { class: "badge" }, t("this browser")) : null,
          b.https ? null : el("span", { class: "badge", title: t("Saved over plain http: anyone who can read this network's traffic can copy it.") }, "http")),
        el("div", { class: "hint" }, t("last used {0}", apiTokenWhen(b.used)) + (b.ip ? " · " + b.ip : ""))),
      del));
  });
  const others = el("button", { class: "btn btn-sm" }, t("Sign out everywhere else"));
  others.addEventListener("click", async () => {
    if (!await modalConfirm(t("Sign out every other browser? Each will need the password next time."), { danger: true, okLabel: t("Sign out") })) return;
    others.disabled = true;
    try { const r = await api.post("/api/auth/signout-others", {}); if (r.csrf_token) authCSRFToken = r.csrf_token; toast(t("Every other browser was signed out."), "ok"); rememberedFill(slot); }
    catch (e) { others.disabled = false; toast(e.message, "err"); }
  });
  box.appendChild(el("div", { class: "acts" }, others));
  slot.replaceChildren(box);
}

function apiTokensFill(slot) {
  slot.replaceChildren(el("span", { class: "hint" }, t("loading…")));
  api.get("/api/tokens").then(st => apiTokensDraw(slot, st)).catch(e => slot.replaceChildren(errNode(e.message)));
}

function apiTokenWhen(sec) {
  return sec ? new Date(sec * 1000).toLocaleString(lang()) : "";
}

function apiTokensDraw(slot, st) {
  const tokens = st.tokens || [];
  const box = el("div", { class: "api-tokens" });
  box.appendChild(el("div", { class: "card-title", style: "margin:16px 0 6px" }, t("API tokens")));
  box.appendChild(el("div", { class: "hint", style: "margin-bottom:8px" },
    t("For scripts and home automation: send the token in the header Authorization: Bearer <token>. A read-only token sees state, health and traffic, never keys or links.")));
  const list = el("div", {});
  if (!tokens.length) list.appendChild(el("div", { class: "hint" }, t("No tokens yet.")));
  tokens.forEach(tk => {
    const del = el("button", { class: "btn btn-sm btn-danger" }, t("Delete"));
    del.addEventListener("click", async () => {
      // QA-257: an "OK" with the focus on it, so Enter on the unread question deleted the token; as every
      // other delete, it starts on Cancel and the button says what it does.
      if (!await modalConfirm(t("Delete the token {0}? Scripts that use it stop working at once.", tk.name), { danger: true, okLabel: t("Delete") })) return;
      del.disabled = true;
      try { await api.post("/api/tokens/" + encodeURIComponent(tk.id), {}, {}, "DELETE"); apiTokensFill(slot); } catch (e) { del.disabled = false; toast(e.message, "err"); }
    });
    list.appendChild(el("div", { class: "row-between", style: "padding:6px 0;border-bottom:1px solid var(--border)" },
      el("div", {},
        el("div", {}, el("strong", {}, tk.name), " ", el("span", { class: "badge" }, tk.scope === "write" ? t("read and write") : t("read only"))),
        el("div", { class: "hint" }, t("Created {0}", apiTokenWhen(tk.created)) + " · " +
          (tk.last_used ? t("last used {0}", apiTokenWhen(tk.last_used)) : t("not used since WayHop started")))),
      del));
  });
  box.appendChild(list);
  if (tokens.length < (st.max || 20)) box.appendChild(apiTokenForm(slot));
  box.appendChild(apiRoutesDetails());
  slot.replaceChildren(box);
}

function apiTokenForm(slot) {
  // The Settings layout shows a field label only for its own top-level rows, so each control here
  // also says what it is in its placeholder and its accessible name.
  const name = el("input", { type: "text", maxlength: "40", placeholder: t("Token name") + ": " + t("for example, Home Assistant"), "aria-label": t("Token name") });
  const scope = el("select", { "aria-label": t("Access") }, el("option", { value: "read" }, t("read only")), el("option", { value: "write" }, t("read and write")));
  const pass = el("input", { type: "password", autocomplete: "current-password", maxlength: "256", placeholder: t("Current password"), "aria-label": t("Current password") });
  const errors = el("div", { class: "settings-errors", role: "alert" });
  const out = el("div", {});
  const make = el("button", { class: "btn btn-primary btn-sm" }, t("Create token"));
  make.addEventListener("click", async () => {
    errors.textContent = "";
    if (!name.value.trim()) { errors.textContent = t("Give the token a name."); name.focus(); return; }
    if (!pass.value) { errors.textContent = t("Enter the current password."); pass.focus(); return; }
    make.disabled = true;
    try {
      const r = await api.post("/api/tokens", { name: name.value.trim(), scope: scope.value, password: pass.value });
      pass.value = "";
      const code = el("code", { style: "word-break:break-all;user-select:all" }, r.token);
      const shown = el("div", { class: "upd-target-warn", style: "margin-top:8px" },
        el("strong", {}, t("Copy the token now: it is not shown again.")), code,
        el("div", { class: "acts" }, el("button", { class: "btn btn-sm", onclick: () => copyText(r.token) }, t("Copy")),
          el("button", { class: "btn btn-sm", onclick: () => apiTokensFill(slot) }, t("Done"))));
      out.replaceChildren(shown);
      make.disabled = false;
    } catch (e) {
      make.disabled = false;
      errors.replaceChildren(errNode(e.message));
    }
  });
  return el("div", { style: "margin-top:10px" },
    el("div", { class: "field" }, el("label", {}, t("Token name")), name),
    el("div", { class: "field" }, el("label", {}, t("Access")), scope),
    el("div", { class: "field" }, el("label", {}, t("Current password")), pass),
    errors, el("div", { class: "acts" }, make), out);
}

// panelHTTPSFill is the panel certificate card (internal/server/panelhttpsapi.go): WayHop obtains a
// Lets Encrypt certificate for a DuckDNS name, and a browser on the plain address then moves to https
// by itself (panelupgrade.go). The token is never sent back: an empty field keeps the stored one.
function panelHTTPSFill(slot) {
  slot.replaceChildren(el("span", { class: "hint" }, t("loading…")));
  api.get("/api/panel/tls").then(v => panelHTTPSDraw(slot, v)).catch(e => slot.replaceChildren(errNode(e.message)));
}

// What usually goes wrong with a DuckDNS certificate, by the daemon's text (panelacme, panelacmeloop.go);
// anything else is shown as it came.
function panelHTTPSReason(text, domain) {
  if (/duckdns update rejected/.test(text)) return t("DuckDNS did not accept the name and token. Copy the token from duckdns.org again and check that {0} is on that account.", domain);
  if (/incorrect TXT|no TXT record/i.test(text)) return t("Let's Encrypt did not see the record in DNS yet. This usually passes on the next attempt.");
  if (/rateLimited|too many (certificates|requests)/i.test(text)) return t("Let's Encrypt has issued too many certificates for this name lately and makes it wait.");
  if (/token is not stored here/.test(text)) return t("The DuckDNS token is not stored on this router (a restored backup does not carry it). Enter it below and press Save.");
  if (/not enough free space/.test(text)) return t("The router's flash is too full to keep a new certificate. Free some space, then press Renew now.");
  if (/expired or is not yet valid/.test(text)) return t("The router's clock looks wrong, so it could not check Let's Encrypt's or DuckDNS's own certificate. Check the router's date.");
  if (/duckdns update: (HTTP|unexpected)|: 5\d\d /.test(text)) return t("DuckDNS or Let's Encrypt answered with an error. This usually passes, and WayHop tries again by itself.");
  if (/clock is probably ahead/.test(text)) return t("The router's clock is probably ahead: the new certificate already looks old. Check the router's date.");
  if (/no such host|i\/o timeout|connection refused|network is unreachable|deadline exceeded/i.test(text)) return t("The router could not reach DuckDNS or Let's Encrypt. Check its internet connection.");
  return text;
}

// panelFilesReason words why the certificate files cannot be used (paneltls.go loadPanelPair).
function panelFilesReason(text) {
  const gone = /stat (.+): no such file/.exec(text);
  if (gone) return t("there is no file {0}", gone[1]);
  if (/does not match/.test(text)) return t("the key belongs to another certificate");
  if (/key input|parse private key/.test(text)) return t("the key file is damaged");
  if (/certificate input|x509:/.test(text)) return t("the certificate file is damaged");
  return text;
}

// panelHTTPSStatus fills box with what the certificate is and how the last attempt went. While one is
// under way it asks again every 3 s, and touches only this box: what is typed in the form stays.
function panelHTTPSStatus(box, v, rounds) {
  const rn = v.renewal || {}, out = [];
  const carries = (v.names || []).concat(v.ips || []);
  const waiting = v.mode === "acme" && (rn.working || !carries.length && !rn.last_error);
  if (carries.length) {
    out.push(el("div", {}, t("Certificate for {0}, valid until {1}.", carries.join(", "), new Date(v.not_after).toLocaleDateString(lang()))));
    if (v.mode === "own" || v.mode === "files") {
      out.push(el("div", { class: "hint" }, (v.covers || []).length
        ? t("Of the panel's own addresses it covers {0}.", v.covers.join(", "))
        : t("It covers none of the panel's own addresses ({0}): only devices that open it by one of its own names move to https.", ["wayhop.lan"].concat(v.lan || []).join(", "))));
      const apple = v.apple_refuses || [];
      if (apple.includes("days")) out.push(el("div", { class: "upd-target-warn", role: "note" }, t("iPhone, iPad and Mac do not accept it: it is valid for more than 825 days. Make one for a shorter time.")));
      if (apple.includes("purpose")) out.push(el("div", { class: "upd-target-warn", role: "note" }, t("iPhone, iPad and Mac do not accept it: it is not marked for a web server (extendedKeyUsage = serverAuth).")));
    }
  }
  const wrong = v.problem === "unreadable" ? t("HTTPS is off, the panel is on plain http: the certificate files cannot be used ({0}).", panelFilesReason(v.problem_detail || ""))
      + (v.mode === "own" ? " " + t("Add the certificate and its key again below.") : "")
    : v.problem === "not_reloaded" ? t("The certificate files on the router changed and cannot be used ({0}). The certificate loaded before works until WayHop restarts.", panelFilesReason(v.problem_detail || ""))
    : v.problem === "expired" ? t("The certificate has expired: browsers are not sent to https until there is a new one.") + routerDateWrong("expired", v.not_after)
    : v.problem === "expiring" ? t("The certificate expires within a day: browsers are not sent to https any more.")
    : v.problem === "not_yet" ? t("By the router's clock the certificate is not valid yet: browsers are not sent to https. Check the router's date.") : "";
  if (wrong) out.push(el("div", { class: "settings-errors", role: "alert", title: v.problem_detail || null }, wrong));
  if (waiting) out.push(el("div", { class: "hint", role: "status" }, t("Getting the certificate: this takes about a minute.")));
  else {
    if (rn.last_error) out.push(el("div", { class: "settings-errors", role: "alert", title: rn.last_error }, t("Last attempt failed: {0}", panelHTTPSReason(rn.last_error, v.domain))));
    if (rn.next_attempt) out.push(el("div", { class: "hint" }, t("Next attempt: {0}", new Date(rn.next_attempt).toLocaleString(lang()))));
    else if (v.mode === "acme" && rn.renew_after) out.push(el("div", { class: "hint" }, t("Renewal planned for {0}.", new Date(rn.renew_after).toLocaleDateString(lang()))));
  }
  box.replaceChildren(...out);
  if (waiting || rounds > 0) setTimeout(() => {
    if (box.isConnected) api.get("/api/panel/tls").then(n => panelHTTPSStatus(box, n, rounds - 1))
      .catch(() => panelHTTPSStatus(box, v, rounds - 1)); // one lost answer must not leave "Getting the certificate" for good
  }, 3000);
}

function panelHTTPSDraw(slot, v) {
  // This page came over HTTPS and its certificate is gone (switched off, removed, another name): the next
  // connection would fail, so it goes on at the plain address.
  if (v.plain_url) { location.replace(v.plain_url + "/" + location.hash); return; }
  const box = el("div", {});
  box.appendChild(el("div", { class: "card-title", style: "margin:16px 0 6px" }, t("Panel HTTPS")));
  if (v.mode === "off" || v.mode === "acme") box.appendChild(el("div", { class: "hint", style: "margin-bottom:8px" },
    t("WayHop gets a free Let's Encrypt certificate for a DuckDNS name. A browser that opens the panel at its usual address then moves to https by itself; nothing is installed on devices.")));
  const status = el("div", {});
  panelHTTPSStatus(status, v, 0);
  box.appendChild(status);
  const logs = v.ct || {}, ct = logs.unknown;
  if (logs.error) box.appendChild(el("div", { class: "hint", title: logs.error },
    t("WayHop could not read the public certificate logs (crt.sh), so it cannot tell whether somebody else got a certificate for this name. It tries again every day.")));
  if (logs.checked) box.appendChild(el("div", { class: "hint" }, t("Public certificate logs last read on {0}.", new Date(logs.checked).toLocaleDateString(lang()))));
  if (ct && ct.length) {
    box.appendChild(el("div", { class: "upd-target-warn", role: "alert" },
      t("Certificates for this name that WayHop did not obtain: {0}. Whoever controls the name's DNS can get one; if it was not you, check crt.sh and secure that account.",
        ct.map(c => c.issuer.replace(/^.*\bO=([^,]+).*$/, "$1") + " " + new Date(c.not_before).toLocaleDateString(lang())).join("; "))));
  }
  if (v.mode === "files") {
    box.appendChild(el("div", { class: "hint" }, t("The certificate is set by hand in config.json.")));
    slot.replaceChildren(box);
    return;
  }
  if (v.mode === "own") {
    box.appendChild(panelOwnCertForm(slot, v));
    slot.replaceChildren(box);
    return;
  }
  const domain = el("input", { type: "text", maxlength: "253", placeholder: "myhome.duckdns.org", value: v.domain || "", "aria-label": t("DuckDNS name") });
  const token = el("input", { type: "password", autocomplete: "off", maxlength: "64", "aria-label": t("DuckDNS token"),
    placeholder: v.token_set ? t("stored; leave empty to keep it") : "" });
  const lan = el("input", { type: "checkbox" });
  lan.checked = !!v.publish_lan;
  const errors = el("div", { class: "settings-errors", role: "alert" });
  const send = async (btn, body) => {
    errors.textContent = "";
    btn.disabled = true;
    try { panelHTTPSDraw(slot, await api.put("/api/panel/tls", body)); } catch (e) { btn.disabled = false; errors.replaceChildren(errNode(e.message)); }
  };
  const save = el("button", { class: "btn btn-primary btn-sm" }, t("Save"));
  save.addEventListener("click", () => send(save, { provider: "duckdns", domain: domain.value.trim(), token: token.value.trim(), publish_lan: lan.checked }));
  const service = v.provider === "service";
  const acts = el("div", { class: "acts" }, ...(service ? [] : [save]));
  if (v.service_available && !service) {
    const get = el("button", { class: "btn btn-primary btn-sm" }, t("Get a name automatically"));
    get.addEventListener("click", () => send(get, { provider: "service" }));
    box.append(el("div", { class: "hint", style: "margin-bottom:6px" },
      t("WayHop's name service gives this router a name for each of its LAN addresses. It learns those private addresses and the router's public address, nothing else.")),
    el("div", { class: "acts", style: "margin-bottom:10px" }, get));
  }
  if (v.mode === "acme") {
    const renew = el("button", { class: "btn btn-sm" }, t("Renew now"));
    renew.addEventListener("click", async () => {
      renew.disabled = true;
      try { await api.post("/api/panel/tls/renew", {}); panelHTTPSStatus(status, { ...v, renewal: { ...v.renewal, working: true } }, 2); }
      catch (e) { toast(e.status === 429 ? t("This certificate is less than three days old. It is renewed by itself when the time comes.") : e.message, "err"); }
      setTimeout(() => { renew.disabled = false; }, 3000);
    });
    const off = el("button", { class: "btn btn-sm btn-danger" }, t("Switch off"));
    off.addEventListener("click", async () => {
      // The daemon keeps the name service's key, but not a DuckDNS name and token: said before they go.
      if (await modalConfirm(service ? t("Switch HTTPS off? The panel stays on plain HTTP.")
        : t("Switch HTTPS off? The panel stays on plain HTTP. WayHop forgets the DuckDNS name and token: to switch it on again, you will have to enter them once more."), { danger: true, okLabel: t("Switch off") })) send(off, { provider: "" });
    });
    acts.append(renew, off);
  }
  if (!service) box.append(
    el("div", { class: "field" }, shownLabel(t("DuckDNS name")), domain),
    el("div", { class: "field" }, shownLabel(t("DuckDNS token")), token),
    el("label", { class: "hint", style: "display:flex;gap:6px;align-items:center" }, lan,
      t("Also publish the router's LAN address under this name (for devices that do not use the router's DNS)")));
  box.append(errors, acts);
  if (v.mode === "off") box.appendChild(panelOwnCertForm(slot, v));
  slot.replaceChildren(box);
}

// The daemon's refusals of an own certificate (internal/server/panelowncert.go), by code: the dated
// ones carry the date in "at", said here in the reader's format. Only this page shows them.
/* i18n:page-only */
const PANEL_OWN_REFUSALS = {
  cert_missing: "No certificate found. Paste the text that starts with -----BEGIN CERTIFICATE, or pick the certificate file.",
  cert_bad: "The certificate could not be read.",
  key_missing: "No private key found. Paste the text that starts with -----BEGIN PRIVATE KEY, or pick the key file.",
  key_encrypted: "The private key is protected by a password. Export it without one.",
  key_bad: "The private key could not be read.",
  key_weak: "Browsers do not accept this kind of key. Make one with RSA of 2048 bits or more, or EC P-256.",
  key_mismatch: "This key does not belong to the certificate.",
  not_yet: "The certificate is valid only from {0}.",
  expired: "The certificate expired on {0}.",
  expiring: "The certificate expires on {0}, in less than a day.",
  no_names: "The certificate names no address (it has no Subject Alternative Name), so browsers will not accept it.",
  not_server: "This certificate is not for a web server (its extendedKeyUsage has no serverAuth), so browsers will not accept it.",
  too_long: "This text is too long for a certificate or a key.",
  pfx: "A .pfx file cannot be read here. Turn it into a PEM file and pick that one: {0}",
};
const PANEL_OWN_CONFLICTS = ["Switch off the certificate WayHop obtains first.", "Remove your own certificate first."];
/* /i18n:page-only */

// panelOwnSaid is the sentence for one refusal, "" for a code that has none.
function panelOwnSaid(code, at) {
  const said = PANEL_OWN_REFUSALS[code];
  return said ? t(said, at ? new Date(at).toLocaleDateString(lang()) : "") + routerDateWrong(code, at) : "";
}
// routerDateWrong: the daemon judges a certificate's dates by the router's clock, which can be years off after a
// power cut. Where the clock of the device in hand says otherwise, the date to look at is the router's.
function routerDateWrong(code, at) {
  const passed = Date.parse(at) <= Date.now();
  return at && (code === "not_yet" && passed || code === "expired" && !passed) ? " " + t("By this device's clock it is valid: check the router's date.") : "";
}

// pemFileText is a picked file as PEM text: Windows saves a certificate in binary (DER, .cer), and ">" in
// PowerShell writes UTF-16. "" for a .pfx, which its password protects.
function pemFileText(b) {
  if (b[0] === 0xff && b[1] === 0xfe || b[0] === 0xfe && b[1] === 0xff) return new TextDecoder(b[0] === 0xff ? "utf-16le" : "utf-16be").decode(b);
  if (b[0] !== 0x30) return new TextDecoder().decode(b);
  // What the outer SEQUENCE opens with says which it is: a certificate with another SEQUENCE, a key with
  // its version (0 or 1), a .pfx with version 3.
  const at = b[1] & 0x80 ? 2 + (b[1] & 0x7f) : 2;
  const kind = b[at] === 0x30 ? "CERTIFICATE" : "PRIVATE KEY";
  if (b[at] === 2 && b[at + 2] === 3) return "";
  let raw = "";
  b.forEach(x => { raw += String.fromCharCode(x); });
  return "-----BEGIN " + kind + "-----\n" + btoa(raw).replace(/.{64}/g, "$&\n") + "\n-----END " + kind + "-----\n";
}

// panelOwnCertForm adds the operator's own certificate and key (PUT /api/panel/tls/cert): pasted, or
// read from a file in the browser. A refusal is said at the field it is about.
function panelOwnCertForm(slot, v) {
  const own = v.mode === "own";
  const box = el("div", { style: "margin-top:16px" });
  box.appendChild(el("div", { class: "card-title", style: "margin:0 0 6px" }, t("Your own certificate")));
  box.appendChild(el("div", { class: "hint", style: "margin-bottom:8px" },
    t("For a certificate from your own CA, issued for wayhop.lan and the router's LAN addresses. Devices that trust your CA open the panel over https by themselves; the others stay on http, with no warning.")));
  const part = (label, ph) => {
    const text = el("textarea", { rows: "4", spellcheck: "false", autocomplete: "off", placeholder: ph, "aria-label": label,
      style: "width:100%;font-family:monospace;font-size:12px" });
    const err = el("div", { class: "settings-errors", role: "alert" });
    const file = el("input", { type: "file", accept: ".pem,.crt,.cer,.der,.key,.txt", "aria-label": label });
    file.addEventListener("change", async () => {
      const f = file.files && file.files[0];
      if (!f) return;
      err.textContent = "";
      if (f.size > 65536) { err.textContent = t(PANEL_OWN_REFUSALS.too_long); return; }
      text.value = pemFileText(new Uint8Array(await f.arrayBuffer()));
      if (!text.value && f.size) err.textContent = t(PANEL_OWN_REFUSALS.pfx, 'openssl pkcs12 -in "' + f.name + '" -nodes -out router.pem');
    });
    return { text, err, node: el("div", { class: "field" }, shownLabel(label), el("div", {}, text, file, err)) };
  };
  const cert = part(t("Certificate"), "-----BEGIN CERTIFICATE-----");
  const key = part(t("Private key"), "-----BEGIN PRIVATE KEY-----");
  const errors = el("div", { class: "settings-errors", role: "alert" });
  const add = el("button", { class: "btn btn-primary btn-sm" }, own ? t("Replace the certificate") : t("Add the certificate"));
  add.addEventListener("click", async () => {
    [cert.err, key.err, errors].forEach(e => { e.textContent = ""; });
    add.disabled = true;
    try {
      panelHTTPSDraw(slot, await api.put("/api/panel/tls/cert", { cert: cert.text.value, key: key.text.value }));
    } catch (e) {
      add.disabled = false;
      const d = e.data || {};
      const line = d.field === "key" ? key.err : d.field === "cert" ? cert.err : errors;
      line.replaceChildren(panelOwnSaid(d.code, d.at) || errNode(e.message));
    }
  });
  const acts = el("div", { class: "acts" }, add);
  if (own) {
    const del = el("button", { class: "btn btn-sm btn-danger" }, t("Remove"));
    del.addEventListener("click", async () => {
      if (!await modalConfirm(t("Remove the certificate? The panel goes back to plain http. The certificate and its key are deleted from the router: to put them back, you will need your own copy of both files."), { danger: true, okLabel: t("Remove") })) return;
      del.disabled = true;
      try { panelHTTPSDraw(slot, await api.del("/api/panel/tls/cert")); } catch (e) { del.disabled = false; errors.replaceChildren(errNode(e.message)); }
    });
    acts.appendChild(del);
  }
  box.append(cert.node, key.node, errors, acts);
  return box;
}

// apiRoutesDetails lists every route the daemon registered, with who may call it, read from
// GET /api/routes when opened: the table is the route table itself, so it cannot fall behind.
function apiRoutesDetails() {
  const d = el("details", { style: "margin-top:12px" });
  d.appendChild(el("summary", {}, t("API description")));
  const body = el("div", { class: "hint" }, t("loading…"));
  d.appendChild(body);
  let loaded = false;
  d.addEventListener("toggle", () => {
    if (!d.open || loaded) return;
    loaded = true;
    api.get("/api/routes").then(r => {
      const who = { read: t("read only"), write: t("read and write"), session: t("signed-in panel only") };
      const tbl = el("table", { class: "tbl", style: "font-size:12px" },
        el("tr", {}, el("th", {}, t("Method")), el("th", {}, t("Path")), el("th", {}, t("Token"))));
      (r.routes || []).forEach(x => tbl.appendChild(el("tr", {},
        el("td", {}, x.method || "*"), el("td", {}, el("code", {}, x.path)), el("td", {}, who[x.access] || x.access))));
      body.replaceChildren(el("div", { class: "hint", style: "margin:6px 0" },
        t("Answers are JSON. Most changes are staged as in the panel and take effect after POST /api/apply.")), tbl);
    }).catch(e => { loaded = false; body.replaceChildren(errNode(e.message)); });
  });
  return d;
}
