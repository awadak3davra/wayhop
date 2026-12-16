"use strict";

/* ---------- tiny DOM helpers ---------- */
const $ = (s, r = document) => r.querySelector(s);
function el(tag, props, ...kids) {
  const n = document.createElement(tag);
  if (props) for (const [k, v] of Object.entries(props)) {
    if (v == null) continue;
    if (k === "class") n.className = v;
    else if (k === "html") n.innerHTML = v;
    else if (k.startsWith("on") && typeof v === "function") n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v);
  }
  for (const kid of kids.flat()) {
    if (kid == null || kid === false) continue;
    n.appendChild(typeof kid === "string" ? document.createTextNode(kid) : kid);
  }
  return n;
}

// switchEl: an accessible on/off switch. The old bare <div class="toggle"> had no role/tabindex/
// keydown, so keyboard + screen-reader users literally could not flip a tunnel on/off (and the
// .toggle:focus-visible CSS was dead). onToggle(el) fires on click AND Enter/Space; aria-checked
// reflects `on`. Callers that re-render on change get the new state for free; those that flip the
// class in place (selfAutoToggle) update aria-checked themselves.
function switchEl(on, onToggle, label) {
  const s = el("div", { class: "toggle" + (on ? " on" : ""), role: "switch", tabindex: "0", "aria-checked": on ? "true" : "false" });
  if (label) s.setAttribute("aria-label", label);
  const fire = () => onToggle(s);
  s.addEventListener("click", fire);
  s.addEventListener("keydown", ev => { if (ev.key === "Enter" || ev.key === " " || ev.key === "Spacebar") { ev.preventDefault(); fire(); } });
  return s;
}

// checkEl is switchEl's checkbox twin, for an on/off that is saved at once but takes effect only with
// the next Apply (routing lists, DNS switches): a switch promises the change happens on the click
// (RULES S4/T9, B-R1, B-D2), a checkbox does not. Same element contract as switchEl — class "on",
// aria-checked, Enter/Space, an accessible name — so flipSwitch and the callers work unchanged.
function checkEl(on, onToggle, label) {
  const s = switchEl(on, onToggle, label);
  s.className = "cbx" + (on ? " on" : "");
  s.setAttribute("role", "checkbox");
  return s;
}

// switchWord is the state half of a switch's accessible name.
//
// A switch carries its state in aria-checked, and these two also carry it in the NAME because the
// visible state is a colour — the routing row says so outright: "the switch IS the status light …
// the accessible name carries the words". The name was the fixed string " enabled" in both states,
// so turning an exit off left a control announcing "Frankfurt VLESS enabled, switch, off": the two
// channels contradicted each other, and the one a screen reader reads first was the stale one.
// Measured on the demo by flipping a freshly-added exit — aria-checked went true→false, aria-label
// did not move.
// The leading space is part of the key so the English name stays "<object> enabled" while a
// language that needs punctuation there (ru: "<object>: включено") can add it.
function switchWord(on) { return on ? t(" enabled") : t(" disabled"); }

// a11yClick makes a non-button clickable element (an icon/span such as a drill-down expander or
// a pin) keyboard-operable and screen-reader-announced — role=button + tabindex + Enter/Space —
// matching switchEl so icon controls aren't mouse-only.
function a11yClick(elm, handler, label) {
  elm.setAttribute("role", "button");
  elm.setAttribute("tabindex", "0");
  if (label) elm.setAttribute("aria-label", label);
  elm.addEventListener("click", handler);
  elm.addEventListener("keydown", ev => { if (ev.key === "Enter" || ev.key === " " || ev.key === "Spacebar") { ev.preventDefault(); handler(ev); } });
  return elm;
}
// wireNavItem makes a static .nav-item <div> a keyboard-operable button
// (role + tabindex + Enter/Space → its page).
function wireNavItem(n) {
  n.setAttribute("role", "button");
  n.setAttribute("tabindex", "0");
  const go = () => { location.hash = "#" + n.dataset.page; };
  n.addEventListener("click", go);
  n.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(); } });
}

// emptyState builds a richer empty placeholder — a bold title + an optional muted
// how-to hint (and optional leading glyph) — replacing bare run-on sentences. A plain
// string child still renders via .empty, so existing call sites stay unaffected.
function emptyState(title, hint, glyph, action) {
  // The one empty-state look (emptyBlock below): one sentence, an optional hint, an optional action.
  return el("div", { class: "empty empty-block" },
    glyph ? el("div", { class: "empty-ico" }, glyph) : null,
    el("div", { class: "empty-title empty-t" }, title),
    hint ? el("div", { class: "empty-hint empty-h" }, hint) : null,
    action ? el("button", { class: "btn btn-primary", type: "button", onclick: action.onclick }, action.label) : null);
}

/* ---------- shared UI components (one implementation each, every page uses these) ----------
 * statusPill  state as a dot + word on a tinted background (UI_SPEC §5)
 * emptyBlock  an empty list or section: one sentence, optional one-line hint, optional one action
 * addButton   the page's "+ Add …" primary action, top right of the page header
 * foldList    a long list: the first N rows and "Show all N" for the rest
 * asSwitch    an on/off checkbox drawn as a switch (the input, its id and its label stay)
 * warnBlock   a warning sentence on the warn tint with the one action that fixes it
 * fmtDur / fmtAgo / fmtSize / fmtMs / fmtRate   numbers and time (below) */

// statusPill: kind is ok | warn (attention) | err | idle (not checked / not in use) | info. The word
// carries the state, so it is never colour alone; extra attributes (data hooks, title) pass through.
function statusPill(kind, word, attrs) {
  const cls = { ok: "ok", warn: "warn", err: "err", idle: "muted", info: "info" }[kind] || "muted";
  return el("span", Object.assign({}, attrs || {}, { class: "pill st " + cls + (attrs && attrs.class ? " " + attrs.class : "") }),
    el("span", { class: "dot", "aria-hidden": "true" }), word);
}

// emptyBlock: action is { label, onclick, title } or null. The sentence says what is (not) here; the
// one button is the way to fill it.
function emptyBlock(text, action, hint) {
  return el("div", { class: "empty-block" },
    el("div", { class: "empty-t" }, text),
    hint ? el("div", { class: "empty-h" }, hint) : null,
    action ? el("button", { class: "btn btn-primary", type: "button", title: action.title || null, onclick: action.onclick }, action.label) : null);
}

// addButton: label is the whole visible text ("+ Add connection"), already translated by the caller.
function addButton(label, onclick, title) {
  return el("button", { class: "btn btn-primary btn-add", type: "button", title: title || null, onclick }, label);
}

// foldList appends the first n nodes to box and folds the rest under "Show all N" (n = 5 by default).
function foldList(box, nodes, n, cls) {
  n = n || 5;
  nodes.slice(0, n).forEach(x => box.appendChild(x));
  if (nodes.length > n) {
    const more = el("details", { class: "fold-more" + (cls ? " " + cls : "") },
      el("summary", { class: "hint" }, t("Show all {0}", nodes.length)));
    nodes.slice(n).forEach(x => more.appendChild(x));
    box.appendChild(more);
  }
  return box;
}

// warnBlock: something needs attention, said in one sentence on the warn tint, with the one action
// that fixes it ({ label, onclick, title } or null). attrs pass through (data hooks).
function warnBlock(text, action, attrs, kind) {
  return el("div", Object.assign({ role: "status" }, attrs || {}, { class: "warn-block" + (kind === "err" ? " err" : "") }),
    el("div", { class: "warn-block-t" }, text),
    action ? el("button", { class: "btn btn-sm", type: "button", title: action.title || null, onclick: action.onclick }, action.label) : null);
}

// asSwitch turns an on/off checkbox into a switch in place: same element, id, name, checked state and
// label, so forms, label wiring and tests are unchanged; role=switch tells assistive tech what it is.
function asSwitch(input) {
  if (input && input.type === "checkbox") { input.classList.add("sw"); input.setAttribute("role", "switch"); }
  return input;
}

/* ---------- inline validation: the error sits under the field it is about ---------- */
// fieldError(input, msg) marks one field invalid and writes msg right under it (msg "" clears it).
// The mark clears itself on the next edit of that field. It also sets the data-invalid trio the
// connection forms' invalidFieldError() already reads, so both paths agree on what is invalid.
let fieldErrSeq = 0;
function fieldError(input, msg) {
  if (!input) return;
  const host = input.closest(".field") || input.parentNode;
  let note = input._fieldErr;
  if (!msg) {
    input.removeAttribute("aria-invalid");
    input.classList.remove("is-invalid");
    if (input.dataset.invalidWhy === input._fieldErrMsg) { input.dataset.invalid = ""; input.dataset.invalidWhy = ""; }
    if (note) { note.remove(); input._fieldErr = null; }
    return;
  }
  if (!note || !note.isConnected) {
    note = el("div", { class: "field-err", id: "field-err-" + (++fieldErrSeq), role: "alert" });
    if (host && host !== input.parentNode && host.contains(input)) host.appendChild(note);
    else input.insertAdjacentElement("afterend", note);
    input._fieldErr = note;
  }
  note.textContent = msg;
  input._fieldErrMsg = msg;
  input.setAttribute("aria-invalid", "true");
  input.setAttribute("aria-describedby", note.id);
  input.classList.add("is-invalid");
  input.dataset.invalid = "1"; input.dataset.invalidWhy = msg;
  if (!input._fieldErrWired) {
    input._fieldErrWired = true;
    const clear = () => { if (input._fieldErr) fieldError(input, ""); };
    input.addEventListener("input", clear);
    input.addEventListener("change", clear);
  }
}
// checkFields runs a form's pure UI checks: checks is a list of [input, message-or-""]. Every failing
// field is marked, the first one gets focus, and the answer says whether the form may be submitted.
function checkFields(checks) {
  let first = null;
  for (const [input, msg] of checks) {
    if (!input) continue;
    fieldError(input, msg || "");
    if (msg && !first) first = input;
  }
  if (first) { openFoldsAround(first); first.focus({ preventScroll: false }); return false; }
  return true;
}
// openFoldsAround opens every closed <details> holding n, so a field named by an error (one folded
// under "Advanced", say) is on screen and can take focus.
function openFoldsAround(n) {
  for (let d = n && n.closest ? n.closest("details") : null; d; d = d.parentElement ? d.parentElement.closest("details") : null) d.open = true;
}
// fieldFromServer puts a server refusal on the field it names: pairs is a list of [RegExp, input].
// Returns true when one matched (the caller then skips its toast); false leaves the toast to it.
function fieldFromServer(msg, pairs) {
  const m = String(msg || "");
  for (const [re, input] of pairs || []) {
    if (input && re.test(m)) { const h = errHuman(m); fieldError(input, h ? h.text : m); openFoldsAround(input); input.focus(); return true; }
  }
  return false;
}

/* ---------- an action that cannot work now: disabled, with the reason beside it ---------- */
// disabledWithReason disables btn and returns it wrapped with a short visible reason and, when
// there is one, the action that fixes it (fix = { label, onclick } or { label, href }). A disabled
// button alone left people clicking it, or wondering; the reason says why and the link says how.
// btn may also be a <label> around a radio or checkbox: the control inside is disabled, the label
// stays where the wrapper puts it.
function disabledWithReason(btn, reason, fix) {
  const ctrl = btn.matches("button, input, select, textarea") ? btn : (btn.querySelector("button, input, select, textarea") || btn);
  ctrl.disabled = true;
  ctrl.setAttribute("aria-disabled", "true");
  if (btn !== ctrl) btn.classList.add("disabled");
  const why = el("span", { class: "why-off", id: "why-off-" + (++fieldErrSeq) }, reason);
  ctrl.setAttribute("aria-describedby", why.id);
  if (!btn.title) btn.title = reason;
  const link = fix ? (fix.href
    ? el("a", { class: "why-off-fix", href: fix.href }, fix.label)
    : el("button", { class: "btn-link why-off-fix", type: "button", onclick: fix.onclick }, fix.label)) : null;
  return el("span", { class: "why-off-wrap" }, btn, why, link);
}

/* ---------- numbers and time: one formatter for the whole panel ---------- */
// fmtDur: "45 s", "2 min", "5 h"; beyond 48 hours in days ("10 d", never "253 h").
function fmtDur(sec) {
  const s = Math.max(0, Math.round(Number(sec) || 0));
  if (s < 60) return t("{0} s", s);
  if (s < 3600) return t("{0} min", Math.floor(s / 60));
  if (s < 48 * 3600) return t("{0} h", Math.floor(s / 3600));
  return t("{0} d", Math.floor(s / 86400));
}
// fmtAgo: a past moment (unix ms) as "2 min ago"; under a minute "just now".
function fmtAgo(ms) {
  if (!ms) return "";
  const s = (Date.now() - ms) / 1000;
  return s < 60 ? t("just now") : t("{0} ago", fmtDur(s));
}
// fmtMs: a latency.
function fmtMs(ms) { return t("{0} ms", Math.round(Number(ms) || 0)); }
// fmtSize: bytes in B / KB / MB / GB / TB.
function fmtSize(b) { return fmtBytes(b); } // fmtBytes keeps its name: repo checks run it by name

/* ---------- a11y ---------- */
// associateLabels wires each .field's sibling <label> to its single control via
// for/id so screen readers announce form fields by name. The UI renders labels as
// visual siblings (not wrapping, not for-linked); this is additive (for/id only —
// no visual change) and idempotent. Call after each page/modal render.
let _wfLabelId = 0;
function associateLabels(root) {
  if (!root) return;
  root.querySelectorAll(".field").forEach(f => {
    const label = f.querySelector(":scope > label");
    if (!label || label.htmlFor) return;
    const ctrls = f.querySelectorAll("input, select, textarea");
    if (ctrls.length !== 1) return;     // skip empty / ambiguous fields
    const c = ctrls[0];
    if (label.contains(c)) return;      // a wrapping label already associates
    if (!c.id) c.id = "wf" + (++_wfLabelId);
    label.htmlFor = c.id;
  });
}

/* ---------- API ---------- */
// A 4xx body is not always just a sentence. The package-manager path answers "the core is running"
// with `{error, needs_stop:true}`, and a caller that can only see `.message` cannot tell that refusal
// apart from a permanent one — so it would show the operator a dead end where a second confirmation
// was all that was needed. Status and body ride along; every existing caller reads .message and is
// unaffected.
async function apiErr(r) {
  try {
    const j = await r.json();
    const e = new Error(j.error || r.statusText);
    e.status = r.status; e.data = j;
    return e;
  } catch { const e = new Error(r.statusText); e.status = r.status; return e; }
}
let authCSRFToken = "";
let authGatePromise = null;
let authCheckPromise = null;

function authRequestHeaders(headers, mutating) {
  const result = { ...(headers || {}) };
  if (mutating && authCSRFToken) result["X-WayHop-CSRF"] = authCSRFToken;
  return result;
}

function handleAuthAPIError(error) {
  const code = error && error.data && error.data.code;
  if (code === "AUTH_REQUIRED" || code === "AUTH_SETUP_REQUIRED") {
    authCSRFToken = "";
    ensureAuthenticated().catch(() => {});
  }
  // QA-152: the daemon refused a save made from a copy something else has saved over since. Nothing
  // was saved; the page is replaced with the current version (route() also closes the form), and the
  // caller's toast says why.
  if (error.status === 412) {
    // The daemon writes this one in English (staleBody), and every page toasts it.
    if (error.data && error.data.code === "STALE") error.message = t("Something else saved this first (another tab, device or script), and saving would have put the older version back. Nothing was saved: the page now shows the current version, so make the change again.");
    loadProfile().then(route, () => {});
  }
  return error;
}

// First-run setup is answered only in the first 30 minutes after WayHop starts (or over an SSH tunnel
// to the router). Past that, this sentence is the whole setup screen, because it is the only way on.
function setupWindowClosedText() {
  return t("Restart WayHop or reboot the router, then open this panel within 30 minutes to set it up.");
}

function authErrorText(error, fallback) {
  if (error && error.data && error.data.code === "AUTH_SETUP_WINDOW_CLOSED") return setupWindowClosedText();
  return (error && error.message) || fallback;
}

async function authStatus() {
  const response = await fetch("/api/auth/status", { cache: "no-store" });
  if (!response.ok) throw await apiErr(response);
  return response.json();
}

function showAuthGate(status) {
  if (authGatePromise) return authGatePromise;
  authGatePromise = new Promise(resolve => {
    const setup = !status.configured;
    // `=== false`: a daemon that predates the setup window does not send the field.
    const setupClosed = setup && status.setup_window_open === false;
    const title = setup ? t("Secure this WayHop panel") : t("Sign in to WayHop");
    const description = setup
      ? t("Create the first operator account. There is no default password, and router changes stay blocked until this is complete.")
      : t("Enter the operator credentials for this router.");
    const username = el("input", { type: "text", autocomplete: "username", maxlength: "64", required: "required" });
    username.value = setup ? "admin" : "";
    const password = el("input", { type: "password", autocomplete: setup ? "new-password" : "current-password", maxlength: "256", required: "required" });
    const confirmPassword = setup
      ? el("input", { type: "password", autocomplete: "new-password", maxlength: "256", required: "required" })
      : null;
    const errorBox = el("div", { class: "settings-errors", role: "alert", "aria-live": "assertive" });
    const submit = el("button", { class: "btn btn-primary", type: "submit" }, setup ? t("Create operator account") : t("Sign in"));
    // Running without a password is allowed and is a decision, so it takes two deliberate clicks and
    // states what it costs. One click would put it a stray tap away from the primary button; a
    // checkbox would put it there permanently. The consequence is named in full because it is not
    // obvious from "skip": this panel changes routing and DNS for the whole network and holds every
    // tunnel's private key.
    const skipBox = setup ? el("div", { class: "auth-skip" }) : null;
    if (setup) {
      const ask = el("button", { class: "btn btn-sm", type: "button" }, t("Continue without a password"));
      const warn = el("div", { class: "auth-skip-warn", role: "note", hidden: "hidden" },
        el("strong", {}, t("Anyone who can open this page will control the router.")),
        el("span", {}, t("It changes routing and DNS for every device here and holds each tunnel's private key. Other websites still cannot drive it — the panel refuses cross-site requests — but everyone on this network can. You can set a password later in Settings → Account.")));
      const confirm = el("button", { class: "btn btn-danger btn-sm", type: "button", hidden: "hidden" }, t("Yes, run without a password"));
      ask.addEventListener("click", () => {
        ask.hidden = true; warn.hidden = false; confirm.hidden = false; confirm.focus();
      });
      confirm.addEventListener("click", async () => {
        confirm.disabled = true;
        errorBox.textContent = "";
        try {
          const response = await fetch("/api/auth/setup", {
            method: "POST", headers: { "content-type": "application/json" },
            body: JSON.stringify({ skip: true }),
          });
          if (!response.ok) throw await apiErr(response);
          await response.json();
          authCSRFToken = ""; // no session in this state, and the router asks for no token
          closeAuthGate();
          authGatePromise = null;
          resolve(true);
        } catch (error) {
          errorBox.textContent = authErrorText(error, t("The choice could not be saved."));
          confirm.disabled = false;
        }
      });
      skipBox.appendChild(ask);
      skipBox.appendChild(warn);
      skipBox.appendChild(confirm);
    }
    const form = el("form", { class: "auth-form" },
      el("div", { class: "field" }, el("label", null, t("Username")), username),
      el("div", { class: "field" }, el("label", null, t("Password")), password),
      setup ? el("div", { class: "field" }, el("label", null, t("Confirm password")), confirmPassword) : null,
      setup ? el("div", { class: "hint" }, t("Use at least 12 characters. The password is stored only as a memory-hard Argon2id hash.")) : null,
      el("div", { class: "auth-http-warning", role: "note" },
        location.protocol === "https:"
          ? t("This connection uses HTTPS.")
          : t("This panel uses plain HTTP. Use it only on a trusted management LAN or through a trusted VPN; anyone carrying the traffic can read the password.")),
      errorBox,
      submit,
      skipBox);
    const dialog = el("section", { class: "modal auth-card", role: "dialog", "aria-modal": "true", "aria-labelledby": "auth-title" },
      el("div", { class: "modal-head" }, el("h2", { id: "auth-title" }, title)),
      setupClosed
        ? el("div", { class: "modal-body" }, el("p", { class: "hint auth-intro", role: "alert" }, setupWindowClosedText()))
        : el("div", { class: "modal-body" }, el("p", { class: "hint auth-intro" }, description), form));
    const backdrop = el("div", { class: "modal-backdrop auth-gate" }, dialog);
    document.body.appendChild(backdrop);
    // aria-modal is a promise, not decoration: keyboard and assistive-technology users must not
    // reach the router UI behind the authentication gate. Preserve any pre-existing state so the
    // page returns exactly to its former accessibility tree after a successful login.
    const backgroundState = [...document.body.children]
      .filter(node => node !== backdrop)
      .map(node => ({
        node,
        inert: node.hasAttribute("inert"),
        ariaHidden: node.getAttribute("aria-hidden"),
      }));
    backgroundState.forEach(({ node }) => {
      node.setAttribute("inert", "");
      node.setAttribute("aria-hidden", "true");
    });
    const onAuthKey = event => {
      if (event.key !== "Tab") return;
      const items = focusables(dialog);
      if (!items.length) { event.preventDefault(); dialog.focus(); return; }
      const first = items[0], last = items[items.length - 1], active = document.activeElement;
      if (event.shiftKey && (active === first || !dialog.contains(active))) {
        event.preventDefault(); last.focus();
      } else if (!event.shiftKey && (active === last || !dialog.contains(active))) {
        event.preventDefault(); first.focus();
      }
    };
    document.addEventListener("keydown", onAuthKey);
    const closeAuthGate = () => {
      document.removeEventListener("keydown", onAuthKey);
      backgroundState.forEach(({ node, inert, ariaHidden }) => {
        if (!inert) node.removeAttribute("inert");
        if (ariaHidden == null) node.removeAttribute("aria-hidden");
        else node.setAttribute("aria-hidden", ariaHidden);
      });
      backdrop.remove();
    };
    associateLabels(dialog);
    form.addEventListener("submit", async event => {
      event.preventDefault();
      errorBox.textContent = "";
      if (setup && password.value !== confirmPassword.value) {
        errorBox.textContent = t("The passwords do not match.");
        confirmPassword.focus();
        return;
      }
      submit.disabled = true;
      try {
        const response = await fetch(setup ? "/api/auth/setup" : "/api/auth/login", {
          method: "POST", headers: { "content-type": "application/json" },
          body: JSON.stringify({ username: username.value, password: password.value }),
        });
        if (!response.ok) throw await apiErr(response);
        const authenticated = await response.json();
        authCSRFToken = authenticated.csrf_token || "";
        if (!authCSRFToken) throw new Error("The router did not issue a session CSRF token.");
        closeAuthGate();
        authGatePromise = null;
        resolve(true);
      } catch (error) {
        errorBox.textContent = authErrorText(error, t("Authentication failed."));
        submit.disabled = false;
      }
    });
    setTimeout(() => username.focus(), 0);
  });
  return authGatePromise;
}

async function ensureAuthenticated() {
  if (authGatePromise) return authGatePromise;
  if (authCheckPromise) return authCheckPromise;
  // Publish the whole status-check + dialog lifetime before the first await. When a live
  // session expires, several dashboard requests can fail together; every later poll must see
  // one shared gate immediately instead of continuing to hammer protected routes with 401s.
  authCheckPromise = (async () => {
    const status = await authStatus();
    // No password was set, by the operator's own choice. There is no session and therefore no CSRF
    // token — the router does not ask for one in this state — so the token check below must not be
    // what decides whether the panel opens, or the gate would reappear on every load.
    if (status.passwordless) {
      authCSRFToken = "";
      return true;
    }
    if (status.authenticated && status.csrf_token) {
      authCSRFToken = status.csrf_token;
      return true;
    }
    return showAuthGate(status);
  })();
  try { return await authCheckPromise; }
  finally { authCheckPromise = null; }
}

async function waitForAuthentication() {
  if (authCheckPromise) await authCheckPromise;
  else if (authGatePromise) await authGatePromise;
}
// _inflightGets deduplicates CONCURRENT GETs to the same path: several widgets refreshing at once
// (or a fast double navigation) previously fired the same request repeatedly at a router CPU that can
// barely spare it. The shared promise resolves to the response TEXT, and every caller parses its OWN
// object — sharing a parsed object would alias mutable state between unrelated callers. Cleared as
// soon as the request settles, so this is request coalescing, never a response cache.
const _inflightGets = new Map();

const api = {
  async get(p) {
    await waitForAuthentication();
    let pending = _inflightGets.get(p);
    if (!pending) {
      pending = (async () => {
        const r = await fetch(p);
        if (!r.ok) throw handleAuthAPIError(await apiErr(r));
        return r.text();
      })();
      _inflightGets.set(p, pending);
      // Detach the cleanup from the returned promise so a rejection here is never an unhandled one.
      pending.then(() => _inflightGets.delete(p), () => _inflightGets.delete(p));
    }
    return JSON.parse(await pending);
  },
  async post(p, body, h, m) {
    await waitForAuthentication();
    const r = await fetch(p, { method: m || "POST", headers: authRequestHeaders({ "content-type": "application/json", ...h }, true), body: JSON.stringify(body || {}) });
    if (!r.ok) throw handleAuthAPIError(await apiErr(r)); return r.json();
  },
  async put(p, body, headers) {
    await waitForAuthentication();
    const r = await fetch(p, { method: "PUT", headers: authRequestHeaders({ "content-type": "application/json", ...(headers || {}) }, true), body: JSON.stringify(body || {}) });
    if (!r.ok) throw handleAuthAPIError(await apiErr(r)); return r.json();
  },
  // The optional body is how a DELETE the daemon REFUSED once gets answered: the engine-remove route
  // reads {stop:true} to mean "yes, stop the running core first". Callers that pass nothing send no
  // body and no content-type, exactly as before.
  async del(p, body) {
    await waitForAuthentication();
    const r = await fetch(p, {
      method: "DELETE",
      headers: authRequestHeaders(body === undefined ? {} : { "content-type": "application/json" }, true),
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    if (!r.ok) throw handleAuthAPIError(await apiErr(r)); return r.json();
  },
};

/* ---------- state ---------- */
const state = { health: null, profile: { endpoints: [], groups: [], rules: [] } };

// --- pending-Apply (profile-dirty) tracking ------------------------------
// Every connection/group/routing edit only STAGES into the store; it activates on Apply. Without a
// signal the Apply button looks identical whether or not changes are pending, silently dead-ending
// the primary "paste link → it works" flow. We snapshot the profile at Apply time and compare on
// each reload, so the topbar can flag unsaved changes — no per-mutation-site bookkeeping needed.
let _appliedSnapshot = null;
let profileDirty = false;
// _backendPending is the AUTHORITATIVE saved-vs-applied verdict from GET /api/state (survives a
// reload). Kept SEPARATE from the local snapshot baseline: overloading _appliedSnapshot=null as a
// "force dirty" sentinel used to be silently reset by the next updateDirty() (which reads null as
// "first load, re-baseline to current"), clearing a real backend-pending indicator on a staging toggle.
let _backendPending = false;
let applyInFlight = false; // true while POST /api/apply is in flight — blocks staging toggles so a mid-Apply edit can't race the applied config + dirty baseline
function profileSnapshot() {
  const p = state.profile || {};
  // device_groups is an editable top-level section (a routing list's scope references it), and the
  // backend canonical hash includes it — so it MUST be in the local snapshot too, or a device-group
  // edit produces no instant local dirty signal and the "unapplied changes" banner depends solely on
  // a single fire-and-forget /api/state call that swallows transient failures.
  return JSON.stringify([p.endpoints, p.groups, p.rules, p.routing_lists, p.dns, p.device_groups]);
}
function reflectDirty() {
  const ab = document.getElementById("applybtn");
  // Mid-Apply the button carries the busy label + spinner (applyConfig). This runs from every
  // /api/state refresh — including the 10 s poll — and used to overwrite that label with "Review &
  // Apply" and could even hide the button while the POST was still out. Leave it alone until the
  // apply settles; applyConfig's finally re-runs this.
  if (ab && !applyInFlight) {
    // While a Safe Test runs the header keeps its button: "Under test · N" opens what is being tested
    // (C3B-A4); it used to vanish, hiding the changes about to be kept.
    ab.hidden = !profileDirty && !state.testWindow;
    ab.classList.remove("dirty");
    paintApplyButton(ab);
  }
  renderApplyBanner();
}
// pendingChangeCount is the number of rows the Review & Apply dialog lists: /api/state's
// pending_count, which the server takes from the same change set as the dialog (wave 5, B-A1/H-02).
// 0 when it is unknown (no applied baseline yet, or an older daemon).
function pendingChangeCount() {
  const n = Number(state.applyState && state.applyState.pending_count);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
}
// paintApplyButton writes the header button's label from its English source on every call, so a
// language switch never leaves it in the previous language: "Review & Apply · 11".
function paintApplyButton(ab) {
  const n = pendingChangeCount();
  if (state.testWindow) {
    const k = state.testWindow.count;
    // An edit saved during the test no longer replaces the test in the header (C5-18): the test stays
    // the main item and the new edits are a small "+ waits" beside it; the click opens the review,
    // which says to keep or roll back the test first.
    ab.textContent = (k ? t("Under test · {0}", k) : t("Under test")) + (profileDirty ? " · " + t("+ edits wait") : "");
    ab.title = profileDirty ? t("A Safe Test is running; edits saved since then wait until it is kept or rolled back")
      : t("Show the changes the running test is trying out");
    return;
  }
  // Feed updates are what the lists' sources changed, not the user: counted apart ("3 + 1 update").
  const f = Math.min(n, Math.max(0, Math.floor(Number(state.applyState && state.applyState.feed_count) || 0)));
  const own = n - f;
  ab.textContent = !n ? t("Review & Apply")
    : !f ? t("Review & Apply · {0}", n)
    : own ? t("Review & Apply · {0} + {1}", own, tn("{0} update|{0} updates", f))
    : t("Review & Apply · {0}", tn("{0} update|{0} updates", f));
  ab.title = n ? (own ? tn("{0} pending change|{0} pending changes", own) + ". " : "")
      + (f ? tn("{0} list source update|{0} list source updates", f) + ". " : "")
      + t("Review pending changes before applying them")
    : t("Review pending changes before applying them");
}
// recomputeDirty derives the single display flag from BOTH signals: a LOCAL unsaved edit (the live
// profile differs from the applied baseline) OR the backend's authoritative pending verdict. Either
// lights the Apply banner; keeping them separate stops a staging toggle from clearing a real
// backend-pending indicator (the null-baseline sentinel bug).
function recomputeDirty() {
  const localEdit = _appliedSnapshot !== null && profileSnapshot() !== _appliedSnapshot;
  profileDirty = localEdit || _backendPending;
}
function updateDirty() {
  if (_appliedSnapshot === null) _appliedSnapshot = profileSnapshot(); // first load = the current live baseline
  recomputeDirty();
  reflectDirty();
}

// --- backend-sourced applied-state (the SOURCE OF TRUTH; survives a reload) + the Apply banner ---
// profileDirty above is an INSTANT optimistic hint. /api/state is authoritative: it compares the
// SAVED profile hash against the last-APPLIED one (persisted on the backend), so a hard reload can
// never falsely show "all applied" when saved edits were never pushed to the engine. It is polled
// every 10 s while the tab is visible (init) so an edit made from another device shows up here too.
state.applyState = { pending: false, applied_at: 0 };
state.applyPhase = "";    // "" | "applying" | "applied" | "failed" | "failed-attention"
state.applyStage = "";    // server-reported stage of a running Apply (GET /api/apply/status), shown in the banner
state.applyProblems = []; // soft problems from a 200 ok:false Apply, listed by the failed-attention banner
let _applyPhaseTimer = null;
async function refreshApplyState() {
  try {
    const r = await api.get("/api/state");
    state.applyState = (r && typeof r.pending === "boolean") ? r : { pending: false };
    _backendPending = !!state.applyState.pending; // authoritative saved-vs-applied; survives a reload
    if (!_backendPending) _appliedSnapshot = profileSnapshot(); // backend confirms applied → re-baseline local edit tracking to clean
    recomputeDirty();
  } catch (e) { /* transient error — keep the last known state, don't flip to a wrong value */ }
  reflectDirty();
  updateStatusPill();
  renderRoutingSwitch();
  paintPendingMarks(); // "awaiting apply" markers clear once an Apply lands (a no-op on pages without any)
}
function setApplyPhase(p, autoClearMs) {
  if (_applyPhaseTimer) { clearTimeout(_applyPhaseTimer); _applyPhaseTimer = null; }
  state.applyPhase = p;
  if (p !== "applying") state.applyStage = "";
  renderApplyBanner();
  if (autoClearMs) _applyPhaseTimer = setTimeout(() => { if (state.applyPhase === p) { state.applyPhase = ""; renderApplyBanner(); } }, autoClearMs);
}
// applyStageText makes the server's stage token readable ("kernel_plane" → "kernel plane"). The
// server names the plane it is working on; this never invents a phase it was not told about.
function applyStageText(stage) { return String(stage || "").replace(/[_-]+/g, " ").trim(); }
const routingIsOff = () => { const r = state.applyState && state.applyState.routing; return !!r && !r.enabled; };
function renderApplyBanner() {
  const host = document.getElementById("apply-banner");
  if (!host) return;
  const phase = state.applyPhase;
  let cls = "", role = "status", msg = "", acts = [];
  if (phase === "applying")            { cls = "ab-info"; msg = t("Applying changes…"); }
  else if (phase === "applied")        { cls = "ab-ok";   msg = t("Changes applied successfully."); }
  // With routing switched off nothing was active to keep: the failed Apply was a switch-on attempt.
  else if (phase === "failed")         { cls = "ab-err"; role = "alert"; msg = routingIsOff() ? t("Apply failed") : t("Apply failed — the previous configuration is still active."); acts = ["review"]; }
  else if (phase === "failed-attention"){ cls = "ab-err"; role = "alert"; msg = t("Applied, but a component needs attention:"); acts = ["diag", "review"]; }
  // Plain "unapplied changes" no longer gets a banner (UI review stage 3): the header pill and its
  // Review button already say it on every page, and the banner repeated it. Only the apply phases
  // (running, done, failed) use the banner.
  else { host.hidden = true; host.textContent = ""; host.removeAttribute("role"); host.removeAttribute("aria-live"); return; }
  host.hidden = false;
  host.className = "apply-banner " + cls;
  host.setAttribute("role", role);
  host.setAttribute("aria-live", role === "alert" ? "assertive" : "polite");
  host.textContent = "";
  const row = el("div", { class: "ab-row" });
  if (phase === "applying") row.appendChild(el("span", { class: "ab-spin", "aria-hidden": "true" }));
  const msgEl = el("span", { class: "ab-msg" }, msg);
  // The stage is polled from GET /api/apply/status every 1.5 s while the POST is out (applyConfig)
  // — the only honest progress there is on a multi-second Apply.
  if (phase === "applying" && state.applyStage) msgEl.appendChild(el("span", { class: "ab-stage" }, " — " + applyStageText(state.applyStage)));
  row.appendChild(msgEl);
  if (phase === "failed-attention" && state.applyProblems.length) {
    row.appendChild(el("ul", { class: "ab-problems" }, ...state.applyProblems.map(p => el("li", {},
      el("span", { class: "ab-problem-msg" }, (p.stage ? applyStageText(p.stage) + ": " : "") + (p.message || "")),
      p.remedy ? el("span", { class: "hint ab-problem-remedy" }, " " + p.remedy) : null))));
  }
  if (acts.length) {
    const bx = el("div", { class: "ab-actions" });
    acts.forEach(a => {
      if (a === "review")      bx.appendChild(el("button", { class: "btn btn-ghost btn-sm", type: "button", onclick: () => openReviewChanges() }, t("Review changes")));
      else if (a === "diag")   bx.appendChild(el("button", { class: "btn btn-primary btn-sm", type: "button", onclick: () => { location.hash = "#diagnostics"; } }, t("Open Diagnostics")));
    });
    row.appendChild(bx);
  }
  host.appendChild(row);
}

/* ---------- routing switch ---------- */
// POST /api/routing/switch (server/routingswitch.go). State rides on the /api/state poll.
let routingBusy = false;
function renderRoutingSwitch() {
  const box = document.getElementById("routingsw"), host = document.getElementById("routing-banner");
  const r = state.applyState && state.applyState.routing;
  if (!box || !host) return;
  if (!r) { box.hidden = true; host.hidden = true; return; }
  const on = !!r.enabled;
  // The "Routing is switched off" card says something that stopped being true (U-F5).
  if (on) { const ae = $("#apply-error"); if (ae && ae.dataset.kind === "routing-off") hideApplyError(); }
  // The core guard (server/coreguard.go): sing-box cannot run, so the committed configuration runs
  // without what needed it, or could not. Its sentence is the daemon's own.
  const g = on && state.applyState.core_guard;
  // Rebuilt only when something shown changed: the 10 s poll must not take focus off the switch.
  const alt = !on && (!r.restorable || !!r.error);
  const sig = [on, r.error, alt, routingBusy, t("Routing"), JSON.stringify(g)].join("|");
  if (box.dataset.sig === sig) return;
  box.dataset.sig = sig;
  paintHero();
  box.hidden = false;
  box.textContent = "";
  const sw = switchEl(on, () => toggleRouting(!on), t("Routing") + switchWord(on));
  if (routingBusy) sw.setAttribute("aria-disabled", "true");
  box.classList.toggle("off", !on);
  box.append(el("span", { class: "rs-label", "aria-hidden": "true" }, t("Routing")), sw);
  host.hidden = !!on && !g;
  host.textContent = "";
  host.classList.toggle("ab-err", !!g && !g.engaged);
  if (g) {
    host.appendChild(el("div", { class: "ab-row" },
      el("span", { class: "ab-msg" }, el("b", {}, g.engaged ? t("Running without sing-box") : t("sing-box cannot run")),
        " " + (g.engaged ? g.message || "" : ""), g.error ? el("span", { class: "ab-stage" }, (g.engaged ? " — " : "") + g.error) : null),
      el("div", { class: "ab-actions" }, el("button", { class: "btn btn-sm" + (g.reason === "absent" ? " btn-primary" : ""), type: "button",
        onclick: () => { location.hash = g.reason === "absent" ? "#updater" : "#diagnostics"; } }, g.reason === "absent" ? t("Install sing-box") : t("Open Diagnostics")))));
  }
  if (on) return;
  host.appendChild(el("div", { class: "ab-row" },
    el("span", { class: "ab-msg" }, t("WayHop's routing is off: all traffic goes straight out through the WAN."),
      r.kill_switch_held ? " " + t("The kill-switched lists stay blocked: their traffic is never sent to the provider.") : null,
      r.error ? el("span", { class: "ab-stage" }, " — " + r.error) : null),
    el("div", { class: "ab-actions" },
      // Nothing applied to restore, or the last switch-on failed: Switch on can only repeat that, and
      // applying the saved configuration as the switch-on is the way back (server/applyoff.go).
      alt ? el("button", { class: "btn btn-primary btn-sm", type: "button", disabled: routingBusy || applyInFlight ? "" : null,
        onclick: () => { hideApplyError(); applyConfig(true, { switchOn: true }); } }, t("Apply and switch routing on")) : null,
      el("button", { class: "btn btn-sm" + (alt ? "" : " btn-primary"), type: "button",
      disabled: routingBusy ? "" : null, onclick: () => toggleRouting(true) }, t("Switch on")))));
}
async function toggleRouting(enable) {
  if (routingBusy) return;
  const rs = (state.applyState || {}).routing || {};
  const msg = enable ? t("Switch WayHop's routing back on? The last applied configuration is restored.")
    : t("Switch WayHop's routing off? All traffic goes straight out through the WAN; the tunnels stay up but carry nothing. Your configuration is kept.") +
      (rs.kill_switch_would_hold ? " " + t("The kill-switched lists stay blocked: their traffic is never sent to the provider.") : "");
  // Switching off sends every device straight to the provider: the safe answer has the focus, and
  // both buttons say what they do (C4B-H1, RULES R4).
  if (!await modalConfirm(msg, enable ? { okLabel: t("Switch routing on"), cancelLabel: t("Keep it off") }
    : { okLabel: t("Switch routing off"), cancelLabel: t("Keep routing on"), focusCancel: true, danger: true })) return;
  routingBusy = true; renderRoutingSwitch();
  try {
    const r = await api.post("/api/routing/switch", { enabled: enable });
    if (r && r.routing) state.applyState.routing = r.routing;
  } catch (e) {
    const d = e.data || {};
    if (d.routing) state.applyState.routing = d.routing;
    toast(e.message, "err");
    // The detail (up to 2 KiB of tool output) and the remedy do not fit a toast: the failure card keeps
    // them, and a switch-on that failed offers the saved configuration as the other way on.
    showApplyError({ title: t("Routing"), message: e.message, detail: d.detail, note: d.remedy || "",
      switchOn: enable && d.code === "APPLY_FAILED", save: true, review: false, diag: true });
  } finally { routingBusy = false; renderRoutingSwitch(); refreshApplyState(); }
}
const findEndpoint = id => state.profile.endpoints.find(e => e.id === id);
// QA-152. ifMatch(o) is the If-Match of a save of o, a connection, group or routing list: o's own
// revision as loadProfile loaded it (o._rev), so the save is refused when that object was saved since
// and passes whatever else was. keepRev(o, r) takes the revision a save of o answered (r.rev) when
// the save was made from o's revision (r.was): the page mirrors the save in o, so o stays current.
const ifMatch = o => o && o._rev ? { "If-Match": o._rev } : {};
const keepRev = (o, r) => { if (o && r && r.rev && r.was === o._rev) o._rev = r.rev; };
const findGroup = id => state.profile.groups.find(g => g.id === id);
const plainNameOf = id => (findEndpoint(id) || findGroup(id) || {}).name ||
  ((state.ndmPolicies || []).find(p => "ndm-policy:" + p.name === id) || {}).description || id;
// splitExit reads an exit label the daemon builds for a table the elector owns: "<tag> (<iface>)",
// the group or "list:<id>" and the link it holds now. Ids never contain " (".
const splitExit = label => {
  const m = /^(.+) \(([^()\s]+)\)$/.exec(label || "");
  return m ? { tag: m[1], iface: m[2] } : { tag: label || "", iface: "" };
};
// exitTagName is a tag by the name the operator gave it, a fastest list's own egress ("list:<id>")
// by the list's name.
const exitTagName = tag => {
  if (tag.startsWith("list:")) {
    const rl = ((state.profile && state.profile.routing_lists) || []).find(l => l.id === tag.slice(5));
    return (rl && (rl.name || rl.id)) || tag.slice(5);
  }
  return plainNameOf(tag);
};
// nameOf is an endpoint, group, access policy or exit label by its display name: "grp-awg31 (nwg5)"
// reads "AWG31 (nwg5)", "list:telegram (nwg5)" reads "Telegram (nwg5)".
const nameOf = id => {
  const { tag, iface } = splitExit(id);
  const n = exitTagName(tag);
  return iface ? n + " (" + iface + ")" : n;
};

/* ---------- formatting ---------- */
function fmtRate(bps) {
  const bits = (bps || 0) * 8;
  if (bits >= 1e9) return (bits / 1e9).toFixed(2) + " " + t("Gbit/s");
  if (bits >= 1e6) return (bits / 1e6).toFixed(2) + " " + t("Mbit/s");
  if (bits >= 1e3) return (bits / 1e3).toFixed(2) + " " + t("kbit/s");
  return Math.round(bits) + " " + t("bit/s");
}
const fmtTime = ms => new Date(ms).toLocaleTimeString("en-GB");

/* ---------- toast ---------- */
// asList takes what the profile ACTUALLY holds and returns something a form can join.
//
// A params field the panel writes as a list does not always come back as one. It can arrive as a
// scalar from an import, from an older profile, or from a file somebody edited by hand — and
// `(x || []).join(",")` throws on a string, which is not a cosmetic failure: the throw happens while
// the Edit form is being built, so no dialog appears at all. Measured on the demo, whose "Home
// WireGuard" endpoint stores `local_address: "10.7.0.2/32"` — the row is listed, its Edit button is
// enabled, pressing it throws `TypeError: (P.local_address || []).join is not a function` and nothing
// opens. An object you can see and cannot edit.
//
// A scalar becomes a one-element list, so a value like "10.7.0.2/32" displays unchanged; the save
// path already splits the field back into an array, so editing one of these normalises it.
function asList(v) {
  if (Array.isArray(v)) return v;
  if (v === undefined || v === null || v === "") return [];
  return [v];
}

// mono renders a block of machine output — a script, a command's stdout, a check's detail.
//
// It lives here, in the always-loaded file, because TWO chunks call it: page-server.js (which used to
// define it) and page-diagnostics.js. Route chunks load only when their route is first opened, so on
// any visit that reached Diagnostics without passing through Set up Server — a bookmark, a reload on
// that page, the ordinary way somebody checks their router — this threw
// `ReferenceError: mono is not defined` from the row renderer and took the ENTIRE battery with it:
// zero rows, the button stuck disabled forever, while the daemon had answered in 1.3 seconds with
// thirteen results. Measured on a live router and reproduced on the demo.
//
// The suite did not catch it because its page sweep visits `server` second and `diagnostics` eighth,
// so the chunk that defined this was already loaded by the time it mattered — a pass that depended on
// the order of the walk rather than on the code being right.
function mono(text) {
  return el("div", { style: "font-family:ui-monospace,Consolas,monospace;font-size:12px;white-space:pre-wrap;overflow-wrap:anywhere;background:var(--card-2);border-radius:7px;padding:10px 12px;max-height:280px;overflow:auto;line-height:1.5" }, text || "(no output)");
}

// action (optional): { label, onclick } — one button in the toast ("Undo", "Put it back"), which
// keeps the toast up longer so it can be reached, and closes it when pressed.
function toast(msg, kind = "info", action) {
  // Localize whole-string toasts via the dictionary; concatenated/interpolated
  // messages that aren't an exact key pass through unchanged.
  // A new toast REPLACES the older one of its kind instead of stacking under it, and an outcome (ok /
  // err) replaces the opposite outcome too: the review saw "Host required" and "Server saved" on
  // screen together, the second contradicting the first. Only the newest outcome is the true one.
  const box = $("#toasts");
  if (!box) return;
  // On a phone the Safe Test banner is a fixed bottom bar; the toasts stand on top of it (C5-19).
  const fsb = document.getElementById("failsafe-banner");
  if (fsb) document.documentElement.style.setProperty("--fs-bar-h", (fsb.offsetHeight || 0) + "px");
  const outcome = kind === "ok" || kind === "err";
  for (const old of [...box.children]) {
    const k = old.dataset.kind;
    if (k === kind || (outcome && (k === "ok" || k === "err"))) old.remove();
  }
  // An error the daemon passed through raw (a Go error chain, a sing-box or ndmc message) is said as
  // a sentence in the panel's language with what to do; the raw text stays one click away for support.
  const body = kind === "err" ? errNode(msg) : (typeof t === "function" ? t(msg) : msg);
  const node = el("div", { class: "toast " + kind, role: kind === "err" ? "alert" : "status", "data-kind": kind }, body);
  if (action && action.label) {
    node.appendChild(el("button", { class: "btn btn-sm toast-act", type: "button",
      onclick: () => { node.remove(); action.onclick(); } }, action.label));
  }
  box.appendChild(node);
  // A toast with a "Technical details" fold lives longer, and not while the fold is open or hovered.
  const folded = node.querySelector("details");
  const ttl = action || folded ? 10000 : 4200;
  const drop = () => { if (folded && (folded.open || node.matches(":hover"))) { setTimeout(drop, 3000); return; } node.remove(); };
  setTimeout(drop, ttl);
}

// errHuman maps a raw daemon error to one sentence in plain words with the next step, or null when
// the text is none of the known kinds. Order matters: the first match wins, so the specific causes
// (a certificate, a full disk) come before the generic ones (a timeout, a cut connection). The
// sentences are dictionary keys; the raw error is never altered, only shown behind "Details".
const ERR_KINDS = [
  // A Review undo the validator refused because what is left would use a switched-off connection
  // (U-F7): names, not ids, and the order that works. The second element may be a function of the match.
  [/undo failed: (group|rule|routing list) "([^"]+)": (?:member|outbound|download_via) "([^"]+)"(?: is disabled| targets a disabled endpoint)/,
    m => t("This undo would switch «{1}» off while {0} «{2}» still uses it. Undo the change to «{2}» first (or take «{1}» out of it), then undo this one.",
      t(m[1]), nameOf(m[3]) || m[3], (m[1] === "routing list" ? rlNameOf(m[2]) : nameOf(m[2])) || m[2])],
  // WayHop's own refusal (listfeed SSRF guard), not the source failing (C5-05).
  [/refusing to fetch from internal address/i, L("WayHop does not download lists from an address inside the local network or on the router itself. Use the list's public address.")],
  [/Failed to fetch|NetworkError when attempting|Load failed/i, L("The panel could not reach WayHop. Check that the router is on and reachable, then reload the page.")],
  [/no space left on device/i, L("The router's storage is full. Free some space (remove unused components on the Components page), then try again.")],
  [/x509:|certificate (?:signed by unknown|has expired|is valid for|is not valid)|tls: failed to verify/i, L("The server's TLS certificate was not accepted: expired, self-signed or issued for another name. Check the address and the router's clock.")],
  [/no such host|server misbehaving|lookup [^ ]+ on [^ ]+: /i, L("The router could not resolve the server's name. Check the address, and that the router itself has working DNS.")],
  // Go's own words for a wrong scheme, a TLS handshake refused and a proxy that would not connect (U-F8).
  [/server gave HTTP response to HTTPS client/i, L("The server speaks plain HTTP on that port: use an http:// address, or the server's HTTPS port.")],
  [/tls: handshake failure|remote error: tls:|tls: first record does not look like a TLS handshake/i, L("The TLS handshake with the server failed: the address or port may not be an HTTPS service, or something on the way blocks it.")],
  [/proxyconnect/i, L("The proxy on the way to the server refused or dropped the connection. Check the path the request takes (its «via» setting).")],
  [/connection refused/i, L("The server refused the connection: nothing answers on that address and port. Check the address, the port and that the service runs.")],
  [/network is unreachable|no route to host/i, L("The router has no route to that address. Check the router's internet connection and its tunnels.")],
  [/i\/o timeout|deadline exceeded|Client\.Timeout|handshake timeout|timed out/i, L("The server did not answer in time. Check that it is up and reachable from the router, then try again.")],
  [/connection reset by peer|unexpected EOF|broken pipe|: EOF$/i, L("The connection was cut off midway. Try again, or try through another exit.")],
  [/\b(?:HTTP|status|status code)\s*:?\s*40[13]\b/i, L("The server refused access (HTTP 401/403). Check the link or the token.")],
  [/\b(?:HTTP|status|status code)\s*:?\s*404\b/i, L("Nothing was found at that address (HTTP 404). Check the URL.")],
  [/\b(?:HTTP|status|status code)\s*:?\s*5\d\d\b/i, L("The server failed to answer the request (HTTP 5xx). Try again later.")],
  [/permission denied|operation not permitted/i, L("The router refused the operation for lack of permission. WayHop has to run as root on the router.")],
  [/invalid character .* looking for|cannot unmarshal|unexpected end of JSON/i, L("The answer could not be read: it is not in the expected format. Check that the address points at the right thing.")],
  // Validator words reaching a form raw (U-D4, U-A10): the field in plain words, the raw text in details.
  [/\bport\b[^:\n]{0,30}\bout of range\b/i, L("A port is out of range: enter a number from 1 to 65535.")],
  [/^Entr(?:y|ies) (.+?) (?:is not a site name or an IP address|are not site names or IP addresses)\. /,
    m => t("Not a site name or an IP address: {0}. Type a site as example.com (no spaces, * or address path; .example.com also matches its subdomains) or an address as 192.0.2.1 or 192.0.2.0/24.", m[1])],
  [/(?:^|: )enter a valid host or IP( address)?$/i,L("Enter a host name or an IP address, with no options or spaces.")],
  [/dns server "[^"]*": server "[^"]*" is not an IP address or a host name/i, L("The resolver's server must be an IP address or a host name, with no https://, port or path: a DoH path goes in «DoH path».")],
  [/^A group named (".*") already exists\. /, m => t("A group named {0} already exists: choose another name.", m[1])],
  // The three Settings refusals still written under their fields in English (config.Validate).
  [/^offload_devices entry (".*?") must be/, m => t("{0} is not an interface name: use letters, digits, dots, dashes or underscores, up to 15 characters.", m[1])],
  [/^throughput budget and WAN idle threshold are out of range/, L("Enter a monthly budget from 0 to 10000000 MB.")],
  [/^throughput source ".*" must be an http\(s\) URL/, L("Enter the test file address with http:// or https://, without a user name, password or #.")],
  [/needs a bootstrap domain_resolver/i,L("A resolver given by a host name needs a bootstrap resolver to look that name up: pick one, or enter an IP address.")],
  [/\bndmc\b|\bNDM\b/, L("The router's own configuration service (NDM) refused the command. The details say what it answered.")],
  [/sing-box|decode config|FATAL\[/i, L("sing-box refused the configuration. The details name the part it did not accept; Diagnostics, Log analysis explains known errors.")],
  [/context canceled/i, L("The operation was cancelled before it finished.")],
];
// rlNameOf is a routing list's name for its id, or "" when there is none.
function rlNameOf(id) {
  const l = ((state.profile && state.profile.routing_lists) || []).find(x => x.id === id);
  return l ? (l.name || l.id) : "";
}
function errHuman(msg) {
  const raw = String(msg == null ? "" : msg);
  const hit = ERR_KINDS.find(([re]) => re.test(raw));
  if (!hit) return null;
  // A caller that already put its own translated words in front ("Импорт не удался: fetch failed: …")
  // keeps them: the sentence replaces only the raw tail.
  const m = /^([^A-Za-z]*[А-Яа-яЁёІіЎўЇїЄєҐґ][^:]*):\s/.exec(raw);
  const text = typeof hit[1] === "function" ? hit[1](raw.match(hit[0])) : t(hit[1]);
  return { text: (m ? m[1] + ": " : "") + text, raw };
}
// errNode renders an error message for a toast or an inline error line: a dictionary sentence as is,
// a known raw error as its plain sentence with the raw text under "Details", anything else unchanged.
function errNode(msg) {
  if (typeof t !== "function") return String(msg);
  const s = String(msg == null ? "" : msg);
  const direct = t(s);
  if (direct !== s) return direct;
  const tpl = typeof hcText === "function" ? hcText(s) : s;
  if (tpl !== s) return tpl;
  const h = errHuman(s);
  if (!h) return s;
  return el("span", { class: "err-human" }, el("span", {}, h.text),
    el("details", { class: "err-raw" }, el("summary", {}, t("Technical details")), el("code", {}, h.raw)));
}

// toastSavedPendingApply is the one notice for a change that is saved but reaches the router only
// with the next Apply, on every page (UI review cycle 2, wave 5: Settings, Routing and DNS each said
// it differently, or not at all). Its button opens the same Review & Apply dialog as the header.
// what (optional) names the change first ("route → NL"), already translated by the caller.
function hostPort(h, p) {
  h = String(h || "");
  return (h.includes(":") && !h.startsWith("[") ? "[" + h + "]" : h) + (p ? ":" + p : "");
}

function unmatchableToast(lines) {
  toast(t("These entries match nothing and were kept as they are — fix them in their list: {0}.", lines.join("; ")), "info");
}

function toastSavedPendingApply(what) {
  toast((what ? what + ". " : "") + t("Saved. Takes effect after «Review and apply»."), "ok",
    typeof openReviewChanges === "function" ? { label: t("Review and apply"), onclick: () => openReviewChanges() } : null);
}

// pendingMark is the small "awaiting apply" marker beside a control whose change is saved but not
// applied yet. key names the change the way GET /api/changeset does: "<object_type>:<id>" or, for one
// field of an object (the DNS plane's switches), "<object_type>:<id>:<field>". paintPendingMarks
// shows the markers whose change the plan still lists; when the daemon cannot compute a plan (no
// applied baseline yet) it falls back to the edits made in this tab while the backend says pending.
function pendingMark(key) {
  return el("span", { class: "pend-mark", "data-pending-key": key, hidden: "" }, t("awaiting apply"));
}
const _pendingLocal = new Set();
let _pendingSeq = 0;
async function paintPendingMarks(touchedKey) {
  if (touchedKey) _pendingLocal.add(touchedKey);
  if (!document.querySelector("[data-pending-key]")) return;
  const seq = ++_pendingSeq;
  let keys = null;
  try {
    const cs = await api.get("/api/changeset");
    if (cs && cs.baseline_available) {
      keys = new Set();
      (cs.changes || []).forEach(c => {
        keys.add(c.object_type + ":" + c.id);
        if (c.field) keys.add(c.object_type + ":" + c.id + ":" + c.field);
      });
    }
  } catch (_) { /* unreadable plan: fall back below */ }
  if (seq !== _pendingSeq) return; // a newer paint is on its way
  if (!keys) {
    if (!(state.applyState && state.applyState.pending)) _pendingLocal.clear();
    keys = _pendingLocal;
  }
  document.querySelectorAll("[data-pending-key]").forEach(m => { m.hidden = !keys.has(m.getAttribute("data-pending-key")); });
  // A page that filters on these markers (Routing's "Awaiting apply" chip) recounts when they move.
  document.dispatchEvent(new CustomEvent("wh:pending-painted"));
}

/* ---------- theme (dark/light) ---------- */
// Pref is "system" | "dark" | "light", persisted client-side (not server config).
const THEME_KEY = "wr-theme";
const themePref = () => localStorage.getItem(THEME_KEY) || "system";
function resolveTheme(pref) {
  if (pref === "light" || pref === "dark") return pref;
  return window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
}
// Setting data-theme="light" triggers the [data-theme=light] palette override;
// "dark" just falls back to the :root defaults. Applied at load so there's no flash.
const applyTheme = pref => document.documentElement.setAttribute("data-theme", resolveTheme(pref));
function setThemePref(pref) {
  if (pref === "system") localStorage.removeItem(THEME_KEY); else localStorage.setItem(THEME_KEY, pref);
  applyTheme(pref);
}
applyTheme(themePref());
if (window.matchMedia) {
  window.matchMedia("(prefers-color-scheme: light)").addEventListener("change", () => {
    if (themePref() === "system") applyTheme("system");
  });
}

/* ---------- i18n (English-keyed; dictionaries live in i18n.js) ---------- */
// English literals ARE the keys: t() returns the active-language string when a
// translation exists, otherwise the original English — so dynamic data (names, IPs,
// numbers) and not-yet-translated text pass through unchanged. Use {0},{1}… for
// interpolation: t("Added {0}", name). Dictionaries + language metadata come from
// i18n.js (window.WR_DICTS / WR_LANGS / WR_RTL), loaded before this file.
const LANG_KEY = "wr-lang";
const DICTS = window.WR_DICTS || {};
// The inline RU supplement that used to sit here is gone. It filled dictionary keys the generated
// i18n.js was missing, additively, "until the dict is regenerated" — and the dict has been
// regenerated: all 195 of its keys are present in web/dist/i18n/ru.js with translations, so the
// merge could never fire. Inert or not, it was 20 KB raw / 9.5 KB gzip of Russian in the EAGER
// bundle, downloaded by every user in every language, while the real dictionaries are already
// split per language and loaded one at a time. New strings belong in .claude/i18n/dicts/*.json
// and reach the browser through i18n.js; there is no second home for them.

const I18N_LANGS = window.WR_LANGS || [{ code: "en", name: "English" }];
const RTL_LANGS = new Set(window.WR_RTL || ["fa"]);
const hasDict = c => c === "en" || DICTS[c] != null;
// i18n-loader.js's WR_PICK, so t() reads the file it loaded (a legacy stored "zh" too). Memoised.
const LANG_RESOLVED = new Map();
function detectLang(stored) {
  const memo = stored + " " + navigator.language, pick = window.WR_PICK || (() => "");
  if (!LANG_RESOLVED.has(memo)) LANG_RESOLVED.set(memo, pick(stored) || pick(navigator.language || "en") || "en");
  return LANG_RESOLVED.get(memo);
}
const langResolved = (() => { const v = localStorage.getItem(LANG_KEY); return v && hasDict(v) ? v : detectLang(v); })();
const lang = () => langResolved;
function setLang(v) {
  // Reloading in the requested language would silently discard unsaved form edits — the same hazard
  // the SPA nav guard covers for hash navigation. Consult the shared registry first; on cancel,
  // return false so the caller can revert the language <select>.
  const requested = v || "auto";
  if (!I18N_LANGS.some(l => l.code === requested)) {
    toast(t("Error: ") + t("Language"), "err");
    return false;
  }
  const h = location.hash || "#dashboard";
  if (typeof hasUnsavedPageEdits === "function" && hasUnsavedPageEdits(h)) {
    if (!confirm(t("You have unsaved changes on this page. Leave without saving?"))) return false;
    discardPageEdits(h);
  }
  if (requested === "auto") localStorage.removeItem(LANG_KEY); else localStorage.setItem(LANG_KEY, requested);
  // Only the boot-selected dictionary is present: index.html deliberately downloads one language,
  // not the 2 MB all-language bundle. A route-only render cannot switch to an absent dictionary and
  // used to interpret that absence as Auto, making every non-English choice snap straight back.
  // Reload after persisting the requested code so i18n-loader.js fetches that dictionary before
  // app.js renders. The dirty-page confirmation/discard above prevents this safe reload from losing
  // edits silently (and prevents beforeunload from asking the same question a second time).
  location.reload();
  return true;
}
function t(s, ...args) {
  const d = DICTS[lang()];
  let out = d && d[s] != null ? d[s] : s;
  args.forEach((a, i) => { out = out.split("{" + i + "}").join(a); });
  return out;
}

// tn is t() for a phrase whose wording depends on a COUNT.
//
// Measured on a live router: the review header read "1 pending changes". One key, one form,
// and the number in front of it makes the sentence wrong exactly when there is a single thing to
// look at. German, Spanish, French and Portuguese carried the same fault in their own words
// ("1 offene Änderungen", "1 cambios pendientes"); the Slavic dictionaries had already dodged it by
// rewriting the phrase so no form is needed ("Ожидают применения: {0}") — a workaround per string,
// which is why it never generalised.
//
// The forms live in the translation, separated by "|", rather than in extra keys: one key per phrase
// keeps the dictionary shape and the coverage gate exactly as they are, and a translator who needs
// three forms writes three without anyone adding two more keys in nine files. A translation with
// fewer forms than the language asks for falls back to its last one, so a single-form entry is a
// valid entry and not a crash.
function pluralIndex(code, n) {
  const x = Math.abs(Number(n) || 0);
  switch (String(code || "en").slice(0, 2).toLowerCase()) {
    // Russian, Ukrainian, Belarusian: one / few / many, by the last digit with the teens excepted.
    case "ru": case "uk": case "be": {
      const m10 = x % 10, m100 = x % 100;
      if (m10 === 1 && m100 !== 11) return 0;
      if (m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14)) return 1;
      return 2;
    }
    case "tr": case "zh": return 0;   // Turkish and Chinese do not pluralise a noun that carries a number
    case "fr": return x < 2 ? 0 : 1;  // French treats 0 as singular
    case "fa": return x <= 1 ? 0 : 1;
    default: return x === 1 ? 0 : 1;  // en, de, es, pt
  }
}

function tn(key, n, ...args) {
  const forms = String(t(key)).split("|");
  const form = forms[Math.min(pluralIndex(lang(), n), forms.length - 1)];
  let out = form;
  [n, ...args].forEach((a, i) => { out = out.split("{" + i + "}").join(a); });
  return out;
}
// i18nApply localizes a freshly-rendered (English) subtree in place: every text node
// and title/placeholder/aria-label whose English text is a dictionary key is swapped.
// This translates pages/modals built from hardcoded English without wrapping each
// string in t(); dynamic data isn't a key, so it passes through. No-op for English.
// The operator's own names are data, not UI text: a list named "Block" must not read "Блокировать".
let i18nNamesFor = null, i18nNames = null;
function i18nUserNames() {
  const p = typeof state !== "undefined" && state ? state.profile : null;
  if (!p) return null;
  if (p !== i18nNamesFor) {
    i18nNamesFor = p;
    i18nNames = new Set();
    for (const k of ["endpoints", "groups", "routing_lists", "rules"]) {
      for (const o of p[k] || []) if (o && o.name) i18nNames.add(String(o.name).trim());
    }
  }
  return i18nNames;
}
function i18nApply(root) {
  if (!root) return;
  const d = DICTS[lang()];
  if (!d) return;
  const names = i18nUserNames();
  const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, null);
  const nodes = [];
  for (let n = w.nextNode(); n; n = w.nextNode()) nodes.push(n);
  for (const node of nodes) {
    const tx = node.nodeValue;
    const tr = tx.trim();
    if (names && names.has(tr)) continue;
    if (d[tx] != null) { node.nodeValue = d[tx]; continue; }
    if (!tr || d[tr] == null) continue;
    const lead = tx.slice(0, tx.length - tx.trimStart().length);
    const trail = tx.slice(tx.trimEnd().length);
    node.nodeValue = lead + d[tr] + trail;
  }
  ["title", "placeholder", "aria-label"].forEach(attr => {
    root.querySelectorAll("[" + attr + "]").forEach(e => {
      const v = e.getAttribute(attr);
      if (v && d[v] != null && !(names && names.has(v.trim()))) e.setAttribute(attr, d[v]);
    });
  });
}
// i18nObserve catches content inserted AFTER a render hook ran — modal tabs, lazily
// shown panels, async-loaded API data, toasts — by localizing each inserted subtree
// on the next frame. i18nApply only rewrites text matching an English key and mutates
// characterData (which this childList observer ignores), so it never loops and is a
// no-op in English.
const i18nQueue = new Set();
let i18nScheduled = false;
function i18nFlush() {
  i18nScheduled = false;
  const nodes = [...i18nQueue];
  i18nQueue.clear();
  for (const n of nodes) if (n.isConnected) i18nApply(n);
}
function i18nObserve() {
  if (!window.MutationObserver) return;
  new MutationObserver(muts => {
    for (const m of muts) for (const n of m.addedNodes) if (n.nodeType === 1) i18nQueue.add(n);
    // setTimeout, not requestAnimationFrame: rAF is throttled/suspended in background
    // or headless tabs, which would leave late-inserted content untranslated.
    if (i18nQueue.size && !i18nScheduled) { i18nScheduled = true; setTimeout(i18nFlush, 0); }
  }).observe(document.body, { childList: true, subtree: true });
}
// Static chrome (nav labels + topbar) lives in index.html, outside any render();
// translate it directly. data-page -> English label.
// The route key stays "updater" — it is in bookmarks, in the gates' page sweeps and in the daemon's
// own API paths — but the LABEL is "Components", because the section is not about updating WayHop.
// This build has no self-update channel at all (private repository), and what the page really does is
// install the optional protocol engines a router needs only when its kernel cannot carry a protocol
// itself. Naming it "Updater" made an absent sing-box read as an update the operator had missed.
const NAV_LABELS = { dashboard: "Dashboard", server: "Set up Server", connections: "Connections", failover: "Exit groups", routing: "Routing", dns: "DNS", updater: "Components", diagnostics: "Diagnostics", settings: "Settings" };
// Short hover explanations for each nav item (data-page -> English tooltip). Applied as the
// element's title in translateChrome so they localize alongside the labels.
const NAV_TOOLTIPS = {
  dashboard: "Overview — status, live connections, traffic, and routing-list health",
  server: "Provision a fresh server into a proxy over SSH, and manage existing ones",
  connections: "Your proxy/VPN connections — add, import, edit and test them",
  failover: "Exit groups: which connection your lists use, and where they switch if it goes down",
  routing: "Send chosen domain/IP lists through a tunnel; everything else stays direct",
  dns: "Encrypted, split, failover-aware DNS — hides lookups from the ISP, degrades gracefully",
  updater: "Optional protocol engines — what is installed, what it would unlock, and where it lands",
  diagnostics: "Health checks — connectivity, DNS, IPv6, exit IP, ping/traceroute",
  settings: "Ports, routing mode, web panel, fail-safe and other options",
};
function translateChrome() {
  document.documentElement.setAttribute("lang", lang());
  document.documentElement.setAttribute("dir", RTL_LANGS.has(lang()) ? "rtl" : "ltr");
  document.querySelectorAll(".nav-item").forEach(it => {
    const en = NAV_LABELS[it.dataset.page];
    if (!en) return;
    const ico = it.querySelector(".ico");
    it.textContent = "";
    if (ico) it.appendChild(ico);
    it.appendChild(document.createTextNode(" " + t(en)));
    const tip = NAV_TOOLTIPS[it.dataset.page];
    if (tip) it.title = t(tip); // hover explanation, localized
  });
  const ab = document.getElementById("applybtn");
  // Static chrome that is NOT rebuilt per render must be re-rendered from its English
  // source on every language switch (like the nav above) — translating it in place
  // would stick it in the first language chosen, since the swapped text is no longer
  // an English key.
  if (ab) paintApplyButton(ab);
  try { reflectDirty(); } catch (e) {} // re-assert the dirty title/marker after a language switch
  const bs = document.querySelector(".brand .bs");
  if (bs) bs.textContent = t("proxy control");
  const burger = document.querySelector(".nav-burger");
  if (burger) burger.setAttribute("aria-label", t("Menu")); // mobile drawer toggle — localize its screen-reader name
  try { updateStatusPill(); } catch (e) {} // re-localize the live status pill
  try { renderRoutingSwitch(); } catch (e) {} // and the routing switch + its banner
}

/* ---------- restart the WayHop service ---------- */
// opts.confirmed: the caller already asked (Settings' "Save and restart"), so the confirm is skipped.
// opts.nextURL: the panel moves there with the restart (a new port or host), so this page cannot poll
// itself back: it goes to the new address after the daemon has had time to come up. A click handler
// passes an Event here, which carries neither field.
async function restartService(opts) {
  const o = opts && opts.confirmed === true ? opts : {};
  if (!o.confirmed && !await modalConfirm(t("Restart the WayHop service now?\nThe web panel will be unavailable for a few seconds while the init system brings it back."),
    { danger: true, title: t("Restart WayHop?"), okLabel: t("Restart WayHop") })) return;
  try { await api.post("/api/service/restart"); }
  catch (e) { return toast(e.message, "err"); }
  if (o.nextURL) {
    toast(t("Restarting… the panel moves to {0}.", o.nextURL), "info");
    setTimeout(() => { location.href = o.nextURL; }, 6000);
    return;
  }
  toast("Restarting… the panel will reconnect when it's back.", "info");
  // The daemon exits ~1s after responding. Wait past that, then poll a light
  // endpoint until it answers again, then reload onto the fresh instance.
  setTimeout(() => {
    let tries = 0;
    const iv = setInterval(async () => {
      tries++;
      try {
        const r = await fetch("/api/health", { cache: "no-store" });
        if (r.ok) { clearInterval(iv); toast("Back online — reloading.", "ok"); setTimeout(() => location.reload(), 500); return; }
      } catch (_) { /* still down */ }
      if (tries > 40) { clearInterval(iv); toast("Still reconnecting — reload the page manually if it doesn't return.", "err"); }
    }, 1500);
  }, 2500);
}

/* ---------- live traffic graph ---------- */
const MAXG = 90;
const GRAPH_WINDOW_SEC = 300; // fixed 5-min X window: the plot SCROLLS (stable width), never compresses as samples accumulate
let graphCanvas = null;
// Per-interface throughput series for the multi-line graph: iface name -> [{t, r}] where r is the
// TOTAL rate (down+up, bytes/s) computed from successive /api/system counters. ifaceOrder keeps a
// stable insertion order so each iface keeps its colour + legend slot across ticks.
let ifaceSeries = {};
let ifaceOrder = [];
let graphHover = null; // pointer X (CSS px within the canvas) while hovering the graph, else null
// A distinct-hue palette for the per-interface lines (assigned by ifaceOrder index, wraps if needed).
const IFACE_COLORS = ["#4f8cff", "#22c55e", "#f59e0b", "#ef4444", "#06b6d4", "#84cc16", "#eab308", "#14b8a6"];
// isTunnelIface: only the TUNNEL interfaces get a graph line — each maps to an exit tile below, so the
// line and the tile share a colour. The WAN's own throughput lives in the "WAN now" system tile, so
// it's left out to avoid an unlabelled line with no tile. Shared by the live push + the load-time seed.
const isTunnelIface = (name) => /^(awg|wg|nwg|tun|wr-|proton|nordlynx)/.test(name);
// endpointBoundIfaces returns the kernel interfaces enabled endpoints egress through (e.g. an
// "external" endpoint bound to eth1 or the WAN). These aren't tunnel-named but DO back an exit tile, so
// they must be graphed too — otherwise that tile's rate would be stuck on "—" forever.
function endpointBoundIfaces() {
  const set = new Set();
  ((state.profile && state.profile.endpoints) || []).forEach(e => { if (e.enabled && e.params && e.params.interface) set.add(e.params.interface); });
  return set;
}
// graphIface: an interface gets a line iff it's a tunnel OR it backs an enabled endpoint's exit tile.
const graphIface = (name, bound) => isTunnelIface(name) || bound.has(name);
// pushIfaceRates appends one sample per interface to the rolling per-iface series (called on each
// /api/system tick). rates is { name: {up, down} } (bytes/s). Only interfaces that carry traffic —
// the tunnels + any endpoint-bound iface — are graphed; the LAN bridge / loopback are skipped as noise.
function pushIfaceRates(rates, wanName) {
  const now = Date.now() / 1000, bound = endpointBoundIfaces();
  for (const name of Object.keys(rates)) {
    if (!graphIface(name, bound)) continue;
    const r = rates[name];
    if (!ifaceSeries[name]) { ifaceSeries[name] = []; ifaceOrder.push(name); }
    const s = ifaceSeries[name];
    s.push({ t: now, r: (r.up || 0) + (r.down || 0) });
    if (s.length > MAXG) s.splice(0, s.length - MAXG);
  }
  drawGraph();
  updateExitRates(); // refresh the live rate + colour dot on each exit tile in place
}
// updateExitRates refreshes each exit tile's live throughput (the [data-iface] span) + colour dot
// from ifaceSeries, in place, so the tiles track the graph without a full re-fetch/re-render.
function updateExitRates() {
  const grid = document.getElementById("exit-grid");
  if (!grid) return;
  grid.querySelectorAll(".exit-rate-v[data-iface]").forEach(sp => {
    const iface = sp.getAttribute("data-iface"), ser = ifaceSeries[iface];
    if (ser && ser.length) sp.textContent = fmtRate(ser[ser.length - 1].r);
    const dot = sp.parentNode && sp.parentNode.querySelector(".dot");
    if (dot) dot.style.background = ifaceColor(iface);
  });
}
// seedIfaceSeries pre-fills the per-interface graph from the server's RAM-only counter history
// (/api/system/recent) so a freshly-loaded dashboard shows the last few minutes immediately instead
// of an empty plot. It replays the SAME Δbytes/Δt math paintThroughput uses on live polls. Server
// snapshot times are rebased onto the client clock (anchoring the newest sample to now) so the seeded
// history is contiguous with the live points that follow — no server/client clock-skew gap.
async function seedIfaceSeries() {
  let snaps;
  try { snaps = await api.get("/api/system/recent"); } catch (_) { return; }
  if (!Array.isArray(snaps) || snaps.length < 2) return;
  // The seed now races the dashboard's live polls: a series that already holds a live sample is
  // left alone, since older history appended after it would run backwards.
  const live = new Set(Object.keys(ifaceSeries).filter(n => ifaceSeries[n].length));
  const clientNow = Date.now() / 1000, bound = endpointBoundIfaces();
  const lastT = snaps[snaps.length - 1].t;                 // server ms of the newest snapshot
  const toClient = (serverMs) => clientNow + (serverMs - lastT) / 1000; // rebase server time onto the client clock
  for (let i = 1; i < snaps.length; i++) {
    const p = snaps[i - 1], c = snaps[i];
    const dt = (c.t - p.t) / 1000;
    if (!(dt > 0 && dt <= 30)) continue;                   // non-consecutive snapshots → skip (same guard as live)
    const pm = {}; (p.ifaces || []).forEach(f => { pm[f.name] = f; });
    (c.ifaces || []).forEach(f => {
      if (!graphIface(f.name, bound) || live.has(f.name)) return;
      const pf = pm[f.name]; if (!pf) return;
      const down = Math.max(0, (f.rx_bytes - pf.rx_bytes) / dt), up = Math.max(0, (f.tx_bytes - pf.tx_bytes) / dt);
      if (!ifaceSeries[f.name]) { ifaceSeries[f.name] = []; ifaceOrder.push(f.name); }
      const s = ifaceSeries[f.name];
      s.push({ t: toClient(c.t), r: up + down });
      if (s.length > MAXG) s.splice(0, s.length - MAXG);
    });
  }
  // NB: deliberately do NOT prime prevIfaces from the newest snapshot here. Its counters were captured
  // up to one sample interval before load, but the live delta would divide by wall-time since load,
  // over-reporting the first live sample by that phase gap. Leaving prevIfaces unset lets the first two
  // live /api/system polls establish the baseline with a correct dt (one extra tick before the first
  // live point — the seeded history is already on screen meanwhile).
}
// seedIfaceGraph seeds once per page load, from the first dashboard render: only the dashboard draws
// this graph, so no other landing page waits on /api/system/recent.
let ifaceSeeded = false;
function seedIfaceGraph() {
  if (ifaceSeeded) return;
  ifaceSeeded = true;
  seedIfaceSeries().then(() => drawGraph()).catch(() => {});
}
// pushOutboundRates feeds the PROXY exits (VLESS/SOCKS/etc. — sing-box outbounds with no kernel
// interface, so /proc/net/dev can't see them) into the same per-series machinery as the kernel
// interfaces: it reads the server's Clash-derived per-outbound rate map (/api/traffic/outbounds) and
// pushes one sample per enabled proxy endpoint (keyed by its id = its sing-box outbound tag), so each
// gets a graph line AND a live tile rate, coloured consistently with the kernel-iface exits. Kernel
// exits are skipped here (they're already graphed from the interface counters). Idle proxy exits get 0.
async function pushOutboundRates() {
  let rates;
  try { rates = await api.get("/api/traffic/outbounds"); } catch (_) { return; }
  if (!rates || typeof rates !== "object") return;
  const now = Date.now() / 1000;
  const eps = (state.profile && state.profile.endpoints) || [];
  let changed = false;
  eps.forEach(e => {
    if (!e.enabled || ifaceOfEndpoint(e.id)) return; // enabled proxy exits only (kernel exits already graphed)
    const r = Math.max(0, +rates[e.id] || 0);
    if (!ifaceSeries[e.id]) { ifaceSeries[e.id] = []; ifaceOrder.push(e.id); }
    const s = ifaceSeries[e.id];
    s.push({ t: now, r });
    if (s.length > MAXG) s.splice(0, s.length - MAXG);
    changed = true;
  });
  if (changed) { drawGraph(); updateExitRates(); }
}
// ifaceOfEndpoint returns the kernel interface an endpoint egresses through (for correlating an exit
// tile with its graph line), from the live profile — "" for a sing-box outbound with no kernel iface.
function ifaceOfEndpoint(id) {
  const ep = (state.profile && state.profile.endpoints || []).find(e => e.id === id);
  return ep && ep.params && ep.params.interface ? ep.params.interface : "";
}
// ifaceColor returns the stable colour for an interface (by ifaceOrder position).
function ifaceColor(name) { const i = ifaceOrder.indexOf(name); return IFACE_COLORS[(i < 0 ? 0 : i) % IFACE_COLORS.length]; }
let connInFlight = false; // in-flight guard for paintConnections' /api/conntrack fetch — don't stack requests on a slow link
// hex color (#rgb / #rrggbb) → "rgba(r,g,b,a)" for translucent graph fills.
function rgba(hex, a) {
  let h = (hex || "").replace("#", "");
  if (h.length === 3) h = h[0] + h[0] + h[1] + h[1] + h[2] + h[2];
  const n = parseInt(h, 16);
  return "rgba(" + ((n >> 16) & 255) + "," + ((n >> 8) & 255) + "," + (n & 255) + "," + a + ")";
}
// niceCeil rounds v UP to a clean 1/2/5 × 10ⁿ so the graph's Y-axis changes only in stable steps
// rather than rescaling on every tick as throughput wiggles — the plot stops "jumping" on update.
function niceCeil(v) {
  if (!(v > 0)) return 1;
  const exp = Math.floor(Math.log10(v)), base = Math.pow(10, exp), f = v / base;
  return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * base;
}
// curveThrough emits gently-smoothed quadratic segments through pts[1..] (each control point is a
// sample, anchored at segment midpoints) — a light, overshoot-free smoothing of the line. The caller
// has already positioned the path at pts[0].
function curveThrough(ctx, pts) {
  const n = pts.length;
  if (n < 3) { for (let i = 1; i < n; i++) ctx.lineTo(pts[i][0], pts[i][1]); return; }
  for (let i = 1; i < n - 2; i++) {
    const xc = (pts[i][0] + pts[i + 1][0]) / 2, yc = (pts[i][1] + pts[i + 1][1]) / 2;
    ctx.quadraticCurveTo(pts[i][0], pts[i][1], xc, yc);
  }
  ctx.quadraticCurveTo(pts[n - 2][0], pts[n - 2][1], pts[n - 1][0], pts[n - 1][1]);
}
// drawGraph renders ONE throughput line per interface (each tunnel in its own colour) from
// ifaceSeries. All lines share one Y scale (the peak across every iface) so their magnitudes are
// comparable. The per-interface colour + current rate live on the exit tiles (updateExitRates), not a
// separate legend. On hover it overlays a time crosshair + a #g-tip readout of every iface's rate at
// the hovered sample.
const GRAPH_STALE_MS = 15000; // ~3 sample intervals; one dropped tick must not raise anything

// markGraphStale states that the plot is no longer being fed. The window drawGraph uses is anchored
// on the NEWEST sample, so when samples stop arriving the window stops moving and every point stays
// in view — the plot holds the last five minutes forever, and (being redrawn only when data lands)
// never repaints itself away. Measured: two series still plotted 27 s after both feeds were cut,
// reading exactly like live throughput. The line is kept, it just stops claiming to be current.
function markGraphStale(stale) {
  const c = graphCanvas;
  if (!c) return;
  const card = c.closest(".card") || c.parentNode;
  if (!card) return;
  card.toggleAttribute("data-graph-stale", !!stale);
  let note = document.getElementById("graph-stale");
  if (!stale) { if (note) note.remove(); return; }
  if (note) return;
  note = el("div", { class: "graph-stale", id: "graph-stale", role: "status" },
    t("No new traffic samples — this is the last five minutes received, not current throughput."));
  c.parentNode.insertBefore(note, c.nextSibling);
}

// checkGraphStale is driven by the 5 s tick, because a plot that stopped being fed is never
// redrawn and so cannot notice on its own.
function checkGraphStale() {
  if (!graphCanvas) return;
  let newest = 0;
  for (const nm of ifaceOrder) {
    const s = ifaceSeries[nm];
    if (s && s.length) newest = Math.max(newest, s[s.length - 1].t);
  }
  if (!newest) return; // nothing was ever plotted; an empty graph claims nothing
  markGraphStale(Date.now() / 1000 - newest > GRAPH_STALE_MS / 1000);
}

function drawGraph() {
  const c = graphCanvas;
  if (!c) return;
  markGraphStale(false); // fresh data just landed
  const ctx = c.getContext("2d"), pad = 6;
  // Hi-DPI: size the backing store to the device pixel ratio, draw in CSS px.
  const dpr = window.devicePixelRatio || 1;
  const W = c.clientWidth || c.width, H = c.clientHeight || c.height;
  c.width = W * dpr; c.height = H * dpr;
  ctx.setTransform(1, 0, 0, 1, 0, 0); ctx.scale(dpr, dpr);
  ctx.clearRect(0, 0, W, H);
  const ymaxEl = $("#g-ymax"), tip = document.getElementById("g-tip");
  // Newest sample across every series anchors the fixed window (tMin = tMax - span).
  const span = GRAPH_WINDOW_SEC;
  let tMax = 0;
  for (const nm of ifaceOrder) { const s = ifaceSeries[nm]; if (s && s.length) tMax = Math.max(tMax, s[s.length - 1].t); }
  const tMin = tMax - span;
  // Only series with an IN-WINDOW sample are drawn: a tunnel/endpoint that stopped reporting scrolls
  // off and is dropped — no frozen line, no stale hover row, no phantom peak from an old off-screen burst.
  const inWin = p => p.t >= tMin;
  const names = ifaceOrder.filter(n => { const s = ifaceSeries[n]; return s && s.length && s[s.length - 1].t >= tMin; });
  if (!names.length) { if (ymaxEl) ymaxEl.textContent = "—"; if (tip) tip.style.display = "none"; return; }
  // Peak over IN-WINDOW samples only — the fixed-window rework's whole point is that only visible
  // traffic sets the scale. Nice-stepped (1/2/5×10ⁿ) so it changes in clean steps, not every tick.
  let peakRaw = 0;
  for (const nm of names) for (const p of ifaceSeries[nm]) if (inWin(p)) peakRaw = Math.max(peakRaw, p.r);
  const peak = niceCeil(Math.max(peakRaw * 1.1, 1024));
  if (ymaxEl) ymaxEl.textContent = fmtRate(peak);
  const X = t => pad + (W - 2 * pad) * ((t - tMin) / span);
  const Y = v => H - pad - (H - 2 * pad) * (v / peak);
  for (const nm of names) {
    const col = ifaceColor(nm);
    const pts = ifaceSeries[nm].filter(inWin).map(p => [X(p.t), Y(p.r)]);
    if (!pts.length) continue;
    // Translucent fill under the (smoothed) line, then the line itself.
    ctx.beginPath(); ctx.moveTo(pts[0][0], H - pad); ctx.lineTo(pts[0][0], pts[0][1]);
    curveThrough(ctx, pts);
    ctx.lineTo(pts[pts.length - 1][0], H - pad); ctx.closePath();
    ctx.fillStyle = rgba(col, .12); ctx.fill();
    ctx.beginPath(); ctx.moveTo(pts[0][0], pts[0][1]);
    curveThrough(ctx, pts);
    ctx.lineWidth = 2; ctx.strokeStyle = col; ctx.lineJoin = "round"; ctx.stroke();
  }
  // Hover overlay: crosshair at the pointer's time + a dot on each line at its nearest sample, and a
  // #g-tip readout listing every interface's rate at that instant.
  if (graphHover != null && tip) {
    let tHov = tMin + span * ((graphHover - pad) / Math.max(1, W - 2 * pad));
    tHov = Math.max(tMin, Math.min(tMax, tHov));
    const hx = X(tHov);
    ctx.beginPath(); ctx.moveTo(hx, pad); ctx.lineTo(hx, H - pad);
    ctx.lineWidth = 1; ctx.strokeStyle = "rgba(127,127,127,.55)"; ctx.stroke();
    const cardBg = getComputedStyle(document.documentElement).getPropertyValue("--card").trim() || "#1B2433";
    const rows = [];
    for (const nm of names) {
      let best = null, bd = Infinity;
      for (const p of ifaceSeries[nm]) { if (!inWin(p)) continue; const d = Math.abs(p.t - tHov); if (d < bd) { bd = d; best = p; } }
      if (!best) continue;
      ctx.beginPath(); ctx.arc(X(best.t), Y(best.r), 3.5, 0, 2 * Math.PI);
      ctx.fillStyle = ifaceColor(nm); ctx.fill();
      ctx.lineWidth = 1.5; ctx.strokeStyle = cardBg; ctx.stroke();
      rows.push({ nm, r: best.r, t: best.t });
    }
    tip.innerHTML = "";
    tip.appendChild(el("div", { class: "g-tip-t" }, fmtTime((rows[0] ? rows[0].t : tHov) * 1000)));
    rows.forEach(r => tip.appendChild(el("div", { class: "g-tip-r" },
      el("span", { class: "dot", style: "background:" + ifaceColor(r.nm) }),
      el("span", { class: "g-tip-n" }, r.nm),
      el("b", {}, fmtRate(r.r)))));
    tip.style.left = Math.max(64, Math.min(W - 64, hx)) + "px";
    tip.style.display = "";
  } else if (tip) {
    tip.style.display = "none";
  }
  const set = (id, v) => { const e = $(id); if (e) e.textContent = v; };
  set("#g-tstart", fmtTime(tMin * 1000)); set("#g-tend", fmtTime(tMax * 1000));
}
// (the graph is redrawn by the 5s health tick, which updates ifaceSeries via paintThroughput)

/* ---------- status pill ---------- */
// isNativeOnly — true when the backend signals that sing-box is intentionally absent
// because the live profile is native-only (DatapathNativeOnly: "fast" mode + every
// endpoint kernel-native + nothing surviving into sing-box, so the kernel plane carries
// everything). In that regime an absent core is BY DESIGN, not a fault, so the UI must
// read it as a positive state, never a red "core down".
//
// The signal is read from /api/health's singbox.native_only (the natural place a backend
// agent surfaces the verdict on the same payload the header pill already consumes). The
// read is defensive: if the field is absent (older daemon / not yet wired) this returns
// false and every existing "core not running" treatment stays byte-identical. The
// Diagnostics battery additionally has an authoritative native_only row from
// /api/healthcheck (nativeOnlyCheck) for the same verdict.
function isNativeOnly(h) {
  return !!(h && h.singbox && h.singbox.native_only);
}
// While a Test runs unsaved the TESTING pill is the way to its decision: it brings up the Keep & Save /
// Roll back banner (starting it if no poll runs yet) and moves focus to it. Issue #1: the pill said
// TESTING and did nothing, with no other control on any page.
function openTestDecision() {
  if (!failsafeTimer) startFailsafeBanner();
  const b = $("#failsafe-banner");
  if (!b) return;
  const focusIt = () => {
    b.scrollIntoView({ block: "nearest" });
    const btn = b.querySelector("button");
    if (btn) btn.focus();
  };
  if (b.querySelector("button")) focusIt(); else setTimeout(focusIt, 400);
}
function onPillKey(e) {
  if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openTestDecision(); }
}
function setPillAction(pill, on) {
  if (on) {
    pill.setAttribute("role", "button");
    pill.setAttribute("tabindex", "0");
    pill.style.cursor = "pointer";
    pill.onclick = openTestDecision;
    pill.onkeydown = onPillKey;
  } else {
    pill.removeAttribute("role");
    pill.removeAttribute("tabindex");
    pill.style.cursor = "";
    pill.onclick = null;
    pill.onkeydown = null;
  }
}
function updateStatusPill() {
  const h = state.health, pill = $("#statuspill"), text = $("#statustext");
  if (!pill || !text) return;
  if (!h) { pill.className = "pill st err"; text.textContent = t("OFFLINE"); return; }
  $("#foot").textContent = "wayhop " + (h.version || "");
  if (h.demo) { pill.className = "pill st info"; pill.style.color = "var(--accent)"; pill.style.background = "var(--accent-tint)"; text.textContent = t("DEMO MODE"); return; }
  pill.style.color = ""; pill.style.background = "";
  const as = state.applyState || {};
  const life = as.lifecycle;
  if (life && life.state) {
    const meta = {
      committed: ["ok", L("ACTIVE")],
      saved_not_applied: ["warn", L("CHANGES PENDING")],
      live_not_committed: ["warn", L("TESTING")],
      external_drift: ["err", L("NEEDS ATTENTION")],
      unverified: ["warn", L("NOT VERIFIED")],
      nothing_configured: ["muted", L("NO CHANGES")],
    }[life.state];
    if (meta) {
      pill.className = "pill st " + meta[0];
      text.textContent = t(meta[1]);
      pill.title = t(life.detail || life.label || "");
      setPillAction(pill, life.state === "live_not_committed");
      return;
    }
  }
  setPillAction(pill, false);
  // No lifecycle block (older daemon) but the state says nothing is configured: say so instead of
  // "IDLE", which reads as "the core is off" rather than "there is nothing to run yet".
  if (!life && as.nothing_configured) {
    pill.className = "pill st muted"; text.textContent = t("NO CHANGES"); pill.removeAttribute("title"); return;
  }
  pill.removeAttribute("title");
  if (h.singbox && h.singbox.running) { pill.className = "pill st ok"; text.textContent = t("ONLINE"); }
  else if (isNativeOnly(h)) { pill.className = "pill st ok"; text.textContent = t("NATIVE"); }
  else { pill.className = "pill st muted"; text.textContent = t("IDLE"); }
}
// The lifecycle label/detail the pill's tooltip shows come from the daemon (internal/changeset/
// lifecycle.go) and go through t() above. Listed here so the i18n gate sees them as UI strings;
// without it they were never translated (U4: English tooltip in the Russian panel).
const LIFECYCLE_TEXTS = [
  L("Live — not saved permanently"), L("These changes are running now but will roll back automatically unless you confirm them."),
  L("Running now but not saved, and there is no automatic rollback any more: a reboot reverts it. Keep & Save or Roll back."),
  L("Router changed outside WayHop"), L("The router's live configuration no longer matches what WayHop applied."),
  L("No changes"), L("Nothing is configured yet. Add a connection to get started."),
  L("Not verified"), L("WayHop cannot confirm what the router is actually running."),
  L("Saved — not applied yet"), L("Your changes are stored but the router is still running the previous configuration."),
  L("Applied and confirmed"), L("The router is verified to be running this configuration."),
];

/* ---------- routing ---------- */
const PAGES = {
  dashboard: { title: "Dashboard", render: renderDashboard },
  server: { title: "Set up Server", chunk: "page-server", render: renderServer },
  connections: { title: "Connections", chunk: "page-connections", render: renderConnections },
  failover: { title: "Exit groups", chunk: "page-failover", render: renderFailover },
  routing: { title: "Routing", chunk: "page-routing", render: renderRouting },
  dns: { title: "DNS", chunk: "page-dns", render: renderDNS },
  updater: { title: "Components", chunk: "page-updater", render: renderUpdater },
  // The renderer now lives in the chunk, so the reference has to resolve at CALL time — the page
  // is loaded before render() runs. Binding it here would capture `undefined` at startup.
  diagnostics: { title: "Diagnostics", chunk: "page-diagnostics", render: (v) => renderDiagnostics(v) },
  settings: { title: "Settings", render: renderSettings },
};
// isNetworkError distinguishes a daemon-UNREACHABLE failure (fetch rejected — the
// panel can't reach the daemon, e.g. mid-restart/deploy/crash) from an application
// error (a 4xx/5xx that came back WITH a message). The former should auto-recover,
// not show a dead error page.
function isNetworkError(e) {
  const msg = String((e && e.message) || "");
  // A fetch that can't reach the daemon rejects with a TypeError whose MESSAGE is usually one of
  // these (Chrome "Failed to fetch", Firefox "NetworkError…", modern Safari "Load failed").
  if (/failed to fetch|networkerror|network request failed|load failed|connection refused|fetch/i.test(msg)) return true;
  // Older WebKit (pre-~Safari 14.1) and V8 reject a network failure with a BARE TypeError whose
  // message is empty or the generic "Type error". Catch those too — but ONLY a TypeError with no
  // descriptive message, so an application-bug TypeError ("Cannot read properties of undefined",
  // "x is not a function") is NOT read as "daemon down". Otherwise renderError would raise the
  // auto-reconnect overlay and — the daemon being up — reload straight back into the same bug, a loop.
  return e instanceof TypeError && (msg === "" || /^type\s*error$/i.test(msg));
}

// showReconnect puts up a non-blocking banner and polls /api/health until the daemon
// answers again, then reloads onto the fresh instance. Idempotent (one banner). This
// generalises the Settings restart-flow poll to ANY daemon-down moment — so the users
// no longer just sees a broken "Error:" page on every restart/deploy.
let wrReconnecting = false;
function showReconnect() {
  if (wrReconnecting) return;
  wrReconnecting = true;
  const sub = el("div", { class: "hint", style: "margin-top:4px" }, t("The panel will return as soon as the service is back."));
  const ov = el("div", { class: "wr-reconnect", role: "alert", "aria-live": "assertive" }, el("div", { class: "wr-reconnect-box" },
    el("span", { class: "spin" }),
    el("div", {}, el("div", { style: "font-weight:600" }, t("Reconnecting to WayHop…")), sub)));
  document.body.appendChild(ov);
  let tries = 0, iv = null;
  const poll = async () => {
    tries++;
    try {
      const r = await fetch("/api/health", { cache: "no-store" });
      if (r.ok) { clearInterval(iv); setTimeout(() => location.reload(), 400); return; }
    } catch (_) { /* still down */ }
    // After ~90s, back OFF to a slow keepalive instead of giving up: the single overlay stays
    // (wrReconnecting true → a later network error can't stack a second one), but recovery is
    // still automatic when the router returns — so the user is never stranded on a dead page.
    if (tries === 60) { sub.textContent = t("Still unreachable — reload the page when the router is back."); clearInterval(iv); iv = setInterval(poll, 10000); }
  };
  iv = setInterval(poll, 1500);
}

// renderError shows a page-render failure: a daemon-down error becomes the
// auto-recovering reconnect banner; any other (application) error stays an inline note.
function renderError(view, e) {
  if (isNetworkError(e)) { showReconnect(); return; }
  view.appendChild(el("div", { class: "empty" }, t("Error") + ": ", errNode(e.message)));
}

// --- SPA navigation guard: warn before leaving a page with UNSAVED FORM edits. This is DISTINCT
// from "saved but unapplied" config (the Apply banner) — saved config is safe to navigate away from,
// so it does NOT warn. Covers sidebar + mobile nav, browser Back/Forward, and internal links (all
// change the hash), plus browser reload/close via the shared beforeunload hook below. Native
// confirm() is synchronous, so it can block before the new page renders (an async dialog cannot). ---
let _navGuardHash = location.hash || "#dashboard";
// Registry: ANY page with unsaved-form state registers { check, discard } from its render —
//   registerDirtyCheck("settings", () => _settingsDirty, () => { _settingsDirty = false; })
// The guard consults the checker of the page being LEFT; a re-render simply overwrites its
// own entry, so registration is idempotent per page.
const _dirtyChecks = {};
function registerDirtyCheck(page, check, discard) { _dirtyChecks[page] = { check, discard }; }
function hasUnsavedPageEdits(hash) {
  const d = _dirtyChecks[(hash || "").slice(1)];
  try { return !!(d && d.check()); } catch (_) { return false; }
}
function discardPageEdits(hash) {
  const d = _dirtyChecks[(hash || "").slice(1)];
  try { if (d && d.discard) d.discard(); } catch (_) {}
}
function onHashChange() {
  const to = location.hash || "#dashboard";
  // Authentication owns the whole application while its status check or modal is active. A user can
  // still edit the hash in the address bar even though the inert backdrop blocks sidebar clicks. Do
  // not let that navigation call route(): route rendering waits for authentication and used to remove
  // the auth backdrop, leaving a permanent "loading settings..." page with no way to sign in.
  if (authCheckPromise || authGatePromise) {
    if (to !== _navGuardHash) history.replaceState(null, "", _navGuardHash);
    return;
  }
  // An open dialog answers a navigation first (G3-07): phone Back or a link left it over the next page,
  // and a second dialog of the same kind then shared its radio names. The address is held while the
  // dialog asks about its unsaved edits (its own discard prompt); it navigates once the dialog is gone.
  const openDialogs = $$(".modal-backdrop:not(.auth-gate)");
  if (to !== _navGuardHash && openDialogs.length === 1 && typeof openDialogs[0].dismiss === "function") {
    const dlg = openDialogs[0];
    history.replaceState(null, "", _navGuardHash);
    Promise.resolve(dlg.dismiss()).then(() => { if (!document.contains(dlg)) location.hash = to; });
    return;
  }
  if (to !== _navGuardHash && hasUnsavedPageEdits(_navGuardHash)) {
    if (!confirm(t("You have unsaved changes on this page. Leave without saving?"))) {
      // Put the address back without a hashchange. Assigning location.hash fired one, and the skip
      // branch above then called route(), which rebuilt this very page and lost the edits of the
      // operator who had just chosen to stay (BW-02).
      history.replaceState(null, "", _navGuardHash);
      return;
    }
    discardPageEdits(_navGuardHash); // user chose to leave without saving → clear so re-entry is clean
  }
  _navGuardHash = to;
  route();
}
// Browser reload/close protection for ANY page with unsaved form edits — one hook, same registry.
window.addEventListener("beforeunload", e => {
  if (hasUnsavedPageEdits(location.hash || "#dashboard")) { e.preventDefault(); e.returnValue = ""; }
});

// Route-scoped chunks. A page whose code is only needed when that page is opened declares
// `chunk: "page-<name>"` and route() loads it before rendering. index.html deliberately does NOT
// reference these files — that is the whole point, and it is what keeps them out of the initial
// payload the perf budget measures.
//
// Classic scripts, not modules, matching app.js: their declarations become globals, and app.js has
// already defined el/t/api/state before any route can run. Each chunk is fetched once; a failed
// fetch is not cached, so navigating back to the page retries rather than showing a dead route
// forever. `async = false` preserves execution order if two chunks are ever requested at once.
//
// Every chunk URL carries the build it belongs to ("page-connections.js?v=wr-…", the content hash
// /api/health reports as `ui`). A browser that kept a chunk of an earlier build ran it against a
// newer app.js after an update (seen live: the Connections chips stopped adding up); a URL per
// build cannot be answered from that cache. The build is read once, the first time a chunk is
// needed, and kept for the life of the page, so every chunk this page loads names the same build
// as the app.js it runs with. chunkURL() is for a chunk's own assets (page-telegram.css).
let uiBuildId = "", uiBuildAsk = null;
function uiBuild() {
  if (uiBuildId) return Promise.resolve(uiBuildId);
  const known = typeof state !== "undefined" && state.health && (state.health.ui || "");
  if (known) { uiBuildId = known; return Promise.resolve(uiBuildId); }
  if (!uiBuildAsk) {
    uiBuildAsk = fetch("/api/health", { cache: "no-store" })
      .then(r => (r.ok ? r.json() : null))
      .then(h => { uiBuildId = (h && (h.ui || h.version)) || ""; return uiBuildId; })
      // No answer: load the chunk without a build rather than not at all, and ask again next time.
      .catch(() => "")
      .finally(() => { uiBuildAsk = null; });
  }
  return uiBuildAsk;
}
function chunkURL(file) { return uiBuildId ? file + "?v=" + encodeURIComponent(uiBuildId) : file; }
// A chunk's strings come with it. i18n/<lang>.js holds what every page needs; the keys only one route
// chunk shows are in i18n/<lang>/<chunk>.js (scripts/i18n-generate.mjs), and loadChunk() appends that
// file just BEFORE the chunk, both async = false, so the browser runs the dictionary first and the
// chunk's very first t() already finds its words. The file merges into the object DICTS holds, so t()
// is unchanged. English loads nothing, and neither does a language whose initial file is absent.
// A dictionary that fails is logged and the page renders in English rather than not at all; the
// chunk does not wait on it.
const I18N_PAGES = new Set(window.WR_I18N_PAGES || []);
const pageDictAsked = new Set();
function loadPageDict(name) {
  const code = lang();
  if (code === "en" || !DICTS[code] || !I18N_PAGES.has(name) || pageDictAsked.has(name)) return;
  pageDictAsked.add(name);
  const s = document.createElement("script");
  s.src = "i18n/" + encodeURIComponent(code) + "/" + name + ".js?v=" + encodeURIComponent(window.WR_I18N_VERSION || "");
  s.async = false;
  // hcText caches the dictionary's templates; the page's own must join them.
  s.onload = () => { hcDictSrc = null; };
  s.onerror = () => {
    pageDictAsked.delete(name); // a chunk that failed too is retried with its dictionary
    console.warn("i18n: could not load " + s.src + "; this page shows English");
  };
  document.head.appendChild(s);
}
const chunkPromises = {};
function loadChunk(name) {
  if (chunkPromises[name]) return chunkPromises[name];
  chunkPromises[name] = uiBuild().then(() => new Promise((resolve, reject) => {
    loadPageDict(name);
    const s = document.createElement("script");
    s.src = chunkURL(name + ".js");
    s.async = false;
    s.onload = () => resolve(true);
    s.onerror = () => {
      delete chunkPromises[name]; // let the next navigation try again
      reject(new Error(t("could not load {0} — check the connection to the router", name + ".js")));
    };
    document.head.appendChild(s);
  }));
  return chunkPromises[name];
}

async function route() {
  // Close any open modal when navigating: modals are appended to <body>, so
  // clearing #view alone would leave the dialog floating over the new page. The authentication gate
  // is different: it is the active security boundary and is closed only by successful authentication.
  $$(".modal-backdrop:not(.auth-gate)").forEach(m => m.remove());
  // Proactively abort any live netdiag stream we're leaving. runDiagStream's own in-loop guard only
  // fires after the next reader.read() resolves, so a stalled traceroute (silent between hops) would
  // otherwise keep the fetch + AbortController alive; killing it here frees it the instant we navigate.
  if (state.diag && state.diag.abort) { try { state.diag.abort.abort(); } catch (e) {} state.diag = null; }
  // A page may keep its view in a query after its name ("#connections?st=down&q=nl", hashQuery): the
  // page is the part before "?", and the query stays in the address so Back returns to the same view.
  const requested = (location.hash || "#dashboard").slice(1).split("?")[0];
  const key = Object.prototype.hasOwnProperty.call(PAGES, requested) ? requested : "dashboard";
  if (requested !== key) history.replaceState(null, "", "#dashboard");
  const page = PAGES[key];
  $$(".nav-item").forEach(n => { const on = n.dataset.page === key; n.classList.toggle("active", on); if (on) n.setAttribute("aria-current", "page"); else n.removeAttribute("aria-current"); }); // aria-current so AT users know the current page, not just via color
  $("#pagetitle").textContent = t(page.title);
  document.body.setAttribute("data-page", key); // phone CSS keeps the routing switch to Dashboard and Settings (C4B-H1/S1)
  graphCanvas = null;
  pageRepaint = null; // the page being replaced stops being repainted (see onPageRepaint)
  const gen = ++routeGen; // this navigation's token
  const view = $("#view");
  // A same-page redraw (a delete, an Undo) destroyed the focused control and left focus on <body>.
  const same = routeKey === key;
  routeKey = key;
  view.innerHTML = "";
  pillGen++; // invalidate refreshPills' cached node lists — the page DOM is being rebuilt
  // Skeleton placeholder so the four core pages (which await loadProfile/loadHealth before appending
  // any DOM) don't flash a blank pane — the 'is it broken?' moment on a slow router link. Removed
  // once render resolves; render's appends and this removal happen in the same tick, so the browser
  // never paints skeleton+content together.
  const skel = el("div", { class: "skeleton-page", "aria-hidden": "true" },
    el("div", { class: "skel skel-title" }),
    el("div", { class: "skel skel-line" }), el("div", { class: "skel skel-line short" }),
    el("div", { class: "skel skel-card" }), el("div", { class: "skel skel-card" }));
  // Render into a fresh container OWNED by #view (not #view itself). Renders await the API before
  // appending; if a second navigation lands meanwhile it replaces #view's child, detaching this
  // container — so the slow render's late appends go off-DOM instead of mixing into the new page.
  // The gen check then discards the superseded render's skeleton removal + localization.
  const container = el("div", { class: "route-view" });
  container.appendChild(skel);
  view.appendChild(container);
  // The chunk load sits INSIDE the same try as the render, so a chunk that cannot be fetched shows
  // the ordinary render error on the page rather than rejecting into an unhandled promise and
  // leaving the skeleton up forever. The gen check below still discards a superseded navigation.
  try {
    if (page.chunk) await loadChunk(page.chunk);
    await page.render(container);
    associateLabels(container);
  } catch (e) { renderError(container, e); }
  if (gen !== routeGen) return; // a newer navigation superseded us — discard this render
  skel.remove();
  i18nApply(container); // localize the freshly-rendered (English) page in place
  if (same && document.activeElement === document.body) { const h = $("#pagetitle"); h.tabIndex = -1; h.focus(); }
}
let routeKey = "";
const $$ = (s, r = document) => [...r.querySelectorAll(s)];

/* ---------- pages ---------- */
function dashboardHero(eps, groups) {
  return el("section", { class: "hero dashboard-hero", "aria-live": "polite" },
    el("div", { class: "hero-pill hero-muted", id: "hero-pill" },
      el("span", { class: "hero-ico", id: "hero-ico", "aria-hidden": "true" }, "…"),
      el("span", { id: "hero-word" }, t("CHECKING"))),
    el("div", { class: "hero-text" },
      el("div", { class: "hero-verdict", id: "hero-verdict" }, t("Checking…")),
      el("div", { class: "hero-sub hint", id: "hero-sub" }),
      // The health line: one item per part that can break (exits, lists, exit groups, paths to
      // servers), each coloured by its worst state and linking to the page that fixes it. Filled by
      // paintDashHealth, live with the hero.
      // It replaces the old facts line ("N of M connections enabled", "N exit groups"): the enabled
      // count is the exits item's tooltip and the group count leads the groups item.
      el("nav", { class: "dash-health", id: "dash-health", "aria-label": t("Health at a glance") })));
  // No "Connections" / "Exit groups" buttons here (D4-02): they repeated the sidebar and competed with
  // the hero's one fix; every health item above already opens the thing it is about.
}

async function renderDashboard(view) {
  // The failover state comes with the profile and health: the hero's first line answers which exit
  // is carrying traffic, and without this it answered from the latency guess alone.
  // Not awaited: the graph is drawn when the seed lands.
  seedIfaceGraph();
  // /api/watchdog is in the batch: fetched after it, it was one more round trip, and it missed the
  // boot poll's identical request in flight, which api.get coalesces.
  const [, , , wd] = await Promise.all([loadProfile(), loadHealth(), loadFailoverState(),
    api.get("/api/watchdog").catch(() => null)]);
  const eps = state.profile.endpoints;
  const groups = state.profile.groups;
  watchdog = wd;

  // The dashboard starts with the one answer the user came for: whether traffic is
  // protected and which configured path is carrying it.
  view.appendChild(dashboardHero(eps, groups));

  // (The old standalone "Interfaces" card was removed — per-tunnel ↓/↑ throughput is now shown
  // inline on each connection/failover row, and the WAN rate stays in the system strip's "WAN now"
  // tile. See connRow + paintIfaceList.)

  // Graceful degradation: when the proxy core isn't running (and we're not in demo),
  // say so plainly at the top instead of leaving the dashboard silently empty — the
  // live graph + per-tunnel stats only populate once sing-box is up.
  const hh = state.health || {};
  if (!hh.demo && !(hh.singbox && hh.singbox.running) && !isNativeOnly(hh)) {
    const inner = el("div", {});
    if (eps.length) {
      // A core was configured and is expected to be up. This IS a fault, so it keeps the alarming
      // headline.
      inner.appendChild(el("b", {}, t("Proxy core not running")));
      inner.appendChild(el("div", { class: "hint", style: "margin-top:3px" },
        t("Review and apply the pending configuration to start the tunnel.")));
    } else {
      // Nothing is configured, so no core is expected and "not running" describes a fault that does
      // not exist. Name the actual state, then offer the two routes out of it that this router can
      // actually take: adopt the native tunnels /api/vpn/discover already sees (the dashboard used
      // to ignore that endpoint entirely and send the operator off to create a connection it had
      // already found), and install an engine when none is present.
      inner.appendChild(el("b", {}, t("No VPN connections added")));
      let tunnels = [];
      try {
        const dv = await api.get("/api/vpn/discover");
        tunnels = (dv && dv.vpns) || [];
      } catch (_) { /* CLI tools absent or endpoint unreachable — offer the manual route below */ }
      if (tunnels.length) {
        inner.appendChild(el("div", { class: "hint", style: "margin-top:3px" },
          tn("This router already carries {0} connection WayHop can import: {1}.|This router already carries {0} connections WayHop can import: {1}.",
            tunnels.length, tunnels.map(tn => tn.name || tn.iface).join(", "))));
      } else {
        inner.appendChild(el("div", { class: "hint", style: "margin-top:3px" },
          t("Add a connection, then review and apply the configuration.")));
      }
      // singbox.available is the binary's presence, which is a different fact from whether it runs.
      // Reporting only "not running" for a router that has no engine at all sends the operator to
      // look for a crash that never happened.
      if (hh.singbox && !hh.singbox.available) {
        inner.appendChild(el("div", { class: "hint", style: "margin-top:3px" },
          t("No proxy engine is installed, which is normal when the router carries the tunnels itself. sing-box is needed only for VLESS, VMess, Trojan, Hysteria2 and SOCKS exits.")));
      }
      const actions = el("div", { style: "margin-top:8px;display:flex;gap:8px;flex-wrap:wrap" });
      actions.appendChild(el("button", {
        class: "btn btn-primary btn-sm",
        onclick: () => { location.hash = "#connections"; },
      }, tunnels.length ? t("Import from the router →") : t("Add a connection →")));
      if (hh.singbox && !hh.singbox.available) {
        actions.appendChild(el("button", {
          class: "btn btn-sm",
          onclick: () => { location.hash = "#updater"; },
        }, t("Install an engine →")));
      }
      inner.appendChild(actions);
    }
    view.appendChild(el("div", { class: "card notice-core" },
      el("span", { class: "notice-core-ico", "aria-hidden": "true" }, "○"), inner));
  }

  // (The activity ribbon, "has it been working", sits lower now: the first screen answers "is it
  // working now" with the health line above and the exit tiles right below it.)

  // System-health strip (RAM gauge / CPU / uptime) — removes itself when procfs is absent. Built
  // here, placed under the traffic card below.
  const sysStripEl = systemStrip();

  // PBR status row — best-effort; silently absent if server is old or mode != hybrid.
  let pbrRow = null;
  try {
    const pbrSt = await api.get("/api/pbr/status");
    if (pbrSt && pbrSt.mode === "hybrid") {
      const pbrPill = pbrSt.installed && !pbrSt.stale
        ? el("span", { class: "pill st ok" }, t("active · {0} zones", pbrSt.zones))
        : pbrSt.installed
          ? el("span", { class: "pill st warn" }, t("stale — Apply to activate"))
          : el("span", { class: "pill st muted" }, t("not applied"));
      pbrRow = el("div", { class: "card" },
        el("div", { class: "row-between", style: "align-items:center;gap:var(--sp-3)" },
          el("span", {}, t("Kernel routing")),
          pbrPill));
    }
  } catch (_) {}

  // Traffic card: live graph and one tile per enabled exit. Connection management
  // remains on its explicitly labelled page rather than being repeated for every group here.
  const card = el("div", { class: "card" });
  card.appendChild(el("div", { class: "card-head" },
    el("div", {},
      el("div", { class: "card-title" }, t("Traffic")),
      el("div", { class: "hint" }, t("Live throughput and public exit addresses")))));

  // Exit grid — one tile per enabled tunnel (name, WAN exit IP + flag, provider), first in the card so
  // the exits sit right under the hero; the graph follows. Health-outlined green/red by paintExitGrid;
  // hidden until populated.
  card.appendChild(el("div", { class: "exit-grid", id: "exit-grid", style: "display:none;margin-bottom:14px" }));

  const graphWrap = el("div", { class: "graphwrap" },
    el("div", { class: "ymax", id: "g-ymax" }, "—"),
    el("canvas", {
      class: "graph", id: "g-canvas", width: "1600", height: "400",
      role: "img", "aria-label": t("Live throughput over the last five minutes"),
    }),
    // Hover readout: drawGraph fills + positions this with the time + each interface's rate at the
    // hovered sample. Hidden until the pointer is over the canvas.
    el("div", { class: "g-tip", id: "g-tip", style: "display:none" }));
  card.appendChild(graphWrap);
  // No separate legend strip: the per-interface colour + live rate now live on the exit tiles above
  // (one block). Only the time axis stays under the graph.
  card.appendChild(el("div", { class: "axis" }, el("span", { id: "g-tstart" }, "—"), el("span", { id: "g-tend" }, "—")));
  // (The on-demand Speedtest button lives on the Diagnostics page now, not here — the dashboard graph
  //  already shows continuous live throughput, so an action button was redundant on it.)

  view.appendChild(card);

  // System strip and kernel-routing row follow the traffic card; the time axis and the per-list
  // detail sit under them (the health line above already carries the lists' verdict).
  view.appendChild(sysStripEl);
  if (pbrRow) view.appendChild(pbrRow);
  view.appendChild(activityRibbonCard());

  // Routing-list reachability strip (routing is the device's core job).
  const rstrip = routingStripCard();
  if (rstrip) view.appendChild(rstrip);

  view.appendChild(el("div", { class: "dashboard-activity" },
    talkersCard(),
    connectionsCard()));

  graphCanvas = $("#g-canvas");
  graphHover = null; // clear any stale hover from a prior view (keyboard-nav away can skip mouseleave)
  if (graphCanvas) {
    // Hover crosshair + readout. The canvas is recreated each dashboard render, so (re)bind here.
    graphCanvas.addEventListener("mousemove", e => {
      const r = graphCanvas.getBoundingClientRect();
      graphHover = e.clientX - r.left; // CSS px within the canvas; drawGraph maps it to a time
      drawGraph();
    });
    graphCanvas.addEventListener("mouseleave", () => { graphHover = null; drawGraph(); });
  }
  dashHealth.lists = null; dashHealth.paths = null;
  paintHero();
  loadDashPaths();    // fire-and-forget: the paths-to-servers item of the health line
  drawGraph();
  paintDashRouting(); // fire-and-forget: colour the routing-list strip once per render
  paintSystem();      // fill the system strip (or remove it when procfs is unavailable)
  paintConnections(); // fill the live-connections table (empty state when Clash is down)
  paintExitGrid();    // fill the per-egress exit grid (name + WAN IP + flag + provider per tunnel)
}

function tile(k, v, sub) {
  return el("div", { class: "tile" },
    el("div", { class: "k" }, k),
    el("div", { class: "v" }, v, sub ? el("small", {}, "  " + sub) : null));
}
// refreshEnabledTile updates just the dashboard Endpoints tile's "N enabled" sub after an optimistic
// toggle — no route() re-render (which would kill the switch animation + jump scroll). No-op off-dashboard.
function refreshEnabledTile() {
  if (!state.profile) return;
  const small = document.querySelector('.tile[data-tile="endpoints"] .v small');
  if (small) small.textContent = "  " + t("{0} enabled", (state.profile.endpoints || []).filter(e => e.enabled).length);
}

// Status hero — the dashboard's first answer to "am I protected, and which exit am I
// on right now?". Derives a single verdict from the default route + per-endpoint health
// (color + icon SHAPE + word, WCAG). Re-painted live by refreshPills. Lightweight first
// pass: no public-exit-IP lookup yet (that needs a cached backend probe — Tier 2).
function bestAliveMember(members) {
  let best = null;
  members.forEach(m => {
    const h = healthMap[m.id];
    if (h && h.state === "alive") { const lat = h.latency_ms || 9999; if (!best || lat < best.lat) best = { ep: m, lat: lat }; }
  });
  return best;
}
function computeVerdict() {
  // Routing off (header switch) outranks every verdict below.
  const rs = state.applyState && state.applyState.routing;
  if (rs && rs.enabled === false) return { level: "degraded", ico: "○", word: "Off", verdict: t("WayHop's routing is off: all traffic goes straight out through the WAN."), sub: "" };
  const h = state.health || {};
  // Native-only: an absent core is by design (the kernel plane carries everything), so it is not the
  // red OFFLINE state. It replaced only that: returning a green "native" verdict here skipped every check
  // below, and a router with a direct default and no lists, or a default group with every member down,
  // read as protected.
  if (!h.demo && !(h.singbox && h.singbox.running) && !isNativeOnly(h)) {
    return { level: "offline", ico: "○", word: "OFFLINE", verdict: t("Proxy core not running"), sub: "" };
  }
  // A proxy-only mode routes no device that is not set to use the proxy.
  if (rs && rs.proxy_only) return { level: "unprotected", ico: "✕", word: "PROXY ONLY",
    verdict: t("Devices go direct: this routing mode only offers a proxy on the router"), sub: t("Settings, Routing mode") };
  const def = (state.profile.rules || []).find(r => r.default);

  // What the DEFAULT does and what happens to ALL traffic are different statements, and both of the
  // branches below used to make the second while measuring the first. On the operator's own router
  // the default is direct and FIFTEEN enabled routing lists send named destinations through tunnels —
  // the whole point of the Routing page — and the hero called it UNPROTECTED.
  //
  // So count what else routes, ONCE, above both branches: a list or a rule that is enabled and points
  // at something other than direct/block is a tunnel the panel itself set up. Computing it inside the
  // direct branch is what left the block branch still claiming "blocks all traffic" on a router whose
  // allowlist plainly gets out — the same defect, one branch over, which is the shape this audit
  // keeps finding when a fix is written for the case that was reported rather than for the class.
  const tunnelledOut = (o) => o && o !== "direct" && o !== "block";
  const tunnelledCount =
    (state.profile.routing_lists || []).filter(l => l.enabled !== false && tunnelledOut(l.outbound)).length +
    (state.profile.rules || []).filter(r => !r.default && !r.disabled && tunnelledOut(r.outbound)).length;
  // An exit the lists use is dead when its endpoint is down, or when it is a group whose elected member
  // is down, or every member health knows of is. "SELECTIVE" in green named the lists without reading
  // their exits, so a router whose tunnel was down read as routing them.
  const usedExits = [...new Set([
    ...(state.profile.routing_lists || []).filter(l => l.enabled !== false && tunnelledOut(l.outbound)).map(l => l.outbound),
    ...(state.profile.rules || []).filter(r => !r.default && !r.disabled && tunnelledOut(r.outbound)).map(r => r.outbound),
  ])];
  const deadExits = usedExits.filter(dashExitDead);
  // Named, with the way to it: which list goes through which broken exit. "A tunnel the routing lists
  // use is down" left the reader to find both.
  const brokenLists = (state.profile.routing_lists || []).filter(l => l.enabled !== false && tunnelledOut(l.outbound) && dashExitDead(l.outbound));
  const selective = (fallback) => deadExits.length ? {
    level: "degraded", ico: "⚠", word: "PARTLY",
    verdict: brokenLists.length
      ? (brokenLists.length === 1
        ? t("The list «{0}» goes through «{1}», which is not working", brokenLists[0].name || brokenLists[0].id, nameOf(brokenLists[0].outbound) || brokenLists[0].outbound)
        : t("Lists go through exits that are not working, «{0}» through «{1}» among them", brokenLists[0].name || brokenLists[0].id, nameOf(brokenLists[0].outbound) || brokenLists[0].outbound))
      : t("{0} is not working", nameOf(deadExits[0]) || deadExits[0]), // the PARTLY pill says "partly" once (D4-02)
    sub: dashExitReason(brokenLists.length ? brokenLists[0].outbound : deadExits[0]),
    link: brokenLists.length ? brokenLists[0].outbound : deadExits[0],
  } : {
    level: "selective", ico: "◐", word: "SELECTIVE",
    verdict: fallback,
    sub: tn("{0} route via a tunnel|{0} routes via a tunnel", tunnelledCount),
  };

  if (!def || !def.outbound || def.outbound === "direct") {
    if (tunnelledCount > 0) return selective(t("Selective routing — everything else goes direct"));
    return { level: "unprotected", ico: "✕", word: "UNPROTECTED", verdict: t("Traffic goes direct (no tunnel)"), sub: def ? "" : t("No default route set") };
  }
  if (def.outbound === "block") {
    // Deny-by-default with an allowlist through tunnels is a deliberate posture, not a degraded one.
    // Reporting it as "blocks all traffic" is both wrong and alarming: the routed lists get out.
    if (tunnelledCount > 0) return selective(t("Selective routing — everything else is blocked"));
    return { level: "degraded", ico: "⚠", word: "BLOCKED", verdict: t("Default route blocks all traffic"), sub: "" };
  }
  const g = findGroup(def.outbound), ep = findEndpoint(def.outbound);
  if (g) {
    // A group that cannot run is not PROTECTED whatever its members' probes say (the review made a
    // core-less group the default and the hero turned green).
    const run = foRunNote(g);
    if (run && run.cls === "err") return { level: "degraded", ico: "⚠", word: "DEGRADED", verdict: t("via ") + g.name + t(" — not working"), sub: run.text };
    const members = (g.members || []).map(findEndpoint).filter(Boolean);
    const best = bestAliveMember(members);
    // Which member is actually carrying traffic is a fact the daemon reports (Clash `now`), and the
    // Failover page already renders it as "● LIVE" while calling the latency pick a "✓ BEST" GUESS.
    // The hero asked the same question and answered with the guess: for a `selector` group — which is
    // what the generator emits for every group — traffic goes through the SELECTED member, so the
    // two are different names whenever the selection is not the quickest one. The hero's own line is
    // "which exit am I on right now", so it names the elected member, and when that is not known it
    // says so instead of promoting the guess.
    const electedEp = findEndpoint((failoverState.elected || {})[g.id] || "");
    if (electedEp) {
      const he = healthMap[electedEp.id] || {};
      if (he.state === "down") return { level: "degraded", ico: "⚠", word: "DEGRADED", verdict: t("via ") + g.name + t(" — no live member"), sub: g.type + " · " + (electedEp.name || electedEp.id) };
      if (he.state !== "alive") return { level: "checking", ico: "…", word: "CHECKING", verdict: t("Checking") + " " + g.name + "…", sub: g.type + " · " + (electedEp.name || electedEp.id) };
      return { level: "protected", ico: "✓", word: "PROTECTED", verdict: t("via ") + g.name,
        sub: g.type + " · " + (electedEp.name || electedEp.id) + (he.latency_ms ? " · " + t("{0} ms", he.latency_ms) : "") };
    }
    if (best) {
      const hb = healthMap[best.ep.id] || {};
      return { level: "protected", ico: "✓", word: "PROTECTED", verdict: t("via ") + g.name,
        sub: g.type + " · " + t("active member unknown") + " · " + t("fastest: {0}", (best.ep.name || best.ep.id) + (hb.latency_ms ? " " + t("{0} ms", hb.latency_ms) : "")) };
    }
    if (members.some(m => healthMap[m.id])) return { level: "degraded", ico: "⚠", word: "DEGRADED", verdict: t("via ") + g.name + t(" — no live member"), sub: g.type };
    return { level: "checking", ico: "…", word: "CHECKING", verdict: t("Checking") + " " + g.name + "…", sub: g.type };
  }
  if (ep) {
    const he = healthMap[ep.id];
    if (he && he.state === "alive") return { level: "protected", ico: "✓", word: "PROTECTED", verdict: t("via ") + (ep.name || ep.id), sub: (ep.protocol || ep.engine || "") + (he.latency_ms ? " · " + t("{0} ms", he.latency_ms) : "") };
    if (he && he.state === "down") return { level: "degraded", ico: "⚠", word: "DEGRADED", verdict: t("via ") + (ep.name || ep.id) + t(" — down"), sub: he.cause || "" };
    return { level: "checking", ico: "…", word: "CHECKING", verdict: t("Checking") + " " + (ep.name || ep.id) + "…", sub: ep.protocol || "" };
  }
  return { level: "unprotected", ico: "✕", word: "UNPROTECTED", verdict: t("Default route unavailable"), sub: nameOf(def.outbound) || def.outbound };
}
function paintHero() {
  const pill = document.getElementById("hero-pill");
  if (!pill) return;
  const v = computeVerdict();
  // "selective" is not a warning — it is the configuration working as designed — so it takes the ok
  // colour rather than warn. The word and the sub-line carry the distinction from full-tunnel.
  const cls = { protected: "ok", selective: "ok", degraded: "warn", unprotected: "err", checking: "muted", offline: "muted" }[v.level] || "muted";
  pill.className = "hero-pill hero-" + cls;
  const ico = document.getElementById("hero-ico");
  const word = document.getElementById("hero-word");
  const verdict = document.getElementById("hero-verdict");
  const sub = document.getElementById("hero-sub");
  if (ico) ico.textContent = v.ico;
  if (word) word.textContent = t(v.word);
  if (verdict) verdict.textContent = v.verdict;
  if (sub) {
    // A verdict about one broken exit links to it (dashOpenItem: the item itself, not the page top).
    const link = v.link ? dashItemLink(v.link, t("Open «{0}»", nameOf(v.link) || v.link)) : null;
    // When the cause has a fix (a missing engine), the fix is the primary action of the hero and
    // opening the item comes second (D3-02): it was two clicks away, on the group card.
    const fixSt = v.link ? exitState(v.link) : null;
    const fix = fixSt && fixSt.fix ? el("a", { class: "btn btn-primary btn-sm hero-fix", href: fixSt.fix.href, title: fixSt.fix.title || null },
      fixSt.fix.href === "#updater" && /sing-box/.test(fixSt.reason || "") ? t("Install sing-box") : fixSt.fix.label) : null;
    const key = (v.sub || "") + "|" + (v.link || "") + "|" + (fix ? fix.textContent : "");
    if (sub._key !== key) { sub._key = key; sub.replaceChildren(v.sub || "", fix ? " " : "", fix || "", link ? " " : "", link || ""); }
    sub.style.display = v.sub || link ? "" : "none";
  }
  paintDashHealth();
}

// dashHealth holds the two readings that come from their own requests (routing-list probes and the
// paths to servers); exits and exit groups are read from state on every paint.
const dashHealth = { lists: null, paths: null };
// paintDashHealth fills the hero's health line. An item appears only for a part this router has.
function paintDashHealth() {
  const box = document.getElementById("dash-health");
  if (!box || !state.profile) return;
  const items = [];
  // Every item is a link chip (chevron, B5) to the ONE thing it is about — the broken connection or
  // group, opened, scrolled to and highlighted — not to the top of a page; and they are ordered by
  // severity, a red one first. target: an exit or group id (dashItemLink), else the page.
  const SEV = { err: 0, warn: 1, idle: 2, ok: 3 };
  const item = (href, kind, text, title, target) => items.push({ sev: SEV[kind] == null ? 2 : SEV[kind], node: target
    ? dashItemLink(target, null, statusPill(kind, text, { class: "dash-h-pill" }), title)
    : el("a", { class: "dash-h-item", href, title: title || null }, statusPill(kind, text, { class: "dash-h-pill" }), el("span", { class: "dash-h-chev", "aria-hidden": "true" }, "›")) });
  const eps = (state.profile.endpoints || []).filter(e => e.enabled);
  // Before the first health answer there is no count to give (D4-03): "checking…", not "1 of 3".
  if (eps.length && !lastHealthOK) item("#connections", "idle", t("Exits: checking…"));
  else if (eps.length) {
    // Switched-off connections are not counted at all (eps is the enabled ones): off is a choice.
    let up = 0;
    const downEps = [];
    eps.forEach(e => { const k = exitState(e.id).kind; if (k === "ok") up++; else if (k === "down") downEps.push(e); });
    const down = downEps.length;
    const kind = down ? (up ? "warn" : "err") : up === eps.length ? "ok" : "idle";
    // One exit down opens it; several open Connections filtered to the ones not working (D3-03).
    item(down > 1 ? "#connections?st=down" : "#connections", kind, t("Exits: {0} of {1} up", up, eps.length),
      down ? downEps.map(e => (e.name || e.id) + " · " + exitState(e.id).text).join("; ")
        : t("{0} of {1} connections enabled", eps.length, (state.profile.endpoints || []).length),
      down === 1 ? downEps[0].id : null);
  }
  const RL = dashHealth.lists;
  if ((state.profile.routing_lists || []).length) {
    // A list takes its exit's health: a list whose source answers but whose exit cannot work is a
    // list with a problem, and the chip opens that exit.
    const deadExit = (state.profile.routing_lists || []).find(l => l.enabled !== false && dashListExitDead(l));
    // The chip is about a list, so it opens Routing found by that list's name, not the exit's page (D3-03).
    const listHref = name => "#routing" + (name ? "?q=" + encodeURIComponent(name) : "");
    if (!RL) item(listHref(deadExit && (deadExit.name || deadExit.id)), deadExit ? "err" : "idle", deadExit ? t("Lists: {0} with a problem", 1) : t("Lists: checking…"),
      deadExit ? (deadExit.name || deadExit.id) + " · " + exitState(deadExit.outbound).text : null);
    else if (RL.down) item(listHref(RL.bad && RL.bad.length === 1 ? RL.bad[0] : deadExit && (deadExit.name || deadExit.id)), "err",
      t("Lists: {0} with a problem", RL.down) + (RL.ok ? ", " + t("{0} OK", RL.ok) : ""),
      RL.bad && RL.bad.length ? RL.bad.join(", ") : null);
    else item("#routing", RL.ok ? "ok" : "idle", RL.ok ? t("Lists: {0} OK", RL.ok) : t("Lists: none on"));
  }
  const groups = state.profile.groups || [];
  if (groups.length) {
    // A group that cannot carry traffic (a member needs the missing core) or whose every measured
    // member is down is a failure, and outranks "has a backup": the review saw "all with backup" in
    // green beside a group whose own card said "Not working".
    const broken = groups.filter(dashGroupBroken);
    const lone = groups.filter(g => !broken.includes(g) && (g.members || []).length < 2);
    const head = tn("{0} failover group|{0} failover groups", groups.length) + ", ";
    if (broken.length) {
      item("#failover", "err", head + t("{0} not working", broken.length), broken.map(g => g.name || g.id).join(", "), broken[0].id);
    } else {
      item("#failover", lone.length ? "warn" : "ok",
        head + (lone.length ? t("{0} without backup", lone.length) : t("all with backup")),
        lone.length ? lone.map(g => g.name || g.id).join(", ") : null, lone.length ? lone[0].id : null);
    }
  }
  const P = dashHealth.paths;
  // Paths to servers: only the exceptions, by name ("AmneziaWG NL reaches its server on a backup
  // path"); paths that run as set up say nothing (D3-04). The chip opens that connection (D3-03).
  const odd = (P && P.affected) || [];
  if (odd.length) {
    // The exception is named first (D4-01), and the chip opens a place that lists it: the connection
    // when it is one, else the per-tunnel paths on Diagnostics (a router tunnel that is no exit is not
    // in the Connections search, which answered "0 of 3").
    const named = odd.map(u => u.state === "down" ? t("{0} cannot reach its server", u.name) : t("{0} reaches its server {1}", u.name, ufPathStateWord(u.state)));
    const text = odd.length === 1 ? named[0] : named[0] + " " + t("(+{0} more)", odd.length - 1);
    if (findEndpoint(odd[0].id)) item(null, P.down ? "err" : "warn", text, named.join("; "), odd[0].id);
    else item("#diagnostics", P.down ? "err" : "warn", text, named.join("; "));
  }
  items.sort((a, b) => a.sev - b.sev); // stable: same-severity items keep their order
  box.replaceChildren(...items.map(i => i.node));
  box.hidden = !items.length;
}

// dashExitDead: an exit or group that cannot carry what is routed to it now (exitState down, a group
// that cannot run or whose every measured member is down, or whose elected member is down).
function dashExitDead(id) {
  if (findEndpoint(id)) return exitState(id).kind === "down";
  const g = findGroup(id);
  if (!g) return false;
  if (dashGroupBroken(g)) return true;
  const elected = (failoverState.elected || {})[g.id];
  return !!elected && !!findEndpoint(elected) && exitState(elected).kind === "down";
}
// dashListExitDead: a routing list sending its traffic to an exit that cannot work (direct/block never do).
function dashListExitDead(l) {
  return !!l.outbound && l.outbound !== "direct" && l.outbound !== "block" && dashExitDead(l.outbound);
}
// dashExitReason is the one line saying why an exit or group is not working.
function dashExitReason(id) {
  const st = exitState(id);
  if (st.kind === "down") return st.text;
  const g = findGroup(id);
  return g ? t("Not working: {0}", t("no member answers")) : "";
}
// dashItemLink is a link chip to one exit or group: it opens that item's page with the item selected,
// scrolled into view and highlighted (dashOpenItem), instead of the top of the page.
function dashItemLink(id, label, content, title) {
  const isGroup = !findEndpoint(id) && !!findGroup(id);
  return el("a", { class: "dash-h-item" + (label ? " dash-h-link" : ""), href: isGroup ? "#failover" : "#connections", title: title || null,
    onclick: ev => { ev.preventDefault(); dashOpenItem(id); } },
    content || label, el("span", { class: "dash-h-chev", "aria-hidden": "true" }, "›"));
}
// dashOpenItem navigates to an exit (Connections, selected) or a group (Exit groups); the page
// scrolls to it and flashes it once it has rendered (flashFocusTarget).
let focusTarget = null;
function dashOpenItem(id) {
  focusTarget = { id, at: Date.now() };
  if (findEndpoint(id)) { selectedExitId = id; location.hash = "#connections"; }
  else location.hash = "#failover";
}
// flashFocusTarget is called by a page after it rendered: the element for the pending target, if any,
// is scrolled into view and highlighted for a moment. Stale targets (over 10 s old) are dropped.
function flashFocusTarget(find) {
  const ft = focusTarget;
  if (!ft) return;
  focusTarget = null;
  if (Date.now() - ft.at > 10000) return;
  const node = find(ft.id);
  if (!node) return;
  node.scrollIntoView({ block: "center", behavior: "smooth" });
  node.classList.remove("flash-target");
  void node.offsetWidth; // restart the animation
  node.classList.add("flash-target");
  setTimeout(() => node.classList.remove("flash-target"), 2600);
}
// dashGroupBroken: the group cannot carry traffic now. Either it cannot run at all (foRunNote's red
// case: a member needs the proxy core and the core is missing), or every member health has measured
// is down. Members switched off are left out; a group with nothing measured is not accused.
function dashGroupBroken(g) {
  const run = foRunNote(g);
  if (run && run.cls === "err") return true;
  const known = (g.members || []).filter(id => { const e = findEndpoint(id); return healthMap[id] && (!e || e.enabled); });
  return known.length > 0 && known.every(id => healthMap[id].state === "down");
}
// ufPathStateWord names a path state on the dashboard (the Connections chunk words them on its page).
function ufPathStateWord(s) {
  return s === "fallback" ? t("on a backup path") : s === "direct" ? t("direct") : t("down");
}
// loadDashPaths reads the paths to servers once per dashboard render (tunnels that reach their server
// through other connections); a router without any leaves the item out.
function loadDashPaths() {
  api.get("/api/underlay").then(d => {
    const P = { total: 0, ok: 0, fallback: 0, direct: 0, down: 0, affected: [] };
    // Down first, then a backup path, then direct (D4-01): direct is also how a tunnel with no carrier
    // configured reaches its server, which is the set-up case and not an exception at all.
    const rank = { down: 0, fallback: 1, direct: 2 };
    ((d && d.tunnels) || []).forEach(u => {
      // A switched-off connection's path is not a problem of the router's: not counted.
      const ep = findEndpoint(u.id);
      if (ep && !ep.enabled) return;
      P.total++;
      if (u.state === "ok") P.ok++; else if (u.state === "fallback") P.fallback++;
      else if (u.state === "direct") P.direct++; else P.down++;
      if (u.state === "direct" && !(u.paths || []).length) { P.ok++; P.direct--; return; } // direct is all it has
      if (u.state !== "ok") P.affected.push({ id: u.id, name: (ep && ep.name) || u.name || u.id, state: u.state in rank ? u.state : "down" });
    });
    P.affected.sort((a, b) => rank[a.state] - rank[b.state]);
    dashHealth.paths = P;
    paintDashHealth();
  }, () => {});
}
// Public exit IP — the address the active proxy presents upstream (what a VPN user
// most wants to confirm). Async (a cached through-proxy lookup); fills the hero when
// available, stays hidden otherwise (demo / core down / unreachable).
// flagOf maps an ISO-3166-1 alpha-2 country code to its flag emoji (two regional-indicator
// symbols). Returns "" for anything that isn't a 2-letter code, so a missing/unknown geo shows
// no flag rather than tofu.
// countryName names a country in the panel's language from its ISO code (the GeoIP name the daemon
// sends is English). Falls back to that name, then to the code, where Intl has no answer.
// usedByText localizes one "used by" entry of a component (internal/server/updaterusage.go): a
// connection name, the same with " (off)", or "encrypted DNS (tag, tag)".
function usedByText(x) {
  const s = String(x == null ? "" : x);
  const dns = /^encrypted DNS \((.*)\)$/.exec(s);
  if (dns) return t("encrypted DNS ({0})", dns[1]);
  if (s.endsWith(" (off)")) return s.slice(0, -6) + " " + t("(off)");
  return s;
}
function countryName(cc, fallback) {
  try {
    if (cc && typeof Intl !== "undefined" && Intl.DisplayNames) {
      const n = new Intl.DisplayNames([lang() || "en", "en"], { type: "region" }).of(String(cc).toUpperCase());
      if (n && n !== String(cc).toUpperCase()) return n;
    }
  } catch (_) { /* an unknown code or an old engine: use the fallback */ }
  return fallback || cc || "";
}
function flagOf(cc) {
  cc = String(cc || "").trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(cc)) return "";
  return String.fromCodePoint(...[...cc].map(c => 0x1f1e6 + c.charCodeAt(0) - 65));
}

// paintExitGrid fills the dashboard's per-egress exit grid from /api/exit-ips: one tile per enabled
// tunnel with its name (top), the public WAN exit IP (center) beside its country flag, and the
// provider (bottom). Hidden when no exits are available (demo / core down / no endpoints). Async +
// cached server-side, so it's cheap to call on each dashboard render.
const EXITS_VISIBLE = 10; // two rows of five at 947px
let exitGridAll = false;
function paintExitGrid() {
  const grid = document.getElementById("exit-grid");
  if (!grid) return;
  const show = vis => { grid.style.display = vis ? "" : "none"; };
  // Fetch the exit list and the live per-endpoint health together so each tile is outlined green
  // (up) / red (down) by its endpoint's current state; an unknown/unprobed state stays neutral.
  Promise.all([
    api.get("/api/exit-ips"),
    api.get("/api/health/endpoints").catch(() => []),
  ]).then(([d, health]) => {
    const exits = (d && d.available && Array.isArray(d.exits)) ? d.exits : [];
    if (!exits.length) { grid.innerHTML = ""; show(false); return; }
    const stateById = {};
    (health || []).forEach(h => { if (h && h.id) stateById[h.id] = h.state; });
    grid.innerHTML = "";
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
      // The tile opens its connection on Connections, found by name (D3-05).
      const label = x.name || x.id || "";
      const tile = el("a", { class: cls, href: "#connections?q=" + encodeURIComponent(label),
        title: es ? es.text : st === "alive" ? t("working") : st === "down" ? t("not answering") : "",
        onclick: () => { if (findEndpoint(x.id)) selectedExitId = x.id; } },
        el("div", { class: "exit-name", title: label }, ufShort(label)),
        el("div", { class: "exit-mid" },
          flag ? el("span", { class: "exit-flag", title: countryName(x.cc, x.country) }, flag) : null,
          el("span", { class: "exit-ip" }, x.ip || "")),
        el("div", { class: "exit-prov" }, provider || " "),
        rateRow);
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
  }).catch(() => { grid.innerHTML = ""; show(false); });
}

// System-health strip: host RAM / CPU-load / uptime from /api/system. RAM is the #1
// bottleneck on the router, so it leads as a gauge (green<70 / amber<88 / red). Fetched
// once per render (kept out of the 1 Hz tick); the strip removes itself when procfs is
// unavailable (e.g. the demo on a non-Linux dev box) rather than showing dead tiles.
function sysTile(label, key) {
  return el("div", { class: "tile sys-tile", "data-sys": key },
    el("div", { class: "k" }, label), el("div", { class: "sys-v" }, "…"));
}
function systemStrip() {
  const strip = el("div", { class: "sys-strip", id: "sys-strip" },
    el("div", { class: "tile sys-tile", "data-sys": "ram" },
      el("div", { class: "k" }, "RAM"),
      el("div", { class: "sys-v" }, "…"),
      el("div", { class: "sys-bar" }, el("span", { class: "sys-bar-fill" }))),
    sysTile("CPU load", "load"),
    sysTile("Uptime", "uptime"),
    sysTile("CPU temp", "temp"),
    sysTile("WAN now", "thru"));
  return strip; // painted by paintSystem() after it's in the DOM (see renderDashboard)
}
let prevIfaces = null; // {name:{rx,tx,t}} — previous /api/system iface counters, for rate calc
// paintSystem repaints the system strip. When the 5 s health tick already fetched
// /api/system as part of its parallel batch it passes the sample in (si !== undefined),
// so the strip refreshes without a second, serial round-trip on the router link. Called
// with no argument (initial render, manual refresh) it fetches its own copy.
// When the last successful /api/system sample arrived. The feed is best-effort inside the 5 s poll
// (.catch(() => null)), and the endpoints feed keeps answering, so a dead /api/system raises no
// reconnect banner. Without this the strip kept displaying its last RAM/CPU/uptime/throughput
// indefinitely, presented as current — measured: unchanged 13 s after the feed died, with nothing
// on screen to say so. Keeping the last figures is fine; passing them off as live is not.
let lastSysOK = 0;
const SYS_STALE_MS = 12000; // two poll cycles plus slack, so one dropped sample is not an alarm

// markSystemStale flags the strip when its figures have stopped refreshing, and clears the flag the
// moment a sample lands. The values stay put — they are the last thing that was true.
function markSystemStale(strip, stale) {
  if (stale) strip.setAttribute("data-stale", "1");
  else strip.removeAttribute("data-stale");
  let note = strip.querySelector(".sys-stale");
  if (!stale) { if (note) note.remove(); return; }
  if (!note) {
    note = el("div", { class: "sys-stale", role: "status" }, t("Not updating — these are the last figures received."));
    strip.appendChild(note);
  }
}

function paintSystem(si) {
  const strip = document.getElementById("sys-strip");
  if (!strip) return;
  if (si === null) {
    // The batched poll dropped this tick. Leave the figures, but stop implying they are current.
    if (lastSysOK && Date.now() - lastSysOK > SYS_STALE_MS) markSystemStale(strip, true);
    return;
  }
  const apply = si => {
    if (!si || !si.available) { strip.remove(); return; } // no procfs (non-Linux) → drop the strip
    lastSysOK = Date.now();
    markSystemStale(strip, false);
    const tot = si.mem_total_kb / 1024, used = (si.mem_total_kb - si.mem_avail_kb) / 1024, pct = Math.round(si.mem_used_pct);
    const ram = strip.querySelector('[data-sys="ram"]');
    if (ram) {
      const rv = ram.querySelector(".sys-v");
      if (rv) { rv.innerHTML = ""; rv.append(pct + "%", el("small", {}, "  " + Math.round(used) + " / " + Math.round(tot) + " " + t("MB"))); }
      const fill = ram.querySelector(".sys-bar-fill");
      if (fill) { fill.style.width = Math.min(100, pct) + "%"; fill.style.background = pct >= 88 ? "var(--err)" : pct >= 70 ? "var(--warn)" : "var(--ok)"; }
      ram.title = t("{0} MB free of {1} MB", Math.round(tot - used), Math.round(tot));
    }
    const lv = strip.querySelector('[data-sys="load"] .sys-v');
    if (lv) { lv.innerHTML = ""; lv.append((si.load1 || 0).toFixed(2), el("small", {}, "  " + t("1-min"))); }
    const uv = strip.querySelector('[data-sys="uptime"] .sys-v');
    if (uv) uv.textContent = fmtUptime(si.uptime_s);
    const tt = strip.querySelector('[data-sys="temp"]'), tv = tt && tt.querySelector(".sys-v");
    if (tv) {
      tv.textContent = si.temp_c ? Math.round(si.temp_c) + "°C" : "—";
      if (si.temp_c) tt.title = si.temp_c.toFixed(1) + " °C (CPU)";
    }
    const thru = strip.querySelector('[data-sys="thru"] .sys-v');
    if (thru) paintThroughput(thru, si.interfaces || []);
  };
  if (si !== undefined) { apply(si); return; } // real object supplied by the batched poll — no extra round-trip (available:false still removes = genuine non-Linux)
  api.get("/api/system").then(apply).catch(() => strip.remove());
}
// paintThroughput shows REAL WAN throughput (rate = Δbytes/Δt across successive /api/system
// polls) and, on the tile's hover title, the per-interface breakdown (WAN + each tunnel +
// LAN). Captures all traffic incl. the kernel fast-path — unlike the proxy-only graph.
function paintThroughput(node, ifaces) {
  const now = Date.now() / 1000;
  const cur = {};
  ifaces.forEach(f => { cur[f.name] = { rx: f.rx_bytes, tx: f.tx_bytes, t: now }; });
  const rate = (name) => {
    const p = prevIfaces && prevIfaces[name], c = cur[name];
    if (!p || !c) return null;
    // Guard against a stale prevIfaces from before the user navigated away: a gap far larger than the
    // poll interval (~5 s) means the two samples aren't consecutive, so the Δbytes/Δt rate would be wrong.
    // Treat it as a fresh first sample (null → "…") and let the next tick produce a correct rate.
    const dt = c.t - p.t; if (dt <= 0 || dt > 30) return null;
    return { down: Math.max(0, (c.rx - p.rx) / dt), up: Math.max(0, (c.tx - p.tx) / dt) };
  };
  // WAN iface: prefer one literally named "wan", else the busiest non-bridge/non-tunnel.
  const wan = ifaces.find(f => f.name === "wan") ||
    ifaces.filter(f => !/^(br-|lo$|awg|wg|tun)/.test(f.name)).sort((a, b) => (b.rx_bytes + b.tx_bytes) - (a.rx_bytes + a.tx_bytes))[0];
  const w = wan && rate(wan.name);
  // The WAN tile and the per-tunnel rate list are independent: a momentarily-null WAN rate
  // (counter reset, WAN not yet identified) must not blank tunnel rates that ARE computable.
  if (!w) {
    node.textContent = "…";
  } else {
    // ONE unit for both readings instead of one each. As "↓3.8 MB/s ↑845.5 KB/s" this needed two
    // lines in a 148px tile — first breaking between a number and its unit, and after that was
    // prevented, still breaking between the two readings — either way leaving this tile taller than
    // the four beside it. Scaled to a shared unit the pair reads as a pair and always fits; the exact
    // per-interface figures stay in the tile's title.
    //
    // In bits, like the traffic graph and the per-connection tiles on the same page and like the
    // figure on the provider's contract: this tile alone counted bytes, so "3.4 MB/s" sat beside a
    // graph reading 27 Mbit/s for the same traffic.
    const U = [[1e9, "Gbit/s"], [1e6, "Mbit/s"], [1e3, "kbit/s"]];
    const down = w.down * 8, up = w.up * 8;
    const top = Math.max(down, up);
    const [div, unit] = U.find(([d]) => top >= d) || [1, "bit/s"];
    const n = (v) => (v / div >= 100 ? Math.round(v / div) : Math.round((v / div) * 10) / 10);
    node.innerHTML = "";
    node.append(el("span", { class: "sv-r" }, "↓" + n(down)), " ",
      el("span", { class: "sv-r" }, "↑" + n(up)), " ",
      el("small", { class: "sv-r" }, t(unit)));
    const tile = node.closest(".sys-tile");
    if (tile) {
      const lines = ifaces.map(f => { const r = rate(f.name); return r ? f.name + ": ↓" + fmtRate(r.down) + " ↑" + fmtRate(r.up) : null; }).filter(Boolean);
      tile.title = lines.join("\n");
    }
  }
  paintIfaceList(ifaces, rate, wan && wan.name); // per-tunnel rates paint regardless of the WAN tile state
  // Feed the per-interface throughput graph: one rate sample per interface this tick (skips ifaces
  // with no computable rate yet, e.g. the first sample after a navigation).
  const rmap = {};
  ifaces.forEach(f => { const r = rate(f.name); if (r) rmap[f.name] = r; });
  pushIfaceRates(rmap, wan && wan.name);
  pushOutboundRates(); // proxy exits (no kernel iface) get their rate from the Clash-derived map
  prevIfaces = cur;
}

// paintIfaceList paints each tunnel's live ↓download / ↑upload rate INLINE on its connection row
// (the .conn-rate slot keyed by the bound kernel iface), from the same /api/system byte counters
// as the WAN throughput tile. Replaces the old standalone "Interfaces" card; the WAN's own rate
// stays in the system strip's "WAN now" tile. A slot with no rate yet is left blank (it fills on
// the next /api/system poll). Off-Linux dev boxes report no interfaces, so nothing paints there.
function paintIfaceList(ifaces, rate, wanName) {
  const slots = document.querySelectorAll(".conn-rate[data-iface]");
  if (!slots.length) return;
  slots.forEach(slot => {
    const r = rate(slot.getAttribute("data-iface"));
    slot.innerHTML = "";
    if (!r) return;
    slot.append(
      el("span", { class: "rx" }, "↓ " + fmtRate(r.down)),
      el("span", { class: "hint", style: "margin:0 7px" }, "·"),
      el("span", { class: "tx" }, "↑ " + fmtRate(r.up)));
  });
}
// ifaceFriendly maps a kernel iface (nwg1) to the name of the endpoint bound to it.
function ifaceFriendly(name) {
  const ep = ((state.profile && state.profile.endpoints) || []).find(e => e.params && e.params.interface === name);
  return ep ? (ep.name || ep.id) : name;
}

// Live connections (the #1 Clash-dashboard feature): make routing observable — see
// which host went through which chain + matched which rule, live. Data from the Clash
// /connections list (server-capped to the top ~60 by bytes). Refreshed on the health
// tick; empty / core-down shows a clean empty state.
function fmtAge(startISO) {
  const started = Date.parse(startISO || "");
  if (isNaN(started)) return "";
  const s = Math.max(0, Math.round((Date.now() - started) / 1000));
  return fmtDur(s);
}
// exitLabel maps a conntrack connection's resolved egress tag to a friendly name: "direct"
// (general WAN) stays as-is; an endpoint OR GROUP id resolves to the name the operator gave it.
//
// Groups were not looked up, so every connection a failover group carried printed its raw tag.
// Measured on a live Keenetic: the Dashboard's Live connections summary read
// "grp-primary 94.0 MB" while the Routing lists card ON THE SAME PAGE called that group
// "Primary group" — one page, one object, two names, and the one shown against the traffic figure
// was the internal id.
// ufShort drops a trailing " (native)" from a tunnel name where space is tight; the full name stays in
// the tooltip.
// ufTechName is the router's interface of a connection, else its server: the disambiguating subtitle.
function ufTechName(e) { return (e && ((e.params && e.params.interface) || e.server)) || ""; }

function ufShort(s) { return String(s || "").replace(/\s*\(native\)$/i, ""); }

// ufLabel names a path the way the history reads it: "direct" is the provider, anything else is
// already a display name (history carries names, not ids).
function ufLabel(s) { return String(s || "").toLowerCase() === "direct" ? t("direct") : ufShort(s || "?"); }

// ufClock is a wall-clock time for an event; older than a day it carries the date too.
function ufClock(ms) {
  if (!ms) return "";
  const d = new Date(ms);
  const hm = d.toLocaleTimeString(lang(), { hour: "2-digit", minute: "2-digit" });
  return Date.now() - ms > 86400000 ? d.toLocaleDateString(lang(), { day: "2-digit", month: "2-digit" }) + " " + hm : hm;
}

// ufDur is a short duration for "next try in ..." and quarantine ends.
function ufDur(sec) { return fmtDur(sec); }

// ufHistText builds one switch sentence from kind/from/to/took_s (API.md: the backend sends the facts,
// the sentence is made here so it follows the panel's language).
function ufHistText(h) {
  const from = h.from ? ufLabel(h.from) : "", to = h.to ? ufLabel(h.to) : "";
  switch (h.kind) {
    case "switch":
      if (from && to && h.took_s) return t("{0} stopped answering, moved to {1} in {2} s", from, to, h.took_s);
      if (from && to) return t("Moved from {0} to {1}", from, to);
      return t("Moved to {0}", to || "?");
    case "fail": return t("{0} stopped answering, quarantined", from || to || "?");
    case "direct":
      return h.took_s ? t("No via connection answered, went direct through the provider in {0} s", h.took_s)
        : t("No via connection answered, went direct through the provider");
    case "down": return t("Nothing carries the tunnel");
    case "back": return t("Back on the preferred path {0}", to || "?");
    case "manual": return t("Moved to {0} by hand", to || "?");
    default: return h.text || h.kind || "";
  }
}

/* Tunnel test: POST /api/underlay/{id}/diag (API.md v2). Here, not in a route chunk, because both the
 * Failover cascade cards and the Diagnostics page use it (check-chunks). One test at a time (409 busy). */

function ufDiagRun(id) {
  return api.post("/api/underlay/" + encodeURIComponent(id) + "/diag", { count: 50 });
}

// ufStepWord classes one MTU step: every probe answered, all lost, some lost, or answered only because
// the packet was fragmented (a size above the tunnel MTU).
function ufStepWord(s, mtu) {
  if (mtu && s.size > mtu - 28 && s.recv) return { cls: "frag", word: t("fragmented") };
  if (!s.recv) return { cls: "lost", word: t("lost") };
  if (s.recv < s.sent) return { cls: "part", word: t("partly lost") };
  return { cls: "ok", word: t("ok") };
}

// ufPct prints a loss share: one decimal under 1 %, else whole percent.
function ufPct(p) { p = Number(p) || 0; return p > 0 && p < 1 ? p.toFixed(1) : String(Math.round(p)); }

// ufLost: did any ping of the loss run go unanswered (recv < sent), whatever the verdict says.
function ufLost(d) { const l = d.loss; return !!(l && l.sent && l.recv < l.sent); }

// ufVerdict builds the sentence from the measured fields, so it never says "no loss" when a ping was
// lost (verdict "ok" with loss_note, 0 < pct < 2).
function ufVerdict(d) {
  const l = d.loss || {}, pct = ufPct(l.pct);
  const stepsLost = (d.steps || []).some(s => s.recv < s.sent && !(d.mtu && s.size > d.mtu - 28));
  switch (d.verdict) {
    case "ok":
      if (ufLost(d)) return t("The tunnel works, with small loss: {0}% ({1} of {2} answered).", pct, l.recv, l.sent);
      if (stepsLost) return t("The tunnel works, but some packet sizes lost probes.");
      return t("The tunnel works: every size passed and nothing was lost.");
    case "mtu": return d.max_ok_size ? t("MTU too large for the via connection: sizes above {0} bytes are lost.", d.max_ok_size)
      : t("MTU too large for the via connection: large packets are lost.");
    case "loss": return t("Loss {0}% through the tunnel.", pct);
    case "down": return t("The tunnel is down: nothing answers through it.");
    default: return d.verdict || "";
  }
}

const UF_COUNTER = { tunnel_tx_dropped: L("tunnel dropped"), tunnel_tx_errors: L("tunnel errors"), carrier_tx_dropped: L("via connection dropped") };

// ufDiagView renders one /diag result: verdict sentence first, then the size chips, loss and delay,
// and the interface counters that moved during the test.
function ufDiagView(d, ctx) {
  d = d || {}; ctx = ctx || {};
  const v = d.verdict;
  const cls = v === "ok" && !ufLost(d) ? "ok" : v === "down" ? "err" : "warn";
  const word = v === "ok" ? t("ok") : v === "mtu" ? t("MTU") : v === "loss" ? t("loss") : v === "down" ? t("down") : (v || "?");
  const box = el("div", { class: "uf-diag" },
    el("div", { class: "uf-diag-v" }, el("span", { class: "pill st " + cls }, el("span", { class: "dot" }), word), el("span", {}, ufVerdict(d))));
  // The via connection by its name, the router's interface name small beside it.
  const facts = el("div", { class: "hint" });
  if (d.carrier) {
    const direct = String(d.carrier).toLowerCase() === "direct";
    const name = direct ? "" : ufShort(d.carrier_name || d.via_name || ctx.carrierName || "");
    facts.append(t("via: {0}", direct ? t("direct through the provider") : ufShort(name || d.carrier)));
    if (name && name !== d.carrier) facts.append(" ", el("small", { class: "uf-ndm" }, d.carrier));
  }
  if (d.mtu) facts.append(d.carrier ? " · " : "", t("tunnel MTU {0}", d.mtu));
  if (facts.childNodes.length) box.appendChild(facts);
  const kv = el("div", { class: "uf-diag-kv" });
  const add = (k, ...v) => kv.append(el("span", { class: "uf-diag-k" }, k), el("span", { class: "uf-diag-x" }, ...v));
  const steps = d.steps || [];
  if (steps.length) {
    add(t("Packet sizes"), el("span", { class: "uf-steps", role: "list" }, ...steps.map(s => {
      const w = ufStepWord(s, d.mtu);
      return el("span", { class: "uf-step " + w.cls, role: "listitem", title: t("{0} bytes: {1} of {2} answered", s.size, s.recv, s.sent) },
        el("b", {}, String(s.size)), el("small", {}, w.word));
    })));
  }
  const L0 = d.loss;
  if (L0) {
    add(t("Loss"), el("span", { class: ufLost(d) ? "uf-bad" : "" }, t("{0}% ({1} of {2} answered)", ufPct(L0.pct), L0.recv, L0.sent)));
    if (L0.recv) add(t("Delay min / avg / max"), t("{0} / {1} / {2} ms", Math.round(L0.rtt_min), Math.round(L0.rtt_avg), Math.round(L0.rtt_max)));
  }
  const cnt = d.counters || {};
  const keys = Object.keys(cnt);
  if (keys.length) {
    add(t("Counters during the test"), el("span", { class: "uf-cnts" }, ...keys.map(k => {
      const n = Number(cnt[k]) || 0;
      return el("span", { class: "uf-cnt" + (n ? " uf-bad" : "") }, (UF_COUNTER[k] ? t(UF_COUNTER[k]) : k) + " +" + n);
    })));
  }
  if (kv.childNodes.length) box.appendChild(kv);
  return box;
}

// targetLabel names a switch target in an event log: the direct path (model.OutboundDirect, "direct",
// in whatever case the daemon reports it) reads as the provider in the panel's language.
function targetLabel(v) {
  const s = String(v || "").toLowerCase();
  if (s === "direct" || s === "@direct") return t("direct through the provider");
  // An endpoint or group id reads as its display name (short form); the id only when it no longer exists.
  const o = findEndpoint(v) || findGroup(v);
  return o && o.name ? ufShort(o.name) : (v || "?");
}

function exitLabel(tag) {
  if (!tag || tag === "direct") return t("direct");
  return nameOf(tag);
}
// connItem renders one REAL kernel connection (from /api/conntrack) — remote dst:port, the
// L4 proto, which exit it took, and per-direction bytes. The right-hand slot shows the TCP
// state. Sees the kernel fast-path that the Clash view cannot.
function connItem(c) {
  const dst = (c.dst || "—") + (c.dport ? ":" + c.dport : "");
  return el("div", { class: "conn-item" },
    el("div", { class: "conn-main" },
      el("div", { class: "conn-host", title: (c.src || "") + " → " + dst }, dst),
      el("div", { class: "conn-sub" }, (c.proto || "") + " · " + t("via {0}", exitLabel(c.exit)) +
        "  ·  ↓" + fmtBytes(c.down_bytes || 0) + " ↑" + fmtBytes(c.up_bytes || 0))),
    el("div", { class: "conn-age" }, c.state || ""));
}
// connItemClash renders a sing-box (Clash) connection — used only as the demo / off-router
// fallback when /api/conntrack is unavailable (it shows the proxy chain + matched rule).
function connItemClash(c) {
  const m = c.metadata || {};
  const host = (m.host || m.destinationIP || "—") + (m.destinationPort ? ":" + m.destinationPort : "");
  const chain = (c.chains && c.chains.length) ? c.chains.map(x => x === "direct" || x === "block" ? t(x) : x).join(" → ") : t("direct");
  const rule = c.rule ? c.rule + (c.rulePayload ? " · " + c.rulePayload : "") : "";
  return el("div", { class: "conn-item" },
    el("div", { class: "conn-main" },
      el("div", { class: "conn-host", title: host }, host),
      el("div", { class: "conn-sub" }, "⇢ " + chain + (rule ? "  ·  " + rule : "") +
        "  ·  ↓" + fmtBytes(c.download || 0) + " ↑" + fmtBytes(c.upload || 0))),
    el("div", { class: "conn-age" }, fmtAge(c.start)));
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
    if (!g) { g = { ip, up: 0, down: 0, conns: 0, exits: new Set(), ports: new Map() }; byIP.set(ip, g); }
    g.up += r.up || 0; g.down += r.down || 0; g.conns++;
    if (r.exit) g.exits.add(r.exit);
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
  const exits = [...g.exits].map(exitLabel).join(", ");
  const sub = (exits ? t("via {0}", exits) + "  ·  " : "") +
    "↓" + fmtBytes(g.down) + " ↑" + fmtBytes(g.up) + "  ·  " + tn("{0} conn|{0} conns", g.conns);
  const chips = [...g.ports.entries()]
    .sort((a, b) => (parseInt(a[0]) || 0) - (parseInt(b[0]) || 0))
    .map(([key, p]) => el("span", {
      class: "conn-port",
      title: key + "  ·  " + tn("{0} conn|{0} conns", p.n) + "  ·  ↓" + fmtBytes(p.down) + " ↑" + fmtBytes(p.up),
    }, p.n > 1 ? key + " ×" + p.n : key));
  return el("div", { class: "conn-group" },
    el("div", { class: "conn-item" },
      el("div", { class: "conn-main" },
        el("div", { class: "conn-host", title: g.ip }, g.ip),
        el("div", { class: "conn-sub" }, sub)),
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
  const groups = groupConnsByIP(conns.map(c => ({ ip: c.dst, port: c.dport, proto: c.proto, up: c.up_bytes, down: c.down_bytes, exit: c.exit, coreID: c.core_id })));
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
  const clients = (data && data.clients) || [];
  list.innerHTML = "";
  if (!clients.length) { list.appendChild(el("div", { class: "empty" }, t("No traffic"))); return; }
  // Ranked, and SAY it is ranked. Showing 8 of a real LAN's clients under a bare "Top talkers"
  // heading is the same partial-as-complete defect this audit keeps finding: the reader cannot tell
  // whether 8 is everyone or the first page of thirty.
  const top = clients;
  const max = ((top[0].up_bytes || 0) + (top[0].down_bytes || 0)) || 1;
  const rows = [];
  top.forEach(c => {
    const total = (c.up_bytes || 0) + (c.down_bytes || 0);
    rows.push(el("div", { class: "talker" },
      el("div", { class: "talker-row" },
        el("span", { class: "talker-host", title: c.ip + "  ·  " + tn("{0} conn|{0} conns", c.conns || 0) }, c.name || c.ip),
        el("span", { class: "talker-bytes" }, fmtBytes(total))),
      el("div", { class: "talker-bar" }, el("span", { class: "talker-bar-fill", style: "width:" + Math.max(2, Math.round(total / max * 100)) + "%" }))));
  });
  foldList(list, rows, 5); // the shared top-5 + "Show all N"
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
      el("span", { class: "rl-chip-name" }, rl.name || rl.id),
      el("span", { class: "rl-chip-via" }, "→ " + (rl.outbound === "block" ? t("block") : exitLabel(rl.outbound))),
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
async function paintDashRouting() {
  const chips = document.querySelectorAll("[data-dashrl]");
  if (!chips.length) return;
  let st; try { st = await api.get("/api/routing/status"); } catch (_) { return; }
  const byId = {}; (st || []).forEach(s => { byId[s.id] = s; });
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
      d.title = dashExitReason(rl.outbound);
      note.textContent = t("exit not working");
      return;
    }
    if (!s) return; // leave the muted "…" until first probe lands
    if (s.ok) { ok++; ico.textContent = "✓"; ico.style.color = "var(--ok)"; d.title = s.status ? t("reachable (HTTP {0})", s.status) : t("OK"); note.textContent = ""; }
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

function connRow(e) {
  const tog = switchEl(e.enabled, (s) => toggleEndpoint(e, s), (e.name || e.id) + switchWord(e.enabled));
  const name = el("div", { class: "name" }, e.name || e.id, pillFor(e));
  // Live ↓/↑ throughput shown INLINE on each tunnel row (external endpoints bind a kernel iface),
  // painted by paintIfaceList from the same /api/system byte counters. This replaces the old
  // standalone "Interfaces" card — the speed now lives on the Failover / connection it belongs to.
  if (e.engine === "external" && e.params && e.params.interface) {
    name.appendChild(el("span", { class: "conn-rate", "data-iface": e.params.interface, title: t("Live throughput on this interface") }));
  }
  return el("div", { class: "conn" }, tog,
    el("div", { class: "body" },
      name,
      subMeta(e),
      statsLine(e),
      causeLine(e)));
}

// Optimistic in-place toggle: flip the switch (smooth CSS) + local state IMMEDIATELY, persist in the
// background, and revert only if the POST fails. No route() — a full re-render killed the animation,
// jumped the row (disabled sinks to the bottom) and lost scroll position. The dashboard "N enabled"
// count / row re-sort refresh naturally on the next navigation.
function flipSwitch(sw, on) {
  if (!sw) return;
  sw.classList.toggle("on", on);
  sw.setAttribute("aria-checked", on ? "true" : "false");
  // The NAME carries the state too, for the switches whose visible state is a colour (see
  // switchWord). This flips in place without re-rendering the row, so without the line below the
  // name kept the value it was born with: measured on the demo, clicking a switched-off exit moved
  // aria-checked false→true while the label still read "Reality Probe disabled". Fixing only the
  // render path left the same contradiction, pointing the other way.
  const label = sw.getAttribute("aria-label");
  if (label) {
    // Swap whichever state word the name carries, in the panel's language or in English (a name
    // built before the dictionary loaded), keeping the "— status" tail the routing row appends.
    for (const w of [t(" enabled"), t(" disabled"), " enabled", " disabled"]) {
      const at = label.lastIndexOf(w);
      if (at < 0) continue;
      const tail = label.slice(at + w.length);
      if (tail && !/^\s*[—–-]/.test(tail)) continue;
      const swapped = label.slice(0, at) + switchWord(on) + tail;
      if (swapped !== label) sw.setAttribute("aria-label", swapped);
      break;
    }
  }
}
// The exits list is rendered by the connections chunk, which is only loaded once that page has been
// opened — call into it the way paintConnections is called for the dashboard table: a no-op when the
// chunk is absent or the page is not on screen.
function repaintExits() { if (typeof paintExitsList === "function") paintExitsList(); }

// Every page renders once. What is LIVE on it — a plane's state, a probe's answer, a counter — has to
// be repainted after that, and until now only the dashboard did: the routing page read the kernel
// plane's state at render time and then kept saying "not applied" through the Apply that installed
// it, and a failover card kept the latencies it was born with.
//
// So a page registers what to repaint when it renders, and the health tick calls it. The generation
// stamp is what makes it safe: route() bumps routeGen for every navigation, so a registration from
// the page the operator just left can never paint into a detached DOM.
let pageRepaint = null;
let pageRepaintGen = -1;
function onPageRepaint(fn) {
  pageRepaint = fn;
  pageRepaintGen = routeGen;
}
function repaintPage() {
  if (typeof pageRepaint !== "function" || pageRepaintGen !== routeGen) return;
  // A repaint is best-effort decoration over a page that already rendered: one that throws (a feed
  // that answered 500, a node an edit removed) must not take the health tick down with it.
  try { pageRepaint(); } catch (e) {}
}
// tryDisableWithDependents runs the dialog behind a refused switch-off and, if the operator chooses,
// repeats the write with the choice attached (?replace_with= / ?detach=1 — see handleUpsertEndpoint).
// Returns true when the exit ended up off, false when the operator cancelled or the retry failed, so
// the caller knows whether to put the switch back.
//
// The dialog lives in the connections chunk, which the dashboard has not loaded — fetch it rather
// than degrade to the bare refusal on the one page where a switch is just as reachable.
// localDisableBlockers is the server's 409 answer to a switch-off (store.EndpointDisableBlockers and
// EndpointDisableReplacements), read from the profile in hand. The server refuses a switch-off only
// when it turns a valid profile invalid; on one already invalid for another reason the switch went
// through silently and Apply refused later (U-A6). Asking first, from here, covers both.
function localDisableBlockers(id) {
  const p = state.profile || {}, out = [];
  (p.rules || []).forEach(r => { if (r.outbound === id) out.push({ kind: "rule", id: r.id, name: r.id }); });
  (p.routing_lists || []).forEach(rl => {
    if (rl.outbound === id && !(rl.candidates || []).some(c => c !== id)) out.push({ kind: "routing_list", id: rl.id, name: rl.name });
    if (rl.download_via === id) out.push({ kind: "download_via", id: rl.id, name: rl.name });
  });
  ((p.dns && p.dns.servers) || []).forEach(ds => {
    if (ds.detour === id) out.push({ kind: "dns_detour", id: ds.tag, name: ds.tag });
    if (ds.enabled !== false && String(ds.endpoint || "").trim() === id) out.push({ kind: "dns_server", id: ds.tag, name: ds.tag });
  });
  const groups = p.groups || [];
  groups.forEach(g => { if ((g.members || []).includes(id)) out.push({ kind: "group_member", id: g.id, name: g.name }); });
  const reaches = (from, seen = new Set()) => {
    if (seen.has(from)) return false; seen.add(from);
    const g = groups.find(x => x.id === from);
    return !!g && (g.members || []).some(m => m === id || reaches(m, seen));
  };
  const inGroup = out.some(d => d.kind === "group_member");
  const replacements = (inGroup ? [] : ["direct", "block"])
    .concat((p.endpoints || []).filter(o => o.id !== id).map(o => o.id))
    .concat(groups.filter(g => !((g.members || []).length === 1 && g.members[0] === id) && !(inGroup && reaches(g.id))).map(g => g.id));
  return { dependents: out, replacements };
}

async function tryDisableWithDependents(e, data) {
  try { await loadChunk("page-connections"); } catch (err) { toast(err.message, "err"); return false; }
  if (typeof askDisableDependents !== "function") return false;
  const choice = await askDisableDependents(e.name || e.id, data.dependents || [], data.replacements || [], e.id);
  if (!choice) return false;
  // What the switch-off is about to change, taken BEFORE it: the exact objects, so Undo can put them
  // back as they were, and the group memberships, so switching it back on can offer them again.
  const before = exitRefsSnapshot(e.id);
  const q = choice.detach ? "?detach=1" : "?replace_with=" + encodeURIComponent(choice.replace);
  try {
    await api.post("/api/endpoints/" + encodeURIComponent(e.id) + q, { enabled: false }, 0, "PATCH");
  } catch (err) { toast(err.message, "err"); return false; }
  rememberMemberships(e.id, before.groups);
  // The server moved or parked OTHER objects in the same revision — lists, rules, resolvers, group
  // membership — so the profile in hand is stale and the list must be rebuilt, in place where the
  // connections page is what's on screen and via route() from anywhere else.
  await loadProfile();
  if (!await refreshConnectionsInPlace()) route();
  const left = before.groups.map(g => g.name || g.id);
  toast(left.length ? t("{0} switched off and left {1}", e.name || e.id, left.join(", ")) : t("{0} switched off", e.name || e.id), "ok",
    { label: t("Undo"), onclick: () => undoDisable(e.id, before) });
  return true;
}

// exitRefsSnapshot copies every object that names exit id — the groups holding it, the routing lists
// and rules pointing at it — as the profile has them now.
function exitRefsSnapshot(id) {
  const p = state.profile || {};
  const copy = o => JSON.parse(JSON.stringify(o));
  // The DNS plane is rewritten too (store.repointDependents / parkDependents): a resolver's detour,
  // a VPN resolver's endpoint (or the resolver parked, with the DNS rules that use it switched off).
  // Undo that skipped these said "back as it was" with the default resolver on another exit (U-A7).
  const dns = p.dns || {};
  const servers = (dns.servers || []).filter(sv => sv.detour === id || String(sv.endpoint || "").trim() === id).map(copy);
  const tags = new Set(servers.map(sv => sv.tag));
  return {
    groups: (p.groups || []).filter(g => (g.members || []).includes(id)).map(g => Object.assign(copy(g), { _pos: g.members.indexOf(id) })),
    lists: (p.routing_lists || []).filter(rl => rl.outbound === id || rl.download_via === id || (rl.candidates || []).includes(id)).map(copy),
    rules: (p.rules || []).filter(r => r.outbound === id).map(copy),
    // Other connections that reach the internet through this one (a delete prunes it from their path).
    carriers: (p.endpoints || []).filter(o => o.id !== id && o.carrier && (o.carrier.paths || []).includes(id)).map(copy),
    dnsServers: servers,
    dnsRules: (dns.rules || []).filter(r => tags.has(r.server)).map(copy),
  };
}
const snapshotPlain = o => { const c = Object.assign({}, o); delete c._pos; delete c._rev; return c; };

// restoreExitRefs writes back every object exitRefsSnapshot copied: groups, lists, rules, the
// connections that were carried over it, and the DNS resolvers and DNS rules it changed. It throws on
// the first write that fails, so a caller says "back as it was" only when all of it is back.
async function restoreExitRefs(before) {
  for (const g of before.groups) await api.post("/api/groups", snapshotPlain(g));
  for (const rl of before.lists) await api.post("/api/routing", rl);
  for (const r of before.rules) await api.post("/api/rules", r);
  for (const o of before.carriers || []) await api.post("/api/endpoints", snapshotPlain(o));
  const servers = before.dnsServers || [], rules = before.dnsRules || [];
  if (!servers.length && !rules.length) return;
  const cur = await api.get("/api/dns");
  if (!cur || !cur.dns) throw new Error(t("the DNS settings could not be read"));
  const dns = JSON.parse(JSON.stringify(cur.dns));
  const put = (arr, o, key) => { const i = arr.findIndex(x => x[key] === o[key]); if (i >= 0) arr[i] = o; else arr.push(o); };
  dns.servers = dns.servers || []; dns.rules = dns.rules || [];
  servers.forEach(sv => put(dns.servers, sv, "tag"));
  rules.forEach(r => put(dns.rules, r, "id"));
  await api.put("/api/dns", dns, cur.rev == null ? undefined : { "If-Match": String(cur.rev) });
}

// undoDisable puts a switch-off back: the exit on again, then every group, list, rule and DNS
// resolver it changed as it was. In that order — a group may not hold a switched-off member.
async function undoDisable(id, before) {
  const name = nameOf(id) || id;
  try {
    await api.post("/api/endpoints/" + encodeURIComponent(id), { enabled: true }, 0, "PATCH");
    await restoreExitRefs(before);
    forgetMemberships(id);
  } catch (err) {
    toast(t("Could not undo everything for {0}: {1}", name, err.message), "err");
    await loadProfile(); route();
    return;
  }
  afterFix("connection");
  await loadProfile();
  if (!await refreshConnectionsInPlace()) route();
  toast(t("{0} is back as it was", name), "ok");
}

// Group memberships an exit lost when it was switched off, by exit id: [{ id, name, _pos }]. Kept for
// this browser (sessionStorage) so switching it back on — now or after a reload — can offer them.
const MEMBERSHIPS_KEY = "wr-left-groups";
function readMemberships() {
  try { return JSON.parse(sessionStorage.getItem(MEMBERSHIPS_KEY) || "{}") || {}; } catch (_) { return {}; }
}
function writeMemberships(m) {
  try { sessionStorage.setItem(MEMBERSHIPS_KEY, JSON.stringify(m)); } catch (_) { /* storage blocked: kept for this page only */ }
  leftGroups = m;
}
let leftGroups = readMemberships();
function rememberMemberships(id, groups) {
  if (!groups || !groups.length) return;
  const m = Object.assign({}, leftGroups);
  m[id] = groups.map(g => ({ id: g.id, name: g.name || g.id, pos: g._pos }));
  writeMemberships(m);
}
function forgetMemberships(id) {
  if (!leftGroups[id]) return;
  const m = Object.assign({}, leftGroups);
  delete m[id];
  writeMemberships(m);
}

// offerRestoreMemberships: an exit switched back on that left groups when it went off is offered its
// place back, in the position it had. Groups since deleted, or that already hold it again, are skipped.
function offerRestoreMemberships(e) {
  const saved = leftGroups[e.id];
  if (!saved) return false;
  const groups = saved.map(s => ({ s, g: findGroup(s.id) })).filter(x => x.g && !(x.g.members || []).includes(e.id));
  if (!groups.length) { forgetMemberships(e.id); return false; }
  toast(t("{0} is on again. It was in {1} before it was switched off.", e.name || e.id, groups.map(x => x.g.name || x.g.id).join(", ")), "ok",
    { label: t("Put it back"), onclick: async () => {
      try {
        for (const { s, g } of groups) {
          const members = (g.members || []).slice();
          members.splice(Math.min(Math.max(s.pos || 0, 0), members.length), 0, e.id);
          await api.post("/api/groups", Object.assign({}, g, { members }), ifMatch(g));
        }
        forgetMemberships(e.id);
      } catch (err) { toast(err.message, "err"); }
      await loadProfile();
      if (!await refreshConnectionsInPlace()) route();
      toast(t("{0} is back in {1}", e.name || e.id, groups.map(x => x.g.name || x.g.id).join(", ")), "ok");
    } });
  return true;
}

async function toggleEndpoint(e, sw) {
  if (applyInFlight) { toast(t("Apply in progress — finish it first"), "err"); return; } // don't mutate staged config mid-Apply (checked before flipSwitch, so no visual desync)
  if (sw && sw._busy) return; // ignore rapid re-clicks while a write is in flight — no racing double-write
  if (sw) sw._busy = true;
  const want = !e.enabled;
  flipSwitch(sw, want);
  e.enabled = want; // live ref inside state.profile; the change is STAGED until Apply
  updateDirty();    // light the Apply/Save buttons (the removed loadProfile() used to do this)
  refreshEnabledTile(); // keep the dashboard "N enabled" tile in sync (no full re-render)
  try {
    // Something points at it: ask before switching off, the same question the server's 409 asks
    // (localDisableBlockers, U-A6), by entering that path below.
    if (!want) {
      const local = typeof localDisableBlockers === "function" ? localDisableBlockers(e.id) : { dependents: [] };
      if (local.dependents.length) throw Object.assign(new Error(""), { data: Object.assign({ code: "ENDPOINT_IN_USE" }, local) });
    }
    // The switch alone, never the copy this page loaded: that put back what another tab had saved since (QA-152).
    keepRev(e, await api.post("/api/endpoints/" + encodeURIComponent(e.id), { enabled: want }, 0, "PATCH"));
    repaintExits(); // the switch and the row it belongs to are two nodes; without this the row keeps saying "off"
    // Switched back on: the groups it left when it went off are offered back (offerRestoreMemberships).
    if (want) { offerRestoreMemberships(e); afterFix("connection"); }
  } catch (err) {
    // Switching an exit off while a list, rule, resolver or group still points at it is refused —
    // and the refusal used to end there, in ids the operator never typed. It is the same question a
    // delete asks, so it now gets the same dialog: move those dependents to another exit, or switch
    // it off anyway and leave them parked. Only then is the switch put back.
    const data = (err && err.data) || {};
    if (!want && data.code === "ENDPOINT_IN_USE") {
      // The switch stays ON (and busy) while the question is open (C3-05): it flipped to off under
      // the dialog and flipped back on Cancel, so it showed an answer not yet given.
      flipSwitch(sw, true);
      e.enabled = true;
      if (sw) sw.setAttribute("aria-busy", "true");
      try { if (await tryDisableWithDependents(e, data)) return; }
      finally { if (sw) sw.removeAttribute("aria-busy"); }
      // Cancelled (or refused, which tryDisableWithDependents said itself): it is still on, as shown.
      updateDirty(); refreshEnabledTile(); repaintExits();
      return;
    }
    flipSwitch(sw, !want);
    e.enabled = !want;
    updateDirty();
    refreshEnabledTile();
    repaintExits();
    toast(err.message, "err");
  } finally { if (sw) sw._busy = false; }
}

// firstRunConnections is the empty-state / first-run experience for the Connections
// page. Instead of a bare "nothing here" line, it names the primary action and gives
// a 3-step orientation (add → route → apply) so a first-time, non-technical user knows
// exactly what to do next. All copy is localized via t().
function firstRunConnections() {
  const step = (n, title, detail) =>
    el("li", { class: "fr-step" },
      el("span", { class: "fr-num", "aria-hidden": "true" }, String(n)),
      el("div", { class: "fr-step-body" },
        el("div", { class: "fr-step-t" }, title),
        el("div", { class: "fr-step-d" }, detail)));
  return el("div", { class: "firstrun" },
    el("div", { class: "fr-ico", "aria-hidden": "true" }, "⇄"),
    el("div", { class: "fr-title" }, t("Add your first connection")),
    el("div", { class: "fr-hint" }, t("A connection is a VPN or proxy tunnel your router sends traffic through. Add one to get started.")),
    el("button", { class: "btn btn-primary fr-cta", onclick: openAddConnection }, "+ " + t("Add your first connection")),
    el("ol", { class: "fr-steps" },
      step(1, t("Paste a link or import a config"), t("Works with vless://, vmess://, trojan://, hysteria2://, tuic:// links and WireGuard / AmneziaWG configs.")),
      step(2, t("Choose what routes through it"), t("Send specific sites or devices through the tunnel — or route everything.")),
      step(3, t("Apply to activate"), t("Changes go live on the router only when you press Apply."))));
}

// ── Exit inspector ────────────────────────────────────────────────────────────────────────────
// The page used to be two stacked lists — configured connections, then native OS tunnels — with
// four buttons on every row. With seven exits that is twenty-eight buttons competing for the eye,
// none of which is the question the page is actually asked: which exit is in trouble, and what
// breaks if I switch it off. So: one list of every exit ordered by how much attention it needs,
// and one panel that answers those two questions for whichever exit is selected.
//
// Nothing was dropped in the move. Check config, Test, Edit, Delete and the enable toggle all live
// in the panel; Add as exit still adopts a native tunnel; adoption state, the OS-tunnel badge, the
// failure cause and the stats line all still render. What is new is "Depended on by", which the old
// layout had no room for even though it is what makes disabling an exit safe or dangerous.

// Which exit the panel is showing. Survives the health repaints and the route rebuilds so the panel
// does not jump back to the first row every five seconds.
let selectedExitId = null;


// 19 function(s) for the connections page now live in web/dist/page-connections.js,
// loaded on demand by loadChunk(). See PAGES.connections.chunk.


// dependentsOf answers "what stops working if this exit does". A group counts twice over: the group
// itself, and everything pointing at that group, because a routing list aimed at a failover group
// is aimed at this exit too whenever the group elects it.
function dependentsOf(id) {
  const out = [];
  const groups = (state.profile.groups || []).filter(g => (g.members || []).includes(id));
  const groupIds = groups.map(g => g.id);
  const viaIds = [id, ...groupIds];
  // "Can fall back" needs a member to fall back TO (C3-02): a group whose other members are all down
  // or off has nowhere to switch, however many members it lists. weakVia(target): what points at
  // target keeps working without this exit. A member still being checked counts as somewhere to go.
  const altOf = {};
  groups.forEach(g => { altOf[g.id] = (g.members || []).some(m => m !== id && !["down", "off"].includes(exitState(m).kind)); });
  const weakVia = target => target !== id && !!altOf[target];
  groups.forEach(g => out.push({
    icon: "⇄", label: g.name || g.id,
    note: t("exit group") + " · " + tn("{0} member|{0} members", (g.members || []).length),
    weak: altOf[g.id], group: g.id, stuck: (g.members || []).length > 1 && !altOf[g.id],
  }));
  // A list is FETCHED through an exit as well as routed through one. Both matter: a list that
  // downloads over a tunnel — the whole point of RuleSetDetour on a censored network — is a real
  // dependency, and missing it made the panel say switching that exit off changes nothing.
  //
  // But they are ONE line per list, not one per relationship. Emitting a row for each printed the
  // same list name twice whenever it both routed and fetched through this exit — which is the
  // ordinary setup, so every list in the panel appeared doubled and read as a rendering bug. The
  // fetch row also dropped the "via <group>" qualifier the routing row carried, so the two looked
  // like a bare duplicate rather than two facts. One row now names every role the list plays.
  (state.profile.routing_lists || []).forEach(rl => {
    const routes = viaIds.includes(rl.outbound);
    const fetches = !!rl.download_via && viaIds.includes(rl.download_via);
    if (!routes && !fetches) return;
    // "via X" is what separates "this exit IS the target" from "a group that may elect it".
    const qual = (target) => target === id ? "" : " · " + t("via {0}", nameOf(target) || target);
    // Both roles are spelled with the SAME two existing phrases in every combination — a new
    // "and downloads..." variant would have meant nine more translations for one merged line.
    let note;
    if (routes && fetches) {
      note = rl.outbound === rl.download_via
        ? t("routing list") + " · " + t("downloads its list through this") + qual(rl.outbound)
        : t("routing list") + qual(rl.outbound) + " · " + t("downloads its list through this") + qual(rl.download_via);
    } else if (routes) {
      note = t("routing list") + qual(rl.outbound);
    } else {
      note = t("downloads its list through this") + qual(rl.download_via);
    }
    if (!rl.enabled) note += " · " + t("disabled");
    out.push({
      icon: routes ? "≡" : "↓", label: rl.name || rl.id, note,
      // Weak only when EVERY role it plays is indirect: one direct role pins this exit.
      weak: (!routes || weakVia(rl.outbound)) && (!fetches || weakVia(rl.download_via)),
      direct: (routes && rl.outbound === id) || (fetches && rl.download_via === id),
    });
  });
  // DNS resolvers route through exits too, and a resolver is the least visible dependency of all:
  // nothing on the Connections page hints at it, so "nothing routes through this exit" was a
  // confident verdict built from a search that never looked at the DNS plane.
  const dns = state.profile.dns || {};
  (dns.servers || []).forEach(sv => {
    if (!sv.detour || !viaIds.includes(sv.detour)) return;
    const isFinal = (dns.final || ((dns.servers || [])[0] || {}).tag) === sv.tag;
    out.push({
      icon: "◎", label: sv.tag,
      note: t("DNS resolver") + (isFinal ? " · " + t("the default one") : "")
        + (sv.enabled === false ? " · " + t("disabled") : ""),
      weak: weakVia(sv.detour), direct: sv.detour === id,
    });
  });
  (state.profile.rules || []).forEach(r => {
    if (!viaIds.includes(r.outbound)) return;
    out.push({
      icon: r.default ? "★" : "→",
      label: r.default ? t("Default route") : ruleSummary(r),
      note: r.default ? t("everything not matched by a list") : t("rule"),
      weak: weakVia(r.outbound), direct: r.outbound === id,
    });
  });
  return out;
}







// refreshConnectionsInPlace rebuilds only the body of the connections page — the exits list and the
// detail panel — and swaps it for the one on screen.
//
// The alternative is route(), and route() is a navigation: it empties #view, paints the skeleton and
// re-fetches through the chunk loader, so adopting a tunnel or switching an exit off looked like the
// page reloading under the operator's hands. Here the old subtree stays up until the new one is
// built, so the only thing that changes is what actually changed. Returns false when the page is not
// on screen, which is the caller's cue that a plain route() is the honest refresh.
async function refreshConnectionsInPlace() {
  const cur = document.querySelector("#view .conn-body");
  if (!cur) return false;
  const next = await connectionsBody();
  cur.replaceWith(next);
  pillGen++;            // the panel's [data-*] nodes were just replaced — drop refreshPills' cache
  associateLabels(next);
  i18nApply(next);      // route() localizes what IT renders; a later swap must localize its own
  return true;
}

async function renderConnections(view) {
  const head = el("div", { class: "block-head" },
    el("div", {},
      el("div", { class: "desc" }, "VPN and proxy tunnels. Paste a vless:// / hysteria2:// link or import a WireGuard config to add one.")),
    el("div", { class: "side" },
      addButton(t("+ Add connection"), openAddConnection, t("Add one connection — paste a vless://, hysteria2://… link, fill a form, or import a config"))));
  view.appendChild(head);
  view.appendChild(await connectionsBody());
  // The last speed measurement of each tunnel rides beside its latency; it arrives after the list.
  head.setAttribute("data-tp-live", "1");
  head._tpLive = () => { if (typeof paintExitsList === "function") paintExitsList(); };
  loadThroughput().then(() => tpRepaint(!(state.throughput && state.throughput.busy)));
}

// connectionsBody is everything under that head: the first-run card, or the exits list beside the
// detail panel. It reads the profile and the native tunnels itself and returns a detached node, so
// the same builder serves the first render and every in-place refresh.
async function connectionsBody() {
  const view = el("div", { class: "conn-body" });

  // Native tunnels are fetched before anything renders so both kinds can share one ordering, and
  // before the profile, which discovery brings up to date (see discoverTunnels).
  const found = await discoverTunnels(), tunnels = found.tunnels;
  await loadProfile();

  if (!state.profile.endpoints.length && !tunnels.length) {
    const card = el("div", { class: "card" });
    card.appendChild(firstRunConnections());
    view.appendChild(card);
    return view;
  }

  const items = [
    ...state.profile.endpoints.map(e => ({ kind: "exit", id: e.id, ep: e, label: ufShort(e.name || e.id), full: e.name || e.id })),
    ...tunnels
      .map(tn => ({ kind: "native", id: "native:" + tn.iface, tn: tn, label: tn.name || tn.iface })),
  ];
  // Two connections that read the same get the technical name small beneath.
  const seen = {};
  items.forEach(it => { seen[it.label] = (seen[it.label] || 0) + 1; });
  items.forEach(it => {
    // Only where two rows would read the same: an interface name under every shortened row was noise
    // (the detail card names it).
    if (it.kind === "exit" && seen[it.label] > 1) it.sub = ufTechName(it.ep);
  });
  const order = new Map(items.map((it, i) => [it.id, i]));
  items.sort((a, b) => {
    const ra = exitRank(a), rb = exitRank(b);
    if (ra !== rb) return ra - rb;
    // Within the working band, slowest first — same reasoning as the bands themselves.
    const la = (healthMap[a.id] || {}).latency_ms || 0;
    const lb = (healthMap[b.id] || {}).latency_ms || 0;
    if (ra === 2 && la !== lb) return lb - la;
    return order.get(a.id) - order.get(b.id);
  });

  if (!items.some(it => it.id === selectedExitId)) selectedExitId = items[0].id;
  const current = items.find(it => it.id === selectedExitId);

  const list = el("div", { class: "insp-list" });
  const rows = new Map();
  let panel = exitPanelFor(current);
  // Search, state chips, row checkboxes and the batch bar (page-connections.js, connListControls).
  // The detail follows the filter (C3-03): a filter that hides the selected row selects the first row
  // it shows, and one that shows nothing empties the detail rather than keep a hidden connection's
  // switch and actions on screen.
  const ctl = connListControls(items, () => panel, vis => {
    if (vis.some(it => it.id === selectedExitId)) return;
    if (vis.length) { selectExit(vis[0]); return; }
    selectedExitId = null;
    for (const row of rows.values()) { row.classList.remove("sel"); row.removeAttribute("aria-current"); }
    const empty = exitPanelFor(null);
    panel.replaceWith(empty);
    panel = empty;
  });
  // Selecting an exit is a local inspector action, not a route reload. Rebuilding the whole view
  // here used to re-fetch both the profile and native VPN discovery, flash every row on slower
  // Keenetic hardware, and discard keyboard focus. Keep the list nodes alive and replace only the
  // detail pane whose contents actually changed.
  const selectExit = (item) => {
    if (!item || item.id === selectedExitId) return;
    const nextPanel = exitPanelFor(item);
    selectedExitId = item.id;
    for (const [id, row] of rows) {
      const selected = id === selectedExitId;
      row.classList.toggle("sel", selected);
      if (selected) row.setAttribute("aria-current", "true");
      else row.removeAttribute("aria-current");
    }
    panel.replaceWith(nextPanel);
    panel = nextPanel;
    ctl.panelChanged();
  };
  list.appendChild(el("div", { class: "insp-list-h" },
    el("label", { class: "insp-list-all" }, ctl.selectAll, el("span", {}, t("{0} exits", items.length))),
    ctl.shown));
  if (found.error) list.appendChild(discoverHint(found.error));
  items.forEach(it => {
    const row = exitRow(it, selectExit);
    rows.set(it.id, row);
    list.appendChild(ctl.wrapRow(it, row));
  });
  list.appendChild(ctl.none);

  view.appendChild(ctl.top);
  view.appendChild(el("div", { class: "inspector" }, list, panel));
  ctl.start();
  // Opened from a Dashboard chip: the exit is already selected; bring its row into view and flash it
  // and its detail (dashOpenItem).
  setTimeout(() => flashFocusTarget(id => {
    const row = rows.get(id);
    if (row && panel && panel.isConnected) { panel.classList.remove("flash-target"); void panel.offsetWidth; panel.classList.add("flash-target"); setTimeout(() => panel.classList.remove("flash-target"), 2600); }
    return row || null;
  }), 60);
  return view;
}



// failoverMembers renders a group's members in the order urltest would prefer them:
// alive first (lowest measured latency first), then unknown/not-yet-probed, then down
// last (dimmed). The single member urltest would actually pick — alive + lowest latency —
// gets a "BEST" pill so the user sees which exit currently carries traffic. Read-only:
// it reuses the live per-endpoint healthMap the dashboard already polls (no extra fetch);
// when health is absent it falls back to the configured member order.
// failoverState holds the daemon's REAL failover view, polled from GET /api/failover/state:
// elected[groupID] = the member sing-box is actually routing through right now (Clash `now`),
// and local_fault = every exit is unreachable at once (likely the local uplink). This is the
// authoritative truth the "● LIVE" pill and the local-fault banner render — distinct from the
// client-side lowest-latency "✓ BEST" guess.
// `known` records whether the daemon's failover truth was actually READ. Without it an unreadable
// /api/failover/state was indistinguishable from a group with no healthy member: elected came back
// empty either way, and the card asserted "No live exit — no healthy member". That is a strong,
// wrong claim built from missing data, made precisely when the user is looking because something
// is broken.
let failoverState = { elected: {}, local_fault: false, known: false, self_switching: [], kernel_members: {} };

// loadFailoverState pulls the daemon's real view. Best-effort: on any error it resets to "not known"
// rather than leaving a stale answer, because a stale elected member is worse than none.
//
// It is a function because TWO pages need it. It used to be inline in renderFailover, so the
// Dashboard — whose hero answers "which exit am I on right now?" — ran with the module default and
// named the client-side lowest-latency guess instead. For a `selector` group, which is what the
// generator emits, traffic goes through the SELECTED member, not the fastest one: the guess and the
// truth are different members whenever the selection is not the quickest.
async function loadFailoverState() {
  try {
    const fs = await api.get("/api/failover/state");
    failoverState = { elected: (fs && fs.elected) || {}, local_fault: !!(fs && fs.local_fault), known: true,
      self_switching: (fs && fs.self_switching_groups) || [], kernel_members: (fs && fs.kernel_members) || {} };
  } catch (e) { failoverState = { elected: {}, local_fault: false, known: false, self_switching: [], kernel_members: {} }; }
}

function failoverMemberRank(id) {
  const h = healthMap[id];
  if (h && h.state === "alive") return 0; // live exits sort to the top
  if (h && h.state === "down") return 2;  // dead exits sink to the bottom
  return 1;                               // unknown / not yet probed sits between
}
function failoverMembers(g) {
  const ids = (g.members || []).slice();
  const best = bestAliveMember(ids.map(findEndpoint).filter(Boolean));
  const bestId = best ? best.ep.id : null;
  const electedId = (failoverState.elected || {})[g.id] || null;
  // Stable sort: rank first, then latency (alive members ascending), preserving the
  // configured order for ties (e.g. two unknown members) via the original index.
  const order = new Map(ids.map((id, i) => [id, i]));
  ids.sort((a, b) => {
    const ra = failoverMemberRank(a), rb = failoverMemberRank(b);
    if (ra !== rb) return ra - rb;
    const la = (healthMap[a] || {}).latency_ms || 9999;
    const lb = (healthMap[b] || {}).latency_ms || 9999;
    if (la !== lb) return la - lb;
    return order.get(a) - order.get(b);
  });
  const wrap = el("div", { class: "fo-members", style: "display:flex;flex-wrap:wrap;gap:8px;margin-top:8px" });
  ids.forEach(id => {
    const h = healthMap[id] || {};
    const alive = h.state === "alive", down = h.state === "down";
    const chip = el("div", {
      class: "fo-member",
      style: "display:inline-flex;align-items:center;gap:8px;min-width:0;word-break:break-word"
        + (down ? ";opacity:.5" : "")
    });
    const dotCls = alive ? "ok" : down ? "err" : "muted";
    chip.appendChild(el("span", { class: "pill " + dotCls, role: "img", "aria-label": alive ? t("alive") : down ? t("down") : t("not yet checked"), title: alive ? "alive" : down ? "down" : "not yet checked" },
      el("span", { class: "dot" }),
      nameOf(id),
      alive && h.latency_ms ? el("small", { style: "margin-left:6px;color:inherit;opacity:.75" }, t("{0} ms", h.latency_ms)) : null,
      tpNote(id) ? el("small", { style: "margin-left:6px;color:inherit;opacity:.75" }, tpSpan(id)) : null));
    // "● LIVE" = the member sing-box is ACTUALLY routing through now (authoritative, from the
    // daemon). "✓ BEST" = the client-side lowest-latency guess — shown only when there is no live
    // truth, or when it DIFFERS from LIVE (so the user sees "you'd expect X by latency, but sing-box
    // is on Y" instead of a misleading single guess).
    if (electedId && id === electedId) {
      chip.appendChild(el("span", { class: "pill st ok", title: t("sing-box is routing through this member right now"), style: "font-weight:600" }, "● LIVE"));
    } else if (id === bestId && (!electedId || bestId !== electedId)) {
      chip.appendChild(el("span", { class: "pill", title: electedId ? t("Lowest latency — but not the member currently routed") : t("urltest would route through this member (alive, lowest latency)"), style: "font-weight:600" }, "✓ BEST"));
    }
    wrap.appendChild(chip);
  });
  return wrap;
}

async function renderFailover(view) {
  await loadProfile();
  // Pull the daemon's REAL failover truth (elected member per group + local-fault flag). Best-effort:
  // on any error fall back to an empty state so the page still renders with the latency guess.
  await loadFailoverState();
  await loadThroughput(); // the last measured speed of each member, beside its latency

  const head = el("div", { class: "block-head", "data-tp-live": "1" },
    el("div", {},
      el("div", { class: "desc" }, t("Which connection your lists' traffic leaves through, and where it switches if that one goes down."))),
    el("div", { class: "side" },
      addButton(t("+ Add group"), openNewGroup, t("Create an exit group — pick connections and the traffic switches to a working one by itself"))));
  // A measurement that just ended changed the members' speeds: draw the page again.
  head._tpLive = done => { if (done && document.body.contains(head)) route(); };
  view.appendChild(head);

  if (failoverState.local_fault) {
    view.appendChild(el("div", { class: "card", style: "border:1px solid var(--err,#d9534f)" },
      el("div", { style: "display:flex;gap:10px;align-items:center;flex-wrap:wrap" },
        el("span", { class: "pill st err" }, el("span", { class: "dot" }), t("Local network problem")),
        el("div", { class: "desc", style: "min-width:0" }, t("Every exit is unreachable at once — this looks like your internet/uplink, not the VPNs. Failover is paused until connectivity returns.")))));
  }

  if (!state.profile.groups.length) {
    // One sentence and the one action that fills the page.
    view.appendChild(el("div", { class: "card" }, emptyBlock(
      t("No exit groups yet. A group picks which connection your lists use and switches when it goes down."),
      { label: t("+ Add group"), onclick: openNewGroup })));
    foFastestCard(view);
    return;
  }
  const defRule = state.profile.rules.find(r => r.default);
  // Each group reads as its failure chain — what carries traffic now, where it falls next, and what
  // is left after that — because that sequence is the only thing a failover group is for. The old
  // card answered "which exit is live" and left the rest of the order to a numbered roster below it.
  const strip = el("div", { class: "fo-strip" });
  // The dominant term on this page is the NUMBER OF GROUPS, not the hops inside them: nine groups
  // put the strip at 1700px of a 2925px page while each chain was a perfectly ordinary four hops.
  // Real profiles have two or three groups and nothing folds; a profile large enough to run the page
  // to three and a half screens shows the first few and says how many more there are.
  // 3, so the strip is at most ONE row of cards at the 3-column desktop width. Four allowed a second
  // row, which is ~450px of swing on a page that also swings with health state.
  const GROUPS_VISIBLE = 3;
  const groups = state.profile.groups || [];
  const groupMore = groups.length > GROUPS_VISIBLE
    ? el("details", { class: "fo-g-more" },
        el("summary", { class: "hint" }, t("Show all {0}", groups.length)))
    : null;
  const cards = [];
  groups.forEach((g, gi) => {
    const card = foChainCard(g, defRule);
    cards.push({ g, card });
    if (groupMore && gi >= GROUPS_VISIBLE) groupMore.appendChild(card); else strip.appendChild(card);
  });
  // A chain is drawn from the health snapshot it was built with, so without this the page froze at the
  // latencies it opened on and a member that died stayed green until the operator navigated away.
  // Each card is rebuilt in place — cheap (a handful of rows) and it keeps the strip's own layout.
  // Repainted IN PLACE: a card is rebuilt only when what it says changed (member order, roles, the
  // Now line, a note), and never while a dialog, its menu or its help is open or focus is inside it.
  // Delays and dots are patched on the existing nodes, so buttons stay under the cursor.
  cards.forEach(entry => { entry.key = foCardKey(entry.card); });
  onPageRepaint(async () => {
    await loadFailoverState(); // the daemon's own election, not this page's guess
    if (document.querySelector(".modal-backdrop")) return;
    cards.forEach(entry => {
      const card = entry.card;
      if (card.querySelector(".fo-more-list:not([hidden]), .fo-g-help:not([hidden])") || card.contains(document.activeElement)) return;
      const fresh = foChainCard(entry.g, defRule);
      const key = foCardKey(fresh);
      if (key === entry.key) { foPatchCard(card, fresh); return; }
      fresh.style.display = card.style.display; // keep the filter's verdict
      const was = card.querySelector(".fo-hop-more"), now = fresh.querySelector(".fo-hop-more");
      if (was && now) now.open = was.open; // a reorder does not close the list being read
      card.replaceWith(fresh);
      entry.card = fresh;
      entry.key = key;
    });
  });

  // A filter, once there are enough groups that the fold above stops being the answer.
  //
  // The fold shows three and hides the rest, which keeps the page short for someone SCROLLING. It does
  // nothing for someone LOOKING for one group among ten: they open "Show all", and the page is then
  // 2.1 screens of chains with no way to narrow it — measured on a live router, and the
  // density gate reads it exactly that way, with the fold open, because that is the state a person
  // puts the page in. Routing and Settings already answer this; Failover did not.
  //
  // Filtering opens the fold. A match the user cannot see because it is inside a collapsed section is
  // not a match, and a count that includes it is a claim about something off screen.
  // The same threshold the FOLD uses, not a second number beside it. They disagreed by one, and the
  // page that fell in the gap is the ordinary one: at exactly four groups the fold appears ("Show all
  // 4 groups") with nothing to narrow it, and opening it puts the page at 2.24 screens. Measured on
  // the seeded demo, 1616px against a 720px viewport, and the density gate reported it as a route
  // "taller than 2 screens with no in-page filter" — intermittently, because the page also swings
  // with health text, so the same tree passed and failed on consecutive runs.
  if (groups.length > GROUPS_VISIBLE) {
    const find = el("input", { type: "text", class: "fo-find",
      placeholder: t("Filter {0} groups — name or member", groups.length) });
    find.setAttribute("aria-label", t("Filter exit groups"));
    const count = el("div", { class: "hint fo-find-n" });
    const apply = () => {
      const q = find.value.trim().toLowerCase();
      let shown = 0;
      for (const { g, card } of cards) {
        const hay = ((g.name || "") + " " + (g.id || "") + " "
          + (g.members || []).map(m => nameOf(m) || m).join(" ")).toLowerCase();
        const on = !q || hay.includes(q);
        card.style.display = on ? "" : "none";
        if (on) shown++;
      }
      if (groupMore) groupMore.open = !!q;
      count.textContent = q ? t("{0} of {1} groups", shown, groups.length) : t("{0} groups", groups.length);
    };
    find.addEventListener("input", apply);
    view.appendChild(el("div", { class: "fo-findbar" }, find, count));
    apply();
  }

  view.appendChild(strip);
  if (groupMore) view.appendChild(groupMore);
  // Opened from a Dashboard chip: scroll to that group's card and highlight it (dashOpenItem).
  setTimeout(() => flashFocusTarget(id => {
    const hit = cards.find(c => c.g.id === id);
    if (hit && groupMore && groupMore.contains(hit.card)) groupMore.open = true;
    return hit ? hit.card : null;
  }), 60);

  const warn = foIdenticalNote(state.profile.groups);
  if (warn) view.appendChild(warn);

  // Exit capacity answers "which groups can fall back to this exit", a question only two or more groups
  // raise. With one group it repeated the exits already on its card (G4-02, G3-03), so it shows from two.
  if (groups.length >= 2) {
    view.appendChild(el("div", { class: "block-head fo-pool-head" },
      el("div", {},
        el("div", { class: "ttl" }, t("Exit capacity")),
        el("div", { class: "desc" }, t("Every exit once, in readiness bands. Chips show which groups can fall back to it.")))));
    view.appendChild(foBands(state.profile.groups));
  }

  foFastestCard(view);

  // The log is appended asynchronously so a slow or missing endpoint cannot delay the page.
  const logBox = el("div", { class: "card fo-log-box" },
    el("div", { class: "fo-log-t" }, t("Switch log")),
    el("div", { class: "hint" }, t("Reading…")));
  view.appendChild(logBox);
  foRenderLog(logBox);
}

// foFastestCard lists the routing lists that pick their own fastest tunnel (they switch by themselves
// too), each with a way to its measurements. Filled asynchronously; absent when there are none.
function foFastestCard(view) {
  const fastBox = el("div");
  view.appendChild(fastBox);
  loadFastestInfo().then(info => {
    const lists = ((info && info.lists) || []).filter(s => s.active);
    if (!lists.length) return;
    const card = el("div", { class: "card" }, el("div", { class: "fo-log-t" }, t("Lists in fastest mode")),
      el("div", { class: "hint" }, t("Each picks the fastest working tunnel for its own destinations.")));
    lists.forEach(s => card.appendChild(el("div", { class: "row-between", style: "gap:8px;align-items:center;margin-top:6px" },
      el("span", {}, (s.name || s.id) + " → " + (s.applied ? (s.mode === "all_down" ? t("all down") : (s.current_name || "—") + (s.rtt_ms ? " " + t("{0} ms", s.rtt_ms) : "")) : t("after Apply"))),
      el("button", { class: "btn btn-sm", type: "button", onclick: () => openFastestFromElsewhere(s.id) }, t("Measurements")))));
    fastBox.appendChild(card);
  });
}

// foRenderLog fills the switch log in place. An unreadable endpoint and an empty log are different
// answers and are shown differently: the log lives in RAM, so "nothing since the daemon started" is
// the strongest claim an empty list supports, and the panel says so rather than implying that
// nothing has ever gone wrong.
async function foRenderLog(box) {
  let data = null;
  try { data = await api.get("/api/failover/events?limit=40"); } catch (_) { data = null; }
  box.innerHTML = "";
  box.appendChild(el("div", { class: "fo-log-t" }, t("Switch log")));
  if (!data || !data.known) {
    box.appendChild(el("div", { class: "hint" },
      t("WayHop could not read the failover log, so nothing here is claimed either way.")));
    return;
  }
  const events = data.events || [];
  if (!events.length) {
    box.appendChild(emptyBlock(data.since_ms
      ? t("No outage or switch since the daemon started ({0}).", fmtWhen(data.since_ms))
      : t("No outage or switch recorded yet.")));
    return;
  }
  const list = el("div", { class: "fo-log" });
  // The log is fetched with ?limit=40 and used to render all forty. On a daemon that has been
  // running a while that alone pushes this route past the two-screen budget — the density gate
  // caught it only after the demo had accumulated enough events, which is why it looked like a
  // flake: the subject grows with uptime, so a short run and a long run measure different pages.
  // Same treatment as the diagnostics feed and the group strip: show the recent ones, fold the rest.
  const LOG_VISIBLE = 6;
  const logMore = events.length > LOG_VISIBLE
    ? el("details", { class: "fo-log-more" },
        el("summary", { class: "hint" },
          t("Show all {0}", events.length)))
    : null;
  events.forEach((ev, li) => {
    const ico = ev.kind === "down" ? "▼" : ev.kind === "up" ? "▲" : ev.kind === "list_update" || ev.kind === "sub_update" ? "↻" : "⇄";
    const cls = ev.kind === "down" ? "down" : ev.kind === "up" ? "up" : "switch";
    let text = listUpdateEventText(ev);
    if (text) { /* a routing list's source update */ }
    // A subscription refresh added new servers to this group by itself (to = "+2").
    else if (ev.kind === "sub_update") text = t("{0}: subscription added {1} new servers", ev.name || String(ev.id || "").replace(/^subupd:/, ""), String(ev.to || "").replace(/^\+/, ""));
    else if (ev.kind === "switch") text = t("{0} switched to {1}", ev.name || ev.id, targetLabel(ev.to));
    else if (ev.kind === "up") text = t("{0} came back", ev.name || ev.id);
    else text = downEventText(ev, ev.name || ev.id);
    (logMore && li >= LOG_VISIBLE ? logMore : list).appendChild(el("div", { class: "fo-log-row " + cls },
      el("span", { class: "fo-log-i", "aria-hidden": "true" }, ico),
      el("span", { class: "fo-log-x" }, text),
      ev.latency_ms ? el("span", { class: "fo-log-l" }, t("{0} ms", ev.latency_ms)) : null,
      el("span", { class: "fo-log-w" }, fmtWhen(ev.at))));
  });
  box.appendChild(list);
  if (logMore) box.appendChild(logMore);
  if (data.since_ms) {
    box.appendChild(el("div", { class: "hint fo-log-since" },
      t("Covers everything since the daemon started ({0}). The log is not kept across restarts.",
        fmtWhen(data.since_ms))));
  }
}

// listUpdateEventText words a "list_update" event of the failover log (feed auto-apply, wave 9):
// applied, held for review or put back. null for every other kind.
function listUpdateEventText(ev, name) {
  if (!ev || ev.kind !== "list_update") return null;
  name = name || ev.name || ev.id;
  if (ev.from === "applied") return t("{0}: source update {1} applied automatically", name, ev.to || "");
  if (ev.from === "reverted") return t("{0}: source update {1} put back: {2}", name, ev.to || "", ev.detail || "");
  return t("{0}: source update {1} waits for review: {2}", name, ev.to || "", ev.detail || "");
}

// downEventText words an exit's "down" line. One that was never up in this daemon's life (from
// "unknown": down at start, a core that is not installed) did not go down, it never ran (C5-04).
function downEventText(ev, name) {
  return ev.from === "unknown" ? t("{0} was not working when WayHop started", name) : t("{0} went down", name);
}

// fmtStamp is a date and time in the panel's language (C5-06): the browser's locale put "Dec 7, 07:49
// PM" into a Russian page. Today's moments are the time alone.
function fmtStamp(ms) {
  if (!ms) return "";
  const d = new Date(ms);
  if (d.toDateString() === new Date().toDateString()) return d.toLocaleTimeString(lang(), { hour: "2-digit", minute: "2-digit" });
  return d.toLocaleString(lang(), { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
}

// fmtWhen renders an absolute unix-ms timestamp as an age, which is what a log of recent events is
// read for. Beyond a day it falls back to a date, because "37h ago" stops being meaningful.
function fmtWhen(ms) {
  if (!ms) return "";
  const s = Math.max(0, Math.floor((Date.now() - ms) / 1000));
  if (s < 48 * 3600) return fmtAgo(ms);
  return new Date(ms).toLocaleString(lang());
}

// prevDefaultRoute is where the default route pointed before the last change made from this tab
// ({ outbound } with "" for "there was none"), so the group's menu can offer the way back. Memory
// only: a reload forgets it, and "Remove default route" stays as the way back that always exists.
let prevDefaultRoute = null;

// defaultRouteRisk words the one question before EVERYTHING unmatched goes through a group. It is
// always asked now (two clicks with no warning was the review's first finding: the group read "Not
// working" and the dashboard then said PROTECTED). How loud it is depends on what is known: a group
// that cannot run at all (a member needs the missing proxy core) and one whose every measured member
// is down are named as such; otherwise the plain cost and the way back.
function defaultRouteRisk(g) {
  const run = typeof foRunNote === "function" ? foRunNote(g) : null;
  if (run && run.cls === "err") {
    return { bad: true, text: run.text + " " + t("Making {0} the default route sends ALL unmatched traffic through it, so that traffic stops until this is fixed.", g.name) };
  }
  const members = (g.members || []).map(id => healthMap[id]).filter(Boolean);
  if (members.length && !members.some(h => h.state === "alive")) {
    return { bad: true, text: t(
      "Every member of {0} is down right now. Making it the default route sends ALL unmatched traffic through it, so that traffic stops until a member recovers. Continue?", g.name) };
  }
  return { bad: false, text: t("ALL unmatched traffic (everything no list sends elsewhere) will go through {0}. If its members fail, that traffic stops until one recovers. You can undo this from the group's More menu.", g.name) };
}

async function setDefault(g) {
  const risk = defaultRouteRisk(g);
  const ok = await modalConfirm(risk.text, { danger: risk.bad, title: t("Make «{0}» the default route?", g.name),
    okLabel: risk.bad ? t("Make «{0}» the default route anyway", g.name) : t("Make «{0}» the default route", g.name) });
  if (!ok) return;
  // The existing default rule is edited in place (its id and fields kept), so the profile never holds
  // two catch-alls; with none, the usual "default" one is created.
  const cur = ((state.profile && state.profile.rules) || []).find(r => r.default && !r.disabled);
  try {
    await api.post("/api/rules", cur ? { ...cur, outbound: g.id } : { id: "default", default: true, outbound: g.id });
    prevDefaultRoute = { outbound: cur ? cur.outbound : "" };
    await loadProfile(); route(); toast(t("Default route → {0}", g.name), "ok");
  }
  catch (err) { toast(err.message, "err"); }
}

// nextStepDialog: after something is created, what it is for and the one or two things to do next.
// A toast said "Created" and left the new group or connection doing nothing, with no hint of why.
// actions: [{ label, href } | { label, onclick }]; each closes the dialog first.
function nextStepDialog(title, text, actions) {
  const back = modal({ title, body: el("p", { style: "margin:0" }, text),
    footer: el("div", { style: "display:flex;gap:10px;justify-content:flex-end;flex-wrap:wrap" },
      el("button", { class: "btn btn-ghost", type: "button", onclick: () => back.remove() }, t("Later")),
      ...(actions || []).map((a, i) => el("button", { class: "btn" + (i === 0 ? " btn-primary" : ""), type: "button",
        onclick: () => { back.remove(); if (a.href) location.hash = a.href; else if (a.onclick) a.onclick(); } }, a.label))) });
  return back;
}

// unsetDefault is the way back: to where the route pointed before (when this tab remembers it), or
// off altogether, which sends unmatched traffic straight out through the provider.
async function unsetDefault(g, back) {
  const cur = ((state.profile && state.profile.rules) || []).find(r => r.default && !r.disabled && r.outbound === g.id);
  if (!cur) return;
  const to = back && back.outbound ? back.outbound : "";
  const toName = to ? (nameOf(to) || to) : "";
  const ok = await modalConfirm(to
    ? t("Unmatched traffic goes through {0} again, as it did before.", toName)
    : t("Unmatched traffic will go straight out through your provider, without a tunnel. Lists keep their own exits."),
  { danger: !to, title: to ? t("Return the default route to «{0}»?", toName) : t("Remove the default route from «{0}»?", g.name),
    okLabel: to ? t("Return to «{0}»", toName) : t("Remove the default route") });
  if (!ok) return;
  try {
    if (to) await api.post("/api/rules", { ...cur, outbound: to });
    else await api.del("/api/rules/" + encodeURIComponent(cur.id));
    prevDefaultRoute = { outbound: g.id };
    await loadProfile(); route();
    toast(to ? t("Default route → {0}", toName) : t("Default route removed"), "ok");
  } catch (err) { toast(err.message, "err"); }
}
// blockingGroupRefs answers, from the profile already in the browser, whether the store will refuse
// to delete this group — and names what has to move first.
//
// Store.DeleteGroup refuses on exactly two conditions: a rule whose outbound IS this group, and
// another group for which this one is the only member. Both are in state.profile, so the panel can
// say so before the destructive click instead of after it. Measured on the demo: pointing the
// default route at a group and pressing Delete gave "Delete group Order probe?" — no mention of the
// route — and the refusal arrived only once OK had been pressed, as an error toast.
//
// The conditions mirror the store's two checks deliberately, and the wording names the object to
// repoint rather than restating the rule, because "repoint it first" is only actionable if the
// operator is told what "it" is.
function blockingGroupRefs(g) {
  const p = state.profile || {};
  // All FOUR conditions Store.DeleteGroup refuses on. The first cut knew two — a rule and a
  // sole-member parent — so deleting a group a routing list or a DNS server pointed at still asked
  // first and refused afterwards. Measured on the demo: DELETE /api/groups/auto answered `group
  // "auto" is used by DNS server "dns_secure_bk" (detour)` after the confirm had already been taken.
  //
  // Returned as one flat list of {kind, name}: the dialog reads them all the same way, and a shape
  // per condition was three shapes for one sentence.
  const out = [];
  for (const r of (p.rules || [])) {
    if (r.outbound === g.id) out.push({ kind: "rule", name: r.default ? t("the default route") : (r.id || "") });
  }
  for (const other of (p.groups || [])) {
    if (other.id !== g.id && (other.members || []).length === 1 && (other.members || [])[0] === g.id) {
      out.push({ kind: "sole_member_of", name: other.name || other.id });
    }
  }
  for (const rl of (p.routing_lists || [])) {
    // A list with other tunnels moves on to the next one when this group goes (store.hasOtherTunnel).
    const others = (rl.candidates || []).some((c) => c !== g.id);
    if ((rl.outbound === g.id && !others) || rl.download_via === g.id) out.push({ kind: "routing_list", name: rl.name || rl.id });
  }
  for (const ds of ((p.dns && p.dns.servers) || [])) {
    if (ds.detour === g.id) out.push({ kind: "dns_detour", name: ds.tag || "" });
  }
  return out;
}

async function delGroup(g) {
  // A group something still points at is not a dead end: the daemon answers GROUP_IN_USE with what
  // points at it, and the operator picks what happens to those references - leave them parked
  // without a failover, move them to another exit, or send them straight to the WAN. When nothing
  // points at it, the ordinary confirm is all there is.
  const name = g.name || g.id;
  const base = "/api/groups/" + encodeURIComponent(g.id);
  // Named, with Undo where the group can simply come back (C5-21), as lists and connections do. After
  // a choice that moved or detached what used it, putting the group back would not restore those, so
  // that path names the group without Undo.
  const snap = snapshotPlain(g);
  const finish = async (canUndo) => {
    await loadProfile(); route();
    toast(t("Group «{0}» deleted", name), "ok", canUndo ? { label: t("Undo"), onclick: async () => {
      try { await api.post("/api/groups", snap); await loadProfile(); route(); toast(t("{0} is back as it was", name), "ok"); }
      catch (e) { toast(t("Could not undo: {0}", (e && e.message) || ""), "err"); }
    } } : null);
  };
  if (!blockingGroupRefs(g).length && !await modalConfirm(t("Its connections stay; only the group goes."),
    { danger: true, title: t("Delete group {0}?", g.name), okLabel: t("Delete group «{0}»", name),
      dependents: (g.members || []).map(id => nameOf(id) || id), dependentsTitle: t("Members (they are kept):") })) return;
  try { await api.del(base); await finish(true); return; }
  catch (err) {
    const data = err && err.data;
    if (!data || data.code !== "GROUP_IN_USE") { toast(err.message, "err"); return; }
    // The dialog lives in the Connections chunk, which may not be loaded yet.
    try { await loadChunk("page-connections"); } catch (loadErr) { toast(loadErr.message, "err"); return; }
    const choice = await askDependentsChoice(name, data.dependents || [], data.replacements || [], {
      title: t("Delete {0}", name),
      confirm: t("Delete group «{0}»", name),
      hint: t("These keep their addresses but are switched off until you give them an exit."),
      anyway: t("Leave them without an exit"),
      direct: t("Send them straight to the WAN (direct)"),
    });
    if (!choice) return;
    const q = choice.detach ? "?detach=1" : "?replace_with=" + encodeURIComponent(choice.replace);
    try { await api.del(base + q); await finish(false); }
    catch (err2) { toast(err2.message, "err"); }
  }
}

// testFailoverGroup actively re-measures every member's latency on demand (reusing the
// same per-endpoint Clash-delay probe testEndpoint() uses — /api/health/test/{id}),
// folds the fresh results into the shared healthMap, then re-renders the Failover page
// so failoverMembers() re-sorts members best-first (alive + lowest latency → ✓ BEST).
// Falls back to /api/health/endpoints if a per-endpoint test fails for a member, so the
// sort still reflects the latest known health rather than aborting outright.
async function testFailoverGroup(g, btn) {
  const ids = (g.members || []).slice();
  if (!ids.length) { toast(t("This group has no members to test"), "info"); return; }
  const label = btn ? btn.textContent : "";
  if (btn) { btn.setAttribute("disabled", "true"); btn.textContent = t("Testing…"); }
  // The button sits in the "More" menu, which closes on the click: the busy state has to be on the
  // card itself, and the answer has to outlive the re-render below (foChecks).
  const paintCheck = (text, cls) => {
    foChecks[g.id] = { text, cls };
    const card = document.querySelector('[data-fo-group="' + CSS.escape(g.id) + '"]');
    if (!card) return;
    let line = card.querySelector("[data-fo-check]");
    if (!line) {
      line = el("div", { class: "hint fo-g-check", role: "status", "data-fo-check": g.id });
      const acts = card.querySelector(".fo-g-acts");
      card.insertBefore(line, acts);
    }
    line.className = "hint fo-g-check" + (cls ? " " + cls : "");
    line.textContent = text;
  };
  paintCheck(t("Checking {0} members…", ids.length), "busy");
  // A probe that never answers must not leave the card on "Checking…": each member gets a deadline,
  // and one that misses it counts as "did not answer".
  const PROBE_DEADLINE_MS = 15000;
  const withDeadline = p => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error("timeout")), PROBE_DEADLINE_MS))]);
  let failed = 0;
  // Which members actually returned a fresh probe this run. Counting "alive" across ALL members
  // instead folded each unprobed member's PREVIOUS state into a number presented as the result of
  // this test — a member that answered an hour ago and whose probe just failed counted as alive.
  const probed = new Set();
  let usedFallback = false;
  try {
    // Probe members concurrently — each reuses the existing per-endpoint delay test.
    await Promise.all(ids.map(async id => {
      try {
        const h = await withDeadline(api.post("/api/health/test/" + encodeURIComponent(id), {}));
        if (h && h.id) { healthMap[h.id] = h; probed.add(id); }
        else failed++;
      } catch (_) { failed++; }
    }));
    if (failed === ids.length) {
      // Every per-endpoint probe failed (old daemon / endpoint gone) — fall back to a
      // single bulk health read so the re-sort still uses the freshest available data.
      try {
        const r = await api.get("/api/health/endpoints");
        (r || []).forEach(h => { healthMap[h.id] = h; });
        usedFallback = true;
      } catch (_) {}
    }
    // Alive is counted ONLY over members this run actually reached.
    const alive = [...probed].filter(id => (healthMap[id] || {}).state === "alive").length;
    const at = fmtClock(Date.now());
    if (probed.size === ids.length) foChecks[g.id] = { text: t("Checked {0} · {1} of {2} working", at, alive, ids.length), cls: alive ? "" : "err" };
    else if (probed.size > 0) foChecks[g.id] = { text: t("Checked {0} · {1} of {2} working · {3} did not answer", at, alive, ids.length, failed), cls: "err" };
    else foChecks[g.id] = { text: t("Checked {0} · no member answered the check", at), cls: "err" };
    refreshPills();
    route(); // re-render Failover → failoverMembers() re-sorts by the fresh latency
    if (probed.size === ids.length) {
      // The card's own line says it ("Checked 14:46 · 0 of 3 working"); a toast said it a second time (G3-06).
    } else if (probed.size > 0) {
      // A partial run must not read as a completed one; same rule as a partly-failed provisioning.
      // Three counts in one sentence, so no single form serves it: written count-last, which needs
      // no agreement in any language this panel ships. It was also not translated at all — built by
      // concatenation, it went out in English in nine languages while the COMPLETE-run toast beside
      // it was translated, so a partial run silently changed language.
      toast(t("Tested {0} of {1} members · alive: {2} · did not answer: {3} (these still show their previous state)",
        probed.size, ids.length, alive, failed), "err");
    } else if (usedFallback) {
      toast(t("Could not probe any member. Showing the router's last health report instead of fresh results."), "err");
    } else {
      toast(t("Could not probe any member, and the router's health report is unavailable too."), "err");
    }
  } catch (err) {
    paintCheck(t("The check failed: {0}", err.message), "err");
    toast(err.message, "err");
    if (btn) { btn.removeAttribute("disabled"); btn.textContent = label; }
  }
}

/* ---------- routing (list-based selective routing) ---------- */
function routingOutboundSelect(selected, includeBlock) {
  const sel = el("select", { class: "rl-sel" });
  const add = (v, t) => sel.appendChild(el("option", { value: v }, t));
  state.profile.endpoints.filter(e => e.enabled).forEach(e => add(e.id, e.name || e.id));
  state.profile.groups.forEach(g => add(g.id, "▣ " + g.name));
  add("direct", "Direct (no tunnel)");
  if (includeBlock) add("block", "Block (reject)");
  // If the saved target is no longer a selectable option (a disabled or deleted
  // endpoint/group), surface it instead of silently snapping to option 0 — which
  // would misrepresent where the list routes. Keep the real value visible + selected.
  if (selected && ![...sel.options].some(o => o.value === selected)) add(selected, "⚠ " + (nameOf(selected) || selected) + " (unavailable)");
  if (selected) sel.value = selected;
  // The column is now wide enough for every exit name the demo can produce, but a name is user data
  // and there is no width that fits all of them. A <select> ellipsises silently and offers no way to
  // read what it hid, so the full text goes on the element itself. Not a new UI string — it is the
  // option's own label — and it has to be re-set on change or it would describe the previous choice.
  const syncTitle = () => {
    const o = sel.options[sel.selectedIndex];
    sel.title = o ? o.textContent : "";
  };
  syncTitle();
  sel.addEventListener("change", syncTitle);
  return sel;
}

// 12 function(s) for the routing page now live in web/dist/page-routing.js,
// loaded on demand by loadChunk(). See PAGES.routing.chunk.


function rlShortURL(u) { return u.replace(/^https?:\/\//, "").replace(/\/releases\/latest\/download\//, "/…/").slice(0, 50); }

// rlUniqueId suffixes base (-2, -3, …) until it is unique across the whole profile,
// so a new list never overwrites an existing endpoint/group/rule/list by id collision.
//
// device_groups belong in that set and were missing from it, while the device-group dialog mints its
// id with this very function. Measured on the demo: creating a second device group named "Kids
// devices" produced ONE group at rl-kids-devices holding only the second device — the first group's
// member was gone, with no warning. A routing list scoped to that group then applies to a different
// set of devices than the operator configured, which is the quiet kind of wrong.
function rlUniqueId(base) {
  const p = state.profile || {};
  const have = new Set([].concat(
    (p.endpoints || []).map(e => e.id),
    (p.groups || []).map(g => g.id),
    (p.rules || []).map(r => r.id),
    (p.routing_lists || []).map(rl => rl.id),
    (p.device_groups || []).map(d => d.id)
  ));
  if (!have.has(base)) return base;
  for (let i = 2; ; i++) {
    const cand = base + "-" + i;
    if (!have.has(cand)) return cand;
  }
}

async function renderRouting(view) {
  await loadProfile();
  rlLoadNeeds(); // which protocols need sing-box here: decides the default exit of a new list
  view.appendChild(el("div", { class: "block-head" },
    el("div", {},
      el("div", { class: "desc" }, "Route domain/IP lists through any tunnel. Add a ready-made preset or your own list; choose which connection each list uses — and which connection downloads it.")),
    // One "+ Add list" (ready-made, your own, import); the rarer page actions in a quiet "…" beside it.
    el("div", { class: "side" },
      // A plain button, shown only when some list has a source to fetch: a "…" menu opened to find its
      // one item disabled was a dead end (C3B-R3, B-R4).
      (state.profile.routing_lists || []).some(rl => rl.cidr_source || rl.domain_source)
        ? el("button", { class: "btn btn-ghost", type: "button", title: t("Download every list's source again; an update then goes into service by itself or waits in Review & Apply, as the list is set"), onclick: (e) => refreshCidrSources(e.currentTarget) }, "↻ " + t("Refresh sources"))
        : null,
      // Out of the "…" menu: one click to the device groups, not two.
      el("button", { class: "btn btn-ghost", type: "button", title: t("Manage device groups, then scope a list to certain devices"), onclick: openDeviceGroups }, t("Device groups")),
      menuButton(addButton(t("+ Add list"), () => {}, t("Add a ready-made list, your own, or import one")), [
        el("button", { class: "btn btn-sm", type: "button", title: t("Add a ready-made routing list from the catalog"), onclick: openRoutingCatalog }, t("Ready-made list")),
        el("button", { class: "btn btn-sm", type: "button", title: t("Create your own routing list (domains/IPs or a feed)"), onclick: () => openRoutingList(null) }, t("Your own list")),
        el("button", { class: "btn btn-sm", type: "button", onclick: openRoutingImport }, t("Import")),
      ], "down"))));

  // Routing status is backend truth: nft on OpenWrt, native NDM on Keenetic. It is also the fact this
  // page was most wrong about: read once at render, it kept reporting the state from before the Apply
  // that changed it. The pill is rebuilt from the same reading by repaintRoutingStatus below.
  try {
    const pbrSt = await api.get("/api/pbr/status");
    if (pbrSt && (pbrSt.mode === "hybrid" || pbrSt.mode === "fast")) {
      const active = pbrSt.installed && !pbrSt.stale;
      const pbrPill = pbrStatusPill(pbrSt);
      const row = el("div", { class: "hint row-between", "data-pbr-row": "1", style: "margin-top:var(--sp-2);align-items:center" },
        el("span", {}, t("Routing") + ": ", pbrPill));
      if (!active) {
        const applyBtn = el("button", { class: "btn", style: "font-size:var(--fs-small)" }, t("Review changes"));
        // Kernel repair is an Apply, not a side door: the review shows what will change and any
        // finding about this router before any router mutation.
        applyBtn.onclick = () => openReviewChanges();
        row.appendChild(applyBtn);
      }
      view.appendChild(row);
    }
  } catch (_) {}

  if (!state.profile.endpoints.filter(e => e.enabled).length) {
    view.appendChild(el("div", { class: "card" }, el("div", { class: "hint" },
      "Add an enabled connection first (Connections) — routing lists send matching traffic through your tunnels.")));
  }
  const disabledExternal = (state.profile.endpoints || []).filter(e => e.engine === "external" && !e.enabled);
  if (disabledExternal.length) {
    view.appendChild(el("div", { class: "card" }, el("div", { class: "hint" },
      t("Adopted native tunnels are disabled by default. Enable them in Connections before adding routing rules."))));
  }
  const lists = state.profile.routing_lists || [];
  const card = el("div", { class: "card" });
  if (!lists.length) {
    card.appendChild(emptyState(t("No routing lists yet"), t("Add a ready-made preset (or your own list) and point it at a tunnel — matching sites then go through the VPN, everything else stays direct."), null,
      { label: t("+ Add list"), onclick: () => openRoutingList(null) }));
  } else {
    // Fixed-column grid so the per-row "Route via" / "Download via" dropdowns line up
    // in their own columns instead of flowing inline after variable-width source text
    // (which made them drift left/right by ~200px between rows).
    const table = el("div", { class: "rltable" });
    const bulk = routingBulkBar(lists);
    card.appendChild(bulk);
    bulk.selectAll.title = t("Select all lists");
    table.appendChild(el("div", { class: "rlhead framed" },
      // The tri-state "select all" heads the selection column, the first one (C3B-R1); the on/off
      // boxes have their own named column two tracks to the right.
      el("span", { class: "rl-head-sel" }, bulk.selectAll),
      el("span", { title: t("Match order — the first list that matches decides where the traffic goes") }, "#"),
      el("span", { class: "rl-head-on" }, t("On")),
      el("span", { class: "rl-head-list" }, t("List")),
      el("span", {}, t("Route via")),
      el("span", { title: t("Connections and bytes the proxy core attributed to this list, else the kernel's packets and bytes") }, t("Matched")),
      el("span", {}, "")));
    lists.forEach((rl, i) => table.appendChild(routingRow(rl, i, lists.length)));
    card.appendChild(table);
    // A list opened from Review & Apply (C3B-A2) is scrolled to and highlighted.
    setTimeout(() => flashFocusTarget(id => document.querySelector('[data-rlframe="' + CSS.escape(id) + '"]')), 0);
    // Fastest lists: the active tunnel under each route select, and the panel a link elsewhere asked for.
    loadFastestInfo().then(info => {
      paintFastestRows(info);
      const want = state.openFastestId;
      state.openFastestId = null;
      if (want) openFastestPanel(want);
    });
    // At real scale the ordered ruleset outgrows the screen: 29 lists on the Keenetic is 2425px,
    // three screens, where the demo's four fit easily. Order is the semantics here, so tabs or
    // grouping are out — the list keeps its sequence and gains a filter above it plus its own
    // scroll region, exactly as the Settings index did.
    //
    // Filtering an ORDERED list would be dangerous if a move could then act on the visible subset,
    // which is why moveRoutingList already refuses when the rendered order is shorter than the
    // stored one. That guard was written before this filter existed; this is the case it was for.
    // Measured, not guessed: the demo's ordinary six-list profile renders #view at 1948px in a
    // 1280x900 window, against a two-screen budget of 1640px, with no way to narrow it. The old
    // threshold was eight, chosen when "the demo's four fit easily" — but the page carries a second
    // card and a header above the list, so the list is over budget well before it is long. Five is
    // where a router stops being scannable at a glance, and the cost of being wrong is one input.
    // Search plus state chips (wave 6): the bar is built in page-routing.js (rlFilterBar); the scroll
    // region stays for the long lists only.
    if (lists.length > 1) card.insertBefore(rlFilterBar(table, lists), bulk);
    if (lists.length > 4) table.classList.add("rl-scroll");
    // The order is the rule, so say what the order means once rather than making every reader
    // work it out from the arrows.
    card.appendChild(el("div", { class: "hint rl-order-note" },
      t("Evaluated top to bottom: the first list that matches wins, and a disabled list is skipped entirely.")));
    // …on the plane that reads a rule list. The KERNEL plane does neither: it emits one
    // non-terminating mark per zone, so an address in two zones takes the LAST one emitted, and
    // pbr orderZonesForEmit emits by precedence (direct, tunnels, kill-switched tunnels, blocks;
    // names before addresses, then by zone name), never in the panel's order. A direct domain list
    // once took shared Cloudflare addresses from refilter on a live Keenetic; on a shared address
    // its own names now keep their exit through the sing-box hand-off (pbr/handoff.go).
    card.appendChild(el("div", { class: "hint rl-order-note" },
      t("Where the kernel carries a list this order does not decide an overlap. A shared address goes to the stronger list: direct yields to a tunnel, a tunnel to a kill-switched tunnel, everything to a block; among equals a list of names yields to a list of addresses, then the later name wins. A domain list acts on the addresses its names resolve to, and a CDN address serves many sites: on a shared address only the list's own names keep its exit, decided by sing-box from the site name.")));
    // The overlap rules are reference, not the page's answer: folded under "How the order works".
    const how = el("details", { class: "rl-how" }, el("summary", { class: "hint" }, t("How the order works")));
    how.appendChild(card.lastChild);
    card.appendChild(how);
  }
  view.appendChild(card);
  view.appendChild(routeHintsCard());
  // What these lists cost the router, in kernel memory, per list. A routing list is not free: each one
  // is an ipset the kernel holds resident, and on a 256 MB router that is a budget being spent without
  // a bill. Measured on a live box, two open feeds account for about a megabyte between them
  // while the other three cost under 5 KB — a difference the page showed nowhere.
  // (Kernel memory per list moved to Diagnostics, "What this router reports": it is a cost report,
  // not part of choosing where a list goes.)
  if (lists.length) { paintRoutingStatus(); paintRoutingFeeds(); paintRoutingTraffic(); paintPendingMarks(); }
  // The live half of this page: the kernel plane's state, each list's source check, and the matched
  // counters. Registered rather than ticked here so it stops when the operator navigates away.
  onPageRepaint(() => {
    repaintRoutingStatus();
    if ((state.profile.routing_lists || []).length) { paintRoutingStatus(); paintRoutingFeeds(); paintRoutingTraffic(); }
  });
}

// routingFeedInfo is the last GET /api/routing/feeds answer for one list (null before it lands).
let _routingFeeds = {};
function routingFeedInfo(id) { return _routingFeeds[id] || null; }

// paintRoutingFeeds writes each feed list's own line (C4B-U2/U5): "Downloaded 11670 · in use 11271"
// when the two differ, the last and next download, a source that stopped answering, and what the
// auto-apply did with the last update. No network on the daemon's side: it reads what it knows.
async function paintRoutingFeeds() {
  let list;
  try { list = await api.get("/api/routing/feeds"); } catch (_) { return; }
  const byId = {};
  (Array.isArray(list) ? list : []).forEach(f => { if (f && f.id) byId[f.id] = f; });
  _routingFeeds = byId;
  document.querySelectorAll("[data-rlfeedcount]").forEach(e => {
    const f = byId[e.getAttribute("data-rlfeedcount")];
    if (!f || !f.downloaded) return;
    e.textContent = f.in_use_known && f.in_use !== f.downloaded
      ? t("Downloaded {0} · in use {1}", f.downloaded, f.in_use)
      : t("{0} entries from the feed", f.downloaded);
  });
  document.querySelectorAll("[data-rlfeedline]").forEach(line => {
    const f = byId[line.getAttribute("data-rlfeedline")];
    line.textContent = "";
    if (!f) { line.hidden = true; return; }
    const parts = [];
    if (f.fetched_at) parts.push(t("downloaded {0}", fmtWhen(f.fetched_at)));
    if (f.next_at && f.next_at > Date.now()) parts.push(t("next download {0}", fmtIn(f.next_at)));
    if (parts.length) line.appendChild(el("span", {}, parts.join(" · ")));
    if (f.error) {
      // The cause in words with the raw error behind "Technical details" (C5-05): "not answering" was
      // wrong when WayHop itself refused the address, and the Go error read as the whole message.
      line.appendChild(el("div", { class: "rl-feed-err" }, "⚠ ",
        f.fail_since ? t("Downloads have been failing since {0}:", fmtStamp(f.fail_since)) : t("The last download failed:"),
        " ", errNode(f.error)));
    }
    if (f.pending && f.last_outcome && f.last_outcome !== "applied") {
      line.appendChild(el("div", { class: "rl-feed-held" }, f.last_outcome === "reverted"
        ? t("The last update was put back: {0}", hcText(f.last_reason || ""))
        : t("An update waits for review: {0}", hcText(f.last_reason || ""))));
    } else if (f.pending) {
      // An automatic list says why its update still waits (C5-12): no decision has been made yet.
      line.appendChild(el("div", {}, f.auto_apply
        ? t("An update waits: it goes in by itself after its checks, or apply it now in «Review and apply».")
        : t("An update waits in «Review and apply».")));
    } else if (f.last_outcome === "applied" && f.last_at) {
      line.appendChild(el("div", {}, (f.last_manual ? t("Updated {0}", fmtWhen(f.last_at)) : t("Updated automatically {0}", fmtWhen(f.last_at)))
        + " (+" + (f.last_added || 0) + " / -" + (f.last_removed || 0) + ")"));
    }
    // Whether this list's updates go in by themselves, on the row and not only in the editor (C5-13).
    if (typeof f.auto_apply === "boolean") line.appendChild(el("div", { class: "rl-feed-mode" },
      f.auto_apply ? t("Updates: applied by themselves after checks") : t("Updates: wait for your review")));
    line.hidden = !line.childNodes.length;
  });
}

// pbrStatusPill states what the kernel routing plane is doing, from the backend's own reading.
function pbrStatusPill(st) {
  if (st && st.installed && !st.stale) {
    return el("span", { class: "pill st ok" }, st.strict ? t("active") : t("active · {0} zones", st.zones));
  }
  return st && st.installed
    ? el("span", { class: "pill st warn" }, t("stale"))
    : el("span", { class: "pill st muted" }, t("not applied"));
}

// repaintRoutingStatus re-reads the plane and swaps the pill in place. Without it the page kept the
// answer it got at render — the reason an Apply that installed the plane left "not applied" on screen
// until the operator navigated away and back.
let pbrStatusInFlight = false;
let pbrStatusLast = 0;
const PBR_STATUS_MIN_MS = 15000;
async function repaintRoutingStatus() {
  const row = document.querySelector("#view [data-pbr-row]");
  if (!row) return;
  // This endpoint recompiles the kernel plane to answer, so it is the one poll on the page that can
  // cost real router CPU on a big feed. Never overlap two of them, and never ask more often than
  // this: a plane's state does not change between health ticks, and a 5 s poll of a call that takes
  // longer than 5 s is how a panel saturates the router it is reporting on.
  const now = Date.now();
  if (pbrStatusInFlight || now - pbrStatusLast < PBR_STATUS_MIN_MS) return;
  pbrStatusInFlight = true;
  let st;
  try { st = await api.get("/api/pbr/status"); }
  catch (_) { return; } // a status blip is not news
  finally { pbrStatusInFlight = false; pbrStatusLast = Date.now(); }
  const span = row.firstChild;
  if (!span || !span.lastChild) return;
  span.replaceChild(pbrStatusPill(st), span.lastChild);
  // The "Review changes" button belongs to the not-active state; drop it once the plane is in place.
  const btn = row.querySelector("button");
  const active = st && st.installed && !st.stale;
  if (btn && active) btn.remove();
}

// paintRoutingTraffic fills the "Matched" column from GET /api/routing/traffic.
//
// The number is only as strong as what the proxy core can see, and the difference matters most on
// exactly the routers this project targets: in hybrid/fast mode a pure-IP list pointed at a kernel
// egress never reaches sing-box, so it can carry the bulk of the traffic and still report zero.
// Printing a bare "0" there would be the page's most confident lie, so a list the running core has
// no rule-set for says so instead of showing a count.
async function paintRoutingTraffic() {
  let d;
  try { d = await api.get("/api/routing/traffic"); } catch (_) { d = null; }
  document.querySelectorAll("[data-rltraffic]").forEach(cell => {
    const id = cell.getAttribute("data-rltraffic");
    cell.innerHTML = "";
    if (!d) {
      cell.appendChild(el("span", { class: "rl-tr-none", title: t("The router did not answer, so nothing is claimed either way") }, t("not read")));
      return;
    }
    if (d.visible_known && d.core_visible && d.core_visible[id] === false) {
      // "The core has no rule-set for this list" has two causes and they are not the same news.
      // A switched-off list was never emitted, so saying "kernel-routed" would invent a routing
      // plane for a rule that is not routing anything at all.
      const rl = (state.profile.routing_lists || []).find(x => x.id === id);
      cell.appendChild(rl && !rl.enabled
        ? el("span", { class: "rl-tr-none", title: t("Switched off, so the core carries no rule for it") }, t("switched off"))
        : el("span", { class: "rl-tr-none",
            title: t("The running proxy core has no rule-set for this list — its traffic is routed by the kernel and is not counted here.") },
            t("kernel-routed")));
      return;
    }
    if (!d.sampled) {
      cell.appendChild(el("span", { class: "rl-tr-none", title: t("No proxy core is running to attribute traffic") }, t("not sampled")));
      return;
    }
    const s = (d.lists || {})[id] || {}, k = !s.conns && !s.bytes && s.kernel, n = k ? k.packets : s.conns;
    if (!n && !(k || s).bytes) {
      cell.appendChild(el("span", { class: "rl-tr-zero",
        title: t("Nothing has matched this list since the daemon started ({0})", fmtWhen(d.since_ms)) }, t("nothing yet")));
      return;
    }
    cell.appendChild(el("span", { class: "rl-tr-n" }, String(n)));
    cell.appendChild(el("span", { class: "rl-tr-u", title: k ? t("packets since the rules were installed") : null },
      k ? t("pkts") : n === 1 ? t("conn") : t("conns")));
    cell.appendChild(el("span", { class: "rl-tr-b" }, fmtBytes((k || s).bytes)));
    if (s.live) cell.appendChild(el("span", { class: "rl-tr-live", title: t("open right now") },
      t("now: {0}", s.live)));
  });
}

// paintRoutingStatus probes each list's rule-set source (GET /api/routing/status)
// and colours its dot green/red, surfacing the HTTP/error code under the list.
async function paintRoutingStatus() {
  let st;
  try { st = await api.get("/api/routing/status"); } catch (_) { return; }
  const byId = {};
  (st || []).forEach(s => { byId[s.id] = s; });
  document.querySelectorAll("[data-rlstatus]").forEach(d => {
    const s = byId[d.getAttribute("data-rlstatus")];
    if (!s) return;
    const human = !s.ok && s.error ? errHuman(s.error) : null;
    const label = s.ok ? (s.status ? t("source reachable (HTTP {0})", s.status) : t("OK")) : (human ? human.text : (s.error || t("error")));
    d.title = label;
    d.setAttribute("role", "img");
    d.setAttribute("aria-label", label); // expose the pass/fail state to assistive tech, not color alone
    // The state itself lives on the row's switch — the one control every row has in the same place.
    // A disabled list keeps the neutral grey it was rendered with: whether its source answers is not
    // the fact worth colouring while it routes nothing.
    const id = d.getAttribute("data-rlstatus");
    const sw = document.querySelector('[data-rlswitch="' + CSS.escape(id) + '"]');
    if (sw) {
      sw.classList.toggle("src-ok", !!s.ok);
      sw.classList.toggle("src-err", !s.ok);
      sw.setAttribute("aria-label", (sw.getAttribute("aria-label") || "").split(" — ")[0] + " — " + label);
    }
  });
  // A "From URL" rule-set (.srs/.json) is not downloaded by WayHop: the core fetches it when it
  // starts (generator routingFrom), so a failing source is said together with what Apply does (U-F1).
  const lists = {};
  ((state.profile && state.profile.routing_lists) || []).forEach(l => { lists[l.id] = l; });
  const coreFetched = l => !!(l && l.source && l.enabled !== false &&
    (l.format === "binary" || l.format === "source" || /\.(srs|json)$/i.test(String(l.source).split(/[?#]/)[0])));
  document.querySelectorAll("[data-rlerr]").forEach(e => {
    const id = e.getAttribute("data-rlerr");
    const s = byId[id];
    const say = s && ((!s.ok && s.error) || s.note);
    const err = s && !s.ok && s.error;
    e.replaceChildren();
    if (say) {
      // Raw Go network text ("Get …: dial tcp …: i/o timeout") is said as a sentence; raw under details (U-F8).
      e.append("⚠ ", err ? errNode(err) : say);
      if (err && coreFetched(lists[id])) {
        e.appendChild(el("div", { class: "muted" }, t("On Apply the proxy core downloads this list itself; if the source still fails then, the core does not start and the Apply rolls back. Fix the URL or switch the list off first.")));
      }
    }
    e.style.display = say ? "" : "none";
  });
  if (typeof rlFilterSync === "function") rlFilterSync(); // the "With an error" chip counts these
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
    await loadProfile();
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

async function toggleRoutingList(rl, sw) {
  if (applyInFlight) { toast(t("Apply in progress — finish it first"), "err"); return; } // don't mutate staged config mid-Apply (checked before flipSwitch, so no visual desync)
  if (sw && sw._busy) return; // ignore rapid re-clicks while a write is in flight — no racing double-write
  if (sw) sw._busy = true;
  const want = !rl.enabled;
  flipSwitch(sw, want);
  rl.enabled = want;
  updateDirty(); // light the Apply/Save buttons (the removed loadProfile() used to do this)
  try {
    keepRev(rl, await api.post("/api/routing/" + encodeURIComponent(rl.id), { enabled: want }, 0, "PATCH")); // as toggleEndpoint
    // Saved, not applied: the row's checkbox says so with its marker, the toast with a way to apply (B-R1).
    paintPendingMarks("routing_list:" + rl.id);
    toastSavedPendingApply();
  } catch (e) {
    flipSwitch(sw, !want);
    rl.enabled = !want;
    updateDirty();
    toast(e.message, "err");
  } finally { if (sw) sw._busy = false; }
}






// openDeviceGroups: manage the named device groups a routing list can scope to (apply/block a list
// only for those devices).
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
    groups.forEach(g => listWrap.appendChild(el("div", { class: "conn" },
      el("div", { class: "body" },
        el("div", { class: "name" }, g.name || g.id),
        el("div", { class: "sub" }, el("span", { class: "addr" }, tn("{0} device|{0} devices", (g.members || []).length)))),
      el("div", { class: "acts" },
        el("button", { class: "btn btn-sm", onclick: () => edit(g) }, t("Edit")),
        el("button", { class: "btn btn-danger btn-sm", "aria-label": t("Delete") + " " + (g.name || g.id), onclick: () => delDeviceGroup(g, showList) }, t("Delete"))))));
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



// openDeviceGroup: create/edit one group — a name + members picked from the live device list or typed
// as a MAC/IP. onSaved re-renders whatever opened it (the manager, or a routing-list scope picker).
// inline = { host, close } draws it inside an element of an already-open dialog instead of opening a
// dialog over that one; close() is called on Cancel and after a save.
function openDeviceGroup(g, onSaved, inline) {
  const editing = !!g;
  g = g || { id: "", name: "", members: [] };
  let members = (g.members || []).map(m => ({ mac: m.mac || "", ip: m.ip || "" }));
  const name = el("input", { type: "text", value: g.name || "", placeholder: t("e.g. {0}", t("Kids")) });
  const has = (mac, ip) => members.some(m => (mac && m.mac.toLowerCase() === mac.toLowerCase()) || (ip && m.ip === ip));
  const memWrap = el("div", { style: "max-height:30vh;overflow:auto;margin:6px 0" });
  const renderMembers = () => {
    memWrap.innerHTML = "";
    if (!members.length) { memWrap.appendChild(el("div", { class: "hint" }, t("No devices yet — pick one below or add a MAC/IP."))); return; }
    members.forEach((m, i) => memWrap.appendChild(el("div", { class: "conn" },
      el("div", { class: "body" }, el("div", { class: "name" }, m.mac || m.ip),
        el("div", { class: "sub" }, el("span", { class: "addr" }, [m.mac, m.ip].filter(Boolean).join(" · ")))),
      el("div", { class: "acts" }, el("button", { class: "btn btn-sm btn-ghost", title: t("Remove"), "aria-label": t("Remove"), onclick: () => { members.splice(i, 1); renderMembers(); } }, "✕")))));
  };
  renderMembers();
  const pickWrap = el("div", { style: "max-height:24vh;overflow:auto" }, el("div", { class: "hint" }, t("loading devices…")));
  api.get("/api/devices").then(r => {
    pickWrap.innerHTML = "";
    const devs = (r && r.devices) || [];
    if (!devs.length) { pickWrap.appendChild(el("div", { class: "hint" }, t("No devices seen on the LAN right now."))); return; }
    devs.forEach(d => {
      // Use the same visible primary label as the accessible name. A hostname is preferred;
      // IP/MAC are fallbacks only when the device has no human name, avoiding gratuitous raw IDs.
      const deviceLabel = d.hostname || d.ip || d.mac || "Device";
      pickWrap.appendChild(el("div", { class: "conn" },
        el("div", { class: "body" }, el("div", { class: "name" }, deviceLabel),
          el("div", { class: "sub" }, el("span", { class: "addr" }, [d.mac, d.ip].filter(Boolean).join(" · ")))),
        el("div", { class: "acts" }, el("button", { class: "btn btn-sm", "aria-label": t("Add") + " " + deviceLabel, onclick: () => { if (has(d.mac, d.ip)) return toast(t("Already added"), "err"); members.push({ mac: (d.mac || "").toLowerCase(), ip: d.ip || "" }); renderMembers(); } }, "+"))));
    });
  }).catch(() => { pickWrap.innerHTML = ""; pickWrap.appendChild(el("div", { class: "hint" }, t("Couldn't load the device list."))); });
  const manIn = el("input", { type: "text", placeholder: t("MAC (aa:bb:…) or IP") });
  // Anything that is not a 6-byte MAC used to be filed as an IP, whatever it was: typing
  // "not-a-device" added a chip and the field said nothing, and only Save came back with the server's
  // "invalid IP/CIDR". The rule is checkable where it is typed, so it is checked there - the
  // connection dialog marks a bad Reality key the same way rather than waiting for the save.
  //
  // Deliberately permissive about IPv6: any hex-and-colon form passes here. Rejecting a valid address
  // the router would have accepted is the worse failure, and the server stays the authority either way.
  const looksLikeAddress = (v) => {
    const slash = v.indexOf("/");
    const addr = slash < 0 ? v : v.slice(0, slash);
    const len = slash < 0 ? "" : v.slice(slash + 1);
    if (slash >= 0 && !/^[0-9]{1,3}$/.test(len)) return false;
    if (/^[0-9]{1,3}(.[0-9]{1,3}){3}$/.test(addr)) {
      return addr.split(".").every(o => Number(o) <= 255) && (len === "" || Number(len) <= 32);
    }
    if (addr.includes(":") && /^[0-9a-fA-F:]+$/.test(addr)) return len === "" || Number(len) <= 128;
    return false;
  };
  const addManual = () => {
    const v = manIn.value.trim(); if (!v) return;
    const isMAC = /^[0-9a-fA-F]{2}([:-][0-9a-fA-F]{2}){5}$/.test(v);
    if (!isMAC && !looksLikeAddress(v)) {
      return toast(t("{0} is neither a MAC (aa:bb:cc:dd:ee:ff) nor an IP address", JSON.stringify(v)), "err");
    }
    const m = isMAC ? { mac: v.toLowerCase(), ip: "" } : { mac: "", ip: v };
    if (has(m.mac, m.ip)) return toast(t("Already added"), "err");
    members.push(m); manIn.value = ""; renderMembers();
  };
  async function save(btn) {
    if (!name.value.trim()) return toast(t("Name required"), "err");
    if (!members.length) return toast(t("Add at least one device"), "err");
    if (btn) { if (btn.disabled) return; btn.disabled = true; } // in-flight guard — no duplicate POST from a double-click (mirrors the group editors)
    const dbody = { id: g.id || rlUniqueId(rlSlug(name.value)), name: name.value.trim(), members: members.map(m => { const o = {}; if (m.mac) o.mac = m.mac; if (m.ip) o.ip = m.ip; return o; }) };
    try { await api.post("/api/device-groups", dbody); await loadProfile(); close(); if (onSaved) onSaved(); toast(editing ? t("Saved {0}", dbody.name) : t("Added {0}", dbody.name), "ok"); }
    catch (e) { if (btn) btn.disabled = false; toast(e.message, "err"); }
  }
  const body = el("div", {},
    el("div", { class: "field" }, el("label", {}, t("Name")), name),
    el("div", { class: "field" }, el("label", {}, t("Devices in this group")), memWrap),
    el("div", { class: "field" }, el("label", {}, t("Add by MAC or IP")), el("div", { style: "display:flex;gap:8px" }, manIn, el("button", { class: "btn", type: "button", onclick: addManual }, t("Add"))),
      el("div", { class: "hint", style: "margin-top:6px" }, t("MAC matches most reliably — but turn off the device's Private/Random Wi-Fi address for this network, or its MAC will change and drop out of the group."))),
    el("div", { class: "field" }, el("label", {}, t("Pick from devices on the network")), pickWrap));
  const cancelBtn = el("button", { class: "btn btn-ghost", type: "button", onclick: () => close() }, t("Cancel"));
  const saveBtn = el("button", { class: "btn btn-primary", type: "button", onclick: (e) => save(e.currentTarget) }, editing ? t("Save") : t("Create"));
  let back = null;
  const close = () => { if (inline) inline.close(); else if (back) back.remove(); };
  if (inline) {
    inline.host.replaceChildren(
      el("div", { class: "card-title", style: "margin-bottom:var(--sp-2)" }, editing ? t("Edit device group") : t("New device group")),
      body, el("div", { class: "acts", style: "margin-top:var(--sp-3)" }, cancelBtn, saveBtn));
    name.focus();
    return;
  }
  back = modal({ title: editing ? t("Edit device group") : t("New device group"), body, footer: [cancelBtn, saveBtn] });
}



// refreshCidrSources re-fetches every routing list that has an auto-refresh CIDR source
// (POST /api/routing/refresh) and reports the result. It updates each list's cached CIDRs;
// a list that applies its updates by itself takes them in right after, the others wait for
// Apply (r.waits says whether any changed list does). A no-op (friendly toast) when no list
// has a CIDR source configured.
async function refreshCidrSources(btn) {
  if (btn) { if (btn.disabled) return; btn.disabled = true; } // guard: the refresh is multi-second — no double-submit
  try {
    const r = await api.post("/api/routing/refresh", {});
    await loadProfile(); route();
    const srcN = (r.lists || []).length;
    const errN = (r.errors || []).length, ref = refusedLines(r);
    if (!srcN) { toast(t("No auto-refresh CIDR sources — set one on a list first."), "ok"); return; }
    const msg = (r.changed ? t("Refreshed") : t("No changes")) + " · " + tn("{0} source|{0} sources", srcN) +
      (errN ? " · " + t("{0} failed", errN) : "") + ref.map(m => " · " + m).join("") +
      (r.changed ? (r.waits === false ? t(" — the update goes in by itself.") : t(" — click Apply to activate.")) : "");
    toast(msg, errN ? "err" : ref.length ? "info" : "ok");
  } catch (e) { toast(e.message, "err"); }
  finally { if (btn) btn.disabled = false; } // harmless if route() already replaced the button
}




/* ---------- modal ---------- */
let modalSeq = 0;
// modalConfirm is a themed, async replacement for the browser's native confirm().
// Returns a Promise<boolean>: true = OK, false = Cancel / Escape / backdrop click.
// Reuses the .modal-backdrop / .modal / .modal-body / .modal-foot CSS classes so it
// inherits the same look, dark-mode, and responsive sizing as all other modals.
// opts is optional and defaults to the OK/Cancel pair every existing caller expects. It exists for
// the case where the dialog is a STATEMENT rather than a choice: "this group cannot be deleted yet"
// offered OK and Cancel, and on a destructive flow "OK" reads as "delete it anyway" — the opposite
// of what pressing it does.
//
// The destructive form (opts.danger) is the ONE confirm for deleting, resetting, restarting, rolling
// back or re-pointing the default route: a title that names the object (opts.title), a red button that
// names the action (opts.okLabel: "Delete list «X»", never "OK"), focus on Cancel so Enter does not
// destroy anything, and an optional list of what depends on the object and what happens to it
// (opts.dependents: strings or nodes; opts.dependentsTitle heads it). msg is the explanation.
function modalConfirm(msg, opts) {
  const o = opts || {};
  closeMenus(false);
  return new Promise(resolve => {
    const prevFocus = document.activeElement;
    let settled = false;
    let mo = null;
    const nativeRemove = node => Element.prototype.remove.call(node);
    const settle = v => {
      if (settled) return; settled = true;
      if (mo) mo.disconnect();
      document.removeEventListener("keydown", onKey);
      nativeRemove(back);
      if (prevFocus && typeof prevFocus.focus === "function" && document.contains(prevFocus)) prevFocus.focus();
      resolve(v);
    };
    const ok = el("button", { class: "btn " + (o.danger ? "btn-danger" : "btn-primary"), type: "button", "data-confirm-ok": "" }, o.okLabel || t("OK"));
    // cancelLabel names the safe outcome ("Keep :8088"); focusCancel starts there (RULES R4).
    const cancel = el("button", { class: "btn", type: "button", "data-confirm-cancel": "" }, o.cancelLabel || t("Cancel"));
    if (o.acknowledgeOnly) cancel.hidden = true;
    ok.addEventListener("click", () => settle(true));
    cancel.addEventListener("click", () => settle(false));
    const onKey = e => {
      if (!isTopDialog(back)) return;
      if (e.key === "Escape") { e.preventDefault(); settle(false); return; }
      if (e.key !== "Tab") return;
      // Tab focus-trap: keep focus inside the dialog (matches modal()); without it Tab escapes to the page behind.
      const items = focusables(dlg);
      if (!items.length) { e.preventDefault(); dlg.focus(); return; }
      const first = items[0], last = items[items.length - 1], active = document.activeElement;
      if (e.shiftKey && (active === first || !dlg.contains(active))) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && (active === last || !dlg.contains(active))) { e.preventDefault(); first.focus(); }
    };
    const back = el("div", { class: "modal-backdrop", onclick: e => { if (e.target === back) settle(false); } });
    // aria-label gives the dialog an accessible name (the confirmation question) so screen readers don't
    // announce an unnamed dialog.
    const deps = (o.dependents || []).filter(Boolean);
    const titleId = o.title ? "modal-title-" + (++modalSeq) : null;
    const dlg = el("div", { class: "modal" + (o.danger ? " modal-danger" : ""), role: o.danger ? "alertdialog" : "dialog", "aria-modal": "true",
        "aria-labelledby": titleId, "aria-label": titleId ? null : msg },
      o.title ? el("div", { class: "modal-head" }, el("div", { class: "card-title", id: titleId }, o.title)) : null,
      el("div", { class: "modal-body" },
        msg ? el("p", { style: "margin:0 0 16px;white-space:pre-wrap" }, msg) : null,
        o.extra || null,
        deps.length ? el("div", { class: "confirm-deps" },
          el("div", { class: "confirm-deps-t" }, o.dependentsTitle || t("This also affects:")),
          el("ul", {}, deps.map(d => el("li", {}, d)))) : null),
      el("div", { class: "modal-foot" },
        el("div", { style: "display:flex;gap:10px;justify-content:flex-end;flex-wrap:wrap" }, cancel, ok)));
    back.appendChild(dlg);
    document.body.appendChild(back);
    document.addEventListener("keydown", onKey);
    // External-teardown safety: route() clears open dialogs on navigation by removing .modal-backdrop
    // directly (not via settle). Watch for that so we still detach the keydown listener and resolve the
    // awaiting caller (otherwise the listener leaks and `await modalConfirm(...)` hangs forever).
    mo = new MutationObserver(() => { if (!document.contains(back)) settle(false); });
    mo.observe(document.body, { childList: true });
    // A destructive question starts on Cancel: Enter on an unread dialog must not delete anything.
    (o.danger || o.focusCancel ? cancel : ok).focus();
  });
}
// Only the dialog in front answers keys: one Escape used to close every open dialog.
function isTopDialog(back) {
  const open = document.querySelectorAll(".modal-backdrop");
  return open.length > 0 && open[open.length - 1] === back;
}
// focusables returns the modal's tabbable controls, in DOM order, skipping hidden
// ones — used both for initial focus and for the Tab focus-trap.
function focusables(root) {
  return [...root.querySelectorAll(
    'input:not([type=hidden]):not([disabled]), select:not([disabled]), textarea:not([disabled]), button:not([disabled]), [href], [tabindex]:not([tabindex="-1"])')]
    .filter(n => n.offsetParent !== null || n === document.activeElement);
}
// fixed: give the dialog a constant frame — see .modal-fixed. Worth asking for when what is inside
// changes size while the dialog is open (a list that grows, a footer note that swaps length); a form
// that is simply long is better left to size itself.
//
// Every dialog has a title (a missing one falls back to "Dialog" so it is never unnamed). Focus starts
// on the first field (input, select, textarea), not on the close button. Escape, × and a backdrop click
// are the USER closing it: when a field was changed since it opened, they ask before throwing the
// edits away. A caller closing it itself after a save (back.remove() / back.close()) never asks.
// Fields marked data-nodirty (a filter box) do not count as edits.
//
// Primary button naming, one rule for every dialog (UI review cycle 2, wave 7, A-19). The title names
// the object, so the button is the bare verb:
//   "Save"   the dialog edits something that already exists;
//   "Create" it makes a new container assembled here from scratch: an exit group, a routing list,
//            a device group;
//   "Add"    it brings in one thing defined elsewhere: a connection (link, form, ByeDPI), a server,
//            a resolver, a DNS rule; "Add selected" when several are picked from a list.
// A dialog that acts rather than stores (Check access, Use resolver, Set route) names its action.
function modal({ title, body, footer, fixed }) {
  closeMenus(false);
  // Remember what was focused so we can restore it when the modal closes (a11y).
  const prevFocus = document.activeElement;
  let dirty = false, asking = false;
  // close() centralizes teardown so every close path (Escape, backdrop click, ×,
  // and any caller's back.remove()) detaches the keydown listener and restores
  // focus — no leaked listener firing for a removed modal.
  let closed = false;
  // domRemove keeps a handle on the native Element.remove so close() can detach
  // the node without recursing through our overridden back.remove (set below).
  const domRemove = Element.prototype.remove;
  const close = () => {
    if (closed) return;
    closed = true;
    document.removeEventListener("keydown", onKey);
    domRemove.call(back);
    if (prevFocus && typeof prevFocus.focus === "function" && document.contains(prevFocus)) {
      prevFocus.focus();
    }
  };
  // Escape closes; Tab is trapped inside the dialog so keyboard focus can't wander
  // onto the (aria-hidden, visually-behind) page — required for a real aria-modal.
  // userClose: the person dismissed it (Escape, ×, backdrop). Unsaved edits are confirmed first.
  const userClose = async () => {
    if (closed || asking) return;
    if (dirty && document.contains(back)) {
      asking = true;
      const drop = await modalConfirm(t("The changes you made in this dialog will be lost."),
        // Two outcomes that cannot both read as "cancel" (C3-15, A-13): keep editing, or close.
        { title: t("Close without saving?"), okLabel: t("Close without saving"), cancelLabel: t("Keep editing"), danger: true });
      asking = false;
      if (!drop) return;
    }
    // Dismissed without acting: a part that keeps something typed for later takes it back (the SSH
    // sign-in, credsBlock: a password typed into a dialog the operator then discarded stayed in use).
    back.querySelectorAll("[data-on-discard]").forEach(n => { try { if (n._onDiscard) n._onDiscard(); } catch (_) { /* best effort */ } });
    close();
  };
  const onKey = e => {
    if (!isTopDialog(back)) return;
    if (e.key === "Escape") { e.preventDefault(); userClose(); return; }
    if (e.key !== "Tab") return;
    const items = focusables(m);
    if (!items.length) { e.preventDefault(); m.focus(); return; }
    const first = items[0], last = items[items.length - 1], active = document.activeElement;
    if (e.shiftKey && (active === first || !m.contains(active))) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && (active === last || !m.contains(active))) { e.preventDefault(); first.focus(); }
  };
  const back = el("div", { class: "modal-backdrop", onclick: e => { if (e.target === back) userClose(); } });
  const titleId = "modal-title-" + (++modalSeq);
  const m = el("div", { class: "modal" + (fixed ? " modal-fixed" : ""), tabindex: "-1", role: "dialog", "aria-modal": "true", "aria-labelledby": titleId },
    el("div", { class: "modal-head" }, el("div", { class: "card-title", id: titleId }, title || t("Dialog")),
      a11yClick(el("div", { class: "x" }, "×"), () => userClose(), t("Close"))),
    el("div", { class: "modal-body" }, body));
  const markDirty = ev => {
    const n = ev.target;
    if (!n || !n.matches || !n.matches("input, select, textarea, [contenteditable]")) return;
    if (n.closest("[data-nodirty]") || n.type === "search") return;
    dirty = true;
  };
  m.addEventListener("input", markDirty);
  m.addEventListener("change", markDirty);
  if (footer) m.appendChild(el("div", { class: "modal-foot" }, footer));
  back.appendChild(m);
  i18nApply(m); // localize the modal's English content (titles, labels, hints, buttons)
  associateLabels(m); // wire form labels to their controls for screen readers
  document.body.appendChild(back);
  document.addEventListener("keydown", onKey);
  // Move focus into the modal: first focusable control, else the dialog container. preventScroll,
  // because in a fixed-height dialog the body is a scroller and focusing its first input made the
  // browser scroll that input into view — which pushed the field's own label off the top edge the
  // moment the dialog opened.
  // The first FIELD gets focus (typing can start at once); a dialog without fields focuses its first
  // control other than ×, then the dialog itself.
  const fieldsFirst = focusables(m).filter(n => !n.classList.contains("x"));
  (fieldsFirst.find(n => n.matches("input, select, textarea")) || fieldsFirst[0] || m).focus({ preventScroll: true });
  // Route every existing back.remove() call site through close() so they also
  // detach the keydown listener and restore focus (close() de-dupes; the native
  // removal happens via domRemove inside close). back.close is an explicit alias.
  back.remove = close;
  back.close = close;
  // back.dismiss is the user's close (asks about unsaved edits); back.markClean forgets edits that
  // were saved without closing the dialog.
  back.dismiss = userClose;
  back.markClean = () => { dirty = false; };
  return back;
}

/* ---------- share / QR / subscription ---------- */

// checkEndpointConfig validates ONE connection's config server-side (the generator + `sing-box check`,
// scoped to that endpoint) without touching the live setup — the per-connection replacement for the
// old Share/QR export. Mirrors testEndpoint's button UX; the server error text carries the reason.
async function checkEndpointConfig(e, btn) {
  if (btn && btn.hasAttribute("disabled")) return; // guard against repeated concurrent checks
  const label = btn ? btn.textContent : "";
  // "Checking", not "Testing": this validates the configuration, it sends no traffic. The two row
  // actions ask different questions and used to announce themselves identically.
  if (btn) { btn.setAttribute("disabled", "true"); btn.textContent = t("Checking…"); }
  try {
    const r = await api.post("/api/endpoints/" + encodeURIComponent(e.id) + "/check", {});
    if (r && r.ok) {
      // A pass from the generator alone is a much weaker statement than one from the engine, and
      // both used to render as a bare "OK" — on a router with no sing-box every connection passed.
      const weak = r.checked_by === "generator";
      // A native connection is not checked by the engine at all (pbr routes it), so saying
      // "configuration is valid" here claimed a verdict sing-box never gave — and could not give:
      // it exits 0 on a bind_interface that does not exist. Name what was actually verified.
      const msg = weak
        ? t("settings accepted, but sing-box is not installed here so the configuration itself was not checked")
        : r.checked_by === "interface"
          ? t("interface {0} exists — that is all a native connection has to check", r.iface || "?")
          : t("sing-box accepts it; certificates and the server are checked only when it connects");
      toast((e.name || e.id) + ": " + msg, weak ? "info" : "ok");
    } else toast((e.name || e.id) + ": " + ((r && r.error) ? t(r.error) : t("config invalid")), "err");
  } catch (err) { toast(err.message, "err"); }
  finally { if (btn) { btn.removeAttribute("disabled"); btn.textContent = label; } }
}


// olcRTC was removed (its project ended); a connection saved by an older build still opens in
// manualForm, which says so, and cannot be created or enabled. AnyTLS is supported end-to-end by the importer, model and sing-box generator.
const PROTOCOLS = ["vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "anytls", "snell", "openvpn", "openconnect", "ssh", "wireguard", "amneziawg", "socks", "http"];
const SS_METHODS = ["aes-256-gcm", "aes-128-gcm", "chacha20-ietf-poly1305", "2022-blake3-aes-256-gcm", "2022-blake3-aes-128-gcm", "2022-blake3-chacha20-poly1305"];

function connectionProtocolRequirementIDs(proto) {
  if (proto === "wireguard" || proto === "amneziawg") {
    return ["native.operation." + proto + ".create", "native.operation." + proto + ".remove"];
  }
  return ["engine.singbox", "protocol." + proto];
}





// REALITY_FRONTS — known-good, globally-reachable TLS-1.3 sites that make sensible Reality
// camouflage destinations. Offered as SNI suggestions ONLY when security=reality (a plain-TLS
// SNI must be the server's own domain). Starting points — the Check button verifies each is
// reachable + TLS 1.3 from the router's vantage before saving.
const REALITY_FRONTS = ["www.microsoft.com", "www.cloudflare.com", "www.apple.com", "dl.google.com", "www.amazon.com", "aws.amazon.com", "www.bing.com"];

// The daemon ships a richer, single-source curated catalog (model.RealityDests via GET
// /api/reality/dests) — more entries, each with a human label — so the picker stays maintained in
// ONE place (Go) instead of drifting from this list. Fetched once + cached; until it loads (or
// forever, on an old/offline daemon) the datalist falls back to the built-in REALITY_FRONTS above,
// so the picker always works. label = the vendor name (a proper noun — no i18n needed).
let REALITY_DESTS_CACHE = null;

// realityFrontOptions builds the datalist <option>s: the server catalog (value=host, label=name)
// when loaded, else the built-in REALITY_FRONTS hostnames.
function realityFrontOptions() {
  if (REALITY_DESTS_CACHE && REALITY_DESTS_CACHE.length) {
    return REALITY_DESTS_CACHE.map(d => el("option", { value: d.host, label: d.name || d.host }));
  }
  return REALITY_FRONTS.map(d => el("option", { value: d }));
}





// fInputValidated — an input with an inline format indicator. validate(trimmedValue) returns ""
// (ok) or a short error; an EMPTY field never errors (the Reality fields are unused for plain
// TLS). Keeps the input id so collect()'s g(id) is unchanged.
// The field validates as you type AND records the verdict where a save path can find it.
//
// Recording it is the point. Every one of these fields drew a red "✗ not a valid x25519 key" and then
// let Save write the value anyway: the form knew, said so, and did not act on what it knew. Measured
// on a freshly imported Reality link whose public key was 3 characters — saved, stored, and the Apply
// preflight has no opinion about key material, so the next thing to notice would be the tunnel not
// coming up. `data-invalid` carries the reason so the refusal can name the field instead of making
// the operator hunt for the red mark.
function fInputValidated(id, label, value, ph, validate) {
  const input = el("input", { type: "text", id, value: value != null ? String(value) : "", placeholder: ph || "" });
  const result = el("span", { class: "hint", style: "margin-left:8px" });
  const run = () => {
    const v = (input.value || "").trim();
    const err = v ? validate(v) : "";
    result.textContent = err ? "✗ " + err : "";
    result.style.color = err ? "var(--err)" : "";
    input.dataset.invalid = err ? "1" : "";
    input.dataset.invalidLabel = err ? label : "";
    input.dataset.invalidWhy = err || "";
  };
  input.addEventListener("input", run);
  run();
  return el("div", { class: "field" }, el("label", {}, label),
    el("div", { class: "row", style: "display:flex;align-items:center;gap:8px;flex-wrap:wrap" }, input, result));
}

// fSniCheck is the SNI field (used by the vless tls/reality branch AND hysteria2/tuic)
// with a "Check" button that probes the entered SNI from the router's vantage:
// TCP-reachable + speaks TLS + negotiates TLS 1.3. Reality borrows a real public
// TLS 1.3 site's SNI as camouflage, so an unreachable/non-TLS/TLS-1.2 dest silently
// breaks the connection — this surfaces it before saving. Additive; the input keeps id
// so collect()'s g("f-sni") is unchanged.
function fSniCheck(id, label, value) {
  const input = el("input", { type: "text", id, value: value != null ? String(value) : "" });
  const result = el("span", { class: "hint", style: "margin-left:8px" });
  const btn = el("button", { class: "btn btn-sm", type: "button" }, t("Check"));
  btn.addEventListener("click", async () => {
    const host = (input.value || "").trim();
    if (!host) { toast(t("Enter an SNI to check"), "err"); return; }
    const prev = btn.textContent;
    btn.disabled = true; btn.textContent = t("Checking…");
    result.textContent = "";
    result.style.color = "";
    try {
      const r = await api.post("/api/probe/tls", { host });
      if (!r.reachable) {
        result.style.color = "var(--err)";
        result.textContent = t("✗ unreachable: {0}", r.error || t("no response"));
      } else if (r.tls13) {
        result.style.color = "var(--ok)";
        result.textContent = t("✓ reachable · TLS 1.3");
      } else {
        result.style.color = "var(--warn)";
        result.textContent = t("reachable, but TLS {0} (Reality needs 1.3)", r.version || "1.2");
      }
    } catch (e) {
      result.style.color = "var(--err)";
      result.textContent = t("✗ check failed: {0}", e.message || String(e));
    } finally {
      btn.disabled = false; btn.textContent = prev;
    }
  });
  return el("div", { class: "field" },
    el("label", {}, label),
    el("div", { class: "row", style: "display:flex;align-items:center;gap:8px;flex-wrap:wrap" }, input, btn, result));
}

// Map a raw importer/parser error (e.g. `unsupported scheme ""`) to a friendly category, with an
// expandable Technical details section + recovery actions. The pasted link (which may hold secrets)
// is never shown — only the parser's own message goes into the details.
// redactSecrets masks credential-like material in a raw error string before it is shown in
// "Technical details" or copied to the clipboard: URL userinfo (the uuid/password before @),
// full UUIDs, and long base64/key-ish runs. The user pasted their own link, but the details
// end up in screenshots and support logs — never echo whole secrets back. Over-redaction is
// safe here (it is a diagnostics box, not the data path).
function redactSecrets(raw) {
  let s = String(raw == null ? "" : raw);
  // URL userinfo (user:pass@host, trojan://pass@host, ss://method:pass@host): keep a short
  // recognizable prefix, redact the rest. NO length floor now, so SHORT passwords are covered too
  // (the old {5,} let a short trojan/ss password through verbatim).
  s = s.replace(/(\w[\w+.-]*:\/\/)([^/@\s]+)@/g, (m, p, u) => p + u.slice(0, 3) + "…@");
  // Secret-bearing QUERY params in a share link (?password=…&token=…&psk=…&secret=…&auth=…),
  // redacted regardless of value length — the backend can echo a parsed link back inside an error,
  // and these short values slipped past the >=20-char long-token rule below.
  s = s.replace(/([?&](?:pass(?:word)?|pwd|psk|secret|token|auth|servicename|obfs(?:-?password)?)=)([^&\s#]+)/gi,
    (m, k, v) => k + v.slice(0, 2) + "…");
  // UUIDs (VLESS / VMess / TUIC ids).
  s = s.replace(/\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b/g, u => u.slice(0, 4) + "…");
  // Long opaque tokens / base64 blobs.
  s = s.replace(/\b[A-Za-z0-9+/=_-]{20,}\b/g, r => r.slice(0, 4) + "…" + r.slice(-2));
  return s;
}





/* ---------- apply ----------
 * POST /api/apply {save, rev, ack}. The ONLY thing pinned is `rev`, the desired-configuration
 * revision the review panel showed (docs/APPLY_REDESIGN.md in the development repository). Every refusal names its cause and its
 * consequence, and each one gets its own treatment here:
 *   409 REV_STALE     → the panel re-renders from the plan the server sent, with a notice; click again
 *   409 ACK_REQUIRED  → the panel re-opens with the checkboxes, first unchecked one focused
 *   422 BLOCKED       → the panel re-opens with the blocking findings highlighted; retrying cannot help
 *   400 INVALID_CONFIG→ #apply-error with the tool's actual message; Review, no Retry
 *   500 APPLY_FAILED  → #apply-error with cause/stage + whether the previous state was restored; Retry
 *   503 BUSY / no answer / timeout → #apply-error + Retry, and the browser follows GET /api/apply/status
 *                       until in_progress is false, then refreshes the state
 * A success is never claimed unless the server said applied:true.
 */
// Phased progress for the multi-second Apply. The POST only returns at the very end, so on a slow
// A53 the button text would otherwise freeze for 3-30 s at the moment of peak user anxiety. The
// server's own stage (state.applyStage, polled by applyConfig) is shown when it says one; until
// then honest timer hints that mirror the real sequence, plus a live elapsed counter — never
// claiming "done" until the promise resolves. Returns a stop() fn.
function applyProgress(btn) {
  const phases = [
    [0,    t("Checking…")],
    [1200, t("Reloading…")],
    [3800, t("Applying routing…")],
    [7000, t("Finishing…")],
  ];
  const started = Date.now();
  const paint = () => {
    const dt = Date.now() - started;
    let label = phases[0][1];
    for (const [ms, txt] of phases) { if (dt >= ms) label = txt; }
    if (state.applyStage) label = applyStageText(state.applyStage) + "…";
    const secs = dt >= 2000 ? " " + Math.round(dt / 1000) + "s" : "";
    btn.textContent = "";
    btn.appendChild(el("span", { class: "spin", "aria-hidden": "true" }));
    btn.appendChild(document.createTextNode(" " + label + secs));
  };
  paint();
  const iv = setInterval(paint, 500);
  return () => clearInterval(iv);
}

function hideApplyError() {
  const b = $("#apply-error");
  if (b) { b.style.display = "none"; b.innerHTML = ""; delete b.dataset.kind; }
}
// switchOnFromCard is the failure card's "Apply and switch routing on" (U-F5). The card can outlive
// its moment: with routing back on, or no reviewed plan, the click would apply every pending change
// as a Test without the Review dialog. Then it opens Review instead and says why.
function switchOnFromCard(save) {
  hideApplyError();
  const r = state.applyState && state.applyState.routing;
  if ((r && r.enabled) || !reviewedPlan) {
    if (r && r.enabled) toast(t("Routing is already on. Review the pending changes before you apply them."), "info");
    openReviewChanges();
    return;
  }
  applyConfig(!!save, { switchOn: true });
}
// showApplyError renders the persistent failure card under the topbar. `spec`:
//   title, message      — what happened (the server's own words where it has them)
//   detail              — tool output tail / cause, shown verbatim in a <pre> (never a toast)
//   note                — the consequence ("the previous configuration was restored")
//   retry (bool), save  — offer Retry only where retrying can help; it re-runs applyConfig(save)
//   switchOn (bool)     — routing is switched off: offer to apply the saved configuration as the
//                         switch-on (applyConfig(save, {switchOn}); server/applyoff.go)
//   review (bool)       — offer "Review changes"
//   diag (bool)         — offer "Open Diagnostics"
function showApplyError(spec) {
  const b = $("#apply-error");
  spec = spec || {};
  const msg = spec.message || "";
  if (!b) { toast(t("Apply failed: {0}", msg), "err"); return; }
  b.style.display = "block"; b.innerHTML = "";
  b.dataset.kind = spec.kind || "";
  const acts = el("div", { class: "acts ae-acts" });
  if (spec.switchOn) acts.appendChild(el("button", { class: "btn btn-primary btn-sm", type: "button", onclick: () => switchOnFromCard(spec.save) }, t("Apply and switch routing on")));
  if (spec.retry) acts.appendChild(el("button", { class: "btn btn-primary btn-sm", type: "button", onclick: () => { hideApplyError(); applyConfig(!!spec.save); } }, t("Retry")));
  if (spec.review !== false) acts.appendChild(el("button", { class: "btn btn-sm", type: "button", onclick: () => { hideApplyError(); openReviewChanges(); } }, t("Review changes")));
  if (spec.diag) acts.appendChild(el("button", { class: "btn btn-ghost btn-sm", type: "button", onclick: () => { location.hash = "#diagnostics"; } }, t("Open Diagnostics")));
  b.appendChild(el("div", { class: "card ae-card" },
    el("div", { class: "row-between ae-head" },
      el("b", {}, spec.title || t("Apply failed")),
      a11yClick(el("div", { class: "x ae-x" }, "×"), () => hideApplyError(), t("Close"))),
    msg ? el("div", { class: "ae-msg" }, msg) : null,
    spec.detail ? el("pre", { class: "code ae-detail" }, String(spec.detail)) : null,
    spec.note ? el("div", { class: "hint ae-note" }, spec.note) : null,
    acts.childNodes.length ? acts : null));
}

// applyPostTimeoutMs bounds how long the browser waits for POST /api/apply before treating the
// router as not answering. An Apply legitimately runs `sing-box check`, reads the NDM running
// config and settles the core, so this is generous; the browser then follows the server's own
// status instead of guessing.
let applyPostTimeoutMs = 90000;
let _applyWatch = null; // interval while the browser follows a server-side Apply it did not start, or lost the answer of
// watchServerApply follows GET /api/apply/status until the server says no Apply is in progress —
// used after a timeout/BUSY/network failure ("the apply may still be running") and by checkFailsafe
// when a reloaded page finds an Apply already running. Ends by refreshing the authoritative state.
function watchServerApply(onDone) {
  if (_applyWatch) return;
  let ticks = 0;
  const tick = async () => {
    let st;
    try { st = await api.get("/api/apply/status"); }
    catch (_) { if (++ticks > 200) { clearInterval(_applyWatch); _applyWatch = null; } return; } // keep watching through a blip, not forever
    if (st && st.in_progress) {
      state.applyStage = st.stage || "";
      if (state.applyPhase !== "applying") setApplyPhase("applying"); else renderApplyBanner();
      return;
    }
    clearInterval(_applyWatch); _applyWatch = null;
    if (state.applyPhase === "applying") { state.applyPhase = ""; state.applyStage = ""; renderApplyBanner(); }
    await refreshApplyState();
    checkFailsafe();
    if (onDone) onDone();
  };
  _applyWatch = setInterval(tick, 1500);
  tick();
}

async function applyConfig(save, opts) {
  const btn = $("#applybtn");
  if (applyInFlight) { toast(t("Apply in progress — finish it first"), "err"); return; } // block re-entry so two /api/apply POSTs can't race + one's finally can't clear applyInFlight while the other runs
  save = !!save;
  const plan = reviewedPlan;
  // The panel's checked boxes; pre-checked (persisted) ones ride along too, which the server merges
  // harmlessly. Sent every time, so a required finding acknowledged here is not asked about again.
  const payload = { save, rev: plan && plan.rev ? String(plan.rev) : "", ack: [...ackedFindings] };
  // Routing switched off: the operator chose to apply the saved configuration as the switch-on. The
  // server switches routing on only if the Apply works; otherwise it stays off with the reason.
  const switchOn = !!(opts && opts.switchOn);
  if (switchOn) payload.switch_on = true;
  const pendingBefore = _backendPending; // only an Apply clears "pending" — the one signal that a lost answer still succeeded
  const label = btn ? btn.textContent : "";
  if (btn) {
    btn.hidden = false;
    btn.setAttribute("disabled", "true");
    btn.setAttribute("aria-busy", "true");
    btn.classList.remove("dirty"); // spinner replaces the dirty dot while working
    btn.classList.add("working");
  }
  const stop = btn ? applyProgress(btn) : () => {};
  applyInFlight = true; // freeze staging toggles until this Apply settles (see the guards in toggleEndpoint/toggleRoutingList/dnsToggleRow)
  state.applyStage = "";
  setApplyPhase("applying");
  hideApplyError();
  // While the POST is out, the server reports which plane it is on; that is the banner's progress.
  const stagePoll = setInterval(async () => {
    try {
      const st = await api.get("/api/apply/status");
      if (st && applyInFlight && state.applyPhase === "applying") { state.applyStage = st.stage || ""; renderApplyBanner(); }
    } catch (_) { /* a status blip says nothing about the apply */ }
  }, 1500);
  let timedOut = false;
  try {
    const post = api.post("/api/apply", payload);
    post.catch(() => {}); // a late rejection after the timeout below must not surface as unhandled
    const r = await Promise.race([
      post,
      new Promise((_, rej) => setTimeout(() => {
        timedOut = true;
        const e = new Error(t("The router did not answer; the apply may still be running.")); e.data = { code: "TIMEOUT" }; rej(e);
      }, applyPostTimeoutMs)),
    ]);
    if (!r || r.applied !== true) {
      const e = new Error(t("Apply result could not be verified.")); e.data = { code: "UNVERIFIED", body: r }; throw e;
    }
    ackedFindings.clear(); // acknowledged findings are persisted server-side now
    if (r.ok === false) {
      // Applied, but a soft problem remains (a plugin did not start). Not a refusal and not a
      // success either: the banner lists what and how to fix it, and stays until the next Apply.
      state.applyProblems = Array.isArray(r.problems) ? r.problems : [];
      setApplyPhase("failed-attention");
      toast(t("Applied, but a component needs attention — see the banner."), "err");
    } else {
      // A Test is announced by its banner alone (countdown, Keep, Extend, Roll back): a green
      // "applied successfully" next to it said the opposite of "not kept yet" (B-A6).
      if (save) { toast(t("Applied & saved"), "ok"); setApplyPhase("applied", 3500); }
      else setApplyPhase("");
    }
    (r.warnings || []).forEach(w => { if (w) toast(String(w), "info"); });
    if (save) hideFailsafeBanner();
    else if (r.failsafe && r.failsafe.pending) startFailsafeBanner({ afterTest: true });
    else checkFailsafe();
    await refreshApplyState(); // backend truth — clears "pending" only if the backend confirms the apply
    repaintExits(); // an apply is exactly when the user looks at the list to see the change landed
    afterFix("apply");
  } catch (e) {
    const code = (e && e.data && e.data.code) || "";
    const data = (e && e.data) || {};
    const msg = (e && e.message) || "";
    if (code === "REV_STALE") {
      // Information, not an error: the desired configuration moved since the panel was opened. The
      // server sent the current plan; show it with a notice and let the user click again.
      setApplyPhase("");
      toast(t("The configuration changed while you were reviewing — check the updated list and apply again."), "info");
      openReviewChanges({ plan: data.plan, notice: "stale" });
    } else if (code === "ACK_REQUIRED") {
      setApplyPhase("");
      toast(t("Confirm the warnings in the review before applying."), "err");
      openReviewChanges({ findings: data.findings, notice: "ack", focusAck: true });
    } else if (code === "BLOCKED") {
      setApplyPhase("");
      toast(t("This router cannot execute part of this configuration — nothing was applied."), "err");
      openReviewChanges({ findings: data.findings, notice: "blocked" });
    } else if (code === "INVALID_CONFIG") {
      setApplyPhase("failed");
      toast(t("The configuration was rejected — nothing was applied."), "err");
      showApplyError({ title: t("The configuration was rejected"), message: msg, detail: data.detail,
        note: data.remedy || t("Fix the configuration and apply again — retrying as-is cannot help."), review: true });
    } else if (code === "APPLY_FAILED" && switchOn) {
      // The switch-on Apply failed: what it installed was removed and routing stays off (the
      // daemon's message says so); the committed configuration was never running to be restored.
      setApplyPhase("failed");
      toast(t("Apply failed: {0}", msg), "err");
      showApplyError({ title: t("Apply failed"), message: (data.stage ? t("Stage: {0}", applyStageText(data.stage)) + " — " : "") + msg,
        detail: data.detail, note: data.remedy || "", switchOn: true, save, review: true, diag: data.rolled_back !== true });
    } else if (code === "APPLY_FAILED") {
      setApplyPhase("failed");
      toast(t("Apply failed: {0}", msg), "err");
      const restored = data.rolled_back === true;
      showApplyError({ title: t("Apply failed"), message: (data.stage ? t("Stage: {0}", applyStageText(data.stage)) + " — " : "") + msg,
        detail: data.detail,
        note: restored ? t("The previous configuration was restored.") : t("The previous configuration was NOT restored — check Diagnostics."),
        retry: true, save, review: true, diag: !restored });
    } else if (code === "ROUTING_OFF") {
      // Not a failure: nothing was touched. Switching on restores the LAST APPLIED configuration, which
      // may be the very one that cannot run any more; applying the saved one is the other way on.
      setApplyPhase("");
      toast(msg, "info");
      showApplyError({ kind: "routing-off", title: t("Routing is switched off"),
        note: t("Apply and switch routing on applies the saved configuration and switches routing on only if it works; otherwise routing stays off."),
        switchOn: true, save, review: true });
    } else if (code === "BUSY") {
      setApplyPhase("applying");
      toast(t("The router is busy — another apply is still running."), "err");
      showApplyError({ title: t("The router is busy"), message: t("Another apply is still running on the router. Wait for it to finish, then retry."), retry: true, save, review: false });
      watchServerApply();
    } else if (code === "TIMEOUT" || isNetworkError(e)) {
      // The router did not answer. The apply may be running, finished, or never have arrived — the
      // status endpoint is the only honest source, so follow it rather than guess.
      setApplyPhase("applying");
      toast(t("The router did not answer; the apply may still be running."), "err");
      showApplyError({ title: t("No answer from the router"), message: t("The router did not answer; the apply may still be running."), retry: true, save, review: false });
      // When the server is done and the pending flag it owns has flipped, the apply went through
      // after all; otherwise the card (with Retry) stays — a lost answer is never turned into a claim.
      watchServerApply(() => { if (pendingBefore && !_backendPending) { hideApplyError(); setApplyPhase("applied", 3500); } });
    } else {
      // Anything else (a bare 500, an auth refusal, an unverifiable 200): the previous configuration
      // is still active as far as we know; say what the server said and offer to try again.
      setApplyPhase("failed");
      toast(t("Apply failed: {0}", msg), "err");
      showApplyError({ title: t("Apply failed"), message: msg, detail: data.detail, retry: true, save, review: true });
    }
    if (!timedOut && code !== "BUSY") { try { await refreshApplyState(); } catch (_) {} }
  } finally {
    clearInterval(stagePoll);
    applyInFlight = false;
    stop();
    if (btn) {
      btn.classList.remove("working");
      btn.removeAttribute("aria-busy");
      btn.removeAttribute("disabled");
      btn.textContent = label;
    }
    try { reflectDirty(); } catch (e) {} // restore the pending state of the button/banner
  }
}

/* ---------- fail-safe (Test) window ----------
 * "Test safely" applies without saving and arms the connectivity fail-safe: the router pings its
 * target every 15 s; unreachable for 45 s → automatic rollback (→ reboot as a last resort); the keep
 * window ending without Keep → automatic rollback too, healthy or not (wave 5, Junos "commit
 * confirmed"). The banner polls GET /api/apply/status every 1.5 s, counts down, and offers Keep &
 * Save (POST /api/apply/confirm), Extend (POST /api/apply/extend) and Roll back (POST
 * /api/apply/rollback). Terminal phases are announced once the window closes; a timeout rollback
 * as "Test expired — changes rolled back".
 */
let failsafeTimer = null;
// Bumped by every start and hide. A poll that was already in flight when Keep & Save hid the banner
// answers with the pre-Keep status; without this check it repainted the banner after the hide, and
// with the timer gone nothing ever removed it (seen over a 250 ms tunnel to the Keenetic).
let failsafeGen = 0;
function startFailsafeBanner(opts) {
  if (failsafeTimer) clearInterval(failsafeTimer);
  const gen = ++failsafeGen;
  let sawPending = false; // terminal toasts belong to a window this banner watched close, not to a reload
  // Right after a Safe Test answered "pending", a status read can still predate the armed window (or
  // land while the Apply finishes). For a few seconds such a read is shown as "starting", never as
  // "no automatic rollback" (wave 7 re-check of the first-seconds flash).
  const graceUntil = opts && opts.afterTest ? Date.now() + 6000 : 0;
  const poll = async () => {
    let st;
    try { st = await api.get("/api/apply/status"); } catch (_) { return; } // a failing poll must not drop the banner — it holds the only controls the user has
    if (gen !== failsafeGen) return;
    if (!st || typeof st !== "object") return;
    if (!st.pending && !sawPending && Date.now() < graceUntil) {
      renderFailsafeBanner(Object.assign({}, st, { pending: undefined, phase: "starting" }));
      return;
    }
    if (!st.pending) {
      const closed = sawPending;
      sawPending = false;
      if (closed) {
        // A keep window that ended without Keep rolled back by design (commit confirmed): say so
        // once, in place of the banner, rather than as an outage.
        if (st.phase === "rolled_back" && st.reason === "timeout") { refreshApplyState(); showFailsafeExpired(st); return; }
        if (st.phase === "rolled_back") toast(t("Connectivity lost — config rolled back."), "err");
        else if (st.phase === "rollback_failed") toast(t("Connectivity lost AND the rollback failed — {0}", st.last_error || t("restore the config manually")), "err");
        else if (st.phase === "reboot") toast(t("Fail-safe couldn't restore connectivity (escalated to reboot)."), "err");
        else if (st.phase === "live_unsaved") toast(t("Config is live but not saved. Use Apply & Save to keep it after a reboot."), "info");
        refreshApplyState();
      }
      // The window closing is not always the Test ending: after a failed rollback, or with no window
      // at all (the daemon restarted during the Test), it still runs unsaved and Keep & Save / Roll
      // back are the only way out. Issue #1: hiding the banner here left a TESTING badge with no
      // controls anywhere.
      if (st.window_open) { renderFailsafeBanner(st); return; }
      hideFailsafeBanner();
      if (!closed) refreshApplyState();
      return;
    }
    sawPending = true;
    renderFailsafeBanner(st);
  };
  poll();
  failsafeTimer = setInterval(poll, 1500);
}
function hideFailsafeBanner() {
  failsafeGen++;
  if (state.testWindow) { state.testWindow = null; reflectDirty(); }
  const b = $("#failsafe-banner");
  if (!b) { if (failsafeTimer) { clearInterval(failsafeTimer); failsafeTimer = null; } return; }
  b.style.display = "none"; b.innerHTML = "";
  if (failsafeTimer) { clearInterval(failsafeTimer); failsafeTimer = null; }
}

/* ---------- DNS ---------- */
// The DNS plane is edited as a whole object and PUT to /api/dns on every change (staged in the store;
// the global Apply then regenerates + activates it). It is FAILOVER-AWARE: a resolver's detour is a
// failover group, so DNS rides the tunnel while a VPN tier is up (the ISP sees nothing) and falls to
// encrypted DoH over the raw WAN when every tier is down (the query stays encrypted — DNS never goes
// dark). See docs/DNS_SECTION.md in the development repository for the "hide while we can, degrade
// gracefully" model.
let dnsState = null;
let dnsRev = null;
const DNS_NET_TYPES = ["https", "tls", "quic", "h3", "udp", "tcp"];
const DNS_ENC_TYPES = ["https", "tls", "quic", "h3"];
const DNS_TYPE_LABEL = { https: "DoH (HTTPS)", tls: "DoT (TLS)", quic: "DoQ (QUIC)", h3: "DoH3", udp: L("Plain (UDP)"), tcp: L("Plain (TCP)"), local: L("Local (device resolver)"), fakeip: "FakeIP" };
const DNS_TYPE_BADGE = { https: "DoH", tls: "DoT", quic: "DoQ", h3: "DoH3", udp: "Do53", tcp: "Do53", local: L("Local"), fakeip: "FakeIP" };


// 11 function(s) for the dns page now live in web/dist/page-dns.js,
// loaded on demand by loadChunk(). See PAGES.dns.chunk.


async function dnsPut() {
  const r = await api.put("/api/dns", dnsState, dnsRev == null ? undefined : { "If-Match": String(dnsRev) });
  if (r && r.rev != null) dnsRev = r.rev;
  return r;
}

// orderControls renders the position number plus move-up/move-down for a list whose ORDER decides
// behaviour. sing-box takes the first matching rule and the generator emits them in array order, so
// position is not presentation — it is the rule's meaning. The lists used to show neither.
//
// `label` names the object in each button's accessible name, because "Move up" repeated down a list
// is the same defect the row actions had.
function orderControls(i, total, label, onMove) {
  const btn = (dir, glyph, word) => {
    const at = dir < 0 ? i === 0 : i === total - 1;
    const b = el("button", {
      class: "btn btn-sm ord-btn", type: "button",
      "aria-label": word === "up" ? t("Move {0} up (position {1} of {2})", label, i + 1, total) : t("Move {0} down (position {1} of {2})", label, i + 1, total),
      onclick: () => onMove(i, i + dir),
    }, glyph);
    // already at the end it would move to; data-ord-end lets a batch-mode lock that disables and
    // re-enables row buttons (dnsRuleBulkBar) put this one back as disabled, not as live.
    if (at) { b.setAttribute("disabled", "true"); b.setAttribute("data-ord-end", ""); }
    return b;
  };
  return el("div", { class: "ord" },
    el("span", { class: "ord-n", title: t("Evaluation order — the first rule that matches wins") }, String(i + 1)),
    btn(-1, "↑", "up"),
    btn(+1, "↓", "down"));
}

// moveInArray returns a copy with the item at `from` placed at `to`. Out-of-range moves are a no-op
// rather than an error: the buttons at the ends are disabled, and a stray call must not corrupt order.
function moveInArray(arr, from, to) {
  if (to < 0 || to >= arr.length || from === to) return arr.slice();
  const out = arr.slice();
  const [item] = out.splice(from, 1);
  out.splice(to, 0, item);
  return out;
}

async function renderDNS(view) {
  await loadProfile();
  let resp;
  try { resp = await api.get("/api/dns"); }
  catch (e) { view.appendChild(el("div", { class: "card" }, el("div", { class: "hint" }, t("DNS API unavailable: "), errNode(e.message)))); return; }
  // When DNS is not yet managed the endpoint still returns a secure-default TEMPLATE (for the "Apply
  // secure defaults" prefill), but the page starts EMPTY so "not managed yet" isn't contradicted by a
  // list of resolvers that don't actually exist — the template is loaded on demand via ?template=1.
  const configured = !!(resp && resp.configured);
  // Unconfigured seed uses enabled:false so the "Enable DNS management" toggle reads OFF, matching the
  // "DNS is not managed yet" empty state (off = the router's own resolver). Enabling the toggle or
  // clicking "Secure defaults" (which replaces dnsState from the server template) turns management on.
  dnsState = (configured && resp && resp.dns) ? resp.dns : { enabled: false, servers: [], rules: [] };
  // The version this plane was read at. Every write echoes it back so the daemon can refuse a write
  // that was based on settings somebody else has since changed - the DNS plane is submitted whole,
  // so a blind write would erase the other change rather than conflict with it.
  dnsRev = (resp && resp.rev != null) ? resp.rev : null;
  dnsState.servers = dnsState.servers || [];
  dnsState.rules = dnsState.rules || [];

  const secureDefaults = (cls) => el("button", { class: cls, title: t("One-click encrypted DoH via the tunnel + local for in-country, leak-proof"), onclick: applyDNSSecureDefaults }, t("Secure defaults"));
  view.appendChild(el("div", { class: "block-head dns-head" },
    el("div", { class: "desc" }, t("Hides your lookups from the provider and keeps DNS working when a tunnel goes down.")),
    el("div", { class: "side" }, dnsFilterBox(view))));

  if (!configured) {
    view.appendChild(el("div", { class: "card dns-unmanaged" },
      el("div", { class: "hint" },
        t("DNS is not managed by WayHop yet — the router's own resolver answers lookups. Click “Secure defaults” for one-click encrypted, failover-aware DNS, or add resolvers manually.")),
      el("div", { class: "acts" }, secureDefaults("btn btn-primary"))));
  }

  // One read serves both the query path and the adopted-stack card. It is also what decides whether
  // the runtime half of the path can be stated at all: a null here is "not measured", never "clean".
  let nat = null;
  try { nat = await api.get("/api/dns/native"); } catch (_) { nat = null; }

  // The measured check leads; the plane notice and the controls below explain what it measured.
  view.appendChild(dnsCheckCard(view, nat));
  view.appendChild(dnsFastCard(view, nat));
  const plane = dnsPlaneNotice(nat);
  // The path leads the controls that shape it, which are only worth reading once its shape is known.
  const qp = (configured || dnsState.servers.length) ? dnsQueryPath(nat, !!(resp && resp.tun)) : null;
  // The router's OWN native DNS stack (dnsmasq + DoH), if WayHop is running on a router that has one —
  // an adopted view so there's no hidden second config, and on KeeneticOS the editor of its upstreams.
  const nativeCard = (nat && nat.available && nat.native) ? dnsNativeCard(nat) : null;
  // All three are one "Query path" section now (dnsPathSection): a step diagram, then the parts.
  const pathSec = dnsPathSection(nat, plane, qp, nativeCard);
  if (pathSec) view.appendChild(pathSec);

  // Global toggles + strategy.
  const g = el("div", { class: "card", id: "dns-toggles" });
  g.appendChild(el("div", { class: "card-head" }, el("div", { class: "card-title" }, t("Settings"))));
  const togs = el("div", { class: "dns-tog-grid" });
  g.appendChild(togs);
  togs.appendChild(dnsToggleRow(t("Enable DNS management"), "enabled", t("On: the resolvers and rules below answer lookups. Off: the router's own resolver answers them.")));
  togs.appendChild(dnsToggleRow(t("Leak protection (encrypted-only)"), "leak_proof", t("Only encrypted resolvers are allowed, so the provider cannot read lookups even without a tunnel.")));
  const serveClientsRow = dnsToggleRow(t("Answer clients through these encrypted resolvers"), "serve_clients",
    t("Home devices get answers through these resolvers after Apply. On a router with a chain, add WayHop's resolver to it, with the tunnel rows behind."));
  serveClientsRow.id = "dns-serve-clients";
  togs.appendChild(serveClientsRow);
  togs.appendChild(dnsToggleRow(t("FakeIP domain routing"), "fakeip", t("Synthetic IPs so domain rules match reliably. Requires gateway/TUN mode; ignored in fast/mixed mode.") + " " +
    t("Turning it on also turns on the separate DNS cache it needs; turning it off puts that cache back.")));
  // The page states, at the top of the query path, that a device with its own resolver walks past
  // every row below it — and until now could do nothing about it. These two are that answer, and they
  // are two clicks: the first catches plain DNS, the second makes a hardcoded ENCRYPTED resolver fall
  // back to plain DNS so the first one catches it too.
  togs.appendChild(dnsToggleRow(t("Intercept clients' DNS"), "intercept",
    t("Answers every device's plain DNS here, so one with a hardcoded 8.8.8.8 follows your rules too.")));
  togs.appendChild(dnsToggleRow(t("Break hardcoded encrypted resolvers"), "intercept_reject_encrypted",
    t("Refuses DoT and well-known DoH addresses, so such devices fall back to plain DNS and get intercepted. DoH to other hosts cannot be caught."),
    { key: "intercept", reason: t("Turn on interception first: without it, nothing catches the plain lookups these devices fall back to.") }));
  // "" (no strategy written: the core asks for both families) was shown as Prefer IPv4 and, once
  // changed, could not be chosen again; it is an option of its own.
  const stratWords = { "": t("Default (the core decides)"), prefer_ipv4: t("Prefer IPv4"), ipv4_only: t("IPv4 only"), prefer_ipv6: t("Prefer IPv6"), ipv6_only: t("IPv6 only") };
  const strat = el("select", { id: "dns-strategy" }, ...Object.keys(stratWords).map(s => el("option", { value: s }, stratWords[s])));
  strat.value = dnsState.strategy || "";
  strat.onchange = () => { dnsState.strategy = strat.value; saveDNS(t("strategy → {0}", stratWords[strat.value])).then(ok => { if (ok) paintPendingMarks("dns:dns:Strategy"); }); };
  togs.appendChild(el("div", { class: "field dns-tog-field" }, el("label", { for: "dns-strategy" }, t("IP strategy"), pendingMark("dns:dns:Strategy")), strat,
    el("div", { class: "hint" }, t("IPv4 only suits tunnels without IPv6: DNS cannot leak over v6 then."))));
  view.appendChild(g);

  // Resolvers (with the default-resolver picker as a footer, so it's one coherent card).
  const sc = el("div", { class: "card", id: "dns-resolvers" });
  sc.appendChild(el("div", { class: "card-head" },
    el("div", { class: "card-title" }, t("Resolvers")),
    el("div", { class: "acts" },
      el("button", { class: "btn btn-sm", title: t("Preview the generated sing-box dns block"), onclick: previewDNS }, t("Preview {0}", "dns{}")),
      configured ? secureDefaults("btn btn-sm") : null,
      el("button", { class: "btn btn-sm", onclick: () => openDNSServer(null) }, t("+ Add resolver")))));
  if (!dnsState.servers.length) sc.appendChild(emptyState(t("No resolvers"), t("Add an encrypted resolver (DoH/DoT), or apply the secure defaults."), null,
    { label: t("+ Add resolver"), onclick: () => openDNSServer(null) }));
  else {
    foldList(sc, dnsState.servers.map((s, i) => dnsServerRow(s, i))); // top 5, "Show all N" for the rest
    // A switched-off resolver cannot be the default (Validate refused it in English), so the stored
    // default is always an enabled one and stays listed.
    const fin = el("select", {}, el("option", { value: "" }, t("(first resolver)")), ...dnsState.servers.filter(s => s.enabled).map(s => el("option", { value: s.tag }, s.tag)));
    fin.value = dnsState.final || "";
    fin.onchange = () => { dnsState.final = fin.value; saveDNS(t("default → {0}", fin.value || t("first"))); };
    sc.appendChild(el("div", { class: "field", style: "margin-top:16px;margin-bottom:0" },
      el("label", {}, t("Default resolver (unmatched queries)")), fin,
      el("div", { class: "hint" }, t("Keep it encrypted for leak protection — a plaintext/local default would let a foreign lookup reach the ISP."))));
  }
  view.appendChild(sc);

  // The split-DNS rules used to have a card of their own here, listing the same rules with the same
  // targets the query path already draws. Two renderings of one thing is two places to read a
  // different answer, so the rules now live in the path and are edited there.

  view.appendChild(dnsLeakWidget());
  // Built last: it lists only the cards this router has.
  view.firstElementChild.after(dnsPageNav(view));
  paintPendingMarks(); // which switches are saved but not applied yet
}



// saveDNS PUTs the whole plane. On reject (a bad detour/rule/leak-proof violation) it toasts the
// precise 400 and re-renders from the persisted state, so a rejected local edit never lingers in the UI.
let dnsSaveChain = Promise.resolve();
// Serialize DNS saves: callers fire saveDNS without await, so two quick edits could otherwise PUT and
// reassign dnsState concurrently and clobber it. Chain saves so each PUT + reassign runs after the last.
function saveDNS(msg, rerender) {
  dnsSaveChain = dnsSaveChain.then(() => saveDNSNow(msg, rerender));
  return dnsSaveChain;
}
// saveDNSAfter runs mutate on dnsState only once every earlier save has landed, then saves. A delete
// that spliced dnsState before queueing was undone by the earlier PUT's answer, which reassigns
// dnsState: the record came back and the panel still said it was deleted (BW-03). mutate returns
// false when there is nothing to change any more.
function saveDNSAfter(mutate, msg, rerender) {
  dnsSaveChain = dnsSaveChain.then(() => (mutate() === false ? false : saveDNSNow(msg, rerender)));
  return dnsSaveChain;
}
async function saveDNSNow(msg, rerender) {
  try {
    const r = await dnsPut();
    if (r && r.dns) dnsState = r.dns;
    state.profile.dns = dnsState;
    updateDirty();
    // The header count is the server's change-set size: re-read it after every DNS save, as a
    // Routing save does through loadProfile (C3B-A1: the count stayed stale until a reload).
    refreshApplyState();
    // Every DNS change waits for Apply, so every DNS save says so the one way the panel does.
    if (msg) toastSavedPendingApply(msg);
    if (rerender) route();
    return true;
  } catch (e) {
    toast((e.message || "").replace(/^STALE_CONFIG:\s*/, ""), "err");
    route();
    return false;
  }
}

// primaryDetourGuess mirrors the server's primaryDetour for the "Add resolver" default: the default
// route's outbound (usually the main failover group ⇒ failover-aware), else the first group, else Direct.
function primaryDetourGuess() {
  const def = (state.profile.rules || []).find(r => r.default && r.outbound && r.outbound !== "block");
  if (def) return def.outbound;
  if ((state.profile.groups || []).length) return state.profile.groups[0].id;
  return "direct";
}















// renderFailsafeBanner paints the window's current phase. Phase text is always carried by words
// (never colour alone) and every phase the fail-safe can report has copy here:
//   armed       — live, connectivity checked, countdown to the automatic rollback unless kept
//   unverified  — the check could not measure yet; the countdown still runs (the end rolls back)
//   degraded    — the check is failing; the router will roll back on its own unless it recovers
//   rolled_back — still pending: the rollback ran, the window watches the previous configuration
//   no window   — a Test runs with no window (the daemon restarted during it): no automatic rollback
//   (closing phases are announced once in startFailsafeBanner; a timeout by showFailsafeExpired)
let _failsafeBusy = false; // Keep/Extend/Roll back in flight — the poll must not repaint over a disabled control
// fsClock formats seconds as m:ss for the countdown ("2:58").
function fsClock(sec) {
  sec = Math.max(0, Math.floor(Number(sec) || 0));
  return Math.floor(sec / 60) + ":" + String(sec % 60).padStart(2, "0");
}
function renderFailsafeBanner(st) {
  const b = $("#failsafe-banner");
  if (!b) return;
  const phase = st.phase || "armed";
  const degraded = phase === "degraded";
  const unverified = phase === "unverified";
  const rolling = !!st.pending && phase === "rolled_back";
  const left = Number(st.seconds_left) > 0 ? Number(st.seconds_left) : 0;
  // A Test running unsaved with no window watching it: since wave 5 a window that ends without Keep
  // rolls back, so this is left only by a daemon restart during the Test. Nothing rolls it back on
  // its own, and the banner must say so rather than count down (issue #1).
  // Only an explicit "no window" counts: the first render right after a Safe Test can come from the
  // apply response, before the status poll reports the armed window, and must not claim there is no
  // rollback (seen live on 2026-12-04: a 2-3 s flash of the wrong text).
  const unwatched = st.pending === false && !["armed", "unverified", "degraded"].includes(st.phase);
  let title, detail, clock = "";
  // What is under test, counted once per window against the committed revision (C3B-A4).
  if (!rolling) loadTestedCount(String(st.armed_at || "window"));
  const tested = state.testWindow && state.testWindow.count;
  if (phase === "starting") {
    // The Test was just applied and the window is being armed (startFailsafeBanner's grace).
    title = t("Test configuration is live");
    detail = t("Starting the connectivity check and the rollback countdown…");
  } else if (unwatched) {
    title = t("Config applied live (not saved)");
    detail = t("Running now but not saved, and there is no automatic rollback any more: a reboot reverts it. Keep & Save or Roll back.");
  } else if (rolling) {
    title = st.reason === "timeout" ? t("Test expired — changes rolled back") : t("Connectivity lost — config rolled back.");
    detail = t("Checking connectivity with the previous configuration…");
  } else if (degraded) {
    title = t("⚠ Connectivity problem — config will roll back");
    detail = t("The router lost connectivity on the test configuration; it rolls back automatically unless the connection recovers.");
  } else {
    title = tested ? tn("Testing {0} change — keep it or it rolls back in|Testing {0} changes — keep them or they roll back in", tested)
      : t("Test configuration is live — keep it or it rolls back in");
    clock = fsClock(left);
    detail = unverified
      ? t("Checking connectivity — could not measure yet. Keep & Save makes the change permanent.")
      : t("Connectivity is checked all along; if it drops, the change rolls back sooner.");
  }
  if (st.last_error) detail += " · " + t("last error: {0}", st.last_error);
  // The daemon refuses Keep after a failed rollback: offer only Roll back.
  if (st.rollback_failed) { title = t("Rollback failed: {0}", st.rollback_error || ""); detail = ""; clock = ""; }
  const cls = "card fs-card" + (unwatched ? " fs-unverified" : degraded || rolling ? " fs-degraded" : unverified ? " fs-unverified" : " fs-armed");
  const canExtend = !!st.extendable && !st.rollback_failed;
  // The poll calls this every few seconds. Rebuilding the buttons each time replaced them under the
  // pointer (a click landed on a removed node and did nothing), so only rebuild when the structure
  // changes; the countdown and the detail are rewritten in place.
  const sig = [cls, title, !!st.rollback_failed, !!_failsafeBusy, canExtend, rolling, !!clock, tested || 0].join("|");
  if (b.style.display === "block" && b._fsSig === sig) {
    const d = b.querySelector(".fs-detail");
    if (d && d.textContent !== detail) d.textContent = detail;
    const c = b.querySelector(".fs-clock");
    if (c && c.textContent !== clock) c.textContent = clock;
    return;
  }
  b._fsSig = sig;
  // While the rollback runs there is nothing to decide: no buttons.
  const keep = st.rollback_failed || rolling ? null : el("button", { class: "btn btn-primary btn-sm", type: "button", onclick: failsafeKeep }, t("Keep & Save"));
  const ext = canExtend && !rolling ? el("button", {
    class: "btn btn-sm", type: "button", onclick: failsafeExtend,
    title: t("Adds {0} to the countdown", fsClock(st.window_seconds || 0)),
  }, t("Extend")) : null;
  const roll = rolling ? null : el("button", { class: "btn btn-danger btn-sm", type: "button", onclick: failsafeRollback }, t("Roll back now"));
  if (_failsafeBusy) [keep, ext, roll].forEach(x => { if (x) x.disabled = true; });
  const show = rolling ? null : el("button", { class: "btn btn-ghost btn-sm", type: "button", onclick: showTestedChanges,
    title: t("Show the changes the running test is trying out") }, t("Show"));
  b.style.display = "block"; b.innerHTML = "";
  b.appendChild(el("div", { class: cls },
    el("div", { class: "row-between" },
      el("div", { class: "fs-text" },
        el("b", { class: "fs-title" }, title, clock ? " " : null, clock ? el("span", { class: "fs-clock", "aria-live": "off" }, clock) : null),
        el("span", { class: "hint fs-detail" }, detail)),
      el("div", { class: "acts" }, show, keep, ext, roll))));
}

// The Safe Test's own list (C3B-A4): what the running Test changed against the last kept revision,
// read only, with the window's two decisions under it.
state.testWindow = null; // { key, count, loading } while a Test window is open
async function loadTestedCount(key) {
  const w = state.testWindow;
  if (w && w.key === key && (w.count != null || w.loading)) return;
  state.testWindow = { key, count: null, loading: true };
  try {
    const cs = await api.get("/api/changeset?against=committed&of=live");
    if (!state.testWindow || state.testWindow.key !== key) return;
    state.testWindow.count = cs && cs.baseline_available ? (Number(cs.count) || (cs.changes || []).length) : 0;
  } catch (_) { if (state.testWindow) state.testWindow.count = 0; }
  finally { if (state.testWindow) state.testWindow.loading = false; }
  reflectDirty();
}
async function showTestedChanges() {
  const body = el("div", { class: "cs-panel" }, reviewLoadingBody());
  const back = modal({ title: t("Under test"), body,
    footer: el("div", { class: "cs-footer cs-footer-row" },
      el("button", { class: "btn btn-danger", type: "button", onclick: () => { back.close(); failsafeRollback(); } }, t("Roll back now")),
      el("button", { class: "btn btn-primary", type: "button", onclick: () => { back.close(); failsafeKeep(); } }, t("Keep & Save"))) });
  let cs;
  try { cs = await api.get("/api/changeset?against=committed&of=live"); }
  catch (e) { body.textContent = ""; body.appendChild(el("div", { class: "hint" }, t("Could not load the review: {0}", (e && e.message) || ""))); return; }
  if (!document.contains(back)) return;
  body.textContent = "";
  const rows = (cs && Array.isArray(cs.changes)) ? cs.changes : [];
  csRememberNames(rows);
  if (!cs || !cs.baseline_available) { body.appendChild(el("div", { class: "hint" }, t("Nothing has been kept yet, so the whole configuration is under test."))); return; }
  body.appendChild(el("div", { class: "cs-summary" }, el("strong", {},
    rows.length ? tn("{0} change is being tested|{0} changes are being tested", rows.length) : t("The test changes nothing against the kept configuration."))));
  body.appendChild(el("div", { class: "hint" }, t("Keep & Save makes these permanent; Roll back now returns to the kept configuration.")));
  const groups = cs.by_subsystem && typeof cs.by_subsystem === "object" ? cs.by_subsystem : { general: rows };
  // Source updates under their own section with the review's units (C5-28), not as a routing edit.
  const isFeed = r => !!(r && r.source === "external");
  const feedRows = rows.filter(isFeed);
  if (feedRows.length) {
    const views = Array.isArray(cs.feed_updates) ? cs.feed_updates.filter(v => v && v.id) : [];
    body.appendChild(csSourceUpdates(views, feedRows, { footerApplies: true }));
  }
  Object.keys(groups).forEach(sub => {
    const list = (Array.isArray(groups[sub]) ? groups[sub] : []).filter(r => !isFeed(r));
    if (!list.length) return;
    body.appendChild(el("div", { class: "cs-group" },
      el("div", { class: "cs-group-head" }, el("div", { class: "name" }, t(CS_SUBSYSTEM_LABEL[sub] || sub))),
      ...list.map(ch => csRow(ch, null, {}))));
  });
  i18nApply(body);
}
// showFailsafeExpired says once that a Test's keep window ended without Keep and the daemon rolled it
// back (wave 5). Once per window: the window's armed_at is remembered in this browser, so a reload or
// another page does not repeat it; without storage it may show again, which is harmless.
function showFailsafeExpired(st) {
  const key = String((st && st.armed_at) || "");
  try { if (key && localStorage.getItem("wh.fs.expired") === key) { hideFailsafeBanner(); return; } } catch (_) {}
  hideFailsafeBanner();
  const b = $("#failsafe-banner");
  if (!b) return;
  const done = () => {
    try { if (key) localStorage.setItem("wh.fs.expired", key); } catch (_) {}
    b.style.display = "none"; b.innerHTML = ""; b._fsSig = "";
  };
  b._fsSig = "expired";
  b.style.display = "block"; b.innerHTML = "";
  b.appendChild(el("div", { class: "card fs-card fs-unverified" },
    el("div", { class: "row-between" },
      el("div", { class: "fs-text" },
        el("b", { class: "fs-title" }, t("Test expired — changes rolled back")),
        el("span", { class: "hint fs-detail" }, t("The test was not kept before the countdown ended, so the previous configuration runs again. Your changes are still saved: apply them again, or use Apply & Save."))),
      el("div", { class: "acts" },
        el("button", { class: "btn btn-sm", type: "button", onclick: () => { done(); openReviewChanges(); } }, t("Review & Apply")),
        el("button", { class: "btn btn-ghost btn-sm", type: "button", onclick: done }, t("Got it"))))));
}
async function failsafeExtend() {
  if (_failsafeBusy) return;
  _failsafeBusy = true;
  try {
    const r = await api.post("/api/apply/extend", {});
    if (!r || r.extended !== true) throw new Error((r && r.error) || t("The router did not confirm."));
    toast(t("Test extended: {0} left", fsClock(r.seconds_left)), "ok");
  } catch (e) { toast(t("Could not extend the test: {0}", (e && e.message) || ""), "err"); }
  finally { _failsafeBusy = false; }
}
async function failsafeKeep() {
  if (_failsafeBusy) return;
  _failsafeBusy = true;
  try {
    const r = await api.post("/api/apply/confirm", {});
    if (!r || r.committed !== true) throw new Error(t("Apply result could not be verified."));
    toast(t("Kept & committed"), "ok");
    hideFailsafeBanner();
    setApplyPhase("applied", 3500);
    afterFix("keep");
  } catch (e) {
    // The window stays open and the banner stays up: a failed Keep must not read as a kept one.
    toast(t("Could not keep the configuration: {0}", (e && e.message) || ""), "err");
  } finally { _failsafeBusy = false; refreshApplyState(); }
}
async function failsafeRollback() {
  if (_failsafeBusy) return;
  _failsafeBusy = true;
  try {
    const r = await api.post("/api/apply/rollback", {});
    if (!r || r.rolled_back !== true) throw new Error((r && r.error) || t("The router did not confirm the rollback."));
    toast(t("Rolled back to previous config"), "info");
    hideFailsafeBanner();
  } catch (e) { toast(t("Rollback failed: {0}", (e && e.message) || ""), "err"); }
  // A rollback reverts the applied revision on the backend, so the saved changes are NO LONGER active —
  // resync so the persistent Apply banner correctly flips back to "pending" instead of staying stale.
  finally { _failsafeBusy = false; refreshApplyState(); }
}
// Re-surface the window controls if a Test window is still open — otherwise a page reload (or
// opening the panel from another device) mid-window hides the only controls the user has (Keep &
// Save / Roll back). Also picks up an Apply that is running on the server (in_progress) so a
// reloaded page shows its progress. No-op once the banner is already shown (it self-polls), so
// this is cheap to call often.
async function checkFailsafe() {
  if (failsafeTimer) return;
  try {
    const as = await api.get("/api/apply/status");
    if (!as) return;
    // window_open: a Test runs unsaved (live != committed) even when no fail-safe window watches it.
    if (as.pending || as.window_open) startFailsafeBanner();
    else if (as.in_progress && !applyInFlight) watchServerApply();
    // A Test that expired while no page watched it is announced on the next load, once.
    else if (as.phase === "rolled_back" && as.reason === "timeout") showFailsafeExpired(as);
  } catch (_) {}
}

/* ---------- per-endpoint health (live latency from the Clash API) ---------- */
let healthMap = {};
let pluginMap = {};
let watchdog = null; // last /api/watchdog snapshot, shared with the dashboard Engine tile
let speedResults = {}; // last speed-test per key (endpoint id, or "__global"); session-only
let healthInFlight = false;
// Run-state badge for engine-plugin endpoints (amneziawg / nfqws). The protocol
// type itself is shown by the .proto chip; this conveys running / needs-binary only.
function pluginBadge(e) {
  if (!e.engine || e.engine === "singbox") return null;
  const span = el("span", { class: "badge", "data-plugin": e.id });
  paintPluginBadge(span, e);
  return span;
}
function paintPluginBadge(span, e) {
  const st = pluginMap[e.id];
  if (!st) { span.style.display = "none"; return; } // no run-state yet (not applied)
  span.style.display = "";
  span.title = st.reason || st.note || "";
  if (st.running) { span.textContent = t("running ✓"); span.style.color = "var(--ok)"; span.style.background = "var(--ok-tint)"; }
  else if (st.needs_binary) { span.textContent = t("needs binary"); span.style.color = "var(--warn)"; span.style.background = "var(--warn-tint)"; }
  else { span.textContent = e.engine; span.style.color = "var(--ink-2)"; span.style.background = "var(--card-2)"; }
}
// Dashboard "Engine" tile: surface the sing-box supervisor's HEALTH, not just a restart
// count — a crash-loop (backoff window active) or a down-but-supervised core now reads
// loud (color + icon shape + word, WCAG 1.4.1) instead of looking healthy.
function shortErr(s) { s = String(s || ""); return s.length > 42 ? s.slice(0, 41) + "…" : s; }
function paintEngineTile(node) {
  const v = node.querySelector(".v"); if (!v) return;
  const h = state.health || {}, wd = watchdog || {}, sb = h.singbox || {};
  // sing-box is the SUPPLEMENTARY proxy engine (VLESS/Trojan/Hy2/… family), NOT the main VPN — the
  // native kernel tunnels carry the rest. Two health truths override the watchdog's raw process-handle
  // flag so the tile never cries a scary red "Down" while the service actually works:
  //  • running: sb.running already includes a Clash-API probe, so an init-managed core WayHop didn't
  //    spawn (handle nil ⇒ wd.alive false) still reads UP — no false "Down" while it demonstrably serves.
  //  • nativeOnly: the live profile needs no proxy engine at all (fast mode / kernel plane) — an absent
  //    core is BY DESIGN. Red "Down" is reserved for the genuine case: needed + installed + not running.
  const running = wd.alive || sb.running;
  const nativeOnly = isNativeOnly(h);
  let word, ico, color, sub;
  if (h.demo) { word = "Demo"; ico = "●"; color = "var(--accent)"; sub = "v" + (h.version || ""); }
  else if (running) { word = "Running"; ico = "✓"; color = "var(--ok)"; sub = wd.restarts ? (tn("↻ {0} restart|↻ {0} restarts", wd.restarts) + (wd.last_error ? t(" · last: {0}", shortErr(wd.last_error)) : "")) : (wd.supervised ? t("supervised") : "v" + (h.version || "")); }
  else if (nativeOnly) { word = "Native"; ico = "○"; color = "var(--ink-2)"; sub = t("not required"); }
  else if (!sb.available) { word = "Idle"; ico = "○"; color = "var(--ink-2)"; sub = t("sing-box absent"); }
  else if (wd.supervised) { word = "Down"; ico = "⚠"; color = "var(--err)"; sub = t("auto-restarting") + (wd.backoff_ms ? " · " + t("retry in {0} s", Math.round(wd.backoff_ms / 1000)) : ""); }
  else if (wd.backoff_ms) { word = "Crash-loop"; ico = "↻"; color = "var(--warn)"; sub = (wd.failed_restarts
      ? (wd.failed_restarts >= (wd.restarts || 0)
          ? t("none of {0} restart attempts succeeded", wd.restarts || 0)
          : t("{0} restart attempts, {1} failed", wd.restarts || 0, wd.failed_restarts))
      : t("{0} restarts · backoff {1}s", wd.restarts || 0, Math.round(wd.backoff_ms / 1000))); }
  else { word = "Idle"; ico = "○"; color = "var(--ink-2)"; sub = t("sing-box available"); }
  v.innerHTML = "";
  v.appendChild(el("span", { style: "color:" + color }, ico + " " + t(word)));
  if (sub) v.appendChild(el("small", {}, "  " + sub));
  node.title = wd.last_error ? t("Last error: {0}", wd.last_error) : "";
}
// Sub-line under a connection name: protocol type chip + plugin run-state + address.
function subMeta(e) {
  const sub = el("div", { class: "sub" });
  // External endpoints bind an existing kernel interface (e.g. an AmneziaWG/WireGuard
  // tunnel set up outside WayHop) — they have no protocol/server of their own, so
  // showing an empty proto badge + ":0" reads as a broken/mislabeled (vless) entry.
  // Render the bound interface instead, which is what actually carries the traffic.
  if (e.engine === "external") {
    const iface = (e.params && e.params.interface) || "?";
    const epip = e.params && e.params.endpoint_ip;
    sub.appendChild(el("span", { class: "badge proto external" }, t("OS tunnel")));
    sub.appendChild(el("span", { class: "addr" }, "⇄ " + iface + (epip ? " → " + epip : "")));
    return sub;
  }
  if (e.engine === "byedpi") { // a local proxy on the router: its strategy, not a server
    sub.appendChild(el("span", { class: "badge proto" }, "ByeDPI"));
    const bb = pluginBadge(e); if (bb) sub.appendChild(bb);
    sub.appendChild(el("span", { class: "addr" }, "ciadpi " + ((e.params && e.params.strategy) || "")));
    return sub;
  }
  sub.appendChild(el("span", { class: "badge proto" }, e.protocol));
  const pb = pluginBadge(e);
  if (pb) sub.appendChild(pb);
  // A Realm connection has no server: its rendezvous host, not the token or name (QA-054)
  const realm = e.params && e.params.realm && (e.params.realm.split("/")[2] || "").replace(/^.*@/, "");
  // An SSH exit is a login: user@host, root when none is set, as sing-box does.
  const login = e.protocol === "ssh" ? ((e.params && e.params.user) || "root") + "@" : "";
  sub.appendChild(el("span", { class: "addr" }, realm ? "realm " + realm : login + hostPort(e.server, e.port)));
  return sub;
}
// exitState is THE answer to "what is this exit doing", in one vocabulary for every page: the
// Connections list and detail, the group cards and their members, the member picker and the
// Dashboard all read it, so one exit can no longer be "off" on one row, "Down" on the next and
// "current" on a third. Four states and nothing else:
//   off      "Switched off by you"   the user's choice, never a fault, never red;
//   down     "Not working: <reason>" anything that stops it: no answer, no engine, not on the router;
//   checking "Checking…"             nothing measured yet;
//   ok       "Working"               with the delay.
// The daemon decides the fault and its precedence (an exit the missing core would carry is down
// whatever its probe said, health/monitor.go applyCannotRun), so this only words it. fix is the one
// action that clears the fault from here, when there is one (install the missing engine).
function exitState(id) {
  const e = findEndpoint(id);
  if (e && !e.enabled) return { kind: "off", cls: "muted", text: t("Switched off by you"), short: t("Switched off by you") };
  if (e && afterFixProbing.has(id)) return { kind: "checking", cls: "muted", text: t("Checking…"), short: t("Checking…") };
  const g = e ? null : findGroup(id);
  if (g && typeof foRunNote === "function") {
    const run = foRunNote(g);
    if (run && run.cls === "err") {
      const reason = t("the proxy core (sing-box) is not installed");
      return { kind: "down", cls: "err", reason, text: t("Not working: {0}", reason), short: t("not working"),
        fix: { label: t("Install"), href: "#updater", title: t("Install it on Components"), aria: t("Install the engine {0} needs", g.name || g.id) } };
    }
  }
  const h = healthMap[id];
  if (h && h.state === "down") {
    let reason = h.cause ? t(h.cause) : t("no response");
    // "Not working: The engine…" reads as two sentences: the reason continues the first one.
    if (reason.length > 1 && reason[1] === reason[1].toLowerCase()) reason = reason[0].toLowerCase() + reason.slice(1);
    const missing = h.cause_id === "engine-missing" || h.cause_id === "plugin-missing";
    return { kind: "down", cls: "err", reason, text: t("Not working: {0}", reason), short: t("not working"),
      fix: missing ? { label: t("Install"), href: "#updater", title: t("Install it on Components"),
        aria: t("Install the engine {0} needs", (e && e.name) || id) } : null };
  }
  if (h && h.state === "alive") {
    const ms = h.latency_ms || 0;
    return { kind: "ok", cls: ms >= 600 ? "warn" : "ok", ms, text: ms ? t("Working · {0} ms", ms) : t("Working"),
      short: ms ? t("{0} ms", ms) : t("Working") };
  }
  return { kind: "checking", cls: "muted", text: t("Checking…"), short: t("Checking…") };
}
// exitFixLink is the one action beside a fault that has one ("Install" for a missing engine). Its
// accessible name carries the exit it is for: a page of broken exits otherwise reads "Install" n times.
function exitFixLink(st, cls) {
  if (!st || !st.fix) return null;
  return el("a", { class: cls || "btn btn-sm", href: st.fix.href, title: st.fix.title || null, "aria-label": st.fix.aria || null }, st.fix.label);
}
// healthOrder orders exits where position decides nothing: active, working, not checked, failed,
// off; saved order within each. Not by delay: that made rows jump on every health tick (ada83abc).
// Pure: kindOf gives exitState's kind.
function healthRank(id, act, kindOf) {
  const k = kindOf(id);
  return k === "off" ? 4 : k === "down" ? 3 : act.has(id) ? 0 : k === "ok" ? 1 : 2;
}
function healthOrder(ids, active, kindOf) {
  const act = new Set(active || []), pos = new Map(ids.map((id, i) => [id, i]));
  return ids.slice().sort((a, b) => (healthRank(a, act, kindOf) - healthRank(b, act, kindOf)) || (pos.get(a) - pos.get(b)));
}
// healthyHead counts the active and working ids heading a healthOrder list.
function healthyHead(ordered, active, kindOf) {
  const act = new Set(active || []);
  let n = 0;
  while (n < ordered.length && healthRank(ordered[n], act, kindOf) <= 1) n++;
  return n;
}
function pillFor(e) {
  const span = el("span", { class: "pill", "data-health": e.id, style: "margin-left:8px" });
  paintPill(span, e);
  return span;
}
function paintPill(span, e) {
  span.innerHTML = "";
  span.title = "";
  span.removeAttribute("role"); span.removeAttribute("aria-label"); // reset — the span is reused across repaints
  const st = exitState(e.id);
  if (st.kind === "off") { span.className = "pill muted pill--dot"; span.title = st.text; span.setAttribute("role", "img"); span.setAttribute("aria-label", st.text); span.append(el("span", { class: "dot" })); return; }
  const h = healthMap[e.id];
  // Healthy/idle states show only a status light; the latency value lives in the
  // stats line under the name. "Not working" keeps its loud label (pairs with the cause line).
  if (st.kind === "down") {
    span.className = "pill err";
    span.title = st.text;
    span.append(el("span", { class: "dot" }), st.short); // visible text — already announced to AT
    return;
  }
  // The remaining states (alive-fast / alive-slow / idle) are otherwise a bare colored dot —
  // convey them to assistive tech via role=img + aria-label, not colour alone (WCAG 1.4.1/1.1.1).
  let cls = "muted", label = t("not yet checked");
  if (h && h.state === "alive") { cls = h.latency_ms >= 600 ? "warn" : "ok"; span.title = t("{0} ms", h.latency_ms); label = t("alive") + " · " + t("{0} ms", h.latency_ms); }
  span.className = "pill " + cls + " pill--dot";
  span.setAttribute("role", "img");
  span.setAttribute("aria-label", label);
  span.append(el("span", { class: "dot" }));
}
function fmtUptime(s) { return fmtDur(s); }
function statsLine(e) {
  const div = el("div", { class: "stats", "data-stats": e.id });
  paintStats(div, e);
  return div;
}
function fmtBytes(b) {
  if (!b) return "0 " + t("B");
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0, n = b;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return n.toFixed(i ? 1 : 0) + " " + t(u[i]);
}
// downBytesFrozen: per down exit, the traffic it had carried when this page first saw it down (C4-02).
const downBytesFrozen = new Map();
function paintStats(div, e) {
  const h = healthMap[e.id];
  div.innerHTML = "";
  if (!h || !h.probes) {
    // No probe yet: show a "Gathering data" hint for enabled tunnels (not a blank line),
    // nothing for disabled ones. Fills in on the next health poll.
    if (e.enabled) div.appendChild(el("span", { class: "stat", style: "color:var(--ink-2)" }, t("checking…")));
    return;
  }
  // Each stat is a nowrap "chip" (muted label + emphasized value) so a value never
  // splits across a line — the old inline flow broke "322.3 MB / transferred" and
  // "12 / restarts" mid-phrase once a row had restarts. Chips flex-wrap as whole units.
  const part = (label, val) => {
    const s = el("span", { class: "stat" });
    if (label) s.append(label + " ");
    s.appendChild(el("b", {}, val));
    return s;
  };
  const parts = [];
  // A down exit has no uptime to report (C3-01): "100% · up 9 min" under "not working" said it was
  // up. It says since when it is not working, when the monitor knows, and what it carried before.
  if (exitState(e.id).kind === "down") {
    if (h.down_since_ms) {
      const d = new Date(h.down_since_ms), today = new Date().toDateString() === d.toDateString();
      parts.push(part("", t("not working since {0}", today ? d.toLocaleTimeString(lang(), { hour: "2-digit", minute: "2-digit" }) : d.toLocaleString(lang(), { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }))));
    } // without a time the cause line under it already says it is not working
    // What it carried is frozen at the moment it was first seen down (C4-02): the counter kept growing
    // under "not working" (attributed traffic of a stand-in, or the demo's), which read as "it works".
    // Only for an exit that ran and then stopped (C5-03): one that cannot run (engine missing, tunnel
    // not on the router) or whose stop time the monitor does not know carried nothing it could
    // vouch for, and its counter, read again after a reload, kept growing under "before <time>".
    const cannotRun = h.cause_id === "engine-missing" || h.cause_id === "plugin-missing" || h.cause_id === "tunnel-not-running";
    let fz = downBytesFrozen.get(e.id);
    if (!fz && (cannotRun || !h.down_since_ms)) fz = { bytes: 0, at: 0 };
    if (!fz) { fz = { bytes: (h.bytes_down || 0) + (h.bytes_up || 0), at: h.down_since_ms || Date.now() }; downBytesFrozen.set(e.id, fz); }
    if (fz.bytes) parts.push(part("", t("{0} transferred before {1}", fmtBytes(fz.bytes), new Date(fz.at).toLocaleTimeString(lang(), { hour: "2-digit", minute: "2-digit" }))));
    parts.forEach((p, i) => { if (i < parts.length - 1) p.appendChild(el("span", { class: "sep" }, "·")); div.appendChild(p); });
    return;
  }
  downBytesFrozen.delete(e.id);
  const ping = h.avg_latency_ms || h.latency_ms;
  if (h.state === "alive" && ping) parts.push(part("ping", t("{0} ms", ping)));
  if (h.state !== "unknown") parts.push(part("uptime", h.success_rate + "%"));
  // External (kernel-iface) endpoints show their REAL iface throughput inline via .conn-rate
  // (paintIfaceList from /api/system), so skip the Clash-attributed rate here — for an external it
  // is ~0 anyway (Clash can't attribute kernel-iface traffic) and showing both reads as a duplicate.
  if ((h.rate_down_bps || h.rate_up_bps) && e.engine !== "external") parts.push(part("", "↓ " + fmtRate(h.rate_down_bps) + "  ↑ " + fmtRate(h.rate_up_bps)));
  if (h.bytes_down || h.bytes_up) parts.push(part("", t("{0} transferred", fmtBytes((h.bytes_down || 0) + (h.bytes_up || 0)))));
  if (h.reconnects) parts.push(part("", tn("{0} restart|{0} restarts", h.reconnects)));
  if (h.uptime_s) parts.push(part("up", fmtUptime(h.uptime_s)));
  // Separator trails INSIDE each chip (except the last) so it stays glued to its
  // value and a wrapped line never begins with a dangling "·".
  parts.forEach((p, i) => {
    if (i < parts.length - 1) p.appendChild(el("span", { class: "sep" }, "·"));
    div.appendChild(p);
  });
}
// R6: inline failure cause under a tunnel's name when it's down.
function causeLine(e) {
  const d = el("div", { class: "hint", "data-cause": e.id, style: "margin-top:4px" });
  paintCause(d, e);
  return d;
}
function paintCause(d, e) {
  const h = healthMap[e.id];
  d.innerHTML = "";
  const st = exitState(e.id);
  if (st.kind !== "down" || !h) return;
  // The same words as every other place that states this exit's health (exitState).
  d.appendChild(el("div", { style: "color:var(--err)" }, "⚠ " + st.text + (h.handshake === "failed" ? " · " + t("handshake not received") : "")));
  // Show the suggested fix inline (it used to hide behind a "details" toast link) so a
  // down tunnel reads as a one-glance diagnostic with actionable guidance right there.
  if (h.cause_fix) d.appendChild(el("div", { class: "cause-fix" }, "↳ " + t(h.cause_fix)));
  // While a just-added connection's next-step card is open it carries this fix as its primary, so the
  // cause line under it does not repeat the button (C4-03).
  const nextOpen = typeof connJustAdded !== "undefined" && connJustAdded === e.id;
  const fix = nextOpen ? null : exitFixLink(st);
  if (fix) d.appendChild(el("div", { class: "insp-fix" }, fix));
}
// refreshPills repaints on every ~5 s health tick. The set of [data-*] elements only
// changes when the page DOM is rebuilt (route() bumps pillGen), so the six full-tree
// querySelectorAll scans are cached here and reused across ticks — rebuilt lazily only
// when the generation changes. Behavior is identical; just no repeated DOM scanning.
let pillGen = 0;
let routeGen = 0; // bumped per navigation; a stale render whose gen != routeGen is discarded (anti render-race)
let pillCacheGen = -1;
let pillCache = null;
function pillNodes() {
  if (pillCacheGen === pillGen && pillCache) return pillCache;
  const c = {
    health: document.querySelectorAll("[data-health]"),
    stats: document.querySelectorAll("[data-stats]"),
    cause: document.querySelectorAll("[data-cause]"),
    plugin: document.querySelectorAll("[data-plugin]"),
    engine: document.querySelectorAll("[data-engine]"),
  };
  // Memoize only a NON-EMPTY reading. route() bumps pillGen and empties #view BEFORE it awaits the
  // render, so every health tick that lands in that window — the window is a network round trip
  // wide, and the tick is every 5 s — used to pin five empty NodeLists to this generation. Nothing
  // cleared them until the next navigation, so the pills, per-tunnel rates and cause lines simply
  // stopped updating on a page the operator was looking at. Measured on the router: the cache held
  // 0 exits while the DOM had 6. The same window reopens for anything that appends its first pill
  // after the render resolves (a card that fills from its own fetch).
  //
  // The cost of not caching is five querySelectorAll every 5 s on a page that genuinely has no
  // pills — which is the case where the scans are cheapest.
  if (c.health.length || c.stats.length || c.cause.length || c.plugin.length || c.engine.length) {
    pillCache = c;
    pillCacheGen = pillGen;
  }
  return c;
}
function refreshPills(sys) {
  const c = pillNodes();
  c.health.forEach(span => {
    const e = findEndpoint(span.getAttribute("data-health"));
    if (e) paintPill(span, e);
  });
  c.stats.forEach(div => {
    const e = findEndpoint(div.getAttribute("data-stats"));
    if (e) paintStats(div, e);
  });
  c.cause.forEach(div => {
    const e = findEndpoint(div.getAttribute("data-cause"));
    if (e) paintCause(div, e);
  });
  c.plugin.forEach(span => {
    const e = findEndpoint(span.getAttribute("data-plugin"));
    if (e) paintPluginBadge(span, e);
  });
  c.engine.forEach(t => paintEngineTile(t));
  paintHero();
  paintConnections(); // live-refresh the connections table (no-op off the dashboard)
  repaintExits();     // …and the exits list, whose rows carry the same health (no-op off Connections)
  repaintPage();      // …and whatever the page on screen registered as its own live part
  // Small live verdicts that depend on health (a node with data-live and its own _live painter).
  document.querySelectorAll("[data-live]").forEach(n => { if (typeof n._live === "function") { try { n._live(); } catch (_) {} } });
  paintSystem(sys);   // live-refresh RAM/temp + throughput; reuses the batched sample when given
}

// 15 function(s) for the diagnostics page now live in web/dist/page-diagnostics.js,
// loaded on demand by loadChunk(). See PAGES.diagnostics.chunk.

// When the last successful /api/health/endpoints read landed. Separate from the reconnect banner
// on purpose: the banner answers "is the daemon reachable", this answers "is what you are looking
// at still being confirmed". A daemon replying 500 is reachable and useless, and only this catches it.
let lastHealthOK = 0;
const HEALTH_STALE_MS = 12000; // ~2.5 poll cycles, so a single failed read is not an alarm

// markHealthStale states that the live states on screen have stopped being refreshed. It does not
// hide or reset them — they were true when they arrived — it stops them reading as current.
function markHealthStale(stale) {
  document.body.toggleAttribute("data-health-stale", !!stale);
  let note = document.getElementById("health-stale");
  if (!stale) { if (note) note.remove(); return; }
  if (note) return;
  note = el("div", { class: "health-stale", id: "health-stale", role: "status" },
    t("The router stopped answering health checks. The states shown are the last ones confirmed."));
  const bar = document.querySelector(".topbar");
  if (bar && bar.parentNode) bar.parentNode.insertBefore(note, bar.nextSibling);
  else document.body.insertBefore(note, document.body.firstChild);
}

// afterFix is automation item a (A4-02, C4B-U8): after Apply, Keep & Save, a component install or a
// connection switched on, edited or put back, the checks that failed are run again by themselves.
// Read-only probes, so no setting: the exits that were down show "Checking…" and then their new
// verdict, the hero follows, and the Diagnostics chunk re-runs its failed checks on the same event.
// Nothing is toasted; only a verdict that changed shows.
const afterFixProbing = new Set();
let afterFixTimer = 0;
function afterFix(why) {
  try { window.dispatchEvent(new CustomEvent("wh:after-fix", { detail: { why } })); } catch (_) {}
  clearTimeout(afterFixTimer);
  // A core that was just restarted needs a moment before a probe through it means anything.
  afterFixTimer = setTimeout(async () => {
    const ids = Object.keys(healthMap).filter(id => findEndpoint(id) && (healthMap[id] || {}).state === "down");
    if (!ids.length) { pollHealth(); return; }
    ids.forEach(id => afterFixProbing.add(id));
    refreshPills();
    await Promise.all(ids.map(id => api.post("/api/health/test/" + encodeURIComponent(id), {})
      .then(h => { if (h && h.id) healthMap[h.id] = h; }).catch(() => {})
      .finally(() => afterFixProbing.delete(id))));
    refreshPills();
  }, why === "apply" || why === "keep" || why === "install" ? 3000 : 800);
}

// tunnelTruthAt is when the router was last asked which adopted tunnels exist (/api/vpn/discover).
// Its "not running on the router" verdict overrides the probe for 5 minutes (health/notrunning.go)
// and only Connections asked, so after that window every other page fell back to the probe: one
// exit read "not working" on Connections and "117 ms" on Exit groups, and flipped while watched
// (C5-02). The health poll re-asks before the verdict expires, so every page reads the same answer.
let tunnelTruthAt = 0;
const TUNNEL_TRUTH_MS = 4 * 60 * 1000;
function refreshTunnelTruth() {
  const eps = (state.profile && state.profile.endpoints) || [];
  if (!eps.some(e => e.engine === "external") || Date.now() - tunnelTruthAt < TUNNEL_TRUTH_MS) return;
  tunnelTruthAt = Date.now();
  api.get("/api/vpn/discover").catch(() => { tunnelTruthAt = 0; });
}
async function pollHealth() {
  if (healthInFlight) return;
  healthInFlight = true;
  refreshTunnelTruth();
  try {
    // Fetch the independent dashboard feeds concurrently — serial awaits stacked round-trips
    // of latency on every 5s poll, which is felt on a high-latency router link. plugins/watchdog/
    // system are best-effort (null on failure); only the endpoints feed drives the reconnect
    // banner. /api/system is batched here so the system strip refreshes in the SAME round-trip
    // instead of a 4th one stacked after this poll inside paintSystem().
    const [r, pl, wd, sys] = await Promise.all([
      api.get("/api/health/endpoints"),
      api.get("/api/plugins").catch(() => null),
      api.get("/api/watchdog").catch(() => null),
      api.get("/api/system").catch(() => null),
      // The elected member is re-read as often as the health drawn beside it: read once on the
      // Dashboard's render, the hero kept naming the member the kernel elector had already left.
      loadFailoverState(),
    ]);
    healthMap = {};
    (r || []).forEach(h => { healthMap[h.id] = h; });
    if (pl) { pluginMap = {}; pl.forEach(p => pluginMap[p.id] = p); }
    if (wd) watchdog = wd;
    lastHealthOK = Date.now();
    markHealthStale(false);
    refreshPills(sys);
  } catch (e) {
    // A daemon that ANSWERS but answers 500 is not a network error, so the reconnect banner
    // below never fires — and every "alive"/"down" pill, exit tile and Failover card kept
    // asserting its last state as current. Measured: pills unchanged after 22 s of 500s with
    // nothing on screen to say the state had stopped being confirmed.
    if (lastHealthOK && Date.now() - lastHealthOK > HEALTH_STALE_MS) markHealthStale(true);
    // The dashboard polls every 5s. If the daemon went down while the user is just
    // SITTING on the dashboard (not navigating, so route()'s catch never fires), the
    // stats would silently freeze — surface the same auto-reconnect banner instead.
    if (isNetworkError(e)) showReconnect();
  } finally { healthInFlight = false; }
}
async function testEndpoint(e, btn) {
  if (btn && btn.hasAttribute("disabled")) return; // guard against repeated concurrent probes
  const label = btn ? btn.textContent : "";
  if (btn) { btn.setAttribute("disabled", "true"); btn.textContent = t("Testing…"); }
  try {
    const h = await api.post("/api/health/test/" + encodeURIComponent(e.id), {});
    if (h && h.id) { healthMap[h.id] = h; refreshPills(); toast((e.name || e.id) + ": " + (h.state === "alive" ? t("{0} ms", h.latency_ms) : h.state === "down" ? t("not answering") : h.state === "unknown" ? t("not checked") : h.state), h.state === "alive" ? "ok" : h.state === "down" ? "err" : "info"); }
  } catch (err) { toast(err.message, "err"); }
  finally { if (btn) { btn.removeAttribute("disabled"); btn.textContent = label; } }
}


/* ---------- Updater (engine version manager) ---------- */
// 22 function(s) and the page's module state for the updater page now live in
// web/dist/page-updater.js, loaded on demand by loadChunk(). See PAGES.updater.chunk.
//
// renderUpdater stays here because PAGES stores the function VALUE when app.js runs, which is before
// any chunk exists. It runs only after route() has awaited loadChunk("page-updater"), so updRows,
// updAdvRows and paintUpdVerdict below are defined by the time this touches them.

async function renderUpdater(view) {
  updRows = new Map();
  updAdvRows = new Map();
  // Secondary (C3B-C1): the page's one primary is the install a missing core needs, in the banner.
  const sweepBtn = el("button", { class: "btn", title: t("Check every component this router actually uses"), onclick: ev => updSweep(ev.currentTarget) }, t("Check updates"));
  const side = el("div", { class: "side" }, sweepBtn);
  view.appendChild(el("div", { class: "block-head" },
    el("div", {},
      el("div", { class: "desc" }, t("Optional engines. WayHop routes with the kernel and this router's own tunnels; a component here is needed only for a protocol the router cannot carry itself. Nothing installed is the normal state."))),
    side));

  // The answer first: is everything current, then anything broken in the settings (a warning with
  // its fix), then the table. Storage and the download path sit folded below the table.
  const verdict = el("div", { class: "upd-verdict muted", id: "upd-verdict" },
    el("div", { class: "upd-verdict-w" }, t("checking…")));
  view.appendChild(verdict);
  const alertBox = el("div", { id: "upd-alert" });
  view.appendChild(alertBox);

  // Where an install would land, and whether there is room — BEFORE any Install button is pressed.
  // On a live Keenetic that is a 7.3 GB USB stick; on OpenWrt the same button writes to the
  // internal overlay, which is routinely under 10 MB free and can leave the router unbootable when
  // filled. Folded by default; it opens by itself when internal flash is short of room
  // (updStorageFold), so that warning is never hidden.
  const storage = updStorageFold(installTargetCard(), alertBox);

  const table = el("div", { class: "card upd-table" });
  table.appendChild(el("div", { class: "upd-head" },
    el("span", {}, t("Component")),
    el("span", {}, t("Installed")),
    el("span", {}, t("Latest")),
    el("span", {}, t("State")),
    el("span", {}, "")));
  view.appendChild(table);

  // WayHop's own row leads, and fills asynchronously so a slow GitHub check never blocks the page.
  table.appendChild(selfUpdateRow());

  let data;
  try { data = await api.get("/api/updater/engines"); }
  catch (e) { view.appendChild(storage); renderError(view, e); return; }
  const mirrorCount = (data.mirrors || []).filter(Boolean).length;
  const engines = data.engines || [];
  // Names and "used by" lines come from the daemon in English (internal/updater, updaterusage.go):
  // localized once here, so every row, confirm and toast below reads them in the panel's language.
  engines.forEach(e => {
    if (e.name) e.name = t(e.name);
    if (Array.isArray(e.used_by)) e.used_by = e.used_by.map(usedByText);
  });
  const pmKind = data.package_manager || "";
  if (pmKind) {
    side.insertBefore(el("button", { class: "btn", onclick: ev => updRefreshPackageLists(ev.currentTarget, pmKind) },
      t("Refresh package lists")), sweepBtn);
  }
  // Which rows belong here is componentsToShow's decision (page-updater.js): rows carry buttons, so
  // only what this page may actually install gets one. What the kernel or the package manager already
  // carries is stated below the table instead, as prose with nothing to click.
  componentsToShow(engines).forEach(e => table.appendChild(engineRow(e, pmKind)));
  const carried = kernelCarriedNote(engines);
  if (carried) view.appendChild(carried);
  view.appendChild(storage);

  view.appendChild(el("div", { class: "hint upd-foot" },
    t("router arch: {0}", data.arch || "?") + " · " + (mirrorCount ? tn("{0} mirror|{0} mirrors", mirrorCount) : t("direct"))));

  paintUpdVerdict();
}


/* ---------- Diagnostics (log error knowledgebase) ---------- */
// Crash-restart supervisor state (M10 watchdog).
/* ---------- Health battery: one-click "Run all checks" ----------
   The headline of Diagnostics: one button runs a verdict-first battery composed from
   existing endpoints (watchdog/health/netdiag/exit-ip/system/diagnostics) + the
   server-side /api/healthcheck (clock skew + IPv6 leak the browser can't probe).
   Results live in state.hbat so they survive tab navigation; nothing runs until the
   a user clicks Run (router-light). Worst row drives the banner; FAIL rows auto-expand. */
const HC_ORDER = ["core", "internet", "tunnels", "censored", "exit", "endpoint_reach", "time", "ipv6", "dns", "offload", "pbr_kernel", "system", "log"];
// L marks a translatable literal that is NOT translated where it is written.
//
// check-i18n decides which strings the UI uses by matching translator calls with a literal argument
// (the call shape is deliberately not spelled out here: the scanner cannot tell code from comment, so
// writing one in prose registers a phantom string — this comment did exactly that once, and the gate
// dutifully demanded fifteen translations of an ellipsis). A table of labels cannot call the
// translator where it is declared: the map is built at module load, before the language is
// known, so translating there would freeze whichever language happened to be current. These labels
// go through t() at RENDER instead — see healthRowEl — and the literal never appears inside a t(…)
// call syntactically, so the gate could not see a single one of the thirteen. Adding the renamed
// "Encrypted DNS (DoH)" to the pending list therefore FAILED the gate, reporting a string that is
// plainly on screen as one the UI no longer uses (AUD-199).
//
// L is the identity function. It changes nothing at runtime and makes the literal scannable, so a
// label can be recorded as awaiting translation like every other string in the panel.
function L(s) { return s; }

const HC_LABEL = {
  core: L("Proxy core"), internet: L("Internet works"), tunnels: L("VPN tunnels healthy"),
  censored: L("Blocked sites reachable"), exit: L("Exit IP"), endpoint_reach: L("VPN servers reachable"),
  // "DNS is private" until the daemon was asked what it measured: three outbound HTTPS calls to
  // public DoH providers, and nothing about the router's own resolvers. Reachability, labelled as
  // privacy. The row now states the reachability and separately reports a plaintext upstream when
  // there is one — and this label has to match, because it OVERRIDES the server's.
  time: L("Router clock is correct"), ipv6: L("No IPv6 leak"), dns: L("Encrypted DNS (DoH)"),
  offload: L("Flow offload"), pbr_kernel: L("Kernel routing (PBR)"), system: L("Router resources"), log: L("No engine errors"),
};
// Most diagnostic labels are UI copy, but IPv6 is measurement-dependent: the server deliberately
// returns a neutral title for warn/fail and the reassuring title only after a proven pass. A static
// override here previously rendered "No IPv6 leak" over an UNKNOWN result.
//
// The same holds for every row: HC_LABEL is the claim a PASS makes, and over a warn or fail it
// contradicted the line beside it ("Blocked sites reachable" over "2 of 2 not reachable"). A warn
// or fail now reads as the problem, a row that did not run as its topic. Rows the daemon composes
// get the same treatment server-side (healthtitle.go), so their own label is used when not passing.
const HC_PROBLEM = {
  core: L("Proxy core needs attention"), internet: L("No internet on the router"),
  tunnels: L("Some VPN tunnels are down"), censored: L("Blocked sites are not reachable"),
  services: L("Some services do not work through any exit"), system: L("Router resources are low"),
};
const HC_TOPIC = {
  core: L("Proxy core"), internet: L("Internet"), tunnels: L("VPN tunnels"), censored: L("Blocked sites"),
  exit: L("Exit IP"), services: L("Services through each exit"), system: L("Router resources"),
};
function hcLabel(id, row) {
  if (!row || row.status === "pass") return HC_LABEL[id] || (row && row.label) || id;
  if (id === "internet" && row.status === "warn") return L("Internet works, tunnels do not reach out");
  // "Some" over "all tunnels down" contradicted the value beside it (C3B-G1): a fail is all of them.
  if (id === "tunnels" && row.status === "fail") return L("All VPN tunnels are down");
  const own = row.status === "na" ? HC_TOPIC[id] : HC_PROBLEM[id];
  return own || row.label || HC_LABEL[id] || id;
}
// hcRank orders a finished battery problems first (fail, warn, pass, not run), keeping the designed
// order within each band, so a problem is never found by scrolling past green rows.
function hcRank(r) { return !r ? 4 : r.status === "fail" ? 0 : r.status === "warn" ? 1 : r.status === "pass" ? 2 : 3; }
// hcIds is every check that has a result: HC_ORDER first, for the reading order the page was designed
// around, then anything else the daemon returned.
//
// The Diagnostics page iterated HC_ORDER alone — for the rows, for the verdict and for the copied
// report — while the fetch stored EVERY id the daemon sent. Measured on a live own test router:
// thirteen rows returned and SEVEN dropped, among them `dns-bypass: warn — 1 client(s) may be
// bypassing the router's DNS`. The daemon computed that warning and nobody ever saw it. Also dropped:
// disk-space, whose fail reads "config applies and updates will fail", and singbox-build, whose fail
// names endpoints that cannot apply — with "Everything's working" over the top.
//
// A fixed list is the wrong shape for a set the SERVER decides. A backend check added later now
// appears by itself, which is what stops this recurring.
//
// It stays here, beside HC_ORDER and HC_LABEL, because the id list is shared vocabulary: the
// Diagnostics chunk and anything else that reads a battery result both name checks through it.
// The checks themselves, the report builder and the renderer moved into page-diagnostics.js —
// they are reachable only from that page, and the initial payload had run out of room.
function hcIds(res) {
  const seen = new Set();
  const out = [];
  for (const id of HC_ORDER) { if (!seen.has(id)) { seen.add(id); out.push(id); } }
  for (const id of Object.keys(res || {})) { if (!seen.has(id)) { seen.add(id); out.push(id); } }
  return out;
}
const HC_DEEP = { connections: ["#connections", L("Open Connections")], routing: ["#routing", L("Open Routing")], updater: ["#updater", L("Open Components")] };

// copyText copies to the clipboard with graceful degradation for the panel's real
// deployment: it is served over plain HTTP on a LAN IP (e.g. http://192.168.50.1:8088),
// which is NOT a secure context, so navigator.clipboard is undefined. Chain:
// async Clipboard API → execCommand("copy") → a manual-copy modal (pre-selected
// textarea) so the user can always get the text out (Ctrl/Cmd+C) instead of a dead end.
function copyText(str) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    // Start in a promise so a browser/extension that throws synchronously is treated exactly like a
    // rejected write: no optimistic success toast, and the plain-HTTP-safe fallbacks still run.
    return Promise.resolve().then(() => navigator.clipboard.writeText(str)).then(
      () => { toast(t("Copied"), "ok"); return true; },
      () => execCopy(str));
  }
  return Promise.resolve(execCopy(str));
}

// execCopy and copyManualModal are the rest of that chain, and they live HERE rather than in a route
// chunk for the reason the comment above gives: on the router the panel is not a secure context, so
// navigator.clipboard is undefined and this fallback is not the rare path — it is the only path.
// They were declared in page-connections.js, which loads only when Connections is first opened, so
// every Copy control on a page reached without going there first threw `ReferenceError: execCopy is
// not defined` and did nothing visible. Diagnostics has four of them, including "Copy report".
function execCopy(str) {
  let ta = null;
  try {
    ta = el("textarea", { style: "position:fixed;top:-1000px;opacity:0" });
    ta.value = str;
    document.body.appendChild(ta);
    ta.focus(); ta.select();
    const ok = document.execCommand("copy");
    if (ok) { toast(t("Copied"), "ok"); return true; }
  } catch (_) { /* fall through to the manual modal */ }
  finally {
    // Extensions and old embedded browsers can throw from focus/select/execCommand. Never leave the
    // hidden textarea attached when that happens.
    if (ta && ta.parentNode) ta.parentNode.removeChild(ta);
  }
  copyManualModal(str);
  return false;
}

function copyManualModal(str) {
  const ta = el("textarea", { readonly: "readonly", "aria-label": t("Text to copy"), style: "width:100%;min-height:160px;font-family:ui-monospace,Consolas,monospace;font-size:12px;line-height:1.5" });
  ta.value = str;
  modal({
    title: t("Copy manually"),
    body: el("div", {},
      el("div", { class: "hint", style: "margin-bottom:8px" }, copyBlockedReason()),
      ta),
  });
  setTimeout(() => { ta.focus(); ta.select(); }, 60);
}

// copyBlockedReason names why the copy did not happen, rather than asserting the commonest cause.
//
// This dialog blamed plain HTTP unconditionally. Over the SSH tunnel both the operator and this
// project use, the panel is served from 127.0.0.1, which the browser DOES treat as a secure context:
// measured with the dialog open, isSecureContext true and navigator.clipboard present, while the real
// refusal came from the page not being focused. Telling that user to fix the scheme sends them to
// re-terminate TLS over a problem a click would solve, and it is the wrong sentence for a denied
// clipboard permission too. Only one of these three is about HTTP, so only that one says HTTP.
function copyBlockedReason() {
  if (!window.isSecureContext || !(navigator.clipboard && navigator.clipboard.writeText)) {
    return t("Automatic copy is blocked (the panel runs over plain HTTP, not a secure context). Select all and press Ctrl/Cmd+C.");
  }
  if (!document.hasFocus()) {
    return t("Automatic copy needs this window focused. Click the text below, then press Ctrl/Cmd+C.");
  }
  return t("The browser refused the copy (clipboard permission). Select all and press Ctrl/Cmd+C.");
}



// ── Activity ribbon ───────────────────────────────────────────────────────────────────────────
// One row of minutes, newest on the right, with the router's own events marked on the same axis.
//
// The dashboard could show throughput right now and throughput for the last seven minutes, and
// nothing else. "The VPN dropped last night" was unanswerable, and so was "was anything even using
// this router while I was out". The ribbon answers both, and the event marks put the two together:
// a gap in activity beside a switch mark is a different story from a gap on its own.
//
// Two honesty constraints shape it, both inherited from the data rather than chosen:
//
//   It is ACTIVITY, not WAN throughput. The counters sum every interface, and a packet crossing the
//   router is counted on the LAN port and again on the WAN port. Labelling that "throughput" would
//   overstate the link by roughly double, so it is labelled what it is.
//   It covers since the daemon started, up to a day — the buckets live in RAM so the router's flash
//   is never written. An empty ribbon on a box that has been up for a week means a restart, not a
//   quiet week, and the caption says so rather than letting the emptiness speak.
function activityRibbonCard() {
  const card = el("div", { class: "card ribbon" });
  card.appendChild(el("div", { class: "card-head" },
    el("div", { class: "card-title" }, t("Recent activity")),
    el("div", { class: "hint ribbon-scale" }, t("reading…"))));
  const body = el("div", { class: "ribbon-body" });
  card.appendChild(body);
  (async () => {
    let day = null, evs = null;
    try { day = await api.get("/api/system/day"); } catch (_) { day = null; }
    try { evs = await api.get("/api/failover/events?limit=40"); } catch (_) { evs = null; }
    const scale = card.querySelector(".ribbon-scale");
    body.innerHTML = "";
    if (!day || !day.known) {
      scale.textContent = "";
      body.appendChild(el("div", { class: "hint" },
        t("WayHop could not read the activity history, so nothing is drawn rather than an empty hour.")));
      return;
    }
    const buckets = day.buckets || [];
    if (!buckets.length) {
      scale.textContent = "";
      body.appendChild(el("div", { class: "hint" },
        t("No minutes recorded yet. The ribbon fills as the daemon runs and is not kept across restarts.")));
      return;
    }
    const from = buckets[0].t, to = buckets[buckets.length - 1].t + 60000;
    const span = Math.max(1, to - from);
    scale.textContent = t("{0} → now · one bar per minute · not kept across restarts", fmtWhen(from));

    const peak = buckets.reduce((m, b) => Math.max(m, b.bytes), 0);
    // Every bucket at zero draws every bar at zero height, which looks exactly like a ribbon with no
    // data in it. "Nothing moved" and "nothing was recorded" are different facts and the ribbon is
    // the one place they are easiest to confuse, so the quiet case says so in words.
    if (peak === 0) {
      body.appendChild(el("div", { class: "hint" },
        tn("Recorded {0} minute, and no traffic moved in it.|Recorded {0} minutes, and no traffic moved in any of them.", buckets.length)));
    }
    const bars = el("div", { class: "ribbon-bars", role: "img",
      "aria-label": t("Router activity over the last {0} minutes", buckets.length) });
    buckets.forEach(b => {
      // A minute with no sample at all is a hole in the record, not a quiet minute. It is drawn
      // differently so the two are never confused.
      const missing = !b.samples;
      const h = peak > 0 ? Math.max(2, Math.round(b.bytes / peak * 100)) : 0;
      bars.appendChild(el("span", { class: "ribbon-bar" + (missing ? " gap" : ""),
        style: missing ? "" : "height:" + h + "%",
        title: missing ? t("{0} — no sample", fmtClock(b.t))
          : t("{0} — {1}", fmtClock(b.t), fmtBytes(b.bytes)) }));
    });
    const track = el("div", { class: "ribbon-track" }, bars);

    // Events are positioned by time on the same axis. One that predates the ribbon is dropped
    // rather than clamped to the left edge, which would date it wrongly.
    const marks = el("div", { class: "ribbon-marks" });
    let dropped = 0;
    ((evs && evs.known && evs.events) || []).forEach(ev => {
      if (ev.at < from || ev.at > to) { dropped++; return; }
      const pct = (ev.at - from) / span * 100;
      const text = listUpdateEventText(ev) || (ev.kind === "switch" ? t("{0} switched to {1}", ev.name || ev.id, targetLabel(ev.to))
        : ev.kind === "up" ? t("{0} came back", ev.name || ev.id)
          : downEventText(ev, ev.name || ev.id));
      marks.appendChild(el("span", { class: "ribbon-mark " + ev.kind, style: "left:" + pct.toFixed(3) + "%",
        title: fmtClock(ev.at) + " — " + text }));
    });
    track.appendChild(marks);
    body.appendChild(track);

    const legend = el("div", { class: "ribbon-legend" });
    legend.appendChild(el("span", { class: "hint" }, t("Bars are bytes across every interface, so LAN and WAN both count — this is how busy the router was, not link speed.")));
    if (dropped) {
      legend.appendChild(el("span", { class: "hint" }, tn("{0} event is older than the ribbon and is not marked.|{0} events are older than the ribbon and are not marked.", dropped)));
    }
    // The log was fetched with a limit. If more events exist than were returned, some of them fall
    // inside this window and are simply not on it — and a ribbon with marks on it reads as a ribbon
    // with ALL the marks on it. Saying how many are missing is the difference between a partial
    // picture and a partial picture that admits it.
    if (evs && evs.known && evs.truncated) {
      const missing = Math.max(0, (evs.total || 0) - (evs.events || []).length);
      legend.appendChild(el("span", { class: "hint ribbon-partial" }, missing
        ? tn("{0} older event exists and is not marked; showing the {1} most recent.|{0} older events exist and are not marked; showing the {1} most recent.",
            missing, (evs.events || []).length)
        : t("Only the most recent events are marked; the log holds more.")));
    }
    if (evs && !evs.known) {
      legend.appendChild(el("span", { class: "hint" }, t("The event log could not be read, so no events are marked.")));
    }
    body.appendChild(legend);
  })();
  return card;
}

// fmtClock renders a wall-clock time for a point on the axis. The ribbon is read against "when was
// I out", which is a clock question, unlike the event feed's "how long ago".
function fmtClock(ms) {
  if (!ms) return "";
  const d = new Date(ms);
  return String(d.getHours()).padStart(2, "0") + ":" + String(d.getMinutes()).padStart(2, "0");
}

// ── Fastest tunnel per list: what several pages share (the list panel is in page-routing.js) ──
// loadFastestInfo reads GET /api/lists/fastest into state.fastestInfo; null when unreadable.
async function loadFastestInfo() {
  try { state.fastestInfo = await api.get("/api/lists/fastest"); } catch (_) { state.fastestInfo = null; }
  return state.fastestInfo;
}

// fastestLines is "Telegram → czech 69 ms" per list the router runs in fastest mode.
function fastestLines(info) {
  return ((info && info.lists) || []).filter(s => s.active && s.applied).map(s =>
    (s.name || s.id) + " → " + (s.mode === "all_down" ? t("all down") : (s.current_name || "—") + (s.rtt_ms ? " " + t("{0} ms", s.rtt_ms) : "")));
}

// openFastestFromElsewhere goes to the Routing page and opens one list's panel there.
function openFastestFromElsewhere(id) { state.openFastestId = id; location.hash = "#routing"; }

// ── Tunnel throughput: what several pages share (server/throughput.go) ──
// A measurement downloads up to the configured volume (100 MB) through one tunnel, bound to its own interface, and keeps
// nothing. It spends the line's traffic, so it runs when asked (or on the opt-in schedule) and the
// pages show the last result with its time, never a figure of unknown age.
// loadThroughput reads GET /api/throughput into state.throughput; null when unreadable.
async function loadThroughput() {
  try { state.throughput = await api.get("/api/throughput"); state.tpAt = Date.now(); } catch (_) { state.throughput = null; }
  if (state.throughput && state.throughput.busy) tpWatch();
  return state.throughput;
}
function tpReasonWord(r) {
  switch (r) {
    case "rate_limited": return t("the test servers refuse this exit (HTTP 429/403)");
    case "restricted": return t("the exit is up but does not carry the test servers; speed unknown");
    case "too_short": return t("the sample was too short to judge the speed by");
    case "budget": return t("the monthly traffic budget for measurements is spent");
    case "no_interface": return t("this connection has no interface of its own on the router");
    case "unsupported": return t("this router cannot bind a download to a tunnel");
    case "cancelled": return t("the measurement was cancelled");
    case "core_down": return t("the proxy core is not running");
    case "needs_apply": return t("the running proxy core does not know this connection yet: Apply once");
    case "low_memory": return t("the router has too little free memory to measure through the proxy core");
  }
  return t("no test server answered through this tunnel");
}
function tpMbps(v) { v = +v || 0; return v >= 100 ? String(Math.round(v)) : v.toFixed(1); }
// tpNow is the router's clock, carried forward from the last answer: ages and staleness are counted
// against it, so a browser whose clock is off does not turn a fresh figure stale.
function tpNow() {
  const d = state.throughput;
  return d && d.now ? d.now + (Date.now() - (state.tpAt || Date.now())) : Date.now();
}
// tpWhen is the local clock time of a measurement, marked "yesterday" when it is not today's (a bare
// 14:02 from 23 hours ago reads as today's), or its age past a day.
function tpWhen(at) {
  const now = tpNow(), age = now - at;
  if (age >= 48 * 3600000) return t("{0} d ago", Math.floor(age / 86400000));
  if (age >= 86400000) return t("{0} h ago", Math.floor(age / 3600000));
  return new Date(at).toDateString() === new Date(now).toDateString() ? fmtClock(at) : t("yesterday {0}", fmtClock(at));
}
// tpNote is what a row says about one tunnel's speed: null when it was never measured (a row then
// says nothing, rather than a placeholder), else the text, whether it is stale and the hover text.
// The figure is the test servers' one; a tunnel that only has the Telegram media sample shows that,
// labelled, since the two are not comparable. cls "media" asks for the media sample first: the
// panel of a list that is elected by those shows the figures it compares, not the test servers'.
function tpNote(id, cls) {
  const d = state.throughput, st = d && d.tunnels && d.tunnels[id];
  if (!st) return null;
  if (st.running) return { text: "↓ " + (st.live_mbps ? t("{0} Mbit/s", tpMbps(st.live_mbps)) : "…"), title: t("Measuring the speed now") };
  const why = st.reason ? tpReasonWord(st.reason) : "";
  // An exit that is up but forwards only some destinations is not a failed tunnel: no failure mark.
  const failed = !!why && st.reason !== "restricted";
  const media = !!st.media_at && (cls === "media" || !st.success_at);
  const at = media ? st.media_at : st.success_at, res = media ? st.media : st.success;
  if (!at) return why ? { text: st.reason === "restricted" ? "↓ ?" : "↓ —", failed, title: t("Speed not measured: {0}", why) } : null;
  const fresh = d.fresh_hours || 24;
  const stale = tpNow() - at > fresh * 3600000;
  let title = stale ? t("Measured more than {0} h ago: too old to choose a tunnel by", fresh)
    : t("Download speed through this tunnel, measured {0}", new Date(at).toLocaleString(typeof lang === "function" ? lang() : undefined));
  if (why) title = t("The last attempt failed: {0}", why) + ". " + title;
  if (!media && st.restricted && res.source) title += " " + t("This exit carries only some destinations; measured through {0}.", res.source);
  if (!media && st.media_at) title += " " + t("Telegram media file: {0} Mbit/s.", tpMbps(st.media.steady_mbps));
  if ((d.via || {})[id] === "core") title += " " + t("Measured through the proxy core: this connection has no interface of its own on the router.");
  return { text: "↓ " + t("{0} Mbit/s", tpMbps(res.steady_mbps)) + (media ? " (Telegram)" : "") + " · " + tpWhen(at), stale, failed, title };
}
function tpSpan(id, cls) {
  const n = tpNote(id, cls);
  return n ? el("span", { class: "tp-note" + (n.stale ? " stale" : "") + (n.failed ? " failed" : ""), title: n.title }, n.text) : null;
}
// tpBlocked says why a measurement cannot start now, "" when it can.
function tpBlocked(scope, id) {
  const d = state.throughput;
  if (!d) return "";
  if (d.supported === false) return t("This router cannot bind a download to a tunnel, so speed is not measured here.");
  if (scope === "tunnel" && !(d.measurable || []).includes(id)) {
    // A connection the proxy core carries is measured through the core's own outbound where the
    // router can do that (OpenWrt); the router says why it cannot right now.
    const why = (d.unmeasurable || {})[id];
    if (why === "core_down") return t("This connection runs inside the proxy core, which is not running, so its speed cannot be measured now.");
    if (why === "needs_apply") return t("This connection runs inside the proxy core. Apply once, and its speed can be measured through the core.");
    return t("This connection has no interface of its own on the router, so its speed cannot be measured apart from the others.");
  }
  if (d.usage && d.usage.remaining_bytes <= 0) return t("The monthly traffic budget for speed measurements is spent.");
  if (d.busy) return t("A speed measurement is already running.");
  return "";
}
// tpMine says whether the router is working on this very request (running or queued), by its own
// account: any tab, and a page loaded in the middle of the run, sees the same.
function tpMine(scope, id) {
  const d = state.throughput;
  if (!d || !d.busy) return false;
  const same = r => r && r.scope === scope && r.id === id;
  return same(d.active) || (d.queued || []).some(same) || state.tpMine === scope + ":" + id;
}
// tpButton is "Measure speed" for a tunnel, a group or a list. It holds no state of its own: what it
// says comes from state.throughput on every repaint, so a button a page re-rendered in the middle of
// a measurement is as right as the one that was pressed. While its own request runs it is the Stop
// control: a second press ends the run and drops the queue.
function tpButton(scope, id, cls, name) {
  const btn = el("button", { class: cls || "btn", type: "button", "data-tp-live": "1",
    "aria-label": t("Measure speed") + (name ? " " + name : "") }, t("Measure speed"));
  btn._tpLive = () => {
    const d = state.throughput, why = tpBlocked(scope, id);
    const mine = tpMine(scope, id);
    const run = mine && d.running && d.tunnels[d.running];
    btn.textContent = !mine ? t("Measure speed") : run && run.live_mbps ? t("{0} Mbit/s", tpMbps(run.live_mbps)) + " …" : t("Measuring…");
    btn.disabled = !!why && !mine;
    btn.title = mine ? t("Stop the measurement")
      : why || t("Downloads up to {0} MB through the tunnel and keeps none of it. Uses the line's traffic.", Math.round(((d && d.max_bytes) || 1e8) / 1e6));
  };
  btn._tpLive();
  btn.onclick = async () => {
    if (btn.disabled) return;
    btn.disabled = true;
    let started = false;
    const since = tpNow(); // the router's clock: the figures it reports are stamped with it
    try {
      if (tpMine(scope, id)) { state.tpMine = ""; await api.post("/api/throughput/measure", null, null, "DELETE"); }
      else { state.tpMine = scope + ":" + id; await api.post("/api/throughput/measure", { scope, id }); started = true; }
    } catch (e) { toast(e.message, "err"); }
    await loadThroughput(); // starts the watch while the router is busy
    tpRepaint(!(state.throughput && state.throughput.busy));
    // The button usually sits in a "More" menu that closed on this click, so the run has to say how
    // it went on its own: "Measuring…" now, then the figure or the reason, or a timeout verdict.
    if (started) tpVerdict(scope, id, name, since);
  };
  return btn;
}
// tpVerdict waits for a measurement this tab started and says how it ended: the figure, the reason it
// could not be taken, or that no answer came in time. It reads the state tpWatch keeps fresh.
const TP_VERDICT_MS = 180000;
async function tpVerdict(scope, id, name, since) {
  const who = name || nameOf(id) || id;
  toast(t("Measuring the speed of {0}…", who), "info");
  const deadline = Date.now() + TP_VERDICT_MS;
  while (Date.now() < deadline) {
    const d = state.throughput;
    if (d && !tpMine(scope, id) && !d.busy) break;
    await new Promise(r => setTimeout(r, 1000));
    if (!tpWatching) await loadThroughput();
  }
  const d = state.throughput;
  if (d && d.busy && tpMine(scope, id)) { toast(t("No result for {0} after {1} min: the measurement is still running.", who, Math.round(TP_VERDICT_MS / 60000)), "err"); return; }
  // A tunnel: its own figure. A group or a list measures its members: the count that got one.
  const ids = scope === "tunnel" ? [id] : Object.keys((d && d.tunnels) || {});
  const fresh = ids.map(x => ({ x, st: ((d && d.tunnels) || {})[x] })).filter(r => r.st && Math.max(r.st.success_at || 0, r.st.media_at || 0, r.st.at || 0) >= since - 5000);
  if (scope === "tunnel") {
    const st = fresh.length ? fresh[0].st : ((d && d.tunnels) || {})[id];
    if (st && st.success_at && st.success_at >= since - 5000) toast(t("{0}: ↓ {1} Mbit/s", who, tpMbps(st.success.steady_mbps)), "ok");
    else if (st && st.reason) toast(t("Speed of {0} not measured: {1}", who, tpReasonWord(st.reason)), "err");
    else toast(t("Speed of {0} not measured: {1}", who, tpReasonWord("")), "err");
    return;
  }
  const ok = fresh.filter(r => r.st.success_at && r.st.success_at >= since - 5000).length;
  toast(ok ? t("Speed measured for {0}: the figures are shown beside each member.", who) : t("Speed of {0} not measured: {1}", who, tpReasonWord("")), ok ? "ok" : "err");
}
// tpMediaList mirrors model.MediaList: whole words of the id and the name.
function tpMediaList(id, name) {
  return ((id || "") + " " + (name || "")).toLowerCase().split(/[^\p{L}\p{N}]+/u).some(w => ["telegram", "instagram", "youtube", "meta"].includes(w));
}
// tpPlanText says what the schedule would spend with the saved settings.
function tpPlanText(d) {
  const p = d && d.plan;
  if (!p) return "";
  if (!p.tunnels) return t("Nothing chooses a tunnel by speed, so the schedule has nothing to measure.");
  return t("The schedule fits the budget: {0} per tunnel every {1} h for {2} tunnels, about {3} a month; {4} stays for the Measure speed button.",
    fmtBytes(p.run_bytes), p.interval_hours, p.tunnels, fmtBytes(p.monthly_bytes), fmtBytes(p.reserve_bytes));
}
// tpRepaint tells everything on the page that shows a measurement to look again: each element marked
// data-tp-live has its _tpLive(done) called, done being true once nothing runs any more.
function tpRepaint(done) {
  document.querySelectorAll("[data-tp-live]").forEach(n => { if (n._tpLive) n._tpLive(!!done); });
}
// tpWatch polls once a second while a measurement runs, whoever started it (this page, another
// browser, the schedule), and stops when the router is idle again.
let tpWatching = false;
async function tpWatch() {
  if (tpWatching) return;
  tpWatching = true;
  try {
    for (let i = 0; i < 900; i++) {
      await new Promise(r => setTimeout(r, 1000));
      const d = await loadThroughput();
      if (d && !d.busy) break;
      tpRepaint(false);
    }
  } finally { tpWatching = false; tpRepaint(true); }
}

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
    if (kind === "domain") {
      const traceBox = el("div", { class: "ask-part" });
      body.appendChild(traceBox);
      try {
        trace = await api.get("/api/diagnostics/trace?domain=" + encodeURIComponent(value));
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
  } catch (e) { fail(e); }
}

// askVerdict turns the trace (where the router sends it) and the reach matrix (which exits open it)
// into the one sentence the question was asked for: reachable, blocked, which exit carries it, or a
// DNS problem. The tables below stay as the evidence. null when neither half came back.
function askVerdict(trace, reach) {
  if (trace && trace.resolve_error) return { cls: "err", text: t("DNS problem: the router cannot resolve this name ({0}).", trace.resolve_error) };
  const rows = (reach && reach.results) || [];
  const conns = (trace && trace.connections) || [], cfg = (trace && trace.configured) || [];
  const via = (conns.find(c => c.exit) || {}).exit || (cfg[0] && (cfg[0].outbound || "direct")) || "";
  const name = (id) => id === "direct" ? t("your provider (direct)") : (nameOf(id) || id);
  const okOn = rows.filter(x => x.reachable);
  if (via) {
    const row = rows.find(x => x.egress === via);
    if (row && row.reachable) return { cls: "ok", text: t("Reachable. It goes through {0}.", name(via)) };
    if (row) {
      const alt = okOn[0];
      return { cls: "err", text: alt ? t("Blocked through {0}, the exit it is routed to. It opens through {1}.", name(via), alt.name || alt.egress)
        : t("Blocked: it does not open through {0}, the exit it is routed to, or any other.", name(via)) };
    }
    if (!rows.length) return { cls: "muted", text: t("It goes through {0}. Reachability was not tested.", name(via)) };
  }
  if (!rows.length) return null;
  if (!okOn.length) return { cls: "err", text: t("Blocked: no exit reaches it.") };
  if (okOn.length === rows.length) return { cls: "ok", text: t("Reachable through every exit.") };
  return { cls: "warn", text: t("Reachable through {0} of {1} exits: {2}.", okOn.length, rows.length, okOn.map(x => x.name || x.egress).join(", ")) };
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
  const cfg = r.configured || [];
  if (cfg.length) {
    wrap.appendChild(el("div", { class: "card-title", style: "margin:14px 0 6px;font-size:13px" }, t("Configured rules & lists that match")));
    cfg.forEach(c => wrap.appendChild(el("div", { style: "padding:5px 0;border-bottom:1px solid var(--divider);font-size:13px" },
      el("span", { class: "badge", style: "margin-right:8px" }, c.kind),
      el("span", {}, "“" + c.id + "” → " + exitLabel(c.outbound)),
      c.why ? el("span", { class: "hint", style: "margin-left:8px" }, c.why) : null)));
  }
  const uneval = r.unevaluated || [];
  if (uneval.length) {
    wrap.appendChild(el("div", { class: "card-title", style: "margin:14px 0 6px;font-size:13px" }, t("May also match (can't check statically)")));
    uneval.forEach(c => wrap.appendChild(el("div", { style: "padding:5px 0;border-bottom:1px solid var(--divider);font-size:13px" },
      el("span", { class: "badge", style: "margin-right:8px" }, c.kind),
      el("span", {}, "“" + c.id + "” → " + exitLabel(c.outbound)),
      c.why ? el("span", { class: "hint", style: "margin-left:8px" }, c.why) : null)));
    wrap.appendChild(el("div", { class: "hint", style: "margin-top:6px" },
      t("These use geo/remote rule-sets whose contents aren't loaded here — test live to confirm.")));
  }
  if (r.note) wrap.appendChild(el("div", { class: "hint", style: "margin-top:10px" }, r.note));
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

// routeDestAction: a per-destination "Route" button that adds the observed destination (its sniffed
// domain, or the bare IP as an explicit /32-/128 CIDR) to a chosen routing list's manual entries —
// the "discover what a device reaches → route it" flow (COMMUNITY_BACKLOG Tier-B). It STAGES the
// change (updateDirty), exactly like the Routing page: nothing is applied until the user hits Apply,
// so mutating from this diagnostic view stays inside the review-before-apply model.
function routeDestAction(d) {
  const lists = (state.profile && state.profile.routing_lists) || [];
  const btn = el("button", { class: "btn btn-sm", title: t("Add this destination to a routing list (staged; apply on the toolbar)") }, t("Route"));
  const picker = el("span", { style: "display:none;align-items:center;gap:6px;margin-left:6px" });
  btn.onclick = () => {
    if (!lists.length) { toast(t("No routing lists yet — create one on the Routing page first."), "err"); return; }
    if (picker.style.display !== "none") { picker.style.display = "none"; return; }
    picker.innerHTML = "";
    const sel = el("select", { style: "font-size:12px;padding:2px 4px" }, ...lists.map(rl => el("option", { value: rl.id }, rl.name || rl.id)));
    const add = el("button", { class: "btn btn-sm btn-primary" }, t("Add"));
    add.onclick = async () => {
      const rl = lists.find(x => x.id === sel.value);
      if (!rl) return;
      const entry = d.domain || (String(d.dst).includes(":") ? d.dst + "/128" : d.dst + "/32");
      rl.manual = rl.manual || [];
      if (!rl.manual.includes(entry)) rl.manual.push(entry);
      try {
        // The whole list goes back, so it must still be the list as saved (QA-152).
        keepRev(rl, await api.post("/api/routing", rl, ifMatch(rl)));
        updateDirty();
        toast(t("Added {0} → {1}", entry, rl.name || rl.id), "ok");
        picker.style.display = "none";
        btn.textContent = t("Routed ✓"); btn.disabled = true;
      } catch (e) {
        const i = rl.manual.indexOf(entry); if (i >= 0) rl.manual.splice(i, 1); // roll back the optimistic add
        toast(e.message, "err");
      }
    };
    picker.append(sel, add);
    picker.style.display = "inline-flex";
  };
  return el("span", { style: "display:inline-flex;align-items:center" }, btn, picker);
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
  if (d.kind === "error") { wrap.appendChild(el("div", { class: "hint", style: "color:var(--err)" }, d.message || "error")); return; }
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
    const r = await fetch("/api/netdiag/stream?tool=" + encodeURIComponent(tool) + "&target=" + encodeURIComponent(target) + "&egress=" + encodeURIComponent(egress || ""), { signal: abort.signal });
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







/* ---------- Init Server (R8) ---------- */
let serverOptionsCache = null;
const SERVER_OPT_NAME = { "amneziawg": "AmneziaWG", "vless-reality": "VLESS-Reality" };

async function renderServer(view) {
  view.appendChild(el("div", { class: "block-head" },
    el("div", {},
      el("div", { class: "desc" }, "Provision and manage proxy servers over SSH. WayHop installs what you pick, auto-adds the client to Connections and tests it — keep several servers for redundancy, and harden fresh ones with key-only login.")),
    el("div", { class: "side" },
      addButton(t("+ Add server"), openAddServer, t("Provision a new remote server over SSH and add its client to Connections")))));

  const loadingSrv = el("div", { class: "hint", style: "margin:18px 0" }, t("loading servers…"));
  view.appendChild(loadingSrv);
  let servers;
  try { servers = (await api.get("/api/servers")) || []; }
  catch (e) { loadingSrv.remove(); renderError(view, e); return; }
  loadingSrv.remove();

  if (!servers.length) {
    const headAdd = view.querySelector(".block-head .btn-add");
    if (headAdd) headAdd.hidden = true; // the empty state carries the one primary action
    view.appendChild(el("div", { class: "card" }, emptyState(t("No servers yet"),
      t("Add a VPS to provision it into a VPN endpoint. Keep more than one for redundancy. Sign-in details are not stored on the router; this browser tab keeps them until you reload."), null,
      { label: t("+ Add server"), onclick: openAddServer })));
    return;
  }
  // Lay the servers out across the width instead of one full-width card per server.
  //
  // Each card holds a name, two short status lines and four buttons — measured at 1920px, the ink
  // covered 47% of a 1444px card and the empty middle was 746px. Worse, the hole grew one-for-one
  // with the screen: from 1280 to 1920 the card gained 455px and the gap gained 455px, so not one of
  // those pixels reached the content. Failover already solves exactly this for its group cards with
  // an auto-fit strip; this is the same shape, so it gets the same treatment.
  const strip = el("div", { class: "srv-strip" });
  servers.forEach(sv => strip.appendChild(serverCard(sv)));
  view.appendChild(strip);
}







// usesSelfSignedTLS detects, from the option's own copy, whether the protocol
// provisions with a self-signed certificate (and therefore needs a "bring your own
// domain+cert" caveat). Data-driven — looks for the phrase the catalog Details use
// ("self-signed") or the insecure=1 marker — so adding/removing such a protocol
// server-side needs no UI change, and never hard-codes protocol ids.
function usesSelfSignedTLS(o) {
  const hay = [o.summary || ""].concat(o.details || []).join(" ").toLowerCase();
  return hay.includes("self-signed") || hay.includes("insecure=1") || hay.includes("skip-cert-verify");
}

// protoCard builds one selectable protocol card (a <label> so the whole card toggles
// its checkbox). Read-only, fully escaped via el(); reuses the existing install-grid
// / proto-card / opt-details classes.
// serverOptText localizes one line of the provisioning catalogue (internal/initserver/options.go).
// The lines are fixed English sentences, listed for the i18n gate in page-server.js; the MTProto line
// carries the telemt version, port and cover site, so it is matched and translated as a template.
function serverOptText(d) {
  const m = /^telemt (\S+) on TCP :(\d+), fake-TLS imitating (\S+); the static build is checked against its published sha256 before it is installed\.$/.exec(d || "");
  if (m) return t("telemt {0} on TCP :{1}, fake-TLS imitating {2}; the static build is checked against its published sha256 before it is installed.", m[1], m[2], m[3]);
  return t(d);
}
function protoCard(o, checked) {
  const cb = el("input", { type: "checkbox" });
  cb.checked = !!checked;
  const selfSigned = usesSelfSignedTLS(o);
  const card = el("label", { class: "proto-card" }, cb,
    el("div", {},
      el("div", { class: "pt" }, t(o.name),
        o.recommended ? el("span", { class: "tag-ok" }, t("recommended")) : null,
        selfSigned ? el("span", { class: "tag-ok", style: "color:var(--warn);background:var(--warn-tint)", title: t("Provisions with a self-signed TLS certificate") }, t("self-signed TLS")) : null,
        o.port ? el("span", { class: "hint", style: "margin-left:8px;font-weight:400" }, (o.transport || "tcp") + " :" + o.port) : null),
      el("div", { class: "pd" }, t(o.summary)),
      // One line per protocol; its paragraphs open on "More" (S3-04, S-05). A button, not <details>, so
      // a click on it does not also tick the card's checkbox through the label.
      ...(() => {
        const items = (o.details || []).map(d => el("li", {}, serverOptText(d)));
        if (!items.length) return [];
        const ul = el("ul", { class: "opt-details", hidden: "" }, ...items);
        const more = el("button", { class: "btn-link proto-more", type: "button", "aria-expanded": "false",
          onclick: ev => { ev.preventDefault(); ul.hidden = !ul.hidden; more.setAttribute("aria-expanded", ul.hidden ? "false" : "true"); more.textContent = ul.hidden ? t("More…") : t("Less"); } }, t("More…"));
        return [more, ul];
      })()));
  return { cb, card };
}















// openVersions — per-server binary version check + update (over SSH, creds not stored).
// Reads sing-box (Reality core) + AmneziaWG versions, compares sing-box to its latest
// GitHub release, and offers a gated per-binary update.
async function openVersions(sv) {
  const c = credsBlock(sv);
  const con = smartConsole();
  const results = el("div", { style: "margin-top:14px" });
  const checkBtn = el("button", { class: "btn btn-primary" }, t("Check versions"));
  modal({
    title: t("Binary versions") + " — " + ((sv && (sv.name || sv.host)) || t("server")),
    body: el("div", {}, c.node,
      el("div", { class: "hint", style: "margin-top:6px" }, "Reads sing-box + AmneziaWG versions on the server over SSH and compares sing-box to its latest release. Updating restarts that service briefly and keeps a backup of the old binary on the server."),
      con.node, results),
    footer: checkBtn,
  });
  checkBtn.addEventListener("click", async () => {
    const cr = c.get();
    if (!checkFields(c.checks(true))) return; // signs in over SSH: address, user and the password or key, under each field
    checkBtn.disabled = true; checkBtn.textContent = t("Checking…"); results.innerHTML = "";
    try {
      const r = await api.post("/api/server/check-versions", { server_id: sv && sv.id, ...cr });
      con.run(r.job_id, v => {
        checkBtn.disabled = false; checkBtn.textContent = t("Re-check");
        if (v.ok) c.remember(); // signed in: the update buttons and the other dialogs reuse it
        if (v.ok && v.result) renderVersionTable(results, v.result, sv, c, con);
        else toast("Version check failed — see console", "err");
      });
    } catch (e) { checkBtn.disabled = false; checkBtn.textContent = t("Check versions"); toast(e.message, "err"); }
  });
}





/* ---------- Settings (M10) ---------- */
// restartNote is the quiet caption under a field that only takes effect after the daemon restarts.
// It used to be an amber "↻ restart" pill beside the label: the same size and shape as the filter
// chips above the list, one of which IS a button, so it read as an action (UI review cycle 2, B-S3).
// It is text now: an icon and a sentence in caption grey, no fill, no hover, no pointer. Where a
// field or card needs it, the builder marks it data-restart and settingsIndex draws the caption.
function restartNote() {
  return el("div", { class: "restart-note" },
    el("span", { class: "restart-note-i", "aria-hidden": "true" }, "↻"), t("Daemon restart needed"));
}

// secretInput is a password-type field with a Show/Hide reveal toggle, for values
// that shouldn't sit in plain sight on an unauthenticated LAN panel (the clash
// secret, the watchdog webhook URL which commonly embeds a token). Returns the
// input (read .value) plus the row to place in a .field.
// `label` names WHICH secret this reveals: the page carries more than one, and a bare "Show"
// is indistinguishable between them to anyone not reading the surrounding layout.
function secretInput(v, ph, label) {
  const input = el("input", { type: "password", value: v == null ? "" : String(v), placeholder: ph || "", autocomplete: "off", spellcheck: "false" });
  const toggle = el("button", { class: "btn btn-sm reveal", type: "button", "aria-label": t("Show") + (label ? " " + label : "") }, t("Show"));
  toggle.addEventListener("click", () => {
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    toggle.textContent = show ? t("Hide") : t("Show");
    toggle.setAttribute("aria-label", (show ? t("Hide") : t("Show")) + (label ? " " + label : ""));
  });
  return { input, row: el("div", { class: "secret-row" }, input, toggle) };
}

// Settings client-side validation mirrors config.Validate on the server (which is
// still the authority); it just catches the common foot-guns before a round-trip
// (a blank port that becomes 0 → 400, a malformed listen, a non-URL webhook).
function isHostPort(s) { const m = /^(.*):(\d{1,5})$/.exec(s || ""); return !!m && +m[2] >= 1 && +m[2] <= 65535; }
function isHTTPUrl(s) { return /^https?:\/\/[^\s/]\S*$/i.test(s); }
function normalizeHostJS(h) {
  // Mirror the server's normalizeHost: strip :port and IPv6 brackets, lower-case.
  // A bare IPv6 (multiple colons, no brackets) must NOT have its last group treated
  // as a port, so only strip :port when there's exactly one colon.
  h = String(h || "").trim().toLowerCase();
  const m = h.match(/^\[(.+?)\](?::\d+)?$/); // [ipv6] or [ipv6]:port
  if (m) return m[1];
  if (h.split(":").length == 2) h = h.replace(/:\d+$/, "");
  return h;
}
function validateSettingsClient(next) {
  const errs = [];
  if (!isHostPort(next.listen)) errs.push(t("Listen must be host:port (for example :8088)."));
  const pv = [next.ports.ui, next.ports.clash, next.ports.dns, next.ports.mixed];
  if (pv.some(p => !(p >= 1 && p <= 65535))) errs.push(t("Every port must be between 1 and 65535."));
  else if (new Set(pv).size !== pv.length) errs.push(t("The four ports must all be different."));
  if (next.clash.controller && !isHostPort(next.clash.controller)) errs.push(t("Clash controller must be host:port."));
  if (next.core_restart && !/^(([01]?\d|2[0-3]):[0-5]\d|([1-9]|1\d|2[0-4])h)$/.test(next.core_restart)) errs.push(t("Scheduled core restart") + ": HH:MM / 1h-24h");
  if (next.watchdog.notify_url && !isHTTPUrl(next.watchdog.notify_url)) errs.push(t("Webhook URL must start with http:// or https://."));
  (next.updater.mirrors || []).forEach(m => m && !isHTTPUrl(m) && errs.push(t("Component download mirror is not a URL: ") + m));
  return errs;
}

// Module-scoped so the nav-guard registry's checker (registered per render) always
// reads the live dirty state.
let _settingsDirty = false;
// Names of saved settings that wait for a daemon restart (null = none). Module-scoped so leaving and
// reopening Settings still shows the restart notice; a restart reloads the page, which clears it.
let _settingsRestartPending = null;

/* ---------- Settings section navigator ----------
 * Settings carried thirteen sibling cards with no grouping: 32 controls over 3.5 screens, twice the
 * density of any other page, and the reason the panel reads as cluttered. The cards are grouped into
 * four sections and one is shown at a time, so the page opens at about one screen.
 *
 * Nothing is removed and nothing is collapsed away permanently — this is navigation, not a reduction
 * of the product. Every card is still BUILT on render; the hidden ones are simply detached. That
 * matters for correctness: Save reads the input elements through the closures renderSettings holds,
 * so a field the user never navigated to still submits the value it loaded with. Detaching cannot
 * silently blank a setting.
 */

// ── Settings index ────────────────────────────────────────────────────────────────────────────
// One searchable table instead of fourteen cards behind four tabs.
//
// Tabs made every question a hunt. "Which port does the panel listen on" meant guessing whether that
// lived under Panel or Routing & core, and "what have I changed" was unanswerable at any price. The
// index is one list of every setting with the facets that actually get asked about.
//
// It is built by MOVING the live controls out of the cards the page already constructed, not by
// re-creating them. Re-creating would mean a second definition of every field, free to drift from
// the one that saves — and the save button reads these exact elements.
//
// SETTING_META maps a field's label to what a reader needs to filter by. `cfg` is the dotted path in
// the daemon config, used to compare against GET /api/config/defaults; a field with no path cannot
// be judged against a default and says so rather than silently sitting out the filter.
// hostOfListen takes the host half of a "host:port" listen string — "" for ":8088", which means
// "all interfaces". The Listen host field edits only this half; the port lives under Ports → Web UI.
function hostOfListen(v) {
  const s = String(v || "");
  const i = s.lastIndexOf(":");
  return i < 0 ? s : s.slice(0, i);
}

const SETTING_META = {
  "Theme": { browser: true },
  "Language": { browser: true },
  // `project` maps the raw config value to what this field actually edits. Without it the badge
  // compared a HALF against a WHOLE: the field holds the host ("" = all interfaces) while cfg.listen
  // is "host:port". Measured on a live Keenetic — default listen ":8088", current listen
  // ":8088", the setting untouched — and the row still carried "not default", with a tooltip
  // reading "Default is :8088" over a field where that string would not be a valid entry.
  "Listen host": { cfg: "listen", project: hostOfListen, lockout: true, restart: true },
  "Web UI": { cfg: "ports.ui", lockout: true, restart: true },
  "Addresses the panel opens by": { cfg: "allowed_hosts", project: v => (v || []).join("\n"), lockout: true },
  "Allow access through a proxy on this router (KeenDNS)": { cfg: "trust_proxy_headers" },
  "Clash API": { cfg: "ports.clash", restart: true },
  "DNS": { cfg: "ports.dns", restart: true },
  "Mixed (socks+http)": { cfg: "ports.mixed", restart: true },
  "Mode": { cfg: "routing_mode" },
  "Block QUIC for traffic that goes through tunnels": { cfg: "block_quic" },
  "Demo mode": { cfg: "demo", restart: true },
  // The paths are the daemon's own json names — `offload` / `offload_devices`, which is what the page
  // reads on load and sends on save. They were written here as `flow_offload…`, matching nothing, so
  // both rows silently sat out the "not default" filter for want of a field that does not exist.
  "Flow offload": { cfg: "offload" },
  "Offload devices": { cfg: "offload_devices" },
  "sing-box binary": { cfg: "singbox.bin", restart: true },
  "sing-box config": { cfg: "singbox.config", restart: true },
  "Clash controller": { cfg: "clash.controller" },
  "Clash secret": { cfg: "clash.secret", secret: true },
  // A prepended outbound carries a server's credentials.
  "Core override (JSON)": { cfg: "core_override", secret: true },
  "Notify webhook URL": { cfg: "watchdog.notify_url", secret: true },
  "Scheduled core restart": { cfg: "core_restart" },
  "Connectivity-check target": { cfg: "failsafe.target" },
  "Tunnel speed measurements": { cfg: "throughput.scheduled" },
  "Monthly traffic budget, MB": { cfg: "throughput.monthly_budget_mb" },
  "Your own test file URL": { cfg: "throughput.custom_url" },
};

const SETTINGS_SECTION_ORDER = ["Routing & core", "Reliability", L("Notifications"), L("Appearance"), L("Panel access"),
  "Maintenance", L("Backups"), "Advanced settings"];

// Facets, in the order they are offered. Each is a question someone actually arrives with.
const SETTING_FACETS = [
  ["changed", "changed by you", "Edited on this page and not saved yet"],
  ["nondefault", "not default", "Differs from a fresh install"],
  ["restart", "needs a restart", "Saving is not enough — the daemon has to come back"],
  ["lockout", "can lock you out", "Get this wrong and the panel stops answering"],
  ["browser", "browser only", "Stored in this browser, never sent to the router"],
];

// tuckProse moves a row's explanatory paragraphs behind a disclosure, leaving the controls visible.
//
// The old cards carried their reasoning as body text, which is right when you are reading one card
// and wrong when you are scanning twenty-four rows: the prose alone made the index three screens
// tall, and the thing being explained scrolled off with it. The warnings that must survive a scan
// are already chips on the row — this is the long-form "why", available on demand.
//
// Short hints stay put: a one-line note costs nothing and hiding it would just add a click.
function tuckProse(wrap) {
  const hints = [...wrap.querySelectorAll(":scope > .hint")];
  const long = hints.filter(h => (h.textContent || "").trim().length > 90);
  if (long.length < 1) return;
  const total = long.reduce((n, h) => n + h.textContent.length, 0);
  if (total < 120) return;
  const det = el("details", { class: "sx-why" }, el("summary", {}, t("why this matters")));
  // Insert the disclosure where the first paragraph was, so the reading order does not jump.
  long[0].parentNode.insertBefore(det, long[0]);
  long.forEach(h => det.appendChild(h));
}

// settingValueOf fingerprints everything a row can hold, not just its first control.
//
// Reading only the first one made "changed by you" quietly incomplete on exactly the rows that hold
// several: ticking "Allow auto-reboot" or editing the mirror list left the row looking untouched,
// because the fingerprint was taken from a sibling nobody had typed in. A filter that reports fewer
// changes than were made is worse than no filter — it is a reassurance.
function settingValueOf(node) {
  if (!node) return "";
  const parts = [];
  node.querySelectorAll("input, select, textarea").forEach(c => {
    if (c.type === "file") return; // a file picker holds no persisted setting
    parts.push(c.type === "checkbox" ? (c.checked ? "1" : "0") : String(c.value == null ? "" : c.value));
  });
  return parts.join("\u0000");
}

// settingPrimaryValue is the single value compared against the daemon's default. Only a row mapped
// to one config path has a default to compare with, and those rows hold exactly one control.
function settingPrimaryValue(node) {
  if (!node) return "";
  const c = node.querySelector("input, select, textarea");
  if (!c) return "";
  if (c.type === "checkbox") return c.checked ? "1" : "0";
  return String(c.value == null ? "" : c.value);
}

// dig walks a dotted path into the defaults object. Returns undefined for a path the defaults do
// not carry, which the caller treats as "cannot judge" rather than as "empty".
function dig(obj, path) {
  return String(path).split(".").reduce((o, k) => (o == null ? undefined : o[k]), obj);
}

// opts.onFilter runs after every search or filter change (the save bar says when it hides an edit).
function settingsIndex(view, defaults, opts) {
  opts = opts || {};
  const cards = [...view.querySelectorAll(":scope > .card[data-section]")];
  if (!cards.length) return;

  const rows = [];
  cards.forEach(card => {
    const section = card.getAttribute("data-section");
    const titleEl = card.querySelector(".card-title");
    const cardTitle = titleEl ? (Array.from(titleEl.childNodes).filter(n => n.nodeType === 3)
      .map(n => n.textContent).join(" ").trim() || titleEl.textContent.trim()) : section;
    // A card marked data-restart applies it to every field inside it (Ports: all four bind at start).
    const cardRestart = card.hasAttribute("data-restart");
    // A card with its own Save (account, subscription, Telegram) is not part of the page's save bar:
    // its rows never count as "changed" there, or the bar would promise to save what it does not send.
    const ownSave = card.hasAttribute("data-own-save");
    const tag = card.hasAttribute("data-tag");
    const fields = [...card.querySelectorAll(".field")];
    if (fields.length) {
      fields.forEach(f => {
        const lab = f.querySelector("label");
        const name = lab ? (Array.from(lab.childNodes).filter(n => n.nodeType === 3)
          .map(n => n.textContent).join(" ").trim() || lab.textContent.trim()) : cardTitle;
        rows.push({ name, section, card: cardTitle, node: f, ownSave, tag,
          restart: cardRestart || f.hasAttribute("data-restart") });
      });
      // Anything in the card that is not a .field — checkboxes, textareas, buttons, hints — moves as
      // one "rest of this card" row so no control is left behind in a card about to be removed.
      // A child that wraps fields together with other controls (the subscription card builds its whole
      // body in one div) moves too: its fields still go to their own rows, since a row's node is moved
      // out when the list is drawn, and what is left of it stays here. Leaving it out lost the card's
      // Save, Refresh now and its checkboxes whenever its async body was in place before this ran.
      const loose = ch => [...ch.querySelectorAll("input, select, textarea, button")].some(c => !fields.some(f => f.contains(c)));
      const leftovers = [...card.children].filter(ch =>
        ch !== titleEl && !ch.classList.contains("card-title") && !fields.includes(ch) &&
        (!fields.some(f => ch.contains(f)) || loose(ch)));
      if (leftovers.some(l => l.querySelector("input, select, textarea, button") || l.tagName === "BUTTON")) {
        const wrap = el("div", { class: "sx-rest" });
        leftovers.forEach(l => wrap.appendChild(l));
        tuckProse(wrap);
      rows.push({ name: cardTitle, section, card: cardTitle, node: wrap, restart: cardRestart, group: true, ownSave });
      }
    } else {
      const wrap = el("div", { class: "sx-rest" });
      [...card.children].forEach(ch => { if (ch !== titleEl) wrap.appendChild(ch); });
      tuckProse(wrap);
      rows.push({ name: cardTitle, section, card: cardTitle, node: wrap, restart: cardRestart, group: true, ownSave });
    }
  });
  cards.forEach(c => c.remove());

  rows.forEach(r => {
    const meta = SETTING_META[r.name] || {};
    r.meta = meta;
    r.restart = r.restart || !!meta.restart;
    r.lockout = !!meta.lockout;
    r.browser = !!meta.browser;
    r.initial = settingValueOf(r.node);
    // What the row can be FOUND by. Built once, here, after tuckProse has moved the prose into the
    // row: the index's whole promise is "one list you can search", and until now the haystack was
    // name + card + section + config path, so any word that appears only in the explanation was
    // invisible. Measured on a live router: searching "dev-no-auth" reported "0 of 26
    // settings" while that exact word was on screen in one of them.
    //
    // textContent deliberately: it includes the collapsed "why this matters" disclosure, and it does
    // NOT include input VALUES — so a typed password or token can never be matched, or revealed by
    // the fact that it matched.
    r.hay = (r.name + " " + r.card + " " + r.section + " " + (r.meta.cfg || "") + " "
      + (r.node.textContent || "")).toLowerCase().replace(/\s+/g, " ");
    r.hay += " " + t(r.section).toLowerCase(); // Its heading is on screen, so it can be searched for in the page's language.
    // The row shows the name once, in its key column, so the field's own <label> is hidden. A hidden
    // label is not announced, which would leave the control with no accessible name at all — the
    // exact defect the button-name gate exists to prevent, arriving through the back door. Name the
    // control directly instead, unless it already carries a name of its own.
    if (!r.group) {
      const ctl = r.node.querySelector("input, select, textarea");
      if (ctl && !ctl.getAttribute("aria-label") && !ctl.getAttribute("aria-labelledby")) {
        ctl.setAttribute("aria-label", r.name);
      }
    }
    // "not default" is only claimable for a field whose config path is known AND whose default the
    // daemon actually reports. A secret is never compared: the current value is redacted, so any
    // comparison would be against a mask and would call every secret "customised".
    r.tracked = !!(meta.cfg && !meta.browser && !meta.secret && defaults && dig(defaults, meta.cfg) !== undefined);
    if (r.tracked) {
      const d = dig(defaults, meta.cfg);
      const projected = meta.project ? meta.project(d) : d;
      const dv = typeof projected === "boolean" ? (projected ? "1" : "0") : String(projected == null ? "" : projected);
      r.nondefault = settingPrimaryValue(r.node) !== dv;
      r.defaultText = dv === "" ? t("(blank)") : dv;
    }
  });

  // Order. The list arrives in the order the CARDS were built, which is an implementation detail:
  // measured on a live router, Panel appeared at rows 2, 9, 14–17 and 23, Maintenance at 4,
  // 18, 24 and 25 — the same subject scattered down the page with nothing to say why. Tabs are not
  // the answer here (they were deliberately dropped; see the navigator note above), so the flat list
  // is SORTED instead: rows of one section sit together, and cards keep their internal order.
  //
  // Stable and derived from the page itself — the first appearance of a section or card defines its
  // position — so adding a card cannot silently reshuffle everything, and no second list of section
  // names has to be kept in step with the page.
  const seenOrder = (key, seen) => {
    if (!seen.has(key)) seen.set(key, key === "Advanced settings" ? 1e6 : seen.size); // "Advanced" always last
    return seen.get(key);
  };
  const sectionOrder = new Map(), cardOrder = new Map();
  // The most consequential first (C3B-S5, B-S9): routing and the core, then what keeps it running,
  // who is told, the panel itself, upkeep, backups; "Advanced" last. A section not named here follows.
  SETTINGS_SECTION_ORDER.forEach(k => seenOrder(k, sectionOrder));
  rows.forEach(r => {
    r.sortSection = seenOrder(r.section, sectionOrder);
    r.sortCard = seenOrder(r.section + " :: " + r.card, cardOrder);
  });
  rows.sort((a, b) => (a.sortSection - b.sortSection) || (a.sortCard - b.sortCard));

  const box = el("div", { class: "sx" });
  const search = el("input", { type: "text", class: "sx-search", placeholder: t("Search settings — port, offload, webhook, theme…") });
  search.setAttribute("aria-label", t("Search settings"));
  const count = el("div", { class: "hint sx-count" });
  const facetBar = el("div", { class: "sx-facets" });
  const active = new Set();
  const list = el("div", { class: "sx-list" });
  const sectionHeads = new Map();

  const apply = () => {
    const q = search.value.trim().toLowerCase();
    let shown = 0;
    rows.forEach(r => {
      let ok = !q || r.hay.includes(q);
      if (ok && active.has("changed")) ok = !r.ownSave && settingValueOf(r.node) !== r.initial; // as changedRows (U-C2)
      if (ok && active.has("nondefault")) ok = !!r.nondefault;
      if (ok && active.has("restart")) ok = r.restart;
      if (ok && active.has("lockout")) ok = r.lockout;
      if (ok && active.has("browser")) ok = r.browser;
      r.el.style.display = ok ? "" : "none";
      if (ok) shown++;
    });
    sectionHeads.forEach((head, section) => {
      head.style.display = rows.some(r => r.section === section && r.el.style.display !== "none") ? "" : "none";
    });
    // A search or filter that finds something under "Advanced" opens it; clearing them leaves it as is.
    const adv = sectionHeads.get("Advanced settings");
    if (adv && (q || active.size) && adv.style.display !== "none") adv.open = true;
    const untracked = rows.filter(r => !r.tracked && !r.browser && !r.group).length;
    count.textContent = t("{0} of {1} settings", shown, rows.length)
      + (active.has("nondefault") && untracked
        ? " · " + t("{0} cannot be compared with a default", untracked) : "");
    // Nothing matched: say so with the way back, instead of a blank list (C3B-S2).
    empty.hidden = shown > 0;
    emptyText.textContent = q ? t("No setting matches «{0}».", search.value.trim()) : t("No setting matches these filters.");
    if (opts.onFilter) opts.onFilter(q, active.size > 0);
  };
  const clearAll = () => {
    search.value = "";
    active.clear();
    facetBar.querySelectorAll(".sx-facet").forEach(b => { b.classList.remove("on"); b.setAttribute("aria-pressed", "false"); });
    apply();
  };
  const emptyText = el("span", {});
  const empty = el("div", { class: "sx-empty", role: "status", hidden: "" }, emptyText, " ",
    el("button", { class: "btn btn-sm", type: "button", onclick: () => { clearAll(); search.focus(); } }, t("Clear search")));

  SETTING_FACETS.forEach(([key, label, hint]) => {
    const b = el("button", { class: "btn btn-sm sx-facet", title: hint,
      "aria-pressed": "false", "aria-label": t("Filter: {0}", t(label)) }, label);
    b.addEventListener("click", () => {
      if (active.has(key)) { active.delete(key); b.classList.remove("on"); b.setAttribute("aria-pressed", "false"); }
      else { active.add(key); b.classList.add("on"); b.setAttribute("aria-pressed", "true"); }
      apply();
    });
    facetBar.appendChild(b);
  });

  rows.forEach(r => {
    // Status words, not controls: plain caption text (see .sx-chip). The filter buttons above the list
    // are the only pill-shaped things on the page, so nothing here can be mistaken for one of them.
    const chips = el("span", { class: "sx-chips" });
    if (r.lockout) chips.appendChild(el("span", { class: "sx-chip warn", title: t("Get this wrong and the panel stops answering") }, t("lock-out risk")));
    if (r.browser) chips.appendChild(el("span", { class: "sx-chip", title: t("Stored in this browser, never sent to the router") }, t("browser only")));
    if (r.nondefault) chips.appendChild(el("span", { class: "sx-chip", title: t("Default is {0}", r.defaultText) }, t("not default")));
    // Name, where it used to live, and the chips all on one line. Stacking them made a plain row
    // three lines tall, and twenty-four of those is three screens — the density the index exists to
    // undo. The section is kept because search matches on it and because "which card was this in"
    // is how anyone who knew the old page will look for it.
    // The card is named beside a row only where the row's own name is ambiguous without it (the Ports
    // card's "DNS"): sections already group, and the old tags named the wrong card (B-S7, C3B-S5).
    const where = r.tag && r.card && r.card !== r.name ? r.card : "";
    r.el = el("div", { class: "sx-row" + (r.group ? " group" : "") },
      el("div", { class: "sx-key" },
        el("span", { class: "sx-name" }, r.name),
        where ? el("span", { class: "sx-where" }, where) : null,
        chips),
      // The restart caption sits under the control it is about, not on the label line (B-S3, S8).
      el("div", { class: "sx-ctl" }, r.node, r.restart ? restartNote() : null));
    // The section stands over its rows, not repeated in each.
    if (!sectionHeads.has(r.section)) {
      // "Advanced" is a fold: its heading is the summary and its rows live inside it.
      const head = r.section === "Advanced settings"
        ? el("details", { class: "sx-adv" }, el("summary", { class: "sx-section" }, t(r.section)))
        : el("div", { class: "sx-section" }, t(r.section));
      sectionHeads.set(r.section, head);
      list.appendChild(head);
    }
    const into = sectionHeads.get(r.section);
    if (into.tagName === "DETAILS") into.appendChild(r.el); else list.appendChild(r.el);
  });

  search.addEventListener("input", apply);
  // The "changed by you" facet is only truthful if it re-evaluates after an edit.
  list.addEventListener("input", () => { if (active.has("changed") || active.has("nondefault")) apply(); });
  list.addEventListener("change", () => { if (active.has("changed") || active.has("nondefault")) apply(); });

  box.appendChild(el("div", { class: "sx-top" }, search, facetBar));
  box.appendChild(count);
  box.appendChild(empty);
  box.appendChild(list);
  view.appendChild(box);
  // "#settings?q=…" opens the index already searched (the import dialog links the subscription filter).
  const hq = new URLSearchParams((location.hash.split("?")[1]) || "").get("q");
  if (hq) search.value = hq;
  apply();
  const changedRows = () => rows.filter(r => !r.ownSave && settingValueOf(r.node) !== r.initial);
  // The save bar counts changed settings from these rows: the same source the "changed by you"
  // filter reads, so the two can never disagree (B-S1: the bar counted config leaves, and the panel
  // port is two of them, listen and ports.ui, so one edit read "Changed: 2").
  return {
    changed: changedRows,
    // Edited rows the search or a filter hides: the save bar says so with a Show (C3B-S2, RULES S9).
    hiddenChanged: () => changedRows().filter(r => r.el.style.display === "none" || (r.el.closest("details") && !r.el.closest("details").open)),
    showChanged: () => {
      clearAll();
      const first = changedRows()[0];
      if (!first) return;
      const fold = first.el.closest("details");
      if (fold) fold.open = true;
      first.el.scrollIntoView({ block: "center" });
      const ctl = first.node.querySelector("input, select, textarea");
      if (ctl) ctl.focus({ preventScroll: true });
    },
    refilter: apply,
    rebase: () => rows.forEach(r => { r.initial = settingValueOf(r.node); }),
  };
}

// telegramCard — the Telegram bot's row in Settings. Only the frame lives here: page-telegram.js,
// loaded as the page renders, fills in the state and opens the manager, so the bot adds almost nothing
// to the initial payload. No inputs in the card: the bot's settings have their own routes, and a field
// here would count towards this page's "unsaved changes" that its Save does not store.
// With bridge set it is the Telegram bridge's card instead (gap 13), on the same terms.
function telegramCard(bridge) {
  const card = el("div", { class: "card", "data-section": L("Notifications"), "data-own-save": "" });
  card.appendChild(el("div", { class: "card-title", style: "margin-bottom:8px" }, bridge ? t("Telegram bridge") : t("Telegram bot")));
  card.appendChild(el("div", { class: "hint", style: "margin-bottom:10px" }, bridge
    ? t("Telegram without a tunnel for phones and computers on this network: a proxy on the router's LAN address.")
    : t("Status, alerts and Keep / Roll back from your phone. The router talks to Telegram itself, so no port has to be opened.")));
  const slot = el("div", { class: "tg-card" }, el("span", { class: "hint" }, t("loading…")));
  card.appendChild(slot);
  loadChunk("page-telegram").then(() => (bridge ? tgBridgeCardFill : telegramCardFill)(slot)).catch(e => {
    slot.innerHTML = "";
    slot.appendChild(el("span", { class: "hint" }, errNode(e.message)));
  });
  // The status line follows the bot while the page is open (U-D7: it said "Online" long after the bot
  // lost its server, until a reload): re-read every 15 s and when the tab comes back into focus. Not
  // while a dialog is open or focus is on the card's button, which a refill would replace.
  const refill = () => {
    // The slot, not the card: the Settings page moves the card's contents into its own layout.
    if (!document.contains(slot)) { clearInterval(iv); window.removeEventListener("focus", refill); return; }
    if (document.hidden || document.querySelector(".modal-backdrop") || slot.contains(document.activeElement)) return;
    if (bridge ? typeof tgBridgeCardFill !== "function" : typeof telegramCardFill !== "function") return; // chunk not loaded yet
    (bridge ? tgBridgeCardFill : telegramCardFill)(slot);
  };
  const iv = setInterval(refill, 15000);
  window.addEventListener("focus", refill);
  return card;
}

// accountCard — the operator's own account: who is signed in, changing the password, signing out.
//
// It fills from /api/auth/status after mount, so a slow answer never holds up the rest of Settings,
// and it renders one of three states because the panel genuinely has three: a password is set, the
// operator declined one, or authentication is off for this process (--dev-no-auth / demo), which is
// not a thing anybody can change from here and must not be presented as if it were.
function accountCard(status) {
  const card = el("div", { class: "card", "data-section": L("Panel access"), "data-own-save": "" });
  card.appendChild(el("div", { class: "card-title", style: "margin-bottom:12px" }, t("Account")));
  // Flat on purpose: settingsIndex indexes each direct-child .field as its own searchable row and
  // sweeps the remaining direct children into one "rest of this card" row. Nesting them under a
  // wrapper hid the warning and the button from the page's own search — the fields were indexed and
  // everything explaining them was not.
  const body = card;
  // Built SYNCHRONOUSLY from a status the caller already awaited. settingsIndex dismantles every card
  // into searchable rows at the end of the render, so a card that fills itself from a later promise is
  // empty when that runs — and an empty card indexes to nothing, which is how this section disappeared
  // from the page entirely on its first outing.
  (() => {
    if (!status) {
      body.appendChild(el("div", { class: "hint" }, t("The account state could not be read.")));
      return;
    }
    if (status.passwordless) {
      body.appendChild(el("div", { class: "upd-target-warn" },
        el("strong", {}, t("This panel has no password.")),
        el("span", {}, t("Everyone who can reach it on this network can change routing, DNS and read every tunnel's keys. Other websites cannot drive it — cross-site requests are refused — but nobody here is asked who they are."))));
      body.appendChild(setPasswordForm());
      return;
    }
    // --dev-no-auth or the loopback demo. The status reports configured/authenticated so the panel
    // opens; `bypass` is what distinguishes it from a real account, and without it this card would
    // offer a password form that the daemon refuses (there is no stored credential to change).
    if (status.bypass || !status.configured) {
      // The password row is still shown, disabled with the reason: the review searched Settings for
      // "password" and found nothing at all, as if the panel had no way to change one.
      const change = el("button", { class: "btn btn-sm" }, t("Change password"));
      body.appendChild(el("div", { class: "field" }, el("label", {}, t("Panel password")),
        disabledWithReason(change, t("Authentication is disabled for this process, not by a setting — the daemon was started with --dev-no-auth, or this is the local demo. Restart it without that flag to use accounts."))));
      return;
    }
    body.appendChild(el("div", { class: "row-between" },
      el("div", {}, el("div", {}, t("Signed in as {0}", status.principal || "?")),
        el("div", { class: "hint" }, t("The password is stored only as a memory-hard Argon2id hash."))),
      el("button", { class: "btn btn-sm", onclick: ev => signOut(ev.currentTarget) }, t("Sign out"))));
    body.appendChild(changePasswordForm(status.principal || ""));
    const tk = el("div", {});
    body.appendChild(tk);
    loadChunk("page-api").then(() => apiTokensFill(tk)).catch(e => tk.replaceChildren(errNode(e.message)));
  })();
  return card;
}

// setPasswordForm turns a passwordless panel into a protected one. It posts to the same setup route
// the first run uses — which is reachable precisely because no password exists yet.
function setPasswordForm() {
  const frag = document.createDocumentFragment();
  const user = el("input", { type: "text", autocomplete: "username", maxlength: "64", value: "admin" });
  const pass = el("input", { type: "password", autocomplete: "new-password", maxlength: "256" });
  const again = el("input", { type: "password", autocomplete: "new-password", maxlength: "256" });
  const errors = el("div", { class: "settings-errors", role: "alert" });
  const save = el("button", { class: "btn btn-primary btn-sm" }, t("Set a password"));
  save.addEventListener("click", async () => {
    errors.textContent = "";
    if (pass.value !== again.value) { errors.textContent = t("The passwords do not match."); again.focus(); return; }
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

// changePasswordForm asks for the current password even though the caller is already signed in: a
// session is a bearer token, and one that leaked must not be a lever for taking the account over.
// The daemon enforces that too — this form is not the check, it is the way to answer it.
function changePasswordForm(principal) {
  const frag = document.createDocumentFragment();
  const current = el("input", { type: "password", autocomplete: "current-password", maxlength: "256" });
  const next = el("input", { type: "password", autocomplete: "new-password", maxlength: "256" });
  const again = el("input", { type: "password", autocomplete: "new-password", maxlength: "256" });
  const user = el("input", { type: "text", autocomplete: "username", maxlength: "64", value: principal });
  const errors = el("div", { class: "settings-errors", role: "alert" });
  const save = el("button", { class: "btn btn-primary btn-sm" }, t("Change password"));
  // The daemon's policy (validNewCredential): 12 to 256 bytes, no space at either end, no line breaks;
  // a username of letters, digits and . _ - . Checked here first so each problem sits under its field
  // instead of one "does not meet the policy" for the whole form.
  const bytes = (s) => new TextEncoder().encode(s).length;
  const policy = () => {
    const nv = next.value;
    return [
      [current, !current.value ? t("Enter the current password.") : ""],
      [next, !nv ? t("Enter a new password.") : bytes(nv) < 12 ? t("Use at least 12 characters.")
        : bytes(nv) > 256 ? t("Use at most 256 characters.") : nv.trim() !== nv ? t("No spaces at the start or end.")
          : nv === current.value ? t("The new password is the same as the current one.") : ""],
      [again, again.value !== nv ? t("The passwords do not match.") : ""],
      [user, !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(user.value) ? t("Letters, digits, dot, dash or underscore, up to 64, starting with a letter or digit.") : ""],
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

async function signOut(btn) {
  if (!await modalConfirm(t("Sign out of this panel?"))) return;
  if (btn) btn.disabled = true;
  try { await api.post("/api/auth/logout", {}); } catch (e) { /* the cookie is cleared either way */ }
  location.reload();
}

// settingsDiffCount counts the settings that differ between two saved-config objects, leaf by leaf
// (an array, such as the allow-list, counts once).
function settingsDiffCount(a, b) {
  let n = 0;
  const walk = (x, y) => {
    const obj = v => v && typeof v === "object" && !Array.isArray(v);
    if (obj(x) || obj(y)) {
      new Set([...Object.keys(x || {}), ...Object.keys(y || {})]).forEach(k => { if (k !== "rev") walk((x || {})[k], (y || {})[k]); });
      return;
    }
    if (JSON.stringify(x) !== JSON.stringify(y)) n++;
  };
  walk(a, b);
  return n;
}

// automationCard is Settings › Automation (A4-05, C4B-S2, automation item d): every behaviour WayHop
// runs by itself, its state, its switch where it has one that acts at once, and a link to where it
// lives. Settings that belong to one object (a group, a list) stay there; this card only names them.
function automationCard(cfg, onServerChange) {
  const card = el("div", { class: "card auto-card", "data-section": "Reliability", "data-own-save": "" });
  card.appendChild(el("div", { class: "card-title", style: "margin-bottom:6px" }, t("Automation")));
  card.appendChild(el("div", { class: "hint", style: "margin-bottom:10px" }, t("What WayHop does by itself, and where each one is set.")));
  const list = el("div", { class: "auto-list" });
  card.appendChild(list);
  const p = state.profile || {};
  const groups = p.groups || [];
  const row = (name, stateText, control, href, linkText) => {
    const r = el("div", { class: "auto-row" },
      el("div", { class: "auto-main" }, el("div", { class: "auto-name" }, name), el("div", { class: "hint auto-state" }, stateText)),
      el("div", { class: "auto-acts" }, control || null,
        href ? el("a", { class: "btn btn-sm btn-ghost", href, "aria-label": (linkText || t("Open")) + ": " + name }, linkText || t("Open")) : null));
    list.appendChild(r);
    return r;
  };
  row(t("Check again after a fix"), t("Always on: after Apply, Keep & Save, a component install or a connection switched on, edited or put back, the failed health checks and Diagnostics run again (read-only)."),
    null, "#diagnostics", t("Diagnostics"));
  const ordered = groups.filter(g => g.type === "fallback");
  row(t("Return to the first member (in-order groups)"),
    ordered.length ? ordered.map(g => t("«{0}» after {1} min", g.name || g.id, (g.test && g.test.failback_min) || 5)).join(", ")
      : t("No in-order group."), null, "#failover", t("Exit groups"));
  const manual = groups.filter(g => g.type === "selector");
  row(t("Manual groups: ask before switching back"),
    manual.length ? t("Always: when the picked member works again, the group card asks; it never switches by itself.") : t("No manual group."),
    null, "#failover", t("Exit groups"));
  const auto = groups.filter(g => g.type !== "selector");
  const drops = groups.filter(g => g.interrupt_on_switch);
  row(t("Drop old connections after a switch"),
    groups.length ? t("On in {0} of {1} groups", drops.length, groups.length) : t("No exit group."), null, "#failover", t("Exit groups"));
  // The subscription's target group: a select that saves at once (no Save), so it is not a checkbox.
  // One pair of rows per subscription, each naming the one it changes (sub); with one, as before.
  const subRow = row(t("New subscription servers join a group"), t("loading…"), null, "#connections", t("Connections"));
  const subRows = (info, label) => {
    const r = label ? row(t("New subscription servers join a group") + " · " + label, "", null, "#connections", t("Connections")) : subRow;
    const st = r.querySelector(".auto-state"), acts = r.querySelector(".auto-acts");
    const sel = el("select", { class: "inp", "data-nodirty": "", "aria-label": t("Group new subscription servers join") + (label ? " · " + label : "") },
      el("option", { value: "" }, t("Off")), ...auto.map(g => el("option", { value: g.id }, g.name || g.id)));
    sel.value = info.target_group || "";
    const say = () => { const g = findGroup(sel.value); st.textContent = sel.value ? t("Servers a refresh brings that can run are added to «{0}» (fastest or in-order groups only); then Apply.", g ? g.name || g.id : sel.value) : t("Off: new servers are added to the list only."); };
    say();
    sel.addEventListener("change", async () => {
      const prev = info.target_group || "";
      try { await api.post("/api/subscription/target", { sub: info.id || "", group: sel.value }); info.target_group = sel.value; say(); }
      catch (e) { sel.value = prev; toast(e.message, "err"); }
    });
    acts.insertBefore(sel, acts.firstChild);
    const hours = info.refresh_hours || 0;
    row(t("Subscription refresh") + (label ? " · " + label : ""), hours > 0 ? t("Every {0} h", hours) : t("Off"), null, "#settings", t("Subscription auto-refresh"))
      .querySelector("a").addEventListener("click", ev => {
        ev.preventDefault();
        const c = [...document.querySelectorAll(".card")].find(n => /Subscription auto-refresh|auto-refresh/i.test((n.querySelector(".card-title") || {}).textContent || "") && n !== card);
        if (c) c.scrollIntoView({ block: "start", behavior: "smooth" });
      });
  };
  api.get("/api/subscription/info").then(async info => {
    if (!info || !info.configured) { subRow.querySelector(".auto-state").textContent = t("No subscription imported from a link."); return; }
    const subs = (info.subscriptions || []).filter(x => x.configured);
    if (subs.length < 2) { subRows(info, ""); return; }
    subRow.remove();
    for (const x of subs) {
      const i = x.id === info.id ? info : await api.get("/api/subscription/info?sub=" + encodeURIComponent(x.id)).catch(() => null);
      if (i && i.configured) subRows(i, x.name || x.source || x.id);
    }
  }).catch(() => { subRow.querySelector(".auto-state").textContent = t("Could not read the subscription."); });
  const feeds = (p.routing_lists || []).filter(l => l.cidr_source || l.domain_source);
  row(t("Routing list sources"), feeds.length ? tn("{0} list downloads updates from its source|{0} lists download updates from their sources", feeds.length) : t("No list has a source."),
    null, "#routing", t("Routing"));
  const upd = cfg.updater || (cfg.updater = {});
  const synced = () => { if (onServerChange) onServerChange(); };
  const updSw = switchEl(!!upd.auto_update, async s => {
    const want = !s.classList.contains("on");
    try { await api.put("/api/updater/self/auto", { enabled: want }); flipSwitch(s, want); upd.auto_update = want; synced(); }
    catch (e) { toast(e.message, "err"); }
  }, t("WayHop updates itself"));
  row(t("WayHop updates itself"), t("Checks daily and installs a new WayHop release inside the update window; restarts the panel."), updSw, "#updater", t("Components"));
  // Component updates (C4B-U7): the daily check and the installs inside the window, per component.
  const compRow = row(t("Component updates"), t("loading…"), null, "#updater", t("Components"));
  api.get("/api/updater/auto").then(d => {
    const cs = (d && d.components) || [];
    const self = cs.find(c => c.id === "self");
    if (self) { flipSwitch(updSw, !!self.auto); upd.auto_update = !!self.auto; synced(); }
    const auto = cs.filter(c => c.auto).map(c => t(c.name)), checked = cs.filter(c => c.check).length;
    compRow.querySelector(".auto-state").textContent = t("Checked daily: {0} of {1}. Install by themselves between {2} router time: {3}.",
      checked, cs.length, d.window, auto.length ? auto.join(", ") : t("none"));
  }).catch(() => { compRow.querySelector(".auto-state").textContent = t("Could not read the component update settings."); });
  const dnsAuto = cfg.dns_auto_fastest || {};
  row(t("Suggest the fastest DNS resolver daily"), dnsAuto.enabled ? t("On: a clear winner is staged for Review & Apply") : t("Off"), null, "#dns", t("DNS"));
  const tp = cfg.throughput || {};
  row(t("Measure every tunnel on a schedule"), tp.scheduled ? t("On") : t("Off"), null, null);
  return card;
}

async function renderSettings(view) {
  // A new Settings page starts clean: the flag is module-wide, and the last visit's value used to stand
  // until this render finished, so leaving while it still loaded asked about unsaved edits nobody made.
  _settingsDirty = false;
  let settingsReady = false;
  const loadingCfg = el("div", { class: "hint", style: "margin:18px 0" }, t("loading settings…"));
  view.appendChild(loadingCfg);
  // The config and the account state are independent reads, so they go out together. Awaiting them one
  // after the other cost a whole extra round trip on every Settings open — on a router where each one
  // takes a second or two, that is the difference between a page that appears and a page that arrives.
  let cfg, authState = null;
  try {
    const [c, a] = await Promise.all([
      api.get("/api/config"),
      // Not fatal to Settings: the card says so itself when it cannot be read.
      api.get("/api/auth/status").catch(() => null),
      // Automation names groups and lists (C5-07): without the profile it said "No exit group" when
      // Settings was opened directly and the truth only after visiting Exit groups.
      loadProfile().catch(() => null),
    ]);
    cfg = c;
    authState = a;
  } catch (e) { loadingCfg.remove(); view.appendChild(el("div", { class: "empty" }, errNode(t("Could not load config: {0}", e.message)))); return; }
  loadingCfg.remove();

  view.appendChild(el("div", { class: "block-head" },
    el("div", {},
      el("div", { class: "desc" }, t("Daemon configuration. Saving here stores these settings; the Apply button in the top bar regenerates routing — they are separate actions. Fields tagged ↻ take effect only after WayHop restarts."))),
    el("div", { class: "side" })));

  // Account leads the page: who is signed in, how to change the password, how to leave. Until now the
  // panel could be logged INTO and never out of — the logout endpoint existed with nothing calling it
  // — the password could not be changed at all without editing config.json over SSH, and a panel
  // running with no password said so nowhere.
  // Read next to the config above, before anything is appended: the card must be complete by the time
  // settingsIndex walks the page.
  view.appendChild(accountCard(authState));
  view.appendChild(telegramCard());
  view.appendChild(telegramCard(true));

  // Appearance — client-side prefs (theme + language persist in localStorage, not server config).
  const themeSel = el("select", {},
    el("option", { value: "system" }, t("System (match OS)")),
    el("option", { value: "dark" }, t("Dark")),
    el("option", { value: "light" }, t("Light")));
  themeSel.value = themePref();
  themeSel.addEventListener("change", () => setThemePref(themeSel.value));
  const langSel = el("select", {},
    ...I18N_LANGS.map(l => el("option", { value: l.code }, l.code === "auto" ? t("Auto (browser)") : l.name)));
  langSel.value = localStorage.getItem(LANG_KEY) || "auto";
  langSel.addEventListener("change", () => { if (setLang(langSel.value) === false) langSel.value = localStorage.getItem(LANG_KEY) || "auto"; });
  // Theme and language apply at once in this browser and are not part of Save: own-save, so neither
  // counts in "Changed: N" (U-C2).
  view.appendChild(el("div", { class: "card", "data-section": L("Appearance"), "data-own-save": "" },
    el("div", { class: "card-title", style: "margin-bottom:12px" }, t("Appearance (applies at once)")),
    el("div", { style: "display:flex;gap:16px;flex-wrap:wrap" },
      el("div", { class: "field", style: "margin-bottom:0" }, el("label", {}, t("Theme")), themeSel),
      el("div", { class: "field", style: "margin-bottom:0" }, el("label", {}, t("Language")), langSel))));
  // The card's switches save at once; when one changes cfg (or reads the server's value late), the
  // baseline follows, or the form counts the server's own state as an edit (C5-01).
  view.appendChild(automationCard(cfg, () => {
    if (!settingsReady) return;
    const b = JSON.parse(baseline);
    b.updater = { ...(cfg.updater || {}), mirrors: (b.updater || {}).mirrors };
    baseline = JSON.stringify(b);
    markDirty();
  }));

  // Subscription filter and auto-refresh: the include/exclude filter (shown before any import too, so
  // the first import's preview already applies it), and the opt-in periodic re-fetch of an imported
  // subscription URL. Self-contained: fetches /api/subscription/info + drives the dedicated control
  // endpoints.
  (function subRefreshCard() {
    // Built imperatively rather than in one el() call, which is why it was missed when the other
    // Settings cards were assigned sections — it rendered orphaned below the navigator.
    const card = el("div", { class: "card", "data-section": "Maintenance", "data-own-save": "" });
    card.appendChild(el("div", { class: "card-title", style: "margin-bottom:12px" }, t("Subscription: filter and auto-refresh")));
    const bodyDiv = el("div", {}, el("div", { class: "hint" }, t("loading…")));
    card.appendChild(bodyDiv);
    view.appendChild(card);
    // Several subscriptions: a picker on top, and every call below names the one shown (sub). The
    // body is built once: settingsIndex may have moved its fields into rows of their own by the time
    // another one is picked, so a pick, a rename or a delete refills the same controls (fill).
    const infoOf = id => api.get("/api/subscription/info" + (id ? "?sub=" + encodeURIComponent(id) : ""));
    let fill = null;
    const refill = id => infoOf(id).then(i => { if (i && i.configured && fill) fill(i); else route(); }).catch(e => toast(e.message, "err"));
    infoOf("").then(info => {
      bodyDiv.innerHTML = "";
      const configured = !!(info && info.configured);
      info = info || {};
      let sub = info.id || "";
      const subs = (info.subscriptions || []).filter(x => x.configured);
      const subOpts = i => (i.subscriptions || []).filter(x => x.configured).map(x =>
        el("option", { value: x.id }, (x.name || x.source || x.id) + " · " + tn("{0} connection|{0} connections", x.endpoints || 0)));
      const pick = el("select", { class: "inp", "data-nodirty": "", "aria-label": t("Subscription") }, ...subOpts(info));
      pick.value = sub;
      pick.addEventListener("change", () => refill(pick.value));
      if (subs.length > 1) bodyDiv.appendChild(el("div", { class: "field" }, el("label", {}, t("Subscription")), pick));
      const title = el("div", { style: "font-weight:600" });
      const rename = el("button", { class: "btn btn-sm", type: "button" }, t("Rename"));
      const showTitle = () => { title.replaceChildren(info.name || info.source || ""); rename.hidden = false; };
      if (configured) {
        showTitle();
        rename.addEventListener("click", () => {
          const inp = el("input", { type: "text", value: info.name || "", maxlength: "64", "data-nodirty": "", "aria-label": t("Name of this subscription") });
          const ok = el("button", { class: "btn btn-sm", type: "button" }, t("Save"));
          ok.addEventListener("click", async () => {
            try { await api.post("/api/subscription/name", { sub, name: inp.value }); refill(sub); } catch (e) { toast(e.message, "err"); }
          });
          title.replaceChildren(el("div", { style: "display:flex;gap:8px" }, inp, ok));
          rename.hidden = true; inp.focus();
        });
        const del = el("button", { class: "btn btn-sm btn-danger", type: "button" }, t("Delete subscription"));
        del.addEventListener("click", async () => {
          if (!await modalConfirm(t("Forget «{0}»? It is no longer refreshed. Its connections stay in Connections until you delete them.", info.name || info.source || sub), { danger: true, okLabel: t("Delete subscription") })) return;
          try { await api.del("/api/subscription/" + encodeURIComponent(sub)); refill(""); } catch (e) { toast(e.message, "err"); }
        });
        bodyDiv.appendChild(el("div", { class: "row-between", style: "margin-bottom:10px;gap:8px;flex-wrap:wrap" },
          title, el("div", { style: "display:flex;gap:8px" }, rename, del)));
      }
      if (!configured) bodyDiv.appendChild(el("div", { class: "hint" }, t("No imported subscription. Import a subscription URL under Connections to enable periodic auto-refresh.")));
      let fb = null; // the filter block's controls, for fill
      const filterBlock = () => {
        // Filter and cleanup: which of the provider's entries are imported, and whether a refresh
        // removes the connections it created once the provider stops listing them. Before the first
        // import only the filter is shown: removal is turned on by that import (prune is not sent).
        // Named on the control itself: when this body arrives after the Settings index was built, the
        // fields stay in the card's rest row, where a field's own <label> is hidden.
        const inc = el("input", { type: "text", value: info.include || "", maxlength: "512", spellcheck: "false", placeholder: t("e.g. Germany, NL or /^(de|nl)/"), "aria-label": t("Only names containing") });
        const exc = el("input", { type: "text", value: info.exclude || "", maxlength: "512", spellcheck: "false", placeholder: t("e.g. Russia, test"), "aria-label": t("Skip names containing") });
        const byServer = el("input", { type: "checkbox" }); byServer.checked = !!info.match_server;
        const prune = el("input", { type: "checkbox" }); prune.checked = !!info.prune;
        fb = { inc, exc, byServer, prune };
        const saveOpts = el("button", { class: "btn btn-sm" }, t("Save filter"));
        saveOpts.addEventListener("click", async () => {
          saveOpts.disabled = true;
          try {
            const body = { sub, include: inc.value, exclude: exc.value, match_server: byServer.checked };
            if (configured) body.prune = prune.checked;
            await api.post("/api/subscription/options", body);
            toast(t("Subscription filter saved. It applies from the next refresh."), "ok");
          } catch (e) {
            const re = /^(include|exclude): not a valid regular expression/.exec(e.message || "");
            if (re) { const f = re[1] === "include" ? inc : exc; fieldError(f, t("Not a valid regular expression: check the brackets, or write plain words separated by commas.")); f.focus(); }
            else toast(e.message, "err");
          }
          finally { saveOpts.disabled = false; }
        });
        return el("div", { style: "margin-top:14px" },
          el("div", { style: "display:flex;gap:14px;flex-wrap:wrap" },
            el("div", { class: "field", style: "margin-bottom:0;flex:1 1 220px" }, el("label", {}, t("Only names containing")), inc),
            el("div", { class: "field", style: "margin-bottom:0;flex:1 1 220px" }, el("label", {}, t("Skip names containing")), exc)),
          el("div", { class: "hint", style: "margin-top:4px" }, t("Comma-separated words, any case, or one regular expression between slashes.")),
          el("label", { class: "check", style: "margin-top:8px" }, byServer, el("span", {}, t("Also match the server address"))),
          configured ? el("label", { class: "check", style: "margin-top:8px" }, prune, el("span", {}, t("Remove entries that disappeared"))) : null,
          configured ? el("div", { class: "hint" }, t("On refresh, connections this subscription added and no longer lists are removed; ones a group, rule, list or DNS server uses are kept and named below.")) : null,
          el("div", { style: "margin-top:8px" }, saveOpts));
      };
      if (!configured) {
        bodyDiv.appendChild(filterBlock());
        associateLabels(bodyDiv);
        return;
      }
      // `source` is a display-only scheme+host identity from the server. The raw provider URL
      // can carry account credentials in userinfo, query parameters, or its path and is never
      // part of this public DTO (nor accepted as a fallback here).
      const srcLine = el("div", { class: "hint", style: "margin-bottom:10px;word-break:break-all" }, t("Source: ") + (info.source || "—"));
      bodyDiv.appendChild(srcLine);
      // Checkboxes, not switches: both wait for this card's own Save (RULES S4/F10, B-S5).
      const enable = el("input", { type: "checkbox" }); enable.checked = (info.refresh_hours || 0) > 0;
      const hours = el("input", { type: "number", min: "1", max: "168", value: String(info.refresh_hours > 0 ? info.refresh_hours : 24), style: "width:80px" });
      const save = el("button", { class: "btn btn-sm" }, t("Save"));
      const now = el("button", { class: "btn btn-sm" }, t("Refresh now"));
      // Status of the last real refresh attempt (auto loop or manual) — so the user
      // can see auto-refresh is actually working, not just that it's enabled.
      const statusLine = el("div", { class: "hint", style: "margin-top:10px" });
      const relAgo = (unixSec) => {
        const s = Math.max(0, Math.floor(Date.now() / 1000) - unixSec);
        return fmtAgo(Date.now() - s * 1000);
      };
      const renderStatus = (lastUnix, added, errStr, skipped, why, res) => {
        statusLine.innerHTML = "";
        if (errStr) statusLine.appendChild(el("span", { style: "color:var(--bad,#e0666e)" }, t("Last refresh failed: ") + errStr));
        else if (lastUnix > 0) statusLine.appendChild(el("span", {}, t("Last refreshed {0} (+{1} new)", relAgo(lastUnix), added || 0)));
        else statusLine.appendChild(el("span", {}, t("Never refreshed yet")));
        // A refresh that imported something still left lines out: say so, with the first reason.
        if (!errStr && skipped > 0) statusLine.appendChild(el("div", { style: "word-break:break-word" }, t("Not imported or stored disabled: {0}. First: {1}", skipped, why || "")));
        // What the last refresh did beyond adding: removed what the provider dropped, kept what is in
        // use, and the provider's own messages (traffic left, expiry) it carried as fake servers.
        if (errStr || !(lastUnix > 0) || !res) return;
        statusLine.appendChild(el("div", {}, t("Added {0}, already present {1}, removed {2}, kept in use {3}, filtered out {4}",
          added || 0, res.unchanged || 0, res.removed || 0, res.kept_in_use || 0, res.filtered || 0)));
        // Automation item c: what the refresh put into the remembered group, or why it could not.
        if (res.added_to_group > 0) statusLine.appendChild(el("div", {}, t("Added {0} to «{1}» (waits for Apply)", res.added_to_group, res.group || "")));
        else if (res.group_skipped) statusLine.appendChild(el("div", {}, t("Not added to a group: {0}", t(res.group_skipped))));
        if ((res.kept_names || []).length) statusLine.appendChild(el("div", { style: "word-break:break-word" },
          t("No longer in the subscription but kept because in use: {0}", res.kept_names.join("; "))));
        if (res.info_count > 0) {
          statusLine.appendChild(el("div", {}, tn("Skipped {0} info line from the provider:|Skipped {0} info lines from the provider:", res.info_count)));
          (res.info || []).forEach(line => statusLine.appendChild(el("div", { class: "mono", style: "word-break:break-word;padding-left:12px" }, line)));
        }
        // Stored entries the filter or the info detector now leaves out: out of the automatic groups,
        // and still stored when removal is off or something else uses them.
        if (res.ungrouped > 0) statusLine.appendChild(el("div", {}, t("Taken out of automatic groups: {0}", res.ungrouped)));
        if (res.filtered_stored > 0) statusLine.appendChild(el("div", {}, t("Left out but still stored: {0}", res.filtered_stored)));
        // XHTTP runs on sing-box-extended only: what the refresh switched on, and what stays off and why.
        if (res.xhttp_released > 0) statusLine.appendChild(el("div", {}, t("XHTTP switched on: {0}", res.xhttp_released)));
        if (res.xhttp_held > 0) statusLine.appendChild(el("div", { style: "word-break:break-word" }, t("XHTTP kept off: {0}. {1}", res.xhttp_held, res.xhttp_held_reason || "")));
        if (res.xhttp_off > 0) statusLine.appendChild(el("div", {}, t("XHTTP off: {0}. This core carries it: switch them on in Connections.", res.xhttp_off)));
      };
      renderStatus(info.last_refresh_unix || 0, info.last_added || 0, info.last_error || "", info.last_skipped || 0, info.last_skipped_reason || "", info.last_result);
      save.addEventListener("click", async () => {
        const h = enable.checked ? Math.max(1, Math.min(168, parseInt(hours.value, 10) || 24)) : 0;
        save.disabled = true;
        try { await api.post("/api/subscription/autorefresh", { sub, hours: h }); toast(h > 0 ? t("Auto-refresh every {0} h", h) : t("Auto-refresh disabled"), "ok"); }
        catch (e) { toast(e.message, "err"); }
        finally { save.disabled = false; }
      });
      now.addEventListener("click", async () => {
        const prev = now.textContent; now.disabled = true; now.textContent = t("Refreshing…");
        try { const r = await api.post("/api/subscription/refresh", { sub }); const n = (r && r.added) || 0; toast(tn("Refreshed — {0} new connection|Refreshed — {0} new connections", n), "ok"); renderStatus(Math.floor(Date.now() / 1000), n, "", 0, "", r && r.result); }
        catch (e) { toast(e.message, "err"); }
        finally { now.disabled = false; now.textContent = prev; }
      });
      bodyDiv.appendChild(el("div", { style: "display:flex;gap:14px;align-items:center;flex-wrap:wrap" },
        el("label", { class: "check" }, enable, el("span", {}, t("Auto-refresh"))),
        el("div", { class: "field", style: "margin-bottom:0" }, el("label", {}, t("Every (hours)")), hours),
        save, now));
      bodyDiv.appendChild(filterBlock());
      bodyDiv.appendChild(statusLine);
      fill = i => {
        info = i; sub = i.id || "";
        pick.replaceChildren(...subOpts(i)); pick.value = sub;
        showTitle();
        srcLine.textContent = t("Source: ") + (i.source || "—");
        enable.checked = (i.refresh_hours || 0) > 0;
        hours.value = String(i.refresh_hours > 0 ? i.refresh_hours : 24);
        fb.inc.value = i.include || ""; fb.exc.value = i.exclude || "";
        fb.byServer.checked = !!i.match_server; fb.prune.checked = !!i.prune;
        renderStatus(i.last_refresh_unix || 0, i.last_added || 0, i.last_error || "", i.last_skipped || 0, i.last_skipped_reason || "", i.last_result);
      };
      associateLabels(bodyDiv); // this card's fields are built in an async .then, AFTER route()'s one-shot associateLabels ran
    }).catch(() => { bodyDiv.innerHTML = ""; bodyDiv.appendChild(el("div", { class: "hint" }, t("Could not load subscription info."))); });
  })();

  const txt = (v, ph) => el("input", { type: "text", value: v == null ? "" : String(v), placeholder: ph || "" });
  const num = (v) => el("input", { type: "number", value: v == null ? "" : String(v) });
  const field = (label, input, restart) =>
    el("div", { class: "field", "data-restart": restart ? "" : null },
      el("label", {}, label), input);

  // Web panel
  // Host only. The panel port lives under Ports -> Web UI, which is what the daemon actually
  // binds (reconcileListen rewrites Listen's port from Ports.UI on every save); accepting a port
  // here too meant one of the two was always thrown away without saying so.
  // The host half of a "host:port" listen string. Shared with SETTING_META below on purpose: the
  // field shows this projection, so the "not default" badge has to compare against the same one.
  const listenHost = hostOfListen(cfg.listen);
  const listen = txt(listenHost, t("(all interfaces)"));
  // Proxy core
  const sbBin = txt(cfg.singbox && cfg.singbox.bin, "/opt/sbin/sing-box");
  const sbCfg = txt(cfg.singbox && cfg.singbox.config, "/opt/etc/wayhop/singbox.json");
  // Core override (config.CoreOverride): merged into the generated config last; the daemon refuses
  // an invalid one on save, and Apply still runs sing-box check on the result.
  const coreOverride = el("textarea", { placeholder: '{"log": {"level": "info"}}', "aria-label": t("Core override (JSON)") });
  coreOverride.value = cfg.core_override || "";
  const clashCtl = txt(cfg.clash && cfg.clash.controller, "127.0.0.1:9090");
  const clashSecF = secretInput(cfg.clash && cfg.clash.secret, t("optional"), t("Clash API secret"));
  const clashSec = clashSecF.input;
  // Ports
  const pUI = num(cfg.ports && cfg.ports.ui), pClash = num(cfg.ports && cfg.ports.clash),
    pDNS = num(cfg.ports && cfg.ports.dns), pMixed = num(cfg.ports && cfg.ports.mixed);
  // The panel is answering on whatever the daemon BOUND, which is not always what this field says.
  // A daemon started with --listen host:PORT keeps serving that port, while Ports -> Web UI still
  // holds the config's value, and reconcileListen rewrites Listen's port from this field on the next
  // save. Measured while testing: a test router panel launched on 8089 read "Web UI 8088" here, and
  // saving an unrelated setting moved the panel to 8088 and took LAN access with it.
  //
  // The number is not wrong - it is what the next save will bind. The page just reads as a
  // description of the running daemon, so the difference is stated at the one moment it can still be
  // acted on, rather than discovered by a panel that stops answering.
  const boundPort = (() => {
    const v = String(cfg.listen || ""), i = v.lastIndexOf(":");
    const raw = i < 0 ? "" : v.slice(i + 1);
    return /^[0-9]+$/.test(raw) ? Number(raw) : 0;
  })();
  const uiPort = Number((cfg.ports && cfg.ports.ui) || 0);
  const portDrift = boundPort && uiPort && boundPort !== uiPort ? boundPort : 0;
  // The Web UI port's hint follows the typed value (B-S2: it kept naming the saved port while 90 was
  // typed). The check is the server's (1-65535, not another WayHop listener) plus two warnings the
  // server cannot judge: a privileged port, and one a router usually runs something else on.
  const servingPort = boundPort || uiPort;
  const uiPortHint = el("div", { class: "hint ui-port-hint", id: "settings-ui-port-hint", "aria-live": "polite", style: "margin-top:6px" });
  pUI.setAttribute("aria-describedby", "settings-ui-port-hint");
  pUI.min = "1"; pUI.max = "65535";
  const RISKY_PANEL_PORTS = { 22: "SSH", 23: "Telnet", 53: "DNS", 80: t("the router's own web interface"), 443: t("the router's own web interface") };
  const uiPortCheck = () => {
    const v = Number(pUI.value);
    let err = "", warn = "";
    if (!(Number.isInteger(v) && v >= 1 && v <= 65535)) err = t("Enter a port between 1 and 65535.");
    else {
      const ctlPort = Number((/:(\d{1,5})$/.exec(clashCtl.value.trim()) || [])[1] || 0);
      const taken = [[pClash, t("Clash API")], [pDNS, t("DNS")], [pMixed, t("Mixed (socks+http)")]]
        .find(([inp]) => Number(inp.value) === v);
      if (taken) err = t("Port {0} is already used by WayHop: {1}.", v, taken[1]);
      else if (ctlPort === v) err = t("Port {0} is already used by WayHop: {1}.", v, t("Clash controller"));
      else if (RISKY_PANEL_PORTS[v]) warn = t("Port {0} is usually taken by {1}: the panel may fail to start there and you would lose access to it.", v, RISKY_PANEL_PORTS[v]);
      else if (v < 1024) warn = t("Ports below 1024 are privileged: WayHop can bind one only when it runs as root.");
    }
    return { v, err, warn };
  };
  const paintUIPort = () => {
    const c = uiPortCheck();
    uiPortHint.textContent = "";
    uiPortHint.classList.toggle("upd-err", !!c.err);
    if (c.err) { uiPortHint.textContent = c.err; return; }
    uiPortHint.appendChild(document.createTextNode(c.v === servingPort
      ? t("The panel answers on :{0}.", c.v)
      : t("The panel answers on :{0} now. Saving binds it to :{1} after a restart: open it there then.", servingPort, c.v)));
    if (c.warn) uiPortHint.appendChild(el("div", { class: "ui-port-warn" }, "⚠ " + c.warn));
  };
  [pUI, pClash, pDNS, pMixed].forEach(p => p.addEventListener("input", paintUIPort));
  clashCtl.addEventListener("input", paintUIPort);
  paintUIPort();
  // Mirrors used when DOWNLOADING a component release. Named for what they do rather than for the
  // section they belong to: that section is Components now, and a label naming a page that no longer
  // exists sends the reader looking for it.
  const mirrors0 = (cfg.updater && cfg.updater.mirrors) || [];
  // Every on/off setting below waits for the save bar, so it is a checkbox, not a switch: a switch
  // promises the change happens on the click (RULES S4/F10, B-S5). Theme and language, which do
  // apply at once, are the panel-only preferences at the top of the page.
  const directFirst = el("input", { type: "checkbox" }); directFirst.checked = mirrors0.includes("");
  const mirrorsTA = el("textarea", { placeholder: "https://ghproxy.net/\nhttps://mirror.ghproxy.com/", "aria-label": t("Component download mirrors") });
  mirrorsTA.value = mirrors0.filter(m => m !== "").join("\n");
  // Watchdog (webhook may embed a token → masked)
  const wdURLF = secretInput(cfg.watchdog && cfg.watchdog.notify_url, t("https://… (optional, blank = off)"), t("notification URL"));
  const wdURL = wdURLF.input;
  // Scheduled core restart (config.CoreRestart): HH:MM daily in router time, or Nh; empty = never.
  const coreRestart = txt(cfg.core_restart, "04:30 / 6h");
  // Fail-safe (Apply rollback)
  const fsTarget = txt(cfg.failsafe && cfg.failsafe.target, "1.1.1.1");
  const fsReboot = el("input", { type: "checkbox" }); fsReboot.checked = !!(cfg.failsafe && cfg.failsafe.auto_reboot);
  const tpCfg = cfg.throughput || {};
  const tpSched = el("input", { type: "checkbox" }); tpSched.checked = !!tpCfg.scheduled;
  const tpBudget = el("input", { type: "number", min: "0", max: "1000000", placeholder: "3072", value: tpCfg.monthly_budget_mb ? String(tpCfg.monthly_budget_mb) : "" });
  const tpURL = el("input", { type: "text", placeholder: t("https://… (optional)"), value: tpCfg.custom_url || "" });
  const tpUsage = el("div", { class: "hint", style: "margin-top:6px" });
  loadThroughput().then(d => {
    if (d && d.usage) tpUsage.textContent = t("Used this month: {0} of {1}.", fmtBytes(d.usage.used_bytes), fmtBytes(d.usage.budget_bytes)) + " " + tpPlanText(d);
  });
  // Mode
  const demo = el("input", { type: "checkbox" }); demo.checked = !!cfg.demo;
  // Security — Host allow-list (DNS-rebinding guard; one host per line, empty = allow any)
  const allowedHosts = el("textarea", { placeholder: t("e.g. router.lan") });
  allowedHosts.value = (cfg.allowed_hosts || []).join("\n");
  const trustProxy = el("input", { type: "checkbox" }); trustProxy.checked = !!cfg.trust_proxy_headers;
  // Routing mode (applies on the next Apply, not a restart)
  const autoRouteCapability = cfg.gateway ? "routing.mode.tun" : "routing.mode.mixed";
  const ROUTE_MODES = [
    ["hybrid", t("Everything via WayHop (domain carve-outs work; general traffic slower / CPU-bound)"), "routing.mode.hybrid"],
    ["fast", t("Fast: general traffic bypasses WayHop (kernel fast-path); IP and domain lists are routed by the kernel, domains through the router's DNS; lists sent to a proxy go through sing-box"), "routing.mode.fast"],
    ["tun", t("All traffic through sing-box (TUN)"), "routing.mode.tun"],
    ["mixed", t("Local proxy only, no gateway (mixed)"), "routing.mode.mixed"],
    ["", t("Auto (derive from Gateway)"), autoRouteCapability],
  ];
  const routeMode = el("select", { id: "settings-routing-mode", "aria-describedby": "settings-routing-support" },
    ...ROUTE_MODES.map(m => el("option", { value: m[0], "data-capability": m[2], "data-base-label": m[1] }, m[1])));
  routeMode.value = cfg.routing_mode || "";
  // Block QUIC through tunnels (config.BlockQUIC): a core route rule, so on a plan that runs no core
  // (KeeneticOS routing every tunnel itself) it is shown as not applicable rather than pretending.
  const blockQUIC = el("input", { type: "checkbox", id: "settings-block-quic", "aria-describedby": "settings-block-quic-hint" });
  blockQUIC.checked = !!cfg.block_quic;
  const blockQUICHint = el("div", { id: "settings-block-quic-hint", class: "hint", "aria-live": "polite", style: "margin-top:6px" },
    t("Rejects QUIC (UDP port 443) on connections that go through a tunnel, so browsers and apps fall back to TCP at once. Useful when TCP reaches the tunnel through the redirect and UDP through the TUN, and QUIC through the tunnel is slow or breaks. Direct traffic keeps QUIC. Takes effect on the next Apply."));
  const routeModeSupportText = el("span", {});
  const capabilityRetry = el("button", { class: "btn btn-sm", type: "button", style: "display:none;margin-left:8px" }, t("Retry"));
  const routeModeSupport = el("div", { id: "settings-routing-support", class: "hint", "aria-live": "polite", style: "margin-top:6px" },
    routeModeSupportText, capabilityRetry);
  // Flow offload (Phase 1b): accelerates GENERAL traffic in Fast mode. Carve-outs are
  // mark-routed and auto-excluded from the flowtable, so they keep working. Devices blank
  // => the daemon auto-probes the WAN uplink + LAN bridge.
  const OFFLOAD_MODES = [
    // "auto" resolves server-side against this router's accelerator (platform.ResolveOffload) and is
    // listed first: it is the right answer for anyone who does not already know whether their SoC has
    // a flowtable. When it resolves to Off, preflight says so and why.
    ["auto", t("Automatic — pick the safest option this router supports"), ""],
    ["", t("Off (default)"), ""],
    ["sw", t("Software flow-offload (recommended)"), "offload.software"],
    ["hw", t("Hardware offload (PPE/WED) — can stall VPN tunnels; not faster on most routers"), "offload.hardware"],
  ];
  const offloadSel = el("select", { "aria-describedby": "settings-offload-support" },
    ...OFFLOAD_MODES.map(m => el("option", { value: m[0], "data-capability": m[2], "data-base-label": m[1] }, m[1])));
  offloadSel.value = cfg.offload || "";
  const offloadDevs = el("input", { type: "text", placeholder: t("auto-detect (leave blank)") });
  offloadDevs.value = (cfg.offload_devices || []).join(" ");
  const offloadSupport = el("div", { id: "settings-offload-support", class: "hint", "aria-live": "polite", style: "margin-top:6px" });

  // Gate capabilities at the point of choice. Auto is bound to the capability of the mode it
  // actually derives (Gateway => TUN, otherwise Mixed), so it cannot bypass a failed probe. A
  // currently saved unsupported value stays selected and survives an unrelated
  // Save, but its option is disabled so it cannot be selected again. The old Keenetic gate assigned
  // offloadSel.value="" asynchronously and could silently erase the saved setting.
  let lastCapabilitySet = null;
  function capabilityExplanation(item) {
    if (!item) return t("Support was not reported by this router.");
    return [item.detail, item.remedy].filter(Boolean).join(" ");
  }
  function setCapabilityOption(option, item, verified, platformName) {
    const supported = verified && item && item.state === "supported";
    option.disabled = !supported;
    let platformSuffix = "";
    if (platformName === "keenetic") {
      if (option.value === "mixed") platformSuffix = t(" — Keenetic native mode");
      if (option.value === "tun") platformSuffix = t(" — sing-box compatibility");
    }
    const stateSuffix = supported ? "" : (verified && item && item.state !== "unknown"
      ? t(" — unavailable on this router") : t(" — support not verified"));
    option.textContent = option.dataset.baseLabel + platformSuffix + stateSuffix;
    return supported;
  }
  function paintCapabilityControls(response, error) {
    const set = response && response.capability_set;
    const items = set && set.items;
    const verified = !!items && !set.probe_error;
    lastCapabilitySet = verified ? set : null;

    let routeSupported = 0;
    [...routeMode.options].forEach(option => {
      const id = option.dataset.capability;
      if (!id) { option.disabled = false; option.textContent = option.dataset.baseLabel; return; }
      if (setCapabilityOption(option, items && items[id], verified, set && set.platform)) routeSupported++;
    });
    let offloadSupported = 0;
    [...offloadSel.options].forEach(option => {
      const id = option.dataset.capability;
      if (!id) { option.disabled = false; option.textContent = option.dataset.baseLabel; return; }
      if (setCapabilityOption(option, items && items[id], verified, set && set.platform)) offloadSupported++;
    });
    offloadDevs.disabled = offloadSupported === 0;

    const selectedOption = [...routeMode.options].find(o => o.value === routeMode.value);
    const selectedID = selectedOption && selectedOption.dataset.capability;
    const selected = selectedID && items ? items[selectedID] : null;
    if (error || !verified) {
      routeModeSupportText.textContent = t("WayHop could not verify router support. Saved values are retained; no routing mode can be selected until the check succeeds. ") +
        (error ? error.message : capabilityExplanation(selected));
      capabilityRetry.style.display = "inline-flex";
      offloadSupport.textContent = t("Flow-offload support is not verified. The saved value will not be changed.");
    } else {
      capabilityRetry.style.display = "none";
      if (routeMode.value === "" && selected && selected.state === "supported") {
        routeModeSupportText.textContent = t("Automatic derives the safe Mixed or TUN mode from the Gateway setting.") + " " +
          t("Supported by this router. Only modes proven usable are selectable.");
      } else if (selected && selected.state === "supported") {
        routeModeSupportText.textContent = t("Supported by this router. Only modes proven usable are selectable.");
      } else {
        routeModeSupportText.textContent = t("This saved mode is retained but cannot be activated on this router. Choose an available mode. ") + capabilityExplanation(selected);
      }
      offloadSupport.textContent = offloadSupported
        ? t("Only flow-offload modes proven usable by this router are selectable.")
        : t("WayHop does not control this router's acceleration. The saved value is retained; use Off or Automatic.");
    }
    routeMode.dataset.supportedCount = String(routeSupported);
    if (response && response.core_free) {
      blockQUICHint.textContent = t("Not applicable now: the applied configuration runs no sing-box core (the router routes every tunnel itself), so there is no core to reject QUIC. The saved value is kept and takes effect once a connection needs the core.");
    }
  }
  paintCapabilityControls(null, null);
  routeMode.addEventListener("change", () => paintCapabilityControls(lastCapabilitySet ? { capability_set: lastCapabilitySet } : null, null));
  let capabilityCheckBusy = false;
  async function loadCapabilityControls() {
    if (capabilityCheckBusy) return;
    capabilityCheckBusy = true;
    capabilityRetry.disabled = true;
    routeModeSupportText.textContent = t("Checking router support…");
    try { paintCapabilityControls(await api.get("/api/native/capabilities"), null); }
    catch (e) { paintCapabilityControls(null, e); }
    finally { capabilityCheckBusy = false; capabilityRetry.disabled = false; }
  }
  capabilityRetry.addEventListener("click", loadCapabilityControls);
  loadCapabilityControls();

  // The save bar: "Changed: N", "Discard" and the save action. When a changed field takes effect only
  // after a daemon restart, the primary becomes "Save and restart" with "Save without restart" beside
  // it (B-S4, RULES S8: one restart point, at the save point). After a save without the restart the
  // bar stays as a "restart needed" notice with its own Restart button until the daemon comes back.
  // The demo daemon refuses a restart, so there the bar only says one is needed.
  const canRestart = !cfg.demo;
  const save = el("button", { class: "btn btn-primary", type: "button", "data-settings-save": "" }, t("Save"));
  const saveOnly = el("button", { class: "btn", type: "button", hidden: "", "data-settings-save-only": "" }, t("Save without restart"));
  const restartNow = el("button", { class: "btn btn-primary", type: "button", hidden: "" }, t("Restart now"));
  const status = el("span", { class: "hint", style: "margin-right:12px" });
  const dirtyBadge = el("span", { class: "dirty-badge", style: "display:none" }, t("Unsaved changes"));
  const restartCallout = el("span", { class: "savebar-restart", hidden: "" });
  // "(1 hidden by the search) [Show]": an edit the search or a filter hides is never silent (C3B-S2).
  const hiddenText = el("span", {});
  const hiddenNote = el("span", { class: "savebar-hidden", hidden: "" }, hiddenText, " ",
    el("button", { class: "btn btn-sm btn-ghost", type: "button", onclick: () => { if (sx) sx.showChanged(); markDirty(); } }, t("Show")));
  const saveBar = el("div", { class: "savebar", role: "region", "aria-label": t("Unsaved changes"), hidden: "" });
  let sx = null;             // the settings index (built at the end of the render); counts changed rows
  // _settingsRestartPending (module scope, below) survives a re-render: it clears only with the restart.
  const errBox = el("div", { class: "settings-errors" });
  let lastSavedRouteMode = cfg.routing_mode || "";
  let lastSavedOffload = (cfg.offload || "") + "|" + ((cfg.offload_devices || []).join(" "));

  // collectSettings builds the saved config object from the live controls. Field
  // handling matches the server's expectations: the mirrors direct-first ""
  // sentinel, clash.secret kept verbatim (untrimmed), ports coerced to numbers,
  // allowed_hosts split + trimmed + de-blanked.
  function collectSettings() {
    const mirrors = [];
    if (directFirst.checked) mirrors.push("");
    mirrorsTA.value.split("\n").map(s => s.trim()).filter(Boolean).forEach(m => mirrors.push(m));
    return {
      ...cfg,
      // Recomposed from the two fields that own the two halves, so what is submitted is what
      // the daemon will bind.
      listen: listen.value.trim() + ":" + (+pUI.value || 0),
      demo: demo.checked,
      routing_mode: routeMode.value,
      block_quic: blockQUIC.checked,
      offload: offloadSel.value,
      offload_devices: offloadDevs.value.split(/[\s,]+/).map(s => s.trim()).filter(Boolean),
      ports: { ui: +pUI.value || 0, clash: +pClash.value || 0, dns: +pDNS.value || 0, mixed: +pMixed.value || 0 },
      clash: { controller: clashCtl.value.trim(), secret: clashSec.value },
      singbox: { bin: sbBin.value.trim(), config: sbCfg.value.trim() },
      core_override: coreOverride.value.trim(),
      updater: { ...(cfg.updater || {}), mirrors },
      watchdog: { ...(cfg.watchdog || {}), notify_url: wdURL.value.trim() },
      core_restart: coreRestart.value.trim(),
      failsafe: { ...(cfg.failsafe || {}), target: fsTarget.value.trim(), auto_reboot: fsReboot.checked },
      throughput: { ...(cfg.throughput || {}), scheduled: tpSched.checked, monthly_budget_mb: +tpBudget.value || 0, custom_url: tpURL.value.trim() },
      allowed_hosts: allowedHosts.value.split("\n").map(s => s.trim()).filter(Boolean),
      trust_proxy_headers: trustProxy.checked,
    };
  }

  // Dirty tracking: baseline the controls now, flag any divergence so the user
  // gets an "Unsaved changes" cue and a guard against losing edits on reload/close.
  let baseline = JSON.stringify(collectSettings());
  // changedRows: the index rows whose controls differ from what was loaded or last saved. One row is
  // one setting, so the panel port counts once although it writes two config keys (B-S1).
  const changedRows = () => (sx ? sx.changed() : []);
  const markDirty = () => {
    const now = collectSettings();
    // Controls filled while the page still builds (async sections, programmatic changes) are not edits:
    // nothing counts as changed until the page is complete and its baseline is final.
    _settingsDirty = settingsReady && JSON.stringify(now) !== baseline;
    const rows = _settingsDirty ? changedRows() : [];
    dirtyBadge.style.display = _settingsDirty ? "" : "none";
    // Never "Changed: 0" while the form differs: a field outside the index still counts as one.
    if (_settingsDirty) dirtyBadge.textContent = t("Changed: {0}", Math.max(1, rows.length));
    const hiddenN = _settingsDirty && sx ? sx.hiddenChanged().length : 0;
    hiddenNote.hidden = !hiddenN;
    hiddenText.textContent = hiddenN ? tn("({0} hidden by the search)|({0} hidden by the search)", hiddenN) : "";
    const restartRows = rows.filter(r => r.restart);
    const wantsRestart = _settingsDirty && restartRows.length > 0;
    save.textContent = wantsRestart && canRestart ? t("Save and restart") : t("Save");
    saveOnly.hidden = !(wantsRestart && canRestart);
    save.hidden = !_settingsDirty;
    discard.hidden = !_settingsDirty;
    restartNow.hidden = _settingsDirty || !_settingsRestartPending || !canRestart;
    const restartNames = wantsRestart ? restartRows.map(r => r.name) : (_settingsRestartPending || []);
    restartCallout.hidden = !restartNames.length;
    restartCallout.textContent = !restartNames.length ? ""
      : (_settingsDirty ? t("Needs a daemon restart after saving: {0}", restartNames.join(", "))
        : t("Saved. Needs a daemon restart: {0}", restartNames.join(", ")))
        + (canRestart ? "" : " " + t("(restart is not available in the demo)"));
    saveBar.hidden = !_settingsDirty && !_settingsRestartPending;
    saveBar.classList.toggle("savebar-pending", !_settingsDirty && !!_settingsRestartPending);
  };
  // Built here so markDirty can show and hide it; the bar is assembled at the end of the render.
  const discard = el("button", { class: "btn btn-ghost", type: "button" }, t("Discard changes"));
  // #view persists across renders (innerHTML is cleared, not the element), so drop
  // any prior render's delegated handler before re-adding to avoid accumulation.
  if (view._wrDirty) { view.removeEventListener("input", view._wrDirty); view.removeEventListener("change", view._wrDirty); }
  view._wrDirty = markDirty;
  view.addEventListener("input", markDirty);
  view.addEventListener("change", markDirty);
  // Nav-guard registration: the SPA hash guard + the global beforeunload hook both
  // consult this (see registerDirtyCheck) — no page-local beforeunload needed.
  registerDirtyCheck("settings", () => _settingsDirty, () => { _settingsDirty = false; });

  // The primary saves and, when a changed setting needs it, restarts; "Save without restart" only saves.
  save.addEventListener("click", () => doSave(canRestart && changedRows().some(r => r.restart)));
  saveOnly.addEventListener("click", () => doSave(false));
  restartNow.addEventListener("click", () => restartService());
  async function doSave(restartAfter) {
    const baselineBefore = baseline;
    const next = collectSettings();
    const errs = validateSettingsClient(next);
    // Lock-out guard: a non-empty allow-list that omits the NAME you're using now would 403 you on
    // the next request — block and offer to add it. An address is exempt: the panel reached by an IP
    // is reached on one of the router's own addresses, which the server always accepts (JK-11).
    const here = normalizeHostJS(location.hostname);
    const hereIsAddress = /^[0-9.]+$/.test(here) || here.includes(":");
    const lockedOut = next.allowed_hosts.length && here && !hereIsAddress && !next.allowed_hosts.map(normalizeHostJS).includes(here);
    errBox.innerHTML = "";
    errs.forEach(m => errBox.appendChild(el("div", { class: "err-row" }, m)));
    if (lockedOut) {
      const addBtn = el("button", { class: "btn btn-sm", type: "button" }, t("Add current host") + " (" + location.hostname + ")");
      addBtn.addEventListener("click", () => {
        allowedHosts.value = (allowedHosts.value.trim() ? allowedHosts.value.trim() + "\n" : "") + location.hostname;
        markDirty(); errBox.innerHTML = "";
      });
      errBox.appendChild(el("div", { class: "err-row" }, t("The host you are using is not in the allow-list — you would lock yourself out.")));
      errBox.appendChild(addBtn);
    }
    // The same checks, written at the field they are about (and focus on the first): the four ports
    // and the core override's JSON, which used to save unflagged or report under the whole group.
    const portIns = [pUI, pClash, pDNS, pMixed];
    const portNames = [t("Web UI"), t("Clash API"), t("DNS"), t("Mixed (socks+http)")];
    const portErr = p => {
      const v = Number(p.value);
      if (!(Number.isInteger(v) && v >= 1 && v <= 65535)) return t("Enter a port between 1 and 65535.");
      if (p === pUI && uiPortCheck().err) return uiPortCheck().err; // also refuses the Clash controller's port
      const other = portIns.findIndex(q => q !== p && Number(q.value) === v);
      return other >= 0 ? t("Port {0} is already used by «{1}».", v, portNames[other]) : "";
    };
    let jsonErr = "";
    if (next.core_override) {
      try {
        const o = JSON.parse(next.core_override);
        if (!o || typeof o !== "object" || Array.isArray(o)) jsonErr = t("The override must be one JSON object in curly braces.");
      } catch (e) { jsonErr = t("Not valid JSON: {0}", e.message); }
    }
    const lh = listen.value.trim(), lhErr = lh && lh !== hostOfListen(cfg.listen) && !/^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-f:.]*:[0-9a-f:.]*$/i.test(lh)
      ? t("Enter an IP address of this router, or leave it empty for all of them.") : "";
    const fieldsOk = checkFields([...portIns.map(p => [p, portErr(p)]), [coreOverride, jsonErr], [listen, lhErr]]);
    if (jsonErr && !errs.length) errBox.appendChild(el("div", { class: "err-row" }, t("Core override (JSON)") + ": " + jsonErr));
    if (errs.length || lockedOut || !fieldsOk) { if (fieldsOk) errBox.scrollIntoView({ block: "nearest" }); return; }

    // A new panel port or listen host moves the panel away from the address this page is open on,
    // once the daemon restarts: say where it goes before saving (B-S2, RULES R1: access can be cut).
    const savedHost = hostOfListen(cfg.listen);
    const movedPort = next.ports.ui !== uiPort ? next.ports.ui : 0;
    const hostNow = listen.value.trim();
    const movedHost = hostNow !== savedHost;
    let movedTo = "";
    if (movedPort || movedHost) {
      const h = hostNow && hostNow !== "0.0.0.0" && hostNow !== "::" ? hostNow : location.hostname;
      const hostPart = h.includes(":") && !h.startsWith("[") ? "[" + h + "]" : h;
      movedTo = location.protocol + "//" + hostPart + ":" + next.ports.ui + "/";
      const warn = uiPortCheck().warn;
      const ok = await modalConfirm(
        (movedPort ? t("The panel moves to :{0}.", next.ports.ui) + " " : t("The panel moves to another address.") + " ")
          + t("Open it there after the restart:") + (warn ? "\n\n⚠ " + warn : ""),
        // The buttons name the outcomes and the safe one has focus (C3B-S7, RULES R4); the new address
        // is a link that can be copied before the panel goes away.
        { title: t("Move the panel?"), focusCancel: true,
          extra: el("p", { class: "mono", style: "margin:-8px 0 16px;overflow-wrap:anywhere" }, el("a", { href: movedTo, target: "_blank", rel: "noopener" }, movedTo)),
          okLabel: movedPort ? t("Move to :{0}", next.ports.ui) : t("Move the panel"),
          cancelLabel: movedPort ? t("Keep :{0}", servingPort) : t("Keep the current address") });
      if (!ok) return;
    }

    save.disabled = true; saveOnly.disabled = true; status.textContent = t("saving…");
    try {
      const r = await api.put("/api/config", next, { "If-Match": cfg.rev });
      status.textContent = "";
      const restartNames = changedRows().filter(x => x.restart).map(x => x.name);
      const routeModeChanged = (next.routing_mode || "") !== lastSavedRouteMode;
      const offloadNow = (next.offload || "") + "|" + ((next.offload_devices || []).join(" "));
      const offloadChanged = offloadNow !== lastSavedOffload;
      cfg = { ...next, rev: r.rev };
      lastSavedRouteMode = next.routing_mode || "";
      lastSavedOffload = offloadNow;
      // The baseline is what was SENT, not the form now: a field edited while the request was in
      // flight is still unsaved and must stay dirty. The form carries the config revision, which
      // the save just advanced, so the baseline carries the new one or the page would stay dirty.
      baseline = JSON.stringify({ ...next, rev: r.rev }); markDirty();
      // The rows re-baseline too, unless something was edited while the save was out: then the count
      // keeps counting from the loaded values rather than forgetting an edit that was never sent.
      if (sx && JSON.stringify({ ...collectSettings(), rev: r.rev }) === baseline) sx.rebase();
      const restartWanted = !!r.restart_needed || restartNames.length > 0;
      if (restartWanted) _settingsRestartPending = [...new Set([...(_settingsRestartPending || []), ...(restartNames.length ? restartNames : [t("saved settings")])])];
      markDirty();
      // Config now feeds the canonical applied-state (routing mode / TUN / offload…), so a
      // config-only save can flip the backend to "pending" — refresh the Apply banner NOW.
      refreshApplyState();
      if (restartAfter && restartWanted) {
        // One click asked for both; the restart's own confirm would ask the same question again.
        restartService({ confirmed: true, nextURL: movedTo });
        return;
      }
      // A setting that waits for Apply (routing mode, offload, QUIC) gets the same notice as every
      // other page; a restart-only save is said by the bar, which keeps its Restart button.
      const applyWanted = routeModeChanged || offloadChanged || next.block_quic !== JSON.parse(baselineBefore).block_quic;
      if (applyWanted) toastSavedPendingApply();
      else toast(restartWanted ? t("Saved. The daemon needs a restart for some of these.") : t("Saved."), "ok",
        // Undo for ~10 s (B-S11, RULES R5): the settings as they were before this save go back.
        restartWanted ? null : { label: t("Undo"), onclick: async () => {
          try { await api.put("/api/config", JSON.parse(baselineBefore), { "If-Match": r.rev }); toast(t("Put back."), "ok"); _settingsDirty = false; route(); }
          catch (e) { toast(e.message, "err"); }
        } });
    } catch (e) {
      status.textContent = "";
      // A refusal that names a field goes under that field (the daemon's own wording stays).
      if (!fieldFromServer(e.message, [[/core[_ ]override|override/i, coreOverride], [/clash.*port|ports?\.clash/i, pClash],
        [/dns.*port|ports?\.dns/i, pDNS], [/mixed/i, pMixed], [/\blisten\b|ports?\.ui/i, pUI], [/notify_url|webhook/i, wdURL],
        [/core_restart/i, coreRestart], [/^failsafe target/i, fsTarget], [/throughput budget/i, tpBudget], [/throughput source/i, tpURL], [/^offload_devices/, offloadDevs]])) toast(e.message, "err");
    }
    finally { save.disabled = false; saveOnly.disabled = false; }
  }

  // The help and the support line live inside the Mode field: as card leftovers they became a row of
  // their own titled "Routing mode" that held only text (C3B-S5, B-S7). Offload is its own card.
  const routeModeHelp = el("div", { class: "hint", style: "margin-top:6px" }, t("How LAN traffic is routed. «Fast» keeps your tunnels/carve-outs for IPs (calls, VoWiFi) but lets general traffic (downloads, games) take the kernel fast-path instead of the userspace proxy — much higher throughput. Takes effect on the next Apply."));
  view.appendChild(el("div", { class: "card", "data-section": "Routing & core" },
    el("div", { class: "card-title", style: "margin-bottom:8px" }, t("Routing mode")),
    field(t("Mode"), el("div", {}, routeMode, routeModeSupport, routeModeHelp)),
    el("div", { class: "field", style: "margin-top:14px" },
      el("label", { class: "check", style: "display:inline-flex" }, blockQUIC, el("span", {}, t("Block QUIC for traffic that goes through tunnels"))),
      blockQUICHint)));
  const offloadHelp = el("div", { class: "hint", style: "margin-top:6px" }, t("Flow offload accelerates general (non-tunnel) traffic via the kernel fast path in «Fast» mode. Your tunnel carve-outs (calls, VoWiFi, blocked sites) are mark-routed and automatically excluded, so they keep working. «Software» is recommended — it routes near line-rate on most routers without touching your tunnels. «Hardware» (PPE/WED) can be faster on some NICs, but on many routers it has a bug that stalls VPN tunnels (long-lived UDP) and is no faster than software — avoid it if you route any traffic through a tunnel. Leave devices blank to auto-detect the WAN + LAN interfaces. Takes effect on the next Apply."));
  view.appendChild(el("div", { class: "card", "data-section": "Routing & core" },
    el("div", { class: "card-title", style: "margin-bottom:8px" }, t("Kernel fast path")),
    field(t("Flow offload"), el("div", {}, offloadSel, offloadSupport, offloadHelp)),
    field(t("Offload devices"), offloadDevs)));

  // Panel access: the address, the port and the host names in one place, apart from the instant
  // appearance prefs (C3B-S4). The panel port left "Advanced → Ports" for here.
  view.appendChild(el("div", { class: "card", "data-section": L("Panel access") },
    el("div", { class: "card-title", style: "margin-bottom:12px" }, t("Web panel")),
    field(t("Listen host"), el("div", {}, listen, el("div", { class: "hint", style: "margin-top:6px" },
      t("Which interface the panel answers on. Blank means all of them.")) ), true),
    field(t("Web UI"), el("div", { class: portDrift ? "ui-port-drift" : null }, pUI, uiPortHint), true)));

  // The override's hint sits inside its field: the settings index renders each .field as one row.
  // Rarely changed: the sing-box paths, the Clash API and the raw JSON override sit under "Advanced",
  // which settingsIndex draws folded at the end of the list (opened by a search or filter that matches).
  view.appendChild(el("div", { class: "card", "data-section": L("Advanced settings") },
    el("div", { class: "card-title", style: "margin-bottom:12px" }, t("Proxy core")),
    el("div", { style: "display:flex;gap:12px;flex-wrap:wrap" },
      el("div", { style: "flex:1;min-width:220px" }, field(t("sing-box binary"), sbBin, true)),
      el("div", { style: "flex:1;min-width:220px" }, field(t("sing-box config"), sbCfg, true))),
    el("div", { style: "display:flex;gap:12px;flex-wrap:wrap" },
      el("div", { style: "flex:1;min-width:220px" }, field(t("Clash controller"), clashCtl)),
      el("div", { style: "flex:1;min-width:220px" }, field(t("Clash secret"), clashSecF.row))),
    field(t("Core override (JSON)"), el("div", {}, coreOverride, el("div", { class: "hint", style: "margin-top:6px" },
      t("Applied to the generated sing-box config last: keys merge, null deletes, arrays replace; \"prepend\" puts outbounds and rules first. The review lists what it changes."))))));

  view.appendChild(el("div", { class: "card", "data-section": L("Advanced settings"), "data-restart": "", "data-tag": "" },
    el("div", { class: "card-title", style: "margin-bottom:12px" }, t("Ports")),
    el("div", { class: "kv-grid" },
      // The hint is inside the field on purpose: the settings index re-renders each .field as one row
      // and drops any leftover card content that carries no control, so a sibling would never be seen.
      // It names the port the panel answers on now, which differs from the saved one after a start
      // with --listen (portDrift), and follows the typed value.
      field(t("Clash API"), pClash), field(t("DNS"), pDNS), field(t("Mixed (socks+http)"), pMixed))));

  view.appendChild(el("div", { class: "card", "data-section": "Maintenance" },
    el("div", { class: "card-title", style: "margin-bottom:8px" }, t("Component download mirrors")),
    el("div", { class: "hint", style: "margin-bottom:10px" }, t("GitHub URL prefixes tried in order when downloading engine binaries — fix these if a mirror is blocked in your region.")),
    el("label", { class: "check", style: "display:inline-flex;margin-bottom:10px" }, directFirst, el("span", {}, t("Try a direct connection first"))),
    mirrorsTA));

  view.appendChild(el("div", { class: "card", "data-section": L("Notifications") },
    el("div", { class: "card-title", style: "margin-bottom:8px" }, t("Watchdog alerts")),
    field(t("Notify webhook URL"), el("div", {}, wdURLF.row, el("div", { class: "hint", style: "margin-top:6px" },
      t("Optional webhook POSTed {\"text\":\"…\"} on each sing-box crash-restart (e.g. a Telegram bot endpoint). Leave blank to disable."))))));
  view.appendChild(el("div", { class: "card", "data-section": "Reliability" },
    el("div", { class: "card-title", style: "margin-bottom:8px" }, t("Core restarts")),
    field(t("Scheduled core restart"), el("div", {}, coreRestart, el("div", { class: "hint", style: "margin-top:6px" },
      t("HH:MM daily (router time) or Nh, e.g. 6h; empty = never. Drops all live connections."))))));

  view.appendChild(el("div", { class: "card", "data-section": "Reliability" },
    el("div", { class: "card-title", style: "margin-bottom:8px" }, t("Fail-safe")),
    el("div", { class: "hint", style: "margin-bottom:10px" }, t("After an Apply (not yet saved), WayHop pings this target to confirm the new config kept you online; if it can't be reached, the previous config is rolled back.")),
    field(t("Connectivity-check target"), fsTarget),
    el("label", { class: "check", style: "display:inline-flex;margin-top:10px" }, fsReboot, el("span", {}, t("Allow auto-reboot as a last resort"))),
    el("div", { class: "hint", style: "margin-top:6px" }, t("Off by default. Only triggers if a rollback still can't restore connectivity — leave off unless you trust unattended reboots."))));

  view.appendChild(el("div", { class: "card", "data-section": "Reliability" },
    el("div", { class: "card-title", style: "margin-bottom:8px" }, t("Tunnel speed measurements")),
    el("div", { class: "hint", style: "margin-bottom:10px" }, t("A measurement downloads up to 100 MB through one tunnel and keeps none of it. It runs when you press Measure speed; the schedule below is off unless you turn it on.")),
    el("label", { class: "check", style: "display:inline-flex;margin-bottom:10px" }, tpSched, el("span", {}, t("Measure every tunnel on a schedule"))),
    el("div", { class: "hint", style: "margin-bottom:10px" }, t("At most once in 6 hours per tunnel, one tunnel at a time, and only while the line is idle.")),
    field(t("Monthly traffic budget, MB"), tpBudget),
    field(t("Your own test file URL"), tpURL),
    el("div", { class: "hint", style: "margin-top:6px" }, t("Tried first when set. The built-in sources are tried in turn when one refuses or does not answer.")),
    tpUsage));

  // Titled for what it holds. It was "Mode", which collided with the routing-mode field also called
  // "Mode": the settings index keys a row's metadata BY NAME, so this card inherited the routing
  // mode's config path and was compared against it — a checkbox against a routing-mode string, which
  // can never match, so it reported "not default" forever whatever the operator had set.
  // data-restart draws the one restart caption under the control; the old "↻ restart applies after
  // restart" hint said the same thing twice (B-S3).
  view.appendChild(el("div", { class: "card", "data-section": L("Advanced settings"), "data-restart": "" },
    el("div", { class: "card-title", style: "margin-bottom:10px" }, t("Demo mode")),
    el("label", { class: "check", style: "display:inline-flex" }, demo, el("span", {}, t("Demo mode (synthesize traffic when sing-box is absent)")))));

  // C3B-S3: the allow-list is a labelled field ("Addresses the panel opens by") whose caption names the
  // host this page is open on, and whose placeholder reads as an example, not as saved values.
  const hereHost = location.hostname || "";
  const hereIsIP = /^[0-9.]+$/.test(hereHost) || hereHost.includes(":");
  const hostsHere = el("div", { class: "hint", style: "margin-top:6px" }, hereIsIP
    ? t("This page is open on {0}, one of the router's own addresses: it always works, whatever is listed here.", hereHost)
    : t("This page is open as {0}. If you list any names, list this one too, or the panel stops answering here.", hereHost));
  view.appendChild(el("div", { class: "card", "data-section": L("Panel access") },
    // JK-11: the old text said an empty list allows any host, that the list replaces the router's own
    // addresses and that a restart is needed. hostAllowGuard does the opposite on all three counts.
    el("div", { class: "card-title", style: "margin-bottom:8px" }, t("Security")),
    field(t("Addresses the panel opens by"), el("div", {}, allowedHosts, hostsHere, el("div", { class: "hint", style: "margin-top:6px" }, t("Host allow-list, one hostname or IP per line: a defense against DNS rebinding. The panel always answers on this router's own addresses (its interface IPs, loopback and hostname) and refuses any other name. Add here the other names you open it by, such as a local DNS name. Entries are added to the router's own addresses and never replace them, so the LAN IP keeps working. Takes effect on Save, no restart needed.")))),
    el("label", { class: "check", style: "display:inline-flex;margin-top:10px" }, trustProxy, el("span", {}, t("Allow access through a proxy on this router (KeenDNS)"))),
    el("div", { class: "hint", style: "margin-top:6px" }, t("Off: anyone who comes through KeenDNS or another reverse proxy on this router is refused, since such a proxy puts the panel on the internet. On: they get the sign-in page, and failed sign-ins count per visitor (X-Forwarded-For). Change it from the local network."))));

  // Backup & restore — download/upload the whole config + reset to defaults.
  const includeSecrets = el("input", { type: "checkbox" });
  const downloadBtn = el("button", { class: "btn", type: "button" }, t("Download backup"));
  downloadBtn.addEventListener("click", () => {
    const a = el("a", { href: "/api/config/export" + (includeSecrets.checked ? "?secrets=1" : ""), download: "wayhop-config.json" });
    document.body.appendChild(a); a.click(); a.remove();
  });
  const fileInput = el("input", { type: "file", accept: "application/json,.json", style: "display:none" });
  const restoreBtn = el("button", { class: "btn", type: "button" }, t("Restore from file…"));
  restoreBtn.addEventListener("click", () => fileInput.click());
  fileInput.addEventListener("change", async () => {
    const f = fileInput.files && fileInput.files[0];
    if (!f) return;
    let parsed;
    try { parsed = JSON.parse(await f.text()); }
    catch { fileInput.value = ""; return toast(t("That file is not valid JSON."), "err"); }
    // Said before the confirm, not as a port error after it (U-C4): a full backup has its own button,
    // and a settings export always carries "ports".
    if (parsed && parsed.wayhop_backup === 1) { fileInput.value = ""; return toast(t("This is a full backup: use «Restore full backup…»."), "err"); }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) || typeof parsed.ports !== "object" || !parsed.ports) {
      fileInput.value = ""; return toast(t("That is not a WayHop settings file."), "err");
    }
    if (!await modalConfirm(t("Restore settings from this backup? It replaces your current settings (they are validated first)."),
      { danger: true, title: t("Restore settings from a backup?"), okLabel: t("Replace my settings") })) { fileInput.value = ""; return; }
    try {
      const r = await api.post("/api/config/import", parsed);
      // A no-secrets backup carries masked values; the daemon keeps the current ones and says which (U-F2).
      const secretNames = { "clash.secret": t("Clash API secret"), "watchdog.notify_url": t("watchdog webhook URL"),
        "core_override": t("core override"), "updater.mirrors": t("component download mirrors") };
      const sk = Array.isArray(r.secrets_kept) ? r.secrets_kept : [];
      const secretsLine = sk.length ? " " + t("{0} secret values are not in this file and were kept as they are: {1}.", sk.length,
        sk.map(k => secretNames[k] || k).join(", ")) : "";
      toast((r.restart_needed ? t("Restored — restart WayHop to apply.") : t("Restored.")) + (r.kept && r.kept.length ? " " + t("Left as on this router: {0}.", r.kept.join(", ")) : "") + secretsLine, "ok");
      route();
    } catch (e) { toast(e.message, "err"); }
    finally { fileInput.value = ""; }
  });
  const resetBtn = el("button", { class: "btn btn-danger", type: "button" }, t("Reset to defaults"));
  resetBtn.addEventListener("click", async () => {
    if (!await modalConfirm(t("Settings on this page go back to their defaults. Kept as they are: the panel's address and allowed hosts, the panel sign-in, the Telegram bot (token, chats, alerts, quiet hours) and its LAN bridge, and the subscription settings. Connections, groups and routing lists are not touched."),
      { danger: true, title: t("Reset to defaults") + "?", okLabel: t("Reset settings to defaults") })) return;
    try {
      const r = await api.post("/api/config/reset", {});
      toast(r.restart_needed ? t("Reset to defaults — restart WayHop to apply.") : t("Reset to defaults."), "ok");
      route();
    } catch (e) { toast(e.message, "err"); }
  });
  view.appendChild(el("div", { class: "card", "data-section": L("Backups") },
    el("div", { class: "card-title", style: "margin-bottom:8px" }, t("Backup & restore")),
    el("div", { class: "hint", style: "margin-bottom:12px" }, t("Download all settings as a file, restore from a backup, or reset to defaults. Secrets are left out of a backup unless you tick “Include secrets”.")),
    el("div", { style: "display:flex;gap:10px;flex-wrap:wrap;align-items:center" },
      downloadBtn,
      el("label", { class: "check", style: "display:inline-flex" }, includeSecrets, el("span", {}, t("Include secrets"))),
      restoreBtn, fileInput)));

  // Full backup (everything) — the whole setup (connections, failover groups,
  // routing lists, saved servers, routing mode) in one file, for saving before a
  // firmware reflash or migrating to another WayHop instance.
  const fullDownloadBtn = el("a", { class: "btn", href: "/api/backup", download: "wayhop-backup.json" }, t("Download full backup"));
  const fullFileInput = el("input", { type: "file", accept: "application/json,.json", style: "display:none" });
  const fullRestoreBtn = el("button", { class: "btn", type: "button" }, t("Restore full backup…"));
  fullRestoreBtn.addEventListener("click", () => fullFileInput.click());
  fullFileInput.addEventListener("change", async () => {
    const f = fullFileInput.files && fullFileInput.files[0];
    if (!f) return;
    let parsed;
    try { parsed = JSON.parse(await f.text()); }
    catch { fullFileInput.value = ""; return toast(t("That file is not valid JSON."), "err"); }
    if (!parsed || typeof parsed !== "object" || parsed.wayhop_backup !== 1) { fullFileInput.value = ""; return toast(t("That is not a WayHop full backup."), "err"); }
    if (!await modalConfirm(t("Restore your whole setup from this backup? It replaces all connections, groups and routing lists (validated first). Nothing is applied automatically — review it, then press Apply. Your panel address and access settings are NOT changed."),
      { danger: true, title: t("Restore the whole setup from a backup?"), okLabel: t("Replace my whole setup") })) { fullFileInput.value = ""; return; }
    try {
      const r = await api.post("/api/backup/restore", parsed);
      toast(t("Restored {0} connections, {1} groups, {2} servers — review and press Apply to activate.", r.endpoints, r.groups, r.servers), "ok");
      if (r.routing_mode_note) toast(r.routing_mode_note, "err"); // QA-153
      if (r.unmatchable_entries && r.unmatchable_entries.length) unmatchableToast(r.unmatchable_entries);
      await loadProfile();
      route();
    } catch (e) { toast(e.message, "err"); }
    finally { fullFileInput.value = ""; }
  });
  view.appendChild(el("div", { class: "card", "data-section": L("Backups") },
    el("div", { class: "card-title", style: "margin-bottom:8px" }, t("Full backup (everything)")),
    el("div", { class: "hint", style: "margin-bottom:6px" }, t("Save your whole setup — connections, exit groups, routing lists, saved servers and routing mode — to one file. Ideal before a firmware reflash or when moving to another WayHop. Restoring validates everything first and never applies on its own; you review it and press Apply.")),
    el("div", { class: "hint", style: "margin-bottom:12px" }, t("The backup file contains your connection secrets (keys, passwords) — keep it private. Daemon access settings (panel port and host allow-list) are NOT changed by a restore.")),
    el("div", { style: "display:flex;gap:10px;flex-wrap:wrap;align-items:center" },
      fullDownloadBtn, fullRestoreBtn, fullFileInput)));

  const restartBtn = el("button", { class: "btn btn-danger" }, t("Restart service"));
  restartBtn.addEventListener("click", restartService);
  const restartCtl = cfg.demo ? disabledWithReason(restartBtn, t("The demo cannot restart itself.")) : restartBtn; // the demo daemon rejects /api/service/restart — don't let the button dead-end after a confirm; the card copy already says it's unavailable
  // Reset and restart: the two actions that undo or interrupt, together at the very end in the danger
  // zone (built after the index, so the search list never carries them). Each keeps its confirmation.
  const dangerZone = el("section", { class: "card danger-zone", "aria-label": t("Danger zone") },
    el("div", { class: "danger-zone-t" }, t("Danger zone")),
    el("div", { class: "danger-row" },
      el("div", {}, el("div", { class: "danger-row-t" }, t("Reset all settings")),
        el("div", { class: "hint" }, t("Puts every setting on this page back to its default. Connections, groups and lists are not touched."))),
      resetBtn),
    el("div", { class: "danger-row" },
      el("div", {}, el("div", { class: "danger-row-t" }, t("Restart WayHop")),
        el("div", { class: "hint" }, t("Restart the whole WayHop daemon (panel + proxy core). The web panel drops for a few seconds while the init system brings it back; this page reconnects automatically. (Not available in the demo.)"))),
      restartCtl));

  // The defaults are what makes "not default" a fact rather than a guess. Best-effort: an older
  // daemon without the route simply means that one facet cannot judge anything, and the index says
  // so per row instead of quietly reporting every setting as untouched.
  let cfgDefaults = null;
  try { cfgDefaults = await api.get("/api/config/defaults"); } catch (_) { cfgDefaults = null; }
  // While searching, the danger zone shows only when the search matches it (C3B-S2).
  sx = settingsIndex(view, cfgDefaults, { onFilter: (q, filtered) => {
    dangerZone.hidden = (!!q && !(dangerZone.textContent || "").toLowerCase().includes(q)) || (!q && filtered);
    markDirty();
  } });
  view.appendChild(errBox);
  view.appendChild(dangerZone);
  // The save bar sticks to the bottom of the window and shows only while something is unsaved or a
  // saved setting waits for a restart: "Changed: N · Discard · Save (and restart)". Discard re-reads
  // the saved settings (the same reset the leave-page guard performs). It sits after the danger zone
  // in the page flow, and the spacer under it keeps room for the phone's fixed Apply bar, so at the
  // end of the page the bar never lies over the danger zone's own Restart button (B-S4).
  discard.addEventListener("click", () => { _settingsDirty = false; route(); });
  view.appendChild(saveBar);
  view.appendChild(el("div", { class: "savebar-spacer", "aria-hidden": "true" }));
  saveBar.append(el("div", { class: "savebar-l" }, dirtyBadge, hiddenNote, restartCallout, status),
    el("div", { class: "savebar-r" }, discard, saveOnly, save, restartNow));
  baseline = JSON.stringify(collectSettings());
  settingsReady = true;
  _settingsDirty = false;
  markDirty();
}

/* ---------- data ---------- */
async function loadProfile() {
  // ?lite=1 — the profile WITHOUT the routing lists' feed caches, which are the only large thing in
  // it and which nothing here reads. This runs on every page render and after every mutation, so on
  // a live router it was fetching 275 KB (one list holds 15 866 CIDRs) about thirty times a
  // session to use a few kilobytes of names and toggles. The two places that need a cache SIZE read
  // cidr_cache_count / domain_cache_count, which lite carries. The full form stays on the bare URL:
  // it is the backup format, and a backup without caches restores a router that cannot apply.
  const p = await api.get("/api/profile?lite=1");
  // Go marshals nil slices as JSON null; the UI assumes arrays everywhere.
  p.endpoints = p.endpoints || [];
  p.groups = p.groups || [];
  p.rules = p.rules || [];
  p.routing_lists = p.routing_lists || [];
  // Nested: a group's members can be null too (dashboard/Failover call .map on it).
  p.groups.forEach(g => { g.members = g.members || []; });
  // Every object remembers its own revision (see ifMatch). Not enumerable, so a copy ({...e}) or a
  // save body never carries it.
  const revs = p.revs || {};
  ["endpoints", "groups", "routing_lists"].forEach(k => p[k].forEach(o =>
    Object.defineProperty(o, "_rev", { value: (revs[k] || {})[o.id], writable: true })));
  state.profile = p;
  updateDirty();
  refreshApplyState(); // authoritative pending from the backend — runs on load + after every mutation
}
async function loadHealth() { state.health = await api.get("/api/health"); updateStatusPill(); }

/* ---------- init ---------- */
async function init() {
  $$(".nav-item").forEach(wireNavItem); // keyboard-operable nav (role/tabindex/Enter-Space); see wireNavItem
  // Mobile nav drawer: the burger is a real <button> (index.html) and nav.js owns its
  // click→checkbox toggle + aria-expanded sync (single owner — a second keydown handler
  // here would double-toggle with the button's native Enter/Space activation). Here we
  // only drop the hidden CSS-toggle checkbox out of the tab order so keyboard users land
  // on the button, not on an aria-hidden checkbox.
  const navToggle = $("#navtoggle");
  if (navToggle) navToggle.tabIndex = -1;
  const ab = $("#applybtn");
  if (ab) ab.addEventListener("click", () => openReviewChanges());
  window.addEventListener("hashchange", onHashChange);
  await ensureAuthenticated();
  // Render first, prime beside it: awaiting the primers below in series kept #view empty, not even
  // the skeleton, for three round trips on every cold load. A page's own loads now overlap them, and
  // api.get coalesces the shared URLs. The graph seed is the dashboard's own (seedIfaceGraph).
  i18nObserve();
  translateChrome();
  route();
  // Cold-load: fetch the authoritative pending state NOW, whatever the first page is.
  // Without this the Apply banner only appeared after some page happened to call
  // loadProfile() — a reload landing on Diagnostics/Settings showed no banner while
  // changes were in fact pending. refreshApplyState() swallows transient errors itself.
  refreshApplyState();
  loadHealth().catch(() => {});
  checkFailsafe(); // re-arm the rollback countdown if a reload landed mid-Apply-window
  pollHealth();
  // Polling is gated to keep the router idle: nothing fires while the tab is hidden, and per-tunnel
  // health polls only where pills/stats are shown. The graph is redrawn by the 5s health tick (which
  // updates ifaceSeries) — there is no separate 1 Hz traffic poll.
  const page = () => (location.hash || "#dashboard").slice(1);
  // Failover belongs here too: its cards read the SAME healthMap this poll fills — ping, uptime %,
  // bytes transferred, "up <age>" and each member's alive/down state — and the page's own repaint
  // only refreshes the daemon's election, so it faithfully re-rendered a snapshot taken when the
  // page loaded. Measured on a live Keenetic, sixteen minutes after opening the page:
  // healthMap uptime_s = 13 against the API's 972, so the Exit capacity card read "up 13s" and
  // "12.2 MB transferred" while the tunnel had carried 943 MB. This is the page someone opens to
  // ask which exit is carrying traffic RIGHT NOW.
  const onHealth = () => page() === "dashboard" || page() === "connections" || page() === "failover";
  setInterval(() => { if (!document.hidden) { loadHealth().catch(e => { if (isNetworkError(e)) showReconnect(); }); checkFailsafe(); checkGraphStale(); } }, 5000);
  setInterval(() => { if (!document.hidden && onHealth()) pollHealth(); }, 5000);
  // /api/state every 10 s while the tab is visible: an edit made from another device (or another
  // tab) flips "pending" here without a reload. Skipped mid-Apply — applyConfig owns the state then.
  setInterval(() => { if (!document.hidden && !applyInFlight) refreshApplyState(); }, 10000);
  // Refresh immediately on tab refocus so data isn't a full interval stale.
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) return;
    loadHealth().catch(e => { if (isNetworkError(e)) showReconnect(); });
    checkFailsafe();
    if (!applyInFlight) refreshApplyState();
    if (onHealth()) pollHealth();
  });
}
init();

/* ---------- Review & Apply panel ----------
 * What an Apply would do, before it does it: the plan from GET /api/apply/plan — findings (blocked /
 * needs acknowledgement / notes) above the change set grouped by subsystem with per-change /
 * per-group / all undo — and the two actions, Test safely (auto-rollback window) and Apply & Save.
 * Every row is server-derived — never a diff of rendered HTML — and secrets are already redacted
 * server-side ("Not set → Set" / "Changed"), so nothing here can leak a key. Undo calls
 * POST /api/changeset/undo, which reverts the REAL stored data, then re-fetches the plan so the count
 * can never drift from the truth. The plan's `rev` is the ONE thing Apply is pinned to; a stale one
 * comes back as 409 REV_STALE with the current plan and re-renders here (docs/APPLY_REDESIGN.md in the development repository).
 */
const CS_SUBSYSTEM_LABEL = {
  connections: L("Connections"), native_vpn: L("Native VPN"), routing: L("Routing"),
  device_rules: L("Device rules"), groups: L("Groups"), dns: L("DNS"),
  firewall_pbr: L("Firewall & routing"), offload: L("Offload"), general: L("Settings"), external: L("External changes"),
  engine: L("WayHop update"),
};
// Action → { icon, label }. Colour is NEVER the only signal (§1.3): every row carries an icon AND
// a text label, so the diff stays readable in high-contrast mode and for colour-blind users.
const CS_ACTION_META = {
  added: { icon: "+", label: L("Added") },
  removed: { icon: "−", label: L("Removed") },
  modified: { icon: "±", label: L("Modified") },
  reordered: { icon: "↕", label: L("Reordered") },
  externally_changed: { icon: "!", label: L("Changed externally") },
};

// The daemon's review texts (internal/changeset: field labels, impacts, warnings, value words) and
// the Apply validator's sentences are English sources looked up in the dictionaries here, so the
// review reads in the panel's language (review cycle 2, B-A5/H-01). Listed with L() so check-i18n
// sees them; a text the daemon adds later falls back to English until it is listed.
const CS_SERVER_TEXT = [
  // field labels
  L("Answer clients"), L("Applies to"), L("Auto-update"), L("Block QUIC through tunnels"), L("Carrier"), L("Client subnet"),
  L("Core API port"), L("Core API secret"), L("Core override"), L("DNS cache"), L("DNS management"), L("DNS port"),
  L("DNS rules"), L("Data folder"), L("Default resolver"), L("Download via"), L("Election mode"), L("Enabled"),
  L("Entries"), L("Fail-safe check target"), L("Fail-safe reboot"), L("FakeIP"), L("Fastest tunnel"), L("Feed format"),
  L("Firewall zone"), L("Flow offload"), L("Gateway MTU"), L("Gateway address"), L("Health test"), L("IP feed"),
  L("IP feed source"), L("Independent cache"), L("Intercept DNS"), L("Interrupt on switch"), L("Kill switch"),
  L("Leak protection"), L("Managed by WayHop"), L("Members"), L("Multiplex"), L("Name"), L("Name feed"),
  L("Name feed source"), L("Native DNS resolver"), L("Offload devices"), L("Outbound"), L("Position"), L("Proxy port"),
  L("Reject encrypted DNS"), L("Resolvers"), L("Reverse mapping"), L("Routing mode"), L("Rule definition"),
  L("Rule-set download route"), L("Source URL"), L("Strategy"), L("TLS fragmentation"), L("TLS settings"),
  L("Transport"), L("Tunnels"), L("Type"), L("sing-box binary"), L("sing-box config file"), L("DNS plane"),
  L("Server"), L("Port"), L("Protocol"), L("Engine"), L("Keepalive"), L("Owner"), L("Password"), L("Uuid"),
  // impacts
  L("WayHop starts managing DNS resolution"),
  L("WayHop stops managing DNS; the core falls back to its default resolver"),
  L("WayHop stops routing through this native tunnel; the tunnel itself is left running (it is owned by the router, not WayHop)"),
  L("a new egress becomes available to routing rules"),
  L("a new failover/selection group becomes available"),
  L("changes how ALL traffic is captured and routed"),
  L("changes how names are resolved for routed traffic"),
  L("changes how often this list re-fetches"),
  L("changes how this list's direct TLS connections start"),
  L("changes the address a Safe Test checks connectivity with"),
  L("changes the address of the capture interface"),
  L("changes the packet size of the capture interface"),
  L("changes the port devices send DNS lookups to"),
  L("changes the port devices use for the local proxy"),
  L("changes the private port the panel reads the core's state from"),
  L("changes the router firewall zone WayHop's own interfaces join"),
  L("changes the secret the panel reads the core's state with"),
  L("changes the sing-box config WayHop generates, after it is generated"),
  L("changes where WayHop keeps its applied state and downloads"),
  L("changes where matching traffic is sent"),
  L("changes where the generated configuration is written"),
  L("changes whether QUIC (UDP 443) sent through a tunnel is rejected so apps fall back to TCP"),
  L("changes whether WayHop's own forwarder or the core answers the DNS plane (the core may start or stop)"),
  L("changes whether a failed Safe Test may reboot the router as a last resort"),
  L("changes whether flows are accelerated in software/hardware"),
  L("changes which devices the rules using this group apply to"),
  L("changes which egress this group selects"),
  L("changes which network interfaces flow offload attaches to"),
  L("changes which of the list's tunnels carries it, and when it switches"),
  L("changes which path routing-list downloads use (direct downloads fail on a censored network)"),
  L("changes which sing-box program runs"),
  L("changes which traffic this rule sends where"),
  L("display name only"),
  L("moves this connection between the router's own AmneziaWG and amneziawg-go; its tunnel restarts"),
  L("new destinations start being routed by this rule"),
  L("reconnects this egress to a different address"),
  L("rules pointing at this group must be repointed"),
  L("the egress is reconfigured and reconnects"),
  L("the list's names get addresses of their own; open connections to them keep their old route"),
  L("the set of destinations this list matches changes"),
  L("these destinations fall back to the default route"),
  L("traffic routed through this egress must move elsewhere"),
  L("turns this egress on/off; traffic using it will move"),
  L("when every member is down, traffic is dropped instead of leaking to the provider"),
  // warnings
  L("switching routing mode rebuilds the datapath; verify connectivity inside the fail-safe window"),
  // value words that are not bare words (bare ones go through CS_VALUE_KEY below)
  L("On"), L("Off"), L("off"), L("none"), L("direct"),
  // the Apply validator (internal/server applyplan.go) as the reviewer met it
  L("Connection cannot authenticate"),
  L("This connection has no {0}, so the server will refuse it. Everything else keeps working; this exit will not come up."),
  L("These connections each lack what their server checks ({0}), so the server will refuse them. Everything else keeps working; these exits will not come up."),
  L("Open each connection and fill in the missing value ({0}), or switch it off until you have one."),
  L("Open the connection and fill in the {0}, or switch it off until you have one."),
];
void CS_SERVER_TEXT;
// Short value words get their own keys: i18nApply rewrites every text node that equals a dictionary
// key anywhere in the panel, so a bare "on", "fast" or "hybrid" key would also rewrite a <code>hybrid</code>
// elsewhere. csWord falls back to the daemon's word where a language has no entry yet.
const CS_VALUE_KEY = {
  on: L("review value: on"), default: L("review value: default"), automatic: L("review value: automatic"),
  set: L("review value: set"), Set: L("review value: set"), "Not set": L("review value: not set"),
  Changed: L("review value: changed"), "all devices": L("review value: all devices"), daily: L("review value: daily"),
  "every hour": L("review value: every hour"), "(no outbound)": L("review value: no outbound"),
  mixed: L("review value: routing mode mixed"), tun: L("review value: routing mode tun"),
  "default (mixed)": L("review value: routing mode mixed"), "default (tun)": L("review value: routing mode tun"),
  hybrid: L("review value: routing mode hybrid"), fast: L("review value: routing mode fast"),
  password: L("review value: password"), uuid: L("review value: uuid"), "user name": L("review value: user name"),
  // The DNS plane's address-family strategy, sent as sing-box spells it (wave 7: "ipv4_only" showed raw).
  ipv4_only: L("review value: ipv4_only"), ipv6_only: L("review value: ipv6_only"),
  prefer_ipv4: L("review value: prefer_ipv4"), prefer_ipv6: L("review value: prefer_ipv6"),
};
function csWord(s) {
  const k = CS_VALUE_KEY[s];
  if (!k) return t(s);
  const tr = t(k);
  return tr === k ? s : tr;
}
// "3 resolvers" from the daemon's countWord: the noun is translated with the count's plural form.
const CS_COUNT_NOUN = {
  resolver: L("{0} resolver|{0} resolvers"), rule: L("{0} rule|{0} rules"), entry: L("{0} entry|{0} entries"),
  name: L("{0} name|{0} names"), prefix: L("{0} prefix|{0} prefixes"), device: L("{0} device|{0} devices"),
  "device group": L("{0} device group|{0} device groups"),
};
const CS_COUNT_PLURAL = { resolvers: "resolver", rules: "rule", entries: "entry", names: "name", prefixes: "prefix", devices: "device", "device groups": "device group" };
// csValue words one side of a before → after: a value word or a count in the panel's language,
// anything else (a name, an address, a number) exactly as the daemon sent it.
function csValue(v) {
  if (v == null || v === "") return "";
  const s = String(v);
  const m = /^(\d+) ([a-z ]+)$/.exec(s);
  if (m) {
    const noun = CS_COUNT_PLURAL[m[2]] || m[2];
    if (CS_COUNT_NOUN[noun]) return tn(CS_COUNT_NOUN[noun], Number(m[1]));
  }
  return csWord(s);
}
// csValueNode shows one side of a change; a long path or address is cut in the middle, where it
// differs least (a temp folder's random name, C3B-A5), with the whole value on hover.
function csValueNode(v, cls) {
  const s = csValue(v) || "—";
  if (s.length <= 48 || !/[\/]/.test(s)) return el("span", { class: cls }, s);
  return el("span", { class: cls, title: s }, s.slice(0, 22) + "…" + s.slice(-22));
}
// Rows that cannot be undone on their own (Change.undo_blocked) say why in place of Undo.
const CS_UNDO_BLOCKED = {
  feed_format_follows_url: L("Cannot be undone on its own: the list's new URL needs this format. Undo its “Source URL” row, which takes the format with it."),
  independent_cache_fakeip: L("Cannot be undone on its own: FakeIP stays on and needs it. Undo “FakeIP” first."),
  wayhop_update: L("Not an edit: nothing to undo."),
};
// The WayHop update row (source "wayhop_update"): a new WayHop version generates another configuration
// for the same saved state. What it restarts the review's restart line says, from the row's `restarts`.
// The row's field and impact come from the daemon (engineupdate.go) and are looked up whole by t().
L("Generated configuration"); L("The new version generates a different configuration; applying it starts using it.");
const isEngineRow = r => !!(r && r.source === "wayhop_update");

// Check-answers links (C3B-A2, B-A4, RULES A6/W4): a review row's object and each object a finding
// names open where that object is edited, and a "Back to the review" button then reopens the dialog
// at the place it was left. reviewTarget says where an object lives; null when it has no page.
function reviewTarget(type, id) {
  const p = state.profile || {};
  if (type === "endpoint") return (p.endpoints || []).some(e => e.id === id) ? { hash: "#connections", id } : null;
  if (type === "group") return (p.groups || []).some(g => g.id === id) ? { hash: "#failover", id } : null;
  if (type === "routing_list") return (p.routing_lists || []).some(l => l.id === id) ? { hash: "#routing", id } : null;
  if (type === "device_group") return { hash: "#routing", id: "" };
  if (type === "dns") return { hash: "#dns", id: "" };
  if (type === "setting") return { hash: "#settings", id: "" };
  return null;
}
// reviewTargetByName finds the object a finding names by its display name (or id).
function reviewTargetByName(name) {
  const p = state.profile || {};
  const hit = (list, type) => { const o = (list || []).find(x => x.name === name || x.id === name); return o ? reviewTarget(type, o.id) : null; };
  return hit(p.endpoints, "endpoint") || hit(p.groups, "group") || hit(p.routing_lists, "routing_list");
}
let _reviewReturnScroll = 0;
function reviewGo(target) {
  if (!target) return;
  // Whichever box scrolls (the dialog on a desktop, its body in a fixed-height layout).
  const boxes = _reviewPanelEl ? [_reviewPanelEl.querySelector(".modal"), _reviewPanelEl.querySelector(".modal-body")].filter(Boolean) : [];
  _reviewReturnScroll = boxes.reduce((m, b) => Math.max(m, b.scrollTop || 0), 0);
  if (_reviewPanelEl && typeof _reviewPanelEl.close === "function") _reviewPanelEl.close();
  if (target.id) {
    if (target.hash === "#connections" || target.hash === "#failover") dashOpenItem(target.id);
    else { focusTarget = { id: target.id, at: Date.now() }; location.hash = target.hash; }
  } else location.hash = target.hash;
  reviewReturnButton();
}
// reviewReturnButton is the way back: it stays until pressed or dismissed, on every page.
function reviewReturnButton() {
  let b = document.getElementById("review-return");
  if (b) b.remove();
  b = el("div", { id: "review-return", class: "review-return", role: "region", "aria-label": t("Review & Apply") },
    el("button", { class: "btn btn-primary btn-sm", type: "button",
      onclick: () => { b.remove(); openReviewChanges({ scrollTop: _reviewReturnScroll }); } }, "← " + t("Back to the review")),
    el("button", { class: "btn btn-ghost btn-sm", type: "button", "aria-label": t("Dismiss"), onclick: () => b.remove() }, "×"));
  document.body.appendChild(b);
}
function reviewLink(label, target, cls) {
  if (!target) return el("span", { class: cls || "" }, label);
  return el("button", { class: "linklike " + (cls || ""), type: "button", title: t("Open where this is edited"), onclick: () => reviewGo(target) }, label);
}

// csRow renders one change: what/where + before→after + why it matters + its own undo. `common`
// names the risk flags every row shares; those are said once above the list, not on each row
// (review cycle 2, B-A3/H-03), so a tag on a row means that row differs.
// An exit group's "Members" row carries ids ("seed-vless-de, seed-hy2-nl"): shown by name (U-D5), the
// profile's, else the name another row of the same review gives (a connection deleted in this change
// set is no longer in the profile), else the id.
const csNames = {};
function csRememberNames(rows) {
  (rows || []).forEach(r => { if (r && r.id && r.object_name && (r.object_type === "endpoint" || r.object_type === "group")) csNames[r.id] = r.object_name; });
}
function csMemberNames(v) {
  return v ? String(v).split(", ").map(id => (findEndpoint(id) || findGroup(id) ? nameOf(id) : csNames[id] || nameOf(id) || id)).join(", ") : v;
}
function csRow(ch, onUndo, common) {
  common = common || {};
  if (ch.object_type === "group" && ch.field === "Members") ch = Object.assign({}, ch, { before: csMemberNames(ch.before), after: csMemberNames(ch.after) });
  // A list's exit and download path, and a rule's target, carry ids too (U-F6).
  if (ch.object_type === "routing_list" && (ch.field === "Outbound" || ch.field === "Download via")) ch = Object.assign({}, ch, { before: csMemberNames(ch.before), after: csMemberNames(ch.after) });
  if (ch.object_type === "rule" && ch.field === "Rule definition") {
    const ruleTo = v => v ? String(v).replace(/^→ (\S+)/, (_, id) => "→ " + csMemberNames(id)) : v;
    ch = Object.assign({}, ch, { before: ruleTo(ch.before), after: ruleTo(ch.after) });
  }
  // A new rule says where it sends traffic; the default route says it is the default (U-F6).
  let ruleTarget = null;
  if (ch.object_type === "rule" && ch.action === "added") {
    const r = ((state.profile && state.profile.rules) || []).find(x => x.id === ch.id);
    if (r && r.outbound) {
      ruleTarget = el("div", { class: "hint" }, r.default
        ? t("Default route: traffic that no list or rule matches goes to «{0}».", csMemberNames(r.outbound))
        : t("Sends this rule's traffic to «{0}».", csMemberNames(r.outbound)));
    }
  }
  // The WayHop update row says what it is in place of the action.
  const meta = isEngineRow(ch) ? { icon: "↑", label: L("WayHop update") } : CS_ACTION_META[ch.action] || { icon: "•", label: ch.action || "" };
  // The DNS plane and the settings are named by the daemon; objects are named by the user.
  const objName = ch.object_type === "setting" || ch.object_type === "dns" ? t(ch.object_name || ch.id) : (ch.object_name || ch.id);
  // Inside the DNS group the plane's name repeats the group heading on every row: the field names it.
  const planeRow = ch.object_type === "dns" && ch.field && ch.id === "dns";
  const head = el("div", { class: "cs-head" },
    el("span", { class: "cs-badge cs-" + (ch.action || "modified"), title: t(meta.label) },
      el("span", { "aria-hidden": "true" }, meta.icon), " ", t(meta.label)),
    planeRow ? null : reviewLink(objName, reviewTarget(ch.object_type, ch.id), "cs-obj"),
    ch.field && ch.field !== ch.object_name
      ? (planeRow ? reviewLink(t(ch.field), reviewTarget("dns", "dns"), "cs-obj") : el("span", { class: "cs-field" }, t(ch.field))) : null);

  // before → after, stacked (never side-by-side) so it never needs horizontal scrolling on mobile.
  let diff = null;
  if (ch.before && ch.before === ch.after && !ch.secret) {
    // A feed refreshed to the same size ("26 prefixes → 26 prefixes") changed its contents, not its
    // count: say that instead of an arrow between two equal texts.
    diff = el("div", { class: "cs-diff" }, el("span", { class: "cs-after" }, t("contents updated ({0})", csValue(ch.after))));
  } else if (ch.before || ch.after) {
    diff = el("div", { class: "cs-diff" },
      csValueNode(ch.before, "cs-before"),
      el("span", { class: "cs-arrow", "aria-hidden": "true" }, " → "),
      csValueNode(ch.after, "cs-after"));
    if (ch.secret) diff.appendChild(el("span", { class: "pill muted cs-secret" }, t("secret hidden")));
  }

  const flags = el("div", { class: "cs-flags" });
  // Sentence-case text with an icon, not an uppercase amber lozenge on every row (C3B-A5, RULES B2).
  if (ch.may_interrupt && !common.interrupt) flags.appendChild(el("span", { class: "cs-risk" }, "⚠ ", t("May interrupt connectivity")));
  if (ch.requires_reboot && !common.reboot) flags.appendChild(el("span", { class: "pill warn" }, t("Needs a router reboot")));
  // Warnings are sentences, not lozenges: a red pill read as a button (B-A5).
  const warns = (ch.warnings || []).map(wn => el("div", { class: "cs-warning" }, "⚠ ", t(wn)));

  const undo = !onUndo ? null : ch.undo_blocked
    ? el("span", { class: "hint cs-undo-blocked" }, t(CS_UNDO_BLOCKED[ch.undo_blocked] || "Cannot be undone on its own."))
    : el("button", {
      class: "btn btn-ghost btn-sm", type: "button", title: t("Undo this change"),
      // Named: a screen reader met a column of identical "Undo" buttons.
      "aria-label": t("Undo the change to {0}", planeRow ? t(ch.field) : objName + (ch.field && ch.field !== ch.object_name ? " · " + t(ch.field) : "")),
      onclick: () => onUndo({ scope: ch.field ? "field" : "object", id: ch.id, field: ch.field, object_type: ch.object_type }),
    }, t("Undo"));
  return el("div", { class: "cs-row" },
    el("div", { class: "cs-main" }, head, diff, ruleTarget,
      ch.impact && ch.impact !== common.impact ? el("div", { class: "hint cs-impact" }, t(ch.impact)) : null,
      ...warns,
      flags.childNodes.length ? flags : null),
    undo);
}

// csSourceUpdates is the review's own section for what the lists' sources changed (C4B-U1/U4, H4-03):
// per list "+added / -removed", when it was downloaded and why it waits; "Skip until next update"
// declines it until the next download (the rows' Undo, which keeps the fetch time), and "Apply source
// updates only" puts just these in, the user's other edits staying pending (POST /api/routing/feeds/apply).
function csSourceUpdates(views, feedRows, o) {
  o = o || {};
  const box = el("section", { class: "cs-group cs-sources", "aria-label": t("Source updates") });
  box.appendChild(el("div", { class: "cs-group-head" }, el("div", { class: "name" }, t("Source updates"))));
  box.appendChild(el("div", { class: "hint cs-group-impact" }, t("Downloaded by the routing lists from their sources, not your edits.")));
  const byId = new Map();
  (feedRows || []).forEach(r => { if (r && r.id) { if (!byId.has(r.id)) byId.set(r.id, []); byId.get(r.id).push(r); } });
  const list = (views && views.length) ? views : [...byId.keys()].map(id => ({ id, name: (byId.get(id)[0] || {}).object_name || id }));
  list.forEach(v => {
    const rowsOf = byId.get(v.id) || [];
    const what = el("div", { class: "cs-main" },
      el("div", { class: "cs-head" },
        // A noun, not a verb that reads as a button (C5-11).
        el("span", { class: "cs-badge cs-modified" }, el("span", { "aria-hidden": "true" }, "↻"), " ", t("From the source")),
        reviewLink(v.name || v.id, reviewTarget("routing_list", v.id), "cs-obj")));
    if (v.added != null || v.removed != null) {
      what.appendChild(el("div", { class: "cs-diff" }, el("span", { class: "cs-after" },
        t("+{0} / -{1} entries ({2} → {3})", Number(v.added) || 0, Number(v.removed) || 0, Number(v.before) || 0, Number(v.after) || 0))));
    }
    const when = [];
    if (v.downloaded_at) when.push(t("downloaded {0}", fmtWhen(v.downloaded_at)));
    if (v.next_at && v.next_at > Date.now()) when.push(t("next download {0}", fmtIn(v.next_at)));
    if (when.length) what.appendChild(el("div", { class: "hint" }, when.join(" · ")));
    if (v.held) what.appendChild(el("div", { class: "cs-warning" }, "⚠ ", t("Not applied automatically: {0}", hcText(v.held))));
    // Why an automatic list's update still waits (C5-12): nothing has been decided about it yet.
    else if (v.auto_apply) what.appendChild(el("div", { class: "hint" }, t("This list applies its updates by itself after its checks; this one has not been decided yet. Apply it now, or leave it to the automatic pass.")));
    const skip = rowsOf.length && o.onUndo ? el("button", {
      class: "btn btn-ghost btn-sm", type: "button", title: t("Keep the list in service as it is until its next download"),
      onclick: async () => {
        for (const r of rowsOf) await o.onUndo({ scope: "field", id: r.id, field: r.field, object_type: r.object_type });
        // Said, with until when (C5-14): the row used to vanish without a word.
        toast(v.next_at && v.next_at > Date.now()
          ? t("Update of «{0}» skipped until its next download ({1}).", v.name || v.id, fmtStamp(v.next_at))
          : t("Update of «{0}» skipped until its next download.", v.name || v.id), "ok");
      },
    }, t("Skip until next update")) : null;
    box.appendChild(el("div", { class: "cs-row" }, what, skip));
  });
  // With nothing else pending the dialog's footer applies them (C5-09): no second button here.
  if (o.footerApplies) return box;
  const status = el("div", { class: "hint cs-sources-note", role: "status", "aria-live": "polite" });
  const btn = el("button", { class: "btn btn-sm", type: "button" }, t("Apply source updates only"));
  if (o.windowOpen) {
    btn.disabled = true; btn.setAttribute("aria-disabled", "true");
    btn.title = t("Keep or roll back the running Safe Test first.");
  } else if (o.ownN) {
    btn.title = t("Puts only these updates in service; your {0} other changes stay pending.", o.ownN);
  }
  btn.addEventListener("click", async () => {
    btn.disabled = true;
    status.textContent = t("Applying the source updates, then checking connectivity for up to a minute…");
    try {
      const r = await api.post("/api/routing/feeds/apply", {});
      const applied = (r && r.applied) || [];
      // Reload first: the review's own load toasts "Ready to apply", which replaced this outcome when
      // it came second, so a held update looked like a button that did nothing (seen live 05.12).
      if (o.onApplied) await o.onApplied();
      if (r && r.reverted) toast(t("Connectivity was lost after the update, so the previous lists were put back."), "err");
      else if (applied.length) toast(tn("{0} list updated|{0} lists updated", applied.length), "ok");
      else toast(t("Not applied: {0}", (r && r.reason) || t("nothing to apply")), "warn");
    } catch (e) {
      toast(t("Could not apply the source updates: {0}", (e && e.message) || ""), "err");
      btn.disabled = false; status.textContent = "";
    }
  });
  box.appendChild(el("div", { class: "cs-sources-foot" }, btn, status));
  return box;
}

// fmtIn renders a future unix-ms time as "in 3 h" (or a date beyond two days).
function fmtIn(ms) {
  const s = Math.max(60, Math.floor((ms - Date.now()) / 1000));
  if (s < 48 * 3600) return t("in {0}", fmtDur(s));
  return new Date(ms).toLocaleString(lang());
}

// csRestartCallout states once, above the list, what applying restarts (Change.restarts), instead
// of a "Restarts the service" tag on every row (H-03): the core, each router tunnel by name, the
// capture plane. Null when nothing restarts.
function csRestartCallout(rows) {
  const parts = [];
  const tunnels = [];
  let core = false, datapath = false;
  rows.forEach(r => {
    if (!r || !r.requires_service_restart) return;
    if (r.restarts === "tunnel") { const n = r.object_name || r.id; if (n && !tunnels.includes(n)) tunnels.push(n); }
    else if (r.restarts === "datapath") datapath = true;
    else core = true;
  });
  if (core) parts.push(t("the proxy core (sing-box)"));
  tunnels.forEach(n => parts.push(t("the tunnel “{0}”", n)));
  if (datapath) parts.push(t("traffic capture and routing rules"));
  if (!parts.length) return null;
  return el("div", { class: "cs-restart", role: "note" },
    el("strong", {}, t("Applying restarts: {0}", parts.join(", "))),
    el("div", { class: "hint" }, t("Connections through them pause for a few seconds while they restart.")));
}

// Finding taxonomy (docs/APPLY_REDESIGN.md in the development repository, "Decisions"): blocks=apply is a hard blocker the router
// cannot execute — never acknowledgeable; ack_required (blocks=feature, or a privacy finding) needs
// an explicit tick, remembered server-side by finding id; blocks=nothing/optimisation is
// informational and folds away under "N notes".
function findingBlocks(f) { return !!f && f.blocks === "apply"; }
// findingNeedsAck asks the SERVER's answer rather than re-deriving one. The client used to add its
// own conditions — anything blocking a feature, anything about privacy — so a finding the server had
// already decided was informational still demanded a checkbox here, and the two halves of the same
// decision could not be changed in one place.
function findingNeedsAck(f) { return !!f && !findingBlocks(f) && f.ack_required === true; }
// findingStatus is the row's status pill: [pill class, text]. Text, not colour, carries the meaning.
function findingStatus(f) {
  if (findingBlocks(f)) return ["err", t("Blocks Apply")];
  if (f.severity === "privacy") return ["warn", t("Privacy")];
  if (findingNeedsAck(f)) return ["warn", t("Needs confirmation")];
  return ["muted", t("Note")];
}
function fmtAppliedAt(v) {
  if (!v) return "";
  let d;
  if (typeof v === "number") d = new Date(v < 1e12 ? v * 1000 : v);
  else { const p = Date.parse(String(v)); if (!isFinite(p)) return String(v); d = new Date(p); }
  return isFinite(d.getTime()) ? d.toLocaleString(lang()) : "";
}

// reviewedPlan is the plan the user actually saw; Apply sends its `rev` back so the server can say
// "that moved" (409 REV_STALE, carrying the current plan). ackedFindings are the ids whose box is
// ticked in the open panel; Apply sends them as `ack` and the server remembers them.
let reviewedPlan = null;
const ackedFindings = new Set();
let _reviewPanelEl = null;
let _reviewPanelOpening = false;
let _reviewRerender = null; // re-renders the OPEN panel in place from a server answer; null when closed
let _ackSeq = 0;
const REVIEW_PLAN_TIMEOUT_MS = 20000;

function reviewLoadingBody() {
  return el("div", { class: "cs-review-loading", role: "status", "aria-live": "polite" },
    el("span", { class: "cs-review-spinner", "aria-hidden": "true" }),
    el("div", {},
      el("div", { class: "cs-review-loading-title" }, t("Checking pending changes…")),
      el("div", { class: "hint" }, t("Nothing is changed until you apply."))));
}
function reviewErrorBody(msg, onRetry) {
  return el("div", { class: "cs-review-error", role: "alert" },
    el("div", { class: "cs-review-error-msg" }, t("Could not load the review: {0}", msg)),
    el("div", { class: "hint" }, t("Nothing was changed. The router may be busy or unreachable.")),
    el("button", { class: "btn btn-primary", type: "button", onclick: onRetry }, t("Retry")));
}
function reviewNotice(kind) {
  if (kind === "stale") return el("div", { class: "cs-notice warn", role: "status" }, t("The configuration changed while you were reviewing — check the updated list and apply again."));
  if (kind === "ack") return el("div", { class: "cs-notice warn", role: "alert" }, t("Confirm the warnings below before applying."));
  if (kind === "blocked") return el("div", { class: "cs-notice err", role: "alert" }, t("The router refused to apply this configuration — resolve the blocking issues below."));
  return null;
}

// openReviewChanges opens the panel (or, when it is already on screen and `opts` carries a server
// answer, re-renders it in place). It opens synchronously with a loading state, before the first
// network await — a blank interval looks like a dead button — fetches the plan with a 20 s timeout,
// and on failure shows an inline Retry (plus a toast) rather than leaving the loading state up.
//
//   opts.plan      — render this plan instead of fetching (409 REV_STALE carries the current plan)
//   opts.findings  — replace the findings of the plan on screen (409 ACK_REQUIRED / 422 BLOCKED)
//   opts.notice    — "stale" | "ack" | "blocked": the banner line at the top of the panel
//   opts.focusAck  — move focus to the first unchecked acknowledgement box
//
// Singleton guard: _reviewPanelOpening is claimed SYNCHRONOUSLY, before the first await, so two
// concurrent calls cannot both open; _reviewPanelEl is checked against the DOM rather than trusted
// as a boolean, so a teardown that bypasses close() (route() removing dialogs on navigation) can
// never latch the panel permanently unopenable.
async function openReviewChanges(opts) {
  opts = opts || {};
  // During a Test with nothing new saved, the header opens the list under test instead (C3B-A4).
  if (!profileDirty && state.testWindow && !opts.plan && !opts.findings && !opts.notice) { showTestedChanges(); return; }
  const ret = document.getElementById("review-return");
  if (ret) ret.remove(); // the review is open again: the way back has done its job
  if (_reviewPanelEl && document.contains(_reviewPanelEl)) {
    if (_reviewRerender && (opts.plan || opts.findings)) _reviewRerender(opts);
    return;
  }
  if (_reviewPanelOpening) return;
  _reviewPanelOpening = true;
  _reviewPanelEl = null;
  let needsRoute = false; // an undo changed the stored data: re-render the page behind once the panel closes
  const closeOnlyFooter = () => el("div", { class: "cs-footer" },
    el("button", { class: "btn", type: "button", onclick: () => back.close() }, t("Close")));
  const back = modal({ title: t("Review & Apply"), body: reviewLoadingBody(), footer: closeOnlyFooter() });
  _reviewPanelEl = back;
  const dlg = back.querySelector(".modal");
  const bodyHost = back.querySelector(".modal-body");
  const footHost = back.querySelector(".modal-foot");
  const onClosed = () => {
    if (_reviewPanelEl === back) { _reviewPanelEl = null; _reviewRerender = null; }
    // Deferred: route() itself removes dialogs on navigation, and re-entering it synchronously from
    // inside that removal would render the same page twice.
    if (needsRoute) { needsRoute = false; setTimeout(() => route(), 0); }
  };
  const origClose = back.close;
  back.close = () => { origClose(); onClosed(); };
  back.remove = back.close;
  // Escape, the backdrop and route() bypass the wrapper above; watching the DOM catches every path.
  const mo = new MutationObserver(() => { if (!document.contains(back)) { mo.disconnect(); onClosed(); } });
  mo.observe(document.body, { childList: true });

  const paint = (bodyEl, footerEl) => {
    if (!document.contains(back)) return false;
    bodyHost.textContent = ""; bodyHost.appendChild(bodyEl);
    footHost.textContent = ""; footHost.appendChild(footerEl);
    i18nApply(dlg); associateLabels(dlg);
    // A repaint that removed the focused control (an Undo button) must not drop focus onto the page
    // behind the dialog; the dialog itself (tabindex -1) is the neutral place, Tab then goes to the
    // first control.
    if (!dlg.contains(document.activeElement)) dlg.focus();
    return true;
  };
  const refreshBehindReview = async () => { needsRoute = true; try { await loadProfile(); } catch (_) {} };

  const load = async (refresh) => {
    let plan;
    try {
      // A request that never answers (a router that went away mid-click, a dropped uplink that
      // never resets the socket) leaves fetch's promise pending forever; the race turns that into
      // an inline error with a Retry. Scoped to this fetch on purpose: a blanket timeout on api.get
      // would break the legitimately long-running calls (apply, updater).
      plan = await Promise.race([
        api.get("/api/apply/plan" + (refresh ? "?refresh=1" : "")),
        new Promise((_, rej) => setTimeout(() => rej(new Error(t("The router is not responding."))), REVIEW_PLAN_TIMEOUT_MS)),
      ]);
    } catch (e) {
      if (!document.contains(back)) return; // dismissed while loading — a late failure of a closed dialog is not actionable
      const msg = (e && e.message) || String(e);
      paint(reviewErrorBody(msg, () => { paint(reviewLoadingBody(), closeOnlyFooter()); load(true); }), closeOnlyFooter());
      toast(t("Could not load the review: {0}", msg), "err");
      return;
    }
    if (!document.contains(back)) return; // closing the dialog cancels this presentation
    if (!plan || typeof plan !== "object") {
      const msg = t("The router returned an invalid plan.");
      paint(reviewErrorBody(msg, () => { paint(reviewLoadingBody(), closeOnlyFooter()); load(true); }), closeOnlyFooter());
      toast(msg, "err");
      return;
    }
    renderPlan(plan, { notice: opts.notice, focusAck: opts.focusAck });
  };

  const renderPlan = (plan, o) => {
    o = o || {};
    reviewedPlan = plan;
    const findings = Array.isArray(plan.findings) ? plan.findings.filter(f => f && typeof f === "object") : [];
    const chg = (plan.changes && typeof plan.changes === "object") ? plan.changes : {};
    const baselineOK = chg.baseline_available !== false;
    const groups = (chg.by_subsystem && typeof chg.by_subsystem === "object") ? chg.by_subsystem : {};
    const rows = Array.isArray(chg.changes) ? chg.changes : [];
    const count = Number(chg.count) || rows.length || Object.values(groups).reduce((n, a) => n + (Array.isArray(a) ? a.length : 0), 0);
    const pending = !!(plan.pending || chg.pending);
    const windowOpen = !!(plan.window && plan.window.open);
    // Feed updates (rows with source "external") are what the lists' sources changed, not the user's
    // edits: they get their own section and their own count (C4B-U1, H4-03).
    const feedViews = Array.isArray(chg.feed_updates) ? chg.feed_updates.filter(v => v && v.id) : [];
    const isFeedRow = r => !!(r && r.source === "external");
    const feedRowCount = (rows.length ? rows : Object.values(groups).reduce((a, l) => a.concat(Array.isArray(l) ? l : []), [])).filter(isFeedRow).length;
    const feedN = Math.min(count, Number(chg.feed_count) || feedRowCount);
    const ownN = count - feedN;
    const probe = plan.probe || {};
    const hard = findings.filter(findingBlocks);
    const acks = findings.filter(findingNeedsAck);
    const notes = findings.filter(f => !findingBlocks(f) && !findingNeedsAck(f));
    // Persisted acknowledgements arrive pre-checked; a re-render from a server answer (REV_STALE,
    // ACK_REQUIRED) keeps the boxes the user ticked a moment ago, a fresh open starts from the record.
    const kept = o.keepAcks ? new Set(ackedFindings) : new Set();
    ackedFindings.clear();
    acks.forEach(f => { if (f.id && (f.acked || kept.has(f.id))) ackedFindings.add(f.id); });

    const body = el("div", { class: "cs-panel" });
    const notice = reviewNotice(o.notice);
    if (notice) body.appendChild(notice);

    // Summary line: how much, and the verdict, in words.
    const summary = el("div", { class: "cs-summary" });
    let headline;
    // A new WayHop version generates another configuration: said first, the user's edits beside it.
    const engineN = rows.filter(isEngineRow).length;
    if (engineN) headline = t("WayHop was updated: apply once to use the new version's configuration.")
      + (ownN > engineN ? " + " + tn("{0} pending change|{0} pending changes", ownN - engineN) : "");
    else if (ownN && feedN) headline = tn("{0} pending change|{0} pending changes", ownN) + " + " + tn("{0} source update|{0} source updates", feedN);
    else if (ownN) headline = tn("{0} pending change|{0} pending changes", ownN);
    else if (feedN) headline = tn("{0} source update|{0} source updates", feedN);
    else if (count) headline = tn("{0} pending change|{0} pending changes", count);
    else if (plan.nothing_configured && !pending) headline = t("Nothing is configured yet — add a connection or a routing list first.");
    else if (pending) headline = t("Changes are pending, but there is no applied baseline to compare against yet.");
    else headline = hard.length ? t("No pending changes, but the saved configuration cannot run here.")
      : t("No pending changes — the router matches your saved configuration.");
    summary.appendChild(el("strong", {}, headline));
    // The server's verdict when it gave one (blocked / warning / ready); derived from the findings
    // otherwise. A hard blocker always reads as Blocked whatever the field says.
    const verdict = (plan.verdict === "blocked" || hard.length) ? ["err", t("blocked")]
      : (plan.verdict === "warning" || (!plan.verdict && findings.length)) ? ["warn", t("warning")] : ["ok", t("ready")];
    summary.appendChild(el("span", { class: "pill cs-verdict " + verdict[0] }, verdict[1]));
    if (chg.may_interrupt) summary.appendChild(el("span", { class: "cs-risk" }, "⚠ ", t("May interrupt connectivity")));
    if (windowOpen) summary.appendChild(el("span", { class: "pill warn" }, t("Test window open")));
    body.appendChild(summary);
    const appliedAt = fmtAppliedAt(plan.applied_at);
    if (appliedAt) body.appendChild(el("div", { class: "hint cs-applied-at" }, t("Last applied: {0}", appliedAt)));
    // Every row, whatever the grouping, for the facts said once: what restarts, and the risk flags all
    // rows share (a tag left on a row then means that row differs).
    const allRows = rows.length ? rows : Object.values(groups).reduce((a, l) => a.concat(Array.isArray(l) ? l : []), []);
    const common = {
      interrupt: allRows.length > 0 && allRows.every(r => r && r.may_interrupt),
      reboot: allRows.length > 0 && allRows.every(r => r && r.requires_reboot),
    };
    // Only source updates wait (C5-08/09): they go in the narrow way (POST /api/routing/feeds/apply),
    // which swaps the lists' sets and restarts nothing, so neither the restart line nor findings about
    // the rest of the configuration are about what the footer's button does.
    const feedOnly = baselineOK && feedN > 0 && ownN === 0 && !windowOpen;
    const isFeedRowAll = r => !!(r && r.source === "external");
    if (baselineOK) {
      // What restarts is named for the user's own edits (C5-10): a source update's rows are not the
      // cause, and the line stood over a rename that changes only a display name.
      const restart = feedOnly ? null : csRestartCallout(allRows.filter(r => !isFeedRowAll(r)));
      if (restart) body.appendChild(restart);
      if (feedOnly) body.appendChild(el("div", { class: "hint cs-restart-none", role: "note" },
        t("Source updates go in without restarting anything: the lists' entries are swapped in place, then connectivity is checked for up to a minute.")));
      if (common.reboot) body.appendChild(el("div", { class: "cs-notice warn", role: "note" }, t("Needs a router reboot")));
      // The header button counts the same rows (pendingChangeCount): keep it in step with this list.
      if (state.applyState) { state.applyState.pending_count = count; state.applyState.feed_count = feedN; try { reflectDirty(); } catch (_) {} }
    }

    // Findings go ABOVE the change list on purpose. The changes answer "what am I about to send?";
    // this answers "will this router actually do it?" — a setting the box silently discards at apply
    // is worth more to see than any individual field edit.
    let updateActions = () => {};
    const findingRow = (f, kind) => {
      const [pillCls, status] = findingStatus(f);
      const items = Array.isArray(f.items) ? f.items.filter(x => x != null && x !== "").map(String) : [];
      const n = Math.max(Number(f.count) || 0, items.length);
      const row = el("div", { class: "cs-preflight-row" + (kind === "blocked" ? " cs-blocked" : kind === "ack" ? " cs-ack" : " cs-note"), "data-finding": f.id || "" });
      row.appendChild(el("div", { class: "cs-preflight-hd" },
        el("span", { class: "pill " + pillCls }, status),
        el("span", { class: "cs-preflight-title" }, f.title ? hcText(f.title) : (f.code || f.id || t("Review required"))),
        n > 1 ? el("span", { class: "pill muted" }, t("{0} items", n)) : null));
      // A sentence that names a value comes as a template plus args (detail_tpl/remedy_tpl), so the
      // sentence and the value are translated apart; anything else is looked up whole.
      const fargs = Array.isArray(f.args) ? f.args.map(a => csWord(String(a))) : [];
      // hcText (not t) for the rest: a sentence the daemon composed with Sprintf still matches its
      // dictionary template, and "… Requested: x; effective: y." keeps its translated first half.
      const fdetail = f.detail_tpl ? t(f.detail_tpl, ...fargs) : (f.detail ? hcText(f.detail) : "");
      const fremedy = f.remedy_tpl ? t(f.remedy_tpl, ...fargs) : (f.remedy ? hcText(f.remedy) : "");
      if (fdetail) row.appendChild(el("div", { class: "cs-preflight-reason" }, fdetail));
      // A NOTE states something true about a configuration that works. Its fix belongs one click
      // away, not open: five notes with an always-open remedy box each filled half the review, and a
      // wall of advice about things that are not broken is what made the blockers hard to find.
      // Anything that blocks Apply or asks for a decision keeps its fix in plain sight.
      if (fremedy) {
        if (kind === "note") {
          row.appendChild(el("details", { class: "cs-preflight-fix" },
            el("summary", {}, t("How to fix")), el("div", {}, fremedy)));
        } else {
          row.appendChild(el("div", { class: "cs-preflight-fix" }, el("strong", {}, t("How to fix: ")), fremedy));
        }
      }
      // One finding class names an object with NO page: a rule. profile.rules is read in five places
      // and rendered as an editable row in none, so the remedy could only hand over a REST route —
      // honest, and still leaving the operator to run curl by hand to unblock their own router. The
      // daemon names the action in a closed vocabulary (finding.fix); this renders it as the button
      // it should have been. Nothing else gets one: every other object has a page, and a button here
      // would pull the operator away from the screen where that object actually lives.
      if (f.fix && f.fix.action === "delete_rule" && f.fix.id) {
        const what = f.fix.label || f.fix.id;
        const btn = el("button", { class: "btn btn-sm", type: "button" }, t("Remove") + " " + what);
        btn.addEventListener("click", async () => {
          // Deleting is not reversible and the object is invisible everywhere else, so the operator
          // gets the same confirm every other delete in this panel asks for.
          if (!(await modalConfirm(t("Remove") + " " + what + "?", { danger: true, title: t("Remove") + " " + what + "?", okLabel: t("Remove") + " " + what }))) return;
          btn.disabled = true;
          try {
            await api.del("/api/rules/" + encodeURIComponent(f.fix.id));
            toast(t("Removed"), "ok");
            await refreshBehindReview();
            await load(false);
          } catch (e) {
            toast(t("Remove failed:") + " " + ((e && e.message) || ""), "err");
            btn.disabled = false;
          }
        });
        row.appendChild(el("div", { class: "cs-preflight-fix" }, btn));
      }
      if (items.length) {
        const more = n > items.length ? t("and {0} more", n - items.length) : "";
        const linkOf = x => typeof reviewLink === "function" ? reviewLink(x, reviewTargetByName(x)) : x;
        const itemNodes = [];
        items.forEach((x, i) => { if (i) itemNodes.push(", "); itemNodes.push(linkOf(x)); });
        if (items.length <= 3) row.appendChild(el("div", { class: "cs-preflight-items" }, t("Items: "), ...itemNodes, more ? " " + more : null));
        else row.appendChild(el("details", { class: "cs-preflight-items" },
          el("summary", {}, t("Items ({0})", n)),
          el("ul", {}, ...items.map(x => el("li", {}, linkOf(x)))),
          more ? el("div", { class: "hint" }, more) : null));
      }
      if (kind === "ack") {
        const cb = el("input", { type: "checkbox", "data-ack": f.id || "" });
        cb.checked = !!f.id && ackedFindings.has(f.id);
        cb.addEventListener("change", async () => {
          if (cb.checked) { if (f.id) ackedFindings.add(f.id); }
          else {
            ackedFindings.delete(f.id);
            if (f.acked && f.id) { // persisted server-side: forget it there too, so it is asked about again
              try { await api.post("/api/apply/ack", { ids: [f.id], acked: false }); f.acked = false; }
              catch (e) { toast(t("Could not update the acknowledgement: {0}", (e && e.message) || ""), "err"); }
            }
          }
          updateActions();
        });
        // The checkbox lives INSIDE the label (wrapping association) with no `for` — a label that both
        // contains its control and points at it with `for` re-dispatches the click and toggles twice.
        // data-nodirty: the acknowledgement is a decision about this Apply, saved on the router at once,
        // not an edit Close would throw away (C4B-A2).
        row.appendChild(el("label", { class: "cs-preflight-ack", "data-nodirty": "" },
          cb, el("span", {}, t("I understand — apply anyway")),
          f.acked ? el("span", { class: "pill muted" }, t("acknowledged earlier")) : null));
      }
      if (f.id || f.code) row.appendChild(el("details", { class: "cs-preflight-tech" },
        el("summary", {}, t("Technical details")),
        el("code", {}, [f.id, f.code].filter(Boolean).join(" · "))));
      return row;
    };
    if (hard.length || acks.length || notes.length || probe.error) {
      const box = el("section", { class: "cs-preflight " + (hard.length ? "err" : "warn"), "aria-label": t("Apply review decisions") });
      // Feed-only: the findings are about the whole saved configuration and do not gate the source
      // updates; folded, and nothing to acknowledge here (C5-08).
      const host = feedOnly ? el("details", { class: "cs-preflight-other" },
        el("summary", {}, tn("{0} finding about the rest of the configuration (does not affect source updates)|{0} findings about the rest of the configuration (do not affect source updates)", hard.length + acks.length + notes.length))) : null;
      const head = hard.length ? t("Resolve the blocked issues before applying")
        : acks.length && (pending || count || windowOpen) ? t("Confirm the warnings to continue") : t("Notes about this configuration");
      box.appendChild(el("div", { class: "cs-decision" }, el("div", { class: "cs-preflight-head" }, head)));
      // A failed capability probe produces fewer findings, and rendering nothing would read as "all
      // clear" — say so, and offer a fresh probe.
      if (probe.error || probe.stale) {
        const recheck = el("button", { class: "btn btn-ghost btn-sm", type: "button", onclick: () => { paint(reviewLoadingBody(), closeOnlyFooter()); load(true); } }, t("Re-check"));
        box.appendChild(el("div", { class: "cs-preflight-probe" },
          el("span", {}, probe.error
            ? t("The router capability check failed ({0}) — findings may be incomplete; they are re-checked when you apply.", String(probe.error))
            : t("Capability readings are stale; they are re-checked when you apply.")),
          " ", recheck));
      }
      hard.forEach(f => box.appendChild(findingRow(f, feedOnly ? "note" : "blocked")));
      acks.forEach(f => box.appendChild(findingRow(f, feedOnly ? "note" : "ack")));
      if (notes.length) box.appendChild(el("details", { class: "cs-notes" },
        el("summary", {}, notes.length === 1 ? t("1 note") : t("{0} notes", notes.length)),
        ...notes.map(f => findingRow(f, "note"))));
      if (host) {
        const head = box.querySelector(".cs-decision");
        if (head) head.remove();
        box.classList.remove("err", "warn");
        host.appendChild(box);
        body.appendChild(host);
      } else body.appendChild(box);
    }

    // The change set. Undo reverts the REAL stored data and re-fetches the plan.
    const onUndo = async (req) => {
      try {
        await api.post("/api/changeset/undo", Object.assign({ baseline_rev: chg.baseline_rev || "" }, req));
        await refreshBehindReview();
        paint(reviewLoadingBody(), closeOnlyFooter());
        await load(false);
      } catch (e) { toast((e && e.message) || t("Undo failed"), "err"); }
    };
    if (!baselineOK) {
      body.appendChild(el("div", { class: "hint cs-nobase" },
        t("No baseline to compare against yet.") + " " + t("Nothing has been applied by WayHop yet, so there is no diff to show — Apply activates the whole saved configuration.")));
    } else if (count) {
      csRememberNames(allRows);
      const feedRows = allRows.filter(isFeedRow);
      if (feedN) body.appendChild(csSourceUpdates(feedViews, feedRows, {
        windowOpen, ownN, onUndo, footerApplies: feedOnly,
        onApplied: async () => { await refreshBehindReview(); try { await refreshApplyState(); } catch (_) {} paint(reviewLoadingBody(), closeOnlyFooter()); await load(false); },
      }));
      const subs = Object.keys(groups).filter(sub => Array.isArray(groups[sub]) && groups[sub].length);
      const grouped = subs.length ? subs.map(sub => [sub, groups[sub]]) : [["general", rows]];
      grouped.forEach(([sub, all]) => {
        const list = (all || []).filter(ch => !isFeedRow(ch));
        if (!list.length) return;
        // An impact every row of the group shares is said once, under the group's name (C3B-A5).
        // The impact most rows share (at least two) heads the group; a row that differs keeps its own.
        const tally = new Map();
        list.forEach(ch => { if (ch && ch.impact) tally.set(ch.impact, (tally.get(ch.impact) || 0) + 1); });
        const top = [...tally.entries()].sort((x, y) => y[1] - x[1])[0];
        const imp = top && top[1] >= 2 ? top[0] : "";
        const gc = Object.assign({}, common, { impact: imp });
        body.appendChild(el("div", { class: "cs-group" },
          el("div", { class: "cs-group-head" },
            el("div", { class: "name" }, t(CS_SUBSYSTEM_LABEL[sub] || sub)),
            // One undo per section only where it saves clicks (H3-02): a one-row section has the row's
            // own Undo, and "Undo group" under the Exit groups section read as "delete the group".
            list.length > 1 ? el("button", { class: "btn btn-ghost btn-sm", type: "button",
              "aria-label": t("Undo all {0} changes in {1}", list.length, t(CS_SUBSYSTEM_LABEL[sub] || sub)),
              onclick: () => onUndo({ scope: "subsystem", subsystem: sub }) }, t("Undo all {0}", list.length)) : null),
          imp ? el("div", { class: "hint cs-group-impact" }, t(imp)) : null,
          ...list.map(ch => csRow(ch, onUndo, gc))));
      });
    }

    const note = el("div", { class: "cs-apply-note", role: "status", "aria-live": "polite" });
    body.appendChild(note);

    // Footer: Close never discards — discarding is its own explicitly-confirmed action. Both apply
    // actions are always present; an unavailable one stays visibly disabled with a reason instead
    // of disappearing and leaving a Close-only dead end.
    // One row (C3B-A3, RULES F6): discard on the left, then the secondary apply, the primary last and
    // rightmost. No "Close": the dialog's × and Esc close it, and Close never discarded anything anyway.
    // The WayHop update row is not an edit: with nothing else pending there is nothing to discard.
    const discardBtn = count - engineN ? el("button", {
      class: "btn btn-ghost cs-discard", type: "button",
      onclick: async () => {
        if (!(await modalConfirm(t("Discard all pending changes and restore the last applied configuration?"),
          { danger: true, title: t("Discard all changes?"), okLabel: t("Discard all changes") }))) return;
        await onUndo({ scope: "all" });
      },
    }, t("Discard all changes")) : null;
    // When the review warns that connectivity may drop, the reversible path leads: Safe Test is the
    // primary action and Apply & Save the secondary one (review cycle 2, B-A2; rule A2, commit
    // confirmed). Otherwise as before.
    const riskFirst = !!chg.may_interrupt;
    const testBtn = el("button", { class: riskFirst ? "btn btn-primary" : "btn", type: "button", onclick: () => { back.close(); applyConfig(false); } }, t("Test safely"));
    const saveBtn = el("button", { class: riskFirst ? "btn" : "btn btn-primary", type: "button", onclick: () => { back.close(); applyConfig(true); } }, riskFirst ? t("Apply without a test") : t("Apply & Save"));
    if (riskFirst) {
      testBtn.dataset.tip = t("Applies for a trial: rolls back by itself unless you keep it before the countdown ends.");
      saveBtn.dataset.tip = t("Applies and saves at once, with no automatic rollback.");
    }
    // Feed-only (C5-09): one primary that does what the section's button did, and on success the
    // dialog closes with one toast naming the lists, instead of staying open on "nothing to apply".
    const feedNames = feedViews.map(v => "«" + (v.name || v.id) + "»").join(", ");
    const feedBtn = feedOnly ? el("button", { class: "btn btn-primary", type: "button" },
      tn("Apply the source update|Apply {0} source updates", feedN)) : null;
    if (feedBtn) feedBtn.addEventListener("click", async () => {
      feedBtn.disabled = true;
      note.className = "cs-apply-note";
      note.textContent = t("Applying the source updates, then checking connectivity for up to a minute…");
      try {
        const r = await api.post("/api/routing/feeds/apply", {});
        const applied = (r && r.applied) || [];
        if (r && r.reverted) {
          toast(t("Connectivity was lost after the update, so the previous lists were put back."), "err");
          await refreshBehindReview(); try { await refreshApplyState(); } catch (_) {}
          paint(reviewLoadingBody(), closeOnlyFooter()); await load(false);
          return;
        }
        if (!applied.length) {
          feedBtn.disabled = false;
          note.className = "cs-apply-note err";
          note.textContent = t("Not applied: {0}", r && r.reason ? hcText(r.reason) : t("nothing to apply"));
          return;
        }
        await refreshBehindReview(); try { await refreshApplyState(); } catch (_) {}
        back.close(); // after the refresh: it marks the page behind for a re-render on close
        const names = applied.map(id => { const v = feedViews.find(x => x.id === id); return "«" + ((v && v.name) || nameOf(id) || id) + "»"; }).join(", ");
        toast(t("Applied: {0}", names), "ok");
      } catch (e) {
        feedBtn.disabled = false;
        note.className = "cs-apply-note err";
        note.textContent = "";
        note.appendChild(errNode(t("Could not apply the source updates: {0}", (e && e.message) || "")));
      }
    });
    // Own edits and source updates together (C5-10): the footer says the updates go along.
    const along = baselineOK && feedN > 0 && ownN > 0
      ? el("div", { class: "hint cs-feed-along" }, t("Your changes are applied together with the source updates of {0}.", feedNames)) : null;
    if (along) body.insertBefore(along, note);
    const footer = feedOnly
      ? el("div", { class: "cs-footer cs-footer-row" }, discardBtn, feedBtn)
      : riskFirst
        ? el("div", { class: "cs-footer cs-footer-row" }, discardBtn, saveBtn, testBtn)
        : el("div", { class: "cs-footer cs-footer-row" }, discardBtn, testBtn, saveBtn);

    updateActions = () => {
      if (feedOnly) {
        note.className = "cs-apply-note";
        note.textContent = t("Only source updates wait. Your other settings are already applied.");
        return;
      }
      const missing = acks.filter(f => !f.id || !ackedFindings.has(f.id)).length;
      const nothing = !pending && !count && !windowOpen;
      let disabled = false, title = "", noteTxt, noteCls = "";
      if (windowOpen) {
        // A Safe Test is running (C4B-A1): two commit flows must not compete. Keep or roll back first;
        // what was saved meanwhile waits and is not part of the test.
        const k = state.testWindow && state.testWindow.count;
        disabled = true; title = t("Keep or roll back the running Safe Test first.");
        noteTxt = (k ? tn("A Safe Test of {0} change is running.|A Safe Test of {0} changes is running.", k) : t("A Safe Test is running.")) + " "
          + t("Keep it or roll it back first. The changes listed here wait and are not part of the test.");
      }
      else if (hard.length) { disabled = true; title = t("Resolve the blocking issues above first."); noteCls = " err";
        noteTxt = t("The router cannot execute this configuration — resolve the blocking issues above; retrying will not help."); }
      else if (missing) { disabled = true; title = t("Confirm the warnings above to enable this action."); noteTxt = t("Confirm the warnings above to enable Apply."); }
      else if (nothing) { disabled = true; title = t("Nothing to apply."); noteTxt = t("Nothing to apply — the router already runs the saved configuration."); }
      else noteTxt = windowOpen
        ? t("A test configuration is live. Apply & Save keeps it; Test safely re-arms the window.")
        : t("Ready to apply. Test safely can be rolled back; Apply & Save makes it permanent.");
      [testBtn, saveBtn].forEach(b => {
        b.disabled = disabled;
        b.setAttribute("aria-disabled", String(disabled));
        if (title) b.title = title; else if (b.dataset.tip) b.title = b.dataset.tip; else b.removeAttribute("title");
      });
      note.textContent = noteTxt;
      note.className = "cs-apply-note" + noteCls;
    };
    updateActions();
    if (!paint(body, footer)) return;
    if (opts.scrollTop) { dlg.scrollTop = opts.scrollTop; bodyHost.scrollTop = opts.scrollTop; opts.scrollTop = 0; }
    if (o.focusAck) { const cb = body.querySelector(".cs-preflight-ack input:not(:checked)"); if (cb) cb.focus(); }
  };
  _reviewRerender = (o) => {
    if (o.plan && typeof o.plan === "object") renderPlan(o.plan, Object.assign({ keepAcks: true }, o));
    else if (Array.isArray(o.findings) && reviewedPlan) renderPlan(Object.assign({}, reviewedPlan, { findings: o.findings }), Object.assign({ keepAcks: true }, o));
  };

  try {
    if (opts.plan && typeof opts.plan === "object") renderPlan(opts.plan, Object.assign({ keepAcks: true }, opts));
    else if (Array.isArray(opts.findings) && reviewedPlan) renderPlan(Object.assign({}, reviewedPlan, { findings: opts.findings }), Object.assign({ keepAcks: true }, opts));
    else await load(false);
  } finally {
    // Always release the in-flight claim, including when the fetch failed — otherwise one failed
    // open would block every later attempt.
    _reviewPanelOpening = false;
  }
}

/* ---------- Failover: shared endpoint pool ----------
   Groups no longer each print their own copy of the member list. Four identical groups used to
   render the same three members four times over, which made the page ~80% repeated content and hid
   the one fact that matters: which member is actually carrying traffic right now.

   Instead: each group renders as a compact card answering only "which exit is live?", and every
   endpoint is drawn ONCE in a traffic-ranked pool with its group membership inverted into chips.
   The group->member tree survives on each endpoint as "Used by" chips carrying role + position. */

// foElected returns the member sing-box is ACTUALLY routing through (authoritative, from the
// daemon), falling back to the client-side lowest-latency guess when the daemon has not reported.
// foElection answers two questions that must not be merged: WHICH member carries traffic, and
// whether that is the daemon's answer or this page's guess.
//
// The pre-redesign member chips kept them apart ("● LIVE" from the daemon vs "✓ BEST" by latency,
// with tooltips saying which was which). The compact card lost the distinction: it called
// foElected() and printed "Live exit", so a latency guess was rendered exactly like the
// authoritative election — including when /api/failover/state had simply failed.
// foReachedExits: a group's exits, nested groups opened, each once (the daemon's kernel count).
function foReachedExits(g) {
  const out = [], seen = new Set(), open = new Set();
  const walk = grp => {
    if (!grp || open.has(grp.id)) return;
    open.add(grp.id);
    (grp.members || []).forEach(id => {
      const sub = findGroup(id);
      if (sub) { walk(sub); return; }
      if (!seen.has(id)) { seen.add(id); out.push(id); }
    });
    open.delete(grp.id);
  };
  walk(g);
  return out;
}
function foElection(g) {
  const live = (failoverState.elected || {})[g.id];
  if (live) return { id: live, authoritative: true };
  // The guess has to guess what THIS group does, not what urltest does. A fallback group walks the
  // operator's list top to bottom and takes the first member that is up; a selector sits on the one
  // they picked, which is the head of the same list. Answering "lowest latency" for those named a
  // member the router would never choose — the exact mismatch behind "why is my #1 not current?".
  // …unless nothing on this router walks that list. A fallback group the CORE elects has no strict
  // order — foOrderNote says so in the same card, in as many words: "This group runs on the core,
  // which has no strict-order mode: it keeps the fastest working member and uses your order only as
  // a tiebreak." The guess kept walking the order anyway, so the two halves of one card contradicted
  // each other. Measured on the demo with a fallback of three core-carried exits ordered against
  // their latency: the note said the fastest wins while the chain named "#1 current Oslo Trojan
  // 87 ms" with Frankfurt VLESS alive at 40 ms — the same "why is my #1 not current?" mismatch this
  // function exists to prevent, pointing the other way.
  //
  // The split case keeps the order guess: there the kernel really does walk the list for the routing
  // lists it carries, which is a live test router.
  const coreElectsAlone = g.type === "fallback" && !g.managed && !foDaemonOrdered(g) && foGroupNeedsCore(g)
    && !((failoverState.kernel_members || {})[g.id] || []).length;
  if ((g.type === "fallback" || g.type === "selector") && !coreElectsAlone) {
    const first = (g.members || []).find(id => (healthMap[id] || {}).state !== "down"
      && (findEndpoint(id) || {}).enabled !== false);
    return { id: first || null, authoritative: false };
  }
  const best = bestAliveMember((g.members || []).map(findEndpoint).filter(Boolean));
  return { id: best ? best.ep.id : null, authoritative: false };
}

// foElected keeps the id-only shape for callers that only need "which member", not "how we know".
function foElected(g) {
  return foElection(g).id;
}

// foOrderedMembers: fallback and selector keep the saved list (the position decides); a fastest group
// is in healthOrder, as "current, then the saved order" buried 7 working of 54 under dead ones.
function foOrderedMembers(g, electedId) {
  const ids = (g.members || []).slice();
  if (g.type === "fallback" || g.type === "selector") return ids;
  if (electedId === undefined) electedId = foElected(g);
  return healthOrder(ids, electedId ? [electedId] : [], id => exitState(id).kind);
}

function foTraffic(id) {
  const h = healthMap[id] || {};
  return (h.bytes_down || 0) + (h.bytes_up || 0);
}

// foChainCard renders one group as its failure chain. It keeps every action the old card had:
// dropping them to save space would trade a cosmetic win for lost functionality.
// foSwitchesItself reports whether this group moves to another member WITHOUT a person doing it.
//
// THREE things can do the moving, and the group has to be one of them:
//
//   • sing-box's own prober, for a group emitted as `urltest` (generator: types urltest and fallback);
//   • the WayHop daemon control loop, for a group marked MANAGED — it acts through clash.Select, so it
//     needs the core too;
//   • the ROUTER, for a group of native tunnels: Apply writes the members onto the `ip global` ladder
//     in order, and KeeneticOS's own connection failover walks it. Measured on a live box
//     with no core installed at all — Wireguard3 was taken down and the default moved to Wireguard5,
//     then moved back when it returned.
//
// The last one is why a native group is not simply "core absent ⇒ nothing switches" — but it is
// narrower than it looks, and the narrowing is the honest part. The ladder is written by
// defaultRouteLadder, which runs for the group carrying the DEFAULT route and for nothing else. A
// native group used as a routing list's target compiles to a plain static route at its elected
// member (keenetic/backend.go, "1c) Failover groups → the interface of their elected member"); if
// that member dies, the route stays where it is and traffic stops. So `isDefault` is not decoration
// here: it is the difference between a chain that describes the router's behaviour and one that
// describes a wish.
function foSwitchesItself(g, isDefault) {
  if (foGroupNeedsCore(g)) return !!g.managed || g.type === "urltest" || g.type === "fallback";
  // A native group has two ways to move without anyone touching it, and the page knew only one.
  // As the DEFAULT ROUTE, KeeneticOS fails the `ip global` ladder over itself. Backing ROUTING LISTS,
  // the daemon's own owner re-points the list's table at a healthy member (listfailover.go) — which
  // the card flatly denied, telling the operator to go and switch something the daemon had already
  // switched. The daemon names those groups, so this is read rather than guessed: it reports the
  // truth for THIS platform, and is empty where that owner does not run.
  if ((failoverState.self_switching || []).includes(g.id)) return true;
  return !!isDefault && (g.type === "urltest" || g.type === "fallback");
}

// foDaemonOrdered: the daemon itself moves this group (failover state's self_switching_groups): a
// kernel table it re-points, or an "in order" group the core carries as a selector that the daemon
// drives in order (server/coreorder.go). Either way an in-order group follows the saved order there,
// returning to an earlier member after its failback time.
function foDaemonOrdered(g) { return (failoverState.self_switching || []).includes(g.id); }

// foGroupNeedsCore mirrors the backend's groupIsNativelyRoutable: an adopted tunnel or an AmneziaWG one is
// the route itself. Any other member, or a nested group, pulls the core in. With proxy, only a proxy
// member counts: a WireGuard one is a native interface too (nativeIface), though its engine reads singbox.
function foGroupNeedsCore(g, proxy) {
  return (g.members || []).some(id => {
    const e = findEndpoint(id);
    return !e || !["external", "amneziawg"].includes(e.engine) && !(proxy && e.engine === "singbox" && e.protocol === "wireguard");
  });
}

// foRunNote answers, before the chain says anything else, whether ANY of it is happening: the chain
// was drawn the same whether or not anything ran, so a group that could not even be applied showed a
// confident "EXPECTED … FALLS TO … THEN". A group of native tunnels needs no core (groupIsNativelyRoutable).
function foRunNote(g) {
  const sb = (state.health && state.health.singbox) || {};
  // Only a group that actually depends on the core is affected by its absence. A group of adopted or
  // kernel-native tunnels is routed by the router itself — WayHop compiles it to the elected member's
  // interface and moves that route — so reporting a missing core there was reporting someone else's
  // problem as this group's.
  if (foGroupNeedsCore(g, 1)) {
    if (sb.available === false) {
      return { cls: "err", text: t("Not running: a member of this group is a proxy connection, and the proxy core (sing-box) is not installed.") };
    }
    if (sb.running === false) {
      return { cls: "warn", text: t("The proxy core is not running, so the proxy members of this group cannot carry traffic.") };
    }
  }
  if (_backendPending) {
    return { cls: "warn", text: t("There are unapplied changes. The chain below is the saved configuration, not necessarily what the router is running.") };
  }
  return null;
}

// foOrderNote states, in the group's own terms, what the member ORDER buys — the question the chain
// raises the moment its head is not the member the operator put on top.
function foOrderNote(g) {
  // fallback means two different things too, and the card claimed the flattering one for both.
  //
  // A group the KERNEL carries is elected in the operator's order — first healthy member wins — and a
  // MANAGED group gets that same policy from the daemon's control loop. But an unmanaged group the
  // core carries is compiled to a sing-box `urltest` outbound (generator/singbox.go: URLTest and
  // Fallback share that branch, because sing-box has no strict-order outbound), and urltest keeps the
  // FASTEST member. Telling that operator their order is followed top to bottom is telling them the
  // opposite of what their router does.
  if (g.type === "fallback") {
    if (!foGroupNeedsCore(g) || g.managed || foDaemonOrdered(g)) return t("fallback follows your order strictly, top to bottom.");
    // Both can be true of one group, and on a live test router they are: group-failover is a
    // fallback whose PREFIX lists the kernel routes - elected in his order, first healthy member wins
    // - while everything else it carries goes through the core, which has no strict-order outbound.
    // Answering only with the core's half is the same mistake this function was written to fix, taken
    // in the other direction: one of two truths, stated as the whole one.
    if (((failoverState.kernel_members || {})[g.id] || []).length) {
      return t("Split: the routing lists the kernel carries follow your order strictly, top to bottom; everything the core carries keeps the fastest working member and uses your order only as a tiebreak.");
    }
    return t("This group runs on the core, which has no strict-order mode: it keeps the fastest working member and uses your order only as a tiebreak.");
  }
  if (g.type === "selector" && !g.managed) return t("selector routes through the member you pick; it does not switch by itself.");
  // urltest on router tunnels: the daemon's kernel elector measures every member through its own
  // interface and moves the group's routing table to the fastest working one at runtime
  // (internal/failover/kernel.go); the saved order only breaks ties.
  if (g.type === "urltest" && !foGroupNeedsCore(g)) {
    return t("These are router tunnels: WayHop measures each one through the tunnel itself and routes the group through the fastest working member. Your order (#) is only the tiebreak.");
  }
  return t("urltest picks the fastest working member. Your order (#) is only the tiebreak.");
}

function foChainCard(g, defRule) {
  const isDefault = defRule && defRule.outbound === g.id;
  const election = foElection(g);
  const electedId = election.id;
  const members = foOrderedMembers(g, electedId);
  const fastest = g.type !== "fallback" && g.type !== "selector";
  const switchesItself = foSwitchesItself(g, isDefault);
  // Where each member sits in the SAVED order, which the chain no longer shows by position: it is
  // sorted by latency, so the operator's #1 can appear fourth with nothing to explain it.
  const savedPos = new Map((g.members || []).map((id, i) => [id, i + 1]));

  // How the group chooses, in plain words; the long explanation sits behind "?" (foHelp), once.
  const help = foHelp(g, switchesItself);
  const head = el("div", { class: "fo-g-head" },
    el("div", { class: "fo-g-name" }, g.name,
      el("span", { class: "badge fo-mode" }, foModeWord(g)),
      isDefault ? el("span", { class: "pill ok" }, el("span", { class: "dot" }), t("Default route")) : null),
    help.toggle);

  // Every action names its group. With one group on the page the bare labels were unambiguous; with
  // two, "Test all", "Set as default route" and "Edit" each appeared twice with nothing to tell them
  // apart for anyone reading the accessible name rather than the surrounding card.
  const gname = g.name || g.id;
  // One primary action; the rest wait in "More" (Delete keeps its confirmation in delGroup).
  const more = foMoreMenu(gname,
      el("button", { class: "btn btn-sm", "aria-label": t("Test all members of {0}", gname), title: t("Actively re-test every member's latency, then sort best-first"), onclick: e => testFailoverGroup(g, e.currentTarget) }, t("Test all")),
      !isDefault ? el("button", { class: "btn btn-sm", "aria-label": t("Set as default route for {0}", gname), onclick: () => setDefault(g) }, t("Set as default route")) : null,
      // The way back from the action above: to the previous target when this tab remembers it.
      isDefault && prevDefaultRoute && prevDefaultRoute.outbound && prevDefaultRoute.outbound !== g.id && nameOf(prevDefaultRoute.outbound)
        ? el("button", { class: "btn btn-sm", onclick: () => unsetDefault(g, prevDefaultRoute) }, t("Return the default route to «{0}»", nameOf(prevDefaultRoute.outbound))) : null,
      isDefault ? el("button", { class: "btn btn-sm", "aria-label": t("Remove the default route from {0}", gname), onclick: () => unsetDefault(g, null) }, t("Remove the default route")) : null,
      tpButton("group", g.id, "btn btn-sm", gname),
      el("button", { class: "btn btn-danger btn-sm", "aria-label": t("Delete") + " " + gname, onclick: () => delGroup(g) }, t("Delete")));
  // Edit is the card's primary only while the card shows no fix; a fix (Install…) outranks it (G4-01).
  const editBtn = el("button", { class: "btn btn-primary btn-sm", "aria-label": t("Edit") + " " + gname, title: t("Edit group settings"), onclick: () => openEditGroup(g) }, t("Edit"));
  let hasFix = false;
  const acts = el("div", { class: "fo-g-acts" }, editBtn, more);

  // The chain's first hop already names the exit and says whether that is confirmed or guessed, so
  // this is only the caveat — the sentence that stops a latency guess from reading as the router's
  // own report. When the election IS authoritative there is nothing to qualify and no note renders.
  let exit = null;
  const run = foRunNote(g);
  const runErr = !!run && run.cls === "err";
  if (run) {
    // Nothing is carrying traffic through this group, and that outranks any question about WHICH
    // member would. Said first, and said as the reason, not as "could not read" — with the one
    // action that clears it next to it.
    const runFix = runErr ? exitFixLink(exitState(g.id), "btn btn-primary btn-sm") : null;
    if (runFix) hasFix = true;
    exit = el("div", { class: "fo-g-exit fo-g-stopped " + run.cls, "data-failover-unknown": "1" },
      el("div", { class: "fo-g-exit-note" }, run.text), runFix);
  } else if (electedId && !election.authoritative) {
    exit = el("div", { class: "fo-g-exit", "data-failover-unknown": "1" },
      el("div", { class: "fo-g-exit-note" }, failoverState.known
        ? t("Ordered by latency. The router has not reported which member it is actually using.")
        : t("Ordered by latency. WayHop could not read which member the router is actually using.")));
  } else if (!electedId && !failoverState.known) {
    // Not "no live exit" — WayHop does not know which member is routed. Saying the group has no
    // healthy member here would be asserting a fact nothing established.
    exit = el("div", { class: "fo-g-exit", "data-failover-unknown": "1" },
      el("div", { class: "fo-g-exit-note" },
        t("WayHop could not read which member is carrying traffic right now.")));
  } else if (!electedId) {
    exit = el("div", { class: "fo-g-exit" },
      el("div", { class: "fo-g-exit-note" }, t("No live exit — no healthy member.")));
  }

  // The chain: what carries traffic now, then each exit it would fall to in turn, then what is left
  // when there is nothing to fall to. Reading it left to right answers the question the page exists
  // for without the reader having to reconstruct it from a roster and a separate "live exit" panel.
  const track = el("ol", { class: "fo-chain rows" });
  // This block grows TWICE over: one card per group, and one hop per member inside each card. At
  // stress scale (9 groups, 4+ members each) the strip reached 1700px of a 2925px page. The hops
  // that answer "what is carrying my traffic and what does it fall to" are the first few; the rest
  // is depth, and the terminus below already states that depth as a number. So keep the head of the
  // chain and fold its tail, which bounds the card and therefore the page.
  // As rows the chain no longer wraps, so the fold is only about card height on a long roster —
  // eight rows is already more than the question needs, and folding at four hid the middle of a
  // five-member group behind a summary that then floated over the strip.
  const HOPS_VISIBLE = 8;
  // A fastest group (healthOrder) folds after its current and working members, else at eight.
  let shown = members.length > HOPS_VISIBLE + 1 ? HOPS_VISIBLE : members.length;
  const working = fastest && shown < members.length ? healthyHead(members, electedId ? [electedId] : [], id => exitState(id).kind) : 0;
  if (working) shown = Math.min(working, HOPS_VISIBLE);
  const hopMore = shown < members.length
    ? el("details", { class: "fo-hop-more" },
        el("summary", { class: "hint" }, t("Show all {0}", members.length)))
    : null;
  let seenUsable = 0;
  members.forEach((id, mi) => {
    const h = healthMap[id] || {};
    // The member's health in the shared words (exitState): switched off by the user is not a fault,
    // and a member that cannot run is never the current one, whoever named it.
    const mst = exitState(id);
    const down = mst.kind === "down" || mst.kind === "off";
    const current = id === electedId && !down && !runErr;
    let role, cls;
    if (current) {
      // One word for the head of the chain: CURRENT. Whether that is the daemon's own answer or this
      // page's reading of the group's rule is a separate fact, and it is already stated above the
      // chain (foRunNote) and carried by the row's colour — it does not need a second vocabulary.
      role = t("current");
      cls = election.authoritative ? "now" : "now guess";
    } else if (down) {
      role = mst.kind === "off" ? t("off") : t("not working"); cls = "dead";
    } else {
      seenUsable++;
      // "falls to" and "then" describe a switch that happens BY ITSELF, and one group shape does no
      // such thing: an unmanaged `selector`. Nothing moves it — sing-box emits a plain selector with
      // no prober, and the daemon's control loop only drives groups marked managed — so if the
      // selected member dies, traffic stops rather than moving to the next name in this list. The
      // demo carries three of them, so the chain has been drawing that promise all along.
      // In a fastest group the next member is whichever is fastest then, not the next row, so the rows
      // are only "standby"; "falls to" / "then" describe an order the router really walks.
      // A manual group's other members are not a standby (C5-22): nothing falls to them.
      role = !switchesItself ? t("not picked") : fastest ? t("standby") : (seenUsable === 1 ? t("falls to") : t("then"));
      cls = "standby";
    }
    // Alive or dead, per member, on the row itself — the same dot the rest of the panel uses for the
    // same fact. Until now a dead member was only distinguishable by a struck-through name and the
    // word "unusable", which is a lot of reading for the question "is this one up?".
    const dotCls = mst.kind === "off" ? "muted" : down ? "err" : mst.kind === "ok" ? mst.cls : "muted";
    // The first fix on the card is its primary button; later ones stay links (G4-01).
    const fix = down && !runErr && mst.fix ? exitFixLink(mst, hasFix ? "btn-link" : "btn btn-primary btn-sm") : null;
    if (fix) hasFix = true;
    // A manual group: "Use" makes a working member the pick at once (moved to the top, staged for
    // Apply, with Undo in the toast) instead of ▲/▼ inside the edit dialog (G4-04).
    const use = g.type === "selector" && !current && !down && id !== (g.members || [])[0]
      ? el("button", { class: "btn btn-sm fo-hop-use", type: "button", style: "margin-left:6px",
        "aria-label": t("Use {0} in {1}", nameOf(id), gname), title: t("Make {0} the connection this group uses", nameOf(id)),
        onclick: e => foUseMember(g, id, e.currentTarget) }, t("Use")) : null;
    const hop = el("li", { class: "fo-hop " + cls, title: down ? mst.text : null },
      // The position number only where position decides (in order / manual), and then it matches the row.
      el("span", { class: "fo-hop-p", title: fastest ? null : t("Your position in the member list") }, fastest ? "" : "#" + (savedPos.get(id) || "?")),
      // "Current" is the healthy state, not a warning: ok when the daemon said so, neutral when it is
      // this page's reading of the group's rule.
      statusPill(cls === "dead" ? (mst.kind === "off" ? "idle" : "err") : current ? (election.authoritative ? "ok" : "idle") : dotCls === "warn" ? "warn" : "idle",
        current ? "✓ " + role : role, { class: "fo-hop-r" }),
      el("span", { class: "fo-hop-n", title: nameOf(id) }, ufShort(nameOf(id))),
      // The last measured speed rides after the delay, as on the Connections page. A member that
      // cannot run says why, with the fix (Install) where there is one.
      el("span", { class: "fo-hop-l" }, down ? (mst.kind === "off" ? mst.text : mst.reason || mst.short) : mst.short,
        tpNote(id) ? " · " : null, tpSpan(id), fix, use));
    if (hopMore && mi >= shown) hopMore.appendChild(hop); else track.appendChild(hop);
  });
  if (hopMore) track.appendChild(hopMore);
  if (hasFix) editBtn.className = "btn btn-sm";
  if (!members.length) {
    track.appendChild(el("li", { class: "fo-hop dead" },
      el("span", { class: "fo-hop-n muted" }, t("No members"))));
  } else {
    // The terminus. A group with one healthy member and four dead ones is not redundant, and the
    // only place that is visible is at the end of the chain.
    //
    // "N exits deep" is a DEPTH GUARANTEE, and a group nothing switches by itself does not have one:
    // the alternatives are there to be chosen, not to be fallen to. Saying "if all fail" of a group
    // that will not move off the FIRST failure is the same promise the hop roles were making.
    const usable = members.filter(id => { const k = exitState(id).kind; return k !== "down" && k !== "off"; }).length;
    if (!switchesItself) {
      track.appendChild(el("li", { class: "fo-hop end thin" },
        el("span", { class: "fo-hop-p" }, ""),
        el("span", { class: "fo-hop-dot-gap" }),
        el("span", { class: "fo-hop-r" }, t("if it fails")),
        el("span", { class: "fo-hop-n" }, usable > 1
          ? t("traffic stops until a member is chosen — this group does not switch by itself")
          : t("traffic through this group stops"))));
    } else {
      // What happens next, not a depth figure: the hops above already show how many are left. It is
      // the group's one saved choice (kill_switch), worded exactly as the dialog offers it, whatever
      // the number of members still up: "nothing left to fall to" here contradicted the dialog's
      // fixed "WAN — last resort" row for the very same group.
      // A group that cannot run at all (its members need the missing proxy core) does not reach its
      // fallback: what is routed to it stops now, the same answer the default-route confirm gives
      // (G3-01). The saved fallback is said after it, for when the group runs again.
      track.appendChild(runErr
        ? el("li", { class: "fo-hop end thin", "data-fo-alldown": "stopped" },
          el("span", { class: "fo-hop-p" }, ""),
          el("span", { class: "fo-hop-dot-gap" }),
          el("span", { class: "fo-hop-r" }, t("now")),
          el("span", { class: "fo-hop-n" }, t("what is routed through this group stops until it can run"),
            el("span", { class: "hint" }, " · " + t("once it runs, if all fail: {0}", foAllDownWord(g)))))
        : el("li", { class: "fo-hop end" + (usable > 1 ? "" : " thin"), "data-fo-alldown": g.kill_switch ? "block" : "direct" },
          el("span", { class: "fo-hop-p" }, ""),
          el("span", { class: "fo-hop-dot-gap" }),
          el("span", { class: "fo-hop-r" }, t("if all fail")),
          el("span", { class: "fo-hop-n" }, foAllDownWord(g))));
    }
  }
  // The depth above counts every member. For a group whose ROUTING LISTS the kernel carries, that is
  // not the depth those lists have: the kernel can only fall to a member with a real link, so a group
  // mixing a native tunnel with an engine-carried one has fewer exits than names. Measured on the
  // operator's test router: group-failover reads "2 exits deep" while exactly one of its two members
  // (tunnel-a → awg1) is something the kernel plane can elect; the other is a sing-box socks outbound.
  //
  // Silent when there is nothing to correct — every member routable, or the kernel routes none of
  // this group's lists — so the ordinary card is unchanged.
  const kernelIDs = (failoverState.kernel_members || {})[g.id];
  if (kernelIDs && kernelIDs.length < foReachedExits(g).length) {
    const kernelUp = kernelIDs.filter(id => (healthMap[id] || {}).state !== "down").length;
    // What happens once those are gone is the part worth knowing: without a kill switch the table
    // keeps a route through a dead link, the fwmark lookup finds nothing usable and falls through to
    // the main table — the provider. With one, the same traffic is dropped instead.
    const exhausted = g.kill_switch
      ? t("once none is up, their traffic is dropped")
      : t("once none is up, their traffic leaves through the provider");
    track.appendChild(el("li", { class: "fo-hop end thin" },
      el("span", { class: "fo-hop-p" }, ""),
      el("span", { class: "fo-hop-dot-gap" }),
      el("span", { class: "fo-hop-r" }, t("in the kernel")),
      el("span", { class: "fo-hop-n" },
        // Out of the members the KERNEL can elect, not out of every name in the group. The
        // denominator was members.length — the number this whole block exists to correct. Measured
        // on the demo: "Mixed depth" holds a native tunnel (down) and a Hysteria2 exit, and the card
        // read "0 of 2 usable for routing lists", which says both members are merely down right now.
        // One of them can never carry a kernel-routed list at all, whatever its health, so the honest
        // reading is 0 of 1 — and on a live test router the same line reads "1 of 2" while
        // group-failover has exactly one kernel-electable member and is at full strength.
        t("{0} of {1} usable for routing lists — {2}", kernelUp, kernelIDs.length, exhausted))));
  }

  // The last "Check all" on this card: busy while it runs, then when it ran and what it found. It
  // survives the re-render that follows the check, which is what used to swallow it.
  const chk = foChecks[g.id];
  const checkLine = chk ? el("div", { class: "hint fo-g-check" + (chk.cls ? " " + chk.cls : ""), role: "status", "data-fo-check": g.id }, chk.text) : null;
  return el("div", { class: "card fo-g", "data-fo-group": g.id }, head, help.panel, runErr ? null : foNowLine(g, electedId, members),
    runErr ? null : foFailbackLine(g), runErr ? null : foSwitchBackLine(g, election), exit, track, checkLine, acts);
}

// foFailbackLine is the one quiet line of an "in order" group whose order the router walks: it goes
// back to the first member only after that one has worked failback_min minutes (A4-03, default 5).
function foFailbackLine(g) {
  if (g.type !== "fallback" || !(g.members || []).length) return null;
  if (foGroupNeedsCore(g) && !foDaemonOrdered(g) && !((failoverState.kernel_members || {})[g.id] || []).length) return null; // the core keeps the fastest, no order
  const min = g.test && g.test.failback_min > 0 ? g.test.failback_min : 5;
  return el("div", { class: "hint fo-g-failback" }, t("Returns to «{0}» after {1} min of stable work", ufShort(nameOf(g.members[0])), min));
}

// foReturnErr holds the last refused "Switch back" per group id, so a repaint keeps it on the card.
const foReturnErr = {};

// foSwitchBackLine: a manual group the router keeps on another member while the one at the top works
// again. Never switched automatically (A4-03): the operator is told and offered the way back.
function foSwitchBackLine(g, election) {
  const first = (g.members || [])[0];
  const err = foReturnErr[g.id];
  if (g.type !== "selector" || !first || !election.authoritative || !election.id || election.id === first) { delete foReturnErr[g.id]; return null; }
  if (_backendPending || exitState(first).kind !== "ok") return null; // the saved top is not what the router runs yet
  const name = ufShort(nameOf(first));
  return el("div", { class: "fo-g-back", "data-fo-back": g.id },
    el("span", { class: "hint" }, t("«{0}» works again", name), " · "),
    el("button", { class: "btn btn-sm", type: "button", "aria-label": t("Switch {0} back to {1}", g.name || g.id, name),
      title: t("Send this group's traffic through «{0}» again", name), onclick: e => foReturnFirst(g, e.currentTarget) }, t("Switch back")),
    el("div", { class: "hint field-warn fo-g-back-err", role: "alert", hidden: err ? null : "" }, err || ""));
}

// foReturnFirst asks the router to put a manual group back on its first member now (POST
// /api/groups/{id}/return). A refusal (400 not manual, 503 no core) is said on the card, not in a toast.
async function foReturnFirst(g, btn) {
  if (btn) { if (btn.disabled) return; btn.disabled = true; }
  const box = btn && btn.closest(".fo-g-back");
  const errBox = box && box.querySelector(".fo-g-back-err");
  delete foReturnErr[g.id];
  if (errBox) { errBox.hidden = true; errBox.textContent = ""; }
  try {
    await api.post("/api/groups/" + encodeURIComponent(g.id) + "/return");
  } catch (e) {
    foReturnErr[g.id] = t("Could not switch back: {0}", e.message);
    if (errBox) { errBox.replaceChildren(foReturnErr[g.id]); errBox.hidden = false; }
    if (btn) btn.disabled = false;
    return;
  }
  await loadFailoverState();
  route();
  toast(t("{0} is back on «{1}»", g.name || g.id, nameOf((g.members || [])[0])), "ok");
}

// foUseMember makes one member of a manual group its pick: the group is saved with that member on
// top (staged for Apply like every group edit), and the toast's Undo puts the old order back.
async function foUseMember(g, id, btn) {
  if (btn) { if (btn.disabled) return; btn.disabled = true; }
  const before = (g.members || []).slice();
  const out = Object.assign({}, g, { members: [id].concat(before.filter(m => m !== id)) });
  try { keepRev(g, await api.post("/api/groups", out, ifMatch(g))); } catch (e) {
    if (btn) btn.disabled = false;
    return toast(e.message, "err");
  }
  await loadProfile(); route();
  toast(t("{0} now uses «{1}». Takes effect after «Review and apply».", g.name || g.id, nameOf(id)), "ok",
    { label: t("Undo"), onclick: () => foUndoUse(g.id, before) });
}

// foUndoUse restores a manual group's member order from before a "Use".
async function foUndoUse(gid, before) {
  const cur = findGroup(gid);
  if (!cur) return;
  try { await api.post("/api/groups", Object.assign({}, cur, { members: before }), ifMatch(cur)); } catch (e) { return toast(e.message, "err"); }
  await loadProfile(); route();
  toast(t("{0} is back as it was", cur.name || gid), "ok");
}

// foAllDownWord is what a group does when every member is down: its one saved choice, in the words
// the group dialog offers it (page-failover.js allDownField).
function foAllDownWord(g) {
  return g.kill_switch ? t("block the traffic (kill switch)") : t("straight through the provider");
}

// foChecks holds the last "Check all" per group id: { text, cls } (busy, then the verdict).
const foChecks = {};

// foCardKey is what a group card SAYS, minus the live delays and dots that foPatchCard updates in place.
function foCardKey(card) {
  const c = card.cloneNode(true);
  c.querySelectorAll(".fo-hop-l").forEach(n => { n.textContent = ""; });
  c.querySelectorAll(".insp-dot").forEach(n => { n.className = "insp-dot"; });
  return c.textContent + "|" + [...c.querySelectorAll("li")].map(n => n.className).join(",");
}

// foPatchCard copies the live delays and status dots of a freshly built card onto the one on screen.
function foPatchCard(card, fresh) {
  const a = card.querySelectorAll(".fo-hop-l, .insp-dot"), b = fresh.querySelectorAll(".fo-hop-l, .insp-dot");
  if (a.length !== b.length) return;
  a.forEach((n, i) => {
    if (n.classList.contains("insp-dot")) { if (n.className !== b[i].className) n.className = b[i].className; }
    else if (n.textContent !== b[i].textContent) n.replaceChildren(...b[i].childNodes);
  });
}

// foModeWord is the group type in plain words (model Group.Type): urltest = the fastest working one,
// fallback = the first working one in your order, selector = the one you pick.
function foModeWord(g) {
  if (g.type === "fallback") return t("in order");
  if (g.type === "selector") return t("manual");
  return t("fastest");
}

// foNowLine is the one line "Now: <member>, <why>", and what happens when there is no backup.
function foNowLine(g, electedId, members) {
  if (!electedId) return null;
  const name = ufShort(nameOf(electedId));
  const why = g.type === "selector" ? t("chosen by you")
    : g.type === "fallback" ? t("the first working one in your order")
      : t("the fastest of the working ones");
  const now = el("div", { class: "fo-g-now" }, t("Now: {0}, {1}.", name, why));
  if (members.length >= 2) return now;
  // No backup is the most important fact on the card: said as a warning, with the way out next to it.
  return el("div", {}, now, warnBlock(g.kill_switch
      ? t("No backup: if {0} goes down, this traffic is stopped (kill switch).", name)
      : t("No backup: if {0} goes down, the traffic goes through the provider.", name),
    { label: t("Add a backup exit"), title: t("Edit group settings"), onclick: () => openEditGroup(g) },
    { "data-fo-nobackup": g.id }));
}

// foHelp holds the two explanations every card used to print in full (how the order is used, and
// what the delays are measured against) behind one "?" toggle.
function foHelp(g, switchesItself) {
  const panel = el("div", { class: "fo-g-help", hidden: "" },
    el("div", { class: "hint fo-g-order" }, foOrderNote(g)), foProbeNote(g, switchesItself));
  const toggle = el("button", { class: "btn-icon fo-g-q", type: "button", "aria-expanded": "false",
    "aria-label": t("How {0} chooses", g.name || g.id), title: t("How this group chooses") }, "?");
  toggle.addEventListener("click", () => {
    const open = panel.hidden;
    panel.hidden = !open;
    toggle.setAttribute("aria-expanded", open ? "true" : "false");
  });
  return { toggle, panel };
}

// foMoreMenu is the "More" menu: a disclosure button and a list of the secondary actions. It closes
// after an action, on Escape and when focus leaves it.
function foMoreMenu(gname, ...items) {
  return menuButton(el("button", { class: "btn btn-sm btn-ghost", type: "button",
    "aria-label": t("More actions for {0}", gname) }, t("More") + " ▾"), items.filter(Boolean));
}

// menuButton: a button that opens a short list of actions (the group "More", a routing row's "…",
// "+ Add list"). It closes after an action, on Escape, when focus leaves it and on an outside click.
// cls "down" opens the list below the button instead of above it.
//
// The ONE menu of the panel. Only one menu is open at a time (opening one closes the other); Escape
// and a click anywhere outside close it wherever focus happens to be (the review drove the page with
// synthetic clicks, which move no focus, and the old per-box Escape listener never heard the key);
// opening moves focus to the first item and closing returns it to the button; Arrow Up/Down, Home and
// End move between items; a dialog opening closes it (modal() and modalConfirm() call closeMenus()).
let openMenuState = null; // { box, btn, list, set } of the menu that is open now
function menuItems(list) { return [...list.querySelectorAll("button, [role=menuitem]")].filter(n => !n.hidden && !n.disabled && n.getAttribute("aria-disabled") !== "true"); }
// closeMenus closes the open menu, if any. refocus: put focus back on its button (Escape, an item
// chosen) — skipped when focus has already moved somewhere outside the menu (an outside click).
function closeMenus(refocus) {
  const m = openMenuState;
  if (!m) return;
  openMenuState = null;
  const hadFocus = m.box.contains(document.activeElement);
  m.set(false);
  if ((refocus || hadFocus) && document.contains(m.btn)) m.btn.focus({ preventScroll: true });
}
document.addEventListener("keydown", ev => {
  if (ev.key === "Escape" && openMenuState) { ev.preventDefault(); ev.stopPropagation(); closeMenus(true); }
}, true);
document.addEventListener("click", ev => {
  const m = openMenuState;
  if (m && (!document.contains(m.box) || !m.box.contains(ev.target))) closeMenus(false);
}, true);
function menuButton(btn, items, cls) {
  const list = el("div", { class: "fo-more-list", role: "menu", hidden: "" }, ...items);
  btn.setAttribute("aria-expanded", "false");
  btn.setAttribute("aria-haspopup", "menu");
  // A disabled button is an item too (the keyboard walk skips it).
  list.querySelectorAll("button").forEach(n => n.setAttribute("role", "menuitem"));
  const box = el("div", { class: "fo-more" + (cls ? " " + cls : "") }, btn, list);
  const set = open => { list.hidden = !open; btn.setAttribute("aria-expanded", open ? "true" : "false"); };
  const me = { box, btn, list, set };
  const open = () => {
    if (openMenuState && openMenuState !== me) closeMenus(false);
    set(true);
    openMenuState = me;
    const first = menuItems(list)[0];
    if (first) first.focus({ preventScroll: true });
  };
  btn.addEventListener("click", () => { if (list.hidden) open(); else closeMenus(true); });
  btn.addEventListener("keydown", ev => {
    if ((ev.key === "ArrowDown" || ev.key === "ArrowUp") && list.hidden) { ev.preventDefault(); open(); }
  });
  // An item chosen: close and hand focus back to the button BEFORE the item's own dialog records
  // where focus was, so that dialog returns focus to the button and not to a hidden item.
  list.addEventListener("click", ev => { if (ev.target.closest("button, [role=menuitem]") && openMenuState === me) closeMenus(true); }, true);
  list.addEventListener("keydown", ev => {
    const its = menuItems(list);
    if (!its.length) return;
    const i = its.indexOf(document.activeElement);
    let next = null;
    if (ev.key === "ArrowDown") next = its[(i + 1) % its.length];
    else if (ev.key === "ArrowUp") next = its[(i - 1 + its.length) % its.length];
    else if (ev.key === "Home") next = its[0];
    else if (ev.key === "End") next = its[its.length - 1];
    else if (ev.key === "Tab") { closeMenus(false); return; }
    if (next) { ev.preventDefault(); next.focus(); }
  });
  box.addEventListener("focusout", ev => {
    if (openMenuState === me && ev.relatedTarget && !box.contains(ev.relatedTarget)) closeMenus(false);
  });
  return box;
}

// foProbeNote says WHAT the milliseconds on this card were measured against.
//
// The card prints a latency per member and marks one CURRENT, and a reader takes that as "this is the
// best exit". It is the best exit TO THE PROBE TARGET, which is not what the group carries. Measured
// on a live router while diagnosing a slow Telegram: the elected member answered the probe in
// 83 ms and reached Telegram in 437 ms, while two other members reached Telegram in 216 and 219 ms.
// Nothing on the page connected those numbers to a target, so the honest question — "best at what?" —
// had no answer on screen.
//
// A selector is worded differently on purpose: nothing elects it, so its URL only colours the health
// badge, which is what the edit dialog already tells whoever opens it.
function foProbeNote(g, switchesItself) {
  const url = ((g.test && g.test.url) || "").trim();
  if (!url) return null; // the daemon's default is not ours to name; say nothing rather than guess
  const every = (g.test && g.test.interval) || 60;
  return el("div", { class: "hint fo-g-probe" }, switchesItself
    ? t("Elected by {0} every {1}s — the times below are to that target, not to the sites this group carries.", url, every)
    : t("Health measured by {0} every {1}s — the times below are to that target, not to the sites this group carries.", url, every));
}

// foIdenticalNote: several groups holding the same members AND electing the same exit is redundancy
// that only looks like redundancy, because one endpoint failing moves all of them at once. It was
// invisible while every group printed its own identical copy of the member list.
function foIdenticalNote(groups) {
  if (groups.length < 2) return null;
  // Cluster by (member set + elected exit) and report the LARGEST cluster. Requiring every group to
  // match meant one differently-shaped group - a nested group with its own smaller roster - silenced
  // the warning even while four others were identical, which is exactly the case it exists to catch.
  const clusters = new Map();
  groups.forEach(g => {
    const members = (g.members || []).slice().sort().join(" ");
    if (!members) return;
    const elected = foElected(g);
    if (!elected) return;
    const k = members + "\u0000" + elected;
    if (!clusters.has(k)) clusters.set(k, { elected: elected, names: [] });
    clusters.get(k).names.push(g.name);
  });
  let biggest = null;
  clusters.forEach(c => { if (!biggest || c.names.length > biggest.names.length) biggest = c; });
  if (!biggest || biggest.names.length < 2) return null;
  return el("div", { class: "card fo-warn", role: "note" },
    el("div", { class: "fo-warn-t" }, "⚠ " + t("{0} groups are currently identical", biggest.names.length)),
    el("div", { class: "hint" },
      t("They hold the same members and all elect {0}. Failing that one exit moves every group at once, so the redundancy is nominal.",
        nameOf(biggest.elected))),
    el("div", { class: "hint fo-warn-names" }, biggest.names.join(" · ")));
}

// foBands draws every exit ONCE, in three readiness bands, with group membership as chips.
//
// Ranking the pool by traffic carried answered "what is busy", which is a dashboard question. On a
// failover page the question is "what could take over right now", and that is a different ordering:
// an idle exit that is up and in two groups is worth more here than a busy one that is down. The
// bands are the answer, and the chips say which groups each band membership actually helps.
//
// A member may itself be a nested GROUP, so this covers both kinds.
function foBandOf(r) {
  if (r.isGroup) {
    // A nested group is ready only if something inside it is. Returning "ready" unconditionally put
    // a group whose every member was down into the band that means "can take traffic right now" —
    // the single claim the bands exist to make, made without looking at the members.
    const members = r.g.members || [];
    if (!members.length) return "out";
    const states = members.map(id => (healthMap[id] || {}).state);
    if (states.some(s => s === "alive")) return "ready";
    if (states.every(s => s === "down")) return "out";
    return "standby"; // nothing alive, but not everything confirmed dead either
  }
  // The same reading as every other place (exitState): an exit that cannot run is out even while a
  // stale probe still says alive.
  const k = exitState(r.id).kind;
  if (k === "off" || k === "down") return "out";
  if (k === "ok") return "ready";
  return "standby";                                     // not probed yet — cannot claim either way
}

function foBands(groups) {
  const memberships = new Map(); // id -> [{g, pos, live}]
  groups.forEach(g => {
    const electedId = foElected(g);
    const ordered = foOrderedMembers(g, electedId);
    ordered.forEach((id, i) => {
      if (!memberships.has(id)) memberships.set(id, []);
      memberships.get(id).push({ g: g, pos: i + 1, live: id === electedId });
    });
  });

  const rows = [];
  (state.profile.endpoints || []).forEach(e => rows.push({ id: e.id, ep: e, isGroup: false }));
  memberships.forEach((_, id) => {
    if (rows.some(r => r.id === id)) return;
    const g = (state.profile.groups || []).find(x => x.id === id);
    if (g) rows.push({ id: id, ep: null, isGroup: true, g: g });
  });
  rows.forEach(r => { r.traffic = foTraffic(r.id); r.band = foBandOf(r); });
  const total = rows.reduce((s, r) => s + r.traffic, 0);

  const BANDS = [
    ["ready", t("Ready now"), t("up and able to take traffic")],
    ["standby", t("Not yet confirmed"), t("no probe result yet — readiness unknown")],
    ["out", t("Unavailable"), t("down or switched off")],
  ];
  const wrap = el("div", { class: "fo-bands" });
  BANDS.forEach(([key, title, hint]) => {
    const inBand = rows.filter(r => r.band === key);
    if (!inBand.length) return;
    // Busiest first within a band, so the band is ordered by what it would cost to lose.
    inBand.sort((a, b) => b.traffic - a.traffic);
    const band = el("div", { class: "fo-band " + key });
    band.appendChild(el("div", { class: "fo-band-h" },
      el("span", { class: "fo-band-t" }, title),
      el("span", { class: "fo-band-n" }, String(inBand.length)),
      el("span", { class: "fo-band-d" }, hint)));
    // The band header already IS the verdict — "Ready now, 6, up and able to take traffic" — so the
    // rows under it are enumeration, and enumeration grows with the profile. On the seeded demo the
    // two bands came to 836px of a 1738px page, about 100px per exit, and pushed Failover past two
    // screens. Show the busiest few (they are sorted by traffic, so these are the ones whose loss
    // costs most) and disclose the rest, stating the count rather than implying completeness.
    const BAND_VISIBLE = 4;
    const overflow = inBand.length > BAND_VISIBLE
      ? el("details", { class: "fo-band-more" },
          el("summary", { class: "hint" }, t("Show all {0}", inBand.length)))
      : null;
    inBand.forEach((r, bi) => {
      const mem = memberships.get(r.id) || [];
      const row = el("div", { class: "fo-band-row" });
      // Short name ("(native)" dropped), the interface or server small beside it when it was shortened.
      const full = r.isGroup ? r.g.name : (r.ep.name || r.ep.id);
      const nameCell = el("div", { class: "fo-band-name", title: full }, ufShort(full),
        !r.isGroup && ufShort(full) !== full && ufTechName(r.ep) ? el("small", { class: "uf-ndm" }, ufTechName(r.ep)) : null,
        r.isGroup ? el("span", { class: "badge" }, t("nested group")) : pillFor(r.ep));
      row.appendChild(nameCell);
      const meta = el("div", { class: "fo-band-meta" });
      // An exit that cannot take traffic is one line here: its state in the shared words and the way to
      // it on Connections, where its cause and its fix live (G3-03: this section repeated the whole
      // Connections detail, with an Install button per row).
      const outRow = !r.isGroup && r.band === "out";
      if (outRow) {
        const st = exitState(r.ep.id);
        meta.appendChild(el("div", { class: "hint", style: st.kind === "down" ? "color:var(--err)" : null }, st.text, " · ",
          el("a", { href: "#connections?q=" + encodeURIComponent(r.ep.name || r.ep.id), "aria-label": t("Open {0} in Connections", r.ep.name || r.ep.id),
            onclick: () => { selectedExitId = r.ep.id; } }, t("Open in Connections"))));
      } else if (!r.isGroup) {
        meta.appendChild(subMeta(r.ep));
        meta.appendChild(statsLine(r.ep));   // [data-stats] keeps the ~5s live repaint working
        meta.appendChild(causeLine(r.ep));
      } else {
        meta.appendChild(el("div", { class: "hint" }, t("A group used as a member; it elects its own exit internally.")));
      }
      row.appendChild(meta);
      const right = el("div", { class: "fo-band-right" });
      // A share of traffic only for an exit that can carry traffic now (C3-01): a down one showed "61%".
      if (total > 0 && r.traffic > 0 && !outRow) {
        right.appendChild(el("span", { class: "fo-e-share" }, Math.round(r.traffic / total * 100) + "% " + t("of traffic")));
      }
      const used = el("div", { class: "fo-e-used" });
      if (!mem.length) {
        used.appendChild(el("span", { class: "chip none", title: t("reached by routing rules only, so no group can fail over to it") }, t("No group")));
      } else {
        // The group, then its role for this exit as the shared status pill; the position only where
        // position decides (in order / manual), as on the group cards.
        // A down exit is "not working" in its groups, not "standby" (G3-03); one switched off says off.
        const outKind = outRow ? exitState(r.ep.id).kind : "";
        mem.forEach(m => used.appendChild(el("span", { class: "chip" + (m.live ? " live" : "") },
          m.g.name, outRow ? statusPill(outKind === "off" ? "idle" : "err", outKind === "off" ? t("off") : t("not working"), { class: "fo-chip-pill" })
            : statusPill(m.live ? "ok" : "idle", m.live ? t("current") : t("standby"), { class: "fo-chip-pill" }),
          m.g.type === "fallback" || m.g.type === "selector" ? el("span", { class: "sub", title: t("Your position in the member list") }, "#" + m.pos) : null)));
      }
      right.appendChild(used);
      row.appendChild(right);
      if (overflow && bi >= BAND_VISIBLE) overflow.appendChild(row); else band.appendChild(row);
    });
    if (overflow) band.appendChild(overflow);
    wrap.appendChild(band);
  });
  // Each band already folds its own rows, so this section is BOUNDED — but bounded is not the same
  // as small: three band headers plus four rows each still came to 870px with 32 exits, and the page
  // has two other sections to fit. This section answers "how much capacity do I have", and that
  // answer is the three counts, not the roster. Past a dozen exits the counts move into the summary
  // and the roster folds behind it. A real profile (the Keenetic has eight) never reaches this.
  // 6, not 12. Both real routers and the demo carry ~8 exits, so a threshold of 12 never fired where
  // it was needed — the fourth time a fold has been calibrated above the scale things actually run at.
  // It matters more here than height alone suggests: this block grows with how exits DISTRIBUTE across
  // bands, not just how many there are, because each populated band adds a header. Measured swing on
  // the same demo profile minutes apart: 1314px when the exits were uniformly healthy, 1685px when
  // they spread across three bands — passing and failing the same budget on transient health state.
  // Folding past 4 makes the section a fixed summary line, so the page is bounded regardless. Six
  // was tried first and did nothing: the demo has exactly six exits in bands, so 6 <= 6 left it open —
  // the same off-by-one as AUD-97, made again in the very change that cited it. A threshold equal to
  // the observed value is not below it.
  const BAND_FOLD_AT = 4;
  if (rows.length <= BAND_FOLD_AT) return wrap;
  const counts = BANDS
    .map(([key, title]) => [title, rows.filter(r => r.band === key).length])
    .filter(([, n]) => n > 0)
    .map(([title, n]) => n + " " + title.toLowerCase());
  const det = el("details", { class: "fo-bands-more" },
    el("summary", { class: "hint" },
      t("{0} exits — {1}", rows.length, counts.join(" · "))));
  det.appendChild(wrap);
  return det;
}

// hcText localizes one health-check text from the daemon (shared by Diagnostics and the DNS leak test) (internal/server: row titles, summaries).
// A fixed sentence is a dictionary key; a sentence built with fmt.Sprintf is matched against the
// templates below (the Go format with each verb as {n}) and its pieces are localized in turn, so
// "carried by the direct path; 16% loss, 97 ms" reads in the panel's language too. Anything else
// is shown as sent.
let hcTemplates = null;
function hcText(s) {
  if (s == null || s === "") return s;
  const str = String(s);
  const d = t(str);
  if (d !== str) return d;
  if (!hcTemplates) {
    hcTemplates = HC_SERVER_FORMATS.map(k => {
      const parts = k.split(/\{(\d+)\}/);
      let re = "^", order = [];
      parts.forEach((p, i) => { if (i % 2) { re += "(.+?)"; order.push(Number(p)); } else re += p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); });
      return { k, re: new RegExp(re + "$"), order };
    });
  }
  // Wave 7: any dictionary key with placeholders is a template too. The daemon's Sprintf sentences
  // (review findings, health rows, kill-switch notes) need only a "{0}" entry in the language's file,
  // not a second copy of the English in this file. Short templates ("{0} s") are skipped: they would
  // match nearly anything. The longest literal wins, so a specific sentence beats a generic one; the
  // HC_SERVER_FORMATS list below is the fallback for a language without that entry.
  for (const tp of hcDictTemplates()) {
    if (str.length < tp.lit || (tp.head && !str.startsWith(tp.head)) || !str.includes(tp.longest)) continue;
    const m = tp.re.exec(str);
    if (!m) continue;
    const args = [];
    tp.order.forEach((n, i) => { args[n] = hcText(m[i + 1]); });
    return t(tp.k, ...args);
  }
  for (const tp of hcTemplates) {
    const m = tp.re.exec(str);
    if (!m) continue;
    const args = [];
    tp.order.forEach((n, i) => { args[n] = hcText(m[i + 1]); });
    return t(tp.k, ...args);
  }
  return str;
}
let hcDictSrc = null, hcDictList = [];
function hcDictTemplates() {
  const d = DICTS[lang()];
  if (!d) return [];
  if (d === hcDictSrc) return hcDictList;
  hcDictSrc = d;
  hcDictList = [];
  for (const k of Object.keys(d)) {
    if (k.indexOf("{0}") < 0) continue;
    const parts = k.split(/\{(\d+)\}/);
    const lits = parts.filter((_, i) => i % 2 === 0);
    const lit = lits.join("").length;
    if (lits.join("").replace(/[^A-Za-z]/g, "").length < 12) continue;
    let re = "^", order = [];
    parts.forEach((p, i) => { if (i % 2) { re += "([\\s\\S]+?)"; order.push(Number(p)); } else re += p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); });
    const longest = lits.reduce((a, b) => (b.length > a.length ? b : a), "");
    hcDictList.push({ k, re: new RegExp(re + "$"), order, lit, head: parts[0], longest });
  }
  hcDictList.sort((a, b) => b.lit - a.lit);
  return hcDictList;
}
// Health-check texts the daemon sends in English (internal/server/*.go health rows), listed so the
// i18n gate sees them; the formats are the fmt.Sprintf patterns with each verb written as {n}.
const HC_SERVER_FORMATS = [
  // The count and its noun travel as one piece of a daemon sentence ("7 routing lists match by
  // domain, ..."), so the whole sentence is the template: a "{0} by domain" entry alone left
  // "7 routing lists match" in English inside a translated line.
  L("{0} routing lists match by domain, but this router does not answer clients' DNS"),
  L("1 routing list matches by domain, but this router does not answer clients' DNS"),
  L("{0} lists in force"),
  L("{0} lists in force · {1} not checked here"),
  L("1 list in force"),
  L("1 list in force · {0} not checked here"),
  L("{0}; the host route names {1}, not the carrier"),
  L("unexpected HTTP status {0}"),
  L("download failed: {0}"),
  L("encrypted DNS (DoH) reachable · {0}/{1} providers"),
  L("conntrack table {0}% full ({1}/{2})"),
  L("conntrack table {0}% used ({1}/{2})"),
  L("{0} MiB free — not enough to replace WayHop itself ({1} MiB)"),
  L("{0} MiB free — enough to update WayHop, too little to install a component (needs {1} MiB)"),
  L("{0} may be bypassing the router's DNS (DoH/DoT)"),
  L("{0} by domain, but this router does not answer clients' DNS"),
  L("{0} sets, {1} addresses resolved · dnsmasq snippet {2} lines · core pin {3} · DNS enforcement {4}"),
  L("{0}, but the router resolves through {1}"),
  L("active — {0} zone(s) applied"),
  L("active — {0} zone(s) installed"),
  L("{0} endpoint(s) have not been probed yet"),
  L("all {0} endpoint(s) reachable"),
  L("{0} of {1} endpoint(s) unreachable"),
  L("1 group is as deep in the kernel as it names"),
  L("{0} groups are as deep in the kernel as they name"),
  L("1 group has fewer exits in the kernel than it names"),
  L("{0} groups have fewer exits in the kernel than they name"),
  L("{0} in force"),
  L("{0} in force · {1} not checked here"),
  L("{0} of {1} configured lists match nothing on this router"),
  L("{0} answers in {1} ms — one connection can still reach {2} without window scaling"),
  L("{0} answers in {1} ms — a single connection is capped at {2} whenever the far end skips window scaling"),
  L("{0} source rule(s) reference a missing interface"),
  L("{0} wd_ sets, {1} addresses resolved · DNS enforcement {2} · last fresh-address reset {3}"),
  L("the uplink is now {0}, the applied plane NATs on {1}"),
  L("the uplink is {0}"),
  L("the LAN has {0} more networks than the {1} the kill switch is told about"),
  L("{0} routes of devices outside the LAN's side are more than the {1} the kill switch is told about"),
  L("{0} of the LAN's own networks and {1} other routes told to the kill switch"),
  L("{0} endpoint(s) use a feature this sing-box build lacks"),
  L("last refresh {0} ago (every {1}h)"),
  L("last refresh {0} ago"),
  L("carried by {0}; tunnel test not run: {1}"),
  L("carried by {0}, but {1} does not answer through the tunnel"),
  L("carried by {0}; large packets are lost (MTU)"),
  L("carried by {0}; {1}% loss, {2} ms"),
  L("carried by {0}; {1} ms, no loss"),
  L("carried by {0}; {1} ms, {2}% loss"),
  L("clock is off by {0}"),
  L("clock is wrong by {0}"),
  L("IPv6 defaults through {0}"),
  L("last subscription refresh failed: {0}"),
  L("could not read the tunnel on the router: {0}"),
  L("the boot fill was incomplete: {0}"),
  L("Demo mode, nothing was changed. On a router: {0}"),
  L("Cascade: {0}"),
];
const HC_SERVER_TEXTS = [
  L("Connection-tracking table has room"),
  L("Router storage has room"),
  L("LAN clients use the router's DNS"),
  L("Fast mode: names through the resolver"),
  L("Router clock is correct"),
  L("IPv6 bypass check"),
  L("Flow offload (fast path)"),
  L("Encrypted DNS (DoH)"),
  L("VPN servers reachable"),
  L("Kernel routing (PBR)"),
  L("Datapath core (sing-box)"),
  L("No IPv6 leak"),
  L("Routing datapath"),
  L("Failover groups are as deep as they look"),
  L("IPv6 works where it is routed"),
  L("Routing lists in force"),
  L("Latency limits one connection"),
  L("Source-routing interfaces exist"),
  L("WayHop's KeeneticOS tunnels are as it created them"),
  L("WAN uplink matches the applied plane"),
  L("Kill switch after boot"),
  L("Kill switch and the router's own networks"),
  L("sing-box build supports your endpoints"),
  L("Subscription auto-refresh is healthy"),
  L("connection tracking is not in use here"),
  L("free space could not be read on this host"),
  L("router storage critically low"),
  L("enough free space"),
  L("this host has no connection table to read"),
  L("pass"),
  L("no list or rule matches names in fast mode"),
  L("the routing plane was planned by an earlier build of WayHop"),
  L("no time source answered — clock not checked"),
  L("the time source was unreadable — clock not checked"),
  L("this host has no IPv6 state to read"),
  L("no global IPv6 on the router"),
  L("global IPv6 present; the leak test could not complete"),
  L("IPv6 reaches the internet directly"),
  L("cancelled before it ran"),
  L("hardware flow offload is in use"),
  L("software flow offload is in use"),
  L("flow offload is off"),
  L("the offload state could not be read"),
  L("no DoH resolver reachable"),
  L("Local proxy only, no gateway (mixed)"),
  L("native/TUN mode — no kernel policy plane needed"),
  L("the ipset/iptables policy plane is missing — WayHop reinstalls it on its next reconcile"),
  L("TUN mode — no kernel PBR needed"),
  L("kernel PBR (nftables) not available on this router"),
  L("nft table missing — plan was applied but table is gone"),
  L("sing-box not needed (native-only mode)"),
  L("sing-box core is part of the datapath"),
  L("sing-box is needed but not installed"),
  L("Part of this profile runs in the sing-box core, and the core is not installed on this router, so that part carries nothing."),
  L("sing-box is required by: {0}. It is not installed on this router, so those carry nothing."),
  L("Install sing-box in Components, or move what needs it to connections the router carries natively."),
  L("{0} MB/s"),
  L("clock is correct"),
  L("no endpoints to reach"),
  L("not checked here"),
  L("the kernel plane routes no failover group here"),
  L("no IPv6 is routed into a tunnel here, so there is nothing to carry"),
  L("IPv6 is routed into a tunnel, but this check could not test whether it carries traffic"),
  L("IPv6 routed into the tunnel reaches the internet"),
  L("IPv6 is routed into a tunnel that does not carry it"),
  L("no routing lists are configured"),
  L("no exit round trip has been measured yet"),
  L("no source-interface rules — nothing to check"),
  L("the interface list could not be read"),
  L("every source-rule interface exists"),
  L("the configuration that runs has no KeeneticOS tunnel of WayHop's own"),
  L("the router's configuration could not be read"),
  L("none of WayHop's KeeneticOS tunnels is on the router right now"),
  L("every KeeneticOS tunnel WayHop created carries what it created it with"),
  L("not measured"),
  L("a kill switch hook is installed that no applied state owns"),
  L("no kill-switched list covers the whole LAN"),
  L("the broad boot hold was lifted by the router before the kill-switched destinations were all known"),
  L("the backstop has not been filled since boot: unlisted forwarded traffic is held"),
  L("kill-switched destinations held since boot"),
  L("no kill switch on the nft plane"),
  L("no kill-switched list covers private addresses"),
  L("the firewall's zones could not be read: no network is known to be the LAN's own"),
  L("no sing-box configured — no build to inspect"),
  L("the sing-box build could not be read"),
  L("this sing-box reports no build tags to compare against"),
  L("every endpoint's protocol is supported by this sing-box build"),
  L("no auto-refreshing subscription — nothing to keep fresh"),
  L("auto-refresh enabled; not run yet"),
  L("the direct path"),
  L("no DoH resolver reachable"),
];
