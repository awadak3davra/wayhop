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
  return el("div", { class: "card", "data-server": sv.id },
    el("div", { class: "conn" },
      el("div", { class: "body" },
        el("div", { class: "name" }, sv.name || sv.host,
          sv.hardened ? el("span", { class: "pill ok pill--dot", title: t("Key-only login"), role: "img", "aria-label": t("Key-only login") }, el("span", { class: "dot" })) : null),
        el("div", { class: "sub" }, ...meta, el("span", { class: "addr" }, (sv.user || "root") + "@" + hostPort(sv.host, sv.port || 22))), // [v6]:port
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
    serverJustAdded === sv.id && !sv.hardened ? serverNextNote(sv) : null); // secured: the note has nothing left to say
}

// serverCardRedraw redraws one server's card behind an open dialog. route() closes every dialog: after
// Check access it took the "Secure it" the dialog had just offered, and after a set-up the result
// shown only there (the MTProto link and its QR code).
async function serverCardRedraw(sv) {
  try {
    const fresh = ((await api.get("/api/servers")) || []).find(x => x.id === sv.id);
    const old = document.querySelector('.card[data-server="' + CSS.escape(sv.id) + '"]');
    if (fresh && old) old.replaceWith(serverCard(fresh));
  } catch (_) { /* the next visit draws it */ }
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
    // Said from the card's own next step: once Check access went through, "check access" is done.
    el("div", { class: "hint" }, serverStep(sv) !== "access"
      ? t("Access works. Next: secure it so only a key can sign in.")
      : known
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
  if (r) return !!(r.ok && r.mode === "password");
  // A job that signed in by password (set up, secure, versions) settles it as a check does: the card
  // read "Password login: not checked" beside "signed in for this session" after a set-up by password.
  const s = sshSession.get(sshSessionKey(sv));
  return !!(s && s.verified && s.mode === "password");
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

// A server job's steps come from initserver.go in English: every name, result and hint was shown
// untranslated ("Read installed versions on 203.0.113.10 — read sing-box + AmneziaWG"). The fixed
// texts are keys (listed here so the page dictionary carries them); the ones with a host, a name or
// a number inside are matched below and translated with those parts as arguments. Only this page
// polls a job, so the keys wait in its dictionary (the page-only fence, i18n-harvest.mjs).
/* i18n:page-only */
const SJ_FIXED = [L("Read client configs"), L("Verify key-based login"), L("Disable password authentication"),
  L("ready — open it on the phone; it is in the result below, not in Connections"), L("installer finished"),
  L("key installed into authorized_keys"), L("key-auth works"), L("password auth disabled, pubkey enforced"),
  L("read sing-box + AmneziaWG"), L("key-based login confirmed"), L("no managed binaries found on the server"),
  L("host reachable (UDP port can't be probed directly)"), L("internal error"), L("the installer returned no client config"),
  L("the installer reported an error"),
  L("could not save this server to your servers list"), L("nothing to sign in with"),
  L("key generation failed"), L("could not log in with the new key"), L("could not disable password auth"),
  L("couldn't read versions over SSH"),
  L("the update did not confirm success"), L("endpoint not reachable yet"),
  L("Check the install step output above — a protocol may have failed to install."),
  L("Confirm the server is up, the port is right, and no firewall blocks it. Use Check reachability first."),
  L("Enter the SSH password or key, or use Preview script and run it on the server yourself."), L("Enter the SSH password or key."),
  L("the server's host key has changed"), L("Nothing was sent to it. Start again and compare the key: go on only if the server was reinstalled."),
  L("the server's host key is not confirmed"), L("Nothing was sent to it. Start again and confirm the key."),
  L("the server refused the sign-in"), L("Check the user name and the password or key. Many servers do not let root in with a password."),
  L("no SSH server answered"), L("no SSH server answered: check the address and the port"),
  L("the private key is protected with a passphrase"), L("WayHop cannot enter it. Use a key without a passphrase, or the password."),
  L("this user may not act as root on the server"),
  L("Sign in as root, or as a user who may use sudo. With a key, also enter the password sudo asks for."),
  L("the server did not finish in time"),
  L("the connection to the server broke off"),
  L("What is already done stays on the server, so run it again."),
  L("the private key could not be read"), L("Paste the whole private key, from its -----BEGIN line to its -----END line."),
  L("Review the output above. Common causes: a blocked apt mirror/PPA, no outbound internet, or insufficient privileges (need root)."),
  L("The connections were imported and work; only the servers-list entry failed to write. Check free space on the router, then add the server again from Servers."),
  L("Ensure ssh-keygen exists on the server and the user's home is writable."),
  L("Aborting — password login is left ENABLED so you are not locked out. Re-run key install and download the key."),
  L("sshd may have rejected the change; password login is unchanged. Review the output and harden manually if needed."),
  L("Verify the credentials and that the server is reachable."),
  L("The service may not have restarted; a .wayhop.bak of the old binary is on the server. Review the output.")];
const SJ_PATTERNS = [
  [/^Create client: (.+)$/, L("Create client: {0}")], [/^Test (.+)$/, L("Test {0}")], [/^Link: (.+)$/, L("Link: {0}")],
  // A step names what is under way ("Installing …"), like its neighbours; "Install {0}" is the
  // buttons' imperative and read as an order between "Connecting…" and "Creating…".
  [/^Connect to (.+)$/, L("Connect to {0}")], [/^Install (.+)$/, L("Installing {0}")],
  [/^Generate \+ install SSH key for (.+)$/, L("Generate and install an SSH key for {0}")],
  [/^Read installed versions on (.+)$/, L("Read installed versions on {0}")], [/^Update (.+) on (.+)$/, L("Update {0} on {1}")],
  [/^added “(.+)” to Connections \((.+)\)$/, L("added «{0}» to Connections ({1})")],
  [/^reachable — (\d+) ms$/, L("reachable — {0} ms")], [/^reachable — port (\d+) open$/, L("reachable, port {0} open")],
  [/^SSH port (\d+) open$/, L("SSH port {0} open")], [/^SSH port (\d+) is not reachable$/, L("SSH port {0} is not reachable")],
  [/^could not parse the (.+) client config$/, L("could not parse the {0} client config")],
  [/^could not add (.+) to Connections$/, L("could not add {0} to Connections")],
  [/^(\d+) binary\(ies\) checked — all up to date$/, L("{0} binaries checked, all up to date")],
  [/^(\d+) binary\(ies\) checked — (\d+) update\(s\) available$/, L("{0} binaries checked, updates available: {1}")],
  [/^(.+) updated → (.+)$/, L("{0} updated to {1}")], [/^(.+) updated$/, L("{0} updated")]];
const SJ_HINT_KEY = L("The client was saved, but {0} did not respond. Give the server a moment, then Test it from Connections.");
// What the installer said last before it stopped (initserver/service.go, mtproto.go).
const SJ_STOPS = [
  [/^port (\d+)\/(tcp|udp) on this server is taken by (.+), so nothing was set up on it;/, L("Port {0}/{1} on this server is taken: {2}. Free it and press Set up again.")],
  [/^a sing-box not set up by WayHop .+ left alone \((.+)\); if nobody uses it, move/, L("This server already has a sing-box that WayHop did not set up, and it was left alone. If nobody uses it, move {0} away and press Set up again.")],
  [/^a sing-box not set up by WayHop .+ if nobody uses it, switch/, L("This server already runs a sing-box that WayHop did not set up, and it was left alone. If nobody uses it, switch that service off and press Set up again.")],
  [/^sing-box does not start with (.+) on this server, so that was taken back; the connections set up before work on\. Its reason: (.+)$/, L("sing-box does not start with {0} on this server, so that was taken back. What was set up before keeps working. The reason: {1}")],
  [/^sing-box does not start with (.+) on this server, so that was taken back; it does not start without it either\. Its reason: (.+)$/, L("sing-box does not start with {0} on this server, so that was taken back, but it does not start without it either. The reason: {1}")],
  [/^sing-box does not start with (.+) on this server, so that was taken back; nothing else .+?\. Its reason: (.+)$/, L("sing-box does not start with {0} on this server, so that was taken back. The reason: {1}")],
  [/^another program is still installing packages /, L("Another program is still installing packages on this server. Wait until it is done and press Set up again.")],
  [/^(amneziawg|wireguard) install failed$/, L("The server could not install the {0} packages. It has to run Ubuntu or Debian, and its package sources have to answer. The verbose log has the details.")],
  [/^a telemt not installed by WayHop /, L("This server already has a telemt that WayHop did not install, and it was left alone. Remove it to set up WayHop's.")]];
const SJ_ELSE = [L("another program"), L("none in its journal")];
/* /i18n:page-only */
// sjText: a step's name or result. " (simulated)" (the demo's) and " · ping N ms" are carried apart.
function sjText(s) {
  s = String(s || "");
  let tail = "", ping = "";
  if (/ \(simulated\)$/.test(s)) { s = s.slice(0, -" (simulated)".length); tail = " (" + t("simulated") + ")"; }
  s = s.replace(/ · ping (\d+) ms/, (_, n) => { ping = " · " + t("ping {0} ms", n); return ""; });
  // The names a step carries are the option names the picker shows translated ("Installing AmneziaWG +
  // MTProto (Telegram proxy)" kept the English one beside "MTProto (прокси для Telegram)" above it).
  const arg = x => x.split(" + ").map(p => t(p)).join(" + ");
  for (const [re, key] of SJ_PATTERNS) { const m = re.exec(s); if (m) return t(key, ...m.slice(1).map(arg)) + ping + tail; }
  return t(s) + ping + tail;
}
// sjHint: a failed step's advice, a whole sentence (never matched by the step patterns: "Install ssh…").
function sjHint(s) {
  for (const [re, key] of SJ_STOPS) { const m = re.exec(s || ""); if (m) return t(key, ...m.slice(1).map(x => t(x))); }
  const m = /^The client was saved, but (.+) did not respond\. Give the server a moment, then Test it from Connections\.$/.exec(s);
  return m ? t(SJ_HINT_KEY, m[1]) : t(s);
}

// sshTyped reads what a provider's letter or a terminal gives ("ssh root@203.0.113.10 -p 2222",
// "203.0.113.10:2222", "http://203.0.113.10/") as a host, a port and a user; the last two may be empty.
// "203.0.113.10:2222" went to ssh as a host name, and the answer was that no such server exists.
function sshTyped(v) {
  const web = /^https?:\/\//i.test(v.trim()), out = { host: v.trim(), port: "", user: "" };
  let s = out.host.replace(/^ssh\s+/i, "").replace(/^[a-z]+:\/\//i, "").replace(/[/?#].*$/, "");
  s = s.replace(/(^|\s)-p\s*(\d+)(?=\s|$)/, (m, gap, p) => { out.port = p; return " "; }).trim();
  const m = /^(?:([^@\s]+)@)?(\[[^\]\s]+\]|[^:\s]+|[0-9a-f:.]+)(?::(\d+))?$/i.exec(s);
  if (!m) return { host: out.host, port: "", user: "" };
  return { host: m[2].replace(/^\[|\]$/g, ""), port: web ? "" : out.port || m[3] || "", user: m[1] || "" };
}

// Reusable SSH-credentials block (host/port/user + password|key tabs). Never stored on the router.
let credsForms = 0; // two of these can be on the page at once, and a tab names its panel by id
function credsBlock(sv) {
  const no = ++credsForms;
  const host = el("input", { type: "text", value: (sv && sv.host) || "", placeholder: t("{0} or {1}", "203.0.113.10", "vps.example.com") });
  const port = el("input", { type: "number", value: String((sv && sv.port) || 22) });
  const user = el("input", { type: "text", value: (sv && sv.user) || "root" });
  const pw = el("input", { type: "password", placeholder: t("SSH password") });
  const key = el("textarea", { placeholder: "-----BEGIN OPENSSH PRIVATE KEY-----", style: "min-height:80px" });
  // A user other than root acts through sudo, which may ask for that user's password: with a key it is typed here.
  const sudoPw = el("input", { type: "password" });
  const sudoWrap = el("div", { class: "field", style: "margin-top:12px" }, el("label", {}, t("Password for sudo")), sudoPw, el("div", { class: "hint" }, t("Only if sudo on the server asks for one.")));
  const sudoShow = () => { sudoWrap.style.display = /^(root)?$/.test(user.value.trim()) ? "none" : ""; };
  user.addEventListener("input", sudoShow); sudoShow();
  // Each part goes to its own field, where it can be seen, as soon as the address is left.
  const spread = () => {
    const p = sshTyped(host.value);
    if (p.host !== host.value) host.value = p.host;
    if (p.port) port.value = p.port;
    if (p.user) { user.value = p.user; sudoShow(); }
  };
  host.addEventListener("change", spread);
  const pwWrap = el("div", { class: "field", id: "creds-panel-pw-" + no, role: "tabpanel", "aria-labelledby": "creds-tab-pw-" + no }, el("label", {}, t("Password")), pw);
  const keyWrap = el("div", { class: "field", id: "creds-panel-key-" + no, role: "tabpanel", "aria-labelledby": "creds-tab-key-" + no, style: "display:none" }, el("label", {}, t("SSH private key (paste)")), key, sudoWrap);
  let mode = "password";
  // Proper ARIA tab pattern (role=tab/tablist + aria-selected + aria-controls + roving tabindex + arrow-key nav),
  // mirroring the Add-connection tabs — so a screen-reader user hears which credential method is selected and that
  // the panel changed, instead of two generic role=button controls.
  const pwTab = el("div", { class: "tab active", id: "creds-tab-pw-" + no, role: "tab", "aria-selected": "true", "aria-controls": "creds-panel-pw-" + no, tabindex: "0" }, t("Password"));
  const keyTab = el("div", { class: "tab", id: "creds-tab-key-" + no, role: "tab", "aria-selected": "false", "aria-controls": "creds-panel-key-" + no, tabindex: "-1" }, t("SSH key"));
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
    const sudo = mode === "key" ? sudoPw.value : "";
    if (prev && prev.mode === mode && (mode === "password" ? prev.password : prev.key) === secret) { sshSession.set(k, { ...prev, sudo }); return; }
    sshSession.set(k, { mode, password: mode === "password" ? secret : "", key: mode === "key" ? secret : "", sudo, verified: false });
  };
  pw.addEventListener("input", keepTyped);
  key.addEventListener("input", keepTyped);
  sudoPw.addEventListener("input", keepTyped);
  if (known) {
    showMode(known.mode);
    if (known.mode === "key") { key.value = known.key; sudoPw.value = known.sudo || ""; } else pw.value = known.password;
    sessionNote.append(known.verified === false
      ? (known.mode === "key" ? t("Using the SSH key entered earlier in this tab (not checked yet).") : t("Using the password entered earlier in this tab (not checked yet)."))
      : (known.mode === "key" ? t("Using the SSH key from earlier in this session.") : t("Using the password from earlier in this session.")));
  } else sessionNote.hidden = true;
  // One statement about the sign-in everywhere (S3-03), with the way to drop it at once.
  const forget = el("button", { class: "btn-link", type: "button", onclick: () => {
    if (sv) sshSession.delete(sshSessionKey(sv)); pw.value = ""; key.value = ""; sudoPw.value = ""; sessionNote.hidden = true; pw.focus();
  } }, t("Forget it"));
  if (sv) host.readOnly = true; // the saved server is this host; port and user are kept once they work
  const node = el("div", { "data-on-discard": "" },
    el("div", { style: "display:flex;gap:12px;flex-wrap:wrap" },
      el("div", { class: "field", style: "flex:2;min-width:0" }, el("label", {}, t("Host / IP")), host,
        sv ? el("div", { class: "hint" }, t("Another address is another server: add it in the list.")) : null),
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
    spread();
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
    // A key that is not a private key (a public "ssh-ed25519 AAAA..." line, a fragment) used to go to
    // the server and come back as "could not sign in", which read as a wrong password.
    const kv = key.value.trim();
    const keyMsg = !kv ? t("Paste the SSH private key.")
      : /^(ssh-|ecdsa-|sk-)/.test(kv) ? t("That is a public key. Paste the private key, from its -----BEGIN line to its -----END line.")
      : /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+-----END [A-Z0-9 ]*PRIVATE KEY-----/.test(kv) ? ""
      : t("Paste the whole private key, from its -----BEGIN line to its -----END line.");
    if (withSecret) out.push(mode === "password" ? [pw, pw.value ? "" : t("Enter the SSH password.")] : [key, keyMsg]);
    return out;
  };
  const get = () => ({ host: host.value.trim(), port: parseInt(port.value, 10) || 22, user: user.value.trim(), password: mode === "password" ? pw.value : "", key: mode === "key" ? key.value : "", sudo_password: mode === "key" && sudoWrap.style.display !== "none" ? sudoPw.value : "" });
  // remember: the server accepted this sign-in (a job finished). override replaces it, e.g. with the
  // key a lockdown just made the only way in.
  const remember = (override) => {
    if (!sv) return;
    const cr = get();
    sshSession.set(sshSessionKey(sv), Object.assign({ verified: true }, override || { mode, password: cr.password, key: cr.key, sudo: cr.sudo_password }));
  };
  // signIn: what a job that signs in sends, with the host key the operator confirmed. null: they did not,
  // and nothing typed here has left for the server.
  const signIn = async () => {
    const cr = get(), hostKey = await confirmHostKey(sv, cr);
    return hostKey ? Object.assign(cr, { host_key: hostKey }) : null;
  };
  // hasSecret: a password or key is filled in for the chosen sign-in.
  const hasSecret = () => !!(mode === "password" ? pw.value : key.value.trim());
  // focusFirstEmpty: the dialog opens on the first field still to fill (S3-02: it focused the filled
  // Host, so typing the password went into the address). Called once the dialog is on screen.
  const focusFirstEmpty = () => setTimeout(() => { const f = checks(true).find(([, m]) => m); if (f && f[0].isConnected) f[0].focus(); }, 0);
  return { node, checks, get, signIn, remember, hasSecret, focusFirstEmpty };
}

// confirmHostKey asks the server for its host key before anything secret goes there and returns the
// fingerprint to sign in with. A key confirmed before passes unasked; a new one, or another one than
// before, is shown for the operator to compare. null: not confirmed.
async function confirmHostKey(sv, cr) {
  const r = await api.post("/api/server/hostkey", { server_id: sv && sv.id, host: cr.host, port: cr.port, user: cr.user });
  if (r.state === "known") return r.key.fingerprint;
  const changed = r.state === "changed", host = hostPort(r.host) + (r.port === 22 ? "" : ":" + r.port);
  const line = k => k.type.replace(/^ssh-|-sha2-nistp\d+$/g, "").toUpperCase() + "  " + k.fingerprint;
  const row = (label, keys) => el("div", { class: "field" }, label ? el("label", {}, label) : null, mono(keys.map(line).join("\n")));
  const file = /^ecdsa/.test(r.key.type) ? "ecdsa" : r.key.type.replace(/^ssh-/, "");
  const ok = await modalConfirm(changed
    ? t("{0} now shows another key than at the last sign-in. That is expected after a reinstall. If nobody reinstalled it, something else may be answering at this address, and it would get your password or key.", host)
    : t("WayHop signs in to {0} for the first time and has not sent it anything yet. The server shows this key:", host), {
    title: changed ? t("The server's key has changed") : t("Is this your server?"),
    okLabel: changed ? t("It was reinstalled, go on") : t("This is my server"), danger: changed, focusCancel: true,
    extra: el("div", {}, changed ? row(t("Before"), r.known) : null, row(changed ? t("Now") : "", [r.key]),
      el("div", { class: "hint full", style: "margin-bottom:8px" }, t("To check it, open the server's console in your hosting provider's panel and run this command. It must print the same key:")),
      mono("ssh-keygen -lf /etc/ssh/ssh_host_" + file + "_key.pub")),
  });
  return ok ? r.key.fingerprint : null;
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

  // need(): with nothing ticked, says so under the first box (was a toast away from the list) and
  // returns false; ticking any box takes the note away.
  const first = () => inputs[Object.keys(inputs)[0]];
  wrap.addEventListener("change", () => { const f = first(); if (f && f._fieldErr) fieldError(f, ""); });
  const get = () => Object.keys(inputs).filter(id => inputs[id].checked);
  const need = () => get().length ? true : first() ? checkFields([[first(), t("Pick at least one option")]]) : (toast(t("Pick at least one option"), "err"), false);
  return { node: wrap, get, need };
}

// Smart console: polls a job and renders steps (✓/✗/…/∅) + a verbose log.
function smartConsole() {
  const steps = el("div", { class: "wr-steps" });
  const log = el("pre", { class: "wr-console" });
  const logBox = el("details", { class: "wr-logbox" }, el("summary", { class: "hint" }, t("verbose log")), log);
  const note = el("div", { class: "hint", role: "status" });
  const node = el("div", { style: "margin-top:14px;display:none" }, steps, note, logBox);
  let timer = null, stopped = false;
  const ICON = { ok: "✓", error: "✗", skipped: "∅", running: "…" };
  const CLS = { ok: "ok", error: "err", skipped: "muted", running: "run" };
  function paint(v) {
    steps.innerHTML = "";
    (v.steps || []).forEach(st => {
      steps.appendChild(el("div", { class: "wr-step " + (CLS[st.state] || "run") },
        el("span", { class: "ic" }, ICON[st.state] || "…"),
        el("div", {},
          el("div", { class: "nm" }, sjText(st.name) + (st.detail ? " — " + sjText(st.detail) : "")),
          st.hint ? el("div", { class: "err-hint" }, sjHint(st.hint)) : null)));
    });
    log.textContent = (v.console || []).join("\n");
    log.scrollTop = log.scrollHeight;
  }
  // long: the work can take minutes, and the window may be closed meanwhile.
  async function run(jobId, onDone, long) {
    if (timer !== null) { clearInterval(timer); timer = null; } // clear any leftover timer from a prior job
    stopped = false; // reset so a SECOND job (re-run / next step) resumes polling — else it froze on the first snapshot and onDone never fired
    node.style.display = ""; note.textContent = "";
    // What was typed has been used: closing the window loses nothing of it.
    const box = node.closest(".modal-backdrop");
    if (box && box.markClean) box.markClean();
    const began = Date.now();
    let heard = began, asking = false;
    // The work goes on in the daemon, whether this window is open or not and whether the router answers
    // the page or not. It is over for the page when the daemon says so or no longer knows of it. It used to
    // be called failed after three seconds without an answer, and forgotten when the window was closed.
    const poll = async () => {
      if (asking) return;
      asking = true;
      try {
        const v = await api.get("/api/server/job/" + jobId);
        heard = Date.now();
        paint(v);
        note.textContent = long && !v.done && heard - began > 15000 ? t("This can take ten minutes on a small server. You can close this window: the work goes on, and a notice will say how it ended.") : "";
        if (v.done) { stop(); if (onDone) onDone(v); }
      } catch (e) {
        const gone = e.status === 404, late = Date.now() - heard > 180000;
        if (gone || late) {
          stop();
          note.textContent = gone ? t("WayHop was restarted while it worked on the server. What is done there stays, so run it again.")
            : t("The router has not answered for 3 minutes. Check the connection to it, then open this page again.");
          // Every caller frees its button in onDone and says that it failed.
          if (onDone) onDone({ ok: false, done: true, lost: note.textContent });
        } else if (Date.now() - heard > 3000) note.textContent = t("No answer from the router. The work on the server goes on, and this window keeps asking.");
      } finally { asking = false; }
    };
    await poll();
    // stopped may be true if the job finished (or errored) during the first poll;
    // only start the repeating timer when the job is still in progress.
    if (!stopped) timer = setInterval(poll, 600);
  }
  function stop() { if (timer !== null) { clearInterval(timer); timer = null; } stopped = true; }
  // failed: how a run ended, for the notice: "see the console" helps nobody who closed the window.
  const failed = (sv, v, msg) => {
    if (document.body.contains(node)) return toast(msg, "err");
    const st = (v.steps || []).find(x => x.state === "error");
    toast([(sv && (sv.name || sv.host)) || t("server"), v.lost || (st ? sjText(st.detail || st.name) + (st.hint ? ". " + sjHint(st.hint) : "") : msg)].join(": "), "err");
  };
  return { node, run, stop, failed };
}

// startJob asks for work that changes a server and returns its id. When the same work is already under way
// there (the window was closed, or the page was reloaded), that one is shown instead of a second one started.
async function startJob(kind, body) {
  try { return (await api.post({ provision: "/api/server/provision", "harden-keys": "/api/server/harden/keys", lockdown: "/api/server/harden/lockdown", "update-binary": "/api/server/update-binary" }[kind], body)).job_id; }
  catch (e) {
    if (e.status !== 409 || !e.data || e.data.kind !== kind || !e.data.job_id) throw e;
    toast(t("WayHop is already working on this server. This is how far it is."), "info");
    return e.data.job_id;
  }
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
    // Cancel beside Add, as in every other form that adds something (a connection, a list, a group):
    // this one could only be left by × or Escape.
    footer: [el("button", { class: "btn btn-ghost", type: "button", onclick: () => back.remove() }, t("Cancel")), save],
  });
  save.addEventListener("click", async () => {
    // In-flight guard: the button stayed live through the request, so a double-click sent a second
    // POST, which found the first one's server and asked "Replace it?" about a server just added.
    if (save.disabled) return;
    const cr = c.get();
    // Written under the field (and focus moved there), not a toast that sat beside "Server saved".
    if (!checkFields(c.checks(false))) return;
    save.disabled = true;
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
          { title: t("Replace server {0}?", ex.name || hp), okLabel: t("Replace"), focusCancel: true })) return; // QA-258: Enter must not overwrite it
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
    finally { save.disabled = false; } // a refusal or a declined "Replace?" leaves the dialog usable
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
      const cr = await c.signIn();
      if (!cr) { go.disabled = false; go.textContent = t("Check access"); verdict.textContent = t("Not signed in: the server's key was not confirmed."); return; }
      const r = await api.post("/api/server/check-versions", { server_id: sv.id, ...cr });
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
          serverCardRedraw(sv);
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
    if (step === 1 && !picker.need()) return;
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
    const tick = () => { checkOut.textContent = t("Checking {0}:{1}… {2} s", hostPort(cr.host), cr.port, Math.round((Date.now() - started) / 1000)); };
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
    if (!picker.need()) return;
    const opts = picker.get();
    try { const r = await api.post("/api/server/script", { protocols: opts, host: c.get().host }); modal({ title: t("Install script (review)"), body: mono(r.script) }); }
    catch (e) { toast(e.message, "err"); }
  });
  runBtn.addEventListener("click", async () => {
    const opts = picker.get();
    if (!checkFields(c.checks(true))) return; // this step signs in over SSH: the password or key is asked here
    if (!picker.need()) return;
    runBtn.disabled = true; runBtn.textContent = t("Working…");
    try {
      const cr = await c.signIn();
      if (!cr) { runBtn.disabled = false; runBtn.textContent = t("Set up"); return; }
      con.run(await startJob("provision", { server_id: sv && sv.id, name: sv && sv.name, ...cr, protocols: opts }), v => {
        runBtn.disabled = false; runBtn.textContent = t("Set up again");
        // Signed in: Secure and Versions will not ask again in this tab. The card behind the dialog is
        // redrawn: it kept the old protocols and the old next step until the page was opened again.
        if (v.ok) { c.remember(); serverCardRedraw(sv); }
        // A run that delivered SOME of what was asked for used to render as plain success: ok is
        // true as soon as one protocol comes up, so "ask for three, get one" read as Done.
        const res = v.result || {};
        const req = (res.requested_protocols || []).length;
        const got = (res.provisioned_protocols || []).length;
        const links = res.share_links || [];
        if (v.ok && res.partial) {
          con.failed(sv, v, t("Partly set up — {0} of {1} ready, the rest failed. See the console.", got, req));
        } else if (v.ok) toast(links.length && !back.isConnected ? t("{0}: the Telegram link is ready. Press Set up again to see it.", (sv && (sv.name || sv.host)) || t("server")) : links.length && !(res.added_endpoints || []).length ? t("Done — the link is below") : t("Done — client added to Connections"), "ok");
        else con.failed(sv, v, t("Finished with errors — see console"));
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
      }, true);
    } catch (e) { runBtn.disabled = false; runBtn.textContent = t("Set up"); toast(e.message, "err"); }
  });
}

async function openHarden(sv) {
  const c = credsBlock(sv);
  const con = smartConsole();
  let installedKey = null, keyFile = "wr-key", keyDue = false; // keyDue: a key is being made or was not downloaded yet
  const genBtn = el("button", { class: "btn btn-primary" }, t("Generate & install key"));
  const dlBtn = el("button", { class: "btn btn-sm", style: "display:none" }, "⤓ " + t("Download key"));
  const savedCb = el("input", { type: "checkbox" });
  // The box opens with the download of THIS key: ticked without it, the server was left with a key nobody has.
  const savedWhy = el("small", { class: "hint", style: "display:block" }, t("Download the key first. Without this file nobody can sign in to the server."));
  const savedWrap = el("label", { class: "check", style: "display:none" }, savedCb, el("span", {}, t("I've downloaded the key and can log in with it"), savedWhy));
  const keySaved = yes => { savedCb.disabled = !yes; savedWhy.hidden = yes; if (!yes) { savedCb.checked = false; lockBtn.style.display = "none"; } };
  const lockBtn = el("button", { class: "btn btn-danger", style: "display:none;margin-top:10px" }, t("Disable password login"));
  const back = modal({
    title: t("Secure {0}", (sv && (sv.name || sv.host)) || t("server")),
    body: el("div", {}, c.node,
      el("div", { class: "hint full", style: "margin-top:6px" }, t("Step 1 installs a fresh SSH key and lets you download it. Step 2 (optional) disables password login so only the key works — do this only after you've saved and tested the key; it's your only way back in.")),
      con.node,
      el("div", { style: "margin-top:12px;display:flex;gap:12px;align-items:center;flex-wrap:wrap" }, dlBtn, savedWrap),
      lockBtn),
    footer: genBtn,
  });
  back.whyStay = () => keyDue && { text: t("This window is the only place to download the new key. If you close it now, the key is lost and you will have to make another one."),
    title: t("Close without the key?"), okLabel: t("Close without the key"), cancelLabel: t("Keep open") };
  genBtn.addEventListener("click", async () => {
    if (!checkFields(c.checks(true))) return; // signs in over SSH: the password or key is asked here
    genBtn.disabled = true; genBtn.textContent = t("Working…");
    try {
      const cr = await c.signIn();
      if (!cr) { genBtn.disabled = false; genBtn.textContent = t("Generate & install key"); return; }
      const id = await startJob("harden-keys", { server_id: sv && sv.id, ...cr });
      keyDue = true;
      con.run(id, v => {
        if (!back.isConnected) return; // closed without the key: said when it was closed
        keyDue = !!(v.ok && v.result && v.result.private_key);
        genBtn.disabled = false; genBtn.textContent = t("Re-generate key");
        if (v.ok && v.result && v.result.private_key) {
          installedKey = v.result.private_key; keyFile = v.result.filename || "wr-key";
          c.remember(); serverCardRedraw(sv);
          dlBtn.style.display = ""; savedWrap.style.display = "inline-flex";
          keySaved(false);
          dlBtn.onclick = () => { downloadText(keyFile, installedKey); keySaved(true); keyDue = false; };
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
      const cr = c.get(), hostKey = await confirmHostKey(sv, cr);
      if (!hostKey) { lockBtn.disabled = false; lockBtn.textContent = t("Disable password login"); return; }
      const sudo = cr.sudo_password || cr.password;
      con.run(await startJob("lockdown", { server_id: sv && sv.id, host: cr.host, port: cr.port, user: cr.user, key: installedKey, sudo_password: sudo, host_key: hostKey }), v => {
        lockBtn.disabled = false; lockBtn.textContent = t("Disable password login");
        // From now on only the new key signs in, so that is what this tab remembers.
        if (v.ok) { c.remember({ mode: "key", password: "", key: installedKey, sudo }); toast(t("Server hardened — key-only login"), "ok"); if (back.isConnected) { back.remove(); route(); } else serverCardRedraw(sv); }
        else con.failed(sv, v, t("Lockdown failed — password login unchanged"));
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
  if (!checkFields(c.checks(true))) return; // signs in over SSH
  if (btn) btn.disabled = true;
  try {
    const cr = await c.signIn();
    if (!cr) { if (btn) btn.disabled = false; return; }
    con.run(await startJob("update-binary", { server_id: sv && sv.id, ...cr, binary: b.key, version: version || "", confirm: true }), v => {
      if (btn) btn.disabled = false;
      if (v.ok) c.remember();
      if (v.ok) toast(v.result && v.result.new_version ? t("{0} updated → {1}", b.name, v.result.new_version) : t("{0} updated", b.name), "ok");
      else con.failed(sv, v, t("Update failed — see console"));
    }, true);
  } catch (e) { if (btn) btn.disabled = false; toast(e.message, "err"); }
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
    if (!checkFields(c.checks(true))) return; // signs in over SSH: address, user and the password or key, under each field
    checkBtn.disabled = true; checkBtn.textContent = t("Checking…"); results.innerHTML = "";
    try {
      const cr = await c.signIn();
      if (!cr) { checkBtn.disabled = false; checkBtn.textContent = t("Check versions"); return; }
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

// The provisioning catalogue comes from the daemon (internal/initserver/options.go) in English and
// protoCard passes each line through t(). Listed here so the i18n gate sees them as UI strings; keep
// this list in step with options.go.
const SERVER_OPTION_TEXTS = [
  L("The connection WayHop adds also gets the certificate's public-key pin, printed beside the link: on sing-box 1.13 and later the router checks the server by that key, on 1.15 by the whole certificate too, and on 1.12 it accepts any certificate, as the insecure flag says."),
  L("WireGuard with a junk-padded handshake that DPI does not recognise."),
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
