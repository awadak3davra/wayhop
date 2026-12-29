// page-telegram.js — the Telegram bot card's content in Settings and the manager it opens, and the
// same for the Telegram bridge (at the end of the file).
//
// Loaded by loadChunk() when Settings renders the card, NOT from index.html, so its bytes stay out of
// the initial payload. A classic script, like app.js: these declarations
// become globals and app.js has already defined el/t/api/state/modal/toast by the time this runs.
//
// Everything the bot stores has its own routes (/api/telegram/*), so nothing here touches the
// Settings page's Save: the token, the chats and the alert switches are written the moment their
// own button is pressed, and the page's "unsaved changes" badge never counts them.

// The manager's styles travel with it, so they stay out of the initial payload. The dialog waits for
// them: opening unstyled for a frame and then jumping is worse than opening a few ms later.
const tgStylesReady = new Promise(resolve => {
  const link = el("link", { rel: "stylesheet", href: chunkURL("page-telegram.css") }); // the build, like its chunk (loadChunk)
  link.addEventListener("load", () => resolve());
  link.addEventListener("error", () => resolve()); // an unstyled dialog still works
  document.head.appendChild(link);
});

const TG_KINDS = [
  ["exits", L("Exits go down and come back"), L("With the cause and where the traffic went; the recovery replies to the outage.")],
  ["switches", L("Exit groups switch connections"), L("Which group moved, from which exit to which.")],
  ["uplink", L("The internet is lost on the uplink"), L("Every exit failing at once is one alert about the provider, not one per tunnel.")],
  ["core", L("The routing core crashes or stays down"), L("sing-box crash-restarts, and a core that stays down for a minute.")],
  ["apply", L("Test Apply: keep or roll back"), L("Owners get Keep and Roll back buttons with the countdown.")],
  ["boot", L("The router or WayHop restarts"), L("After a power cut: when it came back and roughly how long it was gone.")],
  ["system", L("RAM is almost full"), L("Above 92% for a while, and when it is back to normal.")],
  ["updates", L("A new WayHop release"), L("Once per release, with an Install button for owners.")],
  ["lists", L("List updates"), L("A routing list update held for review or put back, at once; updates applied automatically go in the daily summary.")],
  ["components", L("Component updates"), L("A component update held or rolled back, at once; updates found or installed automatically go in the daily summary.")],
  ["pending", L("Changes wait unapplied for 24 h"), L("Once per saved version: changes saved a day ago and still not applied.")],
];

const TG_ROLES = [
  ["owner", L("Owner"), L("Status, alerts, and changes to the settings. Private chats only.")],
  ["viewer", L("Viewer"), L("Status and alerts, no buttons that change anything. For family, or a second phone.")],
  ["alerts", L("Alerts only"), L("Only receives alerts. For a group or a channel.")],
];

// What the journal calls a change made from a chat (tgbot JournalEntry.op). The bot has the same words in
// its own texts, which the panel never translates.
/* i18n:page-only */
const TG_NO_ACTIONS = L("Nothing yet.");
const TG_ACTIONS = {
  "conn.on": L("connection switched on"), "conn.off": L("connection switched off"), "conn.rename": L("connection renamed"),
  "conn.delete": L("connection deleted"), "conn.replace": L("connection updated from a file"), "conn.adopt": L("router's own connection added"),
  "list.on": L("list switched on"), "list.off": L("list switched off"), "list.via": L("list sent another way"), "list.add": L("sites added to the list"),
  "list.drop": L("site removed from the list"), "list.new": L("list created"), "list.preset": L("ready-made list added"), "list.fetch": L("list updated"),
  "list.delete": L("list deleted"), "address.via": L("site sent another way"), "group.new": L("group created"), "group.add": L("connection added to the group"),
  "group.drop": L("connection removed from the group"), "group.mode": L("group type changed"), "group.kill": L("kill switch changed"), "group.delete": L("group deleted"),
  "default.via": L("everything else sent another way"), "dns.use": L("DNS changed"), "dns.off": L("DNS switched off"), "dns.leak": L("DNS leak protection changed"),
  "undo": L("change undone"), "undo.all": L("all changes undone"), "import": L("connections added"), "import.read": L("file not read"),
  "comp.install": L("component installed"), "pin.wrong": L("wrong PIN"), "apply": L("test Apply started"), "keep": L("changes kept"), "rollback": L("changes rolled back"),
  "restart": L("WayHop restarted"), "lists": L("lists refreshed"), "sub": L("subscription refreshed"), "backup": L("backup sent to the chat"), "routeoff": L("routing switched off"), "routeon": L("routing switched on"), "install": L("WayHop updated"),
};
/* /i18n:page-only */

// The bot's connection states, as a pill with the reason in its title.
const TELEGRAM_STATES = {
  off: ["muted", L("Off")],
  connecting: ["warn", L("Connecting…")],
  online: ["ok", L("Online")],
  error: ["err", L("Cannot reach Telegram")],
  unauthorized: ["err", L("Token rejected")],
  conflict: ["warn", L("Token used elsewhere")],
};
function telegramPill(bot) {
  const st = (bot && bot.state) || "off";
  const [cls, label] = TELEGRAM_STATES[st] || ["muted", st];
  const p = el("span", { class: "pill " + cls }, el("span", { class: "dot" }), t(label));
  if (bot && bot.error) { const h = errHuman(bot.error); p.title = h ? h.text : bot.error; } // U-F8
  return p;
}

// telegramSummary is the one line under the pill: who the bot is and whom it serves, or why not.
function telegramSummary(m) {
  const bot = (m && m.bot) || {};
  if (bot.state === "online") return t("@{0} · {1} chat(s) paired", bot.username, ((m && m.chats) || []).length);
  if (bot.state === "off") return m && m.has_token ? t("Switched off.") : t("Not set up yet.");
  // A raw Go network error ("telegram getMe: Post …: dial tcp …: i/o timeout") is said as a sentence (U-F8).
  return bot.error ? errNode(bot.error) : "";
}

// telegramCardFill fills the Settings card (app.js telegramCard) with the state and the button that
// opens the manager. The card refreshes after anything the manager saves.
// tgCardLoad reads url into a Settings card and keeps the reader on the slot, so the card's 15-second
// refresh re-reads the state and repaints only when it changed. The refresh used to rebuild the
// card: every 15 s its button was replaced, the bridge's install link with it, and someone moving
// through Settings by keyboard lost their place (the keyboard gate caught it as an unreachable link).
function tgCardLoad(slot, url, fill, fail) {
  let last = null;
  slot._tgRefresh = () => api.get(url).then(v => {
    const k = JSON.stringify(v);
    if (k === last) return;
    last = k;
    fill(v);
  }).catch(e => { last = null; fail(e); });
  return slot._tgRefresh();
}

function telegramCardFill(slot) {
  if (slot._tgRefresh) return slot._tgRefresh();
  const line = el("div", { class: "tg-card-line" });
  const manage = el("button", { class: "btn", type: "button", "aria-label": t("Set up…") + " " + t("Telegram bot") }, t("Set up…"));
  const fill = m => {
    line.innerHTML = "";
    line.appendChild(telegramPill(m && m.bot));
    const text = telegramSummary(m);
    if (text) line.appendChild(el("span", { class: "hint tg-card-text" }, text));
    manage.textContent = m && m.has_token ? t("Manage…") : t("Set up…");
    manage.setAttribute("aria-label", manage.textContent + " " + t("Telegram bot"));
  };
  manage.addEventListener("click", async () => {
    manage.disabled = true;
    try { await telegramManage(fill); } catch (e) { toast(e.message, "err"); }
    finally { manage.disabled = false; }
  });
  slot.innerHTML = "";
  slot.appendChild(line);
  slot.appendChild(manage);
  tgCardLoad(slot, "/api/telegram", fill, () => {
    line.innerHTML = "";
    line.appendChild(el("span", { class: "hint" }, t("The bot's state could not be read.")));
  });
}

// tgAgo is a relative time for a panel list ("5 min ago").
function tgAgo(iso) {
  const ms = Date.now() - Date.parse(iso || "");
  if (!isFinite(ms) || ms < 0) return "";
  return fmtAgo(Date.now() - ms);
}

// telegramManage opens the manager. onChange runs after anything is saved, so the Settings card
// can refresh its one-line summary.
async function telegramManage(onChange) {
  let model = await api.get("/api/telegram");
  await tgStylesReady;
  let pairTimer = null;
  let pollTimer = null;
  let pairing = null; // {code, exp, link, role, chatsBefore}
  const changed = () => { if (typeof onChange === "function") onChange(model); };

  const body = el("div", { class: "tg-mgr" });
  const statusRow = el("div", { class: "tg-status" });
  const chatsBox = el("div", { class: "tg-chats" });
  const pairBox = el("div", { class: "tg-pair" });
  const strangersBox = el("div", { class: "tg-strangers" });

  // ── Connection ──────────────────────────────────────────────────────────────────────────────
  const tokenInput = el("input", { type: "password", autocomplete: "off", spellcheck: "false",
    placeholder: "123456789:AA…", "aria-label": t("Bot token") });
  // The whole message of @BotFather: a one-line field joins its lines, and the token ran into the next word.
  tokenInput.addEventListener("paste", ev => {
    const m = /\d{6,}:[\w-]{30,}/.exec(ev.clipboardData ? ev.clipboardData.getData("text") : "");
    if (!m) return;
    ev.preventDefault();
    tokenInput.value = m[0];
    tokenInput.dispatchEvent(new Event("input", { bubbles: true }));
  });
  const tokenSaved = el("div", { class: "tg-token-saved" });
  const replaceBtn = el("button", { class: "btn btn-sm", type: "button" }, t("Replace token"));
  const checkBtn = el("button", { class: "btn btn-sm", type: "button" }, t("Check"));
  const checkOut = el("span", { class: "hint tg-check" });
  const enabled = el("input", { type: "checkbox" });
  const via = el("select", { "aria-label": t("Reach Telegram through") });
  const apiBase = el("input", { type: "text", spellcheck: "false", placeholder: "https://api.telegram.org",
    "aria-label": t("Bot API server") });
  // One Save for the whole dialog, in its footer: both halves always saved the same settings object
  // (settingsBody), so two buttons only made people wonder which one kept what.
  const saveAll = el("button", { class: "btn btn-primary", type: "button" }, t("Save"));

  // The path in force, as the daemon resolves it now: a chosen tunnel or group that cannot carry the
  // bot keeps it offline rather than letting it reach Telegram another way.
  const viaNote = el("div", { class: "hint" });
  const fillVia = () => {
    via.innerHTML = "";
    via.appendChild(el("option", { value: "" }, t("The router's own connection")));
    via.appendChild(el("option", { value: "@proxy" }, t("WayHop's local proxy (follows your routing)")));
    // The daemon says what the bot can be bound to, as it does for component downloads. Built from
    // the profile, this offered exits an engine carries (VLESS, Trojan) and disabled ones, which have
    // no link to bind to: the bot then went straight out. Those go through the local proxy above.
    const paths = model.via_paths || [];
    const groups = paths.filter(p => p.group);
    const eps = paths.filter(p => !p.group);
    if (groups.length) {
      const og = el("optgroup", { label: t("Exit groups") });
      groups.forEach(g => og.appendChild(el("option", { value: g.id }, g.name)));
      via.appendChild(og);
    }
    if (eps.length) {
      const og = el("optgroup", { label: t("Connections") });
      eps.forEach(e => og.appendChild(el("option", { value: e.id }, e.name)));
      via.appendChild(og);
    }
    // A saved choice the bot cannot use stays visible rather than silently turning into "the
    // router's own connection".
    if (model.via && ![...via.options].some(o => o.value === model.via)) {
      const prof = state.profile || {};
      const known = [...(prof.endpoints || []), ...(prof.groups || [])].find(x => x.id === model.via);
      via.appendChild(el("option", { value: model.via },
        known ? (known.name || known.id) + t(" (unavailable)") : t("{0} (no longer in the profile)", model.via)));
    }
    via.value = model.via || "";
  };
  const renderVia = () => {
    viaNote.textContent = !model.via || model.via === "@proxy" ? ""
      : model.via_iface ? t("in force: through {0}", model.via_iface)
        : t("not in force — the bot stays offline until this path works");
  };

  const renderToken = () => {
    tokenSaved.innerHTML = "";
    if (model.has_token && !tokenInput.dataset.replacing) {
      tokenInput.hidden = true;
      tokenSaved.hidden = false;
      tokenSaved.appendChild(el("span", { class: "tg-mask" }, "••••••••••"));
      tokenSaved.appendChild(el("span", { class: "hint" }, t("saved on the router, never shown again")));
      tokenSaved.appendChild(replaceBtn);
    } else {
      tokenInput.hidden = false;
      tokenSaved.hidden = true;
    }
    enabled.checked = !!model.enabled;
  };
  replaceBtn.addEventListener("click", () => {
    tokenInput.dataset.replacing = "1";
    renderToken();
    tokenInput.focus();
  });

  const connBody = () => ({
    token: tokenInput.hidden ? "" : tokenInput.value.trim(),
    api_base: apiBase.value.trim(),
    via: via.value,
  });

  checkBtn.addEventListener("click", async () => {
    // Nothing typed and nothing saved: say so here, in the panel's language, rather than send an empty
    // token for the daemon to refuse in English (UI review cycle 2, B-S10).
    if (!connBody().token && !model.has_token) {
      checkOut.className = "hint tg-check err";
      checkOut.textContent = t("Paste the token from @BotFather first.");
      if (!tokenInput.hidden) tokenInput.focus();
      return;
    }
    checkBtn.disabled = true;
    checkOut.className = "hint tg-check";
    checkOut.textContent = t("Asking Telegram…");
    try {
      const r = await api.post("/api/telegram/check", connBody());
      if (r.ok) {
        checkOut.className = "hint tg-check ok";
        checkOut.textContent = t("Works: @{0} ({1})", r.username, r.name);
      } else {
        checkOut.className = "hint tg-check err";
        checkOut.replaceChildren(errNode(r.error || ""));
      }
    } catch (e) {
      checkOut.className = "hint tg-check err";
      checkOut.replaceChildren(errNode(e.message));
    } finally { checkBtn.disabled = false; }
  });

  // The whole settings object goes back on every save: the route replaces the settings it is given,
  // so the connection form and the alerts form must not erase each other.
  const settingsBody = () => ({
    enabled: enabled.checked,
    ...connBody(),
    alerts_off: TG_KINDS.map(k => k[0]).filter(k => !kindBoxes[k].checked),
    quiet_from: quietOn.checked ? quietFrom.value : "",
    quiet_to: quietOn.checked ? quietTo.value : "",
    digest: digestOn.checked ? digestAt.value : "",
    control: control.checked ? "" : "basic",
    pin: pinInput.hidden ? "" : pinInput.value.trim(),
    clear_pin: pinCleared,
  });

  const save = async (btn, okMsg) => {
    // Quiet hours from 08:00 to 08:00 are no quiet time at all (the bot reads them so), and a blank
    // side is refused by the router in its own words: both said here, at the field (U-F9).
    if (quietOn.checked) {
      const q = !quietFrom.value || !quietTo.value ? t("Quiet hours need both a start and an end time.")
        : quietFrom.value === quietTo.value && (quietFrom.value !== model.quiet_from || quietTo.value !== model.quiet_to)
          ? t("Quiet hours must start and end at different times: the same time for both means no quiet time at all. Pick another end time, or untick Quiet hours.") : "";
      if (q) {
        if (typeof checkFields === "function") checkFields([[!quietFrom.value ? quietFrom : quietTo, q]]); else toast(q, "err");
        return;
      }
    }
    if (!pinInput.hidden && pinInput.value.trim() && !/^\d{4,8}$/.test(pinInput.value.trim())) {
      fieldError(pinInput, t("The PIN is 4 to 8 digits."));
      openFoldsAround(pinInput);
      pinInput.focus();
      return;
    }
    btn.disabled = true;
    // The first token saved switches the bot on (C3B-S1): a pasted token with the bot left off was a
    // bot that silently did nothing, its on/off hidden under "Advanced".
    if (!model.has_token && connBody().token && !enabled.checked) enabled.checked = true;
    try {
      model = await api.put("/api/telegram", settingsBody());
      delete tokenInput.dataset.replacing;
      tokenInput.value = "";
      pinInput.value = "";
      pinReplacing = pinCleared = false;
      fillVia();
      renderToken();
      renderControl();
      renderLive();
      toast(okMsg, "ok");
      changed();
      dlg.markClean(); // saved: closing the dialog now loses nothing
    } catch (e) {
      // The daemon's two shape refusals (config.TelegramBot validation) under their field, translated;
      // they were English toasts.
      const m = e.message || "";
      if (/^telegram: the token should look like/.test(m)) { fieldError(tokenInput, t("The token looks like 123456789:AA… — copy it from @BotFather.")); tokenInput.focus(); }
      else if (/^telegram: the Bot API server /.test(m)) { fieldError(apiBase, t("Enter a full address such as https://api.example.com, with no spaces.")); openFoldsAround(apiBase); apiBase.focus(); }
      // A changed Bot API server without the token again (errTokenFollowsServer): an English toast too.
      // A saved token hides the field behind "Replace token": opened here, so there is a field to type in.
      else if (/^to use a different Bot API server, enter the bot token again/.test(m)) { tokenInput.dataset.replacing = "1"; renderToken(); fieldError(tokenInput, t("A different Bot API server needs the bot token again: the token is sent to that server.")); tokenInput.focus(); }
      else toast(m, "err");
    }
    finally { btn.disabled = false; }
  };
  saveAll.addEventListener("click", () => save(saveAll, t("Saved.")));

  // ── Alerts ──────────────────────────────────────────────────────────────────────────────────
  const kindBoxes = {};
  const kindsGrid = el("div", { class: "tg-kinds" });
  TG_KINDS.forEach(([key, label, hint]) => {
    const cb = el("input", { type: "checkbox" });
    cb.checked = !(model.alerts_off || []).includes(key);
    kindBoxes[key] = cb;
    kindsGrid.appendChild(el("label", { class: "check tg-kind" }, cb,
      el("span", {}, el("span", { class: "tg-kind-name" }, t(label)), el("span", { class: "hint" }, t(hint)))));
  });
  const quietOn = el("input", { type: "checkbox" });
  const quietFrom = el("input", { type: "time", value: model.quiet_from || "23:00", "aria-label": t("Quiet from") });
  const quietTo = el("input", { type: "time", value: model.quiet_to || "07:30", "aria-label": t("Quiet until") });
  quietOn.checked = !!(model.quiet_from && model.quiet_to);
  const syncQuiet = () => { quietFrom.disabled = quietTo.disabled = !quietOn.checked; };
  quietOn.addEventListener("change", syncQuiet);
  syncQuiet();
  const digestOn = el("input", { type: "checkbox" });
  const digestAt = el("input", { type: "time", value: model.digest || "09:00", "aria-label": t("Daily summary at") });
  digestOn.checked = !!model.digest;
  const syncDigest = () => { digestAt.disabled = !digestOn.checked; };
  digestOn.addEventListener("change", syncDigest);
  syncDigest();
  // Both times are the router's, which need not be the browser's: say what its clock reads. Isolated
  // (LRI…PDI) like the bot's name below, or Persian draws "14:32 (+03)" as "(03+) 14:32".
  const clockNote = el("div", { class: "hint" });
  const renderClock = () => {
    clockNote.textContent = model.clock ? t("Router clock: {0}; quiet hours and the summary follow it.",
      "⁦" + model.clock + (model.zone ? " (" + model.zone + ")" : "") + "⁩") : "";
  };

  // ── What the chats may change ───────────────────────────────────────────────────────────────
  const control = el("input", { type: "checkbox" });
  const pinInput = el("input", { type: "password", inputmode: "numeric", autocomplete: "off", maxlength: "8", placeholder: "••••", "aria-label": t("PIN for changes") });
  const pinSaved = el("span", { class: "tg-mask" }, "••••");
  const pinChange = el("button", { class: "btn btn-sm", type: "button" }, t("Change"));
  const pinRemove = el("button", { class: "btn btn-sm", type: "button" }, t("Remove"));
  const controlNote = el("div", { class: "hint", hidden: "" });
  let pinReplacing = false, pinCleared = false;
  const renderControl = () => {
    control.checked = model.control !== "basic";
    const kept = model.has_pin && !pinReplacing && !pinCleared;
    pinInput.hidden = kept;
    pinSaved.hidden = pinChange.hidden = pinRemove.hidden = !kept;
    controlNote.hidden = !model.untrusted;
    controlNote.textContent = model.untrusted ? t("The Bot API server above is reached without encryption, so the chats change nothing until its address starts with https://.") : "";
  };
  pinChange.addEventListener("click", () => { pinReplacing = true; renderControl(); pinInput.focus(); });
  pinRemove.addEventListener("click", () => { pinCleared = true; renderControl(); pinInput.focus(); });
  // What was done from the chats, read when the fold is opened.
  const actionsBox = el("div", { class: "tg-actions-log" });
  const actionsFold = el("details", { class: "tg-adv" }, el("summary", {}, t("Changes made from the chats")), actionsBox);
  actionsFold.addEventListener("toggle", async () => {
    if (!actionsFold.open) return;
    try {
      const list = (await api.get("/api/telegram/actions")).actions || [];
      actionsBox.replaceChildren(...(list.length ? list.slice(0, 30).map(a => el("div", { class: "tg-action" + (a.err ? " err" : "") },
        el("span", { class: "hint", title: new Date(a.at).toLocaleString() }, tgAgo(a.at)),
        el("span", {}, (a.who || String(a.chat)) + ": " + (TG_ACTIONS[a.op] ? t(TG_ACTIONS[a.op]) : a.op) + (a.what ? " «" + a.what + "»" : ""),
          a.err ? el("span", { class: "hint" }, " ", errNode(a.err)) : ""))) : [el("div", { class: "hint" }, t(TG_NO_ACTIONS))]));
    } catch (e) { actionsBox.replaceChildren(errNode(e.message)); }
  });

  // ── Chats ───────────────────────────────────────────────────────────────────────────────────
  // The option names are short so they fit a row; what a role may do is the select's title and,
  // where there is room, a line under it.
  const roleHint = key => t((TG_ROLES.find(r => r[0] === key) || TG_ROLES[0])[2]);
  // A channel only receives alerts: its subscribers can press its buttons without being in it.
  // data-nodirty: a role is saved the moment it is picked (or, for a stranger and a pairing, is no
  // setting at all), so it is no edit for "Close without saving?" to ask about.
  const roleSelect = (value, isGroup, isChannel) => {
    const s = el("select", { "data-nodirty": "" });
    TG_ROLES.forEach(([key, label]) => {
      const o = el("option", { value: key }, t(label));
      if ((key === "owner" && isGroup) || (isChannel && key !== "alerts")) o.disabled = true;
      s.appendChild(o);
    });
    s.value = value;
    s.title = roleHint(value);
    s.addEventListener("change", () => { s.title = roleHint(s.value); });
    return s;
  };

  const renderChats = () => {
    chatsBox.innerHTML = "";
    const chats = model.chats || [];
    if (!chats.length) {
      chatsBox.appendChild(el("div", { class: "hint" }, t("No chat is paired yet. Get a pairing code below and send it to the bot.")));
      return;
    }
    chats.forEach(c => {
      const isGroup = c.id < 0;
      const role = roleSelect(c.role, isGroup, c.type === "channel");
      role.setAttribute("aria-label", t("Role of {0}", c.name || c.id));
      role.addEventListener("change", async () => {
        // No markClean: this saves the role only, and it forgot the unsaved form (alerts, quiet hours).
        try { model = await api.put("/api/telegram/chats/" + c.id, { role: role.value }); renderLive(); changed(); }
        catch (e) { toast(e.message, "err"); role.value = c.role; }
      });
      const langSel = el("select", { "data-nodirty": "", "aria-label": t("Language of {0}", c.name || c.id) },
        el("option", { value: "en" }, "English"), el("option", { value: "ru" }, "Русский"),
        el("option", { value: "uk" }, "Українська"));
      langSel.value = c.lang || "en";
      langSel.addEventListener("change", async () => {
        try { model = await api.put("/api/telegram/chats/" + c.id, { lang: langSel.value }); changed(); }
        catch (e) { toast(e.message, "err"); }
      });
      const drop = el("button", { class: "btn btn-sm btn-danger", type: "button" }, t("Disconnect"));
      drop.addEventListener("click", async () => {
        if (!await modalConfirm(t("Disconnect {0} from the bot? It stops getting alerts and can no longer ask the router anything.", c.name || c.id),
          { danger: true, title: t("Disconnect {0}?", c.name || c.id), okLabel: t("Disconnect «{0}»", c.name || c.id) })) return;
        try { model = await api.del("/api/telegram/chats/" + c.id); renderLive(); changed(); }
        catch (e) { toast(e.message, "err"); }
      });
      chatsBox.appendChild(el("div", { class: "tg-chat" },
        el("div", { class: "tg-chat-who" },
          el("span", { class: "tg-chat-name" }, isGroup ? "👥 " : "👤 ", el("bdi", {}, c.name || String(c.id))),
          el("span", { class: "hint" }, c.paired_at ? t("paired {0}", tgAgo(new Date(c.paired_at * 1000).toISOString())) : "")),
        role, langSel, drop));
    });
  };

  const renderStrangers = () => {
    strangersBox.innerHTML = "";
    const list = model.strangers || [];
    if (!list.length) return;
    strangersBox.appendChild(el("div", { class: "tg-sub" }, t("Asked to connect")));
    strangersBox.appendChild(el("div", { class: "hint" }, t("These chats wrote to the bot without a code. Let one in only if you know who it is.")));
    list.forEach(s => {
      const isGroup = s.type !== "private";
      // Viewer by default: letting in a chat that nobody vouched for with a code should not hand it the
      // Keep and Roll back buttons unless the operator picks that on purpose.
      const isChannel = s.type === "channel";
      const role = roleSelect(isChannel ? "alerts" : "viewer", isGroup, isChannel);
      role.setAttribute("aria-label", t("Role for {0}", s.name));
      const allow = el("button", { class: "btn btn-sm", type: "button" }, t("Let in"));
      allow.addEventListener("click", async () => {
        try { model = await api.post("/api/telegram/strangers/" + s.chat_id + "/allow", { role: role.value }); renderLive(); changed(); toast(t("{0} is connected.", s.name), "ok"); }
        catch (e) { toast(e.message, "err"); }
      });
      const dismiss = el("button", { class: "btn btn-sm", type: "button" }, t("Dismiss"));
      dismiss.addEventListener("click", async () => {
        try { model = await api.del("/api/telegram/strangers/" + s.chat_id); renderLive(); }
        catch (e) { toast(e.message, "err"); }
      });
      strangersBox.appendChild(el("div", { class: "tg-chat" },
        el("div", { class: "tg-chat-who" },
          el("span", { class: "tg-chat-name" }, isGroup ? "👥 " : "👤 ", el("bdi", {}, s.name)),
          // Anyone can call themselves "Mum @mums_name": the username, which cannot be made up, and the
          // chat's number stand apart from the name.
          el("span", { class: "hint" }, (s.username ? "@" + s.username + " · " : isGroup ? "" : t("no username") + " · ") + "ID " + s.chat_id),
          el("span", { class: "hint" }, t("wrote {0} · {1} message(s)", tgAgo(s.last_seen), s.attempts))),
        role, allow, dismiss));
    });
  };

  // Pairing: a one-time code, a deep link, and a countdown. The poll notices the new chat and turns
  // the box into a confirmation, so nobody has to guess whether it worked.
  const pairRole = roleSelect("owner", false);
  pairRole.setAttribute("aria-label", t("Role of the new chat"));
  const pairHint = el("div", { class: "hint" }, roleHint(pairRole.value));
  pairRole.addEventListener("change", () => { pairHint.textContent = roleHint(pairRole.value); });
  const pairBtn = el("button", { class: "btn", type: "button" }, t("Get a pairing code"));
  const renderPair = () => {
    pairBox.innerHTML = "";
    if (!pairing) {
      pairBox.appendChild(el("div", { class: "tg-pair-start" }, el("span", { class: "hint" }, t("Connect a new chat as")), pairRole, pairBtn, pairWhy));
      pairBox.appendChild(pairHint);
      return;
    }
    const left = Math.max(0, Math.round((pairing.exp - Date.now()) / 1000));
    if (pairing.done) {
      pairBox.appendChild(el("div", { class: "tg-pair-done" }, "✅ " + t("{0} is connected.", pairing.done)));
      pairBox.appendChild(el("div", { class: "tg-pair-start" }, el("span", { class: "hint" }, t("Connect a new chat as")), pairRole, pairBtn, pairWhy));
      pairBox.appendChild(pairHint);
      return;
    }
    if (!left) {
      pairBox.appendChild(el("div", { class: "hint" }, t("The code expired. Get a new one.")));
      pairBox.appendChild(el("div", { class: "tg-pair-start" }, el("span", { class: "hint" }, t("Connect a new chat as")), pairRole, pairBtn, pairWhy));
      pairBox.appendChild(pairHint);
      return;
    }
    const code = el("div", { class: "tg-code", "aria-label": t("Pairing code") }, pairing.code.slice(0, 4) + " " + pairing.code.slice(4));
    const copy = el("button", { class: "btn btn-sm", type: "button" }, t("Copy"));
    copy.addEventListener("click", () => { copyText("/start " + pairing.code); toast(t("Copied."), "ok"); });
    // Two whole sentences rather than a name spliced into one: the link exists exactly when the bot's
    // name is known, and a spliced "your bot" read as "to the bot your bot" in languages that decline.
    const steps = el("div", { class: "hint" }, pairing.link
      // The name is isolated (LRI…PDI) because it lands inside a translated sentence: in Persian, a
      // right-to-left page, a bare "@name" was drawn as "name@".
      ? t("Open the link on the phone that has Telegram and press Start, or send /start {0} to {1}.", pairing.code,
        pairing.link.replace(/^https:\/\/t\.me\/([^?]+).*$/, "⁦@$1⁩"))
      : t("Send /start {0} to your bot in Telegram.", pairing.code));
    const row = el("div", { class: "tg-code-row" }, code, copy);
    if (pairing.link) row.appendChild(el("a", { class: "btn btn-sm btn-primary", href: pairing.link, target: "_blank", rel: "noopener" }, t("Open in Telegram")));
    pairBox.appendChild(row);
    if (pairing.qr) {
      // Drawn by the daemon from the deep link; an <img> of it, so nothing from the response is ever
      // parsed as markup in this page.
      pairBox.appendChild(el("div", { class: "tg-qr" },
        el("img", { src: "data:image/svg+xml;charset=utf-8," + encodeURIComponent(pairing.qr), alt: t("QR code of the link"), width: "164", height: "164" }),
        el("div", { class: "hint" }, t("Or point the phone's camera at this code."))));
    }
    pairBox.appendChild(steps);
    pairing.validity = el("div", { class: "hint" });
    pairBox.appendChild(pairing.validity);
    tickPair();
  };
  // tickPair moves the countdown without rebuilding the box, so Copy and the link stay put under the
  // pointer; only the moment the code runs out redraws it.
  const tickPair = () => {
    if (!pairing || pairing.done || !pairing.validity) return;
    const left = Math.max(0, Math.round((pairing.exp - Date.now()) / 1000));
    if (!left) { renderPair(); return; }
    pairing.validity.textContent = t("Valid for {0} · single use · as {1}", Math.floor(left / 60) + ":" + String(left % 60).padStart(2, "0"),
      t((TG_ROLES.find(r => r[0] === pairing.role) || TG_ROLES[0])[1]));
  };
  pairBtn.addEventListener("click", async () => {
    pairBtn.disabled = true;
    try {
      const r = await api.post("/api/telegram/pair", { role: pairRole.value });
      pairing = { code: r.code, link: r.link, qr: r.qr_svg || "", role: pairRole.value, exp: Date.now() + r.ttl_s * 1000,
        chatsBefore: new Set((model.chats || []).map(c => c.id)) };
      renderPair();
    } catch (e) { toast(e.message, "err"); }
    finally { offWhy(pairBtn, pairWhy, pairReason()); }
  });

  const testBtn = el("button", { class: "btn btn-sm", type: "button" }, t("Send a test message"));
  // A button that cannot work now says why beside it (and to a screen reader), not only by going grey.
  const testWhy = el("span", { class: "why-off", id: "tg-test-why", hidden: "" });
  const pairWhy = el("span", { class: "why-off", id: "tg-pair-why", hidden: "" });
  const offWhy = (btn, why, reason) => {
    btn.disabled = !!reason;
    why.textContent = reason || "";
    why.hidden = !reason;
    if (reason) { btn.title = reason; btn.setAttribute("aria-describedby", why.id); }
    else { btn.removeAttribute("title"); btn.removeAttribute("aria-describedby"); }
  };
  const testReason = () => {
    if (!model.has_token) return t("Save the bot token first.");
    if ((model.bot || {}).state !== "online") return t("The bot is not connected yet.");
    if (!(model.chats || []).length) return t("Connect a chat first.");
    return "";
  };
  // A bot switched off reads no messages: a code issued then went unanswered for its ten minutes.
  const pairReason = () => !model.has_token ? t("Save the bot token first.")
    : model.enabled === false ? t("Switch the bot on first: while it is off it does not read the code.") : "";
  testBtn.addEventListener("click", async () => {
    testBtn.disabled = true;
    try {
      const r = await api.post("/api/telegram/test", {});
      const bad = (r.results || []).filter(x => !x.ok);
      if (!bad.length) toast(t("Sent to {0} chat(s).", (r.results || []).length), "ok");
      else toast(bad.map(x => (x.name || x.id) + ": " + x.error).join("; "), "err");
    } catch (e) { toast(e.message, "err"); }
    finally { offWhy(testBtn, testWhy, testReason()); }
  });

  // The bot's on/off is the status row's own control (C3B-S1): "Off [Switch on]". It saves at once,
  // like every other control in this dialog that is not in the form. Without a token there is nothing
  // to switch on, and the row says where the token goes instead.
  const powerBtn = el("button", { class: "btn btn-sm", type: "button" });
  powerBtn.addEventListener("click", () => {
    enabled.checked = !model.enabled;
    save(powerBtn, enabled.checked ? t("Bot switched on.") : t("Bot switched off."));
  });
  // renderLive redraws what the router can change under the open dialog: the connection state, the
  // chats, the strangers. The forms are left alone, so a poll never eats what is being typed.
  const renderLive = () => {
    renderClock();
    renderVia();
    statusRow.innerHTML = "";
    const b = model.bot || {};
    statusRow.appendChild(telegramPill(b));
    statusRow.appendChild(el("span", { class: "tg-status-line" }, telegramSummary(model)));
    if (model.has_token) {
      powerBtn.textContent = model.enabled ? t("Switch off") : t("Switch on");
      powerBtn.className = model.enabled ? "btn btn-sm" : "btn btn-sm btn-primary";
      statusRow.appendChild(powerBtn);
    } else statusRow.appendChild(el("span", { class: "hint" }, t("Paste the bot token below; saving it switches the bot on.")));
    offWhy(testBtn, testWhy, testReason());
    // No token, no bot: a code would be sent nowhere (QA-034). A bot still starting may take one.
    offWhy(pairBtn, pairWhy, pairReason());
    if (pairing && !pairing.done) {
      const fresh = (model.chats || []).find(c => !pairing.chatsBefore.has(c.id));
      if (fresh) { pairing.done = fresh.name || String(fresh.id); changed(); renderPair(); }
    }
    // The lists are redrawn only when what they show changed: a poll that rebuilt them every three
    // seconds reset a role somebody had just picked and pulled "Let in" out from under the pointer.
    const sig = JSON.stringify([model.chats || [], (model.strangers || []).map(x => [x.chat_id, x.name, x.username, x.type, x.attempts])]);
    if (sig !== listSig) {
      listSig = sig;
      renderChats();
      renderStrangers();
    }
  };
  let listSig = "";

  const section = (title, ...kids) => el("div", { class: "tg-section" }, el("div", { class: "tg-sub" }, t(title)), ...kids);

  body.appendChild(statusRow);
  body.appendChild(section(L("Connection"),
    el("div", { class: "hint" }, t("In Telegram, open @BotFather, send /newbot, and paste the token it gives you here. The router talks to Telegram itself, so no port has to be opened.")),
    el("div", { class: "field" }, el("label", {}, t("Bot token")),
      el("div", { class: "tg-token" }, tokenInput, tokenSaved, checkBtn), checkOut),
    el("div", { class: "field" }, el("label", {}, t("Reach Telegram through")), via, viaNote,
      el("div", { class: "hint" }, t("Where Telegram is blocked, send the bot through a tunnel or through WayHop's own routing."))),
    el("details", { class: "tg-adv" }, el("summary", {}, t("Advanced")),
      el("div", { class: "field" }, el("label", {}, t("Bot API server")), apiBase,
        el("div", { class: "hint" }, t("Only for a self-hosted Bot API server or a relay. Leave blank for Telegram's own."))))));
  // The test message comes after the chats it is sent to (C3B-S1), not first in the dialog.
  body.appendChild(section(L("Chats"), chatsBox, pairBox, strangersBox,
    el("div", { class: "tg-actions" }, testBtn, testWhy)));
  body.appendChild(section(L("Changes from the chat"),
    el("label", { class: "check tg-kind" }, control, el("span", {}, el("span", { class: "tg-kind-name" }, t("Owners may change the settings")),
      el("span", { class: "hint" }, t("Connections from a file, lists, groups and DNS. The panel's password and the bot's own settings stay here.")))),
    el("div", { class: "field" }, el("label", {}, t("PIN for changes")), el("div", { class: "tg-token" }, pinInput, pinSaved, pinChange, pinRemove),
      el("div", { class: "hint" }, t("The bot asks for it before a change, so an unlocked phone is not enough. 4 to 8 digits."))),
    controlNote, actionsFold));
  // Alerts fold by default: the dialog opens on what has to be done first (token, chats).
  const alertsFold = el("details", { class: "tg-section tg-alerts" },
    el("summary", { class: "tg-sub" }, t("Alerts")), el("div", {}, kindsGrid,
    el("div", { class: "tg-quiet" },
      el("label", { class: "check" }, quietOn, el("span", {}, t("Quiet hours"))), quietFrom, el("span", {}, "–"), quietTo),
    el("div", { class: "hint" }, t("During quiet hours alerts wait and arrive as one summary afterwards; critical ones and Keep/Roll back requests arrive at once.")),
    el("div", { class: "tg-quiet" },
      el("label", { class: "check" }, digestOn, el("span", {}, t("Daily summary at"))), digestAt),
    el("div", { class: "hint" }, t("Outages, switches, traffic by exit. Silent, even in quiet hours.")),
    clockNote));
  body.appendChild(alertsFold);

  apiBase.value = model.api_base || "";
  fillVia();
  renderToken();
  renderControl();
  renderLive();
  renderPair();

  const dlg = modal({ title: t("Telegram bot"), body, fixed: false,
    footer: [el("button", { class: "btn btn-ghost", type: "button", onclick: () => dlg.dismiss ? dlg.dismiss() : dlg.remove() }, t("Close")), saveAll] });
  const alive = () => document.contains(dlg);
  pairTimer = setInterval(() => { if (!alive()) return clearInterval(pairTimer); tickPair(); }, 1000);
  pollTimer = setInterval(async () => {
    if (!alive()) return clearInterval(pollTimer);
    try {
      const fresh = await api.get("/api/telegram");
      if (!alive()) return;
      model = { ...fresh };
      renderLive();
    } catch (_) { /* the next tick tries again; the dialog keeps what it has */ }
  }, 3000);
  return dlg;
}

// ── Telegram bridge (gap 13) ─────────────────────────────────────────────────────────────────────
// The card and the dialog for the Telegram-over-WebSocket bridge the daemon runs as a router service
// (server/tgbridge.go). Like the bot, the card holds no inputs: the bridge is saved by its own route
// (PUT /api/telegram-bridge), which takes effect at once and which the Settings page's Save does not
// store, so its form is a dialog. The secret is never a field of its own: it is shown only inside the
// tg://proxy link (and its QR code), which a phone on the LAN needs to use the bridge at all, and only
// while the bridge serves - a link to a bridge that is not running would be one more thing that fails.

// tgBridgePill says whether the bridge serves, or the first thing that stops it. The words are the
// Components page's own state words, so the two pages describe one binary the same way. crash_loop
// comes first: it is the review's "keeps exiting" finding, decided by the daemon, and a bridge in that
// loop is up between two restarts, when "running" alone would read it as healthy. Its word is the
// Dashboard's for sing-box in the same state.
function tgBridgePill(v) {
  const [cls, label] = v.crash_loop ? ["warn", t("Crash-loop")]
    : v.running ? ["ok", t("running")]
      : !v.installed ? [v.enabled ? "err" : "muted", t("not installed")]
        : v.enabled ? ["err", t("stopped")] : ["muted", t("off")];
  return el("span", { class: "pill " + cls }, el("span", { class: "dot" }), label);
}

// tgBridgeSummary is the line beside the pill: where it listens, or the daemon's reason it does not
// (its own sentence, untranslated, like every reason the daemon sends), and in a crash loop how it
// last ended, up or not. The address is isolated (LRI…PDI) so a right-to-left page does not reorder
// "192.168.50.1:1443".
function tgBridgeSummary(v) {
  if (v.crash_loop) return v.last_error || "";
  if (v.running && v.listen) return "⁦" + v.listen + "⁩";
  return v.running ? "" : v.last_error || "";
}

// tgBridgeInstallLink sends a router without the binary to the Components page, where its row is.
function tgBridgeInstallLink(onGo) {
  return el("a", { class: "hint", href: "#updater", onclick: onGo }, t("Install it on the Components page first."));
}

// tgBridgeCardFill fills the Settings card (app.js telegramCard(true)): the state, and the button
// that opens the dialog. The card refreshes after anything the dialog saves.
function tgBridgeCardFill(slot) {
  if (slot._tgRefresh) return slot._tgRefresh();
  const line = el("div", { class: "tg-card-line" });
  const manage = el("button", { class: "btn", type: "button", "aria-label": t("Set up…") + " " + t("Telegram bridge") }, t("Set up…"));
  const manageSlot = el("span", {}, manage);
  const fill = v => {
    line.innerHTML = "";
    line.appendChild(tgBridgePill(v));
    const text = tgBridgeSummary(v);
    if (text) line.appendChild(el("span", { class: "hint tg-card-text" }, text));
    manage.textContent = v.enabled ? t("Manage…") : t("Set up…");
    manage.setAttribute("aria-label", manage.textContent + " " + t("Telegram bridge"));
    // Not installed and not switched on: there is nothing to set up yet, so the button is disabled
    // with the reason and the way to install it. Switched on but missing, it stays usable (to turn
    // it off) and the install link stays on the line.
    if (!v.installed && !v.enabled) {
      manage.title = "";
      manageSlot.replaceChildren(disabledWithReason(manage, t("The bridge is not installed."),
        { label: t("Install it on the Components page first."), href: "#updater" }));
    } else {
      if (!v.installed) line.appendChild(tgBridgeInstallLink());
      manage.disabled = false; manage.removeAttribute("aria-disabled"); manage.removeAttribute("aria-describedby");
      manageSlot.replaceChildren(manage);
    }
  };
  manage.addEventListener("click", async () => {
    manage.disabled = true;
    try { await tgBridgeManage(fill); } catch (e) { toast(e.message, "err"); }
    finally { manage.disabled = false; }
  });
  slot.innerHTML = "";
  slot.appendChild(line);
  slot.appendChild(manageSlot);
  tgCardLoad(slot, "/api/telegram-bridge", fill, e => {
    line.innerHTML = "";
    line.appendChild(el("span", { class: "hint" }, errNode(e.message)));
  });
}

// tgBridgeBody is the PUT body from the form. The secret is left out, which keeps the saved one; a
// blank port is the default (1443).
function tgBridgeBody(f) {
  return {
    enabled: f.enabled.checked,
    port: parseInt(f.port.value, 10) || 0,
    cf_domain: f.cfDomain.value.trim(),
    cf_worker_domain: f.cfWorker.value.trim(),
  };
}

// tgBridgeManage opens the dialog. onChange runs after every save, so the Settings card can refresh.
async function tgBridgeManage(onChange) {
  let v = await api.get("/api/telegram-bridge");
  await tgStylesReady;
  const changed = () => { if (typeof onChange === "function") onChange(v); };
  let dlg = null;

  const statusRow = el("div", { class: "tg-status" });
  const linkBox = el("div", { class: "tg-pair" });
  const f = {
    enabled: el("input", { type: "checkbox" }),
    port: el("input", { type: "number", min: "1024", max: "65535", step: "1", inputmode: "numeric", placeholder: "1443",
      "aria-label": t("Port") }),
    cfDomain: el("input", { type: "text", spellcheck: "false", autocomplete: "off", placeholder: "tg.example.com",
      "aria-label": t("Cloudflare domain") }),
    cfWorker: el("input", { type: "text", spellcheck: "false", autocomplete: "off", placeholder: "worker.example.com",
      "aria-label": t("Cloudflare Worker") }),
  };
  f.enabled.checked = !!v.enabled;
  f.port.value = v.port || "";
  f.cfDomain.value = v.cf_domain || "";
  f.cfWorker.value = v.cf_worker_domain || "";
  const save = el("button", { class: "btn btn-primary", type: "button" }, t("Save"));
  const regen = el("button", { class: "btn btn-sm", type: "button" }, t("New secret"));

  // renderLive redraws what the router can change under the open dialog. The link box is rebuilt only
  // when what it shows changed, so a poll never pulls Copy out from under the pointer; the form is
  // never touched, so a poll never eats what is being typed.
  let linkSig = null;
  const renderLive = () => {
    statusRow.innerHTML = "";
    statusRow.appendChild(tgBridgePill(v));
    const text = tgBridgeSummary(v);
    if (text) statusRow.appendChild(el("span", { class: "tg-status-line" }, text));
    regen.hidden = !v.enabled;
    // A crash loop can be up between restarts: no link to hand out then, and no rebuild per flip.
    const serving = v.running && !v.crash_loop;
    const sig = JSON.stringify([!!v.installed, serving ? v.link || "" : ""]);
    if (sig === linkSig) return;
    linkSig = sig;
    linkBox.innerHTML = "";
    if (!v.installed) linkBox.appendChild(tgBridgeInstallLink(() => { if (dlg) dlg.remove(); }));
    if (!serving || !v.link) return;
    const link = v.link;
    const copy = el("button", { class: "btn btn-sm", type: "button" }, t("Copy"));
    copy.addEventListener("click", () => copyText(link));
    linkBox.appendChild(el("div", { class: "tg-code-row" }, el("code", { class: "tg-link" }, link), copy));
    if (v.qr_svg) {
      // Drawn by the daemon from the link; an <img> of it, so nothing from the response is ever parsed
      // as markup in this page (the same as the bot's pairing code).
      linkBox.appendChild(el("div", { class: "tg-qr" },
        el("img", { src: "data:image/svg+xml;charset=utf-8," + encodeURIComponent(v.qr_svg), alt: t("QR code of the link"), width: "164", height: "164" })));
    }
    linkBox.appendChild(el("div", { class: "hint" }, t("Open it on the phone: scan the code, or copy the link into Telegram.")));
  };

  const put = async (btn, body) => {
    btn.disabled = true;
    try {
      v = await api.put("/api/telegram-bridge", body);
      renderLive();
      toast(t("Saved."), "ok");
      changed();
      // Saved: closing the dialog now loses nothing. Not after "New secret", which sends the stored
      // settings and leaves the form's unsaved edits unsaved.
      if (dlg && btn === save) dlg.markClean();
    } catch (e) { toast(e.message, "err"); }
    finally { btn.disabled = false; }
  };
  save.addEventListener("click", () => {
    // QA-261: said at the field, before the request: 80 came back as the daemon's English ("port 80 is
    // out of range (1024-65535; …)"), and 1.5 was read as port 1. Blank is the default (1443).
    const p = f.port.value.trim(), n = Number(p);
    if (!checkFields([[f.port, !p || (Number.isInteger(n) && n >= 1024 && n <= 65535) ? "" : t("Enter a port from 1024 to 65535: the bridge runs without root.")]])) return;
    put(save, tgBridgeBody(f));
  });
  // A new secret changes only the secret: the saved settings go back as they are, whatever the form
  // holds unsaved. Every link handed out so far stops working, hence the question first.
  regen.addEventListener("click", async () => {
    if (!await modalConfirm(t("Make a new secret? Every device using the bridge then needs the new link."),
      { danger: true, title: t("Make a new bridge secret?"), okLabel: t("Make a new secret") })) return;
    put(regen, { enabled: !!v.enabled, port: v.port || 0, cf_domain: v.cf_domain || "",
      cf_worker_domain: v.cf_worker_domain || "", regenerate_secret: true });
  });

  const adv = el("details", { class: "tg-adv" }, el("summary", {}, t("Advanced")),
    el("div", { class: "hint" }, t("Only if Telegram's web domains are blocked too: your own domain on Cloudflare, or a Worker. Comma-separated.")),
    el("div", { class: "field" }, el("label", {}, t("Cloudflare domain")), f.cfDomain),
    el("div", { class: "field" }, el("label", {}, t("Cloudflare Worker")), f.cfWorker));
  adv.open = !!(v.cf_domain || v.cf_worker_domain);
  const body = el("div", { class: "tg-mgr" }, statusRow, linkBox,
    el("div", { class: "tg-section" },
      el("div", { class: "field" }, el("label", {}, t("Port")), f.port),
      adv,
      el("div", { class: "tg-actions" },
        el("label", { class: "check" }, f.enabled, el("span", {}, t("Enabled"))),
        el("span", { class: "tg-btns" }, regen, save))));
  renderLive();

  dlg = modal({ title: t("Telegram bridge"), body, fixed: false });
  const alive = () => document.contains(dlg);
  const pollTimer = setInterval(async () => {
    if (!alive()) return clearInterval(pollTimer);
    try {
      const fresh = await api.get("/api/telegram-bridge");
      if (!alive()) return;
      v = fresh;
      renderLive();
      changed(); // the card under the dialog follows too, e.g. once a just-enabled bridge serves
    } catch (_) { /* the next tick tries again; the dialog keeps what it has */ }
  }, 3000);
  return dlg;
}

// The alert webhook of Settings (internal/server/webhook.go): its hint and button, and what the daemon says of
// it in the reader's language. Here and not in app.js because only Settings needs them.
ERR_KINDS.unshift(
  [/webhook cannot point at the router itself/i, L("A webhook cannot point at the router itself or at a service address. Enter another device's address or a public one.")],
  [/webhook's name leads inside the local network/i, L("This name leads inside your network. For a device at home enter its IP address instead of the name.")],
  [/webhook redirects elsewhere/i, L("This address redirects elsewhere, and a redirect loses the message. Enter the final address.")],
  [/webhook answered HTTP (\d+)/i, m => t("The address answered HTTP {0} and did not take the message. Check the address.", m[1])]);
function webhookTestFill(slot, input) {
  const btn = el("button", { class: "btn btn-sm", type: "button", style: "margin-top:8px" }, t("Send a test message"));
  btn.addEventListener("click", async () => {
    if (!isHTTPUrl(input.value.trim())) { toast(t("Webhook URL must start with http:// or https://."), "err"); input.focus(); return; }
    btn.disabled = true;
    try {
      const r = await api.post("/api/watchdog/test", { notify_url: input.value.trim() });
      if (r.ok) toast(t("The webhook accepted the test message."), "ok"); else toast(r.error, "err");
    } catch (e) { toast(e.message, "err"); }
    finally { btn.disabled = false; }
  });
  slot.replaceChildren(el("div", { class: "hint", style: "margin-top:6px" },
    t("WayHop POSTs {\"text\":\"…\"} there when the core crashes, a test Apply is rolled back, or routing or the kill switch changes. A device at home works too, e.g. Home Assistant.")), btn);
}
