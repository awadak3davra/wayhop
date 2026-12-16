// page-api.js - route-scoped chunk: API tokens and the API description in Settings, Panel access.
//
// Loaded by loadChunk() from accountCard when a password is set, so none of it counts towards the
// initial payload. A classic script like app.js: el/t/api/toast are already defined when it runs.
// The daemon side is internal/server/apitoken.go; the scopes are decided there, not here.

function apiTokensFill(slot) {
  slot.replaceChildren(el("span", { class: "hint" }, t("loading…")));
  api.get("/api/tokens").then(st => apiTokensDraw(slot, st)).catch(e => slot.replaceChildren(errNode(e.message)));
}

function apiTokenWhen(sec) {
  return sec ? new Date(sec * 1000).toLocaleString() : "";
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
      if (!await modalConfirm(t("Delete the token {0}? Scripts that use it stop working at once.", tk.name))) return;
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
