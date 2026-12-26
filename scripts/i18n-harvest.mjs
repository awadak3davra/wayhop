// i18n-harvest.mjs — which dictionary keys each UI file names, shared by the gate and the generator.
//
// check-i18n.mjs reads it to prove every key the UI uses is translated, and i18n-generate.mjs reads it
// to decide which keys can wait for their page's chunk. One harvest for both: if the generator moved a
// key to a page file by a rule the gate did not share, the gate would pass a split the browser
// renders in English.
//
// A key is harvested from t("…"), tn("…") and L("…") literals (see the notes in check-i18n.mjs for
// why each form exists). Dynamic t(`…${x}…`) keys cannot be harvested and are not.
import fs from 'node:fs';

export const DIST = 'web/dist';

// interpret turns the body of a JS string literal into the string it denotes.
export const interpret = (b) => b.replace(/\\(u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|.)/g, (_w, e) => {
  switch (e[0]) {
    case 'n': return '\n'; case 't': return '\t'; case 'r': return '\r';
    case '\\': return '\\'; case '"': return '"'; case "'": return "'"; case '`': return '`'; case '/': return '/';
    case 'u': case 'x': return String.fromCharCode(parseInt(e.slice(1), 16));
    default: return e;
  }
});

// (?<![\w.$]) so a method/identifier call like `obj.t(` or `dt(` (or `URL(` for L) is not harvested.
const RES = [
  /(?<![\w.$])t\(\s*(["'`])((?:\\.|(?!\1).)*)\1/g,
  /(?<![\w.$])L\(\s*(["'`])((?:\\.|(?!\1).)*)\1/g,
  /(?<![\w.$])tn\(\s*(["'`])((?:\\.|(?!\1).)*)\1/g,
];

// harvestSource returns the set of keys one source text names.
export function harvestSource(s) {
  const out = new Set();
  for (const re of RES) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(s)) !== null) out.add(interpret(m[2]));
  }
  return out;
}

// chunkFiles lists the route-scoped chunks (web/dist/page-*.js) by discovery, never by a list: a
// hard-coded list stops seeing a page the moment it is split out.
export function chunkFiles() {
  return fs.existsSync(DIST)
    ? fs.readdirSync(DIST).filter((f) => /^page-.*\.js$/.test(f)).sort()
    : [];
}

// stringLiterals returns every quoted literal in a JS source, interpreted. It is a pairing scan, not a
// parser, so a stray quote in a comment can misalign it; it is only ever used to ADD keys a chunk
// names (a missed one stays in the initial file), never to decide a key is safe to move.
export function stringLiterals(s) {
  const out = new Set();
  const re = /(["'`])((?:\\.|(?!\1)[^\\])*?)\1/gs;
  let m;
  while ((m = re.exec(s)) !== null) out.add(interpret(m[2]));
  return out;
}

// quotedIn reports whether `text` holds key k as a whole quoted string (any quote, as written or
// JSON-escaped) or as the whole text of an HTML element. Substring tests, so unlike stringLiterals a
// misaligned quote elsewhere cannot hide a hit.
function quotedIn(text, k) {
  const bodies = new Set([k, JSON.stringify(k).slice(1, -1), k.replace(/\\/g, '\\\\').replace(/'/g, "\\'")]);
  for (const b of bodies) {
    if (text.includes(`"${b}"`) || text.includes(`'${b}'`) || text.includes(`\`${b}\``) || text.includes(`>${b}<`)) return true;
  }
  return false;
}

// goSource is the daemon's non-test Go, the origin of every server text the panel translates.
function goSource() {
  let out = '';
  const walk = (d) => {
    if (!fs.existsSync(d)) return;
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const p = `${d}/${e.name}`;
      if (e.isDirectory()) walk(p);
      else if (p.endsWith('.go') && !p.endsWith('_test.go')) out += fs.readFileSync(p, 'utf8') + '\n';
    }
  };
  walk('internal');
  walk('cmd');
  return out;
}

// reviewTexts returns the detail and the remedy of every finding findingTemplate words, and the Go source
// without that function: a text that is also sent from elsewhere is not Review's alone.
function reviewTexts(go) {
  const texts = new Set();
  const from = go.indexOf('\nfunc findingTemplate('), to = go.indexOf('\n}\n', from);
  if (from < 0 || to < 0) return { texts, rest: go };
  const lit = '"((?:[^"\\\\]|\\\\.)*)"';
  for (const m of go.slice(from, to).matchAll(new RegExp(`return ${lit}, ${lit},\\s*${lit},\\s*${lit}\\n`, 'g'))) {
    texts.add(interpret(m[3]));
    texts.add(interpret(m[4]));
  }
  return { texts, rest: go.slice(0, from) + go.slice(to) };
}

// serverTextIn reports whether key k may be a text the daemon sends: the whole key quoted in Go, or,
// for a {n} template, its longest literal piece anywhere in Go (Sprintf writes %s where the key has
// {0}). hcText() and errNode() in app.js translate such texts on any page — Review & Apply, toasts,
// the dashboard — so a key that can arrive from the server must not wait for a page's dictionary.
function serverTextIn(go, k) {
  if (/\{\d+\}/.test(k)) {
    const piece = k.split(/\{\d+\}/).sort((a, b) => b.length - a.length)[0];
    if (piece.replace(/[^A-Za-z]/g, '').length < 6) return false; // hcText skips such templates too
    return go.includes(piece) || go.includes(JSON.stringify(piece).slice(1, -1));
  }
  return quotedIn(go, k);
}

// splitPlan decides which keys wait for a page's chunk. A key moves to i18n/<lang>/<chunk>.js only
// when a chunk names it (t/L/tn, or any string literal in that chunk) AND nothing that runs before
// the chunk can show it:
//   • app.js and nav.js do not harvest it and do not hold it as a quoted string, and index.html does
//     not hold it (eager code and markup render on every page);
//   • it is not a server text (serverTextIn), which app.js translates on whichever page it arrives.
// Everything else — the eager keys, the server texts, and keys no file names (dynamic t() calls,
// stale entries) — stays in the initial i18n/<lang>.js. Keeping too much costs bytes; moving too much
// shows English, so every doubt resolves to keeping.
//
// One page has no chunk: "review" holds the details and remedies of the findings (reviewTexts), which
// only Review & Apply shows; app.js loads it when that opens. The findings' titles stay in the initial
// file: an apply's result names them too.
//
// Returns { pages: Map<chunk, Set<key>>, kept: Map<key, reason> } over `keys`.
export function splitPlan(keys) {
  const { core, chunks, eager } = harvest();
  const eagerText = `${eager['app.js'] || ''}\n${eager['nav.js'] || ''}\n`
    + (fs.existsSync(`${DIST}/index.html`) ? fs.readFileSync(`${DIST}/index.html`, 'utf8') : '');
  const go = goSource();
  const all = new Set(keys);
  const names = new Map();
  // Each key is looked for as a whole quoted string (quotedIn), not through stringLiterals' pairing
  // scan: one apostrophe in a comment ("the daemon's …") misaligned that scan for the rest of the
  // chunk, and the keys after it silently moved back into the initial file (28 of them, ~250 B gzip).
  for (const f of chunkFiles()) {
    const n = f.slice(0, -3);
    const text = fs.readFileSync(`${DIST}/${f}`, 'utf8');
    names.set(n, new Set([...chunks.get(n), ...[...all].filter((k) => quotedIn(text, k))]));
  }
  // A chunk may fence server texts that only it shows between /* i18n:page-only */ and
  // /* /i18n:page-only */: the server-setup job's step names arrive from initserver.go, but only that
  // page polls the job and paints them, so app.js never has to translate them first. Kept in the
  // initial file by the server-text rule they cost ~2 KB gzip of it.
  const pageOnly = new Set();
  for (const f of chunkFiles()) {
    const text = fs.readFileSync(`${DIST}/${f}`, 'utf8');
    for (const m of text.matchAll(/\/\* i18n:page-only \*\/([\s\S]*?)\/\* \/i18n:page-only \*\//g)) {
      for (const k of all) if (quotedIn(m[1], k)) pageOnly.add(k);
    }
  }
  // Review names a connection's setting by its key (changeset.go fieldLabel: local_address is "Local
  // address"), so no Go string holds the label: one a page also shows moved to that page's file, and
  // Review said it in English until the page had been opened.
  const settingLabels = new Set([...go.matchAll(/Params\["([a-z][a-z0-9_]*)"\]/g)]
    .map(([, k]) => k[0].toUpperCase() + k.slice(1).replace(/_/g, ' ')));
  const kept = new Map();
  const movable = new Set();
  for (const ks of names.values()) {
    for (const k of ks) {
      if (!all.has(k) || core.has(k) || movable.has(k) || kept.has(k)) continue;
      if (quotedIn(eagerText, k)) kept.set(k, 'named by app.js, nav.js or index.html');
      else if (serverTextIn(go, k) && !pageOnly.has(k)) kept.set(k, 'may arrive as a server text');
      else if (settingLabels.has(k)) kept.set(k, 'names a setting in Review');
      else movable.add(k);
    }
  }
  const pages = new Map();
  for (const [n, ks] of names) pages.set(n, new Set([...ks].filter((k) => movable.has(k))));
  let { texts, rest } = reviewTexts(go);
  // The page for a name the panel refuses (hostrefused.go) is written by the daemon, which looks its
  // sentences up in review.js too (panelWords). The panel itself never shows them.
  rest = rest.replace(/^\thostRefused\w+\s*= ("(?:[^"\\]|\\.)*")$/gm, (_, q) => { texts.add(JSON.parse(q)); return ''; });
  const named = (k) => core.has(k) || quotedIn(eagerText, k) || [...names.values()].some((ks) => ks.has(k));
  pages.set('review', new Set([...texts].filter((k) => all.has(k) && !named(k) && !serverTextIn(rest, k))));
  return { pages, kept };
}

// harvest reads the eager files (app.js, nav.js) and every chunk. `core` holds the keys the eager
// files name; `chunks` maps a chunk's name (page-dns) to the keys it names.
export function harvest() {
  const read = (f) => (fs.existsSync(`${DIST}/${f}`) ? fs.readFileSync(`${DIST}/${f}`, 'utf8') : null);
  const core = new Set();
  const eager = {};
  for (const f of ['app.js', 'nav.js']) {
    const s = read(f);
    eager[f] = s;
    if (s != null) for (const k of harvestSource(s)) core.add(k);
  }
  const chunks = new Map();
  for (const f of chunkFiles()) chunks.set(f.slice(0, -3), harvestSource(read(f)));
  const used = new Set(core);
  for (const ks of chunks.values()) for (const k of ks) used.add(k);
  return { core, chunks, used, eager };
}
