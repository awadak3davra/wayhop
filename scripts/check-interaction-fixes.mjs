#!/usr/bin/env node
// Focused, dependency-free regression harness for three interaction bugs found on the Keenetic UI.
// It executes the shipped functions with tiny DOM/browser doubles, so the cases stay deterministic:
// no clipboard API (plain HTTP), a historical Diagnostics result after the input changes, and a
// language choice whose dictionary was not part of the one-language bootstrap payload.
import fs from 'node:fs';
import vm from 'node:vm';

const app = fs.readFileSync('web/dist/app.js', 'utf8');
const conns = fs.readFileSync('web/dist/page-connections.js', 'utf8');
const diag = fs.readFileSync('web/dist/page-diagnostics.js', 'utf8');
const connections = fs.readFileSync('web/dist/page-connections.js', 'utf8');
const updater = fs.readFileSync('web/dist/page-updater.js', 'utf8');
const server = fs.readFileSync('web/dist/page-server.js', 'utf8');
const diagnostics = fs.readFileSync('web/dist/page-diagnostics.js', 'utf8');
const dns = fs.readFileSync('web/dist/page-dns.js', 'utf8');
// The failover-group dialogs and their member list moved to a route chunk with QA-149/QA-152.
const failover = fs.readFileSync('web/dist/page-failover.js', 'utf8');
const dashboard = fs.readFileSync('web/dist/page-dashboard.js', 'utf8');
const failures = [];
let checks = 0;

function check(ok, message, detail = '') {
  checks++;
  if (!ok) failures.push(message + (detail ? ` [${detail}]` : ''));
}

// arrowSource does for `const name = (args) => { ... }` what functionSource does for a declaration.
// The review dialog builds its rows in arrow functions closed over the dialog's state, so its
// subjects are unreachable to the declaration scanner — which is how the finding row went unpinned.
// Re-emitted as a declaration so the vm can call it by name.
function arrowSource(source, name) {
  const start = source.indexOf(`const ${name} = (`);
  if (start < 0) throw new Error(`arrow function ${name} was not found`);
  const args = source.slice(source.indexOf('(', start) + 1, source.indexOf(')', start));
  const open = source.indexOf('{', source.indexOf('=>', start));
  const body = balancedBlock(source, open);
  return `function ${name}(${args}) ${body}`;
}

// Return the exact shipped function declaration without copying its implementation into this test.
// The scanner ignores braces in comments, strings and template literals.
function functionSource(source, name) {
  let start = source.indexOf(`function ${name}(`);
  if (start < 0) throw new Error(`function ${name} was not found`);
  // Keep the `async` that a declaration may carry. Slicing from `function` alone produced a body
  // whose `await`s were a SyntaxError, so an async subject could not be asserted on at all.
  if (source.slice(Math.max(0, start - 6), start) === 'async ') start -= 6;
  const open = source.indexOf('{', start);
  return source.slice(start, open) + balancedBlock(source, open, name);
}

// balancedBlock returns `{ … }` starting at open, ignoring braces inside comments, strings and
// template literals. Shared by both extractors so an arrow subject is scanned exactly like a
// declaration one — two copies of this loop would be two chances to disagree about a brace.
function balancedBlock(source, open, name = 'block') {
  let depth = 0;
  let quote = '';
  let lineComment = false;
  let blockComment = false;
  let escaped = false;
  for (let i = open; i < source.length; i++) {
    const c = source[i], n = source[i + 1];
    if (lineComment) { if (c === '\n') lineComment = false; continue; }
    if (blockComment) { if (c === '*' && n === '/') { blockComment = false; i++; } continue; }
    if (quote) {
      if (escaped) { escaped = false; continue; }
      if (c === '\\') { escaped = true; continue; }
      if (c === quote) quote = '';
      continue;
    }
    if (c === '/' && n === '/') { lineComment = true; i++; continue; }
    if (c === '/' && n === '*') { blockComment = true; i++; continue; }
    if (c === '"' || c === "'" || c === '`') { quote = c; continue; }
    if (c === '{') depth++;
    if (c === '}' && --depth === 0) return source.slice(open, i + 1);
  }
  throw new Error(`function ${name} has no closing brace`);
}

function walk(node, fn) {
  if (!node || typeof node !== 'object') return;
  fn(node);
  for (const child of node.children || []) walk(child, fn);
}

function tinyEl(tag, attrs = {}, ...children) {
  const node = {
    tag, attrs, children: children.filter((c) => c != null), value: '', listeners: {},
    appendChild(child) { this.children.push(child); return child; },
    prepend(child) { this.children.unshift(child); return child; },
    setAttribute(name, value) { this.attrs[name] = value; },
    addEventListener(type, fn) { this.listeners[type] = fn; },
    querySelector(selector) {
      let found = null;
      walk(this, (n) => {
        if (found) return;
        if (selector === '.ask-body' && String(n.attrs?.class || '').split(/\s+/).includes('ask-body')) found = n;
      });
      return found;
    },
  };
  if (typeof attrs.onclick === 'function') node.onclick = attrs.onclick;
  return node;
}

// 1. The Connections import-error control delegates the already-redacted text to the ONE shared
// copier, instead of using navigator.clipboard directly and claiming success before it resolves.
{
  const copied = [];
  const context = vm.createContext({
    el: tinyEl,
    t: (s) => s,
    toast: () => {},
    redactSecrets: (raw) => `safe:${raw}`,
    copyText: (value) => { copied.push(value); return Promise.resolve(false); },
  });
  vm.runInContext(`${functionSource(connections, 'masqueTexts')}; ${functionSource(connections, 'skippedLines')}; ${functionSource(connections, 'friendlyImportError')}; globalThis.run = friendlyImportError; globalThis.lines = skippedLines;`, context);
  const box = context.run('unsupported secret-value', null);
  let button = null;
  walk(box, (n) => {
    if (n.tag === 'button' && n.children.includes('Copy technical details')) button = n;
  });
  check(!!button, 'Connections renders Copy technical details on an import error');
  if (button) button.attrs.onclick();
  check(copied.length === 1 && copied[0] === 'safe:unsupported secret-value',
    'Copy technical details passes only redacted text to copyText', JSON.stringify(copied));
  // The two sentences the importer has for a MASQUE connection must stay the ones the panel looks for,
  // and they win over the generic "This connection format is not supported".
  const go = fs.readFileSync('internal/importer/importer.go', 'utf8');
  const said = [...go.matchAll(/errMASQUE(?:WARP)?\s*= errors\.New\("([^"]+)"\)/g)].map(m => m[1]);
  check(said.length === 2, 'the importer has two answers to a MASQUE connection', String(said.length));
  context.t = (s) => `tr:${s}`;
  for (const s of said) {
    let head = '', line = '';
    walk(context.run(s, null), (n) => { if (n.attrs?.class === 'ie-msg') head = String(n.children[0]); });
    check(/^tr:.*MASQUE/.test(head), 'an import error about MASQUE is shown in the panel language', head);
    walk(context.lines([`line 3 (masque): ${s}`], 'x'), (n) => { if (n.tag === 'div') line = String(n.children[0]); });
    check(/^safe:line 3 \(masque\): tr:.*MASQUE/.test(line), 'a skipped MASQUE line of a subscription too', line);
  }
  // A subscription's address in the link box is the usual mistake: said as what it is, with the way to its
  // tab, and only where there is such a tab.
  context.t = (s) => s;
  const head = (b) => { let h = ''; walk(b, (n) => { if (n.attrs?.class === 'ie-msg') h = String(n.children[0]); }); return h; };
  const toSub = (b) => { let x = null; walk(b, (n) => { if (n.tag === 'button' && n.children.includes('Open it on the Subscription tab')) x = n; }); return x; };
  let opened = 0;
  const web = context.run('unsupported scheme "https"', null, () => { opened++; });
  toSub(web)?.attrs.onclick();
  check(/web address/.test(head(web)) && opened === 1, 'a subscription address pasted as a link is told where it goes', head(web));
  check(!toSub(context.run('unsupported scheme "https"', null)) && !toSub(context.run('unsupported scheme "foo"', null, () => {})),
    'and the button stands only by a web address, where the tab is');
  check(head(context.run('conf: missing [Peer] Endpoint', null)) === 'Required connection information is missing: [Peer] Endpoint'
    && head(context.run('no uuid in the link', null)) === 'Required connection information is missing: uuid'
    && head(context.run('vless: missing/invalid port', null)) === 'Required connection information is missing.', 'a link that lacks something is told what', head(context.run('no uuid in the link', null)));
}

// Exercise copyText itself in the router's real browser shape: plain HTTP means no Clipboard API.
// execCommand is allowed to fail; the honest outcome is a manual-copy field, never a Copied toast.
{
  const events = { appended: 0, removed: 0, manual: [], toasts: [] };
  const document = {
    body: {
      appendChild(node) { events.appended++; node.parentNode = this; },
      removeChild(node) { events.removed++; node.parentNode = null; },
    },
    execCommand(command) { check(command === 'copy', 'fallback attempts only the copy command'); return false; },
  };
  const context = vm.createContext({
    navigator: {}, document, Promise,
    el: () => ({ value: '', focus() {}, select() {} }),
    t: (s) => s,
    toast: (message, kind) => events.toasts.push({ message, kind }),
    copyManualModal: (value) => events.manual.push(value),
  });
  vm.runInContext(`${functionSource(app, 'copyText')}\n${functionSource(app, 'execCopy')};`
    + 'globalThis.run = copyText;', context);
  const automatic = await context.run('redacted diagnostics');
  check(automatic === false, 'plain-HTTP fallback reports that automatic copy did not succeed');
  check(events.appended === 1 && events.removed === 1,
    'plain-HTTP fallback cleans up its temporary textarea', JSON.stringify(events));
  check(events.manual[0] === 'redacted diagnostics',
    'plain-HTTP clipboard failure opens the manual-copy fallback', JSON.stringify(events.manual));
  check(events.toasts.length === 0,
    'plain-HTTP clipboard failure never claims Copied', JSON.stringify(events.toasts));

  // A Clipboard API can exist and still reject (permissions, browser policy, extension). The old
  // Connections handler showed Copied synchronously in exactly this case.
  events.manual.length = 0;
  events.toasts.length = 0;
  context.navigator.clipboard = { writeText: () => Promise.reject(new Error('denied')) };
  const rejected = await context.run('still redacted');
  check(rejected === false, 'a rejected Clipboard API write reports no automatic-copy success');
  check(events.manual[0] === 'still redacted',
    'a rejected Clipboard API write continues through the manual fallback', JSON.stringify(events.manual));
  check(events.toasts.length === 0,
    'a rejected Clipboard API write never claims Copied', JSON.stringify(events.toasts));

  // An embedded browser/extension may throw synchronously inside execCommand. The temporary field
  // still has to be detached before the manual fallback opens.
  events.manual.length = 0;
  events.appended = 0;
  events.removed = 0;
  context.navigator.clipboard = {};
  document.execCommand = () => { throw new Error('copy unavailable'); };
  const thrown = await context.run('throw path');
  check(thrown === false && events.appended === 1 && events.removed === 1,
    'a thrown execCommand cleans up its temporary textarea', JSON.stringify(events));
}

check(functionSource(app, 'copyManualModal').includes('"aria-label": t("Text to copy")'),
  'manual-copy fallback gives its focused textarea an accessible name');

// 2. Reclassification belongs to the historical answer whose chip was clicked. Change the live input
// after the first Ask, then invoke the first result's callback and observe which value is classified.
{
  const classified = [];
  const entries = [];
  const runs = [];
  const context = vm.createContext({
    el: tinyEl,
    t: (s) => s,
    askClassify: (raw) => { classified.push(raw); return { kind: 'domain', value: String(raw).trim() }; },
    askEntry: (value, kind, reask) => {
      const body = tinyEl('div', { class: 'ask-body' });
      const entry = tinyEl('div', {}, body);
      entry.record = { value, kind, reask, body };
      entries.push(entry.record);
      return entry;
    },
    askRun: (kind, value, body) => runs.push({ kind, value, body }),
  });
  vm.runInContext(`${functionSource(diagnostics, 'askCard')}; globalThis.run = askCard;`, context);
  const card = context.run();
  let input = null, askButton = null;
  walk(card, (n) => {
    if (n.tag === 'input' && String(n.attrs?.class || '').includes('ask-in')) input = n;
    if (n.tag === 'button' && n.children.includes('Ask')) askButton = n;
  });
  check(!!input && !!askButton, 'Diagnostics Ask input and button render in the harness');
  input.value = 'first.example';
  askButton.attrs.onclick();
  input.value = 'second.example';
  entries[0].reask('ip');
  check(classified.length === 2 && classified[0] === 'first.example' && classified[1] === 'first.example',
    'historical reclassification classifies its captured query, not current input', JSON.stringify(classified));
  check(runs.length === 2 && runs[1].kind === 'ip' && runs[1].value === 'first.example',
    'historical reclassification runs the chosen kind against the captured query', JSON.stringify(runs));
}

function languageContext({ dirty = false, confirmLeave = true, stored = 'auto' } = {}) {
  const values = new Map(stored === 'auto' ? [] : [['wr-lang', stored]]);
  const events = { reloads: 0, discards: [], confirms: 0, toasts: [] };
  const context = vm.createContext({
    I18N_LANGS: [{ code: 'auto' }, { code: 'en' }, { code: 'ru' }],
    LANG_KEY: 'wr-lang',
    location: { hash: '#settings', reload() { events.reloads++; } },
    localStorage: {
      getItem: (key) => values.has(key) ? values.get(key) : null,
      setItem: (key, value) => values.set(key, value),
      removeItem: (key) => values.delete(key),
    },
    hasUnsavedPageEdits: () => dirty,
    discardPageEdits: (hash) => events.discards.push(hash),
    confirm: () => { events.confirms++; return confirmLeave; },
    t: (s) => s,
    toast: (message, kind) => events.toasts.push({ message, kind }),
  });
  vm.runInContext(`${functionSource(app, 'setLang')}; globalThis.run = setLang;`, context);
  return { context, values, events };
}

// 3. A non-English dictionary is intentionally absent until the bootstrap reload. Persist the exact
// requested code first, then reload; do not reinterpret absence as Auto.
{
  const { context, values, events } = languageContext();
  check(context.run('ru') === true, 'a supported non-English language selection is accepted');
  check(values.get('wr-lang') === 'ru',
    'non-English selection is persisted and never rewritten as Auto', JSON.stringify([...values]));
  check(events.reloads === 1, 'language selection reloads through the one-dictionary bootstrap');
}

// The reload must keep the existing dirty-page contract: cancel means no persistence or navigation;
// confirm discards through the registry before reload so beforeunload does not double-prompt.
{
  const cancelled = languageContext({ dirty: true, confirmLeave: false, stored: 'en' });
  check(cancelled.context.run('ru') === false, 'dirty-page cancellation rejects a language change');
  check(cancelled.values.get('wr-lang') === 'en' && cancelled.events.reloads === 0
      && cancelled.events.discards.length === 0 && cancelled.events.confirms === 1,
    'dirty-page cancellation preserves edits and previous language', JSON.stringify(cancelled.events));

  const confirmed = languageContext({ dirty: true, confirmLeave: true, stored: 'en' });
  check(confirmed.context.run('ru') === true, 'confirmed dirty-page language change proceeds');
  check(confirmed.values.get('wr-lang') === 'ru' && confirmed.events.reloads === 1
      && confirmed.events.discards[0] === '#settings' && confirmed.events.confirms === 1,
    'confirmed language change discards through the registry before reload', JSON.stringify(confirmed.events));
}

// The live-pill cache must never memoize an EMPTY reading of the page.
//
// route() bumps pillGen and empties #view before awaiting the render, so the window between "the old
// DOM is gone" and "the new DOM is appended" is a network round trip wide. The 5-second health tick
// lands in it routinely, and the previous cache pinned five empty NodeLists to that generation with
// nothing to clear them until the next navigation: every pill, per-tunnel rate and cause line froze
// on the page the operator was watching, while the daemon kept answering. Measured on the router —
// the cache held 0 exits against 6 in the DOM.
{
  const dom = { nodes: [] };
  const document = {
    querySelectorAll(selector) { return selector === '[data-health]' ? dom.nodes : []; },
  };
  const context = vm.createContext({ document });
  vm.runInContext(
    'let pillGen = 0, pillCacheGen = -1, pillCache = null;\n'
    + `${functionSource(app, 'pillNodes')}\n`
    + 'globalThis.tick = () => pillNodes();\n'
    + 'globalThis.navigate = () => { pillGen++; };',
    context);

  // A tick during the navigation window sees nothing — correct, there is nothing on screen yet.
  context.navigate();
  check(context.tick().health.length === 0, 'a tick mid-navigation reports no pills');
  // The render lands. The very next tick must SEE the new nodes rather than the cached emptiness.
  dom.nodes = [{ id: 'wg1' }, { id: 'wg2' }, { id: 'wg3' }, { id: 'wg4' }, { id: 'wg5' }, { id: 'wg6' }];
  check(context.tick().health.length === 6,
    'the first tick after the render sees the freshly appended pills');
  // Once a non-empty reading exists it IS cached, so the six full-tree scans stay off the 5 s path.
  dom.nodes = [];
  check(context.tick().health.length === 6,
    'a non-empty reading is memoized for the generation');
  // …until the page is rebuilt, which is what the generation counter is for.
  context.navigate();
  check(context.tick().health.length === 0, 'a new generation drops the memoized reading');
}

// The Failover chain must not promise a switch nobody performs, and must not credit a measurement
// nobody takes. Both claims changed meaning when a group of native tunnels stopped needing the proxy
// core: the ROUTER now walks the `ip global` ladder (measured on a live box — Wireguard3 down,
// default moved to Wireguard5), but only for the group carrying the DEFAULT route, and nothing in the
// daemon sets CompileOptions.GroupElection, so no latency is measured on that path at all.
{
  const endpoints = {
    'wg-a': { id: 'wg-a', engine: 'external' },
    'wg-b': { id: 'wg-b', engine: 'amneziawg' },
    'vless-a': { id: 'vless-a', engine: 'singbox' },
  };
  // The daemon names the groups whose routing-list tables it re-points; the page reads that rather
  // than guessing. Default: it owns nothing, which is the state on a platform where that loop does
  // not run — and the state this gate's original assertions were written against.
  const failoverState = { elected: {}, local_fault: false, known: true, self_switching: [] };
  const context = vm.createContext({
    t: (s) => s,
    findEndpoint: (id) => endpoints[id] || null,
    failoverState,
  });
  vm.runInContext(
    `${functionSource(app, 'foGroupNeedsCore')}\n`
    + `${functionSource(app, 'foSwitchesItself')}\n`
    + `${functionSource(app, 'foOrderNote')}\n`
    + 'globalThis.switches = foSwitchesItself; globalThis.orderNote = foOrderNote;',
    context);

  const native = (type) => ({ id: 'g', type, members: ['wg-a', 'wg-b'] });
  const proxy = (type) => ({ id: 'g', type, members: ['wg-a', 'vless-a'] });

  check(context.switches(native('fallback'), true) === true,
    'a native fallback group carrying the default route switches itself — the router walks the ladder');
  check(context.switches(native('fallback'), false) === false,
    'a native group that is NOT the default route and that the daemon does not own stays put');
  // Updated when the routing-list failover owner landed. A native group backing routing lists IS
  // re-pointed automatically now (listfailover.go; measured on the router, nwg3 to nwg5 in 15s), and
  // the card denied it — sending the operator to switch by hand what the daemon had already switched.
  // The claim follows the daemon's own list of owned groups, so it is empty where that loop does not
  // run rather than promising a feature the platform does not have.
  failoverState.self_switching = ['g'];
  check(context.switches(native('fallback'), false) === true,
    'a native group whose list tables the daemon re-points does say it switches itself');
  check(context.switches(native('selector'), false) === true,
    'and the type does not matter for that — the owner elects for any group it owns');
  failoverState.self_switching = [];
  check(context.switches(native('urltest'), false) === false,
    'a native urltest group off the default route does not switch itself either');
  // A managed selector gets nothing on a coreless router: no prober, and the control loop speaks Clash.
  check(context.switches({ id: 'g', type: 'selector', managed: true, members: ['wg-a', 'wg-b'] }, true) === false,
    'a managed selector on native tunnels does not claim to switch itself');
  // With the core in the group, the old answers stand: sing-box probes, or the daemon drives it.
  check(context.switches(proxy('urltest'), false) === true,
    'a proxy urltest group still switches itself through sing-box');
  check(context.switches({ id: 'g', type: 'selector', managed: true, members: ['wg-a', 'vless-a'] }, false) === true,
    'a managed proxy group is still driven by the daemon control loop');

  // Since the kernel elector (stage 1) router-tunnel groups ARE measured through each tunnel and
  // routed via the fastest working member; the card must say so and must not claim the opposite.
  check(/measures each one through the tunnel itself/.test(context.orderNote(native('urltest'))) &&
    !/nothing measures/.test(context.orderNote(native('urltest'))),
    'a native urltest group says it is measured and elected', context.orderNote(native('urltest')));
  check(/picks the fastest working member/.test(context.orderNote(proxy('urltest'))),
    'a proxy urltest group keeps the sing-box wording', context.orderNote(proxy('urltest')));
}

// The Components section (formerly "Updater") must read this router's ordinary state as ordinary.
//
// Nothing is installed here and nothing needs to be: WayHop routes with the kernel and the router's
// own tunnels. Two separate things used to shout about that anyway — the WayHop row reported the
// private repository's 404 as "Update check refused by the server" with a three-source failure report
// under it, and the verdict counted that unchecked build among the components it had compared, so a
// page where nothing had been compared announced "Everything is current · 1 component checked".
{
  const context = vm.createContext({ t: (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]) });
  vm.runInContext(
    'let updRows = new Map();\n'
    + `${functionSource(updater, 'updVerdict')}\n`
    + `${functionSource(updater, 'usageNote')}\n`
    + 'globalThis.setRows = (rows) => { updRows = new Map(rows.map((r) => [r.id, r])); };\n'
    + 'globalThis.verdict = () => updVerdict();\n'
    + 'globalThis.usage = (usedBy, installed) => usageNote(usedBy, installed).children.join("");',
    context);
  // Give usageNote the one DOM helper it uses; it returns a single element with text children.
  context.el = (tag, attrs, ...children) => ({ tag, attrs, children: children.filter((c) => c != null) });

  // This router, exactly: a WayHop build with no release channel, and sing-box absent-and-optional.
  context.setRows([
    { id: 'wayhop', state: 'channel_missing', noChannelBuild: true },
    { id: 'sing-box', state: 'absent', optional: true },
  ]);
  let v = context.verdict();
  check(v.level === 'muted', 'a build with no update channel is not a warning', JSON.stringify(v));
  check(!/Everything is current/.test(v.word) && !/component checked/.test(v.sub),
    'a build nobody could compare is never counted as compared', JSON.stringify(v));
  check(/does not self-update/.test(v.sub),
    'the verdict states the reason instead of hiding it', JSON.stringify(v));

  // The package-catalog case keeps its own headline: that one IS actionable — add a repository.
  context.setRows([{ id: 'sing-box', state: 'channel_missing', managed: true }]);
  v = context.verdict();
  check(v.level === 'warn' && /without an update channel/.test(v.word),
    'a package with no repository still leads with its own headline', JSON.stringify(v));

  // A component that is behind must outrank everything, including the quiet build row.
  context.setRows([
    { id: 'wayhop', state: 'channel_missing', noChannelBuild: true },
    { id: 'sing-box', state: 'behind' },
  ]);
  v = context.verdict();
  check(v.level === 'err' && /1 behind/.test(v.word), 'a behind component still leads', JSON.stringify(v));

  // usageNote decides both questions the section exists for, and the two absences are NOT the same
  // sentence: an unused installed engine is flash to reclaim, an absent unneeded one is normal.
  check(/normal state here/.test(context.usage([], false)),
    'an absent engine nothing needs reads as normal', context.usage([], false));
  check(/Removing it frees the space/.test(context.usage([], true)),
    'an installed engine nothing uses is reported as reclaimable', context.usage([], true));
  check(/will not work until it is installed/.test(context.usage(['Frankfurt VLESS'], false)),
    'an absent engine something needs names what is waiting on it', context.usage(['Frankfurt VLESS'], false));
  check(/In use by: Frankfurt VLESS/.test(context.usage(['Frankfurt VLESS'], true)),
    'an installed engine in use names its dependents', context.usage(['Frankfurt VLESS'], true));
}

// The install-target card is the one place a small-flash router is protected from its own Install
// button, so what it claims has to be true on all three shapes that occur in the field.
{
  // A DOM double that honours innerHTML = "" — the card clears its placeholder that way, and a
  // double that ignored it would leave "reading storage…" in every assertion below.
  const el = (tag, attrs = {}, ...children) => {
    const node = { tag, attrs, children: children.filter((c) => c != null) };
    node.appendChild = (child) => { node.children.push(child); return child; };
    node.addEventListener = () => {};
    Object.defineProperty(node, 'innerHTML', { set(v) { if (v === '') node.children.length = 0; }, get() { return ''; } });
    return node;
  };
  const text = (node) => {
    if (node == null) return '';
    if (typeof node !== 'object') return String(node);
    return (node.children || []).map(text).join('');
  };
  const cardFor = async (storage) => {
    const context = vm.createContext({
      el,
      t: (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]),
      fmtBytes: (b) => `${Math.round((b / (1024 * 1024)) * 10) / 10} MB`,
      api: { get: () => Promise.resolve(storage) },
      state: { profile: { endpoints: [], groups: [] } },
      toast: () => {},
      Promise,
    });
    vm.runInContext(`${functionSource(updater, 'installTargetCard')}\n`
      + `${functionSource(updater, 'downloadPathRow')}\n`
      + 'globalThis.run = installTargetCard;', context);
    const card = context.run();
    await new Promise((r) => setTimeout(r, 0));
    return text(card);
  };

  const overlay = { path: '/', filesystem: 'overlayfs:/overlay', free_bytes: 9 << 20, free_known: true, external: false };
  const stick = { path: '/mnt/sda1', filesystem: '/dev/sda1', free_bytes: 7 << 30, free_known: true, external: true };
  // The threshold is the daemon's componentInstallFloor, sent as install_floor_bytes. The page used
  // to hold its own 32 MB literal and drifted away from the Diagnostics battery, which judged the
  // same disk by a different number; the copy is gone, so every fixture has to supply the field the
  // way the server does. A fixture that omits it is what caught this: the warning silently vanished.
  const FLOOR = 32 << 20;

  // OpenWrt on internal flash with a USB disk already mounted: the advice must name that disk and
  // the setting that moves engines onto it, not tell the operator to attach what is attached.
  let body = await cardFor({
    packages: overlay, engines: overlay, same_disk: true, roomier: [stick], engine_setting: 'sing-box binary',
    install_floor_bytes: FLOOR,
  });
  check(/Little room on internal flash/.test(body), 'a small overlay is warned about', body.slice(0, 120));
  check(/There is room on \/mnt\/sda1/.test(body) && /\/dev\/sda1/.test(body),
    'the mounted disk with room is named', body);
  check(/sing-box binary/.test(body), 'the setting that relocates engines is named', body);
  check(!/Attach a USB disk/.test(body), 'a router that already has a disk is not told to attach one', body);

  // The same router with nothing else mounted keeps the general advice.
  body = await cardFor({ packages: overlay, engines: overlay, same_disk: true, roomier: [], install_floor_bytes: FLOOR });
  check(/Attach a USB disk/.test(body), 'with no roomier disk the general advice stands', body);

  // The number has to be the SERVER's, not one this file happens to agree with. Same 9 MB overlay,
  // a floor it clears: no warning. If the page ever reintroduces a private constant, this is the
  // check that fails while every other storage assertion still passes.
  body = await cardFor({ packages: overlay, engines: overlay, same_disk: true, roomier: [], install_floor_bytes: 4 << 20 });
  check(!/Little room on internal flash/.test(body),
    'the warning follows the floor the daemon sent, not a threshold written into the page', body);

  // Engines already relocated onto the stick, packages still on flash: two targets, each with its
  // own free space. One figure for both would describe a directory half the installs never touch.
  body = await cardFor({
    packages: overlay,
    engines: { path: '/mnt/sda1/sbin', filesystem: '/dev/sda1', free_bytes: 7 << 30, free_known: true, external: true },
    same_disk: false,
  });
  check(/Packages install into/.test(body) && /Downloaded engines install into/.test(body),
    'two distinct targets are reported separately', body);
  check(/attached storage/.test(body), 'the relocated engine directory reads as attached storage', body);

  // Space that could not be measured must never render as space, and must never warn about a number
  // nobody has.
  body = await cardFor({
    packages: { path: '/', filesystem: '', free_bytes: 0, free_known: false, external: false },
    engines: { path: '/opt/sbin', filesystem: '', free_bytes: 0, free_known: false, external: false },
    same_disk: false, install_floor_bytes: FLOOR,
  });
  check(/free space not measured/.test(body), 'an unmeasured target says so', body);
  check(!/Little room on internal flash/.test(body),
    'an unmeasured target never triggers the low-space warning', body);
}

// Which connection component downloads leave through.
//
// The setting exists for the router whose ordinary path to the release is blocked: nothing can be
// installed there, including the engine that would have carried the traffic around the block. So the
// row has to state what is IN FORCE, not what was saved — a saved tunnel that the daemon could not
// resolve means the download silently takes the blocked path, and an operator who reads that as "it
// goes through the tunnel" will keep pressing Install and keep failing.
{
  const listeners = [];
  const el = (tag, attrs = {}, ...children) => {
    const node = { tag, attrs, children: children.filter((c) => c != null) };
    node.appendChild = (child) => { node.children.push(child); return child; };
    node.addEventListener = (type, fn) => { listeners.push({ node, type, fn }); };
    // A <select> only takes a value it has an option for; assigning an absent one leaves it empty.
    // The row detects a vanished choice exactly that way, so the double has to behave the same or the
    // assertion below would pass against a double that accepts anything.
    if (tag === 'select') {
      let want = '';
      Object.defineProperty(node, 'value', {
        set(v) { want = String(v); },
        get() { return node.children.some((c) => c.tag === 'option' && c.attrs.value === want) ? want : ''; },
      });
    }
    return node;
  };
  const text = (node) => {
    if (node == null) return '';
    if (typeof node !== 'object') return String(node);
    return [node.textContent || '', ...(node.children || []).map(text)].join('');
  };
  const options = (node) => {
    if (node == null || typeof node !== 'object') return [];
    if (node.tag === 'option') return [{ value: node.attrs.value, label: text(node) }];
    return (node.children || []).flatMap(options);
  };
  const puts = [];
  const toasts = [];
  // `fresh` is what the row re-reads from /api/updater/storage after saving. It is a parameter
  // because the outcome the operator is told about lives there, not in the save.
  const rowFor = (storage, fresh = {}) => {
    listeners.length = 0;
    puts.length = 0;
    toasts.length = 0;
    const context = vm.createContext({
      el,
      t: (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]),
      toast: (msg, kind) => { toasts.push({ msg, kind }); },
      // Deliberately NO state.profile: the row must render from the daemon's answer alone. When it
      // read the profile, arriving at Components cold — with nothing loaded yet — offered only the
      // ordinary path and hid every tunnel, which is the one moment the control exists for.
      state: {},
      api: {
        get: () => Promise.resolve(fresh),
        put: (u, body) => { puts.push({ u, body }); return Promise.resolve({}); },
      },
      Promise,
    });
    vm.runInContext(`${functionSource(updater, 'downloadPathRow')}\nglobalThis.run = downloadPathRow;`, context);
    return context.run(storage);
  };

  const PATHS = [
    { id: 'external-nwg3', name: 'Home WG', iface: 'nwg3' },
    { id: 'grp', name: 'Main', group: true, iface: 'nwg3' },
  ];
  let row = rowFor({ download_via: '', download_iface: '', download_paths: PATHS });
  let opts = options(row);
  check(opts[0].value === '', 'the ordinary path is the first choice', JSON.stringify(opts[0]));
  check(opts.some((o) => o.value === 'external-nwg3') && opts.some((o) => o.value === 'grp'),
    'enabled tunnels and groups are offered', JSON.stringify(opts.map((o) => o.value)));
  check(opts.length === PATHS.length + 1,
    'the page offers exactly what the daemon listed, plus the ordinary path', JSON.stringify(opts.map((o) => o.value)));
  check(!opts.some((o) => o.value === 'vless-de'),
    'nothing the daemon withheld appears', JSON.stringify(opts.map((o) => o.value)));
  check(/routes everything else/.test(text(row)),
    'with nothing chosen the row says downloads follow ordinary routing', text(row));

  // Saved AND resolved: the row names the interface the daemon will actually bind the socket to,
  // because an interface name is the only thing an operator can check against the router.
  row = rowFor({ download_via: 'external-nwg3', download_iface: 'nwg3', download_paths: PATHS });
  // ... next to the connection's own name, which is what the operator chose it by.
  check(/in force: through Home WG \(nwg3\)/.test(text(row)), 'a working choice names the connection and the bound interface', text(row));

  // Saved but NOT resolved — the failure this row exists to make visible.
  row = rowFor({ download_via: 'grp', download_iface: '', download_paths: PATHS });
  check(/not in force/.test(text(row)) && /ordinary path/.test(text(row)),
    'an unresolvable choice says the download takes the ordinary path anyway', text(row));

  // A choice the profile no longer contains stays selected and says so, rather than reading as the
  // ordinary path — the operator picked something, and it disappearing is the news.
  row = rowFor({ download_via: 'external-gone', download_iface: '', download_paths: PATHS });
  opts = options(row);
  check(opts.some((o) => o.value === 'external-gone' && /no longer in the profile/.test(o.label)),
    'a vanished choice is still shown, marked as gone', JSON.stringify(opts.map((o) => o.label)));

  // Saving must go through the config write path, not some updater-only side door: the daemon re-binds
  // the updater after every config write, and a setting stored anywhere else would never take effect.
  const change = listeners.find((l) => l.type === 'change');
  check(!!change, 'the row saves on change');
  if (change) {
    change.node.value = 'grp';
    await change.fn();
    check(puts.length === 1 && puts[0].u === '/api/config',
      'the choice is written through /api/config', JSON.stringify(puts.map((p) => p.u)));
    check(puts[0] && puts[0].body.updater && puts[0].body.updater.download_via === 'grp',
      'the chosen tag lands in updater.download_via', JSON.stringify(puts[0] && puts[0].body.updater));
    // The save succeeded and the choice did NOT take effect — the mocked re-read returns no
    // interface. What the operator is TOLD has to be about the outcome, not about the write.
    // Measured wording before this: the success-styled "Downloads now go through the router's
    // ordinary path", beside a note that read "not in force". A group is offered on member kind
    // rather than member health, so an all-down group is reachable by clicking alone, and that is
    // precisely the operator who was trying to route around a blocked ordinary path.
    check(toasts.length === 1 && toasts[0].kind === 'err',
      'a choice that did not take effect is not reported in the success style', JSON.stringify(toasts));
    check(toasts[0] && /not in force/.test(toasts[0].msg),
      'and says so in words', JSON.stringify(toasts));
  }

  // The positive control: when the choice DOES resolve, the row still says so plainly and in the
  // success style. Without this, silencing the success toast entirely would pass the checks above.
  rowFor({ download_via: '', download_iface: '', download_paths: PATHS },
    { download_via: 'grp', download_iface: 'nwg3' });
  const okChange = listeners.find((l) => l.type === 'change');
  if (okChange) {
    okChange.node.value = 'grp';
    await okChange.fn();
    // By name, the group's and the member's that carries it now, with the link it binds to.
    check(toasts.length === 1 && toasts[0].kind === 'ok' && /Main, now Home WG \(nwg3\)/.test(toasts[0].msg),
      'a choice that took effect names the connection that now carries it and its interface', JSON.stringify(toasts));
  }
}

// The offer for a router that needs nothing must cost nothing until it is opened.
//
// Measuring the download makes the daemon call api.github.com directly — mirrors are not allowed to
// define the release metadata a digest is checked against — so building the panel eagerly meant one
// such call per visit to this page, on a router whose answer is "you need nothing". Where GitHub is
// unreachable that is a request that hangs for the whole 20-second timeout and then fills a panel
// nobody opened.
{
  const requested = [];
  const listeners = [];
  const el = (tag, attrs = {}, ...children) => {
    const node = { tag, attrs, children: children.filter((c) => c != null), open: false };
    node.appendChild = (child) => { node.children.push(child); return child; };
    node.addEventListener = (type, fn) => { listeners.push({ node, type, fn }); };
    Object.defineProperty(node, 'innerHTML', { set(v) { if (v === '') node.children.length = 0; }, get() { return ''; } });
    return node;
  };
  const context = vm.createContext({
    el,
    t: (s) => s,
    fmtBytes: () => '0 B',
    PROTO_LABEL: {},
    api: { get: (u) => { requested.push(u); return Promise.resolve({ singbox_required: [], native: {} }); } },
    Promise,
  });
  vm.runInContext(
    `${functionSource(updater, 'collapsedOffer')}\n`
    + `${functionSource(updater, 'unlockNote')}\n`
    + `${functionSource(updater, 'installCostNote')}\n`
    + 'globalThis.run = collapsedOffer;',
    context);

  const det = context.run({ id: 'sing-box' });
  check(requested.length === 0,
    'a collapsed offer asks the daemon for nothing at render', JSON.stringify(requested));
  check((det.children[0] || {}).tag === 'summary', 'the collapsed offer still renders its summary');

  const toggle = listeners.find((l) => l.type === 'toggle');
  check(!!toggle, 'the collapsed offer fills on toggle');
  // A toggle that CLOSED the panel must not fetch either.
  det.open = false;
  if (toggle) toggle.fn();
  check(requested.length === 0, 'closing the panel fetches nothing', JSON.stringify(requested));

  det.open = true;
  if (toggle) toggle.fn();
  check(requested.some((u) => u.includes('/fit')) && requested.some((u) => u.includes('/native/capabilities')),
    'opening it asks for the size and for what it would unlock', JSON.stringify(requested));

  // Closing and reopening must not stack a second copy of both notes, nor repeat both requests.
  const afterFirstOpen = requested.length;
  const childrenAfterFirstOpen = det.children.length;
  det.open = false;
  if (toggle) toggle.fn();
  det.open = true;
  if (toggle) toggle.fn();
  check(requested.length === afterFirstOpen && det.children.length === childrenAfterFirstOpen,
    'reopening the panel neither refetches nor duplicates its notes',
    `${requested.length} requests, ${det.children.length} children`);
}

// What the member ORDER buys must match who carries the group — the panel said three things about it.
//
// The New-group dialog offers "fallback — strict order"; its footer said "urltest/fallback auto-pick
// the fastest working member and use your order as a tiebreak"; and the group card afterwards said
// fallback follows the order top to bottom. Both blanket claims are wrong for some group, because an
// UNMANAGED fallback group is compiled to a sing-box urltest outbound (generator/singbox.go shares
// that branch — sing-box has no strict-order outbound), while a kernel-carried or managed one really
// is elected in the operator's order.
{
  // foOrderNote now reads failoverState to tell a group the kernel routes from one only the core
  // carries, so the sandbox has to carry it too. Empty by default: that is the core-only case.
  const context = vm.createContext({ failoverState: { kernel_members: {}, self_switching: [] }, t: (s2, ...a) => s2.replace(/\{(\d)\}/g, (_, i) => a[i]) });
  const findEndpointStub = 'globalThis.findEndpoint = (id) => ({ id, engine: /^native-/.test(id) ? "external" : "singbox" });';
  vm.runInContext([
    functionSource(app, 'foGroupNeedsCore'),
    functionSource(app, 'foDaemonOrdered'),
    functionSource(app, 'foOrderNote'),
    findEndpointStub,
    'globalThis.note = foOrderNote;',
  ].join('\n'), context);

  const nativeFallback = context.note({ type: 'fallback', members: ['native-a', 'native-b'] });
  check(/strictly, top to bottom/.test(nativeFallback),
    'a fallback group on router tunnels promises strict order', nativeFallback);

  const coreFallback = context.note({ type: 'fallback', members: ['vless-a', 'native-b'] });
  check(/fastest working member/.test(coreFallback) && !/strictly/.test(coreFallback),
    'a fallback group the core carries says the fastest wins instead', coreFallback);

  // A group can be carried BOTH ways at once, and on a live test router group-failover is: its
  // prefix lists are routed by the kernel, which elects in his order and takes the first healthy
  // member, while everything else goes through the core, which has no strict-order outbound. The
  // note answered with the core's half alone - one of two truths stated as the whole one, the same
  // mistake this note was written to fix, taken in the other direction.
  context.failoverState.kernel_members = { split: ['native-b'] };
  const bothWays = context.note({ id: 'split', type: 'fallback', members: ['vless-a', 'native-b'] });
  check(/kernel carries follow your order strictly/.test(bothWays),
    'a group carried both ways says the kernel half follows the order', bothWays);
  check(/tiebreak/.test(bothWays),
    'and says in the same sentence that the core half does not');
  context.failoverState.kernel_members = {};

  // Since the daemon moves an in-order group the core carries (server/coreorder.go), a group it
  // reports in self_switching follows the order strictly, proxies and all.
  context.failoverState.self_switching = ['ordered'];
  const daemonOrdered = context.note({ id: 'ordered', type: 'fallback', members: ['vless-a', 'native-b'] });
  check(/strictly, top to bottom/.test(daemonOrdered),
    'an in-order group the daemon moves on the core says the order is followed', daemonOrdered);
  context.failoverState.self_switching = [];

  const managedFallback = context.note({ type: 'fallback', members: ['vless-a'], managed: true });
  check(/strictly, top to bottom/.test(managedFallback),
    'a managed group gets its strict order from the daemon and says so', managedFallback);

  // And the dialog must stop making a blanket claim that contradicts the card. Wave 4: no standing
  // footnote at all (it told an "in order" group that proxies ignore its order); the hint follows the
  // chosen type, and only an "in order" group with proxy members is told those cannot keep the order.
  const dialog = functionSource(failover, 'groupDialog');
  check(!/MEMBER_ORDER_HINT/.test(failover), 'the dialog has no blanket order footnote any more');
  check(/order only breaks a tie/.test(dialog) && /decide which one/.test(dialog) && /top of the list/.test(dialog),
    'the order hint is per type: fastest = tie-break, in order = decides, manual = the top one');
  check(!/cannot keep a strict order/.test(dialog),
    'the dialog no longer tells an in-order group that proxy members break its order (the daemon keeps it)');
}

// A form that draws "✗ not a valid x25519 key" must not then save the value.
//
// Measured by importing a Reality link whose public key was 3 characters: the field validated as you
// type, painted the error red, and Save wrote it into the profile anyway with an "Added" toast. The
// Apply preflight has no opinion about key material either, so the first thing that would notice is
// the tunnel failing to come up, a long way from the field that already knew.
{
  const seen = [];
  const input = {
    tagName: 'INPUT', dataset: { invalid: '1', invalidLabel: 'Reality public key', invalidWhy: 'not a valid x25519 key (base64 of 32 bytes)' },
    focus() { seen.push('focused'); },
  };
  const form = {
    el: { querySelectorAll: (sel) => (sel === '[data-invalid="1"]' ? [input] : []) },
  };
  const context = vm.createContext({ t: (s2, ...a) => s2.replace(/\{(\d)\}/g, (_, i) => a[i]) });
  vm.runInContext(`${functionSource(connections, 'invalidFieldError')}
globalThis.run = invalidFieldError;`, context);

  const msg = context.run(form);
  check(/Reality public key/.test(msg) && /x25519/.test(msg),
    'a refused save names the field and the reason', msg);
  check(seen.includes('focused'), 'and puts the cursor on the offending field', JSON.stringify(seen));

  // A clean form must not be refused — a guard that always fires is a form nobody can save.
  const clean = { el: { querySelectorAll: () => [] } };
  check(context.run(clean) === '', 'a clean form saves', JSON.stringify(context.run(clean)));

  // Both save paths have to consult it, not just the one that was easy to reach. Counting call sites
  // was the first attempt and it could not tell them apart: with the definition and two guards in the
  // file, deleting one still left "at least two". Assert each save path's OWN body instead.
  const addSave = functionSource(connections, 'openAddConnection');
  const editSave = functionSource(connections, 'openEditEndpoint');
  check(/invalidFieldError\(/.test(addSave), 'the add-connection save path refuses an invalid field');
  check(/invalidFieldError\(/.test(editSave), 'the edit-connection save path refuses an invalid field');
}

// A check that DID NOT RUN must never render as a failure, on any page that shows one.
//
// The battery gained a fourth status when "nothing was checked" stopped being reported as a verdict.
// Every consumer maps status -> pill class with a fall-through, and the fall-through is the RED pill:
// the DNS page's leak widget mapped pass and warn and sent everything else to "err", so the moment
// `na` existed, a check that simply had nothing to read rendered as a leak. Its own comment had been
// written after the SAME bug turned a leak-free result red. One unnamed value is all it takes.
{
  const seen = [];
  const el = (tag, attrs = {}, ...children) => {
    const node = { tag, attrs, children: children.filter((c) => c != null), textContent: '' };
    node.appendChild = (c) => { node.children.push(c); return c; };
    Object.defineProperty(node, 'innerHTML', { set(v) { if (v === '') node.children.length = 0; }, get() { return ''; } });
    return node;
  };
  const classesOf = (node, out = []) => {
    if (node && typeof node === 'object') {
      if (node.attrs && typeof node.attrs.class === 'string' && node.attrs.class.startsWith('pill ')) out.push(node.attrs.class);
      (node.children || []).forEach((c) => classesOf(c, out));
    }
    return out;
  };
  const rows = [
    { id: 'dns', label: 'Encrypted DNS', status: 'na', summary: 'this host has no connection table to read', fix: 'do not show me' },
    { id: 'ipv6', label: 'IPv6', status: 'pass', summary: 'no global IPv6' },
  ];
  const body = el('div');
  const context = vm.createContext({
    el,
    t: (s2) => s2,
    hcText: (s2) => s2,
    api: { get: () => Promise.resolve({ checks: rows }) },
    Promise,
  });
  vm.runInContext(`${functionSource(dns, 'runDNSLeak')}
globalThis.run = runDNSLeak;`, context);
  await context.run(body);
  await new Promise((r) => setTimeout(r, 0));
  const pills = classesOf(body);
  check(!pills.includes('pill err'),
    'a check that did not run is never painted as a failure', JSON.stringify(pills));
  check(pills.some((c) => c === 'pill muted'), 'it is painted neutral instead', JSON.stringify(pills));
  check(pills.includes('pill ok'), 'a passing row beside it still reads as passing', JSON.stringify(pills));

  // The same rule on the page the battery belongs to. Both halves matter: the colour, and the name
  // assistive tech reads out — "fail" spoken over a check that never ran is the same false alarm
  // without the pixels.
  // A row with a reason to show grows a disclosure, so the double needs insertBefore as well as
  // appendChild — the shipped function is the subject, not a re-implementation of it.
  const rowEl = (tag, attrs = {}, ...children) => {
    const node = el(tag, attrs, ...children);
    node.insertBefore = (child, before) => {
      const at = node.children.indexOf(before);
      node.children.splice(at < 0 ? node.children.length : at, 0, child);
      return child;
    };
    node.style = {};
    node.setAttribute = (k, v) => { node.attrs[k] = v; };
    return node;
  };
  const rowCtx = vm.createContext({
    el: rowEl,
    t: (s2) => s2,
    hcText: (s2) => s2,
    hcLabel: (id) => id,
    recheckOne: () => {},
    copyText: () => {},
    mono: (v) => rowEl('pre', {}, v),
    kbCard: () => rowEl('div'),
    a11yClick: () => {},
    HC_DEEP: {},
  });
  vm.runInContext(`${functionSource(diagnostics, 'healthRowEl')}
globalThis.row = healthRowEl;`, rowCtx);
  const chipOf = (node) => {
    let found = null;
    const walkNode = (n) => {
      if (!n || typeof n !== 'object' || found) return;
      if (n.attrs && String(n.attrs.class || '').startsWith('pill')) { found = n; return; }
      (n.children || []).forEach(walkNode);
    };
    walkNode(node);
    return found;
  };
  const naRow = rowCtx.row('dns', { status: 'na', summary: 'nothing to read here' }, false, false, {});
  const naChip = chipOf(naRow);
  check(naChip && naChip.attrs.class === 'pill muted',
    'the battery paints a check that did not run neutral', naChip && naChip.attrs.class);
  check(naChip && naChip.attrs['aria-label'] === 'not checked',
    'and names it "not checked" rather than fail', naChip && naChip.attrs['aria-label']);
  const failRow = rowCtx.row('dns', { status: 'fail', summary: 'broken' }, false, false, {});
  const failChip = chipOf(failRow);
  check(failChip && failChip.attrs.class === 'pill err' && failChip.attrs['aria-label'] === 'fail',
    'a real failure still reads as one', failChip && failChip.attrs.class);
  const text = JSON.stringify(body);
  check(!text.includes('do not show me'),
    'a check that did not run offers no advice to act on');
  seen.push(pills.length);
}

// Removing the core is a question the operator has to be able to answer.
//
// The daemon refuses the first DELETE while sing-box is running, because deleting it takes the
// router's datapath with it. That refusal reached the panel as the literal sentence "resend with
// stop:true" — an instruction to a program, shown to a person holding a mouse, on a control with no
// other way forward. Measured on a live Keenetic: Remove, confirm, and a red toast telling
// them to do something a browser cannot do. The flag was already in the response and the package path
// already branched on it; this path threw it away.
{
  const calls = [];
  const asked = [];
  const mkContext = (answers) => {
    const context = vm.createContext({
      t: (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]),
      toast: (m) => calls.push({ toast: m }),
      route: () => calls.push({ route: true }),
      modalConfirm: (q) => { asked.push(q); return Promise.resolve(answers.shift()); },
      api: {
        del: (p, body) => {
          calls.push({ del: p, body });
          if (!body || !body.stop) {
            const e = new Error('sing-box is running, and removing it deletes the binary the router '
              + 'is using right now. That stops the VPN datapath until sing-box is installed again.');
            e.status = 409;
            e.data = { needs_stop: true };
            return Promise.reject(e);
          }
          return Promise.resolve({ removed: 'sing-box', stopped: true });
        },
      },
      Promise,
    });
    vm.runInContext(`${functionSource(updater, 'removeEngine')}\nglobalThis.run = removeEngine;`, context);
    return context;
  };
  const btn = { attrs: {}, textContent: '', setAttribute(k, v) { this.attrs[k] = v; }, removeAttribute(k) { delete this.attrs[k]; } };

  // Yes to the first confirmation, yes to the refusal: the SAME request goes back with stop:true.
  let context = mkContext([true, true]);
  await context.run({ id: 'sing-box', name: 'sing-box', used_by: ['encrypted DNS'] }, btn);
  const dels = calls.filter((c) => c.del);
  check(dels.length === 2 && !dels[0].body && dels[1].body && dels[1].body.stop === true,
    'a refused core removal is retried with the stop the daemon asked for', JSON.stringify(dels));
  check(dels[0].del === dels[1].del, 'the retry is the same request, not a different one', JSON.stringify(dels));
  check(asked.length === 2 && /stops the VPN datapath/.test(asked[1]),
    'the operator is asked the daemon\'s own question, not shown an API instruction', JSON.stringify(asked));
  check(calls.some((c) => c.toast && /stopped and removed/.test(c.toast)),
    'the outcome says the core was stopped, not just removed', JSON.stringify(calls.filter((c) => c.toast)));
  check(calls.some((c) => c.route), 'the page re-reads itself after a removal');

  // No to the escalation: nothing is sent, and the button comes back.
  calls.length = 0; asked.length = 0;
  context = mkContext([true, false]);
  await context.run({ id: 'sing-box', name: 'sing-box', used_by: [] }, btn);
  check(calls.filter((c) => c.del).length === 1, 'declining the escalation sends no second request',
    JSON.stringify(calls));
  check(!calls.some((c) => c.route) && btn.attrs.disabled === undefined,
    'declining leaves the page alone and the button usable', JSON.stringify(btn.attrs));
}

// An operational row carries buttons, so only what this page may actually install gets one.
//
// Widening it to every engine that PROVIDES a protocol put AmneziaWG back with an install control
// beside "the userspace build is not needed here" — the row scripts/ui-kernel-carried.mjs exists
// because of, three true sentences that together tell an operator to fix a router whose kernel module
// was carrying their tunnel at that moment. The fact still has to reach the reader, so it is stated
// below the table as prose: an answer with nothing to click.
{
  const context = vm.createContext({
    el: (tag, attrs = {}, ...children) => ({ tag, attrs, children }),
    t: (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]),
  });
  vm.runInContext(`${functionSource(updater, 'componentsToShow')}\n`
    + `${functionSource(updater, 'kernelCarriedNote')}\n`
    + `const PROTO_LABEL = { amneziawg: 'AmneziaWG' };\n`
    + 'globalThis.run = componentsToShow;\nglobalThis.note = kernelCarriedNote;', context);
  const catalog = [
    { id: 'sing-box', role: 'core' },
    { id: 'amneziawg-go', name: 'AmneziaWG (userspace)', role: 'kernel-plugin', provides: 'amneziawg', carried_by_kernel: true },
    { id: 'mihomo', role: 'standalone' },
    { id: 'xray', role: 'standalone' },
    { id: 'hysteria', role: 'standalone' },
    { id: 'dnscrypt-proxy', role: 'standalone' },
    { id: 'pkg-plugin', name: 'Example plugin', role: 'socks-plugin', native_managed: true, installed: { present: true } },
  ];
  const shown = context.run(catalog).map((e) => e.id);
  check(shown.includes('sing-box'), 'the core is listed', JSON.stringify(shown));
  check(!shown.includes('amneziawg-go'),
    'an engine the kernel already carries gets no installable row', JSON.stringify(shown));
  check(!shown.includes('pkg-plugin'),
    'an engine the package manager owns gets no installable row', JSON.stringify(shown));
  // A standalone binary WayHop's datapath never runs would be a row whose install changes no routing.
  check(!shown.includes('mihomo') && !shown.includes('xray') && !shown.includes('hysteria')
    && !shown.includes('dnscrypt-proxy'),
    'catalog binaries the datapath cannot use stay out', JSON.stringify(shown));
  check(context.run(undefined).length === 0, 'a missing engine list is not a crash');

  // What left the table has to arrive somewhere: the answer to "where is AmneziaWG" is the reason
  // this page shows it at all.
  const text = (n) => (n == null ? '' : typeof n !== 'object' ? String(n)
    : (n.children || []).map(text).join(''));
  const note = text(context.note(catalog));
  check(/AmneziaWG/.test(note) && /nothing to install/.test(note),
    'the kernel-carried protocol is named, with nothing to install', note);
  check(/Example plugin/.test(note) && /package manager/.test(note),
    'a package-manager-owned engine says where it is updated', note);
  check(context.note([{ id: 'sing-box', role: 'core' }]) === null,
    'an ordinary router gets no such note at all');

  // "The kernel carries AmneziaWG itself" stood over a generation-2 module that cannot carry a 3.x
  // setting. The daemon now reports carried_by_kernel only for the newest generation, names it, and a
  // router behind it gets the component offered as optional instead of the prose.
  const gen = (builtin, extra = {}) => ({ id: 'amneziawg-go', name: 'AmneziaWG (userspace)', role: 'kernel-plugin',
    provides: 'amneziawg', awg: { builtin, newest: '3.1', needed: false, ...extra }, ...extra.row });
  check(context.run([gen('2', { optional: true })]).length === 1,
    'an AmneziaWG older than amneziawg-go gets its row, as an offer');
  check(context.run([gen('3.1', { row: { carried_by_kernel: true } })]).length === 0,
    'the newest AmneziaWG in the kernel still gets no row');
  const newest = text(context.note([gen('3.1', { row: { carried_by_kernel: true } })]));
  check(/AmneziaWG 3\.1 itself/.test(newest), 'the note names the generation the kernel carries', newest);
}

// The AmneziaWG row sets the router's own generation against amneziawg-go's, and when nothing needs
// the component says it is optional and what it is for, so its Install reads as an offer.
{
  const context = vm.createContext({
    el: (tag, attrs = {}, ...children) => ({ tag, attrs, children }),
    t: (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]),
  });
  vm.runInContext(`${functionSource(updater, 'awgBuiltinLine')}\nglobalThis.line = awgBuiltinLine;`, context);
  const text = (n) => (n == null ? '' : typeof n !== 'object' ? String(n) : (n.children || []).map(text).join(''));
  const offer = text(context.line({ builtin: '2', newest: '3.1', optional: true }));
  check(/up to generation 2; amneziawg-go runs generation 3\.1/.test(offer) && /^.*Optional: no connection needs it yet/.test(offer),
    'a generation-2 router is told what it has, what amneziawg-go adds, and that it is optional', offer);
  const needed = text(context.line({ builtin: '2', newest: '3.1', optional: false }));
  check(/generation 2/.test(needed) && !/Optional/.test(needed),
    'a router that needs amneziawg-go is not told it is optional', needed);
  check(context.line({ builtin: '3.1', newest: '3.1', optional: false }) === null,
    'the newest generation needs no such line');
  check(!/generation none/.test(text(context.line({ builtin: 'none', newest: '3.1', optional: true }))),
    'a router with no AmneziaWG of its own is not given a generation');
}

// The connection editor's engine choice: collect() builds the endpoint from the form alone, so a
// field without a control is lost on the first save. awg_userspace has one, is read back into it, and
// is sent only for an AmneziaWG connection.
{
  const awgBranch = conns.slice(conns.indexOf('if (proto === "amneziawg") {\n      // Same typing rule'),
    conns.indexOf('if (["socks", "http"].includes(proto) && g("f-user"))'));
  check(/g\("f-awg-engine"\) === "userspace"\) out\.awg_userspace = true/.test(awgBranch),
    'collect() carries the engine choice, inside the AmneziaWG branch', awgBranch.slice(-200));
  check(/eng\.value = ep\.awg_userspace \? "userspace" : "auto"/.test(conns),
    'the editor opens on the stored choice');
}

// No user-visible string may send the reader to a section that is not in the navigation.
//
// Renaming "Updater" to "Components" left two hints on the Routing page saying "install it in
// Updater" and three labels in Settings called "Updater mirrors". Every word of them had been true
// for a year, and after the rename they pointed at a nav item nobody can find — which is worse than
// vague, because the reader goes looking. A rename is not finished when the nav label changes; it is
// finished when nothing else still says the old name.
//
// Add the old name here when renaming a section, and this fails until the last reference is gone.
{
  const RETIRED_SECTION_NAMES = ['Updater'];
  const shipped = ['web/dist/app.js', ...fs.readdirSync('web/dist')
    .filter((f) => /^page-.*\.js$/.test(f)).map((f) => `web/dist/${f}`)];
  // Only what the operator can READ: the argument of a t(…) call, not comments or identifiers.
  const uiStrings = [];
  for (const file of shipped) {
    const text = fs.readFileSync(file, 'utf8');
    for (const m of text.matchAll(/\bt\(\s*"((?:[^"\\]|\\.)*)"/g)) uiStrings.push({ file, s: m[1] });
  }
  check(uiStrings.length > 200, 'the UI-string scan found strings to check', String(uiStrings.length));
  for (const name of RETIRED_SECTION_NAMES) {
    const offenders = uiStrings.filter((u) => u.s.includes(name));
    check(offenders.length === 0,
      `no shipped UI string names the retired section "${name}"`,
      offenders.slice(0, 3).map((o) => `${o.file}: ${o.s.slice(0, 60)}`).join(' | '));
  }
  // And the names it DOES use must be real: every nav label in app.js is a section that exists.
  const navLine = fs.readFileSync('web/dist/app.js', 'utf8').match(/const NAV_LABELS = \{([^}]*)\}/);
  check(!!navLine && /updater:\s*"Components"/.test(navLine[1]),
    'the components route still carries the Components label', navLine ? navLine[1].slice(0, 80) : 'not found');
}

// What an install COSTS must be on screen wherever an install can be started, not only where the
// engine is absent.
//
// installCostNote was rendered for the not-installed row alone. An engine that IS installed still
// carries a version picker and an "Install selected" button, and pressing it downloads and writes
// exactly as much as a first install — ~69 MB for sing-box. On a live test router, whose overlay
// has under 13 MB free, that refusal arrived only after the click, which is the failure /fit exists
// to prevent. Measured on the Keenetic: the picker offered fifteen versions with no cost anywhere.
{
  const src = fs.readFileSync('web/dist/page-updater.js', 'utf8');

  // The note has to be able to answer for a chosen version, not just "latest".
  check(/function installCostNote\(e, version\)/.test(src),
    'the cost note takes a version');
  const note = src.slice(src.indexOf('function installCostNote(e, version)'), src.indexOf('function installCostNote(e, version)') + 700);
  check(/\?version=" \+ encodeURIComponent\(version\)/.test(note),
    'and asks the daemon about that version', note.slice(0, 200));
  check(/version \?/.test(note),
    'while still asking about the default when no version is given');

  // It must be beside the picker, and it must follow the selection: the answer is per-version.
  const picker = src.slice(src.indexOf('Install selected version of'), src.indexOf('Install selected version of') + 1200);
  check(/installCostNote\(e, sel\.value\)/.test(picker),
    'the picker shows the cost of the selected version', picker.slice(0, 200));
  check(/sel\.addEventListener\("change"/.test(picker) && /replaceWith/.test(picker),
    'and re-measures when the selection changes');

  // The original call site must survive: an absent engine still states its cost.
  check(/p\.vbox\.appendChild\(installCostNote\(e\)\);/.test(src),
    'an absent engine still states what installing it would cost');
}

// "Check updates" compares what a package owns with lists it has just fetched: OpenWrt keeps them in RAM, so
// after a boot there were none, and the page said "up to date" (opkg) or "check failed" (apk).
{
  const src = fs.readFileSync('web/dist/page-updater.js', 'utf8');
  const sweep = async ({ managed = true, fails = false, left = false } = {}) => {
    const log = [], toasts = []; const button = () => ({ textContent: 'Check updates', isConnected: true, setAttribute() { this.off = true; }, removeAttribute() { this.off = false; } });
    const first = button(), second = button();
    const row = name => ({ id: 'wayhop', managed, state: 'current', check: async () => { log.push('check ' + name); } });
    const context = vm.createContext({ t: (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]), tn: s => s.split('|')[0], toast: (m, k) => toasts.push(k + ':' + m), paintUpdVerdict: () => {},
      document: { querySelector: () => second },
      updFetchLists: async begun => { begun(); log.push('fetch ' + first.textContent); if (left) first.isConnected = false; if (fails) throw new Error('no internet'); },
      route: async () => { log.push('draw'); vm.runInContext('updRows = new Map([["wayhop", fresh]])', context); }, old: row('old'), fresh: row('new') });
    vm.runInContext('let updRows = new Map([["wayhop", old]]), updAdvRows = new Map();\n' + functionSource(src, 'updSweep') + '\nglobalThis.run = updSweep;', context);
    await context.run(first);
    return { log: log.join(' | '), toasts: toasts.join(' | '), first, second };
  };
  let r = await sweep();
  check(r.log === 'fetch Refreshing… | draw | check new' && /^ok:Checked: everything is current/.test(r.toasts) && r.second.textContent === 'Check updates' && !r.second.off,
    '"Check updates" fetches the package lists first', r.log + ' / ' + r.toasts);
  r = await sweep({ fails: true });
  check(r.log === 'fetch Refreshing… | check old' && r.toasts === 'err:no internet' && r.first.textContent === 'Check updates' && !r.first.off, 'and claims nothing when they could not be fetched', r.log + ' / ' + r.toasts);
  r = await sweep({ managed: false });
  check(r.log === 'check old' && /^ok:/.test(r.toasts), 'a router whose components are no packages fetches none', r.log);
  r = await sweep({ left: true });
  check(r.log === 'fetch Refreshing…' && !r.toasts, 'a page the reader has left is not drawn over', r.log + ' / ' + r.toasts);
  check(/if \(btn\.isConnected\) route\(\);/.test(functionSource(src, 'updRefreshPackageLists')), 'nor by the button for the lists alone');
  check((src.match(/no_lists: "unchecked"/g) || []).length === 2 && (src.match(/pkg\.state === "catalog_error" \|\| pkg\.state === "no_lists"/g) || []).length === 2, 'a router without lists is not checked yet, no failure');
}

// A package-managed engine that offers NO action must say why it offers none.
//
// The managed branch explains itself for behind / catalog_error / channel_missing / ahead, and fell
// through to silence for "unknown". Reproduced with a binary the package does not list among its
// files — the daemon's own guard against operating on a package that would not act on the binary in
// use, which is what stops a remove taking out the wrong thing. The row then read "Installed as apk
// package sing-box." with no Update, no Remove, no Roll back and not a word about it.
{
  const src = fs.readFileSync('web/dist/page-updater.js', 'utf8');
  const managed = src.slice(src.indexOf('if (managed) {'), src.indexOf('} else if (!installed.present'));

  check(/pkg\.state === "behind"/.test(managed), 'the behind state still offers the update path');
  check(/pkg\.state === "catalog_error"/.test(managed), 'an unreadable catalog still explains itself');
  check(/pkg\.state === "channel_missing"/.test(managed), 'a missing repository still explains itself');
  check(/pkg\.state === "ahead"/.test(managed), 'an ahead package still explains itself');
  // "current": the state pill and the "Installed as" line say it; the row offers Remove and Roll back.
  check(!/pkg\.state === "current"/.test(managed) && /Installed as \{0\} package/.test(managed) && /pmDelegation\(e, pmKind, pkg\.state === "behind" \? "owned" : "managed"\)/.test(managed),
    'an up-to-date package is said once and keeps its Remove and Roll back');
  // The controls themselves, which is the half a sentence cannot stand in for. Every package-owned
  // row gets the delegation box — "owned" when the feed has something newer, "managed" when it does
  // not — and the mode that carries Update is the only one gated on being behind. This is the check
  // that would have caught the original defect: `pmDelegation` had an "owned" mode with Remove and
  // Roll back in it that no call site ever passed.
  check(/pmDelegation\(e, pmKind, pkg\.state === "behind" \? "owned" : "managed"\)/.test(managed),
    'and every package-owned row gets the delegation, not only one with an update waiting');
  const delegation = src.slice(src.indexOf('function pmDelegation'));
  check(/mode === "owned"[\s\S]{0,120}act\(t\("Update"\), "upgrade"\)/.test(delegation),
    'Update is offered only where there is something to update to');
  check(/acts\.appendChild\(act\(t\("Remove"\), "remove"\)\)/.test(delegation) &&
    !/mode === "update"/.test(delegation),
    'Remove is reachable in both owned modes rather than returned past');
  // The case this exists for: anything else with a reason attached must surface that reason.
  check(/else if \(pkg\.error\)/.test(managed),
    'any other state surfaces the daemon reason instead of going quiet');
  check(/No package actions are offered for this one/.test(managed),
    'and names what is missing rather than only why');
  // The reason must be the daemon's sentence, not one invented by the page: the daemon sanitises it
  // (package-manager output can carry private feed URLs), and inventing one here would drift.
  const branch = managed.slice(managed.indexOf('else if (pkg.error)'));
  check(/el\("span", \{\}, pkg\.error\)/.test(branch),
    'the sentence shown is the daemon\'s own', branch.slice(0, 160));
}

// Making a group the default route always asks, and says how bad it is.
//
// Wave 2 (04.12.2026) replaced the old rule "ask only when every member is down". The review clicked
// "Make default route" on a group whose card said "Not working" (a member needs the missing proxy
// core) in two clicks with no warning, and the dashboard then said PROTECTED. Sending EVERYTHING
// unmatched through one group is the riskiest single click on the page, so it is confirmed every
// time; what the question says depends on what is known, and a group that cannot run or whose every
// measured member is down gets the loud (danger) version. Unmeasured members still accuse nothing.
// The way back exists too: unsetDefault returns the route or removes it.
{
  const run = async (health, members, opts = {}) => {
    const asked = [];
    const posted = [];
    const context = vm.createContext({
      t: (s2, ...a) => s2.replace(/\{(\d)\}/g, (_, i) => a[i]),
      healthMap: health,
      state: { profile: { rules: opts.rules || [] } },
      foRunNote: (g) => (opts.coreMissing ? { cls: 'err', text: 'Not running: the proxy core (sing-box) is not installed.' } : null),
      modalConfirm: (q, o) => { asked.push({ q, o: o || {} }); return Promise.resolve(!!opts.accept); },
      api: { post: (u, b) => { posted.push({ u, b }); return Promise.resolve({}); } },
      loadProfile: () => Promise.resolve(), reread: () => Promise.resolve(),
      route: () => {},
      toast: () => {},
      Promise,
    });
    vm.runInContext(`let prevDefaultRoute = null;
${functionSource(app, 'defaultRouteRisk')}
${functionSource(app, 'setDefault')}
globalThis.run = setDefault;`, context);
    await context.run({ id: 'g', name: 'Main', members });
    return { asked, posted };
  };

  const allDown = await run({ a: { state: 'down' }, b: { state: 'down' } }, ['a', 'b']);
  check(allDown.asked.length === 1 && /down right now/.test(allDown.asked[0].q) && allDown.asked[0].o.danger === true,
    'a group with every member down asks, loudly, before becoming the default route', JSON.stringify(allDown.asked));
  check(/ALL unmatched traffic/.test((allDown.asked[0] || {}).q || ''),
    'and the question says what that costs', ((allDown.asked[0] || {}).q || '').slice(0, 90));
  check(allDown.posted.length === 0,
    'declining writes nothing', JSON.stringify(allDown.posted));

  const coreMissing = await run({ a: { state: 'alive' } }, ['a'], { coreMissing: true });
  check(coreMissing.asked.length === 1 && /not installed/.test(coreMissing.asked[0].q) && coreMissing.asked[0].o.danger === true,
    'a group that cannot run (missing core) is named as such even when a member probes alive', JSON.stringify(coreMissing.asked));

  const oneAlive = await run({ a: { state: 'down' }, b: { state: 'alive' } }, ['a', 'b'], { accept: true });
  check(oneAlive.asked.length === 1 && !oneAlive.asked[0].o.danger && /ALL unmatched traffic/.test(oneAlive.asked[0].q),
    'a working group is still confirmed, plainly, with the cost named', JSON.stringify(oneAlive.asked));
  check(oneAlive.posted.length === 1 && oneAlive.posted[0].b.outbound === 'g',
    'and accepting writes the route', JSON.stringify(oneAlive.posted));

  // Unmeasured health is not evidence of failure: a fresh page must not accuse a working group.
  const unmeasured = await run({}, ['a', 'b']);
  check(unmeasured.asked.length === 1 && !/down right now/.test(unmeasured.asked[0].q) && !unmeasured.asked[0].o.danger,
    'unmeasured members do not trigger the warning', JSON.stringify(unmeasured));

  // An existing catch-all is edited in place, never doubled.
  const inPlace = await run({}, ['a'], { accept: true, rules: [{ id: 'catchall', default: true, outbound: 'old' }] });
  check(inPlace.posted.length === 1 && inPlace.posted[0].b.id === 'catchall' && inPlace.posted[0].b.outbound === 'g',
    'the existing default rule is repointed, not joined by a second one', JSON.stringify(inPlace.posted));

  const back = functionSource(app, 'unsetDefault');
  check(/modalConfirm\(/.test(back) && /api\.del\(/.test(back) && /back\.outbound/.test(back),
    'and there is a confirmed way back: return to the previous target or remove the route');
}

// Nothing submitted is not the same answer as nothing found.
//
// The subscription tab answered an empty form with "No connections found." — a report on a search
// that never ran, in the same dialog whose Paste-link tab already distinguishes "The link is empty"
// from "This connection format is not supported". The daemon was not even asked.
{
  const src = fs.readFileSync('web/dist/page-connections.js', 'utf8');
  const fetchHandler = src.slice(src.indexOf('const fetchBtn = el("button"'), src.indexOf('const fetchBtn = el("button"') + 2000);
  check(/Nothing to fetch/.test(fetchHandler),
    'an empty subscription form says nothing was submitted');
  // The guard must come BEFORE the request: the point is not to ask at all.
  const guardAt = fetchHandler.indexOf('Nothing to fetch');
  const postAt = fetchHandler.indexOf('api.post("/api/subscription"');
  check(guardAt > 0 && postAt > 0 && guardAt < postAt,
    'and it refuses before calling the daemon, not after', `guard@${guardAt} post@${postAt}`);
  // Both inputs count: a URL alone or pasted text alone is a real submission.
  check(/!url\.value\.trim\(\) && !ta\.value\.trim\(\)/.test(fetchHandler),
    'either field alone still counts as something to fetch');
  // The button has to come back, or the empty case would disable the form permanently.
  const afterGuard = fetchHandler.slice(guardAt, guardAt + 260);
  check(/b\.disabled = false;/.test(afterGuard),
    'the Fetch button is re-enabled after the refusal', afterGuard.slice(0, 120));
  // "No connections found" must still exist for the case it is actually about.
  check(/No connections found/.test(src),
    'a real search that finds nothing still says so');
}

// "Install with opkg" must not be offered where the feed has no such package.
//
// The daemon already knows: PlanPM does the candidate lookup and the virtual-name resolution, and
// returns `blocked` with the checks it ran. The page drew the button regardless, so the check landed
// AFTER the click — measured on a live Keenetic, which answered "opkg has no package called
// \"sing-box\" and nothing provides it" only once pressed. Of the seven engines this panel knows, the
// test router's feed carries two.
{
  const mk = () => {
    const node = { tag: 'div', attrs: {}, children: [], textContent: '' };
    node.appendChild = (c) => { node.children.push(c); return c; };
    node.remove = () => {};
    Object.defineProperty(node, 'innerHTML', { set(v) { if (v === '') node.children.length = 0; }, get() { return ''; } });
    return node;
  };
  const el = (tag, attrs = {}, ...children) => {
    const node = mk();
    node.tag = tag;
    node.attrs = attrs;
    node.children = children.filter((c) => c != null);
    node.addEventListener = () => {};
    return node;
  };
  const text = (n) => {
    if (n == null) return '';
    if (typeof n !== 'object') return String(n);
    return [n.textContent || '', ...(n.children || []).map(text)].join('');
  };
  const buttons = (n, out = []) => {
    if (n && typeof n === 'object') {
      if (n.tag === 'button') out.push(text(n));
      (n.children || []).forEach((c) => buttons(c, out));
    }
    return out;
  };

  const run = async (planAnswer) => {
    const asked = [];
    const context = vm.createContext({
      el,
      t: (s2, ...a) => s2.replace(/\{(\d)\}/g, (_, i) => a[i]),
      toast: () => {},
      modalConfirm: () => Promise.resolve(true),
      route: () => {},
      api: {
        get: (u) => { asked.push(u); return planAnswer instanceof Error ? Promise.reject(planAnswer) : Promise.resolve(planAnswer); },
        post: () => Promise.resolve({}),
      },
      Promise,
    });
    vm.runInContext(`${functionSource(updater, 'pmDelegation')}\nglobalThis.run = pmDelegation;`, context);
    const box = context.run({ id: 'sing-box', name: 'sing-box' }, 'opkg', 'install');
    await new Promise((r) => setTimeout(r, 0));
    await new Promise((r) => setTimeout(r, 0));
    return { box, asked, labels: buttons(box), body: text(box) };
  };

  // The feed does not carry it: no button, and the reason plus the evidence in its place.
  const blocked = await run({ // the row passes no "needed": nothing here uses the engine
    blocked: 'opkg has no package called "sing-box" and nothing provides it',
    checks: [{ name: 'the feed has this package', ok: false, note: 'nothing provides it' }],
  });
  check(blocked.asked.some((u) => /\/pm\/plan\?action=install/.test(u)),
    'the row asks the daemon whether an install is possible', JSON.stringify(blocked.asked));
  check(!blocked.labels.some((l) => /Install with/.test(l)),
    'a package the feed does not carry gets no install button', JSON.stringify(blocked.labels));
  check(/no package called/.test(blocked.body), 'the reason takes its place', blocked.body.slice(0, 120));
  check(/What was checked/.test(blocked.body), 'with the evidence that used to appear only after clicking');

  // OpenWrt loses its package lists with every boot, and then no package is known. The button stays, and
  // its press fetches the lists before it says what would run.
  const lists = async (fails) => {
    const asked = []; let press = null, have = false;
    const node = (tag, a, ...c) => { const n = el(tag, a, ...c); n.focus = () => {}; n.replaceChildren = (...x) => { n.children = x; }; n.appendChild = x => { n.children.push(x); return x; };
      n.addEventListener = (_, f) => { if (/^Install with/.test(text(n))) press = f; }; return n; };
    const context = vm.createContext({ el: node, t: (s2, ...a) => s2.replace(/\{(\d)\}/g, (_, i) => a[i]), errNode: m => 'said: ' + m, Promise, encodeURIComponent,
      api: { get: async u => { asked.push(u.replace(/^.*\/pm\//, '')); return /refresh/.test(u) ? { argv: ['opkg', 'update'] } : have ? { argv: ['opkg', 'install', 'sing-box'], checks: [] } : { blocked: 'no package', refresh_first: true, checks: [] }; },
        post: async (u, b) => { asked.push(b.argv.join(' ')); if (fails) throw new Error('no internet'); have = true; } } });
    vm.runInContext(`${functionSource(updater, 'updFetchLists')}\n${functionSource(updater, 'pmDelegation')}\nglobalThis.run = pmDelegation;`, context);
    const box = context.run({ id: 'sing-box', name: 'sing-box' }, 'opkg', 'install');
    await box.ready;
    const drawn = text(box);
    await press();
    return { asked: asked.join(' | '), drawn, body: text(box) };
  };
  let ls = await lists();
  check(/Install with opkg/.test(ls.drawn) && !/Not possible/.test(ls.drawn), 'empty package lists do not take the install button away', ls.drawn);
  check(ls.asked === 'plan?action=install | plan?action=install | refresh/plan | opkg update | plan?action=install' && /opkg install sing-box/.test(ls.body), 'its press fetches the lists and goes on to the command', ls.asked + ' ' + ls.body);
  ls = await lists(true);
  check(/said: no internet/.test(ls.body) && !/opkg install/.test(ls.body), 'lists that could not be fetched are said', ls.body);

  // What the start did about a lost or damaged settings file is said once, with the line of a mistake.
  {
    const context = vm.createContext({ el, t: (s2, ...a) => s2.replace(/\{(\d)\}/g, (_, i) => a[i]), fmtStamp: ms => 'day ' + ms / 1000 });
    vm.runInContext(`${functionSource(dashboard, 'restoredCard')}\nglobalThis.card = restoredCard;`, context);
    const said = e => text(context.card([e]));
    check(/a mistake in line 12\).*saved last \(day 5\).*kept: \/x\.damaged/.test(said({ file: 'config.json', why: 'damaged', line: 12, from: 5, aside: '/x.damaged' })), 'a mistake in config.json is said with its line', said({ file: 'config.json', why: 'damaged', line: 12, from: 5, aside: '/x.damaged' }));
    check(/file was empty\).*applied last \(day 7\)/.test(said({ file: 'profile.json', why: 'empty', from: 7 })) && !/kept/.test(said({ file: 'profile.json', why: 'empty', from: 7 })), 'an emptied profile came back from the last Apply');
    check(/file was damaged\), and there was no copy/.test(said({ file: 'profile.json', why: 'damaged' })), 'without a copy the way on is said');
    check(/applied last \(the file was empty\).*Until you press “Review & Apply”.*kill switch stay blocked/.test(said({ file: 'apply-state.json', why: 'empty' })), 'a lost apply record names the way on and what stays blocked');
  }

  // Two commands are not always "the installed build is removed first": a package apk keeps at a file is
  // released and then upgraded, and nothing goes away in between.
  {
    const context = vm.createContext({ el, t: (s2, ...a) => s2.replace(/\{(\d)\}/g, (_, i) => a[i]), fmtBytes: n => n + ' B' });
    vm.runInContext(`${functionSource(updater, 'pmSpaceNote')}\n${functionSource(updater, 'updBareVersion')}\nglobalThis.note = pmSpaceNote; globalThis.bare = updBareVersion;`, context);
    const said = strategy => text(context.note({ strategy, need_bytes: 1, avail_bytes: 2, dir: '/usr/bin', target_version: '9' }));
    check(!/removed first/.test(said('direct')) && /removed first/.test(said('replace')), 'only a plan that removes the build says so', said('direct'));
    check(context.bare('sing-box', 'sing-box 1.12.17') === '1.12.17' && context.bare('sing-box', 'sing-box-extended 2.7.3') === 'sing-box-extended 2.7.3' && context.bare('x', '1.2') === '1.2' && context.bare('x') === '',
      'the version stands without the name of its own row, a fork keeps its name');
  }

  // The feed does carry it: the button appears.
  const ok = await run({ runnable: true, argv: ['opkg', 'install', 'sing-box'], checks: [] });
  check(ok.labels.some((l) => /Install with opkg/.test(l)),
    'an installable package still gets its button', JSON.stringify(ok.labels));

  // The lookup itself failed — a locked package database is not proof of absence, so refusing here
  // would hide a working install behind a transient error.
  const errored = await run(new Error('database is locked'));
  check(errored.labels.some((l) => /Install with opkg/.test(l)),
    'a failed lookup still offers the button rather than refusing on unknown', JSON.stringify(errored.labels));
  check(/could not be checked first/.test(errored.body), 'and says the check did not happen', errored.body.slice(0, 140));
}

// Installing a core used to end at a dead end: the applied plan was compiled while the core was
// absent, so the connections it was installed FOR stayed dark, and the line said "Open Review &
// Apply" — over a panel where nothing was pending (installing a binary changes neither profile nor
// config), so no Apply control existed and there was nothing to click. Measured on a live
// Keenetic: only restarting the daemon fixed it, because a restart converges to the committed
// materialization. The daemon now does that itself on install, so the line reports an OUTCOME.
{
  const el = (tag, attrs = {}, ...children) => ({ tag, attrs, children: children.filter((c) => c != null) });
  const text = (n) => (n == null ? '' : typeof n !== 'object' ? String(n) : (n.children || []).map(text).join(''));
  const context = vm.createContext({ el, t: (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]), noSitesChosen: () => false, profileDirty: false, state: {} });
  vm.runInContext(`${functionSource(updater, 'installedNextStep')}\nglobalThis.run = installedNextStep;`, context);

  // The ordinary case: the daemon converged, so the thing that was dark is carried again.
  const converged = text(context.run(['Frankfurt VLESS', 'encrypted DNS (dns_secure)'], true));
  check(/running/i.test(converged), 'a converged install reports that it is running', converged);
  check(/Frankfurt VLESS/.test(converged) && /encrypted DNS/.test(converged),
    'and names what is carried again rather than saying "something"', converged);
  check(!/Review & Apply/.test(converged),
    'it no longer sends the operator to a control that does not exist', converged);

  // Not converged: the applied plan does not run this engine, so there is a wait — but the line must
  // describe it truthfully instead of pointing at an absent button.
  const waiting = text(context.run(['Frankfurt VLESS'], false));
  check(/next time the configuration is applied/.test(waiting),
    'an install the plan does not yet use says when it starts counting', waiting);
  check(!/Review & Apply/.test(waiting), 'and still points at no phantom control', waiting);

  const anonymous = text(context.run([], false));
  check(/Nothing is waiting on it/.test(anonymous),
    'with no dependents it says so instead of inventing a next step', anonymous);

  // The line must be a ONE-SHOT: it is a fact about the action just taken, not a standing state, and
  // a nag that reappears on every visit is how a page teaches people to stop reading it.
  const src = fs.readFileSync('web/dist/page-updater.js', 'utf8');
  check((src.match(/updJustInstalled = e\.id;/g) || []).length === 2,
    'the direct and the package-manager install path both record which engine was installed',
    String((src.match(/updJustInstalled = e\.id;/g) || []).length));
  check(/updJustInstalled = null;\s*\n\s*updJustConverged = false;/.test(src),
    'the row clears both flags as it renders the line, so it shows once');
  // The outcome has to travel from the daemon's answer, not be assumed by the page.
  check(/updJustConverged = !!r\.converged;/.test(src),
    'the page takes the converge outcome from the daemon response');
}

// Opening Components must not re-ask GitHub for an answer that belongs to the BUILD.
//
// The WayHop row checks itself on every render, and the daemon answers by calling api.github.com.
// For this build the reply is 404 forever (private repository), so the call buys nothing per visit
// and costs the full 20-second timeout on a router where GitHub is unreachable. Only that verdict is
// cached; a live comparison is not, because it changes under the operator's feet.
{
  const src = fs.readFileSync('web/dist/page-updater.js', 'utf8');
  check(/let updSelfNoChannel = null;/.test(src), 'the no-channel verdict has a session cache');
  check(/if \(s\.no_channel\) updSelfNoChannel = s; else updSelfNoChannel = null;/.test(src),
    'only the no-channel verdict is cached, and any other answer clears it');
  check(/const s = \(!force && updSelfNoChannel\) \? updSelfNoChannel : await api\.get\("\/api\/updater\/self"\);/.test(src),
    'the cache is bypassed whenever the caller forces a fresh check');
  // The render must NOT force (that is the visit-cost this removes); every explicit refresh must.
  check(/rec\.check\(\)\.then\(paintUpdVerdict\);/.test(src),
    'the render-time check does not force a network round trip');
  check(/await r\.check\(true\)/.test(src), 'the sweep forces a fresh check');
  check(/await rec\.check\(true\); paintUpdVerdict\(\)/.test(src),
    "the row's own Check updates button forces a fresh check");
}

// The settings index is one searchable list — that is its whole premise, the reason the page dropped
// tabs. So it has to be searchable by what the reader can SEE: the haystack was name + card + section
// + config path, and any word appearing only in a setting's explanation matched nothing. Measured on
// a live router: "dev-no-auth" reported "0 of 26 settings" with that exact word on screen.
{
  const src = fs.readFileSync('web/dist/app.js', 'utf8');
  check(/r\.hay = \(r\.name \+ " " \+ r\.card \+ " " \+ r\.section \+ " " \+ \(r\.meta\.cfg \|\| ""\) \+ " "\s*\n\s*\+ \(r\.node\.textContent \|\| ""\)\)/.test(src),
    "the settings haystack includes each row's own visible text");
  check(/let ok = !q \|\| r\.hay\.includes\(q\);/.test(src),
    'the filter searches that haystack rather than rebuilding a narrower one');
  // Built once at index time, not per keystroke: the rows carry live controls and the list is
  // re-filtered on every character.
  //
  // The window is the WHOLE function, found by its closing brace at column 0. A fixed character
  // budget was the first cut and it broke the moment the function grew: inserting the row sort
  // pushed `const apply` past the slice, and the check reported a regression that had not happened.
  const indexStart = src.indexOf('function settingsIndex(');
  const indexEnd = src.indexOf('\n}\n', indexStart);
  const indexBody = src.slice(indexStart, indexEnd > 0 ? indexEnd : undefined);
  check(indexBody.indexOf('r.hay =') < indexBody.indexOf('const apply = ()'),
    'the haystack is computed while indexing, before the filter closure');
  // textContent, never the control VALUES — a typed password must not be matchable, nor revealed by
  // the fact that it matched.
  check(!/r\.hay[^\n]*settingValueOf/.test(src), 'the haystack never carries a control value');
  // A card child that wraps fields AND other controls (the subscription card's async body) must still
  // reach the "rest of this card" row: filtering out every child that contains a field dropped its Save
  // filter, Refresh now and checkboxes whenever the body was in place before indexing (2 of 3 loads).
  check(/const loose = ch =>/.test(indexBody) && /\|\| loose\(ch\)/.test(indexBody),
    'settingsIndex keeps the loose controls of a child that also wraps fields');
  // "HTTPS" found 0 of 38 settings: its card fills itself after the page was indexed.
  {
    const from = indexBody.indexOf('  const apply = ()'), to = indexBody.indexOf('    sectionHeads.forEach(', from);
    const row = (hay, text) => ({ hay, node: { textContent: text }, el: { style: {} } });
    const rows = [row('account', 'Account'), row('theme', 'Theme')], search = { value: 'HTTPS' };
    const apply = new Function('rows', 'search', 'active', indexBody.slice(from, to) + '\n  return shown; };\n  return apply;')(rows, search, new Set());
    const before = apply();
    rows[0].node.textContent = 'Account Panel HTTPS';
    const filled = apply();
    rows[0].node.textContent = 'Account, saved';
    check(before === 0 && filled === 1 && apply() === 1 && rows[1].el.style.display === 'none'
      && /new MutationObserver\(\(\) => \{ if \(search\.value\) apply\(\); \}\)\.observe\(list, \{ childList: true, subtree: true \}\)/.test(indexBody),
      'a card that fills itself later is found by what it shows, and stays found', [before, filled, apply()].join());
  }
  check(/status\.passwordless\) \{[\s\S]*?panelHTTPSFill\(hs\);[\s\S]*?return;/.test(functionSource(src, 'accountCard')),
    'a panel without a password offers HTTPS too');
}

// Every config path the Settings index claims must exist in the daemon's config struct.
//
// The page answers "is this still the default" by looking a field up by its dotted json path. A path
// that matches nothing does not fail loudly — the row simply reports that it cannot be compared and
// drops out of the filter, which reads like a property of the setting rather than a typo. Measured on
// a live router: "Flow offload" and "Offload devices" pointed at `flow_offload` and
// `flow_offload_devices` while the daemon calls them `offload` and `offload_devices`, so the two
// noisiest performance settings on the page had silently sat out the filter.
{
  const goSrc = fs.readFileSync('internal/config/config.go', 'utf8');
  // Map each Go struct to the json names it declares, and which of those are themselves structs.
  const structs = {};
  for (const m of goSrc.matchAll(/type\s+(\w+)\s+struct\s*\{([\s\S]*?)\n\}/g)) {
    const fields = {};
    for (const f of m[2].matchAll(/^\s*(\w+)\s+([\w\[\]\*\.]+)\s+`[^`]*json:"([^",]+)/gm)) {
      fields[f[3]] = f[2].replace(/^[\[\]\*]+/, '');
    }
    structs[m[1]] = fields;
  }
  check(!!structs.Config && Object.keys(structs.Config).length > 10,
    'the config struct was parsed', String(Object.keys(structs.Config || {}).length));

  const resolves = (path) => {
    let type = 'Config';
    for (const part of path.split('.')) {
      const fields = structs[type];
      if (!fields || !(part in fields)) return false;
      type = fields[part];
    }
    return true;
  };

  const app = fs.readFileSync('web/dist/app.js', 'utf8');
  const metaStart = app.indexOf('const SETTING_META = {');
  const metaBody = app.slice(metaStart, app.indexOf('\n};', metaStart));
  const paths = [...metaBody.matchAll(/cfg:\s*"([^"]+)"/g)].map((m) => m[1]);
  check(paths.length > 8, 'the settings metadata declares config paths', String(paths.length));
  const broken = paths.filter((p) => !resolves(p));
  check(broken.length === 0,
    'every settings config path resolves in internal/config', broken.join(', '));
}

// Two settings must not share a display name.
//
// The settings index keys each row's metadata BY NAME, so a duplicate makes one setting inherit the
// other's config path — and then it is compared against a default that belongs to something else.
// Measured on a live router: the Reliability card holding the Demo-mode checkbox was titled
// "Mode", the routing-mode field is also "Mode", and the checkbox was compared against a
// routing-mode string. It can never match one, so the page reported "not default" for it forever,
// whatever the operator had actually set.
{
  const app = fs.readFileSync('web/dist/app.js', 'utf8');
  const start = app.indexOf('async function renderSettings(');
  check(start > 0, 'renderSettings was located');
  const body = app.slice(start, app.indexOf('\n}\n', app.indexOf('settingsIndex(view', start)));
  // The two things that become a row NAME: a field's label, and a card's title.
  const names = [
    ...[...body.matchAll(/\bfield\(\s*t\("((?:[^"\\]|\\.)*)"/g)].map((m) => m[1]),
    ...[...body.matchAll(/class:\s*"card-title[^"]*"[^)]*\},\s*t\("((?:[^"\\]|\\.)*)"/g)].map((m) => m[1]),
  ];
  check(names.length > 12, 'the settings page declares field and card names', String(names.length));
  const seen = new Map();
  const dupes = [];
  for (const n of names) {
    if (seen.has(n)) dupes.push(n);
    else seen.set(n, true);
  }
  check(dupes.length === 0,
    'no two settings share a display name, which the index keys metadata by',
    [...new Set(dupes)].join(', '));
}

// A depth guarantee must be true for the plane it is offered to.
//
// The Failover card counted every member and printed "N exits deep". For routing lists the KERNEL
// carries, only a member with a real link counts: electMember skips the rest, so a group mixing a
// native tunnel with an engine-carried one has fewer exits than names. Measured on a live
// test router — group-failover [tunnel-a → awg1, proxy-member → socks] reading "2 exits deep" while the
// kernel could elect exactly one — and reproduced on the demo, where the card now adds
// "1 of 3 usable for routing lists".
{
  const src = fs.readFileSync('web/dist/app.js', 'utf8');

  // The fact is the daemon's, not a guess from endpoint shapes in the page.
  check(/failoverState\.kernel_members/.test(src),
    'the card reads the daemon\'s kernel-routable member list');
  // Carried through the loader: dropping it there would leave the card reading undefined forever,
  // which fails silently as "nothing to correct" — the exact defect, restored invisibly.
  const loader = functionSource(src, 'loadFailoverState');
  check(/kernel_members:\s*\(fs && fs\.kernel_members\) \|\| \{\}/.test(loader),
    'loadFailoverState carries the field through', loader.slice(0, 240));
  check(/kernel_members: \{\}/.test(src.slice(src.indexOf('} catch (e) { failoverState'), src.indexOf('} catch (e) { failoverState') + 200)),
    'and resets it when the daemon could not be read, rather than keeping a stale claim');

  // Silent when there is nothing to correct: every member routable, or no kernel table for the group.
  const block = src.slice(src.indexOf('const kernelIDs = (failoverState.kernel_members || {})'),
    src.indexOf('const kernelIDs = (failoverState.kernel_members || {})') + 1400);
  // Against the exits the group reaches (a nested group's members count), as the kernel list does.
  check(/if \(kernelIDs && kernelIDs\.length < foReachedExits\(g\)\.length\)/.test(block),
    'the line appears only where the counts disagree', block.slice(0, 200));
  // The number must count kernel-routable AND up — either half alone is a different, wrong claim.
  // Counted over the kernel's own list, so every id is kernel-routable; the filter keeps those up.
  check(/kernelIDs\.filter\(id => \(healthMap\[id\] \|\| \{\}\)\.state !== "down"\)/.test(block),
    'the count is of members that are both kernel-routable and up');
  // What happens at exhaustion depends on the kill switch, and both branches must exist: without one
  // the traffic stops in the dead tunnel, with one it is dropped even when the tunnel itself is gone.
  check(/g\.kill_switch/.test(block), 'the exhaustion sentence branches on the kill switch');
  check(/their traffic stops/.test(block) && !/t\("[^"]*provider/.test(block) && /traffic is dropped/.test(block),
    'and names both outcomes', block.slice(block.indexOf('kill_switch'), block.indexOf('kill_switch') + 220));
}


// The demo fixture must be in the shape the PRODUCT writes, or every UI gate rehearses a connection
// that could not exist.
//
// seed-demo.mjs carried TLS settings as loose params (security/pbk/sni/fp). Nothing writes that:
// every importer fills endpoint.tls, the sing-box generator reads endpoint.tls and nothing else for
// TLS, and the editor renders from it. Measured on the seeded demo before the fix — the Edit form for
// "Frankfurt VLESS" showed TLS: none with an empty SNI and empty key, and generating from that
// profile produced an outbound with no tls object at all (tls=false, reality=false). A fixture that
// disagrees with the product turns every gate built on it into a rehearsal of the wrong thing.
{
  const seed = fs.readFileSync('scripts/seed-demo.mjs', 'utf8');
  const endpointBlock = seed.slice(seed.indexOf('const endpoints = ['), seed.indexOf('const groups = ['));

  // The Reality connection must declare it structurally.
  check(/tls: \{ enabled: true, type: 'reality'/.test(endpointBlock),
    'the seeded Reality connection carries a structured tls block');
  check(/public_key: '[A-Za-z0-9_-]{43}'/.test(endpointBlock),
    'with a key of the length the validator accepts (43 chars = 32 bytes base64)');

  // TLS-only protocols must not leave their SNI where the generator will not look.
  check(!/params: \{[^}]*\bsni:/.test(endpointBlock),
    'no endpoint hides an SNI in params, where the generator does not read it',
    (endpointBlock.match(/params: \{[^}]*\bsni:[^}]*\}/) || [''])[0].slice(0, 120));
  check(!/params: \{[^}]*\b(security|pbk|fp):/.test(endpointBlock),
    'and none hides reality settings there either',
    (endpointBlock.match(/params: \{[^}]*\b(security|pbk|fp):[^}]*\}/) || [''])[0].slice(0, 120));

  // The uuid/flow/password ARE params — this is a rule about TLS, not a ban on params.
  check(/params: \{ uuid: '[0-9a-f-]+', flow:/.test(endpointBlock),
    'protocol credentials stay in params, which is where the product puts them');

  // An ADOPTED native tunnel must be in the seed, because it is the shape live routers are
  // actually built from — five of five connections on the Keenetic — and it has its own dialog
  // (externalForm), its own save path and the health-target picker inside it. Without one here, none
  // of that is rendered by any gate on any page: it could only be checked by hand on a live router.
  check(/engine: 'external'/.test(endpointBlock),
    'the seed carries an adopted native connection, so externalForm is exercised');
  check(/params: \{ interface: '[a-z0-9-]+'/.test(endpointBlock),
    'and it is bound to an interface, which is what makes it external rather than a blank endpoint');
}


// The manual-copy dialog must name the reason the copy actually failed.
//
// It blamed plain HTTP unconditionally. Over the SSH tunnel this project and the operator both use,
// the panel is served from 127.0.0.1, which the browser treats as a SECURE context: measured with the
// dialog open on the live router, isSecureContext true and navigator.clipboard present, while the
// real refusal was the page not being focused (the browser pane was hidden). That sentence sends
// someone to fix TLS over a problem a click solves, and it is equally wrong for a denied clipboard
// permission. Three causes, three sentences, and only one of them is about HTTP.
{
  const src = fs.readFileSync('web/dist/app.js', 'utf8');
  const reason = functionSource(src, 'copyBlockedReason');

  check(/isSecureContext/.test(reason) && /navigator\.clipboard/.test(reason),
    'the HTTP sentence is gated on the context actually being insecure', reason.slice(0, 200));
  check(/document\.hasFocus\(\)/.test(reason),
    'an unfocused window gets its own sentence');
  check(/clipboard permission/.test(reason),
    'and a refused permission gets a third, rather than inheriting either');

  // Order matters: focus is checked only AFTER the context, so an insecure context still reports the
  // scheme even when the window also happens to be unfocused — the scheme is the blocking cause there.
  const secureAt = reason.indexOf('isSecureContext');
  const focusAt = reason.indexOf('document.hasFocus()');
  check(secureAt > 0 && focusAt > secureAt,
    'the insecure-context case is decided first', `secure@${secureAt} focus@${focusAt}`);

  // The dialog must call it rather than embedding one of the strings itself.
  const dialog = functionSource(src, 'copyManualModal');
  check(/copyBlockedReason\(\)/.test(dialog),
    'the dialog asks for the reason instead of asserting one', dialog.slice(0, 200));
  check(!/runs over plain HTTP/.test(dialog),
    'and no longer carries the unconditional sentence');
}


// The Flight recorder is a live view and must not freeze at page-open.
//
// It rendered once. Measured on a live Keenetic twenty minutes after a daemon restart: the
// card still showed a nine-probe window with "partial" beside all six exits, while /api/health/history
// answered thirty samples with full:true. Navigating away and back replaced 9 cells with 30 and
// dropped every "partial" — so the data path was right and only the refresh was missing. The cost of
// that is not cosmetic: an outage occurring while the page is open never reaches the one card whose
// purpose is to show outages.
{
  const src = fs.readFileSync('web/dist/page-diagnostics.js', 'utf8');
  const card = functionSource(src, 'flightRecorderCard');

  check(/const paint = async \(\)/.test(card),
    'the render is a function that can run more than once', card.slice(0, 200));
  check(/setInterval\(/.test(card) && /FR_REFRESH_MS/.test(card),
    'and it is driven on a timer');
  // The stop condition must be the card leaving the page, not a fixed number of ticks.
  check(/if \(!card\.isConnected\) \{ clearInterval\(iv\); return; \}/.test(card),
    'the timer retires when the card is detached', card.slice(card.indexOf('setInterval'), card.indexOf('setInterval') + 220));
  // A repaint rebuilds the <details>; losing their state under a reader is worse than the staleness.
  check(/rememberDisclosures\(\)/.test(card) && /openBands/.test(card) && /openEvents/.test(card),
    'expanded disclosures survive a repaint');
  check(/d\.open = true/.test(card),
    'and are actually re-opened after the rebuild');

  // Cadence: the probes are ~10s apart, so the floor must not be sub-probe.
  const ms = /const FR_REFRESH_MS = (\d+);/.exec(src);
  check(ms && Number(ms[1]) >= 10000,
    'the refresh is no faster than the probe cadence', ms ? ms[1] : '(not found)');
}


// A latency on the Failover card must say what it was measured against.
//
// The card prints a time per member and marks one CURRENT, which reads as "this is the best exit".
// It is the best exit to the PROBE TARGET, and that is not what the group carries. Measured on the
// operator's router while diagnosing a slow Telegram: the elected member answered the probe in 83 ms
// and reached Telegram in 437 ms, while two other members reached Telegram in 216 and 219 ms. The
// election was working exactly as configured; nothing on the page said what it was optimising for.
{
  const src = fs.readFileSync('web/dist/app.js', 'utf8');
  const note = functionSource(src, 'foProbeNote');

  check(/g\.test && g\.test\.url/.test(note),
    'the note names the group\'s own probe URL', note.slice(0, 200));
  check(/if \(!url\) return null/.test(note),
    'and says nothing when there is no URL to name, rather than inventing the default');
  // The one in use is asked every 10 s and those in reserve in turn, whatever number the group holds.
  check(!/interval/.test(note),
    'no cadence is claimed');
  // The caveat is the whole point: without it the URL is trivia.
  check(/not to the sites this group carries/.test(note),
    'it states that the times are NOT to the traffic this group carries');
  // A selector elects nothing, so it must not claim an election.
  check(!/[Ee]lected/.test(note),
    'nothing is said to be elected by it');

  // Wired into the card, next to the order note.
  check(/foProbeNote\(g\)\);/.test(src),
    'the card renders it');
}


// Choosing a health-check target is a measurement, and it must be measured THROUGH the connection.
//
// The probe decides whether a tunnel counts as alive, and an anycast target answers from the edge
// nearest the EXIT, so it says little about the path to what the tunnel carries. Measured on the
// operator's router: through Exit C, Cloudflare answered in 174 ms and Telegram in 448 ms; through
// the Netherlands the same pair was 144 and 210 ms. So the field offers a shortlist that can be
// ordered by real numbers instead of a default nobody revisits.
//
// The shortlist itself was measured before it shipped: www.kaspi.kz was tried and dropped (718–1961
// ms through the tunnels, unreachable through one) because it is a website, not a probe endpoint.
{
  // These three live in the CONNECTIONS CHUNK, not app.js: every caller is on that page, and together
  // they were ~9 KB gzip of an initial payload that had reached 99% of its budget. Moving them back
  // would silently spend that headroom again, so the location is asserted here alongside the
  // behaviour — and app.js is checked for their ABSENCE rather than trusted to stay clean.
  const app = fs.readFileSync('web/dist/app.js', 'utf8');
  const src = fs.readFileSync('web/dist/page-connections.js', 'utf8');
  for (const name of ['healthTargetPicker', 'manualForm', 'externalForm']) {
    check(!new RegExp('^function ' + name + '\\(', 'm').test(app),
      `${name} stays out of the eagerly-loaded app.js`);
    check(new RegExp('^function ' + name + '\\(', 'm').test(src),
      `${name} is defined in the connections chunk`);
  }
  const picker = functionSource(src, 'healthTargetPicker');

  // Free text must survive: a select would delete the ability to keep a target already relied on.
  check(/setAttribute\("list", "f-health-list"\)/.test(picker),
    'the field stays a text input with a datalist, so any target can still be typed', picker.slice(0, 220));
  check(/el\("datalist"/.test(picker), 'and the shortlist is a datalist');

  // The measurement must go through THIS connection, or the numbers describe the WAN.
  check(/egress: endpointID/.test(picker),
    'each probe is sent through the connection being edited');
  check(/if \(!endpointID\)/.test(picker) && /btn\.disabled = true/.test(picker),
    'and the button is refused for a connection with no id yet, rather than silently measuring the WAN');

  // The daemon answers {reachable, latency_ms}. Reading `ok` made every target read "unreachable" on
  // a router where all six answered — caught on hardware, so it is pinned here.
  check(/r\.reachable != null \? r\.reachable : r\.ok/.test(picker),
    'success is read from the field the daemon actually sends (reachable)', picker.slice(picker.indexOf('reachable'), picker.indexOf('reachable') + 160));
  check(/latency_ms/.test(picker), 'and the latency comes from latency_ms');

  // Sorting: fastest first, and anything without a number sinks rather than sorting as zero.
  check(/\(a\.ms == null\) - \(b\.ms == null\)/.test(picker),
    'targets with no answer sort last instead of first');
  // A failed request is not evidence about the target.
  check(/failed: true/.test(picker) && /not measured/.test(picker),
    'a request that never completed is labelled apart from an unreachable target');

  // The shortlist must be the measured one, not an arbitrary list.
  const cat = src.slice(src.indexOf('const HEALTH_TARGETS = ['), src.indexOf('const HEALTH_TARGETS = [') + 900);
  check(/cp\.cloudflare\.com\/generate_204/.test(cat) && /web\.telegram\.org/.test(cat),
    'the shortlist holds the verified entries');
  check(!/kaspi\.kz/.test(cat),
    'and not the one that measured 718-1961 ms and was rejected');

  // The native-connection dialog is where live routers actually live, and it had no field
  // at all — while the monitor has always read Health.URL for every enabled endpoint.
  const ext = functionSource(src, 'externalForm');
  check(/id: "f-health"/.test(ext), 'an external connection has the health field too', ext.slice(0, 200));
  check(/healthTargetPicker\(health, ep\.id \|\| ""\)/.test(ext), 'with the same measured picker');
  check(/out\.health = \{ url: hv/.test(ext) && /else delete out\.health/.test(ext),
    'and its save path writes the target, and clears it when emptied');
}


// The failover member list is the one screen where ORDER is the configuration, and both of its end
// controls were live-looking and inert: the top row's up arrow and the bottom row's down arrow moved
// nothing, said nothing, and left the operator to guess whether the arrows work at all. move() has
// always guarded on the sibling, so the clicks were harmless - the defect is that they looked like
// actions. Measured on the demo: clicking each left the row order byte-identical with no feedback.
{
  const picker = functionSource(failover, 'memberPicker');
  check(picker.includes('_up.disabled = i === 0'),
    'the top member cannot be moved up, and its arrow says so', picker.slice(0, 120));
  check(picker.includes('_dn.disabled = i === rows.length - 1'),
    'and the bottom member cannot be moved down');
  // Which row sits at an end changes with every move, so a one-time pass would leave the disabled
  // state pinned to whoever happened to start there.
  const move = picker.slice(picker.indexOf('const move ='), picker.indexOf('up.onclick'));
  check(move.includes('syncEnds()'), 'the end state is recomputed after each move', move.slice(0, 160));
  const built = picker.lastIndexOf('syncEnds();');
  check(built > 0 && built < picker.lastIndexOf('return box'),
    'and is applied once when the list is first built');
}

// "Break hardcoded encrypted resolvers" does nothing until "Intercept clients' DNS" is on:
// keeneticPBROptionsFor only passes DNSRejectEncrypted through inside `if p.DNS.Intercept`, so on its
// own the switch stored true and installed no rule - while its own hint promised those clients "fall
// back to plain DNS and are intercepted", which cannot happen without interception. Measured on the
// demo: flipping it alone toasted a plain confirmation and saved intercept_reject_encrypted:true
// against intercept:false.
{
  const dnsSrc = fs.readFileSync('web/dist/page-dns.js', 'utf8');
  const row = functionSource(dnsSrc, 'dnsToggleRow');
  check(row.includes('if (blocked && !dnsState[key])'),
    'a gated switch refuses only the ON direction', row.slice(0, 140));
  // Locking it in the state it should not be in would be a worse trap than the silent no-op.
  check(row.includes('setGateLook(s, !want, blocked)'),
    'and re-reads as unavailable the moment it is switched off, not at the next render');
  check(row.includes('DNS_GATE_KEYS.has(key)'),
    'flipping the gate itself redraws the page so the dependent row stops lying');
  check(dnsSrc.includes('DNS_GATE_KEYS = new Set(["intercept", "serve_clients"'),
    'and interception is the gate the DNS page declares');
  // The dependency has to be declared where the row is built, or the gate above guards nothing.
  check(app.includes('{ key: "intercept", reason: t('),
    'the reject-encrypted row names interception as its gate, with a reason');
}

// The copied diagnostics report is the one artefact meant to be handed to somebody else, so what it
// says was removed has to be what was removed. A MAC is six hex pairs joined by colons, which the
// full-form IPv6 pattern matched first: aa:bb:cc:dd:ee:ff was reported as "[ipv6]". The value was
// hidden either way - the defect is the label, on the page whose whole job is an accurate picture.
{
  const context = vm.createContext({});
  vm.runInContext(functionSource(diagnostics, 'isPrivIP') + ';'
    + functionSource(diagnostics, 'scrubText') + '; globalThis.run = scrubText;', context);
  const scrub = (x) => context.run(x);
  check(scrub('mac aa:bb:cc:dd:ee:ff') === 'mac [mac]',
    'a MAC is reported as a MAC, not as an IPv6 address', scrub('mac aa:bb:cc:dd:ee:ff'));
  // The rule that used to swallow it must still do its own job, in both IPv6 spellings.
  check(scrub('v6 2001:db8::dead:beef') === 'v6 [ipv6]',
    'a compressed IPv6 address is still masked', scrub('v6 2001:db8::dead:beef'));
  check(scrub('v6 2606:4700:4700:1111:2222:3333:4444:5555') === 'v6 [ipv6]',
    'and a full-form one too', scrub('v6 2606:4700:4700:1111:2222:3333:4444:5555'));
  // Unchanged either way: public addresses lose their middle, LAN addresses are kept on purpose.
  check(scrub('exit 203.0.113.45') === 'exit 203.x.x.45', 'a public IPv4 keeps only its ends');
  check(scrub('client 192.168.1.77') === 'client 192.168.1.77', 'a LAN address is kept for debugging');
  check(scrub('id aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee') === 'id [uuid]', 'and a uuid is masked');
  // A server's NAME has no shape to know it by, and an imported connection's id is its address with dashes:
  // both went out in a report the page calls masked.
  vm.runInContext(functionSource(diagnostics, 'maskServers') + '; globalThis.servers = maskServers;', context);
  const eps = [{ server: 'My-Home.example.test' }, { server: '198.51.100.44', tls: { sni: 'front.example.test' } },
    { server: '2001:db8::5', params: { peers: [{ server: 'second.example.test' }] } }, { server: '' }];
  const hidden = context.servers('My-home.example.test down; vless-198-51-100-44-443 (front.example.test) at 198.51.100.44:443; [2001:db8::5]; second.example.test; 198.51.100.4', eps);
  check(hidden === 'server1 down; vless-server2-443 (server3) at server2:443; [server4]; server5; 198.51.100.4', 'a server is hidden by name, by address and in an id', hidden);
  check(context.servers('nothing here', []) === 'nothing here', 'a profile with no servers changes nothing');
  check(/scrubText\(maskServers\(out/.test(functionSource(diagnostics, 'buildReport')), 'the masked report hides the servers');
}

// A daemon started with --listen host:PORT keeps serving that port, while Ports -> Web UI still holds
// the config's value and reconcileListen rewrites Listen's port from that field on the next save.
// Measured while testing: a test router panel launched on 8089 read "Web UI 8088" here, and saving an
// unrelated setting moved the panel to 8088 and took LAN access with it. The number is not wrong - it
// is what the next save will bind - but the page reads as a description of the running daemon.
{
  const sv = functionSource(app, 'renderSettings');
  check(sv.includes('const portDrift = boundPort && uiPort && boundPort !== uiPort'),
    'the settings page compares the port the daemon bound against the one it is about to bind');
  // Wave 5 (UI review cycle 2, B-S2): the notice became a hint that follows the typed value, built
  // from servingPort (boundPort || uiPort), so the wording and the element moved; the facts checked
  // are the same — the port it answers on now is named, beside the port the save will bind.
  check(sv.includes('const servingPort = boundPort || uiPort') && sv.includes('answers on :{0} now. Saving binds it to :{1}'),
    'and says so where the operator can still act on it');
  // The notice has to sit INSIDE the .field: settingsIndex re-renders each field as one row and
  // drops leftover card content that carries no control, so a sibling hint is never seen. This is
  // not a style preference - the first cut put it on the card and it rendered nowhere.
  const ports = sv.slice(sv.indexOf('field(t("Web UI")'), sv.indexOf('field(t("Clash API")'));
  check(ports.includes('uiPortHint'),
    'and it travels inside the Web UI field, which is the only part the settings index keeps', ports.slice(0, 160));
}

// Reachability against a dead host takes about 12 seconds - ping timeout plus the TCP connect -
// and the only sign of life was a greyed button. The Set up button one handler below has always
// said "Working…" for exactly this reason, so the slower of the two buttons in one dialog was the
// silent one. Measured against the fixture's 198.51.100.21: 11.6s to "unreachable".
{
  const srv = fs.readFileSync('web/dist/page-server.js', 'utf8');
  const i = srv.indexOf('checkBtn.addEventListener'), j = srv.indexOf('previewBtn.addEventListener');
  const handler = srv.slice(i, j);
  check(handler.includes('checkBtn.textContent = t("Checking…")'),
    'the reachability button says it is working, not just goes grey', handler.slice(0, 200));
  // Restoring the label matters as much: a button stuck on "Checking…" after the answer arrived
  // reads as a probe that never finished.
  check(handler.includes('checkBtn.textContent = checkLabel'),
    'and puts its own label back when the answer arrives');
}

// Counts that read as their own contradiction. The dashboard said "1 failover groups" beside
// "7 route(s) via a tunnel" on the same line, and a one-member group card said "1 members". The Go
// side already spells out why this matters at countWordLists: a router that writes "1 lists in
// force" invites the reader to doubt the number next to it.
{
  // These pinned the "(s)" form, which was the best answer available when they were written: it at
  // least stopped the dashboard reading "1 failover groups". tn supersedes it — a real singular
  // instead of a parenthesis — so the assertions move with the behaviour rather than holding the
  // page at the older fix.
  check(!app.includes('t("{0} failover groups"') && !app.includes('t("{0} failover group(s)"'),
    'the dashboard no longer writes "1 failover groups", nor fakes it with "(s)"');
  check(app.includes('tn("{0} failover group|{0} failover groups"'),
    'and picks a real form from the count');
  check(app.includes('tn("{0} member|{0} members"'),
    'a one-member group card counts members the same way');
}

// A group is not a proxy. On a live Keenetic, selecting the one group swapped Ping /
// Traceroute / Resolve for a single "Reachability" under "ICMP can't traverse a proxy" - false about
// a group whose five members are all native tunnels, and it withheld two tools that work through the
// elected member. The election is read from the Failover page's own helper so the two screens cannot
// disagree; re-deriving it here is exactly the second opinion this codebase avoids.
{
  const dg = functionSource(diagnostics, 'renderDiagnostics');
  const src = dg || diagnostics;
  check(src.includes('const g = (state.profile.groups || []).find(x => x.id === egress.value)'),
    'the egress resolver looks past endpoints to groups');
  check(src.includes('ifaceOfEndpoint(foElected(g))'),
    'and binds to the interface of the member the group elected, read from foElected');
}

// The Failover card's depth caveat and the group_depth battery row both exist for one hazard: a
// group that reads as a redundant pair while the kernel can only fall to one of its members. Both
// were written from a live test router and neither was rendered by any fixture - /api/failover/
// state answered kernel_members: {} on the demo - so no UI gate had ever drawn either of them.
//
// Two things make it reachable, and both must stay: a group mixing a native tunnel with a
// core-carried one, and a list of plain PREFIXES pointing at that group. Domains alone would not do
// it, because the resolver carries those and the kernel compiles no table for the group.
{
  const seed = fs.readFileSync('scripts/seed-demo.mjs', 'utf8');
  check(seed.includes("id: 'seed-grp-mixed'"),
    'the demo seeds a group the kernel routes with one member it cannot elect');
  check(seed.includes("members: ['seed-ext-awg', 'seed-hy2-nl']"),
    'and that group mixes a native tunnel with a core-carried one');
  check(seed.includes("outbound: 'seed-grp-mixed'") && seed.includes("'203.0.113.0/24'"),
    'and a prefix list points at it, which is what makes the kernel compile its table');
}

// A device-group member that is not a 6-byte MAC was filed as an IP whatever it was: typing
// "not-a-device" added a chip, the field said nothing, and only Save came back with the server's
// "invalid IP/CIDR". Measured on the demo. The rule is checkable where it is typed, and the
// connection dialog already marks a bad Reality key that way instead of waiting for the save.
//
// The address check is deliberately permissive about IPv6 - any hex-and-colon form passes - because
// rejecting an address the router would have accepted is the worse failure, and the server stays
// the authority either way. Both directions are pinned below.
{
  const context = vm.createContext({});
  const routing = fs.readFileSync('web/dist/page-routing.js', 'utf8');
  const body = routing.slice(routing.indexOf('const looksLikeAddress ='), routing.indexOf('const addManual ='));
  check(body.length > 0, 'the device-member address check is present at all');
  vm.runInContext(body + '; globalThis.ok = looksLikeAddress;', context);
  for (const good of ['192.168.1.5', '10.0.0.0/8', '2001:db8::1', 'fe80::1/64', '::1']) {
    check(context.ok(good), 'a real address is accepted where it is typed: ' + good);
  }
  for (const bad of ['not-a-device', '999.1.1.1', '192.168.1.5/99', 'hello world', '']) {
    check(!context.ok(bad), 'and a non-address is refused before the save: ' + JSON.stringify(bad));
  }
  // The MAC branch must keep matching what the server accepts: a 6-byte EUI-48 and nothing longer,
  // because the kernel planes render ether saddr and a longer address fails the whole apply.
  check(routing.includes('([:-][0-9a-fA-F]{2}){5}'),
    'the MAC shape stays the 6-byte one the kernel plane can render');
}

// rlUniqueId promises an id unique across the whole profile, and device groups were not in the set
// it checked - while the device-group dialog mints its id with that very function. Measured on the
// demo: a second device group named "Kids devices" produced ONE group at rl-kids-devices holding
// only the second device, the first group's member silently gone. A routing list scoped to it then
// applies to a different set of devices than the operator configured.
{
  const context = vm.createContext({ state: { profile: {
    endpoints: [{ id: 'e' }], groups: [{ id: 'g' }], rules: [{ id: 'r' }],
    routing_lists: [{ id: 'rl-work' }], device_groups: [{ id: 'rl-kids-devices' }] } } });
  vm.runInContext(functionSource(app, 'rlUniqueId') + '; globalThis.uid = rlUniqueId;', context);
  check(context.uid('rl-kids-devices') !== 'rl-kids-devices',
    'a new id never lands on an existing device group', context.uid('rl-kids-devices'));
  // The four it always covered must stay covered.
  for (const taken of ['e', 'g', 'r', 'rl-work']) {
    check(context.uid(taken) !== taken, 'and still never lands on an existing ' + taken);
  }
  check(context.uid('rl-fresh') === 'rl-fresh',
    'while a free id is handed back unchanged');
}


// A detected native tunnel must be identified by the name the ROUTER gives it. The row rendered
// [iface, type, public_key], and on the KeeneticOS discovery path there is no public key at all —
// `ndmc show interface` does not expose one — so every row collapsed to "<iface> · <type>".
// Measured on a live Keenetic: /api/vpn/discover returned name "LanAccessTunnel" for nwg2
// (and five more named WgProvider_*), the page showed "nwg2 · amneziawg", and that row is the
// Adopt button — he had to guess which of six tunnels he was adding. The daemon already knew: adopt
// names the created endpoint with that very string.
{
  const row = diagnostics.slice(diagnostics.indexOf('const parts = [v.iface'), diagnostics.indexOf('const parts = [v.iface') + 90);
  check(row.includes('v.name'),
    'the detected-tunnel row identifies the tunnel by the name the router gives it', row.trim());
  check(!/const parts = \[v\.iface, v\.type, v\.public_key\]/.test(diagnostics),
    'and does not fall back to the key as the sole identity, which is empty on the KeeneticOS path');
}


// An install that did not happen must not report itself as one. Demo mode's package manager returns
// the command it WOULD have run and changes nothing on purpose ("so nobody reads the output as a
// real install"), but the page had only the HTTP status to go on and rendered the same "Installed."
// block as a real install. Measured on the demo: pressing Run it under `apk add sing-box` produced
// "Installed. ... will use it the next time the configuration is applied" directly above a State
// column reading "not installed", with the toast for the same click saying nothing was installed.
{
  check(updater.includes("installedNextStep(usedBy, converged, demo)"),
    'the after-install block is told whether the install was simulated');
  // Both install paths must carry it, and an earlier version of this check passed while the
  // package-manager path had lost it — the string still existed on the version-install path below.
  const pmLine = updater.split('\n').find(l => l.includes('mode === "install"') && l.includes('updJustInstalled')) || '';
  check(pmLine.includes('updJustDemo = !!r.demo'),
    'the package-manager path takes it from the daemon rather than parsing the manager output', pmLine.trim());
  check((updater.match(/updJustDemo = !!r.demo/g) || []).length === 2,
    'and so does the version-install path — both report the same outcome');
  const fn = functionSource(updater, 'installedNextStep');
  const demoBranch = fn.indexOf('if (demo)');
  check(demoBranch > 0 && demoBranch < fn.indexOf('t("Installed.")'),
    'and answers the simulated case before it can claim "Installed."');
}


// The kernel band counts out of the members the KERNEL can elect, not out of every name in the
// group. This block exists precisely because "a group mixing a native tunnel with an engine-carried
// one has fewer exits than names" — and it printed members.length as the denominator, the number it
// was written to correct. Measured on the demo: "Mixed depth (native + proxy)" holds one native
// tunnel (down) and one Hysteria2 exit, and the card read "0 of 2 usable for routing lists" — which
// reads as "both are down right now" when one of them can never carry a kernel-routed list at all.
{
  // Anchored on the placeholder form, which appears only in the call — the prose above says the
  // same words and a plain-text search lands in this comment instead.
  const i = app.indexOf('{0} of {1} usable for routing lists');
  const line = app.slice(i, app.indexOf(')', i) + 1);
  check(line.includes('kernelIDs.length'),
    'the kernel band counts out of the kernel-electable members', line.trim());
  check(!line.includes('members.length'),
    'and not out of every member, which is the count this band exists to correct');
}


// The chain's guess and the card's own order note must state ONE rule. foOrderNote already tells the
// operator that a fallback group the core elects "keeps the fastest working member and uses your
// order only as a tiebreak"; foElection guessed by strict order regardless, so the same card said
// both. Measured on the demo with a fallback of three core-carried exits deliberately ordered
// against their latency: the note said fastest-wins while the chain named "#1 current Oslo
// Trojan 87 ms" with Frankfurt VLESS alive at 40 ms. The split case (kernel carries some lists) is
// excluded on purpose — there the kernel does walk the order.
{
  const fn = functionSource(app, 'foElection');
  check(fn.includes('coreElectsAlone'),
    'the election guess asks whether the core alone elects this group');
  check(fn.includes('foGroupNeedsCore(g)') && fn.includes('!g.managed'),
    'and that question is the same one the order note branches on (needs core, unmanaged)');
  check(fn.includes('kernel_members') && fn.includes('.length'),
    'and leaves the split group on its order guess, where the kernel really walks the list');
  const guardAt = fn.indexOf('coreElectsAlone)');
  const firstAt = fn.indexOf('const first =');
  check(guardAt > 0 && firstAt > guardAt,
    'the order walk runs only after that question is answered');
}


// A target the provider blocks is not a broken uplink. The reachability table's closing note fired
// on "WAN (direct) failed" alone and said "the router itself can't reach this target; check the
// uplink/DNS" — advice contradicted by the same table directly above it. Measured on a live
// Keenetic asking about youtube.com: WAN unreachable, five native tunnels AND the group reachable at
// 291-641 ms, and the page sent the operator to check an uplink the operator's own six successful probes had exercised.
// The word "too" says what the sentence was for: the run where everything failed.
{
  const seg = functionSource(diagnostics, 'renderReachMatrix').split('const wan = rows.find(x => x.egress === "direct")')[1] || '';
  check(seg.includes('const tunnelsReach = rows.some(x => x.egress !== "direct" && x.reachable);'),
    'the WAN-failed note asks whether any exit reached the target');
  // The BRANCH, not the order of two strings in the file: inverting the ternary leaves both
  // sentences exactly where they were and swaps what the operator is told.
  const blockedAt = seg.indexOf('? t("The direct path');
  const guard = seg.slice(Math.max(0, blockedAt - 40), blockedAt).trim();
  check(blockedAt > 0 && guard.endsWith('tunnelsReach') && !guard.endsWith('!tunnelsReach'),
    'and gives the blocked-target sentence when an exit DID reach it', guard);
  check(seg.indexOf('check the uplink/DNS') > blockedAt,
    'leaving the broken-uplink sentence for the run where nothing reached it');
  check(/tunnelsReach ? ""/.test(seg) || seg.includes('(tunnelsReach ? "" : ";color:var(--warn)")'),
    'and does not colour the ordinary blocked-target case as a fault');
}


// "one tool, one exit" was true of three of the four tools listed. Ping and traceroute take the
// selected egress (-I/-i); the DNS lookup resolves through the router's own resolver whatever is
// picked, so listing it among them made an answer from the WAN read as an answer from a tunnel.
// Measured on a live Keenetic with the egress set to WgProvider_Malta. The daemon now
// says so per run (see TestDNSToolSaysItIgnoresTheExit); the header must not undo that.
{
  const i = diagnostics.indexOf('Advanced — one tool, one exit');
  check(i > 0, 'the Advanced tools section still exists');
  const header = diagnostics.slice(i, i + 200);
  check(!header.includes('traceroute · DNS ·'),
    'the header does not list DNS among the tools that take the selected exit', header.slice(0, 110));
  check(header.includes("DNS answers from the router"),
    'and says where the DNS answer does come from');
}


// Scan's report names things the way the operator named them. Two literals in one renderer said
// otherwise, both measured on a live Keenetic:
//   • a device with no DHCP lease name rendered as "(192.168.88.11)" — parentheses wrapped around the
//     only thing present, which reads as a name that failed to load. All three devices Scan found
//     there are nameless, so every heading was bracketed.
//   • the exit badge printed the raw outbound tag: "via grp-primary", while the Failover page
//     calls that same group "Primary group". nameOf() resolves endpoint or group and falls back to
//     the id, so a stale tag still renders something.
{
  const fn = functionSource(diagnostics, 'renderClientDests');
  check(!fn.includes('(c.name ? c.name + " " : "") + "(" + c.ip + ")"'),
    'a nameless device is not wrapped in empty parentheses');
  check(fn.includes('c.name ? c.name + " (" + c.ip + ")" : c.ip'),
    'and renders as its bare address');
  check(fn.includes('nameOf(d.exit)'),
    'the exit badge names the exit the way the operator named it');
  check(!fn.includes(String.fromCharCode(34) + 'via {0}' + String.fromCharCode(34) + ', d.exit || '),
    'and no longer prints the raw outbound tag');
}


// The Routing page states the precedence for BOTH planes, not just the one that reads a rule list.
// "Evaluated top to bottom: the first list that matches wins" is true of the core; the kernel plane
// sorts zones (blocks last, then by NAME) and emits one non-terminating mark each, so an overlap
// takes the LAST zone emitted — see orderZonesForEmit and TestZoneOrderIsNotTheOperatorOrder.
// Measured on a live Keenetic: panel order Telegram, Antifilter, Meta, Twitter, Re:filter,
// TeamViewer, GitHub; mangle chain alphabetical. Both sentences must actually reach the card — the
// first attempt passed the second one as a second argument to appendChild, which takes one, so it
// rendered nowhere and no gate noticed.
{
  const notes = app.split('class: "hint rl-order-note"').length - 1;
  check(notes === 2, 'the Routing order note covers both planes', notes + ' note(s)');
  const appended = app.split('card.appendChild(el("div", { class: "hint rl-order-note"').length - 1;
  check(appended === 2, 'and each one is appended by its own call, not passed as a spare argument');
  // Precedence since the live Cloudflare leak (kill switch audit / precedence): direct, tunnels,
  // kill-switched tunnels, blocks.
  check(app.includes('direct yields to a tunnel') && app.includes('everything to a block'),
    'the kernel sentence names what actually decides an overlap there');
}


// A chain written beside the main config's upstreams landed behind them: measured on a live Keenetic,
// server=1.1.1.1 in /opt/etc/dnsmasq.conf answered every lookup in plaintext while the panel could only
// preview a file in the conf-dir. So KeeneticOS now writes the chain, and the page must say what that
// write moves aside before it happens. The profile's DNS plane reads as though it answers clients, so
// the page must also lead with who really does.
{
  check(dns.includes('function dnsPlaneNotice(nat)'), 'the DNS page can say who answers clients');
  check(app.indexOf('dnsPlaneNotice(nat)') > 0 && app.indexOf('dnsPlaneNotice(nat)') < app.indexOf('dnsQueryPath(nat,'),
    'and it says so above the query path, not under it');
  check(dns.includes('nat.answering.process'), 'the query path names the program that really answers devices');
  // What the card says of each chain. dnsmasq pointed at WayHop's own resolver, as Review advises, read as
  // "in plaintext, and your provider can read them"; and a router without sing-box read of sing-box's lookups.
  const said = (nat, nativeOnly, extra) => {
    const context = vm.createContext({ document: undefined, state: { health: {} }, isNativeOnly: () => nativeOnly, setTimeout: () => 0, errNode: x => x,
      dnsState: { ...extra, final: 'cf', servers: [{ tag: 'cf', type: 'https', server: '192.0.2.53', detour: 'tun-a' }] }, DNS_ENC_TYPES: ['https', 'tls'], DNS_NET_TYPES: ['https', 'tls', 'udp'],
      nameOf: x => x, ufShort: x => x, t: (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]),
      el: (tag, attrs, ...kids) => ({ text: kids.flat().map(k => (k && k.text) || k || '').join(' ') }) });
    vm.runInContext(['dnsOwnUpstream', 'dnsForwardStand', 'dnsForwardNote', 'dnsPlaneNotice', 'dnsPathSteps'].map(f => functionSource(dns, f)).join(';') + '; globalThis.run = (n) => [dnsPlaneNotice(n).text, dnsPathSteps(n).text];', context);
    return context.run(Object.assign({ available: true, answering: { plane: 'native', process: 'dnsmasq' } }, nat));
  };
  const own = { kind: 'local', address: '127.0.0.1', port: 5353 }, home = { configured: true, listening: true, port: 5353 };
  let [card, steps] = said({ native: { resolvers: [own] }, serve_clients: home }, true);
  check(/asks WayHop's resolver/.test(card) && !/plaintext|provider can read/.test(card), 'dnsmasq pointed at WayHop is no leak', card);
  check(/dnsmasq → WayHop/.test(steps) && /192\.0\.2\.53 · encrypted/.test(steps) && /tun-a/.test(steps), 'and the path goes on through its default resolver', steps);
  [card] = said({ native: { resolvers: [own] }, serve_clients: { configured: true, listening: false, port: 5353 } }, true);
  check(/does not answer now/.test(card), 'unless that resolver is silent, which is said', card);
  [card, steps] = said({ native: { resolvers: [{ kind: 'local', address: '127.0.0.1', port: 5335 }] }, serve_clients: home }, true);
  check(/another program on this router \(127\.0\.0\.1#5335\)/.test(card) && !/in plaintext/.test(card) && !/provider's line/.test(steps), 'another program on the router is called that', card + ' | ' + steps);
  check(/belong to WayHop's own resolver, and dnsmasq does not ask it/.test(card), 'and the page says that nobody asks WayHop there', card);
  [card] = said({ native: { resolvers: [{ kind: 'plain', address: '192.0.2.7' }] }, serve_clients: { configured: false, port: 5353 } }, true);
  check(/are not used: sing-box does not run here/.test(card) && /192\.0\.2\.7 in plaintext/.test(card), 'without sing-box and without clients the resolvers serve nobody; a real leak is still named', card);
  [card] = said({ native: { resolvers: [{ kind: 'plain', address: '192.0.2.7' }] }, serve_clients: home }, false);
  check(/belong to sing-box and serve only its own lookups/.test(card), 'with sing-box they are its own', card);
  // WayHop connects the router's DNS itself: the button, what waits for Apply, what is being tried.
  const plainUp = { native: { resolvers: [{ kind: 'plain', address: '192.0.2.7' }] }, serve_clients: home };
  const fwd = (rf, state) => said(Object.assign({ router_forward: rf }, plainUp), true, state)[0];
  check(/Let WayHop connect it/.test(fwd({ wanted: false, on: false })), 'the card that says nobody asks WayHop offers to connect dnsmasq');
  check(/connects the router's DNS after Apply/.test(fwd({ wanted: false, on: false }, { forward_router: true })), 'chosen and not applied says so');
  check(/Connecting…/.test(fwd({ wanted: true, on: false })), 'applied and not there yet says that it is under way');
  check(/tries again by itself:\s+no answer/.test(fwd({ wanted: true, on: false, error: 'no answer' })), 'a failure gives its reason');
  check(!/connect/i.test(said({ native: { resolvers: [own] }, serve_clients: home, router_forward: { wanted: true, on: true } }, true)[0]), 'connected needs no note');
  check(!/connect/i.test(said(plainUp, true)[0]), 'and no button where WayHop cannot connect it');
  // The page follows the daemon both ways: taken away after an Apply, the forward stayed "Done" on it.
  const redraws = async (drawn, now) => {
    let times = 0; const later = [];
    const rows = [], ctx = vm.createContext({ t: x => x, route: () => { times++; }, api: { get: async () => ({ router_forward: now }) }, setTimeout: f => { later.push(f); },
      dnsToggleRow: () => { const a = {}, r = { isConnected: true, setAttribute: (k, v) => { a[k] = v; }, getAttribute: k => a[k] }; rows.push(r); return r; },
      document: { querySelector: q => (q === '[data-dns-fwd]' ? rows.find(r => r.getAttribute('data-dns-fwd') != null) : null) } });
    vm.runInContext('let dnsWithoutTunnel;' + ['dnsForwardStand', 'dnsServeRows'].map(f => functionSource(dns, f)).join(';') + ';' + dns.slice(dns.indexOf('async function dnsForwardLook'), dns.indexOf('function dnsToggleRow')) + '; globalThis.run = async (n) => { dnsServeRows(n); await dnsForwardLook(); };', ctx);
    await ctx.run({ router_forward: drawn }); if (later.length !== (drawn.on === drawn.wanted ? 0 : 1)) times = 'timer';
    return times;
  };
  const onNow = { wanted: true, on: true }, going = { wanted: false, on: true }, offNow = { wanted: false, on: false };
  check((await Promise.all([redraws(onNow, going), redraws(going, offNow), redraws(offNow, onNow), redraws(onNow, onNow)])).join() === '1,1,1,0', "the page redraws when the router's DNS was connected or let go");
  check(dns.includes('function dnsChainEditor(card, chain'), 'KeeneticOS gets an editor, not a preview');
  check(!dns.includes('function mainConfUpstreams(nat)'), 'the old caveat about a second copy is gone with that write');
  const review = dns.indexOf('api.post("/api/dns/native/chain/plan"');
  const write = dns.indexOf('api.post("/api/dns/native/chain", body)');
  check(review > 0 && write > review, 'the daemon reviews the chain before anything is written');
  check(dns.includes('plan.moved') && dns.indexOf('plan.moved') < write, 'and the review names what leaves the main config');
  check(dns.includes('rep.rolled_back'), 'a failed write says whether the router was put back');
  check(dns.includes('"@" + r.iface'), 'a binding the profile does not know stays offered, so an edit cannot drop it');
}


// A list's feeds follow its download path, so the Routing page has to say when they cannot: held back by
// a path that is down, or on the provider because the connection has no link to bind to.
{
  check(app.includes('(!s.ok && s.error) || s.note'), 'the Routing row shows the note about where its feed leaves');
  const routing = fs.readFileSync('web/dist/page-routing.js', 'utf8');
  check(routing.includes('never falls to your provider'), 'and the list form states the fallback rule');
}


// A verdict that took 12 seconds to obtain must not expire. The reachability probe reported ONLY
// through a toast: the code's own comment records the measurement — 11.6s to "unreachable" against a
// dead host — and a wait that long is exactly when the operator looks away. Measured on the demo
// against 203.0.113.10: press, wait, and the dialog holds nothing about whether the host answered.
// The toast stays (page-level, survives a re-render); the dialog now keeps the same sentence.
{
  check(server.includes('const checkOut ='),
    'the reachability dialog has somewhere to keep its answer');
  check(server.includes('checkOut, ') || server.includes(', checkOut)'),
    'and that element is actually mounted in the dialog');
  const fn = server.slice(server.indexOf('checkBtn.addEventListener'), server.indexOf('previewBtn.addEventListener'));
  check(fn.includes('checkOut.textContent = verdict'),
    'the verdict is written to it, not only toasted');
  check(fn.includes('checkOut.textContent = e.message') || fn.includes('checkOut.replaceChildren(errNode(e.message))'),
    'and so is a failure, which is the case most worth not losing');
  // Wave 4 (S-02, S-06): the wait counts up and has a deadline with its own verdict, and the answer
  // has ONE channel — the line in the dialog; the toast that repeated it is gone.
  check((fn.match(/const verdict =/g) || []).length === 1 && !fn.includes('toast(verdict,'),
    'the verdict is composed once and shown in the dialog only');
  check(/CHECK_DEADLINE_MS/.test(fn) && /setInterval\(tick, 1000\)/.test(fn) && /clearInterval\(timer\)/.test(fn),
    'the wait shows its seconds and ends at a deadline with a verdict');
}


// A field that edits PART of a config value must be compared against the same part. The Listen host
// row edits the host half of cfg.listen ("" = all interfaces; the port lives under Ports → Web UI)
// and the badge compared it against the whole "host:port" default. Measured on a live
// Keenetic: /api/config/defaults listen ":8088", /api/config listen ":8088" — untouched — and the
// row still read "not default", with a tooltip saying "Default is :8088" over a field where that
// string is not a valid entry.
{
  check(app.includes('function hostOfListen(v)'),
    'the host half of a listen string is one shared projection');
  check(app.includes('"Listen host": { cfg: "listen", project: hostOfListen'),
    'and the Listen host row declares that its field edits that projection');
  check(app.includes('const projected = meta.project ? meta.project(d) : d;'),
    'the default is put through the same projection before the comparison');
  const fieldUse = app.indexOf('const listenHost = hostOfListen(cfg.listen);');
  check(fieldUse > 0,
    'and the field itself uses it too, so the two cannot drift apart');
}


// A conntrack egress tag names an endpoint OR a group, and exitLabel looked up only endpoints — so
// every connection a failover group carried printed its raw tag. Measured on a live
// Keenetic: the Dashboard's Live connections summary read "grp-primary 94.0 MB" while the
// Routing lists card on the same page called that group "Primary group". Both call sites — the
// per-connection "via X" and the per-egress byte summary — go through this one function.
{
  // Executed, not grepped: endpoint, group, access policy, and the labels the daemon builds for a
  // table the elector owns, "<group> (<iface>)" and "list:<id> (<iface>)" (review F10), which read raw.
  const from = app.indexOf('const plainNameOf = ');
  const to = app.indexOf('/* ---------- formatting');
  const state = { profile: { groups: [{ id: 'grp-awg31', name: 'AWG31' }], routing_lists: [{ id: 'telegram', name: 'Telegram' }] },
    ndmPolicies: [] };
  const ctx = { state, t: (x) => x, findEndpoint: (id) => (id === 'nl1' ? { name: 'Netherlands' } : undefined),
    findGroup: (id) => state.profile.groups.find((g) => g.id === id) };
  vm.createContext(ctx);
  vm.runInContext(app.slice(from, to) + ';' + functionSource(app, 'exitLabel') + ';' + functionSource(dashboard, 'exitsSummary') +
    ';globalThis.__x = { nameOf, exitLabel, exitsSummary };', ctx);
  const { exitLabel, exitsSummary } = ctx.__x;
  ctx.fmtBytes = (n) => String(n);
  const cases = [['nl1', 'Netherlands'], ['grp-awg31', 'AWG31'], ['grp-awg31 (nwg5)', 'AWG31 (nwg5)'],
    ['list:telegram (nwg5)', 'Telegram (nwg5)'], ['list:telegram', 'Telegram'], ['gone', 'gone'], ['direct', 'direct']];
  for (const [inp, want] of cases) {
    const got = exitLabel(inp);
    check(got === want, `exitLabel(${JSON.stringify(inp)}) reads ${JSON.stringify(want)}`, got);
  }
  const sum = exitsSummary({ 'grp-awg31 (nwg4)': 5, 'grp-awg31 (nwg5)': 7, direct: 3 });
  check(sum.startsWith('AWG31 12'), 'the byte summary keeps one total per group across switches', sum);
  // Both consumers must keep going through it: the summary line is where the id was actually seen.
  check((app + dashboard).split('exitLabel(').length - 1 >= 3,
    'the per-connection row and the byte summary both use it');
}


// "Ask the router" accepts a pasted log — including ONE line, which is how people actually ask: they
// copy the single line that looks wrong. The paste test only caught multi-line or >160-char input,
// so an 84-character sing-box FATAL fell through every branch and the answer was "could not tell
// what this is", followed by advice to "…paste a log". Measured on a live Keenetic with
// "2026-08-20 07:11:02 FATAL start service: configure tun interface: invalid argument" — a line the
// knowledge base has an entry for.
{
  const priv = diagnostics.slice(diagnostics.indexOf('function isPrivateIPv4'), diagnostics.indexOf('// askRun answers'));
  const cls = diagnostics.slice(diagnostics.indexOf('function looksLikeLogLine'), diagnostics.indexOf('// ── Flight recorder'));
  const ctx = vm.createContext({ state: { profile: {
    endpoints: [{ id: 'e1', name: 'Frankfurt VLESS' }], groups: [{ id: 'g1', name: 'Primary group' }] } } });
  vm.runInContext(priv + cls + ';globalThis.k = (q) => (askClassify(q) || {}).kind;', ctx);
  const k = ctx.k;
  check(k('2026-08-20 07:11:02 FATAL start service: configure tun interface: invalid argument') === 'log',
    'a single timestamped FATAL line is read as a log');
  check(k('+0000 2026-08-20 06:24:54 WARN inbound/tun[tun-in]: enable offload') === 'log',
    "and so is the router's own \"+0000 <date>\" log form");
  check(k('ERROR outbound/vless: dial failed') === 'log',
    'and a line that leads with a severity token');
  // The narrow shape matters as much as the wide one: these must NOT become logs.
  check(k('error.example.com') === 'domain', 'a domain containing a severity word stays a domain');
  check(k('Frankfurt VLESS') === 'exit', 'an exit name with a space stays an exit');
  check(k('192.168.88.20') === 'device', 'a LAN address stays a device');
  check(k('INFO') === 'unknown', 'a bare word is a name, not a log line');
  // The whitespace guard is what makes that true of a token that DOES carry the severity shape:
  // "ERROR:" is one word, and reading it as a log would run the analyzer over a single token.
  check(k('ERROR:') === 'unknown', 'including one that ends in a colon');
  // QA-221: the server setup steps named a protocol in English beside its translated option.
  {
    const srv = fs.readFileSync('web/dist/page-server.js', 'utf8');
    const pat = srv.slice(srv.indexOf('const SJ_PATTERNS = ['), srv.indexOf('const SJ_HINT_KEY'));
    const fn = srv.slice(srv.indexOf('function sjText(s)'), srv.indexOf('// sjHint:'));
    const tr = { 'Installing {0}': 'Установка {0}', 'Link: {0}': 'Ссылка: {0}', 'MTProto (Telegram proxy)': 'MTProto (прокси для Telegram)', 'simulated': 'имитация' };
    const sj = new Function('L', 't', pat + fn + '; return sjText;')(s => s, (s, ...a) => (tr[s] || s).replace(/\{(\d)\}/g, (_, i) => a[+i]));
    check(sj('Install AmneziaWG + MTProto (Telegram proxy)') === 'Установка AmneziaWG + MTProto (прокси для Telegram)'
      && sj('Link: MTProto (Telegram proxy) (simulated)') === 'Ссылка: MTProto (прокси для Telegram) (имитация)'
      && sj('Connect to 198.51.100.77') === 'Connect to 198.51.100.77',
      'a setup step names each protocol as the picker does, translated; an address stays as it is');
  }
  // QA-222: after a set-up by password the server card said "Password login: not checked" beside
  // "signed in for this session".
  {
    const srv = fs.readFileSync('web/dist/page-server.js', 'utf8');
    const fn = srv.slice(srv.indexOf('function serverAccessPasswordOK(sv)'), srv.indexOf('function serverAccessLine(sv)'));
    const mk = (res, ses) => new Function('serverAccessResult', 'sshSession', 'sshSessionKey', fn + '; return serverAccessPasswordOK;')(
      new Map(res ? [['k', res]] : []), new Map(ses ? [['k', ses]] : []), () => 'k')({});
    check(mk(null, { verified: true, mode: 'password' }) === true && mk(null, { verified: true, mode: 'key' }) === false
      && mk(null, { mode: 'password' }) === false && mk({ ok: false, mode: 'password' }, { verified: true, mode: 'password' }) === false
      && mk({ ok: true, mode: 'password' }, null) === true,
      'a sign-in by password that a job accepted settles "Password login"; a failed later check still wins');
    // QA-224: an IPv6 server read "root@2001:db8::5:22", the port lost in the address.
    check(srv.includes('(sv.user || "root") + "@" + hostPort(sv.host, sv.port || 22)') && srv.includes('t("Checking {0}:{1}… {2} s", hostPort(cr.host), cr.port,'),
      'a server address is shown with an IPv6 host in brackets before its port');
    // QA-223: the server card behind the set-up and key dialogs kept its old state until the page was
    // opened again, and Check access redrew it with route(), which closed its own dialog and the
    // "Secure it" it had just offered. One card is redrawn in place; no server dialog calls route()
    // on success any more.
    check(srv.includes('if (v.ok) { c.remember(); serverCardRedraw(sv); }') && srv.includes('keyFile = v.result.filename || "wr-key";\n          c.remember(); serverCardRedraw(sv);')
      && srv.includes('next.className = "btn btn-primary"; go.className = "btn";\n          serverCardRedraw(sv);')
      && /async function serverCardRedraw\(sv\) \{[\s\S]{0,300}old\.replaceWith\(serverCard\(fresh\)\)/.test(srv)
      && srv.includes('return el("div", { class: "card", "data-server": sv.id },'),
      'a check, a set-up and a key install redraw the server card behind the dialog without closing it');
  }
  // QA-261: the Telegram bridge port was checked only by the daemon, in English (1.5 read as port 1).
  check(fs.readFileSync('web/dist/page-telegram.js', 'utf8').includes('if (!checkFields([[f.port, !p || (Number.isInteger(n) && n >= 1024 && n <= 65535) ? "" : t("Enter a port from 1024 to 65535: the bridge runs without root.")]])) return;'),
    'the Telegram bridge port is checked at its field before saving');
  // QA-260: a group's tolerance above the core's uint16 was saved.
  check(failover.includes('bad(tolerance, v => Number.isInteger(v) && v >= 0 && v <= 65535)) out.push([tolerance, t("Enter 0 to 65535 ms")]);'),
    'a group\'s tolerance is refused above 65535 ms at its field');
  // QA-259: leaving a page with unsaved edits asked with a native confirm().
  {
    const guard = functionSource(app, 'onHashChange');
    check(!/[^.\w]confirm\(/.test(guard.replace(/\/\/[^\n]*/g, '')) && guard.includes('modalConfirm(t("You have unsaved changes on this page. Leave without saving?"), { danger: true')
      && guard.includes('if (ok && _navGuardHash === from) { discardPageEdits(from); location.hash = to; }'),
      'leaving a page with unsaved edits asks with the panel\'s dialog, not the browser\'s');
    // A page left right after Save, before the answer: it waits for the answer, then goes, and asks only about edits that are left.
    const leave = async (saving, failed, clicks) => {
      let hash = '#settings', done; const seen = [], ctx = { history: { replaceState: (a, b, h) => { hash = h; } }, $$: () => [], t: s => s, edits: true,
        location: { get hash() { return hash; }, set hash(h) { if (h !== hash) { hash = h; ctx.go(); } } }, modalConfirm: async () => { seen.push('asked'); return false; }, route: () => seen.push(hash) };
      vm.createContext(ctx);
      vm.runInContext('let _navGuardHash = "#settings", _navAsking = false, _navTo = "", uiStale = false, authCheckPromise = null, authGatePromise = null; const _dirtyChecks = {};'
        + ['registerDirtyCheck', 'hasUnsavedPageEdits', 'discardPageEdits', 'onHashChange'].map(f => functionSource(app, f)).join('\n') + ';globalThis.go = onHashChange; globalThis.reg = registerDirtyCheck;', ctx);
      let answer = saving ? new Promise(r => { done = r; }) : null;
      ctx.reg('settings', () => ctx.edits, () => {}, () => answer);
      for (const h of clicks) ctx.location.hash = h;
      await Promise.resolve(); seen.push('|');
      if (saving) { ctx.edits = failed; answer = null; done(); }
      for (let i = 0; i < 5; i++) await Promise.resolve();
      return seen.join(' ') + ' at ' + hash;
    };
    const left = [await leave(true, false, ['#dns']), await leave(true, false, ['#dns', '#routing']), await leave(true, true, ['#dns']), await leave(false, true, ['#dns'])].join('; ');
    check(left === '| #dns at #dns; | #routing at #routing; | asked at #settings; asked | at #settings', 'a page left while its save is on the way is left when the answer comes, with no question', left);
    check(/_settingsSaving = new Promise[\s\S]*?await api\.put\("\/api\/config", next/.test(app) && /finally \{ save\.disabled = false; saveOnly\.disabled = false; _settingsSaving = null; answered\(\); \}/.test(app), 'the Settings save says when it is on the way');
  }
  // QA-258: every confirmation that deletes, removes, replaces or stops starts on Cancel: danger,
  // focusCancel, or an acknowledgement with nothing to do. A new one without it fails here.
  {
    const bad = [];
    for (const f of fs.readdirSync('web/dist').filter(x => /\.js$/.test(x))) {
      const s = fs.readFileSync('web/dist/' + f, 'utf8');
      let i = 0;
      while ((i = s.indexOf('modalConfirm(', i)) >= 0) {
        let d = 0, j = i + 12;
        for (; j < s.length; j++) { if (s[j] === '(') d++; else if (s[j] === ')') { d--; if (d === 0) break; } }
        const call = s.slice(i, j + 1); i = j;
        if (call.startsWith('modalConfirm(msg, opts)')) continue;
        if (/delet|remov|discard|replac|reboot|revoke|uninstall|Stop it/i.test(call) && !/danger: |focusCancel: true|acknowledgeOnly: true/.test(call))
          bad.push(f + ':' + s.slice(0, i).split('\n').length);
      }
    }
    check(!bad.length, 'every destructive confirmation starts on Cancel', bad.join(', '));
  }
  // QA-257: deleting an API token asked with a focused "OK".
  check(fs.readFileSync('web/dist/page-api.js', 'utf8').includes('stop working at once.", tk.name), { danger: true, okLabel: t("Delete") })) return;'),
    'deleting an API token starts on Cancel and names the action');
  // QA-255: tunnel passwords were plain text in the connection form.
  {
    const ctx = { t: s => s, el: tinyEl };
    vm.runInNewContext(functionSource(conns, 'fInput') + functionSource(conns, 'fReveal') + '; this.f = fInput;', ctx);
    const pw = ctx.f('f-password', 'Password', 'secret', { type: 'password' });
    const plain = ctx.f('f-server', 'Server', 'x');
    const find = (n, pred) => pred(n) ? n : (n.children || []).map(c => find(c, pred)).find(Boolean);
    const inp = find(pw, n => n.tag === 'input'), btn = find(pw, n => n.tag === 'button');
    check(inp && inp.attrs.type === 'password' && btn && find(plain, n => n.tag === 'button') === undefined
      && ['trojan', 'anytls', 'shadowsocks', 'hysteria2', 'tuic'].every(p => new RegExp('proto === "' + p + '"\\) add\\([^\\n]*fInput\\("f-password", "Password", P\\.password, \\{ type: "password" \\}\\)').test(conns))
      && conns.includes('fInput("f-obfspw", "Obfs password", P.obfs_password, { type: "password" })'),
      'tunnel passwords in the connection form are masked with a Show button');
    // QA-256: the WireGuard private key and pre-shared key too.
    check(conns.includes('add(fSecretValidated("f-pk", "Private key", P.private_key')
      && conns.includes('fSecretValidated("f-psk", "Pre-shared key (optional)", P.pre_shared_key')
      && conns.includes('input.after(fReveal(input, label));'),
      'a WireGuard private key and pre-shared key are masked with a Show button');
  }
  // QA-254: Settings' component-update summary counted components that are not installed.
  check(app.includes('const cs = present ? all.filter(c => c.id === "self" || present.has(c.id)) : all;')
    && app.includes('Promise.all([api.get("/api/updater/auto"), api.get("/api/updater/engines").catch(() => null)])'),
    'the component-update summary in Settings counts only what is installed');
  // QA-252: names were wrapped in English quotes in every language.
  check(!/"“" \+|\+ "”"/.test(app) && app.includes('t("«{0}»", badHost)') && diagnostics.includes('el("span", {}, t("«{0}»", c.kind === "list"'),
    'names are quoted the language\'s way, not with hard-coded English quotes');
  // QA-251: the log's level filter missed WayHop's own wording for its problems.
  {
    const m = /const LOG_ERR = (\/[^\n]+\/i),\n\s+LOG_WARN = (\/[^\n]+\/i);/.exec(diag);
    const ERR = m && eval(m[1]), WARN = m && eval(m[2]);
    const errLines = ['store: cannot read /opt/x (permission denied); routing-list feeds will be fetched',
      'apply-state: could not persist /opt/y (disk full)', 'apply-state: previous ledger blob z is unreadable', 'sing-box: ERROR [123] dial tcp: i/o timeout'];
    const warnLines = ['SECURITY: panel authentication is DISABLED by --dev-no-auth', 'wayhop: ciadpi did not exit within 5s; starting anyway',
      'pbr: flow-offload not applied - routing plane is up', 'sing-box: WARN [1] outbound/vless: retrying'];
    const plain = ['wayhop 0.6.6 listening on 127.0.0.1:18215 (demo=true)', 'routing: 3 lists applied'];
    check(m && errLines.every(l => ERR.test(l)) && warnLines.every(l => ERR.test(l) || WARN.test(l)) && plain.every(l => !ERR.test(l) && !WARN.test(l)),
      'the log level filter knows how WayHop words its own errors and warnings', m ? '' : 'regex not found');
  }
  // QA-250: the log's Download did nothing until Load had been pressed.
  check(diag.includes('async function downloadLog() {\n    if (!logLines) await loadLog();\n    if (!logLines) return;'),
    'the log Download loads the log first instead of doing nothing');
  // QA-249: an import's "Added 3 lists" read as done.
  check(fs.readFileSync('web/dist/page-routing.js', 'utf8').includes('else if (n) toastSavedPendingApply(t("Added {0} lists", n));'),
    'importing routing lists says they wait for Review and apply');
  // QA-248: the HydraRoute import read an empty paste as an English toast, and names without a
  // target as "not a valid name".
  {
    const rt = fs.readFileSync('web/dist/page-routing.js', 'utf8');
    check(rt.includes('if (!text.value.trim()) return checkFields([[text, t("Paste a HydraRoute domain.conf or ip.list")]]);')
      && rt.includes('no_target: L("names with no /target at the end of the line"),'),
      'the HydraRoute import says an empty paste at its field and names a line with no target as such');
  }
  // QA-247: "Set aside" on a route hint was silent and could not be undone.
  check(fs.readFileSync('web/dist/page-routing.js', 'utf8').includes('() => toast(t("Set aside: {0}", h.name || h.addrs.join(", ")), "ok",\n        { label: t("Undo"), onclick: () => post("/api/routehints/ignore", { key: h.key, restore: true }) })));'),
    'setting a route hint aside says so and can be undone');
  // QA-246: deleting a device group asked its question twice and toasted a bare "Deleted".
  {
    const rt = fs.readFileSync('web/dist/page-routing.js', 'utf8');
    const del = functionSource(rt, 'delDeviceGroup');
    check(del.includes('let msg = "";') && !/let msg = t\("Delete device group/.test(del)
      && del.includes('toastSavedPendingApply(t("Deleted"));') && !del.includes('toast(t("Deleted"), "ok")'),
      'a device group delete asks once and says it waits for Review and apply');
  }
  // QA-245: a device group's member showed its address twice, as the name and again under it.
  check(fs.readFileSync('web/dist/page-routing.js', 'utf8').includes('sub = [m.mac, m.ip].filter(x => x && x !== label).join(" · ");'),
    'a device-group member says its address once');
  // QA-241: with the daemon serving another port than the config's (--listen), saving any setting
  // moved the panel at the next restart, unasked.
  check(app.includes('const movedPort = next.ports.ui !== servingPort ? next.ports.ui : 0;')
    && app.includes('if (!(portDrift && portUntouched && !movedHost)) return;\n        next.ports.ui = servingPort; pUI.value = String(servingPort); movedTo = "";')
    && app.includes('next.listen = hostPort(hostNow, String(servingPort));'),
    'a save that would move the panel off the port it serves asks first, and Keep keeps that port');
  // QA-240: a budget of "1.5" MB went out as a float and came back as "invalid JSON body".
  check(app.includes('const budgetErr = Number.isInteger(mb) && mb >= 0 && mb <= 10000000 ? "" : t("Enter a whole number of MB, from 0 to 10000000.");')
    && app.includes('[allowedHosts, hostErr], [tpBudget, budgetErr],'),
    'Settings checks the monthly budget is a whole number at its field before saving');
  // QA-239: the ByeDPI strategy refusal read "ciadpi не примет такую стратегию: strategy word "reboot"
  // is not a ciadpi flag". Every "strategy word/flag" sentence model/byedpi.go can return gets its own
  // translation; a new shape there without one fails here.
  {
    const goSrc = fs.readFileSync('internal/model/byedpi.go', 'utf8');
    const shapes = [...goSrc.matchAll(/fmt\.(?:Errorf|Sprintf)\("(strategy (?:word|flag) [^"\\]*(?:\\.[^"\\]*)*)"/g)]
      .map(mm => JSON.parse('"' + mm[1] + '"').replace('%q', '"x"').replace('%s', 'disorder').replace('%s', 'it writes a file'));
    const said = [];
    const ctx = { t: (k, ...a) => { said.push(k); return 'T:' + k + (a.length ? '|' + a.join('|') : ''); } };
    vm.runInNewContext(functionSource(conns, 'byedpiRefusalText') + '; this.f = byedpiRefusalText;', ctx);
    const untranslated = shapes.filter(s => !String(ctx.f(s)).startsWith('T:'));
    check(shapes.length >= 7 && untranslated.length === 0,
      'every ByeDPI strategy refusal the daemon can return is translated', `shapes=${shapes.length} untranslated=${JSON.stringify(untranslated)}`);
    check(ctx.f('strategy flag --cache-dump is not allowed: it writes a file').endsWith('|cache-dump|T:it writes a file'),
      'a refused flag\'s reason is translated too');
    check(ctx.f('strategy word "\\"1\\"" has a quote: words are passed as they are, so leave quotes out').endsWith('|"1"'),
      'the word is shown as typed, not Go-quoted', ctx.f('strategy word "\\"1\\"" has a quote: x'));
  }
  // QA-238: a just-added ByeDPI connection named sing-box alone while its component was missing too.
  check(conns.includes('byedpiPresent = present;')
    && conns.includes('if (ep.engine === "byedpi" && byedpiPresent === false && (coreMissing || !st.fix))')
    && conns.includes('t("sing-box and the ByeDPI component are not installed") : t("the ByeDPI component is not installed")'),
    'the added card names the missing ByeDPI component beside sing-box');
  // QA-237: "2 connections added to «Asia»" (Add to group, also after an import) read as done.
  check(conns.includes('+ ". " + t("Saved. Takes effect after «Review and apply»."), "ok",\n  { label: t("Undo"), onclick: async () => {\n    const cur = findGroup(gid);'),
    'adding connections to a group says it waits for Review and apply, beside its Undo');
  // QA-236: the Use dialog's latency badge read "59 МС" (.badge capitalises).
  check(dns.includes('result.ms ? el("span", { class: "badge", style: "text-transform:none" }, t("{0} ms", result.ms)) : null'),
    'a latency in a badge keeps its unit in lower case');
  // QA-235: Review named the default route by its rule id, "default".
  check(app.includes('const isDefRule = ch.object_type === "rule" && (ch.id === "default" ||')
    && app.includes(': isDefRule ? t("Default route") : (ch.object_name || ch.id);'),
    'Review names the default route as the default route, not by its rule id');
  // QA-233: the Telegram dialog issued a pairing code while the bot was switched off.
  {
    const tgSrc = fs.readFileSync('web/dist/page-telegram.js', 'utf8');
    const src = tgSrc.slice(tgSrc.indexOf('const pairReason = () =>'), tgSrc.indexOf('testBtn.addEventListener("click"'));
    const mk = model => new Function('t', 'model', src + '; return pairReason();')(s => s, model);
    check(mk({ has_token: false, enabled: true }) === 'Save the bot token first.'
      && /Switch the bot on first/.test(mk({ has_token: true, enabled: false }))
      && mk({ has_token: true, enabled: true }) === '',
      'a pairing code is offered only while the bot is on and has a token');
  }
  // QA-232: a full restore whose routing mode was declined showed the note as an error toast, which
  // replaced the restore's own message, and the note itself in English.
  {
    const ruDict = JSON.parse(fs.readFileSync('web/i18n/ru.json', 'utf8'));
    const key = "The backup's routing mode ({0}) was not restored; this router stays in {1} mode: {2}";
    const go = fs.readFileSync('internal/server/backup.go', 'utf8');
    check(app.includes('+ (r.routing_mode_note ? " " + hcText(r.routing_mode_note) : "") + noTLS, "ok");')
      && !app.includes('if (r.routing_mode_note) toast(r.routing_mode_note, "err");')
      && app.includes('L("' + key + '")') && !!ruDict[key]
      && go.includes('"The backup\'s routing mode (%s) was not restored; this router stays in %s mode: %s"'),
      'a declined routing mode is said in the restore\'s own toast, translated, not as an error toast that hides it');
  }
  // QA-231: Review said a resolver edit in the daemon's English ("dns_secure: route via changed; ...").
  {
    const src = app.slice(app.indexOf('const CS_DNS_FIELDS = {'), app.indexOf('function csRow(ch, onUndo, common)'));
    const ru = { 'Route via': 'Маршрут через', 'Port': 'Порт', 'Added': 'Добавлено', 'Removed': 'Удалено', 'Position': 'Позиция', 'Server': 'Сервер' };
    const f = new Function('L', 't', src + '; return csResolverEdit;')(s => s, s => ru[s] || s);
    const multi = f({ before: 'dns_secure, dns_x, dns_y', after: 'dns_secure: port, route via changed; dns_x: added; dns_y: removed' });
    const one = f({ before: 'dns_secure_bk', after: 'address changed' });
    const order = f({ before: 'resolver order', after: 'changed' });
    check(multi.after === 'dns_secure: Порт, Маршрут через; dns_x: Добавлено; dns_y: Удалено' && one.after === 'Сервер'
      && order.before === '' && order.after === 'Позиция'
      && app.includes('if (ch.object_type === "dns" && ch.field === "Resolvers") ch = Object.assign({}, ch, csResolverEdit(ch));'),
      'Review names a resolver edit with the editor\'s own labels, in the user\'s language', JSON.stringify([multi, one, order]));
  }
  // QA-230: Undo of a connection delete appended it, so the saved profile differed from the applied one
  // only in order: "awaiting apply" with nothing to review or discard. It goes back where it stood.
  check(conns.includes('const at = (state.profile.endpoints || []).findIndex(x => x.id === e.id);')
    && conns.includes('onclick: () => undoDelete(snap, before, at) }')
    && conns.includes('await api.post("/api/endpoints" + (at >= 0 ? "?at=" + at : ""), ep);')
    && conns.includes('const at = new Map((state.profile.endpoints || []).map((e, i) => [e.id, i]));')
    && conns.includes('for (const s of mine.slice().sort((a, b) => at.get(a.id) - at.get(b.id))) {')
    && conns.includes('await api.post("/api/endpoints?at=" + at.get(s.id), ep);'),
    'Undo of a single or bulk connection delete puts each connection back at its old place');
  // QA-229: the list editor, the device-group dialog and the exit-group dialog said "Saved X" or
  // "Added X" as if done, while the change waits for Apply; every other Routing save says so.
  check(fs.readFileSync('web/dist/page-routing.js', 'utf8').includes('toastSavedPendingApply((editing ? body.name : t("Added {0}", body.name)) + (sites.length ? ')
    && fs.readFileSync('web/dist/page-routing.js', 'utf8').includes('toastSavedPendingApply(editing ? dbody.name : t("Added {0}", dbody.name));')
    && failover.includes('toastSavedPendingApply(edit ? out.name : t("Created {0}", out.name));')
    && !/toast\(edit(?:ing)? \? t\("Saved \{0\}"/.test(app + failover + fs.readFileSync('web/dist/page-routing.js', 'utf8')),
    'saving a list, a device group or an exit group says it waits for Review and apply');
  // QA-227: a resolver row joined an IPv6 server and its port without brackets.
  check(dns.includes('const addr = net ? ((s.server_port ? hostPort(s.server, s.server_port) : s.server) + (s.path || "")) : vpn'),
    'a resolver row shows an IPv6 server with a port as [address]:port');
  // QA-226: "Lists: 2 with a problem" named both lists and opened Routing searched for the first.
  check(app.includes('item(listHref(RL.bad && RL.bad.length ? RL.bad.length === 1 && RL.bad[0] : deadExit && (deadExit.name || deadExit.id)), "err",'),
    'the lists chip opens Routing searched for its one problem list, and whole when it names more than one');
  // QA-225: the AmneziaWG install plan ended "…; it adds or changes netifd's AmneziaWG handler…" in
  // English. The three netifd notes are fenced page texts, so they wait in the updater's dictionary.
  {
    const upd = fs.readFileSync('web/dist/page-updater.js', 'utf8');
    const fence = (upd.match(/\/\* i18n:page-only \*\/\s*const UPDATER_NETIFD_TEXTS = \[([\s\S]*?)\];\s*\/\* \/i18n:page-only \*\//) || [])[1] || '';
    const go = fs.readFileSync('internal/server/awgnetifd.go', 'utf8');
    const notes = [...go.matchAll(/return "; ([^"]+)"(?: \+\s*\n\s*"([^"]+)")?/g)].map(m => '{0}; ' + m[1] + (m[2] || ''));
    check(notes.length === 3 && notes.every(n => fence.includes(JSON.stringify(n))),
      'every netifd note the daemon appends is a translatable template in the updater page', JSON.stringify(notes));
  }
  // QA-220: an IPv6 address and host:port were "could not tell what this is".
  check(k('2001:4860:4860::8888') === 'ip' && k('fe80::1') === 'device' && k('fd00::42') === 'device',
    'an IPv6 address is read as a public IP, or a device when it is link-local or unique local');
  check(k('netflix.com:443') === 'url' && k('aa:bb:cc:dd:ee:ff') === 'device' && k('Frankfurt VLESS') === 'exit',
    'host:port is read as an address to reach, and a MAC stays a device');
  // And a URL's host is traced like a domain, so a list sending it through a dead exit is said.
  const hostRe = /const host = kind === "domain" \? value : kind === "url" && \((\/.+\/i)\.exec\(value\) \|\| \[\]\)\[1\];/.exec(diagnostics);
  check(!!hostRe && /if \(host\) \{\n      const traceBox/.test(diagnostics) && diagnostics.includes('"/api/diagnostics/trace?domain=" + encodeURIComponent(host)'),
    'Ask the router traces the host of a URL as it traces a domain');
  if (hostRe) {
    const re = eval(hostRe[1]), h = v => (re.exec(v) || [])[1];
    check(h('https://www.example.org/title/1') === 'www.example.org' && h('example.org:443') === 'example.org'
      && h('http://1.1.1.1/x') === undefined && h('https://[2001:db8::1]/') === undefined,
      'the traced host is the URL\'s domain, and an address is not traced as a domain');
  }
}


// The Failover page reads healthMap, so it has to be one of the pages that REFRESHES it. pollHealth
// filled that map only on dashboard/connections; the failover repaint refreshes the daemon's
// election and then re-renders the same stale snapshot. Measured on a live Keenetic sixteen
// minutes after opening the page: healthMap uptime_s = 13 against the API's 972 — the Exit capacity
// card read "up 13s" and "12.2 MB transferred" for a tunnel that had carried 943 MB.
{
  const line = app.split(String.fromCharCode(10)).find(l => l.includes('const onHealth = () =>')) || '';
  const on = (hash) => new Function('location', line + 'return onHealth();')({ hash });
  check(on('#failover'), 'the health poll runs on the Failover page, whose cards read healthMap', line.trim());
  check(on('') && on('#dashboard') && on('#connections'), 'and still on the two pages that had it');
  check(on('#routing') && on('#routing?q=T') && on('#diagnostics'), 'and on the two that name dead exits, opened by a link to one list too');
  check(!on('#settings') && !on('#updater?x=1') && !on('#routingx'), 'not where no health is shown');
  // The repaint alone is not enough — it re-renders whatever the map holds.
  const rp = app.indexOf('await loadFailoverState(); // the daemon');
  check(rp > 0, 'the failover repaint still refreshes the election');
}




// A self-update refusal has to survive being read. On a small-flash router it is the ROUTINE
// outcome: measured on a live test router (OpenWrt, /overlay 13 MiB free), WayHop's own update
// needs ~27 MiB — the new binary plus the mandatory rollback backup plus slack — so the daemon
// answers a paragraph naming the shortfall and the ways out (free space, mount storage, update over
// SSH). That paragraph lived only in a toast, which expires while the operator is still deciding
// what to free. The engine rows already write their failures into the row through updRowErr; the
// self row now does the same, with the sentence composed once so both halves say it identically.
{
  const fn = functionSource(updater, 'selfUpdate');
  check(fn.includes('const failed = t("Update failed: {0}", e.message)'),
    'the self-update failure sentence is composed once');
  check(fn.includes('at = row && row.querySelector(".upd-detail")') && fn.includes('updRowErr(at, failed)'),
    'and is written into the row, not only toasted');
  // The toast said it in the reader's words; the line that stayed was the daemon's English.
  const line = { replaceChildren(n) { this.kid = n; } };
  new Function('el', 'errNode', functionSource(updater, 'updRowErr') + '; return updRowErr;')(() => line, m => 'said(' + m + ')')({ querySelector: () => null, appendChild() {} }, 'x');
  check(line.kid === 'said(x)', 'a row says its failure in the reader\'s words', line.kid);
  // A release archive takes minutes on a slow line, and the row said nothing meanwhile.
  check(/at\.appendChild\(note\);[\s\S]*await api\.post\("\/api\/updater\/self\/install"/.test(fn) && fn.split('note.remove()').length === 3
    && /at\.querySelectorAll\("\.upd-target-warn"\)\.forEach\(n => n\.remove\(\)\)/.test(fn), 'the row says an update is under way from the first moment');
  check(fn.includes('toast(failed, "err")'),
    'while the toast keeps saying the same thing');
  check(fn.includes('btn.closest(".upd-item")'),
    'and the row is found from the button, never from the shared card');
}

// A blocking finding whose object has no page must offer the ACTION, not an instruction.
//
// profile.rules is read in five places in the panel and rendered as an editable row in none, so a
// rule with a broken reference blocked every Apply while "Correct or disable the affected object"
// named a control that exists on no screen. The daemon now names the way out in a closed vocabulary
// (finding.fix) and this row renders it. Measured on the demo before the fix: rule "st-rule-6"
// pointing at a group that is not in the profile, Apply blocked, and neither that rule nor
// "st-rule-12" present anywhere in the DOM.
{
  const listeners = [];
  const deleted = [];
  const toasts = [];
  const reloaded = [];
  const el = (tag, attrs = {}, ...children) => {
    const node = { tag, attrs, children: children.filter((c) => c != null), textContent: '' };
    if (typeof children[0] === 'string') node.textContent = children[0];
    node.appendChild = (child) => { node.children.push(child); return child; };
    node.addEventListener = (type, fn) => { listeners.push({ node, type, fn }); };
    node.querySelectorAll = () => [];
    return node;
  };
  const text = (node) => {
    if (node == null) return '';
    if (typeof node !== 'object') return String(node);
    return [node.textContent || '', ...(node.children || []).map(text)].join(' ');
  };
  const rowFor = (finding, confirmAnswer = true) => {
    listeners.length = 0; deleted.length = 0; toasts.length = 0; reloaded.length = 0;
    const context = vm.createContext({
      el,
      t: (s, ...a) => String(s).replace(/\{(\d)\}/g, (_, i) => a[i]),
      toast: (msg, kind) => { toasts.push({ msg, kind }); },
      // Auto-answering the confirm is what lets the click be exercised; the assertion that a confirm
      // is ASKED at all is separate, because deleting is not reversible.
      modalConfirm: (msg) => { toasts.push({ confirm: msg }); return Promise.resolve(confirmAnswer); },
      api: { del: (u) => { deleted.push(u); return Promise.resolve({}); } },
      refreshBehindReview: () => Promise.resolve(),
      load: (v) => { reloaded.push(v); return Promise.resolve(); },
      findingStatus: () => ['err', 'blocked'],
      hcText: (s) => String(s), // the daemon-text translator (app.js); identity here
      invalidNode: (s) => 'SAID ' + s, errSaid: (s) => 'SAID ' + s,
      nameOf: (id) => id, rlNameOf: (id) => (id === 'rl-1' ? 'Films' : ''),
      reviewTargetByName: (id) => (id === 'rl-1' ? { hash: '#routing', id } : null),
      reviewLink: (label, target) => el('a', { target }, label),
      ackedFindings: new Set(),
      updateActions: () => {},
      encodeURIComponent,
      Promise,
    });
    vm.runInContext(`${arrowSource(app, 'findingRow')}
globalThis.run = findingRow;`, context);
    return context.run(finding, 'blocked');
  };

  const RULE = { id: 'profile.invalid', code: 'PROFILE_INVALID', title: 'The configuration is invalid',
    detail: 'rule "st-rule-6": outbound "st-grp-0" does not resolve',
    remedy: 'This rule has no row on any page, so no screen can correct it.',
    count: 1, items: ['rule "st-rule-6"'], fix: { action: 'delete_rule', id: 'st-rule-6', label: 'st-rule-6' } };

  let row = rowFor(RULE);
  check(/Remove st-rule-6/.test(text(row)), 'the finding offers the action as a button', text(row));

  let click = listeners.find((l) => l.type === 'click');
  check(!!click, 'the button is wired');
  if (click) {
    await click.fn();
    check(toasts.some((x) => x.confirm && /st-rule-6/.test(x.confirm)),
      'deleting asks first, naming what it will remove', JSON.stringify(toasts));
    check(deleted.length === 1 && deleted[0] === '/api/rules/st-rule-6',
      'and deletes exactly that rule through the rules route', JSON.stringify(deleted));
    check(reloaded.length === 1,
      'then re-reviews, so the operator sees what is left rather than a stale blocker', JSON.stringify(reloaded));
    check(toasts.some((x) => x.kind === 'ok'), 'and says it happened', JSON.stringify(toasts));
  }

  // Cancelling must do nothing at all. A confirm that deletes anyway is worse than no confirm.
  row = rowFor(RULE, false);
  click = listeners.find((l) => l.type === 'click');
  if (click) {
    await click.fn();
    check(deleted.length === 0 && reloaded.length === 0,
      'cancelling the confirm removes nothing and reloads nothing', JSON.stringify({ deleted, reloaded }));
  }

  // The negative control: every other finding names an object that HAS a page, so no button. Without
  // this, rendering the button unconditionally would pass every assertion above.
  const NOFIX = { id: 'profile.invalid', code: 'PROFILE_INVALID', title: 'The configuration is invalid',
    detail: 'routing list "rl-1": outbound "gone" does not resolve',
    remedy: 'Routing list "rl-1" points at "gone".', count: 1, items: ['routing list "rl-1"'] };
  row = rowFor(NOFIX);
  check(!/Remove /.test(text(row)),
    'a finding whose object has its own page gets no button here', text(row));
  check(!listeners.some((l) => l.type === 'click'), 'and nothing is wired');
  // The validator's words go through the refusals' translator, and its object is a link under its own name.
  check(/SAID routing list "rl-1": outbound "gone" does not resolve/.test(text(row)) && /SAID Routing list "rl-1" points at/.test(text(row)),
    'a configuration that does not hold together is said in the panel\'s words', text(row));
  const flat = (n) => (n && typeof n === 'object' ? [n, ...(n.children || []).flatMap(flat)] : []);
  check(flat(row).some((n) => n.tag === 'a' && n.textContent === 'Films' && n.attrs.target && n.attrs.target.id === 'rl-1'),
    'and the object at fault is a link to it, by name', text(row));
  check(/await wordsFor\(plan && plan\.findings\)/.test(app) && /profile\.invalid"\)\) await errWords\(\)/.test(app),
    'the review loads the refusals\' words before it shows such a finding');

  // The vocabulary is CLOSED. An action this panel does not implement must render nothing rather
  // than a button that does something approximate — a finding is data from the daemon, and a newer
  // daemon naming an action an older panel never learned is the ordinary case, not an error.
  //
  // This fixture is what makes the guard testable at all: mutating it away with a fix absent simply
  // threw on f.fix.label, which reddens the gate by crashing instead of by the assertion that is
  // supposed to be doing the work.
  row = rowFor(Object.assign({}, NOFIX, { fix: { action: 'open_page', id: 'rl-1', label: 'rl-1' } }));
  check(!/Remove /.test(text(row)),
    'an action this panel does not implement renders nothing', text(row));
  check(!listeners.some((l) => l.type === 'click'), 'and wires nothing');
}

// The dictionary i18n-loader.js loads must be the one t() reads. The loader used to take the first
// two letters of the browser's language, which cannot name a region-tagged code: Simplified Chinese
// ships as zh-CN, and "zh" names no file. Both sides now resolve through the loader's WR_PICK, so
// this runs the real meta + loader and the real detectLang and asserts they agree, for the tags a
// Chinese browser actually reports and for the older single-subtag codes.
{
  const meta = fs.readFileSync('web/dist/i18n-meta.js', 'utf8');
  const loader = fs.readFileSync('web/dist/i18n-loader.js', 'utf8');
  const load = (stored, navLang) => {
    const written = [];
    const win = {};
    const ctx = vm.createContext({
      window: win, navigator: { language: navLang }, String, Map,
      localStorage: { getItem: (k) => (k === 'wr-lang' ? stored : null) },
      document: { write: (s) => written.push(s) },
    });
    vm.runInContext(meta + '\n' + loader, ctx);
    vm.runInContext(`const LANG_RESOLVED = new Map();
${functionSource(app, 'detectLang')}
globalThis.detected = detectLang(localStorage.getItem('wr-lang'));`, ctx);
    const writtenSrc = written.join('');
    const file = (writtenSrc.match(/i18n\/([^"]+)\.js/) || [])[1] || 'en';
    return { file: decodeURIComponent(file), lang: ctx.detected,
      url: (writtenSrc.match(/src="([^"]+)"/) || [])[1] || '', version: win.WR_I18N_VERSION || '' };
  };
  const cases = [
    [null, 'zh', 'zh-CN'], [null, 'zh-CN', 'zh-CN'], [null, 'zh-cn', 'zh-CN'], [null, 'zh-Hans', 'zh-CN'],
    [null, 'zh-Hans-CN', 'zh-CN'], [null, 'zh-SG', 'zh-CN'],
    // No Traditional dictionary ships; Simplified is the readable choice over English, and the
    // picker names it 简体中文 so a reader who prefers English can see what they got and switch.
    [null, 'zh-TW', 'zh-CN'], [null, 'zh-HK', 'zh-CN'],
    [null, 'ru-RU', 'ru'], [null, 'pt-BR', 'pt'], [null, 'en-US', 'en'], [null, 'ja-JP', 'en'],
    ['zh', 'en-US', 'zh-CN'], ['zh-CN', 'en-US', 'zh-CN'], ['ru', 'zh-CN', 'ru'], ['en', 'zh-CN', 'en'],
  ];
  for (const [stored, navLang, want] of cases) {
    const got = load(stored, navLang);
    check(got.file === want && got.lang === want,
      `stored ${stored} + browser ${navLang} loads and reads ${want}`, JSON.stringify(got));
  }
  const versioned = load(null, 'ru-RU');
  check(/^[0-9a-f]{64}$/.test(versioned.version)
      && versioned.url === `i18n/ru.js?v=${versioned.version}`,
    'the dictionary URL carries the generated content hash', JSON.stringify(versioned));
}

// A counter's wording follows its COUNT, in every language the panel ships.
//
// Measured on a live router: the review header read "1 pending changes". German, Spanish,
// French and Portuguese carried the same fault in their own words; the Slavic dictionaries had
// already dodged it by rewriting the phrase so no form is needed, which is a workaround per string
// and is why it never generalised. tn() picks a form out of the translation, so the rule lives in
// one place and a translator supplies as many forms as their language actually takes.
{
  const forms = {
    "{0} pending change|{0} pending changes": {
      en: "{0} pending change|{0} pending changes",
      ru: "Ожидает: {0}|Ждут: {0}|Ждёт: {0}",
      tr: "{0} bekleyen",
    },
  };
  let active = "en";
  const context = vm.createContext({
    lang: () => active,
    t: (key) => (forms[key] && forms[key][active]) || key,
    String, Math, Number,
  });
  vm.runInContext(`${functionSource(app, 'pluralIndex')}
${functionSource(app, 'tn')}
globalThis.pi = pluralIndex; globalThis.tn = tn;`, context);
  const pi = (code, n) => context.pi(code, n);

  // Two-form languages: only ONE is singular.
  for (const code of ['en', 'de', 'es', 'pt']) {
    check(pi(code, 1) === 0 && pi(code, 0) === 1 && pi(code, 2) === 1 && pi(code, 11) === 1,
      `${code} makes exactly 1 singular`, [0, 1, 2, 11].map((n) => pi(code, n)).join(','));
  }
  // French counts 0 as singular; that is a rule, not a rounding.
  check(pi('fr', 0) === 0 && pi('fr', 1) === 0 && pi('fr', 2) === 1,
    'French treats zero as singular', [0, 1, 2].map((n) => pi('fr', n)).join(','));
  // Turkish does not pluralise a noun that already carries a number.
  check([0, 1, 2, 5, 21].every((n) => pi('tr', n) === 0), 'Turkish has one form');
  // Chinese has no plural forms either; the code is region-tagged (zh-CN) and the rule reads only
  // the language part.
  check([0, 1, 2, 5, 21].every((n) => pi('zh-CN', n) === 0), 'Chinese has one form');

  // The Slavic rule, including the teens exception that a naive "last digit" version gets wrong:
  // 11..14 are MANY even though their last digits look like one/few.
  for (const code of ['ru', 'uk', 'be']) {
    check([1, 21, 101].every((n) => pi(code, n) === 0), `${code}: 1, 21, 101 take the one-form`);
    check([2, 3, 4, 22, 34].every((n) => pi(code, n) === 1), `${code}: 2-4 take the few-form`);
    check([0, 5, 11, 12, 13, 14, 25, 111].every((n) => pi(code, n) === 2),
      `${code}: 0, 5+, and the teens take the many-form`,
      [0, 5, 11, 12, 13, 14, 25, 111].map((n) => pi(code, n)).join(','));
  }

  // tn itself: the form is chosen, then the count is interpolated.
  check(context.tn("{0} pending change|{0} pending changes", 1) === '1 pending change',
    'one thing reads as one thing', context.tn("{0} pending change|{0} pending changes", 1));
  check(context.tn("{0} pending change|{0} pending changes", 3) === '3 pending changes',
    'several read as several', context.tn("{0} pending change|{0} pending changes", 3));

  // A translation with FEWER forms than the language asks for falls back to its last one rather
  // than rendering undefined. Turkish supplies one form and asks for index 0; the guard is for a
  // Slavic entry that supplies two, which is a plausible translator mistake and must not crash.
  active = 'tr';
  check(context.tn("{0} pending change|{0} pending changes", 5) === '5 bekleyen',
    'a single-form language uses its single form', context.tn("{0} pending change|{0} pending changes", 5));
  active = 'ru';
  check(context.tn("{0} pending change|{0} pending changes", 5) === 'Ждёт: 5',
    'the Slavic many-form is the third one', context.tn("{0} pending change|{0} pending changes", 5));
  // Both of the too-few-forms cases go through a catch: without the clamp they THROW, and a
  // mutation that kills the runner reddens for the wrong reason and proves nothing about the rule.
  const call = (key, n) => {
    try { return context.tn(key, n); } catch (e) { return 'threw: ' + ((e && e.message) || e); }
  };
  check(call("only one form", 7) === 'only one form',
    'a key with no forms at all still renders', call("only one form", 7));
  // The case the clamp exists for, and the one an earlier version of this block only DESCRIBED: a
  // Slavic language asks for index 2 while the translation supplies two forms.
  // Every counter this page converts must go through tn, not t. A counter left on t renders its
  // plural form at one — "Log (1 lines)" and "1 known issue(s) detected" were both measured that
  // way on a live router, and the second was carrying the "(s)" dodge into German and
  // French as "{0} bekannte(s) Problem(e)". Pinned by SHAPE rather than by listing the strings: a
  // list would have to be extended by the same person who forgot to use tn.
  {
    // Every counter must go through tn, not t. A counter left on t renders its plural form at one:
    // "Log (1 lines)" and "1 known issue(s) detected" were both measured that way on the operator's
    // router, and the second carried the "(s)" dodge into German and French as "bekannte(s)
    // Problem(e)". Pinned by SHAPE, not by listing the strings — a list would have to be extended by
    // the same person who forgot to use tn, and widening this to a new file found three more
    // counters than the author had set out to fix.
    //
    // Only strings carrying a COUNT are judged: "Probe interval (s)" and "Persistent keepalive (s)"
    // are seconds, not plurals, and a rule that cannot tell a unit from a plural would demand two
    // forms for a field label.
    //
    // buildReport is excluded, and deliberately: it renders a Markdown report for pasting into a
    // support chat, every line of it raw English on purpose, because a report read by someone else
    // should be in one language rather than the reporter's. Scanning it would demand translating an
    // artifact whose whole point is not to be translated.
    //
    // Every panel file is converted now, so the list is the whole set and the ceiling mechanism is
    // gone with the last file it guarded. It earned its keep: while app.js still held fifteen
    // counters on t(), a ceiling that could only go down was the only thing standing between a
    // sixteenth and nobody noticing. Bring it back the moment a new file arrives unconverted rather
    // than leaving that file out of the list, which is silence dressed as green.
    const CONVERTED = ['web/dist/app.js', 'web/dist/page-diagnostics.js', 'web/dist/page-updater.js',
      'web/dist/page-connections.js', 'web/dist/page-routing.js', 'web/dist/page-server.js',
      'web/dist/nav.js'];
    for (const file of CONVERTED) {
      const all = fs.readFileSync(file, 'utf8');
      const body = file.endsWith('page-diagnostics.js')
        ? all.replace(functionSource(all, 'buildReport'), '')
        : all;
      const dodges = (body.match(/t\("[^"]*\{0\}[^"]*\(s\)[^"]*"/g) || []);
      check(dodges.length === 0,
        `${file}: no counter fakes a plural with "(s)"`, dodges.join(' | '));
      const rawCount = (body.match(/"[^"]*" \+ [a-zA-Z_.]+\.length \+ "[^"]*"/g) || []);
      check(rawCount.length === 0,
        `${file}: no counter is concatenated past the translator`, rawCount.join(' | '));
    }
  }

  const tooFew = call("A {0}|B {0}", 5);
  check(tooFew === 'B 5', 'a translation with fewer forms than the language asks for uses its last', tooFew);
}

// The Failover page's filter and its fold must agree about when the page needs help.
//
// The fold appears above GROUPS_VISIBLE groups and the filter appeared above four, so at exactly
// four there was a "Show all 4 groups" summary and no way to narrow what it opened. Measured on the
// seeded demo: 1616px against a 720px viewport, 2.24 screens, five cards, zero filters. The density
// gate reported it as a route taller than two screens with no in-page filter — and did so
// intermittently, because the page's height also swings with health text, so the same tree passed
// and failed on consecutive full runs. A gate that reports a real defect only sometimes is a gate
// people learn to re-run instead of read.
//
// Pinned as ONE threshold rather than two equal numbers: two constants that happen to match today
// are the same defect waiting to come back.
{
  const src = functionSource(app, 'renderFailover');
  const foldAt = src.match(/const GROUPS_VISIBLE = (\d+);/);
  check(!!foldAt, 'the fold still declares its threshold as a named constant');
  check(/if \(groups\.length > GROUPS_VISIBLE\) \{/.test(src),
    'the filter is gated on the fold threshold, not on a number beside it');
  check(!/if \(groups\.length > \d+\) \{/.test(src),
    'no literal group threshold remains in the page', (src.match(/groups\.length > \d+/g) || []).join(','));
}

// Deleting a failover group must ask BEFORE it offers the destructive confirm.
//
// Store.DeleteGroup refuses on exactly two conditions — a rule whose outbound is this group, and
// another group for which this one is the only member. Both are in the profile the browser already
// holds, and the dialog asked neither: measured on the demo, pointing the default route at a group
// and pressing Delete gave "Delete group Order probe?", took OK, and only then produced an error
// toast reading `group "grp-order-probe" is used by rule "default"; repoint it first`. The store was
// right to refuse; the panel spent the operator's decision on a question it could have answered.
{
  const src = functionSource(app, 'delGroup');
  check(/blockingGroupRefs\(g\)/.test(src),
    'the delete flow consults the references before asking to delete');
  const asksFirst = src.indexOf('blockingGroupRefs') < src.indexOf('Delete group {0}?');
  check(asksFirst, 'and does so BEFORE the destructive confirm, not after it');
  // Defence in depth: the pre-check can only know the conditions someone wrote into it, so the
  // refusal path has to be readable too. It used to print err.message raw — measured on the demo as
  // the toast `group "grp-order-probe" is used by rule "default"; repoint it first`, with nothing to
  // act on. The daemon now answers GROUP_IN_USE with its dependents, the same shape the endpoint
  // path has used for a long time, and this renders them.
  check(/GROUP_IN_USE/.test(src) && /data\.dependents/.test(src),
    'the refusal path reads the structured dependents rather than printing the raw error');
  // The refusal now offers the two ways forward (repoint the dependents, or keep the group) through
  // the same askDependentsChoice the connection delete uses, instead of a bare acknowledgement.
  check(/askDependentsChoice\(/.test(src),
    'and offers the ways forward, rather than OK on a message that is not a choice');
  // All FOUR conditions Store.DeleteGroup refuses on, pinned individually. The first cut of this
  // gate checked two, and the pre-check quietly shipped knowing only those two: deleting a group a
  // DNS server detoured through asked first and refused afterwards anyway. A gate that names the
  // conditions one by one cannot go green on a check that has lost one of them.
  const refs = functionSource(app, 'blockingGroupRefs');
  check(/r\.outbound === g\.id/.test(refs),
    'it checks the rule reference the store refuses on');
  check(/\.length === 1/.test(refs) && /members/.test(refs),
    'and the only-member parent group');
  check(/rl\.outbound === g\.id && !others\) \|\| rl\.download_via === g\.id/.test(refs),
    'and a routing list routing or downloading through it (one with other tunnels moves on: store.hasOtherTunnel)');
  check(/ds\.detour === g\.id/.test(refs),
    'and a DNS server detouring through it');
}

// A delete confirm may state a consequence only when it IS one.
//
// "Delete connection X? It will also be removed from every failover group that uses it." was
// unconditional, so it fired for a connection belonging to no group — measured on the demo with a
// freshly added trojan whose membership count was zero. A warning that goes off on nothing is how a
// reader learns to skim the one that goes off on something, and the switch-off dialog one click away
// already sets the standard: it lists each dependent group by name.
{
  const src = functionSource(conns, 'delEndpoint');
  check(/state\.profile\.groups/.test(src) && /includes\(e\.id\)/.test(src),
    'the confirm looks at which groups actually hold this connection');
  check(/inGroups\.length/.test(src),
    'and states the consequence only when there is one');
  check(/tn\("It will also be removed from this failover group/.test(src),
    'naming the groups, in a form that agrees with how many there are');
  check(!/It will also be removed from every failover group that uses it/.test(src),
    'the unconditional sentence is gone');
}

// The flight recorder shows probes; the feed beside it reports outages. Only one arrangement of the
// data makes the difference matter, and that is the one it must explain.
//
// Measured on a live Keenetic: one exit at 29/30 with a single failed probe, and the feed
// reading "No outage or switch since the daemon started (25m ago)". Both statements are true — a
// cell is one probe, an outage is a committed state change the monitor's fast-out hysteresis only
// promotes after consecutive failures — but a reader has to know the hysteresis exists to reconcile
// them. Said only when a band actually holds a failure, because on a clean ribbon it explains
// something nobody is looking at.
{
  const src = functionSource(diag, 'flightRecorderCard');
  check(/samples \|\| \[\]\)\.some\(ok => !ok\)/.test(src),
    'the note is conditioned on a band actually holding a failed probe');
  check(/not an outage on its own/.test(src),
    'and says what separates a probe from an outage');
  const noteAt = src.indexOf('not an outage on its own');
  const emptyAt = src.indexOf('No outage or switch since');
  check(emptyAt >= 0 && noteAt > emptyAt,
    'and sits with the no-events line it qualifies, not somewhere else on the card');
}

// The throughput card must not name a path its own result contradicts.
//
// The title said "Throughput (through active proxy)" unconditionally while the result line prints
// the server's `via` — derived from what actually happened (since QA-112, from where the rules send
// the test's site, not from whether a core runs). Measured on
// the demo, where no core runs: "Throughput (through active proxy)  ↓ 772.26 Mbps ↑ 319.43 Mbps ·
// 227 ms (direct)" — a claim and its refutation on one line. The title is now the measurement, and
// the path stays with the number that was measured through it.
{
  // Comment lines are dropped before scanning: the fix records the old wording in a comment right
  // above the line it replaced, and a scan over the whole file found it there and failed on the very
  // tree that fixed it. Prose that documents a defect is not the defect.
  const diagCode = diag.split('\n').filter((l) => !l.trim().startsWith('//')).join('\n');
  check(!/Throughput \(through active proxy\)/.test(diagCode),
    'the title no longer promises a path the result may contradict');
  const run = functionSource(diag, 'runSpeedtest');
  check(/r\.via/.test(run),
    'and the result still names the path the server actually used');
}

// DNS rule ORDER is meaning - sing-box takes the first match - so a reorder is a real config write.
// Both copies of the row (app.js and the page-dns chunk) used to PUT directly, outside the
// dnsSaveChain every other DNS write goes through. Replayed against a rev-checking double, two quick
// arrow clicks left the panel showing C,A,B while the server held A,C,B: both writes carried the
// same rev, the second was refused as stale, and its rollback restored a snapshot the first had
// already superseded. Serializing converges both; this pins that neither copy regresses to a bare PUT.
{
  // page-dns.js ONLY. app.js carried a second copy of this row - dnsRuleRow - that nothing called:
  // residue from moving the DNS page into its route chunk. The reorder fix was applied to both,
  // and the app.js half was a no-op nobody could reach; the dead copy is gone, so asserting on it
  // would pin a file that no longer has the row.
  for (const [name, src] of [['page-dns.js', dns]]) {
    const at = src.indexOf('t("DNS rule {0}", match)');
    check(at > 0, `${name}: the DNS rule row still carries an order control`);
    if (at < 0) continue;
    const handler = src.slice(at, at + 700);
    check(/return dnsQueue\(async \(\) => \{/.test(handler),
      `${name}: the DNS reorder serializes through dnsSaveChain instead of racing a concurrent save`);
    check(!/try \{ await dnsPut\(\); route\(\); \}/.test(handler),
      `${name}: the DNS reorder no longer PUTs directly from the click handler`);
    check(/if \(r && r\.dns\) dnsAdopt\(r\.dns\)/.test(handler),
      `${name}: the DNS reorder adopts the server echo like every other DNS write`);
  }
  // Review 18.12 (Fable), F4: the group member order is the configuration of an "in order" group, and
  // ▲/▼ touch no field, so Escape dropped a new order without asking. F9: five daemon answers about a
  // sing-box path still went to a toast reading "sing-box refused the configuration".
  {
    const mp = functionSource(failover, 'memberPicker');
    check(/const order = el\("input", \{ type: "hidden"/.test(mp) && /order\.dispatchEvent\(new Event\("input", \{ bubbles: true \}\)\)/.test(mp)
      && /const rows = \[\.\.\.box\.children\]\.filter\(r => r\._up\);/.test(mp),
      'moving a group member is an edit the dialog sees, and the hidden order field is not counted as a row');
    const kinds = app.slice(app.indexOf('const ERR_KINDS = ['), app.indexOf('function errHuman('));
    const sbOwn = kinds.indexOf('[/^(?:the sing-box (?:config|binary)|a file that is not a sing-box config)');
    check(sbOwn > 0 && sbOwn < kinds.indexOf('[/sing-box|decode config|FATAL\\[/i')
      && app.includes('[/^the sing-box config|not a sing-box config is already at/, sbCfg], [/sing-box binary/, sbBin]'),
      'the daemon\'s sing-box path answers are said at their fields in its own words, not as "refused the configuration"');
  }
  // QA-218, Ask the router: a list routed to a group never found the group's matrix row (it carries the
  // member it resolved to as its egress), so the answer read "Reachable through 1 of 6 exits: WAN
  // (direct)" in English with no word that the list's own exit is down. Run on the demo's answer.
  {
    const src = functionSource(diagnostics, 'askVerdict');
    const run = new Function('t', 'nameOf', 'state', src + '; return askVerdict;')(
      (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[+i]).replace('WAN (direct)', 'WAN-tr'), id => ({ auto: 'Auto (fastest)' })[id] || '',
      { profile: { groups: [{ id: 'auto', name: 'Auto (fastest)' }] } });
    const reach = { results: [{ egress: 'direct', name: 'WAN (direct)', reachable: true }, { egress: 'awg-example', name: 'AmneziaWG NL', reachable: false },
      { egress: 'awg-example', name: '▣ Auto (fastest)', reachable: false }] };
    const v = run({ connections: null, configured: [{ kind: 'list', id: 'streaming', outbound: 'auto' }] }, reach);
    check(v && v.cls === 'err' && /Blocked through Auto \(fastest\), the exit it is routed to\. It opens through WAN-tr\./.test(v.text),
      'Ask the router says a list routed to a group is blocked through that group, and names WAN in the user\'s language', JSON.stringify(v));
    const w = run({ connections: null, configured: [] }, reach);
    check(w && /exits: WAN-tr\.$/.test(w.text), 'the "reachable through N of M exits" answer names WAN in the user\'s language', JSON.stringify(w));
  }
  // Review 18.12 (Fable), F3: a refused Settings field hidden by the search or a filter gave no sign.
  check(app.includes(`reveal: () => { const n = list.querySelector('[aria-invalid="true"]'); if (n && !n.offsetParent) { clearAll(); openFoldsAround(n); n.focus(); } },`)
    && app.includes('if (fieldsOk) errBox.scrollIntoView({ block: "nearest" }); else if (sx) sx.reveal(); return; }')
    && /\[\/sing-box binary\/, sbBin\]\]\)\) toast\(e\.message, "err"\);\n      else if \(sx\) sx\.reveal\(\);/.test(app),
    'a refused Settings field the search or a filter hides is brought back into view, from the panel\'s check and from the daemon\'s');
  // F5: a Telegram partial save (a chat's role or language, "New secret") marked the whole dialog clean.
  {
    const tgSrc = fs.readFileSync('web/dist/page-telegram.js', 'utf8');
    check(!/dlg\.markClean\(\); \}/.test(tgSrc) && /if \(dlg && btn === save\) dlg\.markClean\(\);/.test(tgSrc)
      && /const roleSelect = \(value, isGroup, isChannel\) => \{\n    const s = el\("select", \{ "data-nodirty": "" \}\);/.test(tgSrc)
      && /const langSel = el\("select", \{ "data-nodirty": "",/.test(tgSrc),
      'a chat role, a chat language or a new bridge secret saves only itself and leaves the unsaved form to "Close without saving?"');
  }
  // F6: the header asked /api/state 300 ms after a switch's optimistic flip and not after its write.
  check(/\{ enabled: want \}, 0, "PATCH"\)\); \/\/ as toggleEndpoint\n    updateDirty\(\);/.test(app)
    && /\{ enabled: want \}, 0, "PATCH"\)\);\n    updateDirty\(\); \/\/ as toggleRoutingList/.test(app),
    'a list or connection switch re-reads the pending state once its write has landed');
  // Review 18.12 (Fable), F7: an IPv6 panel address was joined to the port without brackets.
  check(/listen: hostPort\(listen\.value\.trim\(\), String\(\+pUI\.value \|\| 0\)\),/.test(app)
    && app.includes('!/^\\[?[0-9a-f:.]*:[0-9a-f:.]*\\]?$/i.test(lh)'),
    'an IPv6 panel address is sent bracketed with its port, and the bracket form is accepted at the field');
  // Review 18.12 (Fable), F1. The daemon leaves an empty `servers` or `rules` out of a save's answer,
  // so after a save that does not redraw the next "Add rule" threw on dnsState.rules.slice(); the
  // throw sat outside the step's try, so Add stayed disabled and the chain stayed rejected, and
  // .then() on a rejected promise never runs: every later DNS save in the tab was skipped in silence.
  check(/function dnsAdopt\(d\) \{ d\.servers = d\.servers \|\| \[\]; d\.rules = d\.rules \|\| \[\]; dnsState = d; \}/.test(app)
    && !/dnsState = r\.dns/.test(app) && !/dnsState = r\.dns/.test(dns),
    'every DNS answer is adopted through dnsAdopt, which puts back the lists the daemon left out when empty');
  check(/function dnsQueue\(step\) \{ return dnsSaveChain = dnsSaveChain\.catch\(\(\) => \{\}\)\.then\(step\); \}/.test(app)
    && !/dnsSaveChain = dnsSaveChain\.then/.test(app) && !/dnsSaveChain = dnsSaveChain\.then/.test(dns),
    'every DNS write is queued through dnsQueue, so one step that threw cannot stop the saves after it');
  {
    // Behaviour: a step that throws, then a save, then an answer without `rules`.
    let dnsSaveChain = Promise.resolve(), dnsState = null;
    const fns = new Function('getChain', 'setChain', 'setState',
      'function dnsQueue(step) { const p = getChain().catch(() => {}).then(step); setChain(p); return p; }' +
      'function dnsAdopt(d) { d.servers = d.servers || []; d.rules = d.rules || []; setState(d); }' +
      'return { dnsQueue, dnsAdopt };')(() => dnsSaveChain, p => { dnsSaveChain = p; }, d => { dnsState = d; });
    let ran = false;
    await fns.dnsQueue(() => { throw new Error('boom'); }).catch(() => {});
    await fns.dnsQueue(() => { ran = true; });
    fns.dnsAdopt({ enabled: true, servers: [{ tag: 'a' }] });
    check(ran && Array.isArray(dnsState.rules) && dnsState.rules.length === 0 && dnsState.servers.length === 1,
      'a DNS save still runs after an earlier step threw, and an answer without rules leaves an empty list');
  }
}
// Pasting a second link before the first parse answers must not resurrect the first. /api/import
// can answer out of order, and the late answer used to overwrite the newer confirmation form -
// Save then wrote the endpoint from link A while the textarea above it still read link B. Both
// exits need the guard: the success path (a stale form) and the error path (a stale error
// replacing a good form). Same shape as the router's routeGen.
{
  const parse = conns.slice(conns.indexOf('async function parse()'), conns.indexOf('async function parse()') + 4200);
  check(parse.length > 100, 'the paste tab still has a parse function');
  check(/const gen = \+\+parseGen/.test(parse),
    'each paste parse takes a generation number');
  const guards = (parse.match(/gen !== parseGen/g) || []).length;
  check(guards >= 2,
    'both the success and the error path discard a superseded parse', `guards=${guards}`);
}
// Adding a connection by hand for a host that already has one used to overwrite it in silence: the
// id is protocol+server+port and POST /api/endpoints is an UPSERT, so the manual tab replaced the
// old keys and still toasted "Added". The paste tab had grown a confirm-first check; the manual tab
// posted blind. Both now call ONE helper, so they cannot drift apart again - that is what is pinned
// here: the helper exists, both save handlers go through it, and neither posts unguarded.
{
  const add = conns.slice(conns.indexOf('function openAddConnection()'));
  check(/async function confirmEndpointReplace\(e\)/.test(add),
    'one helper owns the "this id already exists" check');
  const calls = (add.match(/await confirmEndpointReplace\(e\)/g) || []).length;
  check(calls === 4, 'the paste, manual, ByeDPI and WARP tabs all ask before overwriting', `calls=${calls}`);
  const manual = add.slice(add.indexOf('function manualTab()'), add.indexOf('function byedpiTab()'));
  check(/confirmEndpointReplace/.test(manual),
    'the manual tab specifically no longer posts an endpoint blind');
  check(/replacing \? t\("Replaced \{0\}"/.test(manual),
    'and it reports a replacement as a replacement, not as "Added"');
  // The ByeDPI tab's id comes from the name, so a second "ByeDPI" would land on the first one.
  const bye = add.slice(add.indexOf('function byedpiTab()'), add.indexOf('function warpTab()'));
  check(/await confirmEndpointReplace\(e\)/.test(bye) && /replacing \? t\("Replaced \{0\}"/.test(bye),
    'the ByeDPI tab asks before overwriting and says when it replaced one');
  // The WARP connection has one fixed id (one registration, one key), so making it again lands on it.
  const warpT = add.slice(add.indexOf('function warpTab()'), add.indexOf('function subTab()'));
  check(/await confirmEndpointReplace\(e\)/.test(warpT) && /replacing \? t\("Replaced \{0\}"/.test(warpT),
    'the WARP tab asks before overwriting and says when it replaced one');
}
// The routing-list editor submits the WHOLE struct, and the store reads a missing domain_source as
// a CHANGED one - which also drops domain_cache and domain_refreshed. The form has no input for the
// domain feed, so renaming a list, or changing its outbound, deleted the feed URL and every domain
// it had fetched: the list stayed in the panel and quietly stopped matching anything. The editor
// must carry the field through, exactly as it already does for cidr_source and format.
{
  const routing = fs.readFileSync('web/dist/page-routing.js', 'utf8');
  const form = functionSource(routing, 'openRoutingList'), save = form.slice(form.indexOf('async function save(btn)')).slice(0, 3600);
  check(save.length > 100, 'the routing-list editor still has a save function');
  check(/body\.domain_source = rl\.domain_source|body\.domain_source =/.test(save),
    'the list editor carries the domain feed through an edit instead of erasing it');
  check(/body\.cidr_source = cidrSrc\.value\.trim\(\)/.test(save),
    'and still carries the CIDR feed, the sibling this was modelled on');
}
// "Depended on by" is ONE line per dependent, not one per relationship. A routing list normally
// both routes and downloads through the same exit, and emitting a row for each printed every list
// twice under the same name — the panel looked like it was double-rendering. The fetch row also
// dropped the "via <group>" qualifier the routing row carried, so the pair read as a bare
// duplicate rather than two facts. Executed here against real profile shapes, not grepped.
{
  const t2 = (str, ...a) => a.length ? str.replace(/\{(\d+)\}/g, (_, i) => a[+i]) : str;
  const tn2 = (str, n) => str.split("|")[n === 1 ? 0 : 1].replace("{0}", n);
  const nameOf2 = (id) => ({ grp: "Primary group", cy: "Malta" })[id] || id;
  const deps = (lists, who = "cy") => {
    const st = { profile: { groups: [{ id: "grp", name: "Primary group", members: ["cy", "by"] }],
      routing_lists: lists, dns: {} } };
    // exitState: every other member working, so "can fall back" holds (wave 8A counts working ones).
    const fn = new Function("state", "t", "tn", "nameOf", "exitState",
      functionSource(app, "dependentsOf") + "; return dependentsOf;")(st, t2, tn2, nameOf2, () => ({ kind: "ok" }));
    return fn(who).filter((r) => r.icon !== "⇄");
  };

  const both = deps([{ id: "tg", name: "Telegram", outbound: "grp", download_via: "grp", enabled: true }]);
  check(both.length === 1,
    "a list that routes AND downloads through one exit is one line, not two", `rows=${both.length}`);
  check(/routing list/.test(both[0]?.note || "") && /downloads its list/.test(both[0]?.note || ""),
    "and that one line names both roles", both[0]?.note);
  check(/via Primary group/.test(both[0]?.note || ""),
    "and still says which group stands between them", both[0]?.note);

  const fetchOnly = deps([{ id: "y", name: "Fetch only", outbound: "direct", download_via: "grp", enabled: true }]);
  check(fetchOnly.length === 1 && /via Primary group/.test(fetchOnly[0]?.note || ""),
    "a fetch-only dependency carries the via-qualifier the routing row always had", fetchOnly[0]?.note);

  // A direct role pins this exit; only an all-indirect dependency may be drawn as weak.
  const mixed = deps([{ id: "x", name: "Split", outbound: "grp", download_via: "cy", enabled: true }]);
  check(mixed.length === 1 && mixed[0]?.weak === false,
    "a list downloading DIRECTLY through this exit is not a weak dependency", String(mixed[0]?.weak));
  check(both[0]?.weak === true,
    "while an all-via-group dependency still is");
}

// QA-020: editing an imported Hysteria2 (a rename is enough) dropped every param the form does not
// render: the keep-map listed hop_ports only, so bandwidth hints and the 1.14 options were lost.
{
  const keep = conns.match(/hysteria2: \[([^\]]*)\]/);
  const kept = keep ? keep[1] : '';
  // hop_ports has a field of its own now: kept here too, it could not be cleared.
  check(!kept.includes('"hop_ports"') && /g\("f-hop"\)\) p\.hop_ports = g\("f-hop"\);/.test(conns), 'hop ports are the form\'s, and an emptied field drops them', kept);
  const hop = new Function('t', functionSource(conns, 'hopPortsError') + '; return hopPortsError;')(s => s);
  check(['20000-50000', '443', '443, 20000-50000', ' 1 - 65535 '].every(v => !hop(v)) && ['0-10', '1-65536', '1-2-3', 'a', '443,', '20000:50000', '-5'].every(v => hop(v)),
    'hop ports are ports and ranges, by commas');
  check(['up_mbps', 'down_mbps', 'hop_interval', 'hop_interval_max', 'bbr_profile', 'obfs_min_packet_size', 'obfs_max_packet_size']
    .every(k => kept.includes(`"${k}"`)), 'an edited Hysteria2 keeps the params its form does not render', kept);
}

// QA-021: the same loss for WireGuard / AmneziaWG. Every AmneziaWG 3.x key the .conf importer reads
// (awgKeys3, awgBools3) has no form field and must match the server's, so it has to be kept; so does
// a multi-peer .conf's peer list. Read from the importer's own tables so a new key cannot be missed.
{
  const conf = fs.readFileSync('internal/importer/conf.go', 'utf8');
  const tables = conf.slice(conf.indexOf('var awgKeys3'), conf.indexOf('\n}\n', conf.indexOf('var awgBools3')));
  const keys3 = [...tables.matchAll(/\{"[a-z0-9]+", "([a-z_0-9]+)"/g)].map(m => m[1]);
  const keepOf = (proto) => (conns.match(new RegExp(proto + ': \\[([^\\]]*)\\]')) || ['', ''])[1];
  const awg = keepOf('amneziawg');
  check(keys3.length >= 9 && keys3.every(k => awg.includes(`"${k}"`)) && awg.includes('"peers"'),
    'an edited AmneziaWG keeps every 3.x key and the peer list', `keys3=${keys3.join(',')} keep=${awg}`);
  check(keepOf('wireguard').includes('"peers"'), 'an edited WireGuard keeps a multi-peer list', keepOf('wireguard'));
}

// QA-015: with WayHop's routing switched off from the header, the dashboard hero kept reading the
// configuration ("Selective routing - 1 route via a tunnel") under a banner saying all traffic goes
// straight out the WAN. The switch now outranks every configuration verdict.
{
  const context = vm.createContext({ t: (s) => s, state: { applyState: { routing: { enabled: false } } }, failoverState: {} });
  vm.runInContext(`${functionSource(app, 'foGroupNeedsCore')}\n${functionSource(app, 'exitsInUse')}\n${functionSource(app, 'coreWanters')}\n${functionSource(app, 'coreMissed')}\n${functionSource(app, 'setupLeft')}\n${functionSource(app, 'computeVerdict')}\nglobalThis.verdict = computeVerdict();`, context);
  check(context.verdict.word === 'Off' && /routing is off/.test(context.verdict.verdict),
    'routing switched off is what the dashboard hero says', JSON.stringify(context.verdict));
  check(/box\.dataset\.sig = sig;\s*paintHero\(\);/.test(app),
    'and the hero is repainted when the switch changes');
}

// A connection saved before olcRTC was removed opens to a notice, not to fields for an engine
// WayHop no longer runs, and saving it keeps what it was stored with.
{
  const at = conns.indexOf('proto === "olcrtc") {');
  const formSrc = conns.slice(at, at + 400);
  check(at >= 0 && /olcRTC is no longer supported/.test(formSrc) && !/f-provider|f-room|f-key/.test(conns),
    'a retired olcRTC connection explains itself and offers no olcRTC fields');
  check(/if \(proto === "olcrtc"\) Object\.assign\(p, P\)/.test(conns),
    'saving a retired olcRTC connection keeps its stored parameters');
}

// QA-027: the Subscription tab showed "N line(s) skipped" and dropped the reasons the daemon returns
// with each line (Shadow TLS, TUIC v4, a retired engine), so a refused proxy could not be explained.
{
  const fetchSrc = conns.slice(conns.indexOf('api.post("/api/subscription"'), conns.indexOf('"Get the list")'));
  check(/function skippedLines\(errors, summary\)[\s\S]{0,300}errors\.forEach\([\s\S]{0,80}redactSecrets/.test(conns),
    'skipped subscription lines are listed with their reasons, redacted');
  check((fetchSrc.match(/skippedLines\(r\.errors,/g) || []).length === 2,
    'both the partial and the nothing-found answers carry those reasons', fetchSrc.slice(0, 200));
}

// Competitor gap 2: the Subscription tab sends the User-Agent the daemon fetches with and keeps for
// the scheduled refresh, and shows the stored one again.
{
  check(/const body = \{ url: url\.value\.trim\(\), text: ta\.value, user_agent: ua\.value\.trim\(\)(, \.\.\.hw\.body\(\))? \};[\s\S]{0,400}api\.post\("\/api\/subscription", body\)/.test(conns)
    && /if \(!uaTouched\) ua\.value = \(s && s\.user_agent\) \|\| "";/.test(conns),
    'the subscription fetch sends the chosen User-Agent and the tab shows the stored one');
}

// 0.6.6, several subscriptions: with one stored, a fetched link is saved as a new one or as a new
// link for one already here (sub), and the steps after it (target group, auto-update) name the
// subscription it was saved as. Settings' card refills the same controls on a pick, since the
// Settings index may already have moved its fields into rows of their own.
{
  check(/if \(fetchedUrl\) body\.sub = targetField\.hidden \? "new" : target\.value;/.test(conns)
    && /if \(s\) hw\.show\(s\); else hw\.reset\(\);/.test(conns)
    && /subId = r\.sub \|\| "";/.test(conns)
    && /api\.post\("\/api\/subscription\/target", \{ sub: subId, group: g\.id \}\)/.test(conns)
    && /subAutoUpdateStep\(info\.refresh_hours \|\| 0, subId\)/.test(conns)
    && /api\.post\("\/api\/subscription\/autorefresh", \{ sub, hours: h \}\)/.test(conns),
    'the import saves the link as the chosen subscription and its later steps name that one');
  check(/pick\.addEventListener\("change", \(\) => refill\(pick\.value\)\)/.test(app)
    && /fill = i => \{[\s\S]{0,200}pick\.replaceChildren/.test(app)
    && /api\.post\("\/api\/subscription\/autorefresh", \{ sub, hours: h \}\)/.test(app)
    && /const body = \{ sub, include: inc\.value/.test(app)
    && /api\.post\("\/api\/subscription\/refresh", \{ sub \}\)/.test(app),
    'Settings picks a subscription in place and every subscription call names it');
  check(/api\.post\("\/api\/subscription\/target", \{ sub: info\.id \|\| "", group: sel\.value \}\)/.test(app),
    'Automation sets the target group of the subscription its row names');
}

// Competitor gap 25: the Subscription tab's HWID (x-hwid). A device-limited panel (Remnawave) answers
// 404 without one, and a changed one takes another device slot, so: the fetch sends the choice, the
// tab shows the stored ID and, after a fetch, the one the provider was asked with (a generated one is
// made by the daemon), and until the stored ID is known nothing is sent, so a tab whose config failed
// to load cannot switch a working ID off. An operator's choice made before the config arrives stands.
// The daemon keeps the generated ID apart from the one the URL is fetched with (generated_hwid), so
// "Generated" is that ID, shown again after Off or Custom, and never a new one.
{
  check(/const body = \{ url: url\.value\.trim\(\), text: ta\.value, user_agent: ua\.value\.trim\(\), \.\.\.hw\.body\(\) \};[\s\S]{0,400}api\.post\("\/api\/subscription", body\)/.test(conns)
    && /if \("hwid" in r\) hw\.show\(r\);/.test(conns)
    && /else if \(c && c\.subscription\) hw\.load\(c\.subscription\);/.test(conns),
    'the subscription fetch sends the HWID choice, and the tab shows the stored and the just-used ID');
  const src = functionSource(conns, 'fHWID');
  check(src.includes('t("Panels with a device limit (Remnawave) answer 404 without it. A generated ID is random and kept: a new one takes another device slot.")'),
    'the HWID field says why it exists and why a generated ID is kept');
  const node = (...a) => Object.assign(tinyEl(...a), { style: {} });
  const context = vm.createContext({ el: node, t: (s) => s });
  try {
    vm.runInContext(`${src}; globalThis.run = fHWID;`, context);
    const make = () => {
      const box = context.run();
      const [label, sel, id, hint] = box.children;
      const pick = (v) => { sel.value = v; sel.listeners.change(); };
      return { box, label, sel, id, hint, pick };
    };
    const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
    const GEN = '0123456789abcdef';
    let f = make();
    check(same(f.box.body(), {}) && f.id.style.display === 'none',
      'before the stored HWID is known the fetch sends no HWID choice, so the daemon keeps the stored one', JSON.stringify(f.box.body()));
    // Named without new strings: the select by its label, the ID field by the label and the chosen
    // mode, both described by the hint.
    check(f.label.attrs.for === f.sel.attrs.id && f.id.attrs['aria-labelledby'] === `${f.label.attrs.id} ${f.sel.attrs.id}`
      && f.sel.attrs['aria-describedby'] === f.hint.attrs.id && f.id.attrs['aria-describedby'] === f.hint.attrs.id && !f.id.attrs['aria-label'],
      'the HWID controls are named by the label (and the mode) and described by the hint');
    f.box.load({});
    check(same(f.box.body(), { hwid_mode: 'off', hwid: '' }) && f.id.style.display === 'none', 'no stored HWID reads as off');
    f = make(); f.box.load({ hwid: GEN, generated_hwid: GEN });
    check(f.sel.value === 'generate' && f.id.value === GEN && f.id.readOnly && f.id.style.display === ''
      && same(f.box.body(), { hwid_mode: 'generate', hwid: '' }),
      'a stored generated ID shows read-only under Generated, and the fetch asks the daemon to keep it', `${f.sel.value} ${f.id.value} ${JSON.stringify(f.box.body())}`);
    f = make(); f.box.load({ hwid: 'fedcba9876543210', generated_hwid: GEN });
    check(f.sel.value === 'custom', 'a custom ID that looks generated is still Custom: the mode is read from the generated ID, not the shape');
    f = make(); f.box.load({ hwid: 'Test-HWID=0123456789', generated_hwid: GEN });
    check(f.sel.value === 'custom' && !f.id.readOnly && same(f.box.body(), { hwid_mode: 'custom', hwid: 'Test-HWID=0123456789' }),
      "a stored custom ID shows editable under Custom and is sent as typed");
    f.pick('generate');
    check(f.id.value === GEN && f.id.readOnly && f.id.style.display === '' && same(f.box.body(), { hwid_mode: 'generate', hwid: '' }),
      'Generated over a custom ID shows the kept generated ID and asks the daemon for it, not for the custom one', `${f.id.value} ${JSON.stringify(f.box.body())}`);
    f = make(); f.box.load({ hwid: 'Test-HWID=0123456789' });
    f.pick('generate');
    check(f.id.value === '' && f.id.style.display === 'none' && same(f.box.body(), { hwid_mode: 'generate', hwid: '' }),
      'Generated with none made yet shows nothing until the daemon makes one');
    f.box.show({ hwid: 'fedcba9876543210', generated_hwid: 'fedcba9876543210' });
    check(f.sel.value === 'generate' && f.id.value === 'fedcba9876543210' && f.id.style.display === '',
      'after the fetch the tab shows the ID the daemon generated');
    f = make(); f.box.show({ hwid: '', generated_hwid: GEN }); f.pick('generate');
    check(f.id.value === GEN && f.id.style.display === '', 'after Off, Generated shows the same kept ID');
    f = make(); f.pick('custom'); f.id.value = ' other-test-hwid-42 '; f.box.load({ hwid: GEN, generated_hwid: GEN });
    check(f.sel.value === 'custom' && same(f.box.body(), { hwid_mode: 'custom', hwid: 'other-test-hwid-42' }),
      "a choice made before the stored ID arrives is not overwritten by it", JSON.stringify(f.box.body()));
    f = make(); f.box.load({ hwid: GEN, generated_hwid: GEN }); f.pick('off');
    check(same(f.box.body(), { hwid_mode: 'off', hwid: '' }) && f.id.style.display === 'none', 'Off sends no HWID');
  } catch (e) { check(false, 'the HWID field could not be run', e.message); }
}

// Competitor gap 1: the routing-list dialog rebuilds the list from its fields on save, so the TLS
// fragmentation setting must be written back explicitly (as domain_source is), and cleared when the
// list leaves direct, where it would be a hidden setting that does nothing.
{
  const routing = fs.readFileSync('web/dist/page-routing.js', 'utf8');
  check(/body\.tls_fragment = routeSel\.value === "direct" \? fragSel\.value : "";/.test(routing)
    && /fragSel\.value = rl\.tls_fragment \|\| "";/.test(routing),
    'the routing-list dialog keeps TLS fragmentation on save and clears it off direct');
}

// QA-035..037: the connection form rebuilt the TLS block from its own fields, so an edit-and-save
// dropped what it has no control for - an HTTPS proxy's whole TLS, Reality on AnyTLS, the fragment
// flags a sing-box import sets. The carry-over must cover those and must not resurrect a field the
// form renders (fingerprint is carried only where there is no f-fp input).
{
  const at = conns.indexOf('if (proto === "http" && T.enabled) out.tls = Object.assign({}, T);');
  const block = conns.slice(at, at + 1100);
  check(at >= 0 && /proto === "anytls" && T\.type === "reality"/.test(block)
    && /\["fragment", "record_fragment", "insecure", "cipher_suites"\]\.concat\(document\.getElementById\("f-fp"\) \? \[\] : \["fingerprint"\]\)/.test(block)
    && /T\[k\] !== undefined && out\.tls\[k\] === undefined/.test(block),
    'an edit-and-save keeps the TLS settings the form has no control for, without resurrecting cleared ones');
  check(at > 0 && at < conns.indexOf('const healthEl = document.getElementById("f-health");'),
    'and runs after every branch that builds out.tls');
}

// QA-034: "Get a pairing code" worked with no bot token and told the user to send the code to a bot
// that did not exist; the test-message button beside it was already gated.
{
  const tg = fs.readFileSync('web/dist/page-telegram.js', 'utf8');
  // Since UI review cycle 2 the gating goes through offWhy, which also shows the reason beside it.
  check(/const pairReason = \(\) => !model\.has_token \? t\("Save the bot token first\."\)/.test(tg)
    && (tg.match(/offWhy\(pairBtn, pairWhy, pairReason\(\)\)/g) || []).length === 2
    && /finally \{ offWhy\(pairBtn, pairWhy, pairReason\(\)\); \}/.test(tg),
    'a pairing code is offered only once a bot token is saved');
}

// QA-032: adding a preset refetched every feed (an empty refresh body) and never read the per-feed
// errors that come back in a 200, so a failed fetch of the new list went unsaid.
{
  const routingSrc = fs.readFileSync('web/dist/page-routing.js', 'utf8');
  check(/api\.post\("\/api\/routing\/refresh", \{ id: body\.id \}\)/.test(routingSrc),
    'adding a preset fetches that list only');
  check(/r\.errors && r\.errors\.length\) \{ await errWords\(\); toast\(t\("\{0\} was added but its source could not be fetched: \{1\}", p\.name, redactSecrets\(errSaid\(/.test(routingSrc),
    'and says so when its feed could not be fetched');
}

// QA-028: bulk import stores an entry the host cannot carry, or that cannot load, disabled and lists it
// in stored_disabled; the dialog read only saved/duplicates/errors, so the flip went unreported.
{
  const bulkSrc = conns.slice(conns.indexOf('api.post("/api/endpoints/bulk"'), conns.indexOf('"Add selected")'));
  check(/r\.stored_disabled/.test(bulkSrc) && /const k = keptOff\(off\); toast\(k\.node, "err", k\.action\)/.test(bulkSrc),
    'an import that arrives disabled is reported');
  // It was one string, "disabled: a (vless): … sing-box is not installed …", which the panel's error words
  // took for sing-box refusing the configuration.
  const el = (tag, attrs, ...kids) => ({ tag, kids: kids.flat() });
  const text = n => typeof n === 'string' ? n : (n.kids || []).filter(Boolean).map(text).join(' ');
  const context = vm.createContext({ el, t: (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]),
    errSaid: s => 'SAID ' + s, redactSecrets: s => s.replace(/secret/g, '***'), location: {} });
  const line = name => conns.match(new RegExp('^const ' + name + ' = .*$', 'm'))[0] + '\n';
  vm.runInContext(line('noCoreHere') + line('byRouter') + functionSource(conns, 'keptOff') + functionSource(conns, 'coreLack')
    + '; globalThis.run = keptOff; globalThis.lack = coreLack;', context);
  const core = 'this host cannot activate this connection because engine.singbox is unavailable: sing-box is not installed. Install sing-box on the Components page.';
  const one = context.run(['My (old) box: 1 (vless): ' + core, 'two (trojan): ' + core]);
  const words = text(one.node.kids[0]), raw = text(one.node.kids[1]);
  check(words === 'Saved switched off: 2. sing-box is not installed. Install it on Components: they switch on by themselves then.',
    'a missing core is said once, in its own words: ' + words);
  check(raw.includes('My (old) box: 1, two: ' + core) && raw.split(core).length === 2, 'the details name the connections under their reason: ' + raw);
  one.action.onclick();
  check(context.location.hash === '#updater', 'and the way to install it is offered');
  const mix = context.run(['w (wireguard): this host cannot activate this connection because net.wg is unavailable.', 'o (openvpn): no certificate, secret']);
  check(text(mix.node.kids[0]) === 'Saved switched off: 2. This router cannot run them now: the details name what is missing. SAID no certificate, ***' && !mix.action,
    'other reasons are said each, redacted, with no install offered: ' + text(mix.node.kids[0]));
  // OpenWrt can run a WireGuard tunnel itself (internal/server/tunnelzone.go): the refusal says so, and the
  // panel offers to do it in one press instead of sending the reader to Settings.
  const router = core + ' Or let the router run it: Settings, Who runs WireGuard and AmneziaWG.';
  let made = 0;
  context.routerRunsIt = async () => { made++; return false; };
  const wg = context.run(['w (wireguard): ' + router]), both = context.run(['w (wireguard): ' + router, 'v (vless): ' + core]);
  check(/or let the router itself run WireGuard/.test(text(wg.node.kids[0])) && wg.action.label === 'Let the router itself run it',
    'an import of WireGuard offers the router itself: ' + text(wg.node.kids[0]));
  check(!/let the router itself/.test(text(both.node.kids[0])) && both.action.label !== 'Let the router itself run it',
    'but not where another connection needs sing-box anyway: ' + text(both.node.kids[0]));
  context.location.hash = '';
  context.lack(core, {}).onclick();
  context.lack(router, {}).onclick();
  check(context.lack('stale revision', {}) === null && context.location.hash === '#updater' && made === 1,
    'a refused switch has the button for what is missing, and no other refusal gets one');
  // The button that installs dnsmasq-full: on a yes, with an end that is said, whatever the panel misses meanwhile.
  {
    const errs = fs.readFileSync('web/dist/page-errors.js', 'utf8');
    const press = async (answers, { yes = true, post = null } = {}) => {
      const did = [], says = [];
      let click = null;
      const b = { disabled: false, addEventListener: (_, f) => { click = f; } };
      const ctx = vm.createContext({ t: s => s, L: s => s, setTimeout: f => f(), Promise, errSaid: s => 'said: ' + s, el: () => b,
        toast: (m, kind) => { says.push(kind + ': ' + m); return { remove: () => says.push('gone') }; },
        modalConfirm: async m => { did.push('ask'); says.push(m); return yes; },
        api: { get: async () => { did.push(b.disabled); const a = answers.shift(); if (!a) throw new Error('away'); return a; }, post: async p => { did.push('POST ' + p); if (post) throw new Error(post); } } });
      vm.runInContext(errs.slice(errs.indexOf('const DNSMASQ_FAILED = {'), errs.indexOf('/* /i18n:page-only */')) + '; globalThis.make = dnsmasqButton;', ctx);
      ctx.make(() => { did.push('done'); });
      await click();
      return { did: did.join(', '), says, off: b.disabled };
    };
    const st = o => Object.assign({ offer: false, busy: false, failed: '' }, o);
    let r = await press([st({ busy: true }), null, st({ busy: true }), st()]);
    check(r.did === 'ask, POST /api/native/dnsmasq, true, true, true, true, done' && /settings stay/.test(r.says[0]) && r.says.includes('ok: dnsmasq-full is installed.') && r.says.at(-1) === 'gone' && !r.off,
      'dnsmasq-full is installed on a yes, over a panel that is away, and the page looks again: ' + r.did);
    for (const [failed, words] of [['room', 'There is no room'], ['install', 'could not be downloaded'], ['busy', 'Another Apply is running'], ['back', 'the former dnsmasq is back'], ['lost', 'neither dnsmasq-full nor']]) {
      r = await press([st({ failed, offer: true })]);
      check(!r.did.includes('done') && r.says.some(s => s.startsWith('err: ') && s.includes(words)) && !r.off, 'the swap that failed is said (' + failed + '): ' + r.says.join(' / '));
    }
    r = await press([st({ offer: true })]);
    check(!r.did.includes('done') && !r.says.some(s => s.startsWith('ok')), 'a daemon restarted half way is no success: ' + r.says.join(' / '));
    r = await press([], { yes: false });
    check(r.did === 'ask' && !r.off, 'nothing happens on a no: ' + r.did);
    r = await press([], { post: 'another package operation is running' });
    check(r.did === 'ask, POST /api/native/dnsmasq' && r.says.includes('err: said: another package operation is running') && !r.off, 'a refusal is said: ' + r.says.join(' / '));
    const status = functionSource(app, 'paintRoutingStatus');
    check(/if \(s && s\.fix && !fix\) e\.append\(fix = fixButton\(/.test(status), 'the first list that needs it has the button');
    check(/\(install\|set\)_\/\.test\(f\.fix\.action\)\) row\.append\(fixButton\(\(\) => load\(true\), f\.fix\)\)/.test(app), 'Review has it too and then looks at the router again');
    check(/class: "cs-notes", open: notes\.some\(f => f\.fix\) \? "" : null/.test(app), 'a note with a button is not folded away');
    // The other cure: the routing mode that takes every device along, saved over the settings just read.
    const cure = async (fix, refuse) => {
      const did = []; let click = null;
      const b = { disabled: false, addEventListener: (_, f) => { click = f; } };
      const ctx = vm.createContext({ t: s => s, Object, errSaid: e => e.message, el: (_, a, w) => { did.push(w); return b; }, toast: m => did.push(m), dnsmasqButton: () => 'dnsmasq',
        refreshApplyState: async () => { did.push('state'); },
        api: { get: async () => ({ rev: 7, lan: 'br-lan' }), put: async (p, c, h) => { if (refuse) throw new Error('no'); did.push(p + ' ' + JSON.stringify(c) + ' ' + h['If-Match']); } } });
      vm.runInContext(functionSource(errs, 'cureButton') + '; globalThis.make = cureButton;', ctx);
      const got = ctx.make(async () => { did.push('done'); }, fix);
      if (got !== b) return got;
      await click();
      return did.join(' | ') + (b.disabled ? ' stuck' : '');
    };
    check(await cure() === 'dnsmasq' && await cure({ action: 'install_dnsmasq_full' }) === 'dnsmasq', 'a list that needs dnsmasq-full gets that button');
    check(await cure({ action: 'set_something', id: 'x' }) === '', 'and what a newer daemon offers gets none');
    r = await cure({ action: 'set_routing_mode', id: 'fast' });
    check(r === 'Switch your lists on for all devices | /api/config {"rev":7,"lan":"br-lan","routing_mode":"fast"} 7 | state | done', 'the lists are switched on for all devices with one press', r);
    r = await cure({ action: 'set_routing_mode', id: 'fast' }, true);
    check(r === 'Switch your lists on for all devices | no', 'a refusal is said and nothing goes on', r);
  }
  // On OpenWrt as it ships there are no WireGuard packages: the same press installs them, on a yes, waits
  // while the network is away, and only then names the zone.
  {
    const run = async (answers, yes = true) => {
      const did = [], says = [];
      const need = answers[0];
      const ctx = vm.createContext({ t: (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]), L: s => s, setTimeout: f => f(), Promise, Object, connRouterCan: true, connWgLacksCore: true,
        toast: (m, kind) => { says.push(kind + ': ' + m); return { remove: () => says.push('gone') }; },
        modalConfirm: async m => { did.push('ask'); says.push(m); return yes; },
        api: { get: async p => { if (p === '/api/config') return { rev: 7 }; const a = answers.length > 1 ? answers.shift() : answers[0]; if (!a) throw new Error('away'); return a; },
          post: async p => { did.push('POST ' + p); }, put: async (p, b) => { did.push('zone ' + b.native_firewall_zone); } } });
      const src = conns.slice(conns.indexOf('const WG_FAILED = {'), conns.indexOf('// letRouterRun is the button'));
      vm.runInContext(src + '; globalThis.run = routerRunsIt;', ctx);
      return { ok: await ctx.run(), did: did.join(', '), says, need };
    };
    const zones = [{ name: 'lan', fits: false }, { name: 'wan', fits: true }], st = o => Object.assign({ supported: true, zones, wireguard: false, wireguard_need: 'install', wireguard_busy: false, wireguard_failed: '' }, o);
    const there = st({ wireguard: true, wireguard_need: '' }), busy = st({ wireguard_busy: true });
    let r = await run([st(), busy, null, busy, there]);
    check(r.ok && r.did === 'ask, POST /api/native/wireguard, zone wan' && /will install WireGuard/.test(r.says[0]) && r.says.includes('gone'),
      'WireGuard is installed before the router is given the tunnel: ' + r.did);
    r = await run([st(), busy, st({ wireguard_failed: 'room' })]);
    check(!r.ok && r.did === 'ask, POST /api/native/wireguard' && r.says.some(s => /^err: There is no room for it/.test(s)), 'a failure is said and no zone is saved: ' + r.says.join(' / '));
    r = await run([st({ wireguard_need: 'restart' })], false);
    check(!r.ok && r.did === 'ask' && /its network service has to restart/.test(r.says[0]), 'nothing happens on a no: ' + r.did);
    r = await run([there]);
    check(r.ok && r.did === 'zone wan', 'and with WireGuard there nothing is asked: ' + r.did);
  }
  const loaded = [], sw = vm.createContext({ loadChunk: async n => { loaded.push(n); }, coreLack: () => 'way' });
  vm.runInContext(functionSource(app, 'coreWay') + '; globalThis.run = coreWay;', sw);
  check(await sw.run(core, {}) === 'way' && await sw.run('stale revision', {}) === null && loaded.join() === 'page-connections'
    && /toast\(err\.message, "err", await coreWay\(err\.message, e\)\)/.test(functionSource(app, 'toggleEndpoint')),
    'on the Dashboard too, where the Connections page is not loaded');
}
// Gap 15: a Hysteria2 Realm connection lost its realm on any edit (the form rebuilt params from its
// fields), and QA-053: every save path refused it for having no server. The form renders the realm and
// its STUN servers and collects them, and a realm connection is saved without a server.
{
  const src = fs.readFileSync('web/dist/page-connections.js', 'utf8');
  check(/fInput\("f-realm", /.test(src) && /p\.realm = g\("f-realm"\)/.test(src) && /p\.realm_stun = g\("f-realm-stun"\)/.test(src),
    'the Hysteria2 form shows, and saves, a Realm and its STUN servers');
  check((src.match(/needsServer\(e\) && \(!e\.server \|\| !e\.port\)/g) || []).length === 3,
    'all three save paths let a Realm connection through without a server');
}
// Gap 6: a routing list's exit may be one of the Keenetic's own access policies. The four list-exit
// selects offer them; a saved policy renders first as routingOutboundSelect's "unavailable" entry (the
// list arrives before the policies), so the late answer must relabel that option, never add a second.
{
  const src = fs.readFileSync('web/dist/page-routing.js', 'utf8');
  const fn = functionSource(src, 'addKeeneticPolicies');
  check(/if \(have\) have\.textContent = label; else sel\.appendChild/.test(fn),
    "a saved access policy is relabelled, not listed twice");
  // Five since the ready-list catalogue asks the route while adding; rlMarkExits only relabels options.
  check((src.match(/addKeeneticPolicies\((?:rlMarkExits\(|placeholder\()?routingOutboundSelect\(/g) || []).length === 5,
    'every list-exit select offers the access policies');
}
// QA-050: Routing -> Import showed a pasted HydraRoute file's groups under "This Keenetic's own lists":
// the paste replaces the rows, and the heading stayed. The heading follows the answer's source.
{
  const src = fs.readFileSync('web/dist/page-routing.js', 'utf8');
  const fn = functionSource(src, 'openRoutingImport');
  check(/const show = \(res\) => \{[^]*?keen\.hidden = res\.source !== "keenetic";/.test(fn),
    "the Keenetic heading shows only over the Keenetic's own lists");
}
// QA-042: the external-tunnel form saved protocol "", server "" and port 0 whatever the tunnel had, so
// renaming an adopted tunnel blanked fields the form does not even show. It must carry them through.
{
  const src = fs.readFileSync('web/dist/page-connections.js', 'utf8');
  const form = functionSource(src, 'externalForm');
  check(/protocol: ep\.protocol \|\| ""/.test(form) && /server: ep\.server \|\| ""/.test(form) && /port: ep\.port \|\| 0/.test(form),
    'the external-tunnel form keeps the protocol, server and port it does not show');
}

// QA-040: a battery row the Diagnostics chunk adds (the per-exit service check) is not in app.js's
// HC_ORDER. The rows, the "Checking… n/m" counter and the crash fallback read HC_ORDER alone, so the
// row stayed invisible while it ran and the counter could read 13/13 with it still out.
{
  const src = fs.readFileSync('web/dist/page-diagnostics.js', 'utf8');
  const fn = functionSource(src, 'batteryIds');
  const batteryIds = new Function('hcIds', 'CHECKS', fn + '; return batteryIds;')(
    (res) => ['core', 'internet', ...Object.keys(res).filter(id => !['core', 'internet'].includes(id))],
    { core: 1, internet: 1, services: 1 });
  const ids = batteryIds({ dns: {} });
  check(ids.join() === 'core,internet,dns,services',
    "batteryIds lists the fixed rows, the server rows, then the chunk's own checks before they report", ids.join());
  const paint = functionSource(src, 'paintBattery');
  check(/const ids = batteryIds\(res\);\s*if \(!h\.running\) ids\.sort\(\(a, b\) => hcRank\(res\[a\]\) - hcRank\(res\[b\]\)\);[^\n]*\n\s*ids\.forEach\(id => wrap\.appendChild\(healthRowEl/.test(paint),
    'the rows come from batteryIds, so a running chunk check shows as checking; a finished run lists problems first');
  check(/const ids = batteryIds\(res\);[^\n]*t\("Checking… \{0\}\/\{1\}", ids\.filter\(id => res\[id\]\)\.length, ids\.length\)/.test(paint),
    "the progress counts every row, not only app.js's fixed list");
  check(/HC_LABEL\.services = L\("Services through each exit"\)/.test(src),
    'the chunk names its own row, so it is labelled while still pending');
}

// An SSH private key imported from a sing-box config is a list of lines (sing-box's private_key is
// listable), and the API keeps it so. The form rendered it with String(), which joins with commas:
// opening such a connection and saving it unchanged sent a key the daemon refuses as not PEM. Every
// multi-line field must join a list with line breaks, never hand fText a raw param.
{
  const src = fs.readFileSync('web/dist/page-connections.js', 'utf8');
  const form = functionSource(src, 'manualForm');
  check(/fText\("f-ssh-key", "Private key", asList\(P\.private_key\)\.join\("\\n"\)/.test(form),
    'the SSH private key field joins a list of lines with line breaks');
  check(!/fText\("[^"]+", "[^"]+", P\./.test(form),
    'no multi-line field is given a raw param that String() would comma-join');
  const asList = new Function(functionSource(app, 'asList') + '; return asList;')();
  const lines = ['-----BEGIN OPENSSH PRIVATE KEY-----', '(demo key - not usable)', '-----END OPENSSH PRIVATE KEY-----'];
  check(asList(lines).join('\n') === lines.join('\n') && asList(lines.join('\n')).join('\n') === lines.join('\n'),
    'a list and a text key render as the same PEM text');
  check(/t\("TCP only, no UDP \(calls, games\)\./.test(form),
    'the SSH form says the exit carries TCP only');
}

// Gap 13 (slice b): the Telegram bridge's Settings card and dialog. The secret reaches the page only
// inside the tg://proxy link, shown only while the bridge serves; a new secret asks first and changes
// nothing else; a router without the binary is sent to Components, where the row must then exist.
{
  const tg = fs.readFileSync('web/dist/page-telegram.js', 'utf8');
  const text = (n) => (n == null ? '' : typeof n !== 'object' ? String(n) : (n.children || []).map(text).join(''));
  const context = vm.createContext({
    el: (tag, attrs = {}, ...children) => ({ tag, attrs, children: children.flat().filter((c) => c != null && c !== false) }),
    t: (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]),
  });
  vm.runInContext(`${functionSource(tg, 'tgBridgePill')}\n${functionSource(tg, 'tgBridgeSummary')}\n`
    + `${functionSource(tg, 'tgBridgeBody')}\n`
    + 'globalThis.pill = tgBridgePill; globalThis.summary = tgBridgeSummary; globalThis.body = tgBridgeBody;', context);
  const pill = (v) => { const p = context.pill(v); return p.attrs.class + '/' + text(p); };
  check(pill({ enabled: true, installed: true, running: true }) === 'pill ok/running', 'a serving bridge reads running',
    pill({ enabled: true, installed: true, running: true }));
  check(pill({ enabled: true, installed: false }) === 'pill err/not installed'
    && pill({ enabled: false, installed: false }) === 'pill muted/not installed',
    'a missing binary is named first, as a fault only when the bridge is on');
  check(pill({ enabled: true, installed: true }) === 'pill err/stopped' && pill({ enabled: false, installed: true }) === 'pill muted/off',
    'an installed bridge that does not serve reads stopped when on, off when off');
  check(context.summary({ running: true, listen: '10.0.0.1:1443', last_error: 'old' }) === '⁦10.0.0.1:1443⁩',
    'a serving bridge out of any crash loop shows where it listens, isolated for right-to-left pages, and no stale error');
  // Review of slice b: a bridge in a restart loop is up between restarts. The daemon's crash_loop (the
  // review's own "keeps exiting" rule) wins over running, in the pill and in the line beside it.
  const looping = { enabled: true, installed: true, running: true, crash_loop: true, exits: 5, listen: '10.0.0.1:1443',
    last_error: 'it last exited with: failed to bind 10.0.0.1:1443: Address in use (os error 98)' };
  check(pill(looping) === 'pill warn/Crash-loop' && pill({ ...looping, running: false }) === 'pill warn/Crash-loop',
    'a bridge that keeps exiting reads as a crash loop (warning), up between restarts or not', pill(looping));
  check(context.summary(looping) === looping.last_error && context.summary({ ...looping, running: false }) === looping.last_error,
    'a bridge that keeps exiting shows how it last ended, not only its address', context.summary(looping));
  const demo = 'This is the demo: the bridge runs only on a router.';
  check(context.summary({ enabled: true, running: false, installed: true, listen: '10.0.0.1:1443', last_error: demo }) === demo,
    "a bridge that does not serve shows the daemon's own reason, e.g. the demo's");
  const form = (port) => ({ enabled: { checked: true }, port: { value: port }, cfDomain: { value: ' tg.example.com ' }, cfWorker: { value: '' } });
  const b = context.body(form(''));
  check(!('secret' in b) && b.enabled === true && b.port === 0 && b.cf_domain === 'tg.example.com' && b.cf_worker_domain === '',
    'a save sends no secret (the saved one is kept) and a blank port as the default', JSON.stringify(b));
  check(context.body(form('2443')).port === 2443, 'a typed port is sent as a number');

  const bridge = tg.slice(tg.indexOf('function tgBridgePill('));
  check(!/\.secret\b/.test(bridge), 'the bridge code reads no secret field: the secret is shown only inside the link');
  const mgr = functionSource(tg, 'tgBridgeManage');
  check(/const serving = v\.running && !v\.crash_loop;/.test(mgr) && /if \(!serving \|\| !v\.link\) return;/.test(mgr)
    && /JSON\.stringify\(\[!!v\.installed, serving \? v\.link \|\| "" : ""\]\)/.test(mgr),
    'the link and its QR code are shown only while the bridge serves, never up between crash-loop restarts');
  check(/e\.native_managed && !e\.carried_by_kernel && e\.role !== "core" && e\.role !== "service"/.test(functionSource(updater, 'kernelCarriedNote')),
    'a package-managed bridge is not named a second time in the package-manager sentence under its own row');
  check(/el\("img", \{ src: "data:image\/svg\+xml;charset=utf-8," \+ encodeURIComponent\(v\.qr_svg\)/.test(mgr),
    'the QR code is an <img> of the daemon\'s SVG, never markup parsed into the page');
  check(/if \(!await modalConfirm\(t\("Make a new secret\?[^"]*"\),\s*\{ danger: true, title: t\("[^"]*"\), okLabel: t\("[^"]*"\) \}\)\) return;\s*put\(regen, \{ enabled: !!v\.enabled, port: v\.port \|\| 0, cf_domain: v\.cf_domain \|\| "",\s*cf_worker_domain: v\.cf_worker_domain \|\| "", regenerate_secret: true \}\);/.test(mgr),
    'a new secret asks first, then sends the saved settings back unchanged with regenerate_secret');
  check(/view\.appendChild\(telegramCard\(\)\);\s*view\.appendChild\(telegramCard\(true\)\);/.test(app)
    && /\(bridge \? tgBridgeCardFill : telegramCardFill\)\(slot\)/.test(functionSource(app, 'telegramCard')),
    'Settings shows the bridge card next to the bot card, filled from the route chunk');
  // The 15-second refresh repaints a Telegram card only when its state changed: rebuilding it replaced
  // the button and the bridge's install link under a keyboard user (the keyboard gate's flake on 0.6.5).
  for (const fn of ['telegramCardFill', 'tgBridgeCardFill']) {
    check(/^function \w+\(slot\) \{\s*if \(slot\._tgRefresh\) return slot\._tgRefresh\(\);/.test(functionSource(tg, fn)),
      `${fn}: a refresh of a filled card re-reads the state instead of rebuilding the card`);
  }
  {
    const lctx = vm.createContext({ answers: [], fills: 0 });
    vm.runInContext(`const api = { get: () => Promise.resolve(answers.shift()) };
      ${functionSource(tg, 'tgCardLoad')}
      globalThis.slot = {};
      globalThis.go = () => tgCardLoad(slot, '/x', () => { fills++; }, () => {});`, lctx);
    lctx.answers.push({ a: 1 }, { a: 1 }, { a: 2 });
    await vm.runInContext('go()', lctx);
    await vm.runInContext('slot._tgRefresh()', lctx);
    await vm.runInContext('slot._tgRefresh()', lctx);
    check(lctx.fills === 2, 'tgCardLoad repaints on the first read and on a change, not on a same answer', String(lctx.fills));
  }

  const ctx = vm.createContext({});
  vm.runInContext(`${functionSource(updater, 'componentsToShow')}\nglobalThis.run = componentsToShow;`, ctx);
  const shown = ctx.run([{ id: 'sing-box', role: 'core' }, { id: 'tg-ws-proxy', role: 'service' }, { id: 'mihomo', role: 'standalone' }])
    .map((e) => e.id);
  check(shown.includes('tg-ws-proxy') && !shown.includes('mihomo'),
    "the bridge's Components row is shown, so the card's pointer leads somewhere", JSON.stringify(shown));
  const row = functionSource(updater, 'engineRow');
  check(/optional: e\.id === "sing-box" \|\| e\.role === "service"/.test(row),
    'an absent service is optional in the verdict, not a gap');
  check(/if \(!noRelease && e\.role === "service" && !installed\.present\) \{\s*p\.acts\.appendChild\(el\("button", \{ class: "btn btn-sm", "aria-label": t\("Install \{0\}", e\.name\),\s*onclick: ev => installLatest\(e, ev\.currentTarget\) \}, t\("Install"\)\)\);/.test(row),
    'an absent service gets a one-click Install of the newest release, not a primary one');
  // A WayHop from the distribution's own feed: no release of any engine is offered, WayHop's own row
  // names the command, and Settings has no self-update switch.
  check(/const noRelease = noMutate \|\| !!e\.feed_only;/.test(row) && !/if \(!noMutate && [^\n]*installLatest/.test(row)
      && (row.match(/!noMutate/g) || []).length === 3 && /if \(managed \|\| e\.feed_only\) return;/.test(row),
    'a feed build offers no release download on any engine row', String((row.match(/!noMutate/g) || []).length));
  check(/if \(UPD_AUTO_IDS\.includes\(e\.id\) && !advanced && \(managed \|\| !e\.feed_only\)\) \{/.test(row),
    'a feed build has no automatic update block for a program it cannot update');
  check(/if \(!s\.feed_only\) p\.acts\.appendChild\([^\n]*selfUpdate/.test(updater) && updater.includes('s.feed_only ? t("Update it over SSH with: {0}", s.upgrade_command)'),
    'a feed build names the upgrade command instead of an Update button');
  check(/if \(!\(\(state\.health \|\| \{\}\)\.build \|\| \{\}\)\.channel\) line\.appendChild\(downloadPathRow\(s\)\);/.test(updater)
      && /\.some\(e => e\.feed_only\) \? "" : " · " \+ \(mirrorCount/.test(app),
    'a feed build shows no download path and no mirrors: it downloads no component');
  check(updater.includes('t("For AmneziaWG install the packages {0} with {1}. This WayHop comes'),
    'the AmneziaWG hint of a feed build starts with what to do: only its first sentence is open');
  check(/if \(!\(\(state\.health \|\| \{\}\)\.build \|\| \{\}\)\.channel\) row\(t\("WayHop updates itself"\)/.test(app),
    'Settings of a feed build has no self-update switch');
  // No package feed carries a router service: the package-manager install box only ever said "Not
  // possible here" in red under the Install that works.
  check(/\} else if \(!installed\.present && !byKernel && !unknownOwner && pmKind && !e\.companion && e\.role !== "service"\) \{/.test(row),
    'a router service gets no package-manager install box');
  // The row's role hint is a word every dictionary carries, not the raw "service".
  const hints = vm.runInContext(`${updater.match(/const ENGINE_ROLE_HINT = \{[^}]*\};/)[0]}\nENGINE_ROLE_HINT`, vm.createContext({}));
  const noHint = fs.readdirSync('web/i18n').filter((f) => f.endsWith('.json') && f !== 'langs.json')
    .filter((f) => !(hints.service in JSON.parse(fs.readFileSync(`web/i18n/${f}`, 'utf8'))));
  check(hints.service === 'router service' && noHint.length === 0, 'a router service row names its role in every language',
    JSON.stringify({ hint: hints.service, missing: noHint }));

  // installLatest: a declined question gives the button back (it stayed disabled until a reload), and
  // a release list that cannot be read is said in the button's own row and a toast (it went into a
  // row updItem() had just built and nothing attached).
  {
    const detail = { id: 'detail' };
    const mkBtn = () => ({ disabled: false, textContent: 'Install', attrs: {},
      setAttribute(k) { this.attrs[k] = true; if (k === 'disabled') this.disabled = true; },
      removeAttribute(k) { delete this.attrs[k]; if (k === 'disabled') this.disabled = false; },
      closest: (sel) => (sel === '.upd-item' ? { querySelector: (q) => (q === '.upd-detail' ? detail : null) } : null) });
    const seen = { toasts: [], rowErr: [], built: 0, posted: 0 };
    let versions = async () => ({ latest: 'v1.13.19' });
    let answer = false;
    const ictx = vm.createContext({
      t: (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]),
      api: { get: () => versions(), post: async () => { seen.posted++; return { installed: 'v1.13.19' }; } },
      modalConfirm: async () => answer,
      toast: (m, kind) => seen.toasts.push(kind + ':' + m),
      updRowErr: (vbox, m) => seen.rowErr.push([vbox, m]),
      updItem: () => { seen.built++; return { vbox: { id: 'detached' } }; },
      updRows: new Map(), updAdvRows: new Map(), paintUpdVerdict: () => {}, route: () => {},
    });
    vm.runInContext(`${functionSource(updater, 'installLatest')}\n${functionSource(updater, 'installVersion')}\n`
      + 'globalThis.run = installLatest;', ictx);
    const e = { id: 'tg-ws-proxy', name: 'Telegram bridge (tg-ws-proxy-rs)', installed: { present: true } };
    let btn = mkBtn();
    await ictx.run(e, btn);
    check(!btn.disabled && seen.posted === 0, 'a declined "Download and install…?" gives the Install button back',
      JSON.stringify({ disabled: btn.disabled, posted: seen.posted }));
    // u1: a first install was just asked for by its button and is not asked about again.
    await ictx.run({ id: 'tg-ws-proxy', name: 'Telegram bridge' }, mkBtn());
    check(seen.posted === 1, 'a first install goes ahead without a second question', String(seen.posted));
    versions = async () => { throw new Error('GitHub answered 403'); };
    btn = mkBtn();
    await ictx.run(e, btn);
    check(!btn.disabled && seen.built === 0 && seen.rowErr.length === 1 && seen.rowErr[0][0] === detail
      && /GitHub answered 403/.test(seen.rowErr[0][1]) && seen.toasts.some((m) => /^err:.*GitHub answered 403/.test(m)),
    'an unreadable release list is said in the row the button sits in, and in a toast',
    JSON.stringify({ disabled: btn.disabled, built: seen.built, rowErr: seen.rowErr.map(([v, m]) => [v && v.id, m]), toasts: seen.toasts }));
  }
}

// The query path's catch-all row names the resolver that really answers what no rule matches. In fast
// and mixed mode the core drops FakeIP servers (the Apply check reads the plane the same way), so an
// enabled FakeIP server at the top was shown as "everything else" while the next one answered.
{
  const context = vm.createContext({});
  vm.runInContext(functionSource(dns, 'dnsAnswersAll') + '; globalThis.run = dnsAnswersAll;', context);
  const servers = [
    { tag: 'fake', type: 'fakeip', enabled: true },
    { tag: 'off', type: 'https', enabled: false },
    { tag: 'cf', type: 'https', enabled: true },
  ];
  const answers = (final, tun) => context.run({ final, servers }, tun);
  check(answers('', false) === 'cf', 'no default, no TUN: the FakeIP server is left out and cf answers', answers('', false));
  check(answers('', true) === 'fake', 'no default, TUN: the FakeIP server at the top answers', answers('', true));
  check(answers('fake', false) === 'cf', 'a FakeIP default without TUN is left out too', answers('fake', false));
  check(answers('fake', true) === 'fake' && answers('cf', false) === 'cf', 'a default the core keeps answers');
  check(context.run({ final: '', servers: [] }, false) === '', 'no server at all names none');
  const path = functionSource(dns, 'dnsQueryPath');
  check(path.includes('dnsAnswersAll(dnsState, tun)') && !path.includes('servers.find(s => s.enabled)'),
    'the catch-all row is drawn from that reading', path.slice(path.indexOf('"★"') - 60, path.indexOf('"★"') + 80));
  check(app.includes('dnsQueryPath(nat, !!(resp && resp.tun), resp && resp.lists)'), 'and renderDNS hands it the plane GET /api/dns reports');
}

// The IPv6 warning names the routes IPv6 leaves open. It said "the DNS redirect and refusals cover
// IPv4 only" for any gap, DoT alone included, while IPv6 had its own :53 redirect.
{
  const context = vm.createContext({});
  vm.runInContext(functionSource(dns, 'dnsIPv6Routes') + '; globalThis.run = dnsIPv6Routes;', context);
  check(context.run(['dot']) === 'DoT (:853)', 'DoT alone is named alone', context.run(['dot']));
  check(context.run(['53', 'dot', 'doh']) === ':53, DoT (:853), DoH',
    'and every open route is named, in order', context.run(['53', 'dot', 'doh']));
  const path = functionSource(dns, 'dnsQueryPath');
  check(path.includes('dnsIPv6Routes(eff.ipv6_gaps)') && !path.includes('the DNS redirect and refusals cover IPv4 only'),
    'the warning is built from ipv6_gaps, not one sentence for every gap set');
}

// Diagnostics' "Lists matching traffic" decides its unit per list (QA-113 review). It used to decide
// once for the page: in hybrid mode, with a rule-set list at 500 core connections and the kernel's
// lists idle, the page read the kernel's figure for every list, found none, and said "none yet".
// Each list now shows the kernel's packets where it has some, else the core's connections, and the
// packets note appears only beside a packet figure.
{
  const fmt = (s, ...a) => String(s).replace(/\{(\d)\}/g, (_, i) => a[i]);
  const listsRow = async (lists) => {
    const answers = {
      '/api/health': { singbox: { running: true } }, '/api/pbr/status': { installed: true, zones: 2, verified: true },
      '/api/state': {}, '/api/routing/traffic': { lists },
    };
    const el = (tag, attrs, ...kids) => Object.assign(tinyEl(tag, attrs, ...kids), { replaceChildren(...k) { this.children = k; } });
    const context = vm.createContext({
      // The lists' names come from the profile: nameOf names exits, and a stub that named lists here
      // hid the panel showing "cidr-telegram" where the list is called "Telegram networks".
      el, t: fmt, state: { profile: { rules: [], dns: {}, routing_lists: [{ id: 'srs', name: 'RU bundle' }, { id: 'yt', name: 'YouTube' }] } }, nameOf: (id) => id,
      api: { get: async (p) => answers[p] },
    });
    vm.runInContext(`${functionSource(diagnostics, 'diagNowCard')}\nglobalThis.run = diagNowCard;`, context);
    const card = context.run();
    await new Promise((r) => setTimeout(r, 20));
    let found = null;
    walk(card, (n) => {
      if (!found && n.attrs?.class === 'diag-now-row' && n.children[0]?.children[0] === 'Lists matching traffic') found = n;
    });
    return found && { value: found.children[1].children[0], note: found.children[2] ? found.children[2].children[0] : '' };
  };
  try {
    const idle = { live: 0, conns: 0, bytes: 0, kernel: { packets: 0, bytes: 0 } };
    let row = await listsRow({ srs: { live: 3, conns: 500, bytes: 9e6 }, k1: idle, k2: idle });
    check(row && row.value === 'RU bundle (500 conns)' && row.note === '',
      'Diagnostics names a core-counted list by its connections while the kernel\'s lists are idle', JSON.stringify(row));
    row = await listsRow({ srs: { live: 3, conns: 500, bytes: 9e6 }, yt: { live: 0, conns: 0, bytes: 0, kernel: { packets: 52341, bytes: 7e7 } }, k2: idle });
    check(row && row.value === 'YouTube (52341 pkts), RU bundle (500 conns)' && row.note === 'packets since the rules were installed',
      'Diagnostics gives each list its own unit, and the packets note only beside a packet figure', JSON.stringify(row));
  } catch (e) { check(false, 'Diagnostics\' lists row could not be rendered', e.message); }
}

// A feed that loaded without a line no list may carry was not a failure (QA-111 review). The refresh
// answers such lines under `refused`, by list; the Refresh-sources toast counted one as "1 failed" in
// red and named nothing, and adding a preset said its source "could not be fetched" though it loaded.
// Both now name the list and what was left out, and count only real failures as failed.
{
  const routing = fs.readFileSync('web/dist/page-routing.js', 'utf8');
  const fmt = (s, ...a) => String(s).replace(/\{(\d)\}/g, (_, i) => a[i]);
  const base = (answer, toasts) => ({
    t: fmt, tn: (k, n, ...a) => fmt(String(k).split('|')[n === 1 ? 0 : 1], n, ...a),
    toast: (m, kind) => toasts.push(kind + ':' + m), loadProfile: async () => {}, reread: async () => {}, route: () => {},
    redactSecrets: (s) => s, errWords: async () => {}, errSaid: (s) => s.replace('i/o timeout', 'did not answer in time'), el: (tag, a) => a.class, nameOf: (id) => id, rlOutboundFor: () => 'nl',
    state: { profile: { routing_lists: [{ id: 'cf', name: 'Cloudflare' }, { id: 'ru', name: 'RU' }] } },
    api: { post: async (p) => (p === '/api/routing/refresh' ? answer : {}) },
  });
  const helper = () => functionSource(routing, 'refusedLines');
  try {
    const refreshToasts = async (answer) => {
      const toasts = [];
      const context = vm.createContext(base(answer, toasts));
      vm.runInContext(`${helper()}\n${functionSource(app, 'refreshCidrSources')}\nglobalThis.run = refreshCidrSources;`, context);
      await context.run(null);
      return toasts;
    };
    const asked = 2;
    let toasts = await refreshToasts({ changed: true, errors: [], refused: { cf: ['0.0.0.0/0'] }, asked });
    check(toasts.length === 1 && /^info:/.test(toasts[0]) && /Cloudflare/.test(toasts[0]) && /0\.0\.0\.0\/0/.test(toasts[0])
      && !/failed/.test(toasts[0]), 'a refusal is named in the Refresh-sources toast, not counted as failed', JSON.stringify(toasts));
    toasts = await refreshToasts({ changed: false, errors: ['refresh "ru": HTTP 404'], refused: { cf: ['0.0.0.0/0', '0.0.0.0/1', '::/0', '0.0.0.0/2'] }, asked });
    check(toasts.length === 1 && /^err:/.test(toasts[0]) && /1 failed/.test(toasts[0]) && /Cloudflare/.test(toasts[0]) && /\+1/.test(toasts[0]),
      'a real failure is counted beside a named refusal', JSON.stringify(toasts));
    // A failure was a bare count: which list, and why, was nowhere on the page when its source answered the next moment.
    toasts = await refreshToasts({ changed: false, errors: ['refresh "ru": i/o timeout'], failed: { ru: 'i/o timeout' }, refused: {}, asked: 6 });
    check(toasts.length === 1 && toasts[0] === 'err:No changes · 6 sources · 1 failed · RU: did not answer in time', 'the refresh names the list that failed and says why', JSON.stringify(toasts));
    {
      const saw = [], btn = { disabled: false, childNodes: ['↻ Refresh sources'], replaceChildren: (...k) => saw.push(k.join('')) };
      const ctx = base({ changed: false, errors: [], refused: {}, asked: 1 }, []), post = ctx.api.post;
      ctx.api.post = async (p) => { saw.push(btn.disabled); return post(p); };
      vm.createContext(ctx); vm.runInContext(helper() + functionSource(app, 'refreshCidrSources') + ';globalThis.run = refreshCidrSources;', ctx);
      await ctx.run(btn); saw.push(btn.disabled);
      check(saw.join('|') === 'spin Refreshing…|true|↻ Refresh sources|false', 'the button says that the refresh is running, and is itself again after it', saw.join('|'));
    }
    // Only lists with an address feed were counted: after refreshing a name feed or a rule-set the panel said no list had a source.
    toasts = await refreshToasts({ changed: true, waits: false, errors: [], refused: {}, asked: 1, lists: [] });
    check(toasts.length === 1 && /^ok:Refreshed · 1 source — the update goes in by itself/.test(toasts[0]), 'a refresh of a name feed or a rule-set counts as one', JSON.stringify(toasts));
    toasts = await refreshToasts({ changed: false, errors: [], refused: {}, asked: 0, lists: [] });
    check(toasts.length === 1 && /No list that is on has a source/.test(toasts[0]), 'with nothing to ask the toast says so', JSON.stringify(toasts));
    const btn = app.match(/id: "rl-refresh", type: "button", hidden: ([^\n]+?), title: t\(/);
    const hid = btn && new Function('state', 'return ' + btn[1]);
    const on = (l) => hid({ profile: { routing_lists: [l] } });
    // el() writes any value but null, so false would hide the button too.
    check(hid && on({ domain_source: 'x' }) === null && on({ cidr_source: 'x' }) === null && on({ source: 'x' }) === '' && on({ cidr_source: 'x', enabled: false }) === '',
      '"Refresh sources" is there at once with a feed, and waits for the daemon with rule-sets only', btn && btn[1]);
    check(/if \(again && \(st \|\| \[\]\)\.some\(s => s\.own\)\) again\.hidden = false;/.test(functionSource(app, 'paintRoutingStatus')), 'which shows it where WayHop downloads them itself');
    const auto = functionSource(app, 'automationCard').match(/const feeds = [^;]+\.filter\((l => [^;]+)\);/);
    const counts = auto && new Function('return ' + auto[1])();
    check(counts && counts({ source: 'x' }) && counts({ domain_source: 'x' }) && counts({ cidr_source: 'x', enabled: true }) && !counts({ source: 'x', enabled: false }) && !counts({ manual: ['a.example'] }),
      'Settings counts every list that is on and has a source, rule-sets included', auto && auto[1]);

    const addToasts = async (answer) => {
      const toasts = [];
      const ctx = base(answer, toasts);
      ctx.state.profile.routing_lists = []; // the new list reaches the page's profile only after the toast
      const context = vm.createContext(ctx);
      vm.runInContext(`${helper()}\n${functionSource(routing, 'addPreset')}\nglobalThis.run = addPreset;`, context);
      await context.run({ id: 'cf', name: 'Cloudflare', cidr_source: 'https://example.invalid/cf.lst' }, null);
      return toasts;
    };
    toasts = await addToasts({ changed: true, errors: [], refused: { cf: ['0.0.0.0/0'] } });
    check(!toasts.some((m) => /could not be fetched/.test(m)) && toasts.some((m) => /^info:.*Cloudflare.*0\.0\.0\.0\/0/.test(m)),
      'adding a preset whose feed carried a refused line says what was left out, not that the feed failed', JSON.stringify(toasts));
  } catch (e) { check(false, 'the refresh toasts could not be run', e.message); }
}

// Gap 17 (ECH), after its review. The DNS hint said the config is looked up "at each connection" (the
// record is kept for its TTL) and nothing of the name a plain DNS server sees. A Hysteria 2 or TUIC link
// that asked for the lookup opened on "Off", so saving it dropped the ECH unsaid; it opens on an empty
// pasted config the save asks for. A Reality link's ECH config, kept switched off, was said on every
// Apply with nothing to do about it; the form says it under Reality and the bulk import says it once.
{
  const src = fs.readFileSync('web/dist/page-connections.js', 'utf8');
  const ech = functionSource(src, 'fECH');
  check(/t\("The router's DNS looks the config up and keeps it for the record's TTL\. Over plain DNS the name ECH hides goes out in the clear;/.test(ech) &&
    !/at each connection/.test(ech), "the ECH DNS hint names the record's TTL and what plain DNS discloses");
  check(/sel\.value = modes\.some\(m => m\[0\] === mode\) \? mode : "config";/.test(ech),
    'a QUIC connection that asked for the DNS lookup opens on the pasted config, not on off');
  const form = functionSource(src, 'manualForm');
  check(/const realityECH = T\.type === "reality" && T\.ech && T\.ech\.config \? el\("div", \{ class: "hint" \}, t\("This link's ECH config is not used: sing-box cannot combine ECH with Reality\."\)\) : null;/.test(form) &&
    /add\((A\()?echBox\)?, (A\()?realityECH\)?\);/.test(form) && /if \(realityECH\) realityECH\.style\.display = on \? "" : "none";/.test(form),
    "the form says, under Reality only, that the link's ECH config is not used");
  const bulkSrc = src.slice(src.indexOf('api.post("/api/endpoints/bulk"'), src.indexOf('"Add selected")'));
  check(/if \(r\.notes && r\.notes\.length\) toast\(redactSecrets\(r\.notes\.join\("; "\)\), "info"\);/.test(bulkSrc),
    "the bulk import shows the daemon's notes (an ECH config on a Reality link), redacted");
}
// Gap 21 (multiplex). The connection form has a Multiplex section on the four protocols whose sing-box
// outbound takes one, and collect() builds the endpoint from nothing, so the block must be set from the
// section or it is lost on the first save (the keep-list trap); a protocol without the field has no
// section, so switching to it drops the block. The hints say what the server must run, and every new
// string is in every dictionary. The subscription preview shows the importer's notes (a Clash smux
// setting sing-box has no field for), redacted.
{
  const src = fs.readFileSync('web/dist/page-connections.js', 'utf8');
  const mux = functionSource(src, 'fMux');
  const form = functionSource(src, 'manualForm');
  check(/if \(\["vless", "vmess", "trojan", "shadowsocks"\]\.includes\(proto\)\) add\((A\()?fMux\(ep\.multiplex, dyn\.querySelector\("#f-flow"\)\)\)?\);/.test(form),
    'the Multiplex section is rendered for vless, vmess, trojan and shadowsocks only');
  check(/const muxBox = document\.getElementById\("f-mux-box"\);\s*const mux = muxBox && muxBox\.value\(\);\s*if \(mux\) out\.multiplex = mux;/.test(form),
    'collect() sets the multiplex from its section, so a save keeps it and another protocol drops it');
  check(/if \(proto !== "h2mux" \|\| M\.protocol\) m\.protocol = proto;/.test(mux) && /fresh \? 4 : M\.max_connections/.test(mux),
    'an untouched save keeps an imported default protocol, and a new multiplex starts with a pool');
  const keys = ['Multiplex', 'Max connections', 'Min streams', 'Max streams', 'Padding', 'Upload, Mbps', 'Download, Mbps',
    'TCP Brutal needs Linux on the server, its tcp-brutal module and Brutal in the inbound; otherwise every connection fails.',
    // Vision alone: the old hint said it "works only with a sing-box or mihomo server" with Vision,
    // as if another server worked without it. A sing-box server needs multiplex on in the INBOUND
    // (route.go refuses the connection otherwise); "speaks sing-mux" promised more than that.
    'Vision does not reach the multiplexed streams.',
    'The server needs multiplex switched on in its sing-box inbound, or mihomo; Xray, 3x-ui and Marzban servers drop every connection.'];
  check(keys.every((k) => mux.includes('t(' + JSON.stringify(k) + ')')), 'the Multiplex section names its fields and hints through t()');
  const dropped = ['With Vision it works only with a sing-box or mihomo server, and Vision does not reach the multiplexed streams.',
    'The server must speak sing-mux (sing-box, mihomo): Xray, 3x-ui and Marzban servers drop every connection.'];
  const dicts = fs.readdirSync('web/i18n').filter((f) => f.endsWith('.json') && f !== 'langs.json');
  const missing = [], stale = [];
  for (const f of dicts) {
    const d = JSON.parse(fs.readFileSync('web/i18n/' + f, 'utf8'));
    for (const k of keys) if (!d[k]) missing.push(f + ': ' + k);
    for (const k of dropped) if (k in d) stale.push(f + ': ' + k);
  }
  check(dicts.length >= 10 && missing.length === 0, 'every Multiplex string is in every dictionary', missing.join('; '));
  check(stale.length === 0 && !dropped.some((k) => src.includes(k)), 'the wrong server and Vision hints are gone', stale.join('; '));

  // The section, run: TCP Brutal holds one connection and the generator drops the pool beside it, so
  // while Brutal is ticked the pool is hidden and not saved (the prefilled 4/4 was shown and sent). The
  // switch and the protocol name "Multiplex" for a screen reader: the dialog has its own "Protocol".
  const mkNode = (tag) => {
    const n = { tag, kids: [], attrs: {}, style: {}, on: {}, id: '', value: '', checked: false, className: '' };
    n.setAttribute = (k, v) => { n.attrs[k] = String(v); if (k === 'id') n.id = v; if (k === 'value') n.value = String(v); if (k === 'checked') n.checked = true; };
    n.appendChild = (k) => { n.kids.push(k); if (tag === 'select' && k.tag === 'option' && n.value === '') n.value = k.value; return k; };
    n.append = (k) => { n.appendChild(typeof k === 'string' ? { tag: '#text', text: k, kids: [] } : k); };
    n.addEventListener = (ev, fn) => { (n.on[ev] = n.on[ev] || []).push(fn); };
    n.querySelector = (s) => {
      const id = s.replace(/^#/, '');
      const walk = (x) => { for (const k of x.kids) { if (k.id === id) return k; const r = k.kids && walk(k); if (r) return r; } return null; };
      return walk(n);
    };
    return n;
  };
  const document = { createElement: mkNode };
  const ctx = vm.createContext({ document, t: (s) => s });
  vm.runInContext([functionSource(app, 'el'), functionSource(src, 'fInput'), functionSource(src, 'fSelect'),
    functionSource(src, 'fCheck'), mux, 'globalThis.run = fMux;'].join('\n'), ctx);
  const fire = (box) => (box.on.change || []).forEach((fn) => fn());
  const pool = (box) => box.querySelector('#f-mux-maxc');
  const shown = (box, node) => { for (let p = node; p; p = p.parent) if (p.style.display === 'none') return false; return true; };
  const parented = (box) => { const walk = (x) => x.kids.forEach((k) => { k.parent = x; if (k.kids) walk(k); }); walk(box); return box; };

  const fresh = parented(ctx.run(undefined, null));
  fresh.querySelector('#f-mux').checked = true; fire(fresh);
  check(shown(fresh, pool(fresh)) && JSON.stringify(fresh.value()) === '{"enabled":true,"max_connections":4,"min_streams":4}',
    'a new multiplex shows and saves its 4/4 pool', JSON.stringify(fresh.value()));
  fresh.querySelector('#f-mux-brutal').checked = true;
  fresh.querySelector('#f-mux-up').value = '50'; fresh.querySelector('#f-mux-down').value = '100'; fire(fresh);
  check(!shown(fresh, pool(fresh)) && JSON.stringify(fresh.value()) === '{"enabled":true,"brutal":{"enabled":true,"up_mbps":50,"down_mbps":100}}',
    'with TCP Brutal ticked the pool is hidden and not saved', JSON.stringify(fresh.value()));
  const stored = parented(ctx.run({ enabled: true, protocol: 'smux', max_connections: 4, min_streams: 4, brutal: { enabled: true, up_mbps: 50, down_mbps: 100 } }, null));
  check(!shown(stored, pool(stored)) && JSON.stringify(stored.value()) === '{"enabled":true,"protocol":"smux","brutal":{"enabled":true,"up_mbps":50,"down_mbps":100}}',
    'a stored pool beside TCP Brutal opens hidden and the save drops it', JSON.stringify(stored.value()));
  stored.querySelector('#f-mux-brutal').checked = false; fire(stored);
  check(shown(stored, pool(stored)) && stored.value().max_connections === 4 && !stored.value().brutal,
    'unticking TCP Brutal brings the pool back', JSON.stringify(stored.value()));
  check(stored.querySelector('#f-mux').attrs['aria-label'] === 'Multiplex Enabled'
      && stored.querySelector('#f-mux-proto').attrs['aria-label'] === 'Multiplex Protocol',
    'the multiplex switch and protocol carry "Multiplex" in their accessible names',
    JSON.stringify([stored.querySelector('#f-mux').attrs, stored.querySelector('#f-mux-proto').attrs]));
  const subSrc = src.slice(src.indexOf('api.post("/api/subscription"'), src.indexOf('"Get the list")'));
  check(/if \(r\.notes && r\.notes\.length\) list\.appendChild\(skippedLines\(r\.notes, tn\("\{0\} note\|\{0\} notes", r\.notes\.length\)\)\);/.test(subSrc),
    "the subscription preview shows the importer's notes, through skippedLines (redacted)");
}

// QA-133. Before KeeneticOS 4.2 the router's own AmneziaWG cannot create a connection, and the form
// refused AmneziaWG for a new connection and a pasted config, though the daemon runs one on WayHop's
// engine. It now offers it where the daemon's save check says the engine carries it (engine_plugin),
// says so and why, and still refuses where the engine cannot run it either.
{
  const context = vm.createContext({ t: (s) => s });
  vm.runInContext(`${functionSource(app, 'connectionProtocolRequirementIDs')}
${functionSource(conns, 'connectionProtocolSupport')}
${functionSource(conns, 'enginePluginNote')}
globalThis.support = connectionProtocolSupport; globalThis.note = enginePluginNote;`, context);
  const unsupported = { state: 'unsupported_platform', detail: 'no AmneziaWG in this release' };
  const items = {
    'native.operation.wireguard.create': { state: 'supported' }, 'native.operation.wireguard.remove': { state: 'supported' },
    'native.operation.amneziawg.create': unsupported, 'native.operation.amneziawg.remove': unsupported,
  };
  const offer = { carried: true, installed: false, reason: 'KeeneticOS cannot run it natively (no asc)',
    remedy: 'Update KeeneticOS to 4.2 or newer.' };
  check(context.support('amneziawg', items, { amneziawg: offer }) === 'engine' &&
    context.support('wireguard', items, { amneziawg: offer }) === 'native',
  'a new AmneziaWG connection is offered on the engine where the save check carries it, WireGuard natively');
  const text = context.note(offer);
  check(/^Runs on WayHop's AmneziaWG engine \(amneziawg-go\), not the router's own\. KeeneticOS cannot run it natively \(no asc\)\. Install amneziawg-go on the Components page first\. Update KeeneticOS to 4\.2 or newer\.$/.test(text),
    'the offer says it runs on the engine, why, that amneziawg-go is still to install, and the remedy', text);
  check(!/Install amneziawg-go/.test(context.note({ ...offer, installed: true })),
    'an installed amneziawg-go is not asked for again');
  const blocked = { carried: false, installed: true, reason: offer.reason, blocked: '/dev/net/tun is missing, so amneziawg-go cannot run' };
  check(context.support('amneziawg', items, { amneziawg: blocked }) === '' && context.support('amneziawg', items, {}) === '' &&
    context.note(blocked) === '/dev/net/tun is missing, so amneziawg-go cannot run.',
  'where the engine cannot run it either, AmneziaWG stays refused and the form says why', context.note(blocked));
  check(context.support('wireguard', {}, { wireguard: { carried: true, core: true } }) === 'engine' && context.support('wireguard', items, { wireguard: { carried: true, core: true } }) === 'engine'
    && context.note({ carried: true, core: true }) === "Runs inside sing-box, not as an interface of the router's own.",
  'on OpenWrt a WireGuard connection sing-box runs is offered, and said to run there');
  // Without sing-box and with no zone named nothing runs it: supported by the router's own capability, it was
  // saved switched on, and the first Apply failed.
  const missingCore = { carried: false, core: true };
  check(context.support('wireguard', items, { wireguard: missingCore }) === '' && context.note(missingCore) === '',
    'a WireGuard connection only a missing sing-box could run is not offered as working', context.note(missingCore));
  const nativeItems = { ...items, 'native.operation.amneziawg.create': { state: 'supported' }, 'native.operation.amneziawg.remove': { state: 'supported' } };
  check(context.support('amneziawg', nativeItems, undefined) === 'native', 'a router that creates AmneziaWG itself is unchanged');
  const paint = functionSource(conns, 'manualForm');
  check(/const plugins = \(verified && response\.engine_plugin\) \|\| \{\};/.test(paint) &&
    /connectionProtocolSupport\(option\.value, items, plugins\) !== ""/.test(paint) &&
    /=== "engine"\) \{\s*protoSupportText\.textContent = enginePluginNote\(plugins\[protoSel\.value\]\);/.test(paint),
  'the protocol selector (new connection and pasted config) decides and speaks through the same two helpers');
}
// QA-133 (review). engine_plugin answers for an AmneziaWG connection with no settings, so where the
// router's own creates one (KeeneticOS 4.2 and newer, OpenWrt with its module) the selector said
// "Supported natively ... can roll this connection back" - also for one whose AmneziaWG 2 settings, or
// amneziawg-go chosen in the form, put it on WayHop's engine. The AmneziaWG hint now says when that is.
{
  const paint = functionSource(conns, 'manualForm');
  const nativeBranch = /protoSel\.value === "amneziawg"\) \{\s*protoSupportText\.textContent = ([^;]+);/.exec(paint);
  check(!!nativeBranch && nativeBranch[1] === 'nativeSupportNote(protoSel.value)',
    'the native hint for WireGuard and AmneziaWG comes from nativeSupportNote', nativeBranch && nativeBranch[1]);
  if (/function nativeSupportNote\(/.test(conns)) {
    const context = vm.createContext({ t: (s) => s });
    vm.runInContext(`${functionSource(conns, 'nativeSupportNote')}
globalThis.note = nativeSupportNote;`, context);
    const awgNote = context.note('amneziawg');
    check(!/roll this connection back/.test(awgNote) && /newer AmneziaWG than the router's/.test(awgNote) &&
      /amneziawg-go is chosen below/.test(awgNote) && /WayHop's engine runs it/.test(awgNote) && /Apply review/.test(awgNote),
    'an AmneziaWG connection the router creates is not promised to the router: settings or amneziawg-go move it to the engine', awgNote);
    check(context.note('wireguard') === 'Supported natively: WayHop will use the router backend and can roll this connection back.',
      'WireGuard keeps the native hint', context.note('wireguard'));
  }
}

// Gap 19 / QA-135 (certificate pins). collect() builds the TLS block from nothing, so the pins must come
// from the form's field where it has one (every plain-TLS form: VLESS/VMess/Trojan, AnyTLS, Hysteria2,
// TUIC), cleared ones staying cleared, and be carried where it has none: a public-key pin where no box
// shows one (below), where the pins came from, and an HTTPS proxy's whole block. Otherwise an edit-and-save
// drops the pin and the connection quietly goes back to the chain check, or to "insecure". A pin an
// older WayHop kept in params.pin_sha256 (the keep map does not carry it) is shown in the field, so a
// save keeps it, with Hysteria's meaning. The field is hidden under Reality, which uses no pin, AnyTLS
// included (QA-137). Its check is the daemon's (model.ParsePinSHA256, model.SplitPinList): the same
// pins pass both. Left as it was, the field keeps the pins as stored and does not hold the save over
// one that is not a hash (a legacy Hysteria pin the review reports); edited, where the pins came from
// holds while a pin it came with remains, typed pins beside it or not (QA-137).
{
  const form = functionSource(conns, 'manualForm');
  check((form.match(/fPins\(T, P\)/g) || []).length === 4, 'every plain-TLS connection form shows the certificate pins');
  check(/carry\.push\("pin_cert_may_be_ca", "pin_cert_beside_chain", "pin_cert_may_be_ca_of", "pin_cert_beside_chain_of",\s+\.\.\.\(document\.getElementById\("f-pins"\) \? \[\] : \["pin_cert_sha256"\]\), \.\.\.\(document\.getElementById\("f-pinkeys"\) \? \[\] : \["pin_pubkey_sha256"\]\)\);/.test(form) &&
    /out\.tls\.pin_cert_sha256 = splitPins\(g\("f-pins"\)\);/.test(form),
    'an edit-and-save keeps the pins: from the field where it is, carried where it is not');
  // QA-138 review: the public-key pin Set up Server adds was carried through every save with no field,
  // and sing-box 1.13+ checks it whatever "Allow insecure TLS" says, so a server whose key changed was
  // refused with nothing in the panel to see or clear. Every plain-TLS form shows it (only when there is
  // one, read-only: no link carries one to paste), Remove empties the box, and the save writes what the
  // box holds, so an emptied box drops the pin. Hidden under Reality with the certificate pins.
  check((form.match(/fKeyPins\(T\)/g) || []).length === 4 && /T\.type !== "reality" && (A\()?fKeyPins\(T\)/.test(form) &&
    /if \(keyPinsBox\) keyPinsBox\.style\.display = pinsBox\.style\.display;/.test(form),
    'every plain-TLS connection form shows the public-key pins, hidden under Reality');
  check(/const keyPinsEl = document\.getElementById\("f-pinkeys"\);\s+if \(keyPinsEl\) \{ const k = splitPins\(keyPinsEl\.value\); if \(k\.length\) out\.tls\.pin_pubkey_sha256 = k; \}/.test(form),
    'the public-key pins are saved from their box, so removing them clears them');
  const keyPins = functionSource(conns, 'fKeyPins');
  check(/if \(!v\) return null;/.test(keyPins) && /id: "f-pinkeys", value: v, readonly: "readonly"/.test(keyPins) &&
    /onclick: \(\) => \{ inp\.value = "";/.test(keyPins) && /t\("Remove"\)/.test(keyPins),
    'the public-key pin box shows only a stored pin, read-only, with a Remove that empties it');
  check(/if \(pinsEl && pinsEl\.value\.trim\(\) === pinsEl\.defaultValue\) \{\s+\["pin_cert_sha256", "pin_cert_may_be_ca", "pin_cert_beside_chain", "pin_cert_may_be_ca_of", "pin_cert_beside_chain_of"\]\s+\.forEach\(k => \{ if \(T\[k\] !== undefined\) out\.tls\[k\] = T\[k\]; \}\);\s+if \(P\.pin_sha256\) p\.pin_sha256 = P\.pin_sha256;\s+\} else if \(pinsEl\) \{/.test(form),
    'a save that leaves the pin field as it was keeps the pins as stored, a legacy Hysteria pin in its parameter');
  // The provenance step, run as written: a pin typed beside imported ones keeps where they came from,
  // and only for them, so removing them later drops it.
  try {
    const at = form.indexOf('const now = [...new Set(');
    const body = at >= 0 ? form.slice(at, form.indexOf('about("pin_cert_beside_chain"', at)) : '';
    check(/about\("pin_cert_may_be_ca", had\("pin_cert_may_be_ca"\)\);/.test(body) &&
      /about\("pin_cert_beside_chain", had\("pin_cert_beside_chain"\)\.concat\(P\.pin_sha256 \? \[pinHex\(P\.pin_sha256\)\] : \[\]\)\);/.test(form),
      'both pin flags go through the provenance step');
    const context = vm.createContext({ atob });
    vm.runInContext(`${functionSource(conns, 'pinHex')}
globalThis.run = (T, P, pins) => { const out = { tls: Object.assign({}, T, { pin_cert_sha256: pins }) };
${body.replace(/about\("pin_cert_may_be_ca", had\("pin_cert_may_be_ca"\)\);/, '')}
about("pin_cert_may_be_ca", had("pin_cert_may_be_ca"));
about("pin_cert_beside_chain", had("pin_cert_beside_chain").concat(P.pin_sha256 ? [pinHex(P.pin_sha256)] : []));
return out.tls; };`, context);
    const a = 'a'.repeat(64), b = 'b'.repeat(64), c = 'c'.repeat(64);
    const imported = { pin_cert_sha256: [a], pin_cert_may_be_ca: true };
    const typed = context.run(imported, {}, [a, b.toUpperCase().match(/../g).join(':')]);
    check(typed.pin_cert_may_be_ca === true && JSON.stringify(typed.pin_cert_may_be_ca_of) === JSON.stringify([a]),
      'a pin typed beside an imported pcs= pin keeps the CA condition, for the imported pin only', JSON.stringify(typed));
    const later = context.run(typed, {}, [b]);
    check(later.pin_cert_may_be_ca === undefined && later.pin_cert_may_be_ca_of === undefined,
      'removing the imported pin in a later edit drops the CA condition', JSON.stringify(later));
    const kept = context.run(typed, {}, [a, b, c]);
    check(kept.pin_cert_may_be_ca === true && JSON.stringify(kept.pin_cert_may_be_ca_of) === JSON.stringify([a]),
      'another typed pin keeps the condition on the imported one alone', JSON.stringify(kept));
    const all = context.run(imported, {}, [a.toUpperCase()]);
    check(all.pin_cert_may_be_ca === true && all.pin_cert_may_be_ca_of === undefined,
      'the imported pins alone, however written, keep the condition for all', JSON.stringify(all));
    const legacy = context.run({}, { pin_sha256: c }, [c, a]);
    check(legacy.pin_cert_beside_chain === true && JSON.stringify(legacy.pin_cert_beside_chain_of) === JSON.stringify([c]) &&
      legacy.pin_cert_may_be_ca === undefined, 'a legacy Hysteria pin keeps Hysteria\'s condition, for itself', JSON.stringify(legacy));
  } catch (e) { check(false, 'the pin provenance step could not be run', e.message); }
  check(/pinsBox\.style\.display = on \? "none" : "";/.test(form), 'the pin field is hidden under Reality, which uses no pin');
  check(/T\.type !== "reality" && (A\()?fPins\(T, P\)/.test(form), 'the AnyTLS form shows no pin field under Reality either');
  for (const proto of ['vless', 'vmess', 'trojan', 'anytls', 'hysteria2', 'tuic']) {
    const at = form.indexOf(`      ${proto}: [`, form.indexOf('const keep = {'));
    const keep = at >= 0 ? form.slice(at, form.indexOf(']', at)) : '';
    check(/"vcn"/.test(keep), `an edit-and-save of a ${proto} connection keeps the link's vcn`, keep);
  }
  // QA-136: a link's Xray finalmask (fm=) is kept to be shared again, on every protocol whose links carry it.
  for (const proto of ['vless', 'vmess', 'trojan', 'anytls', 'shadowsocks', 'hysteria2', 'tuic']) {
    const at = form.indexOf(`      ${proto}: [`, form.indexOf('const keep = {'));
    const keep = at >= 0 ? form.slice(at, form.indexOf(']', at)) : '';
    check(/"fm"/.test(keep), `an edit-and-save of a ${proto} connection keeps the link's fm`, keep);
  }
  const pins = functionSource(conns, 'fPins');
  check(/P\.pin_sha256 \? \[P\.pin_sha256\] : \[\]/.test(pins) && /"Server certificate pin \(optional\)"/.test(pins),
    "the pin field shows a legacy Hysteria2 pin and reuses the translated OpenConnect label");
  check(/asStored = \(\) => \{ if \(inp\.value\.trim\(\) === v\) inp\.dataset\.invalid = ""; \};/.test(pins) &&
    /inp\.addEventListener\("input", asStored\);\s+asStored\(\);/.test(pins),
    'a stored pin that is not a hash is marked but does not hold an unrelated save');
  try {
    const context = vm.createContext({ atob, btoa });
    vm.runInContext(`${functionSource(conns, 'splitPins')}
${functionSource(conns, 'pinListError')}
${functionSource(conns, 'pinHex')}
globalThis.err = pinListError; globalThis.hex = pinHex;`, context);
    const raw = Buffer.alloc(32, 0xfb);
    raw[31] = 0x10;
    const hex = raw.toString('hex'), b64 = raw.toString('base64');
    const colons = hex.toUpperCase().match(/../g).join(':');
    const next = (c) => { const a = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'; return a[(a.indexOf(c) + 1) % 64]; };
    for (const ok of [hex, colons, colons.replace(/:/g, '-'), b64, `${hex}, ${b64};${colons}`, ` ${hex}\n${b64} `]) {
      check(context.err(ok) === '', 'the form takes a pin the daemon takes', ok);
    }
    for (const same of [hex, colons, colons.replace(/:/g, '-'), b64]) {
      check(context.hex(same) === hex, 'a pin written any way the daemon takes reads as the stored pin', same);
    }
    for (const bad of ['deadbeef', hex.slice(0, 43), hex.slice(0, 63), raw.toString('base64').replace(/=$/, ''),
      raw.toString('base64url') + '=', b64.slice(0, 42) + next(b64[42]) + '=', colons.replace(/:/g, ' ')]) {
      check(context.err(bad) !== '', 'the form refuses a pin the daemon refuses', bad);
    }
  } catch (e) { check(false, 'the pin check could not be run', e.message); }
}

// QA-152..155, QA-148/149 (the forms review). Shared doubles: an element that keeps the value it was
// built with (an input's value attribute, a textarea's text) and has a style, which tinyEl does not.
function formEl(tag, attrs = {}, ...children) {
  const node = tinyEl(tag, attrs, ...children.flat());
  node.style = {};
  if (attrs && attrs.value != null) node.value = String(attrs.value);
  if (tag === 'textarea' && typeof node.children[0] === 'string') node.value = node.children[0];
  return node;
}
const findNode = (root, pred) => { let hit = null; walk(root, (n) => { if (!hit && pred(n)) hit = n; }); return hit; };
const oneLine = (src, name) => (src.match(new RegExp(`^const ${name} = .*;$`, 'm')) || [''])[0];

// A device group, filled in the way a person does: the TV is picked by its name, and stays the TV.
{
  const src = fs.readFileSync('web/dist/page-routing.js', 'utf8');
  const tv = { hostname: 'LG-TV', mac: '02:00:00:00:00:01', ip: '192.0.2.50' }, pc = { hostname: 'Laptop', mac: 'de:ad:be:ef:00:11', ip: '192.0.2.60' };
  const open = async (g, inside) => {
    const sent = [], told = [];
    const make = (tag, attrs, ...kids) => {
      const n = formEl(tag, attrs, ...kids);
      n.dispatchEvent = () => true; n.focus = () => {};
      n.replaceChildren = (...c) => { n.children = c; };
      Object.defineProperty(n, 'innerHTML', { set: () => { n.children = []; }, get: () => '' });
      return n;
    };
    const host = make('div', {});
    const context = vm.createContext({
      el: make, t: (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]), toast: (m) => told.push(m), toastSavedPendingApply: (m) => told.push('apply: ' + m), Event: class {},
      state: { profile: { device_groups: [] } }, rlUniqueId: (x) => x, rlSlug: (x) => 'rl-' + x.toLowerCase(), reread: async () => {},
      fieldError: (n, m) => { if (m) told.push(m); }, checkFields: (c) => { const f = c.find((x) => x[1]); if (f) told.push(f[1]); return !f; },
      api: { get: async () => ({ devices: [tv, pc] }), post: async (_u, b) => { sent.push(b); } },
    });
    vm.runInContext(['lanDevices', 'deviceName', 'openDeviceGroup'].map((n) => functionSource(src, n)).join('\n') + '; globalThis.run = openDeviceGroup;', context);
    host.children = [];
    const save = context.run(g, inside ? (id) => told.push('group ' + id) : null, { host, close: () => {} });
    await new Promise((r) => setTimeout(r, 0));
    const names = (cls) => { const all = []; walk(host, (n) => { if (n.attrs && n.attrs.class === cls) all.push(n.children.join('')); }); return all.join('|'); };
    const press = (label) => findNode(host, (n) => n.attrs && n.attrs['aria-label'] === label).onclick();
    const field = (ph) => findNode(host, (n) => n.tag === 'input' && n.attrs.placeholder === ph);
    return { save, sent, told, names, press, name: field('e.g. Kids'), typed: field('MAC (aa:bb:…) or IP') };
  };
  const fresh = await open(null, true);
  check(fresh.names('name') === 'LG-TV|Laptop', 'the devices of the network are offered by name', fresh.names('name'));
  fresh.press('Add LG-TV');
  check(fresh.names('name') === 'LG-TV|Laptop' && fresh.name.value === 'LG-TV', 'a picked device keeps its name, is offered no second time, and names the group', fresh.names('name') + ' / ' + fresh.name.value);
  fresh.press('Add Laptop');
  check(fresh.name.value === 'LG-TV, Laptop', 'the name follows the devices', fresh.name.value);
  fresh.press('Remove Laptop'); fresh.name.value = 'Movies'; fresh.press('Add Laptop');
  check(fresh.name.value === 'Movies', 'until the user types one', fresh.name.value);
  fresh.typed.value = '192.0.2.77';
  const both = await Promise.all([fresh.save(), fresh.save()]);
  check(both.join() === 'true,false' && fresh.sent.length === 1 && fresh.sent[0].name === 'Movies' && fresh.sent[0].members.length === 3 && fresh.sent[0].members[2].ip === '192.0.2.77',
    'one save for two clicks, with the address that was typed and not added', JSON.stringify(fresh.sent));
  check(fresh.told.join() === 'group rl-movies', 'inside the form of a list the group is handed to it, and nothing speaks of Apply yet', fresh.told.join());
  const old = await open({ id: 'g', name: 'Old', members: [{ mac: '02:00:00:00:00:01', ip: '192.0.2.50' }, { mac: '66:77:88:99:aa:bb' }] });
  check(old.names('name') === 'LG-TV|66:77:88:99:aa:bb|Laptop' && old.name.value === 'Old', 'a stored group shows its devices by name, and an unknown one by its address', old.names('name'));
  await old.save();
  check(old.told.join() === 'apply: Old', 'from the page it says that it waits for Apply', old.told.join());
  const none = await open(null);
  none.typed.value = 'tv'; await none.save(); none.typed.value = ''; await none.save();
  check(none.sent.length === 0 && /neither a MAC/.test(none.told[0]) && none.told[1] === 'Add at least one device', 'what is no address, and nobody at all, are said', none.told.join(' | '));
  const form = functionSource(src, 'openRoutingList');
  check(/if \(groupSave && !\(await groupSave\(\)\)\) return;\s*body\.scope_groups = /.test(form) && /id => \{ scoped\.add\(id\); renderScopeGroups\(\); \}/.test(form),
    'the save of a list saves the new group being filled in inside it, and the group is ticked');
  check(/if \(scopeSel\.value === "all"\) return;[\s\S]{0,900}t\("\+ New group"\)/.test(form) && !/if \(!groups\.length\) \{/.test(form), '"+ New group" is there beside the groups too');
}

// A change the daemon took, and the read of the profile after it that fails: the change was reported as
// refused, and its Undo never offered. Every write in the pages reads again through reread().
{
  const src = fs.readFileSync('web/dist/page-connections.js', 'utf8');
  const said = [], drawn = [];
  const context = vm.createContext({
    t: (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]), toast: (m, kind, act) => said.push([kind, m, act && act.label]),
    api: { get: async () => { throw new Error('unreachable'); }, post: async () => ({}) }, route: () => drawn.push(1),
    findGroup: () => ({ id: 'g', name: 'G', members: ['b', 'a'] }), nameOf: (id) => id, ifMatch: () => ({}), keepRev: () => {}, redactSecrets: (s) => s,
  });
  vm.runInContext(`${functionSource(app, 'loadProfile')}
${functionSource(app, 'reread')}
${functionSource(app, 'foUseMember')}
${functionSource(app, 'foUndoUse')}
${functionSource(src, 'undoUpdate')}
globalThis.use = foUseMember; globalThis.undo = undoUpdate;`, context);
  await context.use({ id: 'g', name: 'G', members: ['b', 'a'] }, 'a');
  check(said.length === 1 && said[0][0] === 'ok' && said[0][2] === 'Undo' && drawn.length === 1, 'a member put on top is said, with its Undo, when the read after it fails', JSON.stringify(said));
  said.length = 0;
  await context.undo({ id: 'e', name: 'E' }, 'r1');
  check(said.length === 1 && said[0][0] === 'ok' && said[0][1] === 'E is back as it was', 'an undone update is said when the read after it fails', JSON.stringify(said));
  for (const f of fs.readdirSync('web/dist').filter((x) => /^(app|page-[a-z-]+)\.js$/.test(x))) {
    const text = fs.readFileSync('web/dist/' + f, 'utf8');
    check(!/state\.profile = await api\.get\(/.test(text), `${f}: the profile is read by loadProfile alone, which fills in the arrays the daemon leaves out`);
    for (const m of text.matchAll(/await loadProfile\(\)/g)) {
      // What draws a page reads the profile and may fail; so may the read before a write. Anything else is a read after one.
      const name = [...text.slice(0, m.index).matchAll(/^(?:async )?function (\w+)/gm)].pop()?.[1], line = text.slice(text.lastIndexOf('\n', m.index) + 1, text.indexOf('\n', m.index));
      check(['connectionsBody', 'renderFailover', 'renderRouting', 'renderDNS', 'renderDiagnostics', 'reread'].includes(name) || /loadProfile\(\)\.catch\(|!== pre\.rev\) await|Done reloads/.test(line),
        `${f}: a read after a write goes through reread()`, name + ': ' + line.trim().slice(0, 160));
    }
  }
}

// A double click on a button that opens a dialog closed the dialog again, or answered it; so did a selection
// dragged out of a field. And whoever waits for a dialog's answer hears that it was closed without one.
{
  let now = 1000, closed = 0;
  const on = {}, field = {}, back = { addEventListener: (k, f) => { on[k] = f; } };
  const context = vm.createContext({ performance: { now: () => now } });
  vm.runInContext(functionSource(app, 'dialogClicks') + ';globalThis.wire = dialogClicks;', context);
  context.wire(back, () => { closed++; });
  const click = (after, detail, target = back, press = target) => { now = 1000 + after; let eaten = false; closed = 0; if (detail) on.mousedown({ target: press }); on.click({ target, detail, stopPropagation: () => { eaten = true; }, preventDefault: () => {} }); return [closed, eaten].join(); };
  check(click(120, 2) === '0,true' && click(480, 2) === '0,true' && click(120, 1) === '0,true', 'the second click of a double click does not close the dialog the first one opened');
  check(click(200, 2, field) === '0,true', 'nor does it answer it');
  check(click(300, 1, field) === '0,false' && click(5, 0, field) === '0,false', 'a click of its own, or a key, does');
  check(click(3000, 1) === '1,false' && click(5, 0) === '1,false', 'a click beside the dialog closes it');
  check(click(3000, 1, back, field) === '0,false' && click(4000, 1) === '1,false', 'the end of a selection dragged out of a field does not');
  const menu = functionSource(app, 'menuButton');
  check(/if \(list\.hidden\) open\(\); else if \(!\(ev\.detail > 1\)\) closeMenus\(true\);/.test(menu), 'a double click leaves a menu open');
  check(!/class: "modal-backdrop", onclick/.test(app) && (app.match(/^\s*dialogClicks\(back, /gm) || []).length === 2, 'both kinds of dialog are closed by dialogClicks');
  check(/close\(\);\n\s*if \(back\.onDismiss\) back\.onDismiss\(\);/.test(app), 'a dialog closed by the person says so to whoever waits');
  for (const f of fs.readdirSync('web/dist').filter((x) => /^page-[a-z-]+\.js$/.test(x))) {
    for (const part of fs.readFileSync('web/dist/' + f, 'utf8').split(/new Promise\(\(?resolve\)? => \{\n\s*let answered/).slice(1)) {
      check(/= modal\(\{[\s\S]{0,900}?back\.onDismiss = \(\) => done\(null\);/.test(part), `${f}: a question closed with × or Escape is answered: its switch stayed busy for good`);
    }
  }
}

// A disk that turned read-only: said in the panel's words, and a browser forgotten meanwhile is not called gone.
{
  const text = /can be let in|gets in without the password/, drawn = (unsaved) => {
    const said = [], make = (...x) => { const n = { kids: [], appendChild: (c) => { n.kids.push(c); }, addEventListener: () => {}, replaceChildren: (c) => { n.kids = [c]; } }; x.flat().forEach((c) => c && n.kids.push(c)); return n; };
    const context = vm.createContext({ t: (s) => s, el: (_, __, ...kids) => make(...kids), errNode: (m) => { said.push(m); return m; }, apiTokenWhen: () => '' });
    vm.runInContext(functionSource(fs.readFileSync('web/dist/page-api.js', 'utf8'), 'rememberedDraw') + ';globalThis.draw = rememberedDraw;', context);
    context.draw(make(), [], unsaved); return said;
  };
  check(drawn(true).length === 1 && text.test(drawn(true)[0]) && !drawn(false).length, 'a forgotten browser the disk still names is said to come back after a restart');
  check(/rememberedDraw\(slot, st\.browsers \|\| \[\], st\.unsaved\)/.test(fs.readFileSync('web/dist/page-api.js', 'utf8')), 'the list hands on whether it could be saved');
  const kinds = new Function('t', 'L', 'nameOf', 'state', app.slice(app.indexOf('const ERR_KINDS = ['), app.indexOf('function errHuman(')) + '; return ERR_KINDS;')((s) => s, (s) => s, (x) => x, {});
  const hit = kinds.find(([re]) => re.test('open /opt/etc/wayhop/profile.json.1.tmp: read-only file system'));
  check(hit && /storage is read-only now/.test(hit[1]), 'a read-only disk is named in the panel');
}

// "up 1 min" after every update of WayHop, over a tunnel that had been up for weeks.
{
  const line = (h) => { const out = []; const node = () => ({ kids: [], append(...x) { this.kids.push(...x); }, appendChild(x) { this.kids.push(x); }, get text() { return this.kids.map((k) => k && k.text !== undefined ? k.text : String(k)).join(''); } });
    const context = vm.createContext({ t: (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]), tn: (s) => s, el: (_, __, ...k) => { const n = node(); n.append(...k.filter((x) => x != null)); return n; }, healthMap: { a: { probes: 9, state: 'alive', success_rate: 100, avg_latency_ms: 78, ...h } }, exitState: () => ({ kind: 'ok' }), downBytesFrozen: new Map(), fmtUptime: (s) => s + ' s', fmtBytes: (n) => n + ' B', fmtRate: (n) => String(n), lang: () => 'en', out });
    vm.runInContext(functionSource(app, 'paintStats') + ';globalThis.paint = paintStats;', context);
    const div = node(); context.paint(div, { id: 'a', enabled: true }); return div.kids; };
  const boot = line({ uptime_s: 60, since_start_s: 66, bytes_down: 5 }), own = line({ uptime_s: 60 });
  check(/WayHop started 66 s ago/.test(boot.map((k) => k.text).join()) && !/up 60 s/.test(boot.map((k) => k.text).join()) && /may have been up for longer/.test(boot[boot.length - 1].title), 'a tunnel up since before WayHop started is not said to be up for a minute', boot.map((k) => k.text).join('|'));
  check(/up 60 s/.test(own.map((k) => k.text).join()) && !/WayHop started/.test(own.map((k) => k.text).join()), 'one that came up under its eyes says for how long');
}

// The way components are downloaded: saved, and the read after it failed: "Could not save the download path".
{
  const src = fs.readFileSync('web/dist/page-updater.js', 'utf8'), head = src.indexOf('  sel.addEventListener("change", async () => {\n    sel.disabled = true;'), end = src.indexOf('\n  });', head);
  const said = [], drawn = []; let run;
  const context = vm.createContext({ t: (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]), toast: (m, kind) => said.push(kind + ':' + m), route: () => drawn.push(1), say: () => {}, carrier: () => 'nl', storage: { download_via: '' },
    sel: { value: 'nl', disabled: false, addEventListener: (_, f) => { run = f; } },
    api: { get: async (p) => { if (p === '/api/config') return { rev: 'r1' }; throw new Error('unreachable'); }, put: async () => ({}) } });
  vm.runInContext(src.slice(head, end + 6), context);
  await run();
  check(said.length === 0 && drawn.length === 1 && context.sel.value === 'nl', 'the download path that was saved is not reported as refused when the read after it fails', JSON.stringify(said));
}

// QA-152. Every connection, group and routing list loadProfile hands out carries its OWN revision from
// the daemon's revs, and ifMatch sends that one: a save is refused only when that object was saved
// since, never because something else was (a profile-wide revision made every open form stale on any
// write, the hourly feed refresh included). A copy carries none. keepRev takes a save's answered
// revision only when the save was made from the object's current one.
{
  try {
    const responses = [{ endpoints: [{ id: 'a', enabled: true }, { id: 'b' }], groups: [{ id: 'a' }], routing_lists: [{ id: 'l' }],
      revs: { endpoints: { a: 'ea41', b: 'eb41' }, groups: { a: 'ga41' }, routing_lists: { l: 'rl41' } } },
    { endpoints: [{ id: 'a', enabled: true }], groups: [], routing_lists: [], revs: { endpoints: { a: 'ea44' }, groups: {}, routing_lists: {} } }];
    const context = vm.createContext({
      state: {}, api: { get: async () => responses.shift() }, updateDirty: () => {}, refreshApplyState: () => {},
    });
    vm.runInContext(`${functionSource(app, 'loadProfile')}
  ${oneLine(app, 'ifMatch')}
  ${oneLine(app, 'keepRev')}
  globalThis.load = loadProfile; globalThis.ifMatch = ifMatch; globalThis.keepRev = keepRev;`, context);
    await context.load();
    const first = context.state.profile.endpoints[0], other = context.state.profile.endpoints[1];
    const group = context.state.profile.groups[0], list = context.state.profile.routing_lists[0];
    check(context.ifMatch(first)['If-Match'] === 'ea41' && context.ifMatch(other)['If-Match'] === 'eb41' &&
      context.ifMatch(group)['If-Match'] === 'ga41' && context.ifMatch(list)['If-Match'] === 'rl41',
    'each loaded connection, group and list is saved with its own revision, by kind (a group may share a connection\'s id)',
    JSON.stringify([context.ifMatch(first), context.ifMatch(group)]));
    check(JSON.stringify(context.ifMatch({ ...first })) === '{}' && !('_rev' in JSON.parse(JSON.stringify(first))),
      'a copy carries no revision, and a save body never carries the marker');
    context.keepRev(first, { was: 'ea41', rev: 'ea42' });
    check(context.ifMatch(first)['If-Match'] === 'ea42', 'a save made from the object\'s revision keeps its copy current');
    context.keepRev(first, { was: 'somebody-elses', rev: 'ea44' });
    check(context.ifMatch(first)['If-Match'] === 'ea42', 'a save made over somebody else\'s version does not vouch for the copy');
    await context.load();
    check(context.ifMatch(first)['If-Match'] === 'ea42' && context.ifMatch(context.state.profile.endpoints[0])['If-Match'] === 'ea44',
      'an object held from before a reload keeps its own revision; the reloaded one has the new one');
    check(/if \(error\.status === 412\) \{[\s\S]*?loadProfile\(\)\.then\(route, \(\) => \{\}\);\s*\}/.test(functionSource(app, 'handleAuthAPIError')),
      'a 412 reloads the profile and the page (closing the form) instead of leaving the stale copy up');
    check(/async post\(p, body, h, m\) \{\s*await waitForAuthentication\(\);/.test(app) && /method: m \|\| "POST", headers: authRequestHeaders\(\{ "content-type": "application\/json", \.\.\.h \}, true\)/.test(app),
      'api.post passes a method and headers through');
  } catch (e) { check(false, 'the revision bookkeeping step could not be run', e.message); }
}

// QA-152, the switches: a connection's switch sends {enabled} alone, by PATCH, never the copy the page
// loaded (which put back what another tab had saved), and keeps the answered revision when the switch
// was made from the row's own.
{
  try {
    const sent = [];
    const context = vm.createContext({
      applyInFlight: false, flipSwitch: () => {}, updateDirty: () => {}, refreshEnabledTile: () => {}, repaintExits: () => {},
      toast: () => {}, t: (s) => s, tryDisableWithDependents: async () => false,
      api: { post: async (url, body, h, m) => { sent.push({ url, body, m }); return { was: 'e7', rev: 'e8' }; } },
    });
    vm.runInContext(`${functionSource(app, 'toggleEndpoint')}
  ${oneLine(app, 'keepRev')}
  globalThis.run = toggleEndpoint;`, context);
    const e = { id: 'vless de', name: 'DE', server: 'stale.example', enabled: true };
    Object.defineProperty(e, '_rev', { value: 'e7', writable: true });
    await context.run(e, null);
    check(sent.length === 1 && sent[0].url === '/api/endpoints/vless%20de' && sent[0].m === 'PATCH' && JSON.stringify(sent[0].body) === '{"enabled":false}',
      'the connection switch PATCHes only enabled', JSON.stringify(sent));
    check(e._rev === 'e8', 'and its own save keeps the row current', String(e._rev));
    const toggleRl = functionSource(app, 'toggleRoutingList');
    check(/api\.post\("\/api\/routing\/" \+ encodeURIComponent\(rl\.id\), \{ enabled: want \}, 0, "PATCH"\)/.test(toggleRl) && !/\.\.\.rl/.test(toggleRl),
      'the routing list switch PATCHes only enabled');
    check(/api\.post\("\/api\/endpoints\/" \+ encodeURIComponent\(e\.id\) \+ q, \{ enabled: false \}, 0, "PATCH"\)/.test(functionSource(app, 'tryDisableWithDependents')),
      'switching off through the dependents dialog PATCHes only enabled');
  } catch (e) { check(false, 'the switch step could not be run', e.message); }
}

// QA-152, the forms: each edit form sends the revision of the object it opened with; the inline
// routing-list writes send the list's and keep it; Settings and Components send the settings'.
{
  check(/api\.post\("\/api\/endpoints", e, ifMatch\(ep\)\)/.test(functionSource(conns, 'openEditEndpoint')),
    'the connection edit form saves with the revision of the connection it opened');
  const rlForm = functionSource(fs.readFileSync('web/dist/page-routing.js', 'utf8'), 'openRoutingList');
  check(/api\.post\("\/api\/routing", body, ifMatch\(rl\)\)/.test(rlForm), 'the routing list form saves with the list\'s revision');
  for (const [src, name] of [[fs.readFileSync('web/dist/page-routing.js', 'utf8'), 'saveRoutingList'], [diagnostics, 'diagAddToList']]) {
    const body = functionSource(src, name);
    check(/keepRev\(rl, await api\.post\("\/api\/routing", rl, ifMatch\(rl\)\)\);/.test(body),
      `${name} sends the whole list only as it was saved, and keeps its revision`);
  }
  check(/api\.put\("\/api\/config", next, \{ "If-Match": cfg\.rev \}\)/.test(app) && /cfg = \{ \.\.\.next, rev: r\.rev \};/.test(app),
    'Settings saves with the revision it loaded, and the next save with the one its save produced');
  check(/api\.put\("\/api\/config", cfg, \{ "If-Match": cfg\.rev \}\)/.test(updater), 'Components saves download_via with the settings\' revision');
}

// QA-149. A group can hold another group or `direct`. The edit dialog lists them in their place,
// checked and saying what they are, so saving without a change keeps every member, in order, and the
// save carries the group's revision.
{
  try {
    const sent = [];
    let rows = null, footer = null;
    const profile = { endpoints: [{ id: 'vless-de', name: 'DE', enabled: true }, { id: 'hy2', name: 'HY', enabled: true }], groups: [{ id: 'auto', name: 'Auto' }] };
    const context = vm.createContext({
      el: formEl, t: (s) => s, toast: () => {}, toastSavedPendingApply: () => {}, state: { profile },
      findEndpoint: (id) => profile.endpoints.find((e) => e.id === id), findGroup: (id) => profile.groups.find((g) => g.id === id),
      nameOf: (id) => ((profile.groups.find((g) => g.id === id) || {}).name || id),
      memberPicker: (r) => { rows = r; return formEl('div'); }, healthMap: {},
      $$: () => rows.filter((r) => r.checked).map((r) => ({ value: r.e.id })),
      testTuningFields: () => ({ node: formEl('div'), read: () => undefined, problems: () => [] }),
      dialogNotes: () => ({ wire: (x) => x, footer: (...b) => b }), MEMBER_ORDER_HINT: '',
      modal: (o) => { footer = o.footer; return { remove() {} }; },
      api: { post: async (url, body, h) => { sent.push({ url, body, h }); return {}; }, get: async () => ({ subscriptions: [] }) },
      loadProfile: async () => {}, reread: async () => {}, route: () => {},
    });
    vm.runInContext(`${functionSource(failover, 'allDownField')}
  ${functionSource(failover, 'interruptField')}
  ${functionSource(failover, 'failbackField')}
  ${functionSource(failover, 'electionField')}
  ${functionSource(failover, 'openEditGroup')}
  ${functionSource(failover, 'groupDialog')}
  ${oneLine(app, 'ifMatch')}
  globalThis.run = openEditGroup;`, context);
    const g = { id: 'grp-tiers', name: 'Tiers', type: 'fallback', members: ['vless-de', 'auto', 'direct'] };
    Object.defineProperty(g, '_rev', { value: 'g12', writable: true });
    context.run(g);
    const shown = rows.map((r) => `${r.e.id}:${r.checked}:${r.e.member || ''}`).join(' ');
    check(shown === 'vless-de:true: auto:true:nested group direct:true:direct hy2:false:',
      'the edit dialog lists a nested group and direct in their place, checked, and says what they are', shown);
    const save = footer.find((b) => b.children.includes('Save'));
    await save.onclick({ currentTarget: save });
    check(sent.length === 1 && JSON.stringify(sent[0].body.members) === '["vless-de","auto","direct"]',
      'saving without a change keeps every member, in order', JSON.stringify(sent[0] && sent[0].body.members));
    check(sent.length === 1 && sent[0].h['If-Match'] === 'g12', 'and the save carries the group\'s revision', JSON.stringify(sent[0] && sent[0].h));
    check(sent.length === 1 && sent[0].body.kill_switch === false, 'the "if every member fails" choice saves as it was (provider)', JSON.stringify(sent[0] && sent[0].body.kill_switch));
    const picker = functionSource(failover, 'memberPicker');
    check(/if \(e\.member\) \{ note = t\(e\.member\); \}/.test(picker), 'the member list names a member that is not a connection');
  } catch (e) { check(false, 'the group dialog step could not be run', e.message); }
}

// QA-150 and QA-154, the routing list form, run: a preset's explicit format is kept only for the URL it
// was set for, and a list with both a URL and manual entries shows and saves both.
{
  try {
    const routingSrc = fs.readFileSync('web/dist/page-routing.js', 'utf8');
    const open = (rl, edit) => {
      const sent = [];
      let footer = null, body = null;
      const context = vm.createContext({
        el: formEl, t: (s) => s, toast: () => {}, toastSavedPendingApply: () => {}, asList: (v) => (Array.isArray(v) ? v : v ? [v] : []),
        addKeeneticPolicies: (s) => s, routingOutboundSelect: (v) => formEl('select', { value: v }), rlFirstTunnel: () => 'direct',
        rlDefaultExit: () => 'direct', rlMarkExits: (s) => s, rlDirectNote: () => null,
        rlCached: () => 0, deviceGroups: () => [], openDeviceGroup: () => {}, rlUniqueId: (x) => x, rlSlug: (x) => x, $$: () => [],
        modal: (o) => { footer = o.footer; body = o.body; return { remove() {} }; },
        api: { post: async (url, b, h) => { sent.push({ url, b, h }); return {}; } }, loadProfile: async () => {}, reread: async () => {}, route: () => {},
        ifMatch: () => ({}),
        // The name check looks for another list under the same name; the list being edited is skipped.
        state: { profile: { routing_lists: rl ? [{ id: rl.id, name: rl.name }] : [] } },
        // The tunnels/fastest block has its own step below; here it adds nothing to the body.
        fastestEditor: () => ({ node: formEl('div', {}), collect: () => '' }),
      });
      vm.runInContext(`${functionSource(routingSrc, 'openRoutingList')}
  ${/function rlKeepsFormat\(/.test(routingSrc) ? functionSource(routingSrc, 'rlKeepsFormat') : 'function rlKeepsFormat() { return false; }'}
  ${/function rlDownloadWarn\(/.test(routingSrc) ? functionSource(routingSrc, 'rlDownloadWarn') : ''}
  globalThis.run = openRoutingList;`, context);
      context.run(rl);
      const source = findNode(body, (n) => n.tag === 'input' && n.attrs.placeholder === 'https://…/list.srs');
      const manual = findNode(body, (n) => n.tag === 'textarea');
      edit({ source, manual });
      const save = footer.find((b) => b.children.includes('Save'));
      const shown = () => findNode(body, (n) => (n.children || []).includes(manual)).style.display !== 'none';
      return { save: () => save.onclick({ currentTarget: save }).then(() => sent[0] && sent[0].b), shown };
    };
    const preset = { id: 'ru-bundle', name: 'RU bundle', source: 'https://example.com/ru-bundle.srs', format: 'binary', outbound: 'auto', enabled: true, manual: [] };
    const moved = await open(preset, ({ source }) => { source.value = 'https://example.com/ru-bundle.json'; }).save();
    check(moved && moved.source.endsWith('.json') && moved.format === undefined,
      'a preset moved to a .json URL is saved without the binary format it had', JSON.stringify(moved));
    const kept = await open(preset, () => {}).save();
    check(kept && kept.format === 'binary', 'a preset whose URL is unchanged keeps its format', JSON.stringify(kept));
    // A format set on purpose for a feed that names none stays when the feed moves to another such URL
    // (dropped, the generator would skip the list), and goes when the new URL names the other format.
    const feed = { ...preset, id: 'feed', source: 'https://example.com/get?list=ru', format: 'source' };
    const feedMoved = await open(feed, ({ source }) => { source.value = 'https://example.com/get?list=ru&v=2'; }).save();
    check(feedMoved && feedMoved.format === 'source', 'a format set for a feed with no extension survives a move to another such feed', JSON.stringify(feedMoved));
    const feedToSrs = await open(feed, ({ source }) => { source.value = 'https://example.com/ru.srs'; }).save();
    check(feedToSrs && feedToSrs.format === undefined, 'and goes when the new URL names the other format', JSON.stringify(feedToSrs));
    const mirror = await open(preset, ({ source }) => { source.value = 'https://cdn.example.com/rules/ru-bundle'; }).save();
    check(mirror && mirror.format === 'binary', 'a .srs list moved to a mirror with no extension keeps its format', JSON.stringify(mirror));
    const toLst = await open({ ...feed, format: 'binary' }, ({ source }) => { source.value = 'https://example.com/lists/ru.lst'; }).save();
    check(toLst && toLst.format === undefined, 'a format set for a feed goes when the list moves to a plain-text .lst', JSON.stringify(toLst));
    // The panel's rule is the daemon's (model.RuleSetURLKind / CarriedRuleSetFormat): the same table
    // as model/rulesetkind_test.go, read through rlKeepsFormat for both formats.
    const keeps = vm.createContext({});
    vm.runInContext(`${functionSource(routingSrc, 'rlKeepsFormat')}; globalThis.keeps = rlKeepsFormat;`, keeps);
    for (const [url, kind] of [['https://example.com/lists/ru.srs', 'binary'], ['https://example.com/lists/RU.SRS?raw=true', 'binary'],
      ['https://example.com/lists/ru.json#x', 'source'], ['https://example.com/lists/ru.lst', 'text'], ['https://example.com/lists/ru.txt', 'text'],
      ['https://cdn.example.com/rules/ru-bundle', ''], ['https://example.com/get?list=ru.srs', ''], ['https://example.com', ''],
      ['https://example.com/', ''], ['https://example.com/v1.2/list', '']]) {
      for (const f of ['binary', 'source']) {
        check(keeps.keeps(f, url) === (kind === '' || kind === f), `the panel and the daemon agree on ${f} for ${url}`);
      }
    }
    const both = { id: 'both', name: 'Both', source: 'https://example.com/l.srs', manual: ['example.org', '192.0.2.0/24'], outbound: 'auto', enabled: true };
    const form = open(both, ({ manual }) => { manual.value = [manual.value, 'example.net'].join('\n'); });
    check(form.shown(), 'a list with a URL and manual entries shows the manual entries in URL mode');
    const saved = await form.save();
    check(saved && saved.source === both.source && JSON.stringify(saved.manual) === '["example.org","192.0.2.0/24","example.net"]',
      'a list with a URL and manual entries saves both, the manual ones as edited', JSON.stringify(saved));
    // The tick for lookups through the list's own exit: sent as it stands, never for a direct list, and not
    // offered where the daemon says the exit cannot have it (a saved one can still be cleared).
    {
      const formOf = async (rl, exits) => {
        const sent = [];
        let footer = null, body = null;
        const context = vm.createContext({
          el: formEl, t: (s) => s, toast: () => {}, toastSavedPendingApply: () => {}, asList: (v) => v || [],
          addKeeneticPolicies: (s) => s, routingOutboundSelect: (v) => formEl('select', { value: v }), rlDefaultExit: () => 'direct', rlMarkExits: (s) => s, rlDirectNote: () => null,
          rlCached: () => 0, deviceGroups: () => [], openDeviceGroup: () => {}, rlUniqueId: (x) => x, rlSlug: (x) => x, $$: () => [],
          modal: (o) => { footer = o.footer; body = o.body; return { remove() {} }; }, errWords: async () => {}, errHuman: () => null,
          api: { post: async (url, b) => { sent.push(b); return {}; }, get: async (url) => (url === '/api/dns' ? { list_exits: exits } : {}) },
          loadProfile: async () => {}, reread: async () => {}, route: () => {}, ifMatch: () => ({}), state: { profile: { routing_lists: [{ id: rl.id, name: rl.name }] } },
          fastestEditor: () => ({ node: formEl('div', {}), collect: () => '' }), findEndpoint: () => null, findGroup: () => null,
        });
        vm.runInContext(`${functionSource(routingSrc, 'openRoutingList')}
  ${functionSource(routingSrc, 'rlKeepsFormat')}
  ${functionSource(routingSrc, 'rlDownloadWarn')}
  globalThis.run = openRoutingList;`, context);
        context.run(rl);
        await new Promise((r) => setTimeout(r, 0));
        const words = "Look up this list's names through its own exit";
        const has = (n) => (n.children || []).includes(words);
        const label = findNode(body, (n) => n.tag === 'label' && (n.children || []).some((c) => c && has(c)));
        const save = footer.find((b) => b.children.includes('Save'));
        return { tick: label.children[0], save: () => save.onclick({ currentTarget: save }).then(() => sent[0]) };
      };
      const list = { id: 'own', name: 'Own', manual: ['example.org'], outbound: 'auto', enabled: true };
      const free = await formOf(list, { '': 'no', auto: '' });
      check(!free.tick.disabled, 'the own-exit lookup tick is offered where the exit can have it');
      free.tick.checked = true;
      check((await free.save()).own_dns === true, 'and is sent with the list');
      const no = await formOf(list, { '': '', auto: 'no resolver' });
      check(no.tick.disabled === true && (await no.save()).own_dns === false, 'it is not offered where the daemon says the exit cannot have it');
      const kept = await formOf({ ...list, own_dns: true }, { auto: 'no resolver' });
      check(!kept.tick.disabled && (await kept.save()).own_dns === true, 'a saved tick survives an edit there and can be cleared');
      const direct = await formOf({ ...list, own_dns: true, outbound: 'direct' }, {});
      check((await direct.save()).own_dns === false, 'a direct list is saved without it');
    }
    // 28.12, the first list of a new router: a site's address as the browser copies it was refused, and the
    // refusal stood under the list's name, because the sentence says "is not a site name".
    {
      const typed = async (lines, answer) => {
        const out = { sent: null, toast: null, under: null };
        let footer = null, body = null;
        const put = (n, m) => { out.under = [n.tag, m]; };
        const context = vm.createContext({
          el: formEl, t: (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]), toast: (m) => { out.toast = 'loose: ' + m; }, toastSavedPendingApply: (m) => { out.toast = m; }, asList: (v) => v || [],
          addKeeneticPolicies: (s) => s, routingOutboundSelect: (v) => formEl('select', { value: v }), rlDefaultExit: () => 'direct', rlMarkExits: (s) => s, rlDirectNote: () => null,
          rlCached: () => 0, deviceGroups: () => [], openDeviceGroup: () => {}, rlUniqueId: (x) => x, rlSlug: (x) => x, $$: () => [],
          modal: (o) => { footer = o.footer; body = o.body; return { remove() {} }; }, errWords: async () => {}, errHuman: () => null, openFoldsAround: () => {}, fieldError: put,
          checkFields: (l) => l.forEach(([n, m]) => { if (m) put(n, m); }),
          api: { post: async (url, b) => { out.sent = b.manual; if (answer instanceof Error) throw answer; return answer; } },
          loadProfile: async () => {}, reread: async () => {}, route: () => {}, ifMatch: () => ({}), state: { profile: { routing_lists: [] } },
          fastestEditor: () => ({ node: formEl('div', {}), collect: () => '' }), findEndpoint: () => null, findGroup: () => null,
        });
        vm.runInContext(`${functionSource(routingSrc, 'openRoutingList')}
  ${functionSource(routingSrc, 'rlKeepsFormat')}
  ${functionSource(routingSrc, 'rlDownloadWarn')}
  ${functionSource(app, 'fieldFromServer')}
  globalThis.run = openRoutingList;`, context);
        context.run({ id: 'mine', name: 'Mine', manual: ['a.example'], outbound: 'direct', enabled: true });
        await new Promise((r) => setTimeout(r, 0));
        const box = findNode(body, (n) => n.tag === 'textarea'); box.value = lines; box.focus = () => {};
        const save = footer.find((b) => b.children.includes('Save'));
        await save.onclick({ currentTarget: save });
        return out;
      };
      const link = await typed('https://www.example.org/watch?v=1\nb.example', { manual: ['example.org', 'b.example'] });
      check(link.sent.length === 2 && link.toast === 'Mine: example.org', 'a pasted link goes to the daemon and the site it became is named', JSON.stringify(link));
      const same = await typed('b.example', { manual: ['b.example'] });
      check(same.toast === 'Mine', 'nothing is added when the entries were kept as typed', JSON.stringify(same));
      const no = await typed('*.b.example', new Error('Entry "*.b.example" is not a site name or an IP address. Type a site as example.com'));
      check(no.under && no.under[0] === 'textarea', 'a refused entry is marked in the sites field, not in the name', JSON.stringify(no));
      const taken = await typed('b.example', new Error('A list named "Mine" already exists. Choose another name, so the two can be told apart in every list.'));
      check(taken.under && taken.under[0] === 'input', 'a taken name still is in the name field', JSON.stringify(taken));
      const ready = await typed('https://rules.example/a/ru.srs?raw=1', {});
      check(ready.sent === null && ready.under[0] === 'textarea' && /ready list/.test(ready.under[1]), 'the address of a ready list is sent to its own field', JSON.stringify(ready));
    }
    const urlOnly = open({ ...both, id: 'url', manual: [] }, () => {});
    check(!urlOnly.shown(), 'a URL-only list still shows only the URL');
    const urlSaved = await urlOnly.save();
    check(urlSaved && JSON.stringify(urlSaved.manual) === '[]', 'and saves no manual entries', JSON.stringify(urlSaved));
  } catch (e) { check(false, 'the routing list form step could not be run', e.message); }
}

// Fastest tunnel per list, the editor block, run: the switch is live only with two or more tunnels
// (a group counts as its members), and Save sends the first tunnel as the outbound's twin with the
// rest as candidates and the policy beside them.
{
  try {
    const routingSrc = fs.readFileSync('web/dist/page-routing.js', 'utf8');
    const mk = (tag, attrs = {}, ...children) => {
      const n = formEl(tag, attrs, ...children);
      n.classList = { toggle() {} };
      Object.defineProperty(n, 'innerHTML', { set() { n.children.length = 0; }, get() { return ''; } });
      n.checked = false;
      return n;
    };
    const profile = { endpoints: [{ id: 'a', name: 'A', enabled: true }, { id: 'b', name: 'B', enabled: true }],
      groups: [{ id: 'g', name: 'G', members: ['a'] }] };
    const make = (supported) => {
      const ctx = vm.createContext({ el: mk, t: (s) => s, state: { profile, fastestInfo: { supported, reason: 'only KeeneticOS' } }, api: {} });
      vm.runInContext(`${functionSource(routingSrc, 'rlTunnelLike')}
  ${functionSource(routingSrc, 'rlExpandCandidates')}
  ${functionSource(app, 'tpMediaList')}
  ${functionSource(routingSrc, 'fastestEditor')}
  globalThis.ed = fastestEditor;`, ctx);
      return ctx;
    };
    const ctx = make(true);
    const routeSel = mk('select', { value: 'a' });
    const ed = ctx.ed({ id: 'l', outbound: 'a' }, routeSel);
    const label = findNode(ed.node, (n) => n.tag === 'label' && (n.children || []).some((c) => c && c.tag === 'span' && c.children.includes('Fastest tunnel for this list')));
    const fast = label && label.children[0];
    const box = (id) => findNode(ed.node, (n) => n.tag === 'input' && n.attrs.value === id);
    check(fast && fast.disabled === true, 'one tunnel: the fastest switch is greyed out');
    const g = box('g');
    g.checked = true; g.onchange();
    check(fast.disabled === true, 'a group whose only member is the first tunnel adds no second tunnel');
    const b = box('b');
    b.checked = true; b.onchange();
    check(fast.disabled === false && fast.checked === true, 'two tunnels: the fastest switch is live, and on by itself the first time');
    fast.checked = false; fast.onchange();
    b.checked = false; b.onchange(); const b2 = box('b'); b2.checked = true; b2.onchange();
    check(fast.checked === false, 'switched off by hand it stays off when another tunnel is ticked');
    fast.checked = true; fast.onchange();
    const body = {};
    const err = ed.collect(body);
    check(err === '' && JSON.stringify(body.candidates) === '["a","g","b"]' && body.fastest && body.fastest.enabled === true,
      'Save sends the first tunnel and the others as candidates, with the policy switched on', JSON.stringify(body));
    const saved = make(true).ed({ id: 'l', outbound: 'a', candidates: ['a', 'b'] }, mk('select', { value: 'a' }));
    const left = {}; saved.collect(left);
    check(!left.fastest, 'a list saved with more tunnels and no choice between them opens as it is', JSON.stringify(left));
    const few = profile.endpoints; // a subscription's worth: folded away, unless one is ticked
    profile.endpoints = few.concat(Array.from({ length: 20 }, (_, i) => ({ id: 's' + i, name: 'S' + i, enabled: true })));
    const foldOf = (l) => findNode(make(true).ed(l, mk('select', { value: 'a' })).node, (n) => n.tag === 'details' && (n.children || []).some((c) => c && c.tag === 'summary' && c.children.join('') === 'Show all {0}'));
    const shut = foldOf({ id: 'l', outbound: 'a' }), wide = foldOf({ id: 'l', outbound: 'a', candidates: ['a', 's3'] });
    check(shut && shut.attrs.open == null && wide && wide.attrs.open === '', 'dozens of tunnels are folded away, and open when one is ticked', JSON.stringify([shut && shut.attrs, wide && wide.attrs]));
    check(!findNode(shut, (n) => n.attrs && n.attrs.value === 'a') && !!findNode(shut, (n) => n.attrs && n.attrs.value === 's19'), 'the fold holds every other tunnel');
    profile.endpoints = few;
    check(!foldOf({ id: 'l', outbound: 'a' }), 'a few are laid out as before');
    const more = make(true).ed({ id: 'l', outbound: 'a', candidates: ['a', 'g'] }, mk('select', { value: 'a' }));
    const third = findNode(more.node, (n) => n.tag === 'input' && n.attrs.value === 'b'), added = {};
    third.checked = true; third.onchange(); more.collect(added);
    check(JSON.stringify(added.candidates) === '["a","g","b"]' && !added.fastest, 'and one more tunnel does not switch on what was left off', JSON.stringify(added));
    const off = make(false).ed({ id: 'l', outbound: 'a', candidates: ['a', 'b'] }, mk('select', { value: 'a' }));
    const offLabel = findNode(off.node, (n) => n.tag === 'label' && (n.children || []).some((c) => c && c.tag === 'span' && c.children.includes('Fastest tunnel for this list')));
    await Promise.resolve(); await Promise.resolve();
    check(offLabel.children[0].disabled === true, 'a platform without the runtime choice greys the switch out even with two tunnels');
  } catch (e) { check(false, 'the fastest-tunnel editor step could not be run', e.message); }
}

// A list whose exit is dead: every page judges it by the exit it goes through now, the list's own row says so
// with the way to it, and one that names more tunnels gets them with one press.
{
  const rsrc = fs.readFileSync('web/dist/page-routing.js', 'utf8');
  const down = new Set(['a']), saved = [], opened = [];
  const list = { id: 'l', name: 'T', enabled: true, outbound: 'a', candidates: ['a', 'b'] };
  const state = { profile: { endpoints: [{ id: 'a', name: 'A' }, { id: 'b', name: 'B' }, { id: 'c', name: 'C' }], routing_lists: [list], rules: [] },
    health: { singbox: { available: true, running: true } }, applyState: { routing: { enabled: true, restorable: true } }, fastestInfo: null };
  const words = (s, ...a) => a.reduce((x, v, i) => x.split('{' + i + '}').join(v), s);
  const ctx = vm.createContext({ state, t: words, tn: (s, n) => words(s.split('|')[1] || s, n), L: (s) => s, isNativeOnly: () => false, findGroup: () => null, failoverState: {}, healthMap: {},
    findEndpoint: (id) => state.profile.endpoints.find((e) => e.id === id), nameOf: (id) => (state.profile.endpoints.find((e) => e.id === id) || {}).name || '',
    exitState: (id) => (down.has(id) ? { kind: 'down', text: 'Not working: no answer' } : { kind: 'ok', text: '' }),
    dashOpenItem: (id) => opened.push(id), saveRoutingList: (rl, msg, revert) => saved.push([rl.fastest, msg, revert]),
    el: (tag, attrs, ...kids) => { const n = { tag, attrs: attrs || {}, kids, hidden: !!attrs && attrs.hidden != null, replaceChildren(...k) { n.kids = k; } }; return n; } });
  vm.runInContext(['foGroupNeedsCore', 'exitsInUse', 'coreWanters', 'coreMissed', 'noSitesChosen', 'routeGap', 'setupLeft', 'dashExitDead', 'dashExitReason', 'listChoice', 'listExit', 'dashListExitDead', 'listExitReason', 'pastNote', 'computeVerdict'].map((f) => functionSource(app, f)).join('\n')
    + ['rlTunnelLike', 'rlExpandCandidates', 'rlSpare', 'rlExitLine'].map((f) => functionSource(rsrc, f)).join('\n') + '\nglobalThis.verdict = computeVerdict; globalThis.line = rlExitLine;', ctx);
  const n = ctx.line(list), said = () => (n.hidden ? '' : n.kids.map((k) => (typeof k === 'string' ? k : '[' + k.kids.join('') + ']')).join(''));
  let v = ctx.verdict();
  check(v.word === 'PARTLY' && v.verdict === 'The list «T» goes through «A», which is not working' && v.link === 'a' && v.sub === 'Not working: no answer', 'a dead exit is named with its list', JSON.stringify(v));
  check(said() === 'Not working: no answer [Open «A»]', 'the row of the list says that its exit is dead', said());
  n.kids[1].attrs.onclick({ preventDefault() {} });
  check(opened.join() === 'a', 'and opens it');
  state.fastestInfo = { supported: true, linked: ['a', 'b'], lists: [{ id: 'l', active: false }] }; n._live();
  check(said() === "Not working: no answer [Open «A»][Use the list's other tunnels]", 'tunnels named and never used are offered', said());
  state.fastestInfo.linked = ['a']; n._live();
  check(!/other tunnels/.test(said()), 'not where the router has one of them only', said());
  state.fastestInfo.linked = ['a', 'b']; state.fastestInfo.supported = false; n._live();
  check(!/other tunnels/.test(said()), 'nor where it cannot choose by itself', said());
  state.fastestInfo.supported = true; n._live();
  const press = n.kids[2]; press.attrs.onclick();
  check(saved.length === 1 && saved[0][0].enabled === true && said() === 'Not working: no answer [Open «A»]', 'one press switches the choice on', JSON.stringify(saved));
  saved[0][2]();
  check(list.fastest === undefined && /other tunnels/.test(said()), 'a refused save puts the offer back');
  list.fastest = { enabled: true };
  state.fastestInfo.lists = [{ id: 'l', active: true, applied: true, current: 'b', mode: 'auto' }]; n._live(); v = ctx.verdict();
  check(said() === '' && v.word === 'SELECTIVE', 'a list the router moved to a working tunnel is not called broken by its first one', JSON.stringify(v) + said());
  state.fastestInfo.lists[0].applied = false; n._live();
  check(/^Not working/.test(said()), 'until the router runs the choice the first tunnel counts');
  Object.assign(state.fastestInfo.lists[0], { applied: true, current: '', mode: 'all_down' }); down.clear(); n._live(); v = ctx.verdict();
  check(said() === 'Not working: no member answers [Open «A»]' && v.word === 'PARTLY', 'no tunnel of it works: said, whatever the first one answers', said() + JSON.stringify(v));
  down.add('a'); state.fastestInfo = null; list.enabled = false; n._live();
  check(said() === '' && ctx.verdict().word !== 'PARTLY', 'a list that is switched off has no fault');
  list.enabled = true;
  const past = 'This traffic goes through your provider now.', shut = 'These sites do not open until it is back.';
  ctx.failoverState.past = { a: true }; n._live();
  check(said() === 'Not working: no answer. ' + past + ' [Open «A»]' && ctx.verdict().sub === 'Not working: no answer. ' + past, 'sites that open past a dead exit are said to', said() + ctx.verdict().sub);
  ctx.failoverState.past = { a: false }; n._live();
  check(said() === 'Not working: no answer. ' + shut + ' [Open «A»]', 'and those that do not open too', said());
  ctx.failoverState.past = { a: false, 'list:l': true }; n._live();
  check(said().includes(past), 'a list with a table of its own goes by that one', said());
  ctx.failoverState.past = { b: true }; n._live();
  check(said() === 'Not working: no answer [Open «A»]', 'nothing is said where it is not known', said());
  ctx.failoverState.past = { a: true };
  list.outbound = 'c'; state.profile.rules = [{ outbound: 'a' }]; v = ctx.verdict();
  check(v.word === 'PARTLY' && v.verdict === 'A is not working' && v.link === 'a' && v.sub === 'Not working: no answer. ' + past, 'a rule with a dead exit is said without a list', JSON.stringify(v));
  const row = functionSource(rsrc, 'routingRow');
  check(/routeSel, rlExitLine\(rl\),/.test(row), 'the line stands under the list\'s exit');
  check(/\|\| dashListExitDead\(rl\); \};/.test(functionSource(rsrc, 'rlFilterBar')), 'the "With an error" chip counts such a list');
  const paint = functionSource(app, 'paintRowStates');
  // Run: the box follows the exit with no request, and the filter chips are counted again only on a change.
  {
    const cls = new Set(), sw = { attrs: { 'aria-label': 'T' }, get className() { return [...cls].join(' '); }, classList: { toggle(c, onoff) { if (onoff) cls.add(c); else cls.delete(c); } }, getAttribute(a) { return this.attrs[a] || null; }, setAttribute(a, v) { this.attrs[a] = v; } };
    const d = { getAttribute: () => 'l', setAttribute() {} }, env = { dead: false, synced: 0 };
    const run = new Function('env', 'sw', 'd', `const document = { querySelectorAll: () => [d], querySelector: () => sw }, CSS = { escape: (s) => s }, t = (s) => s, errHuman = () => null;
      const state = { profile: { routing_lists: [{ id: 'l' }] } }, dashListExitDead = () => env.dead, listExitReason = () => 'dead', rlFilterSync = () => { env.synced++; }; let _rlSources = { l: { id: 'l', ok: true } };
      ${paint}; return paintRowStates;`)(env, sw, d);
    run(); run();
    check(sw.className === 'src-ok' && env.synced === 1, 'a row is green while its exit is not dead', sw.className + env.synced);
    env.dead = true; run(); run();
    check(sw.className === 'src-err' && sw.attrs['aria-label'] === 'T — dead' && env.synced === 2, 'its exit dies under the open page: red, and counted once', JSON.stringify([sw.className, sw.attrs, env.synced]));
  }
  const live = functionSource(app, 'renderRouting').split('onPageRepaint(')[1] || '';
  check(/paintRowStates\(\);/.test(live) && !/[^e]paintRoutingStatus\(/.test(live), 'the tick does not ask every list source on the internet again');
  check(/toggle\("src-ok", !!s\.ok && !dead\)/.test(paint) && /toggle\("src-err", dead \|\| !s\.ok && !s\.kept\)/.test(paint), 'and its box is not green');
  check(/fastestTick\(\)\.then\(info => \{ if \(info\) \{ paintHero\(\); paintDashLists\(\); \} \}\)/.test(functionSource(dashboard, 'dashboardTick')) && /fastestTick\(\)\.then\(info => \{ if \(info\) paintFastestRows\(info\); \}\)/.test(functionSource(app, 'renderRouting')), 'both pages follow a move while they are open');
  let reads = 0;
  const tick = new Function('state', 'loadFastestInfo', 'let fastestAt = 0;' + functionSource(app, 'fastestTick') + 'return fastestTick;');
  await tick({ profile: { routing_lists: [{ fastest: { enabled: true } }] } }, async () => { reads++; })();
  await tick({ profile: { routing_lists: [{}] } }, async () => { reads++; })(); await tick({}, async () => { reads++; })();
  check(reads === 1, 'and ask for it only where a list chooses');
}

// Every connection silent at once: the daemon holds their last "alive", and the panel read it out as green.
{
  const groups = [{ id: 'g', name: 'G', type: 'urltest', members: ['a', 'b'] }, { id: 'w', name: 'W', type: 'fallback', members: ['a', 'direct'] }];
  const eps = [{ id: 'a', name: 'A', enabled: true }, { id: 'b', name: 'B', enabled: true }, { id: 'c', name: 'C', enabled: false }];
  const alive = { state: 'alive', latency_ms: 9 };
  const state = { profile: { endpoints: eps, groups, rules: [], routing_lists: [{ id: 'l', name: 'T', outbound: 'g' }] }, health: { singbox: { available: true, running: true } }, applyState: { routing: { enabled: true, restorable: true } } };
  const failoverState = { local_fault: false, elected: { g: 'a', w: 'a' } };
  const words = (s, ...a) => a.reduce((x, v, i) => x.split('{' + i + '}').join(v), s);
  const ctx = vm.createContext({ state, failoverState, healthMap: { a: alive, b: alive, g: alive, w: alive }, afterFixProbing: new Set(), t: words, tn: (s, n) => words(s.split('|')[0], n), L: (s) => s,
    findEndpoint: (id) => eps.find((e) => e.id === id), findGroup: (id) => groups.find((g) => g.id === id), foRunNote: () => null, isNativeOnly: () => false, nameOf: (id) => id });
  vm.runInContext(['exitState', 'noAnswerText', 'foGroupNeedsCore', 'exitsInUse', 'coreWanters', 'coreMissed', 'noSitesChosen', 'routeGap', 'setupLeft', 'dashGroupBroken', 'dashExitDead', 'dashExitReason', 'listChoice', 'listExit', 'dashListExitDead', 'listExitReason', 'pastNote', 'computeVerdict'].map((f) => functionSource(app, f)).join('\n')
    + '\nglobalThis.r = { exitState, dashExitDead, dashListExitDead, listExitReason, computeVerdict };', ctx);
  const { r } = ctx, l = state.profile.routing_lists[0];
  check(r.computeVerdict().word === 'SELECTIVE' && !r.dashListExitDead(l) && r.exitState('a').kind === 'ok', 'connections that answer are green');
  failoverState.local_fault = true;
  const v = r.computeVerdict();
  check(v.level === 'degraded' && v.verdict === 'No connection answers' && /no internet, or none of the servers/.test(v.sub), 'the hero says that no connection answers', JSON.stringify(v));
  check(r.dashListExitDead(l) && r.listExitReason(l) === 'No connection answers' && r.exitState('a').kind === 'silent' && r.exitState('a').cls === 'muted', 'so do its lists, and no connection reads as working or as broken by itself', r.listExitReason(l));
  check(r.exitState('c').kind === 'off' && !r.dashExitDead('w') && !r.dashExitDead('direct'), 'one that is switched off stays so, and a group with a way past the tunnels is not dead');
  // Right after the first Apply the group sits on its first server; the others are asked a few at a time.
  failoverState.local_fault = false;
  const put = (a, b) => { ctx.healthMap.a = { state: a }; if (b) ctx.healthMap.b = { state: b }; else delete ctx.healthMap.b; };
  put('down', 'unknown'); ctx.healthMap.g = { state: 'unknown' };
  check(!r.dashListExitDead(l) && r.computeVerdict().word === 'SELECTIVE', 'a group is not called dead while some of its members were never asked');
  put('down'); check(!r.dashListExitDead(l), 'nor before there is any answer about them');
  put('down', 'alive');
  check(r.dashListExitDead(l) && r.listExitReason(l) === 'Not working: a', 'with another one alive the silent one is named, not "no member answers"', r.listExitReason(l));
  put('down', 'down');
  check(r.dashListExitDead(l) && r.listExitReason(l) === 'Not working: no member answers', 'all of them silent is said as that', r.listExitReason(l));
  eps[0].enabled = eps[1].enabled = false; ctx.healthMap.g = {};
  check(!r.dashExitDead('g'), 'a group whose members are all switched off is not accused of silence');
  eps[0].enabled = eps[1].enabled = true;
  groups[0].type = 'selector'; put('down', 'unknown');
  check(r.dashListExitDead(l), 'a group that stays where it was put is not looking for another');
  check(/const kind = down \? \(down < eps\.length \? "warn" : "err"\)/.test(functionSource(app, 'paintDashHealth')), 'the count of connections is red only when every one of them was asked and is silent');
  // "All with backup" stood in green beside a group whose only other member had been dead for days.
  let drawn = [];
  const chips = vm.createContext({ state, failoverState, healthMap: ctx.healthMap, afterFixProbing: new Set(), t: words, tn: (s, n) => words(s.split('|')[0], n), lastHealthOK: 1, dashHealth: {}, foUsed: () => true,
    findEndpoint: ctx.findEndpoint, findGroup: ctx.findGroup, foRunNote: () => null, listExitReason: () => '', dashListExitDead: () => false, noAnswerText: () => '', document: { getElementById: () => ({}) },
    statusPill: (kind, said) => kind + ' ' + said, el: (tag, attrs, first) => first, dashItemLink: (id, x, pill, title) => pill + ' -> ' + id + ' (' + title + ')', redrawInto: (box, nodes) => { drawn = nodes; } });
  vm.runInContext(['exitState', 'dashGroupBroken', 'paintDashHealth'].map((f) => functionSource(app, f)).join('\n') + '\nglobalThis.paint = paintDashHealth;', chips);
  const chip = (a, b) => { groups[0].type = 'urltest'; put(a, b); ctx.healthMap.g = {}; chips.paint(); return drawn.find((x) => /failover group/.test(x)); };
  const both = groups.splice(1, 1);
  check(chip('alive', 'alive') === 'ok 1 failover group, all with backup', 'two that answer: the group has a backup', chip('alive', 'alive'));
  check(chip('alive', 'down') === 'warn 1 failover group, 1 without backup -> g (G)', 'a backup that does not answer is none', chip('alive', 'down'));
  check(chip('alive', 'unknown') === 'ok 1 failover group, all with backup', 'one that was not asked yet is not accused');
  eps[1].enabled = false; check(chip('alive', 'alive') === 'warn 1 failover group, 1 without backup -> g (G)', 'nor is one that is switched off a backup', chip('alive', 'alive')); eps[1].enabled = true;
  groups[0].members = ['a', 'direct']; check(chip('alive') === 'ok 1 failover group, all with backup', 'direct is a way on'); groups[0].members = ['a', 'b']; groups.push(...both);
  state.profile.routing_lists = []; state.profile.rules = [{ default: true, outbound: 'direct' }];
  check(r.computeVerdict().verdict !== 'No connection answers', 'where nothing goes through a connection the hero has nothing to warn about');
}

// QA-151, QA-155, QA-153, QA-148: the rest of the review's panel fixes, by their code.
{
  const form = functionSource(conns, 'manualForm');
  check(/if \(Array\.isArray\(p\.servers\) && p\.servers\.length > 1\) \{\s*p\.servers = \[\{ \.\.\.p\.servers\[0\], server: out\.server, port: out\.port, network: p\.network \}, \.\.\.p\.servers\.slice\(1\)\];/.test(form),
    'an OpenVPN profile with several remotes takes the form\'s server, port and transport into its first entry');
  check(/\["rule_sets", "domain_suffix", "domain", "geosite", "query_type"\]\.some\(k => asList\(o\[k\]\)\.some\(v => String\(v\)\.trim\(\)\)\)/.test(dns),
    'the DNS rule form counts every match condition the daemon counts');
  check(/\+ \(r\.routing_mode_note \? " " \+ hcText\(r\.routing_mode_note\) : ""\) \+ noTLS, "ok"\);/.test(app), 'a full restore that kept the routing mode says so');
  const bulkSrc = conns.slice(conns.indexOf('api.post("/api/endpoints/bulk"'), conns.indexOf('"Add selected")'));
  check(/r\.added \?\? r\.saved/.test(bulkSrc) && /tn\(", \{0\} updated\|, \{0\} updated", r\.updated\)/.test(bulkSrc) &&
    /tn\(", \{0\} unchanged\|, \{0\} unchanged", r\.unchanged\)/.test(bulkSrc),
    'a subscription import says how many were added, updated and unchanged');
}

// K3: the DNS check page is a renderer for report.go's CLOSED code contract. A new daemon code must
// get a sentence deliberately, not disappear because the page forgot one member of an enum.
{
  const report = fs.readFileSync('internal/dnscheck/report.go', 'utf8');
  const mapFor = {
    Status: 'DNS_CHECK_STATUS_TEXT', Path: 'DNS_CHECK_PATH_TEXT', Verdict: 'DNS_CHECK_VERDICT_TEXT',
    Probe: 'DNS_CHECK_PROBE_TEXT', Code: 'DNS_CHECK_CODE_TEXT', Exposure: 'DNS_CHECK_EXPOSURE_TEXT',
    Level: 'DNS_CHECK_LEVEL_TEXT', Severity: 'DNS_CHECK_SEVERITY_TEXT', Warn: 'DNS_CHECK_WARN_TEXT',
    Opt: 'DNS_CHECK_OPTION_TEXT',
  };
  const keysFor = (name) => {
    const start = dns.indexOf(`const ${name} = {`);
    const end = start < 0 ? -1 : dns.indexOf('\n};', start);
    check(start >= 0 && end > start, `the DNS page declares its ${name} sentence map`);
    if (start < 0 || end < 0) return new Set();
    const keys = new Set();
    const block = dns.slice(start, end);
    const re = /^\s*(?:"([^"]+)"|([A-Za-z_][\w]*))\s*:/gm;
    let m;
    while ((m = re.exec(block)) !== null) keys.add(m[1] || m[2]);
    return keys;
  };
  const maps = Object.fromEntries(Object.values(mapFor).map(name => [name, keysFor(name)]));
  const re = /^\s*((Status|Path|Verdict|Probe|Code|Exposure|Level|Severity|Warn|Opt)[A-Za-z0-9]+)\s+(?:[A-Za-z][A-Za-z0-9]*\s+)?=\s*"([^"]+)"/gm;
  let m;
  let constants = 0;
  while ((m = re.exec(report)) !== null) {
    constants++;
    const map = mapFor[m[2]];
    check(!!map && maps[map].has(m[3]), `report.go ${m[1]} (${m[3]}) has a sentence in the DNS page`);
  }
  check(constants >= 70, 'the report-code sweep really read the Go constants', `constants=${constants}`);
}

// Execute the shipped DNS renderer against empty and future reports. These use only local fakes: no
// resolver, router, browser or host network condition can make the cases disappear.
{
  const fmt = (s, ...args) => String(s).replace(/\{(\d)\}/g, (_, i) => args[i]);
  const checkEl = (tag, attrs = {}, ...children) => {
    const node = tinyEl(tag, attrs, ...children.flat().filter(c => c != null && c !== false));
    node.dataset = {};
    node.isConnected = true;
    node.classList = { add() {}, remove() {} };
    let text = '';
    Object.defineProperty(node, 'textContent', {
      get() { return text; },
      set(value) { text = String(value); this.children = []; },
    });
    return node;
  };
  const textOf = (node) => {
    if (node == null || typeof node === 'boolean') return '';
    if (typeof node !== 'object') return String(node);
    return (node.textContent || '') + ' ' + (node.children || []).map(textOf).join(' ');
  };
  const timers = new Map();
  let nextTimer = 0;
  const posts = [];
  const gets = [];
  const context = vm.createContext({
    el: checkEl, t: fmt, L: (s) => s,
    document: { getElementById: () => null },
    window: { addEventListener() {} },
    setTimeout: (fn, ms) => { const id = ++nextTimer; timers.set(id, { fn, ms }); return id; },
    clearTimeout: (id) => { timers.delete(id); },
    api: {
      get: async (path) => { gets.push(path); return {}; },
      post: async (path, body) => { posts.push({ path, body }); return {}; },
    },
    toast() {}, route() {},
  });
  vm.runInContext(dns, context);
  const session = { id: 41, canaries: false, extraNames: '', state: { running: false }, starting: false };
  const empty = context.dnsCheckReport(session, { scenarios: null }, {
    level: 'unknown', full: true, path: { measured: true, upstreams: null, flows: null, own_resolv_conf: null },
    interception: null, resolvers: null, encrypted: null, warnings: null, options: null, finished_at: '',
  });
  const emptyText = textOf(empty);
  for (const sentence of ['No upstreams were reported.', 'No DNS flows were measured.', 'No warnings were reported.',
    'No changes are suggested by this report.', 'No interception results were returned.',
    'No resolver results were returned.', 'No encrypted transport results were returned.', 'Check time not reported.']) {
    check(emptyText.includes(sentence), `the DNS check renders its empty state: ${sentence}`);
  }
  let runButton = null;
  let canaryBox = null;
  walk(empty, (node) => {
    if (node.tag === 'button' && node.children.includes('Check resolvers')) runButton = node;
    if (node.tag === 'input' && node.attrs.id === 'dns-check-canaries') canaryBox = node;
  });
  check(runButton && runButton.attrs.disabled == null, 'Check resolvers is really enabled when no check is running');
  check(canaryBox && canaryBox.checked === false, 'provider-visible popular-name checks are opt-in and off by default');
  const unmeasured = context.dnsCheckReport(session, { scenarios: [] }, {
    level: 'provider_plain', full: false,
    path: { measured: false, exposure: 'provider', upstreams: [], flows: [{ server: '192.0.2.1' }] },
    warnings: [], options: [], interception: [], resolvers: [], encrypted: [],
  });
  const unmeasuredText = textOf(unmeasured);
  check(unmeasuredText.includes('Read from settings, not measured.') && !unmeasuredText.includes('No DNS flows were measured.'),
    'an unmeasured path never draws a flow table, even if stale flow data arrives');
  check(unmeasuredText.includes('Resolver identity has not been checked yet.') && unmeasuredText.includes('Encrypted transports are tested by Check resolvers.'),
    'empty path-only results say what has not run rather than implying a clean full check');

  const future = context.dnsCheckReport(session, { scenarios: [] }, {
    level: 'future_level', full: true, path: { measured: true, exposure: 'future_exposure', upstreams: [], flows: [] },
    warnings: [{ id: 'future_warning', severity: 'future_severity', facts: ['fact'] }],
    options: [{ id: 'future_option', action: { kind: 'future_action' } }],
    interception: [{ path: {}, status: 'future_status', code: 'future_code' }],
    resolvers: [{ address: '192.0.2.53', path: { kind: 'future_path' }, verdict: 'future_verdict',
      probes: [{ id: 'future_probe', status: 'future_status', code: 'future_code', detail: 'raw-detail' }] }],
    encrypted: [{ address: '192.0.2.53', path: {}, status: 'future_status', proto: 'future_proto' }],
  });
  const futureText = textOf(future);
  for (const code of ['future_level', 'future_exposure', 'future_warning', 'future_severity', 'future_option',
    'future_action', 'future_path', 'future_verdict', 'future_probe', 'future_status', 'future_code', 'raw-detail']) {
    check(futureText.includes(code), `a newer daemon's ${code} remains visible instead of blanking the card`);
  }
  const noData = context.dnsCheckStatusPill('no_data');
  check(noData.attrs.class.includes('muted') && !noData.attrs.class.includes('err') && !noData.attrs.class.includes('warn'),
    'no_data is neutral, not a resolver failure', noData.attrs.class);
  const forged = context.dnsCheckVerdict('forged');
  check(forged.cls === 'err' && forged.pill.attrs.class.includes('err'),
    'forged is an error, never merely a warning', forged.pill.attrs.class);
  const note = checkEl('div');
  context.dnsCheckOpenSection('dns-serve-clients', note);
  check(note.textContent.includes('not available'), 'a missing serve-clients section produces a note, not an exception');
  const chain = functionSource(dns, 'dnsCheckOpenChain');
  check(chain.includes('api.get("/api/dns/native")') && !chain.includes('api.post('),
    'a chain option only reads and opens the existing editor; it writes nothing itself');

  // Opening the route twice must replace, not multiply, the one-second poller.
  await (async () => {
    context.dnsCheckCard({});
    for (let i = 0; i < 10; i++) await Promise.resolve();
    check(gets[0] === '/api/dns/check' && posts[0] && posts[0].path === '/api/dns/check' && posts[0].body.full === false,
      'an empty initial state starts the path-only check');
    check(timers.size === 1 && [...timers.values()][0].ms === 1000, 'the started check has one one-second poller', `timers=${timers.size}`);
    const live = vm.runInContext('dnsCheckSession', context);
    live.canaries = true;
    live.extraNames = 'one.test\ntwo.test';
    await context.dnsCheckStart(live, true);
    for (let i = 0; i < 10; i++) await Promise.resolve();
    check(posts[1] && posts[1].body.full === true && posts[1].body.canaries_on_wan === true
      && JSON.stringify(posts[1].body.extra_names) === '["one.test","two.test"]',
      'Check resolvers sends the opt-in and the extra names in the documented request', JSON.stringify(posts[1]));
    live.extraNames = Array.from({ length: 11 }, (_, i) => `name-${i}.test`).join('\n');
    await context.dnsCheckStart(live, true);
    check(posts.length === 2 && live.error.includes('10'), 'more than ten extra names is refused locally without starting a check');
    context.dnsCheckCard({});
    for (let i = 0; i < 10; i++) await Promise.resolve();
    check(timers.size === 1, 'a second DNS render never leaves two pollers running', `timers=${timers.size}`);
    context.dnsCheckStop();
    check(timers.size === 0, 'leaving the DNS route stops its poller', `timers=${timers.size}`);
  })().catch(e => check(false, 'the DNS poller lifecycle could not be exercised', e.message));
}

// K6: Encrypted resolver quick list (Fast*)
{
  const fast = fs.readFileSync('internal/dnscheck/fast.go', 'utf8');
  const keysFor = (name) => {
    const start = dns.indexOf(`const ${name} = {`);
    const end = start < 0 ? -1 : dns.indexOf('\n};', start);
    check(start >= 0 && end > start, `the DNS page declares its ${name} map`);
    if (start < 0 || end < 0) return new Set();
    const keys = new Set();
    const block = dns.slice(start, end);
    const re = /^\s*(?:"([^"]+)"|([A-Za-z_][\w]*))\s*:/gm;
    let m;
    while ((m = re.exec(block)) !== null) keys.add(m[1] || m[2]);
    return keys;
  };
  const statusKeys = keysFor('DNS_FAST_STATUS_TEXT');
  const filterKeys = keysFor('DNS_FAST_FILTER_TEXT');

  // Fast* status constants in fast.go
  const reStatus = /^\s*(Fast[A-Z][A-Za-z0-9]*)\s*=\s*"([^"]+)"/gm;
  let sm;
  let statusConstants = 0;
  while ((sm = reStatus.exec(fast)) !== null) {
    statusConstants++;
    check(statusKeys.has(sm[2]), `fast.go ${sm[1]} (${sm[2]}) has text in DNS_FAST_STATUS_TEXT`);
  }
  check(statusConstants >= 6, 'the Fast* status sweep read the Go constants', `constants=${statusConstants}`);

  // Filter words: every filter value present in fast.go (FastCatalog and comment) has text in DNS_FAST_FILTER_TEXT
  const reFilter = /Filter:\s*"([^"]+)"/g;
  let fm;
  const catalogFilters = new Set();
  while ((fm = reFilter.exec(fast)) !== null) {
    catalogFilters.add(fm[1]);
  }
  for (const filter of catalogFilters) {
    check(filterKeys.has(filter), `fast.go filter "${filter}" has text in DNS_FAST_FILTER_TEXT`);
  }
  check(catalogFilters.size >= 4, 'the catalog filter sweep found all filters', `filters=${catalogFilters.size}`);

  // An unknown status or filter from a newer daemon shows raw and does not throw
  const checkTextSrc = functionSource(dns, 'dnsCheckText');
  const rawCtx = vm.createContext({ L: (s) => s, t: (s) => s });
  vm.runInContext(`${checkTextSrc}
const DNS_FAST_STATUS_TEXT = { ok: "Answered" };
const DNS_FAST_FILTER_TEXT = { none: "No filtering" };
globalThis.statusRaw = dnsCheckText(DNS_FAST_STATUS_TEXT, "future_status");
globalThis.filterRaw = dnsCheckText(DNS_FAST_FILTER_TEXT, "future_filter");`, rawCtx);
  check(rawCtx.statusRaw === 'future_status', 'an unknown Fast status shows raw without throwing');
  check(rawCtx.filterRaw === 'future_filter', 'an unknown Fast filter shows raw without throwing');

  // The Use dialog does not write without going through saveDNS
  const useSrc = functionSource(dns, 'dnsFastUse');
  check(useSrc.includes('saveDNS('), 'the Use dialog delegates writes to saveDNS');
  check(!useSrc.includes('api.post(') && !useSrc.includes('api.put(') && !useSrc.includes('api.patch('),
    'the Use dialog does not write to the API directly, keeping revision handling and toasts intact');
  check(useSrc.includes('await dnsSaveChain'), 'the Use dialog waits on in-flight chain saves before mutating dnsState');

  // Exercise the Use dialog save handler: delegates to saveDNS, mutates dnsState as specified, leaves open on error
  await (async () => {
    const fmt = (s, ...args) => String(s).replace(/\{(\d)\}/g, (_, i) => args[i]);
    const mockEl = (tag, attrs = {}, ...children) => {
      const node = { tag, attrs, children: children.flat().filter(c => c != null && c !== false) };
      node.dataset = {};
      node.isConnected = true;
      node.classList = { add() {}, remove() {} };
      node.setAttribute = (k, v) => { attrs[k] = v; };
      let text = '';
      Object.defineProperty(node, 'textContent', {
        get() { return text; },
        set(v) { text = String(v); this.children = []; },
      });
      return node;
    };

    let modalOpts = null;
    const fakeModal = {
      closed: false,
      close() { this.closed = true; },
      classList: { add() {}, remove() {} },
      isConnected: true,
    };
    let savedMsg = null, savedQuiet = null;
    let apiCalls = 0, outAsked = null;
    let saveSucceeds = true;

    const useCtx = vm.createContext({
      el: mockEl, t: fmt, L: (s) => s,
      dnsFastList: (v) => Array.isArray(v) ? v : [],
      routingOutboundSelect: (via) => { outAsked = via; return mockEl('select', { value: 'direct' }); },
      modal: (opts) => { modalOpts = opts; return fakeModal; },
      dnsSaveChain: Promise.resolve(),
      dnsState: { enabled: false, servers: [] },
      saveDNS: async (msg, quiet) => {
        savedMsg = msg; savedQuiet = quiet;
        return saveSucceeds;
      },
      api: {
        post: async () => { apiCalls++; return {}; },
        put: async () => { apiCalls++; return {}; },
        patch: async () => { apiCalls++; return {}; },
      },
      window: { addEventListener() {} },
    });

    vm.runInContext(functionSource(dns, 'dnsFastUse'), useCtx);
    useCtx.dnsFastUse(
      { via: 'direct' },
      { id: 'cloudflare', name: 'Cloudflare', ip: '1.1.1.1', host: 'one.one.one.one' },
      { best: 'dot', ms: 53, transports: [{ proto: 'dot', status: 'ok', ms: 53 }] }
    );

    check(modalOpts && Array.isArray(modalOpts.footer) && modalOpts.footer.length === 2,
      'the Use dialog creates Cancel and Use resolver action buttons');
    const saveBtn = modalOpts.footer[1];
    check(saveBtn && saveBtn.tag === 'button' && typeof saveBtn.onclick === 'function',
      'the Use dialog save button is wired with an onclick handler');

    // Click save with successful saveDNS
    await saveBtn.onclick();
    // QA-236: named by the resolver ("Resolver saved. Saved. Takes effect…" said "saved" twice).
    check(savedMsg === 'Cloudflare' && savedQuiet === true,
      'the Use dialog saves via saveDNS(<the resolver\'s name>, true)', `msg=${savedMsg}`);
    check(apiCalls === 0, 'the Use dialog invokes zero direct API calls');
    check(fakeModal.closed === true, 'the Use dialog closes after a successful save');
    check(useCtx.dnsState.enabled === true && useCtx.dnsState.final === 'fast_cloudflare' && useCtx.dnsState.serve_clients === true,
      'the Use dialog configures dnsState.enabled, final, and serve_clients');
    const srv = (useCtx.dnsState.servers || [])[0];
    check(srv && srv.tag === 'fast_cloudflare' && srv.type === 'tls' && srv.server === '1.1.1.1' && srv.sni === 'one.one.one.one',
      'the Use dialog sets the fast_ server with TLS transport');

    // Reopened for the resolver in use it offers that one's own way out, not the way it was measured.
    const known = { id: 'cloudflare', name: 'Cloudflare', ip: '1.1.1.1', host: 'one.one.one.one' }, ok = { best: 'dot', transports: [{ proto: 'dot', status: 'ok' }] };
    useCtx.dnsFastUse({ via: 'measured' }, known, ok);
    check(outAsked === 'direct', 'the Use dialog keeps the way out of the resolver in use', outAsked);
    useCtx.dnsFastUse({ via: 'measured' }, { ...known, id: 'other' }, ok);
    check(outAsked === 'measured', 'a new one is offered the way it was measured through', outAsked);
    check(dns.includes('if (editing && cur.sni && o.server === cur.server && ty !== "udp" && ty !== "tcp") o.sni = cur.sni;')
      && dns.indexOf('o.sni = cur.sni;') < dns.indexOf('api.post("/api/dns/server/test", o)'), 'the resolver editor keeps the name of the certificate, in the test and in the save');

    // On failed save: dnsState is reverted and dialog stays open
    saveSucceeds = false;
    fakeModal.closed = false;
    const priorState = useCtx.dnsState;
    saveBtn.disabled = false;
    useCtx.dnsFastUse(
      { via: 'direct' },
      { id: 'quad9', name: 'Quad9', ip: '9.9.9.9', host: 'dns.quad9.net' },
      { best: 'dot', ms: 62, transports: [{ proto: 'dot', status: 'ok', ms: 62 }] }
    );
    const saveBtn2 = modalOpts.footer[1];
    await saveBtn2.onclick();
    check(fakeModal.closed === false, 'the Use dialog stays open when saveDNS fails');
    check(useCtx.dnsState === priorState, 'the Use dialog restores prior dnsState when saveDNS fails');
  })().catch(e => check(false, 'the Use dialog save flow could not be exercised', e.message));
}

// Kimi review 18.11, stage 0: panel input that was lost or misreported.
{
  const guard = functionSource(app, 'onHashChange');
  check(/history\.replaceState\(null, "", _navGuardHash\)/.test(guard) && !/location\.hash = _navGuardHash/.test(guard),
    'BW-02: cancelling "leave without saving" restores the address without a hashchange that rebuilds the page');
  check(/baseline = JSON\.stringify\(\{ \.\.\.next, rev: r\.rev \}\); markDirty\(\);/.test(app),
    'BW-01: after a save the baseline is what was sent (with the revision the save advanced), so an edit made during the request stays dirty and a clean save leaves the page clean');
  check(/function saveDNSAfter\(mutate, msg, rerender\)/.test(dns) &&
    (dns.match(/saveDNSAfter\(\(\) => \{/g) || []).length >= 2 && !/dnsState\.rules\.splice\(idx, 1\);\s*saveDNS\(/.test(dns),
    'BW-03: a DNS rule or resolver delete mutates dnsState only after earlier saves land');
  check(/const carry = \[[^\]]*"cipher_suites"/.test(connections),
    'BW-04: saving an imported connection keeps its TLS cipher_suites');
  check(/if \(!panels\[key\]\) panels\[key\] = /.test(connections) && /content\.replaceChildren\(panels\[key\]\)/.test(connections),
    'BW-11: Add connection builds each tab once, so switching tabs keeps what was typed');
  const css = fs.readFileSync('web/dist/styles.css', 'utf8');
  check(/\.sidebar \{[^}]*visibility:hidden;/.test(css) && /body:has\(\.nav-toggle:checked\) \.sidebar \{[^}]*visibility:visible/.test(css),
    'DS-003: the closed mobile drawer is hidden, so its items leave the Tab order');
  check(/\.check\.member-row > \.member-n \{ grid-column:3 \/ 5;/.test(css),
    'DS-002: on a phone a failover member row gives the name its own line');
}

// Tunnel throughput, review TP-1/3/7/8/9: what the shared helpers say, run as shipped.
{
  try {
    const sent = [];
    const state = { throughput: null, tpAt: 0, tpMine: '' };
    const context = vm.createContext({
      state, Date, Math, String,
      t: (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]),
      fmtClock: (ms) => 'clock' + ms,
      fmtBytes: (n) => n + 'B',
      el: (tag, attrs = {}, ...children) => ({ tag, ...attrs, textContent: children.join('') }),
      toast: () => {},
      api: { post: async (url, body, h, m) => { sent.push({ url, body, m: m || 'POST' }); return {}; } },
      loadThroughput: async () => state.throughput,
      tpRepaint: () => {},
    });
    // tpVerdict: the run started by a press says how it ended (wave 4); a short deadline here.
    vm.runInContext('const TP_VERDICT_MS = 2000; let tpWatching = true; const nameOf = (x) => x;\n' + ['tpReasonWord', 'tpMbps', 'tpNow', 'tpWhen', 'tpNote', 'tpBlocked', 'tpMine', 'tpButton', 'tpVerdict', 'tpMediaList', 'tpPlanText']
      .map((n) => functionSource(app, n)).join('\n') + '\nglobalThis.tp = { tpReasonWord, tpWhen, tpNote, tpButton, tpMediaList, tpPlanText };', context);
    const tp = context.tp;
    const hour = 3600000;
    const now = new Date(2026, 10, 21, 10, 0, 0).getTime();
    const set = (d) => { state.throughput = { now, fresh_hours: 24, tunnels: {}, measurable: ['a'], usage: { remaining_bytes: 1 }, ...d }; state.tpAt = Date.now(); };

    check(/429\/403/.test(tp.tpReasonWord('rate_limited')), 'TP-8: a refusal is worded for 403 as well as 429', tp.tpReasonWord('rate_limited'));
    check(/does not carry the test servers/.test(tp.tpReasonWord('restricted')) && /too short/.test(tp.tpReasonWord('too_short')),
      'TP-3/TP-6: restricted and too-short have their own words');

    set({});
    check(tp.tpWhen(now - 2 * hour) === 'clock' + (now - 2 * hour), 'TP-8: a measurement of today shows its clock time');
    check(tp.tpWhen(now - 23 * hour) === 'yesterday clock' + (now - 23 * hour), 'TP-8: a measurement from 23 hours ago is marked as yesterday\'s', tp.tpWhen(now - 23 * hour));
    check(tp.tpWhen(now - 30 * hour) === '30 h ago', 'TP-8: past a day a measurement shows its age');

    // The browser clock is a day ahead of the router's: the figure is fresh by the router's clock.
    set({ tunnels: { a: { success_at: now - hour, success: { steady_mbps: 50, source: 'cloudflare' } } } });
    state.tpAt = Date.now();
    const realNow = Date.now;
    let note = tp.tpNote('a');
    check(note && !note.stale && /50\.0 Mbit\/s/.test(note.text), 'TP-8: staleness is counted against the router\'s clock', JSON.stringify(note));

    set({ tunnels: { a: { reason: 'restricted', restricted: true } } });
    note = tp.tpNote('a');
    check(note && note.text === '↓ ?' && !note.failed, 'TP-3: a restricted exit without a figure is not marked as a failed tunnel', JSON.stringify(note));
    set({ tunnels: { a: { reason: 'unreachable' } } });
    note = tp.tpNote('a');
    check(note && note.text === '↓ —' && note.failed, 'a tunnel no test server answered through keeps its failure mark');
    set({ tunnels: { a: { restricted: true, success_at: now - hour, success: { steady_mbps: 70, source: 'google' } } } });
    note = tp.tpNote('a');
    check(note && !note.failed && /measured through google/.test(note.title), 'TP-3: a restricted exit\'s figure names the source it came from', note && note.title);
    set({ tunnels: { a: { media_at: now - hour, media: { steady_mbps: 30, source: 'telegram' } } } });
    note = tp.tpNote('a');
    check(note && /30\.0 Mbit\/s \(Telegram\)/.test(note.text), 'TP-1: a media-only figure is labelled as Telegram\'s', note && note.text);
    // Hunt H1-3: a list elected by the media samples shows those, not the test servers' figure beside them.
    set({ tunnels: { a: { success_at: now - hour, success: { steady_mbps: 100, source: 'cloudflare' }, media_at: now - 2 * hour, media: { steady_mbps: 20, source: 'telegram' } },
      b: { success_at: now - hour, success: { steady_mbps: 50, source: 'cloudflare' } } } });
    note = tp.tpNote('a');
    check(note && /^↓ 100 Mbit\/s · /.test(note.text), 'everywhere else a tunnel with both samples shows the test servers\' figure', note && note.text);
    note = tp.tpNote('a', 'media');
    check(note && /^↓ 20\.0 Mbit\/s \(Telegram\) · clock/.test(note.text) && note.text.endsWith(String(now - 2 * hour)),
      'H1-3: asked for the media class, a tunnel with both samples shows the Telegram figure and its own time', note && note.text);
    note = tp.tpNote('b', 'media');
    check(note && /^↓ 50\.0 Mbit\/s · /.test(note.text), 'H1-3: a tunnel without a media sample keeps its test-server figure, not labelled as Telegram\'s', note && note.text);

    set({ max_bytes: 25000000 });
    let btn = tp.tpButton('tunnel', 'a', 'btn', 'A');
    check(/up to 25 MB/.test(btn.title), 'TP-8: the button names the configured volume', btn.title);

    // TP-7: the router's own account of what runs decides the button, in any tab; a press stops it.
    set({ busy: true, active: { scope: 'group', id: 'g' }, running: 'a', tunnels: { a: { running: true, live_mbps: 12 } } });
    btn = tp.tpButton('group', 'g', 'btn', 'G');
    const other = tp.tpButton('tunnel', 'a', 'btn', 'A');
    check(!btn.disabled && btn.title === 'Stop the measurement' && /12\.0 Mbit\/s/.test(btn.textContent), 'TP-7: the running request\'s button is the Stop control', JSON.stringify(btn));
    check(other.disabled, 'TP-7: another button stays disabled while a measurement runs');
    await btn.onclick();
    check(sent.length === 1 && sent[0].m === 'DELETE' && sent[0].url === '/api/throughput/measure', 'TP-7: Stop sends DELETE /api/throughput/measure', JSON.stringify(sent));
    set({});
    btn = tp.tpButton('tunnel', 'a', 'btn', 'A');
    await btn.onclick();
    check(sent.length === 2 && sent[1].m === 'POST' && sent[1].body.scope === 'tunnel', 'an idle button still starts a measurement');
    void realNow;

    check(tp.tpMediaList('cidr-meta', 'Meta') && tp.tpMediaList('x', 'Telegram calls') && !tp.tpMediaList('metamask', 'MetaMask') && !tp.tpMediaList('x', 'Metal'),
      'TP-10: the list editor recognises a media list by whole words, as the daemon does');
    check(/Nothing chooses/.test(tp.tpPlanText({ plan: { tunnels: 0 } })) &&
      /25000000B per tunnel every 36 h for 4 tunnels/.test(tp.tpPlanText({ plan: { tunnels: 4, run_bytes: 25000000, interval_hours: 36, monthly_bytes: 1, reserve_bytes: 2 } })),
      'TP-4: Settings says what the schedule will spend');
  } catch (e) { check(false, 'the throughput helpers could not be run', e.message); }

  const routing = fs.readFileSync('web/dist/page-routing.js', 'utf8');
  check(/t\("Automatic \(both\)"\) : t\("Automatic \(delay\)"\)/.test(routing), 'TP-10: the list editor shows what Automatic resolves to');
  check(/d\.election_now === "delay"/.test(routing), 'TP-2: the fastest panel says which rule is in force');
  check(/const tpClass = d\.election_now === "throughput" && d\.sample_class === "media" \? "media" : "";/.test(routing) && /tpSpan\(c\.id, tpClass\)/.test(routing),
    'H1-3: the fastest panel\'s Speed column shows the sample class the list is elected by');
  check(/probeBtn\.disabled = !d\.applied;/.test(routing), 'H1-7: Probe now is off for a list the router does not run');
  check(/c\.no_link \? null : pinSel/.test(routing), 'H1-9: a tunnel without an interface of its own gets no pin control');
  // Hunt H2-7: a DNS rule whose routing lists are all switched off is left out by Apply; the panel
  // showed it as blocking or resolving, and offered a switched-off list with no mark.
  try {
    const src = dns.slice(dns.indexOf('function dnsRuleListsOff('), dns.indexOf('function openDNSRule('));
    const listsOff = new Function('state', 'asList', src + '; return dnsRuleListsOff;');
    const run = (lists, rule) => listsOff({ profile: { routing_lists: lists } }, v => Array.isArray(v) ? v : (v == null ? [] : [v]))(rule);
    const on = { id: 'a', enabled: true }, off = { id: 'b', enabled: false };
    check(run([on, off], { rule_sets: ['b'] }) === true, 'H2-7: a rule whose only list is switched off is marked');
    check(run([on, off], { rule_sets: ['a', 'b'] }) === false, 'H2-7: a rule with one list still on is not marked');
    check(run([on, off], { domain_suffix: ['example.com'] }) === false, 'H2-7: a rule that names no list is not marked');
  } catch (e) { check(false, 'H2-7: dnsRuleListsOff could not be run', e.message); }
  check(/if \(dnsRuleListsOff\(r\)\) \{\s*row\.classList\.add\("off"\);/.test(dns), 'H2-7: the rule row reads as off when its lists are');
  check(/rl\.enabled === false \? el\("span", \{ class: "pill muted" \}, t\("off"\)\) : null\)\);/.test(dns), 'H2-7: the rule editor marks a switched-off list');
  check(/c\.status === 200 \? t\("no usable sample"\) : t\("no answer"\)/.test(diag), 'TP-8: a 200 that gave no sample is not shown as "no answer"');
  // TP-9: no dictionary leaves these in English (French "Tunnel" is the same word).
  for (const lang of ['be', 'de', 'es', 'fa', 'fr', 'pt', 'ru', 'tr', 'uk', 'zh-CN']) {
    const dict = JSON.parse(fs.readFileSync(`web/i18n/${lang}.json`, 'utf8'));
    for (const key of ['Not measured yet.', 'no answer']) {
      check(dict[key] && dict[key] !== key, `TP-9: "${key}" is translated in ${lang}`);
    }
    if (!['de', 'fr'].includes(lang)) check(dict.Tunnel !== 'Tunnel', `TP-9: "Tunnel" is translated in ${lang}`);
  }
}

// Wave 8A, chip count: the chips under the Connections search add up to All. Live KeeneticOS showed
// "All 8" over chips adding to 6: two router tunnels WayHop had not adopted fell through a chip map
// with no key for them. A discover answer with one adopted=false tunnel must count it under "Not an
// exit yet", every chip must start at 0, and a state with no chip must be reported, not dropped.
{
  try {
    const statesSrc = conns.slice(conns.indexOf('const CONN_STATES = ['), conns.indexOf('const CONN_STATES_OPTIONAL'));
    const errors = [];
    const ctx = vm.createContext({
      L: (s) => s, console: { error: (...a) => errors.push(a.join(' ')) },
      nativeGone: {}, discoveredVpns: null, discoverFailed: '', toast: () => {}, t: (s) => s,
      exitState: (id) => ({ a: { kind: 'ok' }, b: { kind: 'down' }, c: { kind: 'off' }, d: { kind: 'checking' } }[id]),
      api: { get: async () => ({ vpns: [{ iface: 'nwg0', name: 'Home', adopted: false }, { iface: 'nwg1', name: 'B', adopted: true }] }) },
    });
    vm.runInContext(`${statesSrc}; ${functionSource(conns, 'connChipCounts')}; ${functionSource(conns, 'connStateOf')}; ${functionSource(conns, 'discoverTunnels')};
      globalThis.CS = CONN_STATES; globalThis.count = connChipCounts; globalThis.stateOf = connStateOf; globalThis.discover = discoverTunnels;`, ctx);
    const found = await ctx.discover();
    // The rows exactly as renderConnections builds them (pinned below).
    const items = [...['a', 'b', 'c', 'd'].map(id => ({ kind: 'exit', id, ep: { id } })),
      ...found.tunnels.map(tn => ({ kind: 'native', id: 'native:' + tn.iface, tn }))];
    const c = ctx.count(items, ctx.stateOf);
    const parts = ctx.CS.map(([k]) => k).filter(k => k !== 'all');
    check(ctx.CS.every(([k]) => typeof c[k] === 'number'), 'chips: every chip starts from a number (0), none is missing');
    // "Check again" said "is running again" when the router had not answered at all.
    ctx.nativeGone = { gone: { deleted: true } };
    const get = ctx.api.get, look = async (f) => { ctx.api.get = f; await ctx.discover(); return Object.keys(ctx.nativeGone).join() + '/' + ctx.discoverFailed; };
    const looks = [await look(async () => { throw new Error('down'); }), await look(async () => ({ missing: [{ endpoint_id: 'gone' }], discover_error: 'half' })), await look(get)].join(' ');
    check(looks === 'gone/down gone/half /' && /if \(discoverFailed\) toast\(/.test(functionSource(conns, 'exitPanelFor')), 'connections: a look that failed does not bring a missing tunnel back', looks);
    check(c.native === 1, 'chips: an unadopted router tunnel is counted under "Not an exit yet"', JSON.stringify(c));
    check(c.all === 5 && parts.reduce((n, k) => n + c[k], 0) === c.all, 'chips: the chips add up to All', JSON.stringify(c));
    check(errors.length === 0, 'chips: no row is without a chip', errors.join('; '));
    ctx.exitState = () => ({ kind: 'silent' });
    check(ctx.stateOf(items[0]) === 'down', 'chips: when no connection answers they are not working, not "not checked yet"');
    ctx.count([{ kind: 'exit', id: 'x' }], () => 'mystery');
    check(errors.length === 1 && /no chip/.test(errors[0]), 'chips: a row whose state has no chip is reported on the console');
  } catch (e) { check(false, 'chips: connChipCounts could not be run', e.message); }
  check(/\.\.\.tunnels\s*\.map\(tn => \(\{ kind: "native"/.test(app), 'chips: unadopted tunnels become "native" rows in renderConnections');
  check(/const c = connChipCounts\(items, connStateOf\);/.test(conns), 'chips: the live chips count with connChipCounts');
  // Cache-busting: a chunk and its stylesheet are requested with the build in the URL.
  check(/s\.src = chunkURL\(name \+ "\.js"\);/.test(app) && /uiBuild\(\)\.then\(/.test(app), 'chunks: loadChunk asks for the build and puts it in the chunk URL');
  // A page left open over an update must not run the new build's chunks with its old app.js.
  {
    const run = (opts) => {
      const ctx = { applyInFlight: false, reloads: 0, ...opts };
      ctx.location = { hash: '#dns', reload: () => ctx.reloads++ };
      ctx.document = { querySelector: () => ctx.dialog || null };
      ctx.hasUnsavedPageEdits = () => !!ctx.edits;
      vm.createContext(ctx);
      vm.runInContext('let uiBuildId = "", uiStale = false;' + functionSource(app, 'openEdits') + functionSource(app, 'uiBuildSeen') + ';globalThis.see = uiBuildSeen; globalThis.now = () => [uiBuildId, uiStale];', ctx);
      ['wr-a', 'wr-a', '', 'wr-b'].forEach(ui => ctx.see({ ui }));
      return ctx.now().join() + ' ' + ctx.reloads;
    };
    const got = [run({}), run({ dialog: {} }), run({ edits: true }), run({ applyInFlight: true })].join('; ');
    check(got === 'wr-a,true 1; wr-a,true 0; wr-a,true 0; wr-a,true 0', 'chunks: a page of an earlier build loads itself again, unless something on it would be lost', got);
    check(/if \(uiStale\) \{ location\.reload\(\); return; \}\s*route\(\);/.test(functionSource(app, 'onHashChange')), 'chunks: it does so at the next navigation then');
  }
  // The panel came back after a break (Wi-Fi, a restart, an update): what is typed stays.
  {
    const run = async (opts) => {
      const ctx = { applyInFlight: false, reloads: 0, shown: 0, polls: [], ...opts };
      ctx.location = { hash: '#settings', reload: () => ctx.reloads++ };
      ctx.document = { querySelector: () => ctx.dialog || null, body: { appendChild: () => ctx.shown++ } };
      ctx.hasUnsavedPageEdits = () => !!ctx.edits;
      ctx.t = s => s;
      ctx.el = () => ({ remove: () => ctx.shown-- });
      ctx.setInterval = f => ctx.polls.push(f);
      ctx.clearInterval = () => {};
      ctx.setTimeout = f => f();
      ctx.fetch = async () => ({ ok: true, json: async () => ({ ui: ctx.ui || 'wr-a' }) });
      vm.createContext(ctx);
      vm.runInContext('let uiBuildId = "wr-a", uiStale = false, wrReconnecting = false;' + ['openEdits', 'uiBuildSeen', 'showReconnect'].map(f => functionSource(app, f)).join('') + ';globalThis.go = showReconnect; globalThis.now = () => [uiStale, wrReconnecting];', ctx);
      ctx.go();
      await ctx.polls[0](); await ctx.polls[0]();
      return ctx.now().join() + ' ' + ctx.shown + ' ' + ctx.reloads;
    };
    // A build that does not start is judged for two minutes, and "reload the page" was all the wait said.
    {
      const said = async (late, n) => {
        const subs = [], c = { polls: [], document: { body: { appendChild() {} } }, t: s => s, el: (_, a, s) => { const e = { textContent: s }; if (a.style === 'margin-top:4px') subs.push(e); return e; },
          setInterval: f => c.polls.push(f), clearInterval() {}, fetch: async () => { throw new TypeError('down'); } };
        vm.createContext(c); vm.runInContext('let wrReconnecting = false;' + functionSource(app, 'showReconnect') + ';globalThis.go = showReconnect;', c);
        c.go(late); for (let i = 0; i < n; i++) await c.polls[0]();
        return subs[0].textContent.slice(0, 12);
      };
      const got = [await said('late', 19), await said('late', 20), await said('late', 60), await said(undefined, 59), await said(undefined, 60)].join('; ');
      check(got === 'The panel wi; late; late; The panel wi; Still unreac', 'reconnect: an update that takes long says what the router does about it', got);
    }
    const got = [await run({}), await run({ edits: true }), await run({ dialog: {}, ui: 'wr-b' }), await run({ dialog: {}, applyInFlight: true })].join('; ');
    check(got === 'false,true 1 1; false,false 0 0; true,false 0 0; false,true 1 1', 'reconnect: a page with unsaved edits or an open dialog is not loaded again', got);
    // The page came, the daemon went: init ended on the first request and the page stayed empty.
    {
      const start = async (e) => {
        const log = [], c = { fail() {}, window: { addEventListener: (k, f) => { if (k === 'unhandledrejection') c.fail = f; } }, $$: () => [], $: () => ({ addEventListener() {}, appendChild: (n) => log.push('says ' + n) }), location: { hash: '', reload: () => log.push('reload') }, PAGES: { dashboard: { title: 'D' } }, t: (s) => s,
          warnBlock: (text, a) => { a.onclick(); return text + ' ' + a.label; }, errNode: (s) => s, toast: (m, k) => log.push(k + ' ' + m), showReconnect: () => log.push('reconnect'), translateChrome() {}, wireNavItem() {}, onHashChange() {}, moveToHTTPS: async () => false,
          ensureAuthenticated: async () => { throw e; }, i18nObserve: () => log.push('went on'), route() {}, TypeError };
        vm.createContext(c); vm.runInContext(functionSource(app, 'isNetworkError') + functionSource(app, 'requestFailed') + functionSource(app, 'init') + ';globalThis.go = init;', c);
        await c.go(); log.push('|'); c.fail({ reason: e }); c.fail({ reason: new RangeError('a bug') }); return log.join(',');
      };
      const got = await start(new TypeError('Failed to fetch')) + ' ' + await start(Object.assign(new Error('full'), { status: 503 }));
      check(got === 'reconnect,|,reconnect reload,says full Retry,|,err full', 'start: a router that stops answering is waited for, and a refusal is shown', got);
      const again = new Function('document', 'connectionsBody', functionSource(app, 'refreshConnectionsInPlace') + ';return refreshConnectionsInPlace();');
      check(await again({ querySelector: () => ({}) }, async () => { throw new Error('down'); }).catch(() => 'threw') === false, 'connections: a button that rebuilds the list does not hang when that fails');
    }
    check(/translateChrome\(\);[\s\S]*await ensureAuthenticated\(\)/.test(functionSource(app, 'init')), 'sign-in: the menu behind the form is translated first');
    check(/if \(state\.health\) updateStatusPill\(\)/.test(functionSource(app, 'translateChrome')) && /loadHealth\(\)\.catch\(updateStatusPill\)/.test(functionSource(app, 'init')), 'sign-in: the panel does not say "offline" before the router was asked');
  }
  check(/href: chunkURL\("page-telegram\.css"\)/.test(fs.readFileSync('web/dist/page-telegram.js', 'utf8')), 'chunks: the Telegram chunk stylesheet carries the build');
}

// A fastest group of a 54-node subscription (7 working, 42 failed, 5 switched off) listed the current
// member and then the rest in SAVED order, so the eight rows in view were mostly failed members and
// the working ones sat inside "Show all 54"; the Dashboard drew all 54 exit tiles above the graph.
// Both lists now share healthOrder: current, working, not yet checked, failed, switched off; saved order
// within each, never by delay (rows jumped on every tick when they were).
{
  const ctx = vm.createContext({});
  vm.runInContext(`${functionSource(app, 'healthRank')}\n${functionSource(app, 'healthOrder')}\n${functionSource(app, 'healthyHead')}\n`
    + `${functionSource(app, 'foOrderedMembers')}\nglobalThis.order = healthOrder; globalThis.head = healthyHead; globalThis.fom = foOrderedMembers;`, ctx);
  const kinds = { d1: 'down', a300: 'ok', off1: 'off', d2: 'down', c1: 'checking', a40: 'ok', cur: 'ok', a0: 'ok', a40b: 'ok', d3: 'down' };
  const lat = { a300: 300, a40: 40, a40b: 40, cur: 900, d1: 20 };
  const ids = Object.keys(kinds);
  const kindOf = id => kinds[id], latOf = id => lat[id];
  const got = [...ctx.order(ids, ['cur'], kindOf, latOf)];
  const want = ['cur', 'a300', 'a40', 'a0', 'a40b', 'c1', 'd1', 'd2', 'd3', 'off1'];
  check(JSON.stringify(got) === JSON.stringify(want),
    'healthOrder: current, working in saved order (not by delay), not checked, failed, off', JSON.stringify(got));
  check(JSON.stringify(ids) === JSON.stringify(Object.keys(kinds)), 'healthOrder does not sort the caller\'s array in place');
  check(ctx.head(got, ['cur'], kindOf) === 5, 'healthyHead counts the current and working members only', String(ctx.head(got, ['cur'], kindOf)));
  const deadCur = [...ctx.order(['x', 'cur'], ['cur'], id => (id === 'cur' ? 'down' : 'ok'), () => 50)];
  check(deadCur[0] === 'x', 'a failed elected member is not put above a working one', JSON.stringify(deadCur));
  // foOrderedMembers: a fastest group follows healthOrder; in order and manual keep the saved list.
  ctx.healthMap = { a40: { latency_ms: 40 }, a300: { latency_ms: 300 } };
  ctx.exitState = id => ({ kind: kinds[id] || 'checking' });
  ctx.foElected = () => 'cur';
  const fast = [...ctx.fom({ type: 'urltest', members: ['d1', 'a300', 'cur', 'off1', 'a40'] })];
  check(JSON.stringify(fast) === JSON.stringify(['cur', 'a300', 'a40', 'd1', 'off1']),
    'a fastest group lists current, then working in saved order, then failed and switched off', JSON.stringify(fast));
  for (const type of ['fallback', 'selector']) {
    const kept = [...ctx.fom({ type, members: ['d1', 'a300', 'cur'] }, 'cur')];
    check(JSON.stringify(kept) === JSON.stringify(['d1', 'a300', 'cur']), `a ${type} group keeps the saved order`, JSON.stringify(kept));
  }
  const card = functionSource(app, 'foChainCard');
  check(/healthyHead\(members,/.test(card) && /mi >= shown/.test(card),
    'the chain fold keeps the current and working members in view and folds the rest');
  check(/now\.open = was\.open/.test(functionSource(app, 'renderFailover')),
    'a card rebuilt by a reorder keeps its open "Show all" open');
  const grid = functionSource(dashboard, 'paintExitGrid');
  check(/exits\.length > EXITS_VISIBLE/.test(grid) && /healthOrder\(/.test(grid) && /healthyHead\(/.test(grid),
    'the Dashboard exit grid orders a long list by health and folds past what works');
  check(/n\.hidden = !exitGridAll/.test(grid) && /aria-expanded/.test(grid),
    'and one button shows the folded tiles in the same grid');
  // On a Dashboard left open the tiles follow each connection's health.
  let paints = 0, on = {}, time = 1000;
  const tiles = vm.createContext({ document: { getElementById: () => on }, Date: { now: () => time }, paintExitGrid: () => { paints++; },
    findEndpoint: id => id !== 'own', exitState: id => tiles.states[id], healthMap: { own: { state: 'alive' } }, states: { a: { kind: 'ok', ms: 40 }, b: { kind: 'down', reason: 'no response' } } });
  vm.runInContext(dashboard.slice(dashboard.indexOf('let exitGridNow ='), dashboard.indexOf('// routerTile:')) + '; globalThis.set = v => { exitGridNow = Object.assign({ said: exitGridSaid(v.ids) }, v); };', tiles);
  const tick = () => { const was = paints; vm.runInContext('exitGridTick()', tiles); return paints - was; };
  check(tick() === 0, 'nothing is painted before the first painting asked for the exits');
  tiles.set({ ids: ['a', 'b', 'own'], more: false, at: 1000 });
  tiles.states.a = { kind: 'ok', ms: 55 };
  time = 1e6;
  check(tick() === 0, 'another delay alone does not rebuild the tiles');
  tiles.states.a = { kind: 'down', reason: 'no response' };
  check(tick() === 1, 'a connection that stopped does');
  tiles.set({ ids: ['a', 'b', 'own'], more: false, at: 1000 });
  tiles.states.b = { kind: 'down', reason: 'the router cannot run WireGuard now' };
  check(tick() === 1, 'so does another reason');
  tiles.set({ ids: ['a', 'b', 'own'], more: false, at: 1000 });
  tiles.healthMap.own.state = 'down';
  check(tick() === 1, 'and an exit that is not a connection here');
  tiles.set({ ids: ['a'], more: true, at: time - 29000 });
  const early = tick();
  time += 2000;
  check(early === 0 && tick() === 1, 'an address still missing is asked for again, not on every tick');
  on = null;
  check(tick() === 0, 'and nothing off the Dashboard');
}

// What a group does when its members are down. The card said both "the traffic goes through the
// provider" and "traffic through this group stops", and warned about a missing backup on a group nothing
// uses. The elector leaves the table on the last tunnel, so without a kill switch the traffic stops.
{
  const flat = (n) => (n && n.kids ? n.kids.map(flat).join(' ') : n == null ? '' : String(n));
  const el = (tag, attrs, ...kids) => ({ tag, attrs, kids: kids.flat(), appendChild(k) { this.kids.push(k); return k; }, set innerHTML(v) { this.kids = []; } });
  const t = (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]);
  let deps = [], kinds = {};
  const ctx = vm.createContext({ el, t, tn: (s, n) => s.split('|')[n === 1 ? 0 : 1].replace('{0}', n), ufShort: (s) => s, nameOf: (s) => s,
    dependentsOf: () => deps, warnBlock: (text) => el('div', {}, text), openEditGroup: () => {}, failoverState: {}, exitState: (id) => ({ kind: kinds[id] || 'ok' }),
    fmtBytes: (n) => n + ' B', foldList: (list, rows) => rows.forEach((r) => list.appendChild(r)) });
  vm.runInContext(`${oneLine(app, 'foUsed')}\n${functionSource(app, 'foNowLine')}\n${functionSource(app, 'foAllDownWord')}
${functionSource(dashboard, 'paintTopTalkers')}
globalThis.now = foNowLine; globalThis.word = foAllDownWord; globalThis.talk = paintTopTalkers;`, ctx);
  const one = { id: 'g', type: 'fallback', members: ['a'] };
  check(!/No backup/.test(flat(ctx.now(one, 'a', ['a']))), 'a group nothing uses gets no warning about a missing backup', flat(ctx.now(one, 'a', ['a'])));
  deps = [{ list: 'l' }];
  const said = flat(ctx.now(one, 'a', ['a']));
  check(/No backup: if a goes down/.test(said) && !/provider/.test(said), 'a used group of one says its sites stop, not that they go to the provider', said);
  {
    const two = { id: 'g', type: 'urltest', members: ['a', 'b'] }, line = (g, id) => flat(ctx.now(g, id, g.members));
    kinds = { a: 'down' };
    check(line(two, 'b') === 'Now: b, the fastest of the working ones.' && line(two, 'a') === '', 'a member that died is not called the fastest of the working ones', line(two, 'a'));
    check(line({ ...two, type: 'selector' }, 'a') === 'Now: a, chosen by you.', 'the one you chose is named whatever its state');
    kinds = { a: 'down', b: 'off' };
    check(/^None of these works now: .* stops until one is back\.$/.test(line(two, 'a')) && line(two, '') === line(two, 'a'), 'none of them works: said, with what happens to the traffic', line(two, 'a'));
    check(/is blocked \(kill switch\)/.test(line({ ...two, kill_switch: true }, 'a')), 'and that a kill switch blocks it', line({ ...two, kill_switch: true }, 'a'));
    ctx.failoverState.past = { g: true };
    check(/goes through your provider\.$/.test(line(two, 'a')) && /is blocked/.test(line({ ...two, kill_switch: true }, 'a')), 'a group whose tunnels are gone from the router leaves its traffic to the provider, and says so', line(two, 'a'));
    check(/provider now/.test(ctx.word(two)) && /kill switch/.test(ctx.word({ ...two, kill_switch: true })), 'so does the end of its chain', ctx.word(two));
    ctx.failoverState.past = { g: false };
    check(/stops until one is back/.test(line(two, 'a')) && /stops until/.test(ctx.word(two)), 'one whose servers are silent stops it');
    delete ctx.failoverState.past;
    kinds = { a: 'off', b: 'off' };
    check(!/None of these/.test(line(two, 'a')), 'members that are switched off are no failure');
    kinds = {};
  }
  check(!/provider/.test(ctx.word(one)) && /kill switch/.test(ctx.word({ ...one, kill_switch: true })), 'and so does the end of its chain', ctx.word(one));

  // The router's own packets (its tunnels' envelopes) are not a device: they topped the list on a real router.
  const list = el('div', {});
  ctx.talk(list, { clients: [{ ip: '192.0.2.7', router: true, up_bytes: 900, down_bytes: 100 }, { ip: '192.168.77.20', name: 'laptop', up_bytes: 3, down_bytes: 4 }] });
  const shown = flat(list);
  check(/laptop/.test(shown) && !/192\.0\.2\.7/.test(shown) && /The router itself, with its VPN tunnels: 1000 B/.test(shown), 'Top talkers lists devices and totals the router on a line of its own', shown);
}

// Components: an install by itself is told only while it is what runs, and an engine nobody needs is not an error.
{
  const src = fs.readFileSync('web/dist/page-updater.js', 'utf8');
  const ctx = vm.createContext({ el: (g, a, ...k) => k.join(''), t: (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]), updWhen: () => 'then', hcText: (s) => s });
  vm.runInContext(`${functionSource(src, 'compAutoStatus')}\nglobalThis.run = compAutoStatus;`, ctx);
  const c = { id: 'wayhop', outcome: 'installed', outcome_version: 'v0.5.12', latest: 'v0.6.7' };
  const told = (current) => /by itself \(then\)/.test(String(ctx.run({ ...c, current }, {}, {}) || ''));
  check(!told('v0.6.7') && told('v0.5.12') && told('0.5.12-r1') && told(''), 'an old install by itself is not told beside a newer version');
  check(/"hint" \+ \(needed \? " upd-err" : ""\)/.test(functionSource(src, 'pmDelegation')) && /"install", !!rec\.neededBy\)/.test(src),
    'why an engine cannot be installed is red only where something needs it');
  check(/s\.no_usb \? t\("This router has no USB/.test(src), 'a router without USB is not told to attach a disk');
  check(/lone = small\.filter\(foUsed\)/.test(app), 'the Dashboard does not warn about a group nothing uses');
  {
    const lists = ['fine', 'kept', 'gone', 'off'].map(id => ({ id, name: id, enabled: id !== 'off' }));
    const ctx = vm.createContext({ state: { profile: { routing_lists: lists }, health: {} }, healthMap: {}, failoverState: {}, t: (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]), diagListSel: id => id,
      diagLive: { lists: [{ id: 'fine', ok: true }, { id: 'kept', ok: false, kept: true }, { id: 'gone', ok: false }, { id: 'off', ok: false }] }, isNativeOnly: () => true, diagGroupByCause: a => a });
    const said = vm.runInContext(functionSource(diag, 'diagProblems') + '\ndiagProblems().map(p => p.kind + ": " + p.text).join("|")', ctx);
    ctx.failoverState.local_fault = true;
    check(/^err: No connection answers\|/.test(vm.runInContext('diagProblems().map(p => p.kind + ": " + p.text).join("|")', ctx)), 'and says when no connection answers, though each still holds its last state');
    check(said === 'err: The source of list gone does not work', 'Diagnostics counts a list as a problem only when its source fails and no copy of it is held', said);
  }
  {
    const pick = functionSource(app, 'foChainCard').match(/cls = (election\.authoritative [^;]+);/);
    const run = pick && new Function('election', 'foUsed', 'g', 'mst', 'return ' + pick[1]), cls = run && ((e, u) => run(e, u, 0, { kind: 'ok' }));
    check(run && run({ authoritative: true }, () => true, 0, { kind: 'silent' }) === 'now guess' && /current \? \(cls === "now" \? "ok"/.test(functionSource(app, 'foChainCard')),
      'a current member that does not answer is not green');
    check(cls && cls({ authoritative: true }, () => false) === 'now' && cls({ authoritative: false }, () => true) === 'now guess' && cls({ authoritative: false }, () => false) === 'spare',
      'nor does its card colour the current member as a warning', pick && pick[1]);
  }
}

// Diagnostics: a router without a core and without counters in its rules counted nothing, which is not "none yet".
{
  const src = fs.readFileSync('web/dist/page-diagnostics.js', 'utf8');
  check(/const uncounted = sb\.running === false && !Object\.values\(lists\)\.some\(s => s\.kernel\)/.test(src)
    && /uncounted \? t\("not counted: the router carries them itself"\) : t\("none yet"\)/.test(src),
    'Diagnostics says the lists are not counted where nothing counts them');
}

// The router's own line on the Dashboard: the uplink is the one the daemon names, never a tunnel (a
// Keenetic's busiest interface is often its nwg), it is graphed, and its colour is nobody else's.
{
  const ctx = vm.createContext({});
  vm.runInContext(`${app.match(/^const IFACE_COLORS = .*$/m)[0]}
${app.match(/^const isTunnelIface = .*$/m)[0]}
let graphWan = "", ifaceOrder = [];
${oneLine(app, 'WAN_COLOR')}
${functionSource(app, 'wanIface')}
${app.match(/^const graphIface = .*$/m)[0]}
${app.match(/^function ifaceColor.*$/m)[0]}
globalThis.pick = (l, told) => (wanIface(l.map(([name, n]) => ({ name, rx_bytes: n, tx_bytes: 0 })), told) || {}).name;
globalThis.colours = (wan, order) => { graphWan = wan; ifaceOrder = order; return order.map(ifaceColor).concat(ifaceColor("later"), graphIface(wan, new Set()), graphIface("br-lan", new Set())); };`, ctx);
  check(ctx.pick([['nwg1', 900], ['br0', 950], ['eth3', 500], ['ppp0', 40]], 'ppp0') === 'ppp0', 'the uplink is the interface the daemon names');
  check(ctx.pick([['nwg1', 900], ['br0', 950], ['eth3', 500]], 'nwg1') === 'eth3' && ctx.pick([['wan', 1], ['eth0', 9]], '') === 'wan' && ctx.pick([['lo', 5]], '') === undefined,
    'a tunnel, the LAN bridge and loopback are never taken for it');
  const [wan, a, b, , drawn, lan] = ctx.colours('eth3', ['eth3', 'awg1', 'awg2']);
  const without = ctx.colours('', ['awg1', 'awg2']);
  check(drawn && !lan && wan !== a && wan !== b && a === without[0] && b === without[1], 'its line has a colour of its own and moves nobody else\'s', JSON.stringify([wan, a, b]));
  check(/grid\.replaceChildren\(routerTile\(\)\);\n/.test(functionSource(dashboard, 'paintExitGrid')) && /!exits\.length\) \{ grid\.replaceChildren\(routerTile\(\)\)/.test(dashboard),
    'its tile stands beside the connections, and alone where there are none');
}

// The arrow keys walk a menu's items. A disabled <button role=menuitem> (the first list's "Move up")
// was one of them, focus could not land on it, and the keys stopped there: "Move down" and "Delete"
// were out of reach from the keyboard.
{
  const ctx = vm.createContext({});
  vm.runInContext(`${functionSource(app, 'menuItems')}\nglobalThis.mi = menuItems;`, ctx);
  const item = (name, disabled, aria) => ({ name, hidden: false, disabled, getAttribute: (a) => (a === 'aria-disabled' ? aria : null) });
  const list = { querySelectorAll: () => [item('edit', false, null), item('up', true, null), item('down', false, null), item('aria-off', false, 'true'), item('delete', false, null)] };
  const names = ctx.mi(list).map((n) => n.name).join(',');
  check(names === 'edit,down,delete', 'a menu\'s arrow keys skip its disabled items', names);
  // A same-page redraw (a delete from a row menu, an Undo) destroyed the focused control and left a
  // keyboard user on <body>; route() hands focus to the page title instead.
  const rt = functionSource(app, 'route');
  check(/routeKey === key/.test(rt) && /activeElement === document\.body/.test(rt) && /#pagetitle/.test(rt),
    'a same-page redraw that loses focus puts it on the page title');
  // Renaming a resolver left the default, the rules and other resolvers' bootstrap naming the old tag,
  // and the save was refused in the daemon's English; the dialog now carries them to the new tag and
  // puts them back if the save fails.
  check(/was !== o\.tag/.test(dns) && /dnsState\.final === was/.test(dns) && /r\.server === was/.test(dns)
    && /s\.domain_resolver === was/.test(dns) && /dnsState\.rules = prevRules; dnsState\.final = prevFinal/.test(dns),
    'a renamed resolver takes its references along');
  // The bootstrap list offered local, fakeip and disabled resolvers the daemon refuses, and deleting a
  // resolver others bootstrap through left them naming it: both ended in an English refusal.
  check(/dnsBootable\(x\) \|\| x\.tag === cur\.domain_resolver/.test(dns) && /x\.domain_resolver = bootTo/.test(dns)
    && /function dnsBootable\(x\) \{ return !!x && x\.enabled && DNS_NET_TYPES\.includes\(x\.type\); \}/.test(dns),
    'a bootstrap is only a resolver the daemon takes, and a deleted one is replaced');
  // Switching off the default resolver, or another's bootstrap, was refused in the daemon's English.
  check(/const off = editing && cur\.enabled !== false && !o\.enabled/.test(dns) && /dnsState\.final === cur\.tag \? t\(/.test(dns)
    && /\[enChk, offErr\]/.test(dns), 'switching off a resolver others need is refused at its switch');
  // The default-resolver list offered switched-off resolvers, which the daemon refuses as the default.
  check(/t\("\(first resolver\)"\)\), \.\.\.dnsState\.servers\.filter\(s => s\.enabled\)/.test(app),
    'the default-resolver list holds only switched-on resolvers');
  // The group dialog took any probe URL ("https://", one with a space) and intervals of 1 to 4 s that the
  // server refuses in English; "Pick at least one member" was never translated.
  {
    const fo = fs.readFileSync('web/dist/page-failover.js', 'utf8');
    check(/Number\.isInteger\(v\) && v >= 5/.test(fo) && /out\.push\(\[url, t\(/.test(fo)
      && /toast\(t\("Pick at least one member"\)/.test(fo) && /\[\/\^the probe URL \/, tuning\.url\]/.test(fo),
      'the group dialog checks its probe URL and interval as the server does');
  }
  // A bad CIDR source was a toast asking for an https address, though asn:N,N is valid there too.
  {
    const rt = fs.readFileSync('web/dist/page-routing.js', 'utf8');
    check(/if \(bad\[1\] === "CIDR "\) \{ fieldError\(cidrSrc, t\(/.test(rt), 'a bad CIDR source is said under its field with both forms');
    check(/if \(!Number\.isInteger\(dw\) \|\| dw < 0 \|\| dw > 86400\) return \[dwell, t\(/.test(rt)
      && /ms < 0 \|\| ms > 5000\) return \[dms,/.test(rt) && /pct < 0 \|\| pct > 500\) return \[dpct,/.test(rt),
      'the fastest-tunnel dwell and thresholds are checked before Save');
  }
  // Settings, panel access: "300.1.1.1" was offered as the address to move the panel to; a bad
  // allow-list entry and a bad panel address came back as English toasts.
  check(/lh\.split\("\."\)\.every\(o => \+o <= 255\)/.test(app) && /\[allowedHosts, hostErr\]/.test(app)
    && /\[\/\^allowed host \/, allowedHosts\], \[\/\^the panel address must be\/, listen\]/.test(app)
    && /\[\/\^allowed host \(".\*\?"\) is not a host name\//.test(app),
    'the panel address and allow-list are checked at their fields and the refusals are translated');
  // Path to server, "Through a chosen provider channel": the shared list said "Add at least one
  // connection" and "+ Add via connection" while it held provider channels.
  {
    const pc = fs.readFileSync('web/dist/page-connections.js', 'utf8');
    check(/addBtn\.textContent = rWan\.checked \? t\("\+ Add channel"\)/.test(pc) && /f\.wanMode\(\) \? t\("Add at least one provider channel, or choose Direct/.test(pc),
      'the provider-channel path names channels, not connections');
    check(/retryL\.textContent = rWan\.checked \? t\("Try the first channel again every \(s\)"\)/.test(pc) && /move the tunnel to the next channel\./.test(pc),
      'and so do its advanced settings');
    // "abc" as the probe and a 10 s retry were saved and refused only at Apply.
    check(/if \(f\.wantsVia\(\) && !checkFields\(f\.checks\(\)\)\) return;/.test(pc) && /\[\/carrier retry\/, f\.retry\]/.test(pc)
      && /\[\/carrier retry \\d\+ out of range\//.test(app),
      'the path probe and timers are checked at their fields before Save');
    check(/wanPath \? t\("Provider channel"\) : t\("Via connection"\)/.test(pc), 'the path line calls a provider channel a channel');
  }
  check(/nm !== \(rl\.name \|\| ""\)\.trim\(\)\.toLowerCase\(\) && \(state\.profile\.routing_lists \|\| \[\]\)\.find\(x => x\.id !== rl\.id && \(x\.name \|\| ""\)\.trim\(\)\.toLowerCase\(\) === nm\)/.test(fs.readFileSync('web/dist/page-routing.js', 'utf8'))
    && /const dup = \/\^A list named "\(\.\*\)" already exists\/\.exec\(e\.message\);/.test(fs.readFileSync('web/dist/page-routing.js', 'utf8'))
    && /twin \? t\("Another list is already named \{0\}\.", twin\.name\.trim\(\)\)/.test(fs.readFileSync('web/dist/page-routing.js', 'utf8')),
    'a routing list cannot take a name another list has');
  check(!/if \(jsonErr && !errs\.length\) errBox\.appendChild/.test(app) && /\[coreOverride, jsonErr\]/.test(app),
    'a bad core override is said once, at its field');
  // fSecretValidated (QA-256) is fInputValidated with the input masked: the check as typed stays.
  check(['f-pk", "Private key', 'f-ppk", "Peer public key', 'f-psk", "Pre-shared key (optional)'].every(s =>
    fs.readFileSync('web/dist/page-connections.js', 'utf8').includes(`fInputValidated("${s}"`) || fs.readFileSync('web/dist/page-connections.js', 'utf8').includes(`fSecretValidated("${s}"`))
    && fs.readFileSync('web/dist/page-connections.js', 'utf8').includes('const f = fInputValidated(id, label, value, ph, validate), input = f.querySelector("input");'),
    'the WireGuard keys are checked as typed in the manual form');
  check(/out\.push\(\[q\("f-mtu"\), num\("f-mtu", 576, 9200\)/.test(fs.readFileSync('web/dist/page-connections.js', 'utf8'))
    && /out\.push\(\[q\("f-keepalive"\), num\("f-keepalive", 0, 65535\)/.test(fs.readFileSync('web/dist/page-connections.js', 'utf8')),
    'a WireGuard MTU or keepalive out of range is said at its field');
  check(/if \(q\("f-pbk"\)\) out\.push\(\[q\("f-pbk"\), v\("f-sec"\) === "reality" && !v\("f-pbk"\) \? t\("Enter the Reality public key from your provider\."\) : ""\]\);/.test(fs.readFileSync('web/dist/page-connections.js', 'utf8')),
    'Reality without a public key is refused at its field (the generator would render plain TLS)');
  {
    const src = fs.readFileSync('web/dist/page-connections.js', 'utf8');
    check(/function awgFieldRefused\(msg, root\)/.test(src) && (src.match(/!awgFieldRefused\(err\.message, form\.el\)/g) || []).length === 2,
      'an AmneziaWG value the daemon refuses is said at its field, on add and on edit');
    check(/for \(let i = 2; taken\(name\); i\+\+\) name = s\.name\.trim\(\) \+ " " \+ i;/.test(fs.readFileSync('web/dist/page-routing.js', 'utf8')),
      'an imported list whose name is taken gets the first free number instead of a refusal');
    check(/\/\^to use a different Bot API server, enter the bot token again\/\.test\(m\)\) \{ tokenInput\.dataset\.replacing = "1"; renderToken\(\); fieldError\(tokenInput,/.test(fs.readFileSync('web/dist/page-telegram.js', 'utf8')),
      'a changed Bot API server without the token again is said at the token field');
    check(/for \(let i = 2; taken\(name\); i\+\+\) name = said \+ " " \+ i;\n  const body = \{ id: p\.id, name,/.test(fs.readFileSync('web/dist/page-routing.js', 'utf8')),
      'a preset whose name a list of the operator\'s own has gets the first free number');
  }
  {
    const src = fs.readFileSync('web/dist/page-connections.js', 'utf8');
    const body = src.slice(src.indexOf('const ipOk = ') + 'const ipOk = '.length, src.indexOf('const badAddr = '));
    const ipOk = eval(body.trim().replace(/;$/, ''));
    const verdicts = ['10.0.0.2/32', '10.0.0.2', 'fd00::2/128', '10.0.0.2/33', '300.0.0.1/32', 'abc', '10.0.0.2/32/1', 'fd00::2/129']
      .map(a => a + '=' + ipOk(a)).join(' ');
    check(verdicts === '10.0.0.2/32=true 10.0.0.2=true fd00::2/128=true 10.0.0.2/33=false 300.0.0.1/32=false abc=false 10.0.0.2/32/1=false fd00::2/129=false'
      && /out\.push\(\[q\("f-addr"\), badAddr \?/.test(src), 'a WireGuard local address that is not an IP or prefix is said at its field', verdicts);
  }
  {
    const m = app.match(/\[(\/\(\?:\^\|: \)enter a valid host[^\n]*?\/i),L\(/);
    const re = m && eval(m[1]);
    check(!!re && ['enter a valid host or IP address', 'enter a valid host, IP or http(s) URL', 'trace: enter a valid host or IP'].every(s => re.test(s)),
      'the daemon\'s "enter a valid host, IP or http(s) URL" (Ask the router, reachability) is translated');
    check(/if \(d\.kind === "error"\) \{ wrap\.appendChild\(el\("div", \{ class: "hint", style: "color:var\(--err\)" \}, errNode\(d\.message/.test(diagnostics),
      'a diagnostics tool refusal is drawn through errNode, so it is translated');
    const raw = ['web/dist/page-connections.js', 'web/dist/page-routing.js', 'web/dist/page-updater.js']
      .filter(f => /el\("[a-z]+", \{[^}]*\}, (e|err)\.message\)|textContent = (e|err)\.message/.test(fs.readFileSync(f, 'utf8')));
    check(!raw.length, 'no page draws a daemon error as raw text; each goes through errNode', raw.join(' '));
  }
  {
    // A ru key the panel's own source names must exist in every language: check-i18n harvests t()
    // literals, so strings i18nApply translates in the DOM ("can lock you out", "Checks and tools")
    // stayed English in de/es/fr/... while ru had them.
    const dir = 'web/i18n/';
    const ru = JSON.parse(fs.readFileSync(dir + 'ru.json', 'utf8'));
    const src = fs.readdirSync('web/dist').filter(f => /\.js$/.test(f) && !/^i18n/.test(f)).map(f => fs.readFileSync('web/dist/' + f, 'utf8')).join('\n');
    const used = Object.keys(ru).filter(k => src.includes(JSON.stringify(k)) || src.includes('`' + k + '`') || src.includes("'" + k + "'"));
    const gaps = fs.readdirSync(dir).filter(f => f.endsWith('.json') && f !== 'langs.json' && f !== 'ru.json').map(f => {
      const d = JSON.parse(fs.readFileSync(dir + f, 'utf8'));
      const miss = used.filter(k => !(k in d));
      return miss.length ? f + ': ' + miss.slice(0, 3).join(' | ') + (miss.length > 3 ? ' (+' + (miss.length - 3) + ')' : '') : '';
    }).filter(Boolean);
    check(!gaps.length, 'every ru key the panel source names exists in every language', gaps.join('; '));
  }
  check(/disabledWithReason\(Object\.assign\(tpButton\("tunnel", e\.id, "btn", e\.name \|\| e\.id\), \{ _tpLive: \(\) => \{\}, title: "" \}\)/.test(fs.readFileSync('web/dist/page-connections.js', 'utf8')),
    'a speed button that cannot measure carries the reason as its tip, not the measuring tip');
  check(/_dirtyAsk = setTimeout\(\(\) => \{ if \(!applyInFlight\) refreshApplyState\(\); \}, 300\);/.test(functionSource(app, 'updateDirty')),
    'a save that marks the profile dirty asks the daemon for the pending count at once, not at the next poll');
  check(/const meta = SETTING_META\[r\.name\] \|\| SETTING_META\[r\.en\] \|\| \{\};/.test(app) && /r\.en = back\.get\(r\.name\) \|\| r\.name;/.test(app),
    'settings metadata (lockout, browser-only, defaults) is found in every language, not only English');
  check(/\/\^needs a source URL, a CIDR source\/\.test\(g\.refused\) \? t\("nothing in it can be imported"\)/.test(fs.readFileSync('web/dist/page-routing.js', 'utf8')),
    'an import group with nothing usable says so in the user\'s language, not model.Validate\'s English');
  // A kernel-zone match keeps the daemon's name (review 18.12, F8): badged "rule" it pointed at a rule
  // that is not on the Rules list.
  check(/const traceRow = c => el\("div"/.test(diagnostics) && /c\.kind === "list" \? t\("routing list"\) : c\.kind === "rule" \? t\("rule"\) : c\.kind\)/.test(diagnostics) && !/el\("span", \{ class: "badge", style: "margin-right:8px" \}, c\.kind\)/.test(diagnostics),
    'Ask the router names a matching list by its name and says how it matched in the user\'s language');
  check(/if \(r\.note\) wrap\.appendChild\(el\("div", \{ class: "hint", style: "margin-top:10px" \}, t\(r\.note\)\)\)/.test(diagnostics),
    'the trace note (no live connection, unresolvable domain) is said in the user\'s language');
  check(/if \(proto === "ssh" && q\("f-password"\)\) out\.push\(\[q\("f-password"\), v\("f-password"\) \|\| v\("f-ssh-key"\) \? "" : t\("Enter the password or paste the private key\."\)\]\);/.test(fs.readFileSync('web/dist/page-connections.js', 'utf8')),
    'an SSH exit without a password or key is said at the field, not as the daemon\'s English toast');
  check(/if \(\["wireguard", "amneziawg"\]\.includes\(proto\) && q\("f-pk"\)\) out\.push\(\[q\("f-pk"\), v\("f-pk"\) \? "" : t\("Enter the private key of this tunnel\."\)\]\);/.test(fs.readFileSync('web/dist/page-connections.js', 'utf8')),
    'a WireGuard/AmneziaWG exit without a private key is said at the field');
  check(/if \(proto === "snell" && q\("f-psk"\)\) out\.push\(\[q\("f-psk"\), v\("f-psk"\) \? "" : t\("Enter the pre-shared key from your provider\."\)\]\);/.test(fs.readFileSync('web/dist/page-connections.js', 'utf8')),
    'a Snell exit without a PSK is said at the field');
  {
    const dnsSrc = fs.readFileSync('web/dist/page-dns.js', 'utf8');
    check(/const plainErr = \(ty === "udp" \|\| ty === "tcp"\) && dnsState\.leak_proof/.test(dnsSrc)
      && /const vpnErr = DNS_VPN_TYPES\[ty\] && o\.enabled && !\(vpnSel\.value \|\| \(ty === cur\.type && cur\.endpoint\)\)/.test(dnsSrc)
      && /checkFields\(\[\[typeSel, plainErr\], \[vpnSel, vpnErr\],/.test(dnsSrc)
      && /\[\/: plaintext \\w\+ is not allowed with leak protection\/, typeSel\], \[\/: choose the \\w\+ connection whose pushed resolvers it asks\/, vpnSel\]/.test(dnsSrc),
      'a plaintext resolver under leak protection and a VPN resolver with no connection are said at their fields, not as English toasts');
    check(/domain_suffix: dnsUniq\(sufIn\.value\.split\("\\n"\), x => x\.toLowerCase\(\)\)/.test(dnsSrc)
      && /query_type: dnsUniq\(qtIn\.value\.split\(","\), x => x\.toUpperCase\(\)\)/.test(dnsSrc)
      && /if \(!checkFields\(\[\[sufIn, matches \? "" : t\("A rule needs at least one match condition"\)\]\]\)\) return;/.test(dnsSrc),
      'a DNS rule stores each suffix and query type once, and an empty rule is said at the suffix field');
    {
      const fn = dnsSrc.match(/function dnsUniq\(xs, key\) \{[\s\S]*?\n\}/)[0];
      const dnsUniq = new Function(fn + '; return dnsUniq;')();
      check(JSON.stringify(dnsUniq([' Example.com', 'example.com ', '', 'b.org'], x => x.toLowerCase())) === '["Example.com","b.org"]',
        'dnsUniq keeps the first of equal entries and drops blanks');
    }
  }
  {
    const foSrc = fs.readFileSync('web/dist/page-failover.js', 'utf8');
    check(/bad\(interval, v => Number\.isInteger\(v\) && v >= 5 && v <= 3600\)\) out\.push\(\[interval, t\("Enter a whole number of seconds from 5 to 3600"\)\]\)/.test(foSrc)
      && /maxGroupProbeInterval = 3600/.test(fs.readFileSync('internal/server/profile.go', 'utf8')),
      'a group probe interval above an hour is refused at its field and by the server');
    check(/const interval = el\("input", \{ type: "number", min: "5", max: "3600",/.test(foSrc),
      'the probe interval field carries the same hour as its max, so the spinner stops there');
    check(/if \(!members\.length\) return firstBox \? checkFields\(\[\[firstBox, t\("Pick at least one member"\)\]\]\)/.test(foSrc),
      'a group with no member is said under the member list, not as a toast');
  }
  check(/const tpBudget = el\("input", \{ type: "number", min: "0", max: "10000000",/.test(fs.readFileSync('web/dist/app.js', 'utf8'))
    && /MonthlyBudgetMB > 10_000_000/.test(fs.readFileSync('internal/config/config.go', 'utf8')),
    'the monthly budget field allows what the daemon allows (10 000 000 MB), not a tenth of it');
  {
    const appSrc = fs.readFileSync('web/dist/app.js', 'utf8');
    check(/if \(enable\.checked && !checkFields\(\[\[hours, Number\.isInteger\(hv\) && hv >= 1 && hv <= 168 \? "" : t\("Enter 1 to 168 hours"\)\]\]\)\) return;/.test(appSrc)
      && !/Math\.max\(1, Math\.min\(168, parseInt\(hours\.value, 10\) \|\| 24\)\)/.test(appSrc),
      'a subscription refresh interval out of 1-168 h is said at its field, not quietly saved as 24, 168 or 1');
  }
  {
    const rtSrc = fs.readFileSync('web/dist/page-routing.js', 'utf8');
    check(/if \(fastErr\) return checkFields\(\[fastErr\]\);/.test(rtSrc)
      && /return \[interval, t\("Measure every 30 to 600 seconds\."\)\]/.test(rtSrc)
      && /return \[dwell, t\("Minimum time on a tunnel: 0 to 86400 seconds\."\)\]/.test(rtSrc)
      // QA-244: with no device group yet, at the scope select (it was a toast).
      && /return checkFields\(\[\[box \|\| scopeSel, t\("Pick at least one device group, or choose All devices"\)\]\]\)/.test(rtSrc)
      && !/toast\(t\("Pick at least one device group/.test(rtSrc),
      'the fastest-tunnel and device-scope refusals of the list dialog are said at their fields, not as toasts');
  }
  {
    const svSrc = fs.readFileSync('web/dist/page-server.js', 'utf8');
    check(/const need = \(\) => get\(\)\.length \? true : first\(\) \? checkFields\(\[\[first\(\), t\("Pick at least one option"\)\]\]\)/.test(svSrc)
      && (svSrc.match(/if \(!picker\.need\(\)\) return;/g) || []).length === 2 && /if \(step === 1 && !picker\.need\(\)\) return;/.test(svSrc)
      && !/return toast\(t\("Pick at least one option"\), "err"\)/.test(svSrc),
      'the server wizard says an empty option list under the list, on Next, Preview and Run');
    check(/if \(!\(st && st\.registered\) && !terms\.checked\) return checkFields\(\[\[terms, t\("Accept Cloudflare's terms first"\)\]\]\);/.test(fs.readFileSync('web/dist/page-connections.js', 'utf8')),
      'WARP without the terms ticked is said at the terms box');
  }
  check(/if \(!host\) \{ checkFields\(\[\[input, t\("Enter an SNI to check"\)\]\]\); return; \}/.test(fs.readFileSync('web/dist/app.js', 'utf8')),
    'the SNI Check with an empty box is said at the box');
  check(/const twin = nm && nmKey !== String\(ep\.name \|\| ""\)\.trim\(\)\.toLowerCase\(\)/.test(fs.readFileSync('web/dist/page-connections.js', 'utf8'))
    && /out\.push\(\[q\("f-name"\), twin \? t\("Another connection is already named \{0\}\.", twin\.name\) : ""\]\)/.test(fs.readFileSync('web/dist/page-connections.js', 'utf8')),
    'a connection renamed to another connection\'s name is refused at the name field');
  {
    const svSrc = fs.readFileSync('web/dist/page-server.js', 'utf8');
    const ctx = { L: (s) => s, t: (k, ...a) => '«' + k.replace(/\{(\d+)\}/g, (_, i) => a[+i]) + '»' };
    const fn = new Function('L', 't', svSrc.slice(svSrc.indexOf('const SJ_FIXED'), svSrc.indexOf('// Reusable SSH-credentials block')) + '; return { sjText, sjHint };')(ctx.L, ctx.t);
    check(fn.sjText('Read installed versions on 203.0.113.10') === '«Read installed versions on «203.0.113.10»»'
      && fn.sjText('read sing-box + AmneziaWG (simulated)') === '«read sing-box + AmneziaWG» («simulated»)'
      && fn.sjText('reachable — port 443 open · ping 42 ms') === '«reachable, port «443» open» · «ping 42 ms»'
      && fn.sjText('Update sing-box on vps.example') === '«Update «sing-box» on «vps.example»»'
      && fn.sjText('Install AmneziaWG + VLESS-Reality') === '«Installing «AmneziaWG» + «VLESS-Reality»»'
      && fn.sjHint('Install ssh, or update the binary on the server manually.') === '«Install ssh, or update the binary on the server manually.»',
      'a server job\'s step names, results and hints are translated, the ones with a host or a name by pattern');
    // What the installer says last before it stops reaches the page as a hint, in the reader's language.
    const stops = fs.readFileSync('internal/initserver/service.go', 'utf8') + fs.readFileSync('internal/initserver/mtproto.go', 'utf8');
    for (const [line, from, want] of [
      ['port 443/tcp on this server is taken by nginx, so nothing was set up on it; free the port and run Set up again', 'port $2/$1 on this server is taken by $WR_HELD, so nothing was set up on it; free', '«Port «443»/«tcp» on this server is taken: «nginx». Free it and press Set up again.»'],
      ['a sing-box not set up by WayHop is already on this server, and it was left alone (/etc/sing-box/config.json); if nobody uses it, move that file away and run Set up again', 'and it was left alone$__wrw', 'move «/etc/sing-box/config.json» away and press Set up again.»'],
      ['a sing-box not set up by WayHop is already on this server, and it was left alone; if nobody uses it, switch that service off and run Set up again', '; if nobody uses it, switch that service off', 'switch that service off and press Set up again.»'],
      ['sing-box does not start with VMess on this server, so that was taken back; the connections set up before work on. Its reason: FATAL: x', 'so that was taken back; $__wra. Its reason: ', 'start with «VMess» on this server, so that was taken back. What was set up before keeps working. The reason: «FATAL: x»»'],
      ['sing-box does not start with VMess on this server, so that was taken back; it does not start without it either. Its reason: none in its journal', '"it does not start without it either"', 'without it either. The reason: «none in its journal»»'],
      ["sing-box does not start with VMess on this server, so that was taken back; nothing else of WayHop's runs on it. Its reason: FATAL: x", '"nothing else of WayHop\'s runs on it"', 'so that was taken back. The reason: «FATAL: x»»'],
      ["a telemt not installed by WayHop is already on this server - leaving it alone (remove it to install WayHop's)", 'a telemt not installed by WayHop is already on this server', 'Remove it to set up WayHop'],
    ]) check(stops.includes(from) && fn.sjHint(line).includes(want), 'the installer stops with a reason the page can say: ' + line.slice(0, 60) + ' -> ' + fn.sjHint(line));
    check(/sjText\(st\.name\) \+ \(st\.detail \? " — " \+ sjText\(st\.detail\) : ""\)/.test(svSrc) && /sjHint\(st\.hint\)/.test(svSrc),
      'the job steps are painted through sjText and sjHint');
    const ruInit = fs.readFileSync('web/dist/i18n/ru.js', 'utf8'), ruPage = fs.readFileSync('web/dist/i18n/ru/page-server.js', 'utf8');
    check(ruPage.includes('"Read installed versions on {0}"') && !ruInit.includes('"Read installed versions on {0}"')
      && ruPage.includes('"Verify key-based login"') && !ruInit.includes('"Verify key-based login"'),
      'the fenced server-job texts wait in the server page\'s dictionary, not the initial file (the page-only fence)');
  }
  {
    // Public texts do not speak of censorship: the panel's and the daemon's user-facing strings say
    // "filtered network" / "the provider blocks" instead (the repo's own ids and comments may keep it).
    const uiDicts = fs.readdirSync('web/i18n').filter((f) => f.endsWith('.json')).map((f) => fs.readFileSync('web/i18n/' + f, 'utf8')).join('\n');
    const userGo = ['internal/kb/kb.go', 'internal/changeset/changeset.go', 'internal/initserver/options.go'].map((f) => fs.readFileSync(f, 'utf8')).join('\n');
    const goStrings = (userGo.match(/"(?:[^"\\]|\\.)*"/g) || []).join('\n');
    check(!/censor|circumvent|цензур|обход блокиров/i.test(uiDicts) && !/censor|circumvent/i.test(goStrings),
      'no user-facing text (dictionaries, knowledge base, change review, server options) speaks of censorship');
  }
  check(/else noteTxt = t\("«Test safely» tries it for a few minutes\.[^"]*«\{0\}» keeps it at once\.", saveBtn\.textContent\);/.test(fs.readFileSync('web/dist/app.js', 'utf8')),
    'the review note names the save button by the label it has ("Apply without a test" under a connectivity warning)');
  {
    // A hint that sends the reader to a button or a field names it by the label it has (they named
    // "Repair adoption" as «Восстановить принятие», a Failover "Cascades" section that does not exist…).
    const ru = JSON.parse(fs.readFileSync('web/i18n/ru.json', 'utf8'));
    const hintNames = (k, label) => (ru[k] || '').includes('«' + ru[label] + '»');
    check(hintNames('Open Diagnostics and use Repair adoption for the affected native tunnel, then review again.', 'Repair adoption')
      && hintNames('sing-box refused the configuration. The details name the part it did not accept; Diagnostics, Log analysis explains known errors.', 'Log analysis')
      && hintNames('Turn on "No Chrome QUIC fingerprint" on the connection for the size to apply, or clear the size.', 'No Chrome QUIC fingerprint (Ed25519 servers)'.replace(/ \(.*\)$/, '')) === false
      && (ru['Turn on "No Chrome QUIC fingerprint" on the connection for the size to apply, or clear the size.'] || '').includes('«' + ru['No Chrome QUIC fingerprint (Ed25519 servers)'].replace(/ \(.*\)$/, '') + '»')
      && (ru['Paste the server\'s host key lines into the connection\'s Host keys: run ssh-keyscan -p <port> <server> where you trust the network, or read /etc/ssh/ssh_host_ed25519_key.pub on the server.'] || '').includes('«' + ru['Host keys (one per line, as ssh-keyscan prints them)'].replace(/ \(.*\)$/, '') + '»')
      && hintNames('Choose "Block" (or "Keep the last tunnel") for this list, or switch the kill switch off.', 'Keep the last tunnel')
      && hintNames('Check the carrier tunnel, or pick another one with Set up path on the Connections page.', 'Set up path')
      && /"Check the carrier tunnel, or pick another one with Set up path on the Connections page\."/.test(fs.readFileSync('internal/server/underlay_diag.go', 'utf8')),
      'the hints name the buttons and fields they send the reader to by the labels those have');
    // The daemon's hints too (most are not translated yet): every \"Label\" one of them quotes is a
    // label the panel has, or the start of one ("No Chrome QUIC fingerprint (Ed25519 servers)").
    {
      const labels = Object.keys(ru).map((k) => k.replace(/[.…]+$/, ''));
      const known = new Set(labels);
      const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => e.isDirectory() ? walk(d + '/' + e.name)
        : (e.name.endsWith('.go') && !e.name.endsWith('_test.go') ? [d + '/' + e.name] : []));
      const notLabels = new Set(['ECH CONFIGS', 'No such process']); // a record name and an errno text, not controls
      const strays = [];
      for (const f of walk('internal/server')) {
        for (const m of fs.readFileSync(f, 'utf8').matchAll(/On the [A-Za-z ]+ page turn on [^"\n]*?\\"([A-Z][^"\\{}%]{2,60})\\"/g)) {
          const q = m[1].replace(/[.…]+$/, '');
          if (!known.has(q) && !labels.some((k) => k.startsWith(q + ' (')) && !notLabels.has(q)) strays.push(q + ' in ' + f);
        }
        for (const m of fs.readFileSync(f, 'utf8').matchAll(/ with \\"([A-Z][^"\\{}%]{2,60})\\"/g)) {
          const q = m[1].replace(/[.…]+$/, '');
          if (!known.has(q) && !labels.some((k) => k.startsWith(q + ' (')) && !notLabels.has(q)) strays.push(q + ' in ' + f);
        }
      }
      check(!strays.length, 'the daemon\'s "turn on …" hints name switches the panel has', strays.join('; '));
      // "switch X off": the routing list's box reads "Fastest tunnel for this list", not "fastest tunnel".
      const offStrays = [];
      for (const f of walk('internal/server')) {
        for (const m of fs.readFileSync(f, 'utf8').matchAll(/[Ss]witch \\"([^"\\]{2,60})\\" off/g)) {
          if (!known.has(m[1])) offStrays.push(m[1] + ' in ' + f);
        }
      }
      check(!offStrays.length, 'the daemon\'s "switch … off" hints name boxes the panel has', offStrays.join('; '));
      // The server page is "Set up Server" (Настроить сервер) in the menu; the knowledge base still
      // sent readers to an "Init-Server" page («Настройка сервера»).
      check(!/Init-Server/.test(fs.readFileSync('internal/kb/kb.go', 'utf8'))
        && !Object.entries(ru).some(([k, v]) => k !== 'Init Server' && /«Настройка сервера»/.test(String(v))),
        'the hints name the server page as the menu does');
      // The panel password is in Settings → Panel access (there is no Account section), and the
      // port field is "Web UI" («Веб-интерфейс»), not «Веб-панель».
      check(!/Settings → Account/.test(fs.readFileSync('web/dist/app.js', 'utf8'))
        && /Settings → Panel access/.test(fs.readFileSync('web/dist/app.js', 'utf8'))
        && /«Порты → Веб-интерфейс»/.test(ru['Which interface the panel answers on. Blank means all of them. The port is set under Ports → Web UI.'] || ''),
        'the hints name the Settings sections and fields as they are titled');
    }
  }
  {
    // tn() takes the form pluralIndex() names and falls back to the LAST one: a Slavic translation
    // with two forms ("{0} працэс|{0} працэсы") then read "5 працэсы". One form ("Процессов: {0}")
    // or all three is right; two is not.
    const twoForm = [];
    for (const l of ['ru', 'uk', 'be']) {
      const d = JSON.parse(fs.readFileSync(`web/i18n/${l}.json`, 'utf8'));
      for (const [k, v] of Object.entries(d)) {
        const f = String(v).split('|');
        if (k.includes('|') && /\{0\}/.test(k) && f.length === 2 && f[0] !== f[1]) twoForm.push(l + ': ' + k.slice(0, 40));
      }
    }
    check(!twoForm.length, 'a Slavic plural has one form or all three, never two', twoForm.join('; '));
    const es = JSON.parse(fs.readFileSync('web/i18n/es.json', 'utf8'));
    check(String(es['Skipped {0} info line from the provider:|Skipped {0} info lines from the provider:']).split('|').length === 2,
      'the Spanish "info lines skipped" has a singular form (was "Omitidas 1 líneas")');
  }
  check(/\.check\.member-row \{ display:grid; grid-template-columns:auto auto minmax\(0,1fr\) auto auto;/.test(fs.readFileSync('web/dist/styles.css', 'utf8'))
    && /\.check\.member-row > \.member-m \{ grid-column:3; grid-row:2; min-width:0; \}/.test(fs.readFileSync('web/dist/styles.css', 'utf8')),
    'on a phone a member\'s status wraps in a shrinking column, so the protocol badge stays inside the dialog');
  {
    // The Settings intro named an "Apply button in the top bar"; the top bar's button reads
    // "Review & Apply" («Проверить и применить»).
    const app = fs.readFileSync('web/dist/app.js', 'utf8');
    const ru = JSON.parse(fs.readFileSync('web/i18n/ru.json', 'utf8'));
    const k = 'Save first, then Review & Apply in the top bar: only Apply changes the routing. Fields tagged ↻ take effect after WayHop restarts.';
    check(app.includes(k) && (ru[k] || '').includes('«' + ru['Review & Apply'] + '»'),
      'the Settings intro names the top bar\'s button by its label');
  }
  check(/\na\.btn \{ display:inline-block; \}/.test(fs.readFileSync('web/dist/styles.css', 'utf8')),
    'a link styled as a button is one box, so it never breaks across lines in a sentence');
  {
    const rt = fs.readFileSync('web/dist/page-routing.js', 'utf8');
    check(/function rlDownloadWarn\(dlSel\)/.test(rt) && /const dlWarn = rlDownloadWarn\(dlSel\);/.test(rt)
      && /route \? null : rlDownloadWarn\(sel\),/.test(rt),
      'the bulk "Set download…" dialog warns, as the list dialog does, when the chosen exit cannot carry the download');
    // Every route select on the page marks the exits that cannot work here (rlMarkExits).
    const routeSels = rt.match(/routingOutboundSelect\([^;]*?, true\)/g) || [];
    const unmarked = (rt.match(/^.*routingOutboundSelect\([^\n]*, true\)[^\n]*$/gm) || []).filter((l) => !/rlMarkExits\(routingOutboundSelect\(/.test(l));
    check(routeSels.length >= 4 && !unmarked.length, 'every route select on the Routing page marks the exits that need sing-box', unmarked.join(' | ').slice(0, 300));
  }
  check(/const sel = f\.addSel\(\);\s*return sel \? checkFields\(\[\[sel, msg\]\]\) : toast\(msg, "err"\);/.test(fs.readFileSync('web/dist/page-connections.js', 'utf8')),
    'a path with no channel or connection added is said at the picker they are added from');
  {
    const sv = fs.readFileSync('web/dist/page-server.js', 'utf8'), dnsS = fs.readFileSync('web/dist/page-dns.js', 'utf8');
    const add = functionSource(sv, 'openAddServer');
    check(/if \(save\.disabled\) return;/.test(add) && /save\.disabled = true;/.test(add) && /finally \{ save\.disabled = false; \}/.test(add),
      'Add a server is guarded in flight: a double-click sends one POST, not a second that asks "Replace it?"');
    check((dnsS.match(/saveBtn\.onclick = async \(\) => \{\s*if \(saveBtn\.disabled\) return;/g) || []).length === 2,
      'the DNS resolver and rule dialogs return early while a save is in flight');
    const editEp = functionSource(fs.readFileSync('web/dist/page-connections.js', 'utf8'), 'openEditEndpoint');
    check(/let saving = false;/.test(editEp) && /if \(saving\) return;/.test(editEp) && /finally \{ saving = false; if \(btn\) btn\.disabled = false; \}/.test(editEp),
      'the connection editor\'s Save sends one POST per click burst, not a second refused as stale');
    const rlBar = functionSource(fs.readFileSync('web/dist/page-routing.js', 'utf8'), 'rlFilterBar');
    const appSrc = fs.readFileSync('web/dist/app.js', 'utf8');
    check(/if \(rlFilterEntry !== routeEnteredAt\) \{ rlFilterEntry = routeEnteredAt; rlFilterState = \{ q: "", chip: "" \}; \}/.test(rlBar)
      && rlBar.indexOf('rlFilterEntry !== routeEnteredAt') < rlBar.indexOf('const hq')
      && /const same = routeKey === key;\s*routeKey = key;\s*if \(!same\) routeEnteredAt = gen;/.test(appSrc),
      'the routing search and chip reset on a fresh visit (a Dashboard deep link no longer filters every later visit), but survive a redraw');
    const diagSrc = fs.readFileSync('web/dist/page-diagnostics.js', 'utf8');
    check(/btn\.title = off \? t\("The report is ready once the full check has run\."\) : "";/.test(functionSource(diagSrc, 'diagCopyOff'))
      && !/hbat-copy[^\n]*\.disabled =/.test(diagSrc) && !/copyBtn\.disabled =/.test(diagSrc),
      'Diagnostics "Copy report" says why it is off until the full check has run');
    const cssSrc = fs.readFileSync('web/dist/styles.css', 'utf8');
    const cqAt = cssSrc.indexOf('@container dnsfast (max-width:600px)');
    check(/\.dns-fast-list \{[^}]*container:dnsfast \/ inline-size;/.test(cssSrc)
      && cqAt > cssSrc.indexOf('.dns-fast-row { display:grid;') && cqAt > cssSrc.indexOf('.dns-fast-detail-transports { display:none; }')
      && /@container dnsfast \(max-width:600px\) \{\s*\.dns-fast-row \{ grid-template-columns:12px minmax\(0,1fr\) auto;/.test(cssSrc)
      // the block is closed and nothing stray closes early: a misplaced brace here once left the rows display:block on every width
      && /\.dns-fast-detail-proto \{ flex-basis:34px; \}\n\}\n@media \(max-width:760px\) \{\n  \.dns-fast-controls/.test(cssSrc)
      && /container:dnsfast \/ inline-size; \}\n\.dns-fast-row \{ display:grid;/.test(cssSrc),
      'the DNS fastest-resolver rows stack by the list\'s own width, so a tablet beside the sidebar is not pushed sideways');
    check(['app.js', 'page-connections.js', 'page-routing.js', 'page-dns.js', 'page-server.js', 'page-failover.js']
      .every(f => !fs.existsSync('web/dist/' + f) || !/label: t\("Put back"\)/.test(fs.readFileSync('web/dist/' + f, 'utf8'))),
      'every undo toast names its button "Undo" (Routing and DNS said "Put back" while the rest said "Undo")');
    // "Secure defaults" on a DNS page nobody had used asked to replace its setup, and said that 0 rules
    // would be deleted, "off -> ipv4_only" and that nothing can be undone "before the first Apply".
    const dnsAsk = async (cur, appliedAt) => {
      const asked = [], saved = [];
      const src = fs.readFileSync('web/dist/page-dns.js', 'utf8');
      const fmt = (s, ...a) => String(s).replace(/\{(\d)\}/g, (_, i) => a[i]);
      const tpl = { enabled: true, strategy: 'ipv4_only', final: 'dns_secure', servers: [{ tag: 'dns_secure' }] };
      const run = new Function('dnsState', 'state', 'api', 't', 'tn', 'csWord', 'modalConfirm', 'dnsRuleMatch', 'dnsQueue', 'dnsAdopt', 'saveDNSNow', 'toast',
        functionSource(src, 'dnsUntouched') + functionSource(src, 'dnsSettingWord') + functionSource(src, 'applyDNSSecureDefaults') + 'return applyDNSSecureDefaults();');
      await run(cur, { applyState: { applied_at: appliedAt } }, { get: async () => ({ dns: tpl }) }, fmt, (s, n) => fmt(s.split('|')[n === 1 ? 0 : 1], n),
        s => ({ ipv4_only: 'IPv4 only' })[s] || s, async (msg, o) => { asked.push([msg, ...o.dependents].join('\n')); return true; },
        r => r.id, async f => f(), d => saved.push(d), () => {}, m => { throw new Error(m); });
      return { asked: asked[0] || '', saved: saved.length };
    };
    const blank = await dnsAsk({ enabled: false, servers: [], rules: [] }, 0);
    const first = await dnsAsk({ enabled: true, servers: [{ tag: 'old' }], rules: [] }, 0);
    const later = await dnsAsk({ enabled: true, servers: [{ tag: 'old' }], rules: [{ id: 'r1', server: 'old' }] }, 5);
    check(blank.asked === '' && blank.saved === 1
      && !/DNS rules? (is|are) deleted/.test(first.asked) && /cannot be undone/.test(first.asked) && first.saved === 1
      && /IP strategy \(default → IPv4 only\)/.test(first.asked) && /\(none → dns_secure\)/.test(first.asked)
      && /1 DNS rule is deleted/.test(later.asked) && /can be undone in Review & Apply/.test(later.asked) && !/cannot be undone/.test(later.asked),
      'Secure defaults asks only where there is a DNS setup to replace, and says what is lost in the page\'s own words');
    const bulkDel = functionSource(fs.readFileSync('web/dist/page-connections.js', 'utf8'), 'connBulkDelete');
    check(!/This cannot be undone/.test(bulkDel) && /t\("Undo is offered right after\."\)/.test(bulkDel)
      && /before = exitRefsSnapshotMany\(list\);[\s\S]{0,400}?const res = await run\(/.test(bulkDel)
      && /\{ label: t\("Undo"\), onclick: async \(\) => \{[\s\S]*?await api\.post\("\/api\/endpoints\?at=" \+ at\.get\(s\.id\), ep\);[\s\S]*?await restoreExitRefs\(refsWithout\(before,/.test(bulkDel),
      'deleting several connections offers Undo like deleting one, from a snapshot taken before the first delete');
    const rlSrc = fs.readFileSync('web/dist/page-routing.js', 'utf8');
    check(/await rlDeleteLists\(picked, new Set\(used\.map\(l => l\.id\)\)\);/.test(functionSource(rlSrc, 'rlBulkDelete'))
      && /okLabel: used\.length \? t\("Remove from rules and delete"\)/.test(functionSource(rlSrc, 'rlBulkDelete'))
      && /if \(await modalConfirm\(msg,/.test(functionSource(rlSrc, 'rlDeleteLists')),
      'deleting several routing lists asks once, naming the DNS rules that use them, not a second dialog after the first');
    const pickExit = functionSource(rlSrc, 'rlBulkPickExit');
    check(/picked = route \? all : all\.filter\(hasSource\)/.test(pickExit)
      && /t\("Left out, nothing to download \(entries typed in by hand\): \{0\}"/.test(pickExit)
      && /skipNote \? el\("div", \{ class: "hint" \}, skipNote\) : null/.test(pickExit),
      'the bulk "Set download" dialog counts only lists with a source and names the hand-typed ones it leaves out');
    const addGrp = functionSource(fs.readFileSync('web/dist/page-connections.js', 'utf8'), 'connAddToGroup');
    check(/const already = ids\.filter\(id => had\.includes\(id\)\)/.test(addGrp) && /t\("Already in it: \{0\}", already\.join\(", "\)\)/.test(addGrp),
      'adding several connections to a group names the ones it already held, not just "1 connection added"');
    const appJs = fs.readFileSync('web/dist/app.js', 'utf8');
    check(/toastSavedPendingApply\(t\("Default route → \{0\}", g\.name\)\)/.test(functionSource(appJs, 'setDefault'))
      && /toastSavedPendingApply\(to \? t\("Default route → \{0\}", toName\) : t\("Default route removed"\)\)/.test(functionSource(appJs, 'unsetDefault')),
      'making or removing the default route says it is saved and waits for Review and apply, like every other staged save');
    check(!/Discard all pending changes and restore the last applied configuration\?/.test(appJs)
      && /modalConfirm\(t\("Every change waiting for Apply is dropped, and the settings go back to what was last applied\."\),\s*\{ danger: true, title: t\("Discard all changes\?"\)/.test(appJs),
      '"Discard all changes?" asks once in its title; the body says what follows instead of asking it again');
    check(/footer: \[el\("button", \{ class: "btn btn-ghost", type: "button", onclick: \(\) => back\.remove\(\) \}, t\("Cancel"\)\), save\]/
      .test(functionSource(fs.readFileSync('web/dist/page-server.js', 'utf8'), 'openAddServer')),
      '"Add a server" has Cancel beside Add, like the other forms that add something');
    // functionSource stops at modal's destructured parameters ({ title, ... }), so slice the body by its neighbours.
    const modalSrc = appJs.slice(appJs.indexOf('function modal({ title, body, footer, fixed })'), appJs.indexOf('/* ---------- share / QR'));
    check(/if \(why \|\| dirty && document\.contains\(back\) && changedSinceOpen\(\)\) \{/.test(modalSrc)
      && /document\.body\.appendChild\(back\);\s*snapFields\(\);/.test(modalSrc)
      && /return \[\.\.\.opened\.keys\(\)\]\.some\(n => !m\.contains\(n\)\);/.test(modalSrc)
      && /back\.markClean = \(\) => \{ dirty = false; snapFields\(\); \};/.test(modalSrc),
      'a dialog whose fields are back as they opened closes on Escape without "Close without saving?"; an added or removed field still counts');
    const pcSrc = fs.readFileSync('web/dist/page-connections.js', 'utf8');
    check(/const order = el\("input", \{ type: "hidden", value: "" \}\);\s*const addRow = el\("div", \{ class: "uf-ed-add" \}, addSel, addBtn, order\);/.test(pcSrc)
      && /const o = ids\(\)\.join\(","\);\s*if \(order\.value !== o\) \{ order\.value = o; order\.dispatchEvent\(new Event\("input", \{ bubbles: true \}\)\); \}/.test(pcSrc),
      'the path dialog keeps its hop order in a field, so moving or removing a hop asks before Escape drops it');
    const dg = functionSource(fs.readFileSync('web/dist/page-routing.js', 'utf8'), 'openDeviceGroup');
    check(/memSig\.value = JSON\.stringify\(members\); memWrap\.appendChild\(memSig\);/.test(dg)
      && /renderMembers\(\); renderPicks\(\); memSig\.dispatchEvent\(new Event\("input", \{ bubbles: true \}\)\);/.test(dg) && (dg.match(/edited\(\);/g) || []).length === 3,
      'a device group\'s members are a field: removing or picking one asks before Escape drops it');
    check(/onclick: \(\) => \{ inp\.value = ""; inp\.dispatchEvent\(new Event\("input", \{ bubbles: true \}\)\); \}/.test(pcSrc),
      'removing the server public-key pin counts as an edit of the connection dialog');
    check(!/already used by WayHop/.test(appJs) && /if \(taken\) err = t\("Port \{0\} is already used by «\{1\}»\.", v, taken\[1\]\);/.test(appJs),
      'the Web UI port conflict reads like every other port field ("already used by «Mixed»"), not "used by WayHop: Mixed"');
    check(/\[sbBin, next\.singbox\.bin, \(cfg\.singbox \|\| \{\}\)\.bin\], \[sbCfg, next\.singbox\.config, \(cfg\.singbox \|\| \{\}\)\.config\]\]/.test(appJs)
      && appJs.includes('p && p !== was && !/^(\\/|[A-Za-z]:[\\\\/])/.test(p) ? t("Enter a full path starting with /.")'),
      'a relative sing-box binary or config path is said at its field, not as "sing-box refused the configuration"');
    // Review 18.12 (Fable), F2: the checks judged the stored values too, so a Windows demo's C:\... config
    // path, or an odd allow-list entry already in config.json, blocked every save of another field.
    {
      const okPath = (p, was) => !(p && p !== was && !/^(\/|[A-Za-z]:[\\/])/.test(p));
      check(okPath('C:\\Users\\x\\singbox.json', 'C:\\Users\\x\\singbox.json') && okPath('/opt/sbin/sing-box', '/x') && okPath('D:/w/sb.json', '')
        && !okPath('relative/x', '/opt/sbin/sing-box') && okPath('relative/x', 'relative/x'),
        'a sing-box path is checked only when it changes, and a drive path counts as full');
      check(/const hadHosts = new Set\(cfg\.allowed_hosts \|\| \[\]\);/.test(appJs) && /!hadHosts\.has\(h\) && /.test(appJs),
        'only an added allow-list entry is checked, as the daemon does');
      const bad = h => !/^[A-Za-z0-9._:[\]-]+$/.test(h) || /^[.-]|^:(?!:)/.test(h);
      check(!bad('::1') && !bad('fd00::1') && !bad('[::1]:8088') && !bad('wayhop.home') && bad(':8088') && bad('.home') && bad('-x') && bad('http://a'),
        'an IPv6 allow-list entry starting with "::" is accepted; a leading dot, dash or lone colon is not');
    }
    {
      const kinds = appJs.slice(appJs.indexOf('const ERR_KINDS = ['), appJs.indexOf('function errHuman('));
      const at = s => kinds.indexOf(s);
      const generic = at('[/sing-box|decode config|FATAL\\[/i');
      check(generic > 0 && ['[/sing-box binary (?:not found|is gone)/i', '[/sing-box (?:did not (?:re)?start|exited', '[/must be a full path/i']
        .every(s => at(s) > 0 && at(s) < generic),
        'a missing sing-box, one that did not start, and a relative path are humanized before the "sing-box refused the configuration" catch-all');
      check(/noCore \? t\("sing-box is not installed, so it has no log\."\) : t\("No lines match\."\)/.test(functionSource(diagSrc, 'paintLog')),
        'the Log card says sing-box is not installed instead of "No lines match. 0 of 0 lines"');
      check(/h\.state === "down" \? \(\(exitState\(e\.id\) \|\| \{\}\)\.text \|\| t\("not answering"\)\)/.test(functionSource(appJs, 'testEndpoint')),
        'a connection test that finds it down says why, as its row does ("Not working: the engine … is not installed"), not "not answering"');
      // Review 18.12 (Fable), connections and routing.
      const bulkDel2 = functionSource(pcSrc, 'connBulkDelete');
      check(/try \{ await api\.post\("\/api\/endpoints\?at=" \+ at\.get\(s\.id\), ep\); \} catch \(err\) \{ failed\.set\(s\.id, err\.message\); \}/.test(bulkDel2)
        && /await restoreExitRefs\(refsWithout\(before, new Set\(failed\.keys\(\)\)\)\)/.test(bulkDel2),
        'the bulk-delete Undo puts each connection back on its own, so one refusal does not cost the others and the references theirs');
      check(/if \(res\.failed\) \{ connStopped\(res, list\.length, res\.done \? undo\(res\.done\) : null\); return; \}/.test(bulkDel2)
        && /function connStopped\(res, total, action\)/.test(pcSrc),
        'a bulk delete that stops midway offers Undo for the connections it had already deleted');
      {
        const rw = new Function(functionSource(pcSrc, 'refsWithout') + '; return refsWithout;')();
        const before = { groups: [{ id: 'g', members: ['a', 'b'] }, { id: 'h', members: ['b'] }], lists: [{ id: 'l1', outbound: 'a' }, { id: 'l2', outbound: 'b' }, { id: 'l3', outbound: 'a', candidates: ['a', 'b'] }],
          rules: [{ id: 'r', outbound: 'b' }], carriers: [{ id: 'c', carrier: { paths: ['a', 'b'] } }], dnsServers: [{ tag: 's1', detour: 'b' }, { tag: 's2', detour: 'a' }], dnsRules: [{ id: 'd1', server: 's1' }, { id: 'd2', server: 's2' }] };
        const out = rw(before, new Set(['b']));
        check(rw(before, new Set()) === before && JSON.stringify(out.groups) === '[{"id":"g","members":["a"]}]' && out.lists.map(l => l.id).join() === 'l1'
          && out.rules.length === 0 && out.carriers.length === 0 && out.dnsServers.map(s => s.tag).join() === 's2' && out.dnsRules.map(r => r.id).join() === 'd2',
          'refsWithout leaves out exactly what names a connection that did not come back');
      }
      check(/await rlDeleteLists\(picked, new Set\(used\.map\(l => l\.id\)\)\);/.test(functionSource(rlSrc, 'rlBulkDelete'))
        && /try \{ await del\(rl, !!\(detachIds && detachIds\.has\(rl\.id\)\)\); \}/.test(functionSource(rlSrc, 'rlDeleteLists'))
        && !/detachAsked/.test(rlSrc),
        'a list the bulk-delete dialog named with its DNS rules is deleted with detach (also out of switched-off rules); one it did not name is still asked about');
      check(/if \(failed\.length\) \{ toast\(\(gone\.length \? what \+ "\. " : ""\) \+ t\("Refused: \{0\}", failed\.join\("; "\)\), "err", undo\); return; \}/.test(functionSource(rlSrc, 'rlDeleteLists'))
        && /"err", undo \? \{ label: t\("Undo"\), onclick: undo \} : null\);/.test(functionSource(rlSrc, 'rlBulkSummary')),
        'one refused list in a batch no longer drops the Undo of the lists that did change');
      check(/if \(refused\.length\) toast\(\(n \? t\("Added \{0\} lists", n\) \+ "\. " : ""\) \+ t\("Refused: \{0\}", refused\.join\("; "\)\), "err"\);/.test(rlSrc),
        'a partly failed list import says which lists were refused instead of ending on "Added N lists"');
      check(/if \(!fastCb\.checked\) \{ body\.fastest = Object\.assign\(\{\}, rl\.fastest, \{ enabled: false \}\); return ""; \}/.test(functionSource(rlSrc, 'fastestEditor')),
        'with "Fastest tunnel" unticked the hidden fine-tuning fields are not validated; the stored block is kept switched off');
      check(/if \(!can && !holds\) fastCb\.checked = false;/.test(functionSource(rlSrc, 'fastestEditor')) && /fastCb\.disabled = !can && !holds;/.test(functionSource(rlSrc, 'fastestEditor')),
        'a list that blocks and has one tunnel left keeps the box ticked and open to untick: saving another change does not drop the block unseen');
    }
  }
  // Network tools: an empty host was a toast.
  check(/const run = f => \(\) => target\.value\.trim\(\) \? f\(\) : checkFields\(\[\[target, t\("Enter a host, IP or URL"\)\]\]\)/.test(diag)
    && (diag.match(/run\(\(\) => runDiag/g) || []).length === 4,
    'every network tool says an empty host at the host field');
  // A resolver tagged "reject" was the same value as a rule's Block.
  check(/o\.tag === "reject" \? t\("The tag \\"reject\\" means Block in the rules/.test(dns) && /\[\/\^dns server tag "reject" \/, tagIn\]/.test(dns),
    'a resolver cannot take the tag "reject", said at the tag field');
  check(/\(state\.profile\.device_groups \|\| \[\]\)\.find\(x => x\.id !== g\.id && \(x\.name \|\| ""\)\.trim\(\)\.toLowerCase\(\) === nm\)/.test(functionSource(fs.readFileSync('web/dist/page-routing.js', 'utf8'), 'openDeviceGroup'))
    && /const dup = \/\^A device group named "\(\.\*\)" already exists\/\.exec\(e\.message\);/.test(fs.readFileSync('web/dist/page-routing.js', 'utf8')),
    'a device group cannot take another group\'s name, said at the name field');
  check(/for \(const k of \["endpoints", "groups", "routing_lists", "rules", "device_groups"\]\)/.test(app),
    'a device group\'s name is not translated as if it were UI text');
  // Device groups: a bad MAC/IP was a toast, and a dash MAC was listed as typed.
  const dgForm = functionSource(fs.readFileSync('web/dist/page-routing.js', 'utf8'), 'openDeviceGroup');
  check(/return fieldError\(manIn, t\("\{0\} is neither a MAC/.test(dgForm) && /mac: v\.toLowerCase\(\)\.replace\(\/-\/g, ":"\)/.test(dgForm),
    'a device-group address is checked at its field and a MAC kept in colon form');
  check(/checkFields\(\[\[name, members\.length && !nm \? t\("Name required"\) : twin \? [^\]]+\], \[manIn, members\.length \? "" : t\("Add at least one device"\)\]\]\)/.test(dgForm),
    'a device group without a name or a device is said at the field');
  // A bad download mirror was listed under the form with the mirrors field unmarked.
  check(/\[mirrorsTA, badMirror \? t\("Component download mirror is not a URL: "\) \+ badMirror : ""\]/.test(app),
    'a mirror that is not a URL is said at the mirrors field');
  check(/\[coreRestart, cr && !/.test(app) && /\[wdURL, next\.watchdog\.notify_url && !isHTTPUrl/.test(app),
    'the core restart time and the webhook URL are said at their fields');
  check(!/function validateSettingsClient/.test(app) && /\[clashCtl, next\.clash\.controller && !isHostPort/.test(app),
    'no settings check is repeated in a list under the form; the Clash controller is said at its field');
  // Log analysis showed the knowledge base's catch-all engine as a badge reading "any".
  check(/e\.engine && e\.engine !== "any" \? el\("span"/.test(fs.readFileSync('web/dist/page-diagnostics.js', 'utf8')),
    'a log finding about every engine shows no "any" badge');
  // Restore from file: "Left as on this router: listen, data_dir, singbox, demo" named config keys.
  check(/t\("Left as on this router: \{0\}\.", r\.kept\.map\(k => secretNames\[k\] \|\| k\)/.test(app) && /listen: t\("Listen host"\)/.test(app),
    'a restore names the settings it kept by their labels, not config keys');
  // Server page: a pasted public key or fragment went to the server and came back as "could not sign
  // in"; the note under a new server kept saying "check access" after access had been checked.
  {
    const sp = fs.readFileSync('web/dist/page-server.js', 'utf8');
    check(/\/\^\(ssh-\|ecdsa-\|sk-\)\/\.test\(kv\) \? t\("That is a public key/.test(sp) && /-----BEGIN \[A-Z0-9 \]\*PRIVATE KEY-----/.test(sp),
      'an SSH key that is not a whole private key is said at the key field');
    check(/serverJustAdded === sv\.id && !sv\.hardened \? serverNextNote\(sv\)/.test(functionSource(sp, 'serverCard')),
      'a server that is secured already is not told to be secured next');
    check(/serverStep\(sv\) !== "access"\s*\? t\("Access works\. Next: secure it/.test(functionSource(sp, 'serverNextNote')),
      'the new-server note follows the card step once access is checked');
  }
  // Three Settings refusals were written in English, one of them as a toast.
  check(/\[\/\^offload_devices entry \(".\*\?"\) must be\//.test(app) && /\[\/\^throughput budget and WAN idle threshold/.test(app)
    && /\[\/\^offload_devices\/, offloadDevs\]/.test(app), 'the last English Settings refusals are translated and placed');
  // A stale save (412 STALE) was toasted in the daemon's English on every page.
  check(/error\.data\.code === "STALE"\) error\.message = t\("Something else saved this first/.test(functionSource(app, 'handleAuthAPIError')),
    'a stale save is said in the panel language');
  // The DNS strategy showed "" as Prefer IPv4 and could not go back to it.
  check(/const stratWords = \{ "": t\("Default \(the core decides\)"\)/.test(app) && /strat\.value = dnsState\.strategy \|\| "";/.test(app),
    'the DNS strategy offers and shows the unset default');
  // "Where does a domain go?" refused a pasted address in the daemon's English; it traces its host.
  {
    const dg = fs.readFileSync('web/dist/page-diagnostics.js', 'utf8');
    check(/d = new URL\(d\)\.hostname/.test(dg) && /d = d\.split\(c\)\[0\]/.test(dg)
      && /e\.message\.includes\("a valid domain is required"\) \? t\(/.test(dg), 'the domain trace takes a pasted address by its host');
  }
  // The move to the panel's HTTPS address accepted an echo of the nonce, which any server the name
  // leads to receives and can send back; it now needs the router's keyed answer.
  {
    const mv = functionSource(app, 'moveToHTTPS');
    check(/if \(!a\.url \|\| !a\.answer\) return false;/.test(mv) && /\(await r\.json\(\)\)\.a !== a\.answer\) return false;/.test(mv)
      && !/\.n !== a\.nonce/.test(mv), 'the HTTPS move needs the router\'s answer, not an echo of the nonce');
    const pa = fs.readFileSync('web/dist/page-api.js', 'utf8');
    check(/"Remove the certificate\? The panel goes back to plain http\. [^"]+"\), \{ danger: true, okLabel: t\("Remove"\) \}/.test(pa)
      && /"Switch HTTPS off\? The panel stays on plain HTTP\. [^"]+"\), \{ danger: true, okLabel: t\("Switch off"\) \}/.test(pa),
      'the panel HTTPS confirmations name their action instead of OK');
    // The router forgets the DuckDNS name and token, and deletes an own key: the question says so first.
    // A name from the name service is kept (tls/name-service.json), so its question does not.
    check(/modalConfirm\(service \? t\("Switch HTTPS off\? The panel stays on plain HTTP\."\)\s*: t\("[^"]*WayHop forgets the DuckDNS name and token/.test(pa)
      && /Remove the certificate\?[^"]*its key are deleted from the router/.test(pa),
      'switching the panel HTTPS off says what the router forgets');
    // The full backup carries the panel certificate and its key: the hint says so, and a restore says
    // whether the certificate came back.
    check(app.includes('t("The backup file contains your connection secrets (keys, passwords) and the panel certificate\'s key')
      && /if \(r\.panel_tls_available\) await loadChunk\("page-api"\)\.then\(\(\) => panelTLSRestoreAsk\(parsed\.panel_tls, r\.panel_tls_available\)/.test(app)
      && /p\.panel_tls === "restored"\) toast\(t\("The panel's HTTPS certificate was restored too\."\)/.test(pa)
      && /await modalConfirm\(t\("The backup also holds the panel's HTTPS certificate for \{0\}/.test(functionSource(pa, 'panelTLSRestoreAsk'))
      && /okLabel: t\("Restore the certificate"\)/.test(functionSource(pa, 'panelTLSRestoreAsk')), // "Put it back" is already another button's
      'the backup names the panel key and a restore offers the certificate before it puts it back');
    // A settings file with secrets holds the subscription links: they were dropped without a word. The
    // page asks first, and names what the daemon kept by the words of the page, not by config keys.
    check(/if \(r\.subscriptions_available\) await loadChunk\("page-api"\)\.then\(\(\) => subsRestoreAsk\(parsed, r\.subscriptions_available\)/.test(app)
      && /if \(!await modalConfirm\([^]*okLabel: t\("Add the links"\) \}\)\) return;[^]*api\.post\("\/api\/subscription\/restore", \{ subscription: file\.subscription, more_subscriptions: file\.more_subscriptions \}\)/.test(functionSource(pa, 'subsRestoreAsk')),
      'the subscription links of a settings file are offered, and added only on a yes');
    {
      const cfg = fs.readFileSync('internal/server/config.go', 'utf8'), from = app.indexOf('const secretNames = {'), names = app.slice(from, app.indexOf('};', from));
      const said = [...cfg.matchAll(/(?:note\(|append\((?:kept|secretsKept), )"([a-z_.]+)"/g)].map(m => m[1]);
      const raw = said.filter(k => !names.includes('"' + k + '":') && !names.includes(' ' + k + ':'));
      check(said.length > 15 && !raw.length, 'every setting an import keeps has a name on the page: ' + raw.join(', '));
    }
    // A certificate that ran out since the backup was made was left out in silence, and the card called
    // the file "everything" though the rest of Settings, the bot and the subscriptions are not in it.
    check(/r\.panel_tls_left_out \? " " \+ await loadChunk\("page-api"\)\.then\(\(\) => panelTLSLeftOut\(r\.panel_tls_left_out\)/.test(app)
      && /hcText\(r\.routing_mode_note\) : ""\) \+ noTLS, "ok"\)/.test(app)
      && /e\.code === "kept" \? t\(/.test(functionSource(pa, 'panelTLSLeftOut')) && /panelOwnSaid\(.*, e\.at\)/.test(functionSource(pa, 'panelTLSLeftOut')),
      'a restore says why the backup\'s certificate is not offered');
    check(!app.includes('Full backup (everything)') && (app.match(/notInFull\(\)/g) || []).length === 2
      && app.includes('t("Not in this file: the panel password, the other settings of this page'), 'the full backup says what it leaves out, on the card and before a restore');
    check(/telegram: t\("Telegram bot"\), panel_tls: t\("Panel HTTPS"\), listen:/.test(app) && /note\("telegram", /.test(fs.readFileSync('internal/server/config.go', 'utf8')),
      'an imported settings file names the bot and the panel HTTPS it did not bring');
    check(/row\.dataset\.of === of\) return;/.test(functionSource(app, 'paintKernelRow')) && /\|\| routingIsOff\(\);/.test(functionSource(app, 'paintKernelRow')) && /paintKernelRow\(\);/.test(functionSource(app, 'refreshApplyState')),
      'the kernel-routing row is read again when what is applied changes');
    check(/pattern: setup \? [^\n]*\n\s*title: setup \? t\("Letters, digits, dot, dash or underscore/.test(functionSource(app, 'showAuthGate')),
      'the first password screen says which user names fit');
    // Sign out also forgets the remembered sign-in (DELETE /api/auth/resume), even with a session that
    // ran out; the plain page drops its own before it moves to HTTPS; sign out everywhere else re-keys.
    check(/api\.post\("\/api\/auth\/logout", \{\}\); \} catch \{[^}]*\}\n\s*await fetch\("\/api\/auth\/resume", \{ method: "DELETE" \}\)/.test(functionSource(app, 'signOut'))
      && /await fetch\("\/api\/auth\/resume", \{ method: "DELETE" \}\)[^\n]*\n\s*location\.replace\(a\.url/.test(functionSource(app, 'moveToHTTPS'))
      && /if \(r\.csrf_token\) authCSRFToken = r\.csrf_token/.test(pa), 'signing out leaves no remembered sign-in behind');
    // Two tabs of one browser: the other tab signed in again, so this one's CSRF token is stale. The
    // refused save is sent once more with the current token, and only once.
    {
      const sent = [], context = vm.createContext({
        authCSRFToken: 'old', ensureAuthenticated: async () => { context.authCSRFToken = 'new'; },
        fetch: async (p, o) => { sent.push(o.headers); return { status: o.headers['X-WayHop-CSRF'] === context.accept ? 200 : 403 }; },
      });
      vm.runInContext(`${functionSource(app, 'authRequestHeaders')}; ${functionSource(app, 'signedInAgain')}; ${functionSource(app, 'fetchChange')};`, context);
      const save = async accept => {
        sent.length = 0; context.accept = accept; context.authCSRFToken = 'old';
        const r = await context.fetchChange('/api/config', { method: 'PUT', headers: context.authRequestHeaders({ 'If-Match': 'r1' }, true), body: '{}' });
        return r.status + ' ' + sent.map(h => h['X-WayHop-CSRF'] + '/' + h['If-Match']).join(' ');
      };
      const [stale, live, refused] = [await save('new'), await save('old'), await save('never')];
      check(stale === '200 old/r1 new/r1' && live === '200 old/r1' && refused === '403 old/r1 new/r1',
        'a save refused for a stale CSRF token is sent again once with the current one', [stale, live, refused].join(' | '));
      check((app.match(/await fetchChange\(p, \{/g) || []).length === 3, 'post, put and del all go through fetchChange');
      // The session ended: the request is sent once more after the sign-in it met. Not one a wrong password
      // was the answer to, not the sign-out, and not a change whose sign-in came much later.
      let clock = 0, gates = 0, took = 0;
      const answer = (status, code) => ({ status, clone() { return this; }, json: async () => ({ code }) });
      const ended = vm.createContext({ authCSRFToken: '', Date: { now: () => clock }, codes: [],
        ensureAuthenticated: async () => { gates++; clock += took; ended.authCSRFToken = 'new'; },
        fetch: async (p, o) => { sent.push(o.headers['X-WayHop-CSRF'] || '-'); return ended.codes.length ? answer(401, ended.codes.shift()) : answer(200); } });
      vm.runInContext(`${functionSource(app, 'authRequestHeaders')}; ${functionSource(app, 'signedInAgain')}; ${functionSource(app, 'fetchChange')};`, ended);
      const change = async (p, codes, ms) => { sent.length = 0; gates = 0; took = ms; ended.codes = codes; return (await ended.fetchChange(p, { headers: {} })).status + ' ' + sent.join() + ' ' + gates; };
      const over = [await change('/api/groups', ['AUTH_REQUIRED'], 5000), await change('/api/groups', ['AUTH_REQUIRED', 'AUTH_REQUIRED'], 5000),
        await change('/api/tokens', ['AUTH_INVALID_CREDENTIALS'], 0), await change('/api/auth/logout', ['AUTH_REQUIRED'], 0), await change('/api/groups', ['AUTH_REQUIRED'], 3600000)].join(' | ');
      check(over === '200 -,new 1 | 401 -,new 1 | 401 - 0 | 401 - 0 | 401 - 1', 'a request that met an ended session is sent once more after the sign-in', over);
      check(/return await signedInAgain\(r, Infinity\) \? fetch\(p, o\) : r;/.test(functionSource(app, 'fetchRead')) && /const r = await fetchRead\(p\);/.test(app), 'what a page reads is asked again after the sign-in');
      const asked = [], reads = vm.createContext({ signedInAgain: async () => true, fetch: async (p, o) => { asked.push(p + ' ' + JSON.stringify(o)); return {}; } });
      vm.runInContext(functionSource(app, 'fetchRead'), reads);
      await reads.fetchRead('/a'); await reads.fetchRead('/b', { cache: 'no-store' });
      check(asked.join(' | ') === '/a {"headers":{"x-wayhop-page":"1"}} | /a {"headers":{"x-wayhop-page":"1"}} | /b {"cache":"no-store","headers":{"x-wayhop-page":"1"}} | /b {"cache":"no-store","headers":{"x-wayhop-page":"1"}}',
        'every read says it is the panel\'s own page (the daemon refuses a check started by another website)', asked.join(' | '));
      check(/await waitForAuthentication\(\);\s*const r = await fetchRead\("\/api\/netdiag\/stream/.test(functionSource(diagnostics, 'runDiagStream')), 'a ping meets the sign-in form, not "authentication is required"');
      check(/if \(login\) \{ adv\.open = true; form\.el\.querySelector\("#f-user"\)\.focus\(\); \}/.test(connections) && /P\.auth_user_pass && !v\("f-user"\) && \(!saved \|\| P\.username\)/.test(connections),
        'an .ovpn without its login asks for it before it is added');
      check(!/\bfetch\(/.test(diagnostics) && /if \(!health\) rows\.appendChild\(row\(t\("How traffic is carried"\), t\("unknown"\)\)\);/.test(diagnostics), 'an answer that did not come is not read as a stopped core');
      const text = vm.createContext({ t: (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]) });
      vm.runInContext(`${functionSource(app, 'fmtDur')}; ${functionSource(app, 'setupWindowClosedText')}; ${functionSource(app, 'authErrorText')};`, text);
      check(text.authErrorText({ message: 'x', data: { code: 'AUTH_RATE_LIMITED', retry_after: 299 } }, 'F') === 'Too many attempts. Try again in 5 min.'
        && text.authErrorText({ message: 'invalid credentials', data: { code: 'AUTH_INVALID_CREDENTIALS' } }, 'F') === 'Wrong username or password.'
        && text.authErrorText({ message: 'x' }, 'F') === 'x', 'the sign-in form says how long the lockout lasts, in the reader\'s language');
    }
    // A download was a plain link: with a session that had ended it saved nothing and said nothing.
    {
      const saved = [], said = [];
      const env = vm.createContext({ URL: { createObjectURL: (b) => 'blob:' + b, revokeObjectURL() {} }, setTimeout() {}, location: { hostname: '[fd77::1]' }, waitForAuthentication: async () => {},
        document: { body: { appendChild() {} } }, el: (tag, a) => ({ ...a, click() { saved.push(a.href + ' ' + a.download); }, remove() {} }), toast: (m, k) => said.push(k + ' ' + m),
        handleAuthAPIError: (e) => e, apiErr: async () => new Error('refused'), fetchRead: async (p) => ({ ok: p === '/ok', blob: async () => p }) });
      vm.runInContext(functionSource(app, 'saveFile') + '; globalThis.run = saveFile;', env);
      const btn = {};
      await env.run(btn, '/ok', 'wayhop-backup'); await env.run(btn, '/no', 'wayhop-backup');
      check(saved.length === 1 && /^blob:\/ok wayhop-backup-fd771-\d{4}-\d\d-\d\d\.json$/.test(saved[0]) && said.join() === 'err refused' && btn.disabled === false,
        'a file is saved after the sign-in it met, or the refusal is said', saved.join('|') + ' ' + said.join());
      check(!fs.readdirSync('web/dist').filter((f) => f.endsWith('.js')).some((f) => /href: "\/api\//.test(fs.readFileSync('web/dist/' + f, 'utf8'))), 'no download is a bare link to the daemon');
      check(/if \(!parsed \|\| !\(parsed\.wayhop_backup > 0\)\)/.test(app) && /parsed\.ports && !parsed\.wayhop_backup\) \{[^\n]*This is a settings file/.test(app), 'a backup of another version is left to the daemon to name, and a settings file is told apart');
      const lives = [];
      const box = { children: [], appendChild() {} };
      const show = vm.createContext({ $: () => box, document: { getElementById: () => null, documentElement: { style: {} } }, errNode: (m) => m, t: (m) => m, setTimeout: (f, ms) => lives.push(ms),
        el: (tag, a, m) => ({ textContent: String(m), querySelector: () => null, appendChild() {}, remove() {} }) });
      vm.runInContext(functionSource(app, 'toast') + '; globalThis.run = toast;', show);
      show.run('Saved', 'ok'); show.run('x'.repeat(200), 'ok'); show.run('x'.repeat(2000), 'ok');
      check(lives.join() === '4200,12000,20000', 'a long message stays long enough to be read', lives.join());
      check(app.indexOf('t("Full backup (connections, groups, lists)")') < app.indexOf('t("Settings file (only this page)")'), 'the full backup comes before the settings file');
    }
    // "Remember this browser": asked at sign-in, used before the form is shown, managed in Settings.
    const gate = functionSource(app, 'showAuthGate'), ens = functionSource(app, 'ensureAuthenticated');
    check(/addEventListener\("focus", onReturn\)/.test(gate) && /removeEventListener\("focus", onReturn\)/.test(gate) && /if \(now\.passwordless \|\| \(now\.authenticated && now\.csrf_token\)\)/.test(gate),
      'the sign-in form goes when another tab has signed in');
    check(/t\("Remember this browser for 30 days"\)/.test(gate) && /password: password\.value, remember: remember\.checked/.test(gate)
      && ens.indexOf('"/api/auth/resume"') > 0 && ens.indexOf('"/api/auth/resume"') < ens.indexOf('showAuthGate(status)'),
      'a remembered browser is let in before the sign-in form');
    check(/danger: true, okLabel: t\("Forget"\)/.test(pa) && /if \(b\.current\) location\.reload\(\)/.test(pa)
      && /"\/api\/auth\/signout-others"/.test(pa), 'remembered browsers can be forgotten one by one and all at once');
    // What the daemon refuses in Panel access and at sign-in is said in the reader's language: "invalid
    // credentials" was the first thing a Russian panel answered. The patterns are held against the Go text.
    const said = new Function('t', 'setupWindowClosedText', 'fmtDur', functionSource(app, 'authErrorText') + '; return authErrorText;')((s) => 't:' + s, () => 'closed', String);
    check(said({ data: { code: 'AUTH_INVALID_CREDENTIALS' }, message: 'invalid credentials' }, 'f') === 't:Wrong username or password.'
      && said({ data: { retry_after: 60 }, message: 'too many login attempts; try again later' }, 'f').startsWith('t:Too many attempts.')
      && said(null, 'f') === 'f' && /minlength: setup \? "12" : "0"/.test(gate) && /pattern: setup \?/.test(gate),
      'the sign-in form says a refusal in the reader\'s language');
    // A phone writes "Admin" for "admin" and a space after a suggestion; five refusals lock sign-in for five minutes.
    const nameInputs = (app + pa).match(/autocomplete: "username"[^\n]*/g) || [];
    check(nameInputs.length === 3 && nameInputs.every(s => /autocapitalize: "none", spellcheck: "false"/.test(s)), 'a phone does not capitalise the user name', nameInputs.length);
    check(/secretInput\("", "", t\("Password"\)\)/.test(gate) && /passwordRow, caps\)/.test(gate) && /getModifierState\("CapsLock"\) \? t\("Caps Lock is on\."\) : ""/.test(gate),
      'the sign-in form can show the password and says when Caps Lock is on');
    check(/authUser = authenticated\.principal/.test(gate) && /authUser = back\.principal/.test(ens), 'the next sign-in form is filled with the stored name, not with what was typed');
    const weak = new Function('t', functionSource(app, 'newPasswordProblem') + '; return newPasswordProblem;')(s => s);
    check(weak('') === 'Enter a new password.' && weak('short') === 'Use at least 12 characters.' && weak('eleven char') === 'Use at least 12 characters.'
      && weak('dummy-long-pass ') === 'No spaces at the start or end.' && weak('я'.repeat(129)) === 'Use at most 256 characters.' && weak('шестьпарольк') === '' && weak('dummy long pass') === '',
      'a new password is judged as the daemon does');
    check(/newPasswordProblem\(password\.value\)/.test(gate) && (pa.match(/newPasswordProblem\(/g) || []).length === 2 && (pa.match(/usernameProblem\(user\.value\)/g) || []).length === 2,
      'each form that sets a password says what is wrong with it before sending it');
    const kinds = [];
    new Function('ERR_KINDS', 'L', pa.slice(pa.indexOf('ERR_KINDS.unshift('), pa.indexOf(']);', pa.indexOf('ERR_KINDS.unshift(')) + 3))({ unshift: (...k) => kinds.push(...k) }, (s) => s);
    const goText = ['internal/server/auth.go', 'internal/server/apitoken.go', 'internal/config/config.go']
      .map((f) => fs.readFileSync(f, 'utf8')).join('\n');
    check(kinds.length === 4 && ['the current password is not correct', 'too many attempts; try again in', 'must be a name under', 'is not a DuckDNS token']
      .every((s) => goText.includes(s)) && ['the current password is not correct', 'too many attempts; try again in 60 s', 'panel_tls.acme.domain "foo" must be a name under duckdns.org',
        'panel_tls.acme.token is not a DuckDNS token (36 characters)'].every((s, i) => kinds.findIndex(([re]) => re.test(s)) === i),
      'the refusals of the Panel access forms are translated');
    check(!/toLocale(?:Date|Time)?String\(\)/.test(pa), 'dates in Panel access follow the panel\'s language, not the browser\'s');
    check((pa.match(/shownLabel\((?:t\("DuckDNS (?:name|token)"\)|label)\)/g) || []).length === 3, 'the fields of the panel certificate say what goes into them');
    // An own certificate: every refusal the daemon sends has its sentence, and a picked file is read
    // whatever Windows made of it.
    {
      const codes = [...fs.readFileSync('internal/server/panelowncert.go', 'utf8').matchAll(/ownRefusal\((?:"\w+"|f\.field), "(\w+)"/g)].map((m) => m[1]);
      const said = pa.slice(pa.indexOf('const PANEL_OWN_REFUSALS'), pa.indexOf('const PANEL_OWN_CONFLICTS'));
      check(codes.length > 10 && codes.every((c) => said.includes('\n  ' + c + ': "')), 'every refusal of an own certificate has its sentence', codes.filter((c) => !said.includes('\n  ' + c + ': "')).join());
      // A router whose clock stood still refused a good certificate as "valid only from" a day long past.
      const day = 86400000, at = (d) => new Date(Date.now() + d * day).toISOString(), own = new Function('t', 'lang', said + functionSource(pa, 'panelOwnSaid') + functionSource(pa, 'routerDateWrong') + '; return panelOwnSaid;')(
        (s, a) => s.replace('{0}', a), () => 'en');
      const clock = (code, d) => /check the router's date/.test(own(code, at(d)));
      check(clock('not_yet', -5) && !clock('not_yet', 5) && clock('expired', 5) && !clock('expired', -5) && !clock('expiring', 0.5) && !/router/.test(own('expired')) && own('nothing') === '',
        'a certificate refused by the router\'s wrong clock says so', own('not_yet', at(-5)));
      const read = new Function('btoa', 'TextDecoder', functionSource(pa, 'pemFileText') + '; return pemFileText;')(btoa, TextDecoder);
      const pem = '-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n', u16 = Buffer.from('\ufeff' + pem, 'utf16le');
      const der = (...head) => new Uint8Array([0x30, 0x82, 1, 0, ...head, ...new Array(80).fill(7)]);
      const kind = (b) => { const m = /^-----BEGIN ([A-Z ]+)-----\n([\s\S]+)\n-----END \1-----\n$/.exec(read(b)); return m && Buffer.from(m[2], 'base64').equals(Buffer.from(b)) && !/.{65}/.test(m[2]) && m[1]; };
      check(read(new Uint8Array(Buffer.from(pem))) === pem && read(new Uint8Array(u16)) === pem && read(new Uint8Array(u16.swap16())) === pem, 'a certificate file saved as UTF-16 is read');
      check(kind(der(0x30, 0x82)) === 'CERTIFICATE' && kind(der(2, 1, 0)) === 'PRIVATE KEY' && kind(new Uint8Array([0x30, 0x77, 2, 1, 1, 4, 32])) === 'PRIVATE KEY'
        && read(der(2, 1, 3)) === '', 'a binary certificate or key is read, a .pfx is told apart');
    }
    // How an update of WayHop ended was one English sentence with an exit code in it, on every panel.
    {
      const page = fs.readFileSync('web/dist/page-updater.js', 'utf8'), ru = JSON.parse(fs.readFileSync('web/i18n/ru.json', 'utf8'));
      const say = (s, ...a) => (ru[s] || s).replace(/\{(\d)\}/g, (_, n) => a[n]);
      const words = new Function('t', functionSource(app, 'usedByText') + functionSource(page, 'updWords') + '; return updWords;')(say);
      const show = new Function('el', 't', 'updWords', functionSource(page, 'updLastUpdate') + '; return updLastUpdate;')(
        (tag, a, ...kids) => tag + '(' + kids.flat().filter(Boolean).join('|') + ')', say, words);
      const failed = { last_update_note: 'The update to 0.5.8 failed.', last_update: { reason: 'the package manager exited 1' }, last_update_log: ['ERROR: IO error'],
        last_update_words: [{ tpl: 'The update to {0} failed at {1}.', args: ['0.5.8', '12:00'] }, { tpl: 'The previous version was put back.' }] };
      const said = show(failed);
      check(/0\.5\.8.*12:00/.test(said) && !/The (update|previous)/.test(said) && /details\(.*exited 1.*ERROR: IO error/.test(said), 'how an update ended is said in the panel\'s language, with the log under it', said);
      // Why the look for a new version failed was English on every panel: "UPDATE CHECK FAILED: NAME NOT RESOLVED".
      const why = words([{ tpl: 'Still needs sing-box: {0}. It is not running, so the traffic handed to it goes nowhere. Install sing-box, or switch off what needs it, then Apply.', args: ['Home, encrypted DNS (one, two)'] }]);
      check(/^Без sing-box не работает: Home, шифрованный DNS \(one, two\)\. /.test(why) && words(undefined) === '', 'the daemon\'s sentences and the names in them are said in the panel\'s language', why);
      const selfRow = functionSource(page, 'selfUpdateRow');
      check(/const errLabel = s\.error \? t\("Check failed"\) : "";/.test(selfRow) && /if \(s\.error_summary\) p\.vbox\.appendChild\(.*t\(s\.error_summary\)\)\);/.test(selfRow)
        && /updWords\(s\.error_hint_words\) \|\| s\.error_hint/.test(selfRow) && /updWords\(s\.no_channel_words\)/.test(selfRow), 'why the check failed stands under the row, not in the pill');
      // The page came back while the package manager was still at work, said nothing and offered the update again.
      const timers = [], pills = [], box = () => ({ innerHTML: 'old', kids: [], appendChild(n) { this.kids.push(n); } });
      const under = new Function('statusPill', 'el', 't', 'setTimeout', 'clearTimeout', 'paintUpdVerdict', 'const UPD_UNDER_WAY = "";' + functionSource(page, 'updSelfUnderWay') + '; return updSelfUnderWay;')(
        (k, s) => { pills.push(s); return s; }, (tag, a, s) => s, (s) => s, (f, ms) => timers.push([f, ms]), () => {}, () => {});
      const p = { state: box(), acts: box(), vbox: box(), item: { isConnected: true } }; let asked = 0;
      const rec = { check: () => { asked++; return { then() {} }; } };
      under(p, rec, { current: '0.5.7' }); timers[0][0](); p.item.isConnected = false; timers[0][0]();
      check(p.acts.innerHTML === '' && !p.acts.kids.length && pills[0] === 'Updating…' && rec.underWay === '0.5.7' && asked === 1 && timers[0][1] === 3000,
        'an update under way is said, offers no second one and is asked about until it ends');
      const row = functionSource(page, 'selfUpdateRow');
      // The page reloaded at the old daemon's last answer and left the browser's own error page.
      const seen = [], follow = (recs) => new Function('updRows', 'updReconnect', functionSource(page, 'updFollowSelf') + '; return updFollowSelf;')(recs, () => seen.push('overlay'))();
      await follow(new Map([['wayhop', { check: async function () { seen.push('row'); this.underWay = '0.5.7'; } }]]));
      await follow(new Map([['wayhop', { check: async () => { seen.push('no supervisor'); } }]]));
      check(seen.join() === 'row,no supervisor,overlay' && /if \(r\.restarting\) await updFollowSelf\(\);/.test(functionSource(page, 'selfUpdate')), 'the page stays while the old daemon still answers', seen.join());
      check(row.indexOf('if (s.update_pending) { updSelfUnderWay(p, rec, s); return; }') > 0 && row.indexOf('s.update_pending') < row.indexOf('s.native_managed')
        && /rec\.underWay && s\.current !== rec\.underWay && !openEdits\(\)\) \{ location\.reload\(\)/.test(row) && /rec\.underWay && isNetworkError\(e\)\) \{ updReconnect\(\)/.test(row)
        && /showReconnect\(t\("The new version may not have started/.test(functionSource(page, 'updReconnect')),
        'the row waits for the update, through the restart');
      check(show({ last_update_note: 'As sent.' }) === 'div(span(As sent.))' && page.split('updLastUpdate(s)').length === 4, 'both kinds of install show it', show({ last_update_note: 'As sent.' }));
    }
    // Firefox lets letters into a number field, which then reads as empty: a mistyped MTU became "automatic".
    {
      const typed = [], doc = { execCommand: (c, _, s) => typed.push(c + ' ' + s) };
      const digitsOnly = new Function('document', functionSource(app, 'digitsOnly') + '; return digitsOnly;')(doc);
      const stopped = (data, type = 'number') => { let n = 0; digitsOnly({ target: { type }, data, preventDefault: () => n++ }); return n === 1; };
      check(!stopped('5') && !stopped(null) && !stopped('x', 'text') && ['x', 'e', '-', '.', '14x0'].every((s) => stopped(s)) && typed.length === 0,
        'a number field takes digits only');
      check(stopped(' 1420 ') && stopped('\u06f1\u06f9') && stopped('\u0668') && typed.join() === 'insertText 1420,insertText 19,insertText 8',
        'a pasted number with spaces and Persian or Arabic digits go in as digits');
      check(/document\.addEventListener\("beforeinput", digitsOnly\)/.test(app), 'the number field rule holds on every page');
    }
    // One lost answer ended the questions, and "Getting the certificate" stayed on the page for good.
    {
      const timers = [], none = () => ({});
      const status = new Function('el', 't', 'lang', 'api', 'setTimeout', functionSource(pa, 'panelHTTPSStatus') + '; return panelHTTPSStatus;')(
        none, (s) => s, () => 'en', { get: () => Promise.reject(new Error('lost')) }, (f) => timers.push(f));
      status({ isConnected: true, replaceChildren: none }, { mode: 'acme', renewal: { working: true } }, 0);
      timers.shift()();
      await new Promise((r) => setImmediate(r));
      check(timers.length === 1, 'the certificate status keeps asking after a lost answer');
    }
    // A subscription names its connections, and one word of 500 letters made these pages scroll sideways.
    check(/class: "name", style: "overflow-wrap:anywhere"/.test(fs.readFileSync('web/dist/page-routing.js', 'utf8'))
      && (fs.readFileSync('web/dist/page-diagnostics.js', 'utf8').match(/"diag-now-v", style: "overflow-wrap:anywhere"/g) || []).length === 2
      && (fs.readFileSync('web/dist/page-updater.js', 'utf8').match(/"(?:upd-verdict-s|hint upd-usage)", style: "overflow-wrap:anywhere"/g) || []).length === 3,
      'a name of one long word stays inside its box');
    // The card said "about a minute" for good after Save, whatever DuckDNS answered, and "Renew now"
    // toasted an error for an empty answer.
    // el() had an "html" property that wrote innerHTML. Nothing used it, and every name, link and log
    // line in the panel comes from a server or a subscription: no builder may take markup.
    check(!/innerHTML/.test(functionSource(app, 'el')), 'el() takes no markup');
    {
      const why = new Function('t', functionSource(pa, 'panelFilesReason') + '; return panelFilesReason;')((s, a) => s.replace('{0}', a));
      const said = [['panel certificate key: stat /etc/wayhop/tls/own-key.pem: no such file or directory', 'there is no file /etc/wayhop/tls/own-key.pem'],
        ['panel certificate a / b: tls: failed to find any PEM data in certificate input', 'the certificate file is damaged'], ['panel certificate a / b: x509: malformed certificate', 'the certificate file is damaged'],
        ['panel certificate a / b: tls: failed to find any PEM data in key input', 'the key file is damaged'], ['panel certificate a / b: tls: failed to parse private key', 'the key file is damaged'],
        ['panel certificate a / b: tls: private key does not match public key', 'the key belongs to another certificate'], ['open x: permission denied', 'open x: permission denied']];
      check(said.every(([raw, words]) => why(raw) === words), 'why the certificate files cannot be used is said in plain words', said.map(([raw]) => why(raw)).join(' | '));
      let shown = [];
      const el2 = (tag, a, ...kids) => ({ a, text: kids.join('') });
      const status = new Function('el', 't', 'lang', 'panelFilesReason', functionSource(pa, 'panelHTTPSStatus') + '; return panelHTTPSStatus;')(el2, (s, a) => s.replace('{0}', a), () => 'en', why);
      const say = (v) => { status({ replaceChildren: (...n) => { shown = n; } }, v, 0); return shown.map((n) => n.text).join('|'); };
      const own = say({ mode: 'own', problem: 'unreadable', problem_detail: said[3][0] });
      check(/cannot be used \(the key file is damaged\)\. Add the certificate and its key again below\.$/.test(own), 'and what to do about it', own);
      check(!/again below/.test(say({ mode: 'files', problem: 'unreadable', problem_detail: said[3][0] })), 'not where there is no form to add them in');
      const kept = say({ mode: 'files', names: ['h'], problem: 'not_reloaded', problem_detail: said[5][0] });
      check(/changed and cannot be used \(the key belongs to another certificate\)\. The certificate loaded before works until/.test(kept), 'files that went bad under a running WayHop are told of before a restart loses HTTPS', kept);
    }
    const st = functionSource(pa, 'panelHTTPSStatus');
    check(/rn\.working \|\| !carries\.length && !rn\.last_error/.test(st) && /box\.isConnected\) api\.get\("\/api\/panel\/tls"\)/.test(st)
      && /duckdns update rejected/.test(functionSource(pa, 'panelHTTPSReason')), 'the HTTPS card follows the attempt and names the usual reasons');
  }
  // The daemon's refusals in the panel's language (page-errors.js). Every text there is compiled the way
  // the panel compiles it and run against what the Go source can send, so a refusal reworded in Go fails
  // here instead of quietly going back to English.
  {
    const app = fs.readFileSync('web/dist/app.js', 'utf8'), words = fs.readFileSync('web/dist/page-errors.js', 'utf8');
    const fill = (s, ...a) => s.replace(/\{(\d)\}/g, (_, n) => a[n]);
    const kinds = new Function('t', 'L', 'nameOf', 'state', app.slice(app.indexOf('const ERR_KINDS = ['), app.indexOf('function errHuman(')) + '; return ERR_KINDS;')(
      fill, (s) => s, (s) => s, {});
    const appKinds = kinds.length;
    const rows = new Function('t', 'L', 'nameOf', 'rlNameOf', 'ERR_KINDS', words + '\nreturn REFUSALS;')(fill, (s) => s, (s) => s, () => '', kinds);
    // What was not saved says why: five refusals left the reason out, and a read-only disk was "check that it is not full".
    const saidOf = (s) => { const k = kinds.find(([re]) => re.test(s)); return typeof k[1] === 'function' ? k[1](s.match(k[0])) : k[1]; };
    const unsaved = rows.find((r) => r[0].startsWith('The change could not be saved on the router.')).slice(1);
    const wrong = unsaved.filter((s) => !/ $/.test(s) || !/read-only now/.test(saidOf(s + 'read-only file system'))
      || !/storage is full/.test(saidOf(s + 'write x: no space left on device')) || !/could not be saved on the router/.test(saidOf(s + 'input/output error')));
    check(unsaved.length > 10 && !wrong.length, 'a save that failed names a full disk and a read-only one apart', wrong.join(' | '));
    // goSaid: every string expression of the daemon as it could arrive: a joined "a" + x + "b" as one text,
    // with "abc" for x and for a %s, "\"abc\"" for a %q and 5 for a %d.
    const joined = (code) => {
      const c = code.trim();
      if (!/^\+[^;{}]*\+$|^\+$/.test(c)) return null;
      let depth = 0;
      for (const ch of c) { if (ch === '(') depth++; if (ch === ')' && --depth < 0) return null; if (ch === ',' && !depth) return null; }
      return depth ? null : c === '+' ? '' : 'abc';
    };
    const goSaid = [];
    const readGo = (d) => {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        const p = `${d}/${e.name}`;
        if (e.isDirectory()) { readGo(p); continue; }
        if (!p.endsWith('.go') || p.endsWith('_test.go')) continue;
        let text = null, code = '';
        const end = () => { if (text !== null) goSaid.push(text + (/^\s*\+/.test(code) ? 'abc' : '')); text = null; };
        for (const [tok] of fs.readFileSync(p, 'utf8').matchAll(/\/\/[^\n]*|\/\*[\s\S]*?\*\/|"(?:\\.|[^"\\\n])*"|`[^`]*`|'(?:\\.|[^'\\\n])+'|[^"'`/]+|./g)) {
          if (/^\/[/*]/.test(tok)) continue;
          if (!/^["`]/.test(tok)) { code += tok; continue; }
          const raw = tok[0] === '`' ? tok.slice(1, -1) : tok.slice(1, -1).replace(/\\(u[0-9a-fA-F]{4}|.)/g, (_, x) => ({ n: '\n', t: '\t' })[x] || (x[0] === 'u' ? String.fromCharCode(parseInt(x.slice(1), 16)) : x));
          const s = raw.replace(/%[+#]?[a-z%]/g, (v) => ({ '%q': '"abc"', '%d': '5', '%%': '%' })[v] || 'abc');
          const glue = text === null ? null : joined(code);
          if (glue === null) { end(); text = (/[\w)\]]\s*\+\s*$/.test(code) ? 'abc' : '') + s; } else text += glue + s;
          code = '';
        }
        end();
      }
    };
    readGo('internal');
    const lost = [], shadowed = [], unfilled = [];
    for (const [say, ...texts] of rows) {
      for (const text of texts) {
        const piece = text.replace(/…$/, '').split(/\{\d\}/).sort((a, b) => b.length - a.length)[0];
        const re = kinds.find(([, f]) => f.of === text)[0];
        const sent = goSaid.filter((s) => s.includes(piece) && re.test(s));
        if (!sent.length) lost.push(text);
        else if (!sent.some((s) => { const hit = kinds.find(([r]) => r.test(s)); return typeof hit[1] === 'function' && hit[1].of === text; })) shadowed.push(text);
        if ([...say.matchAll(/\{\d\}/g)].some(([n]) => !text.includes(n))) unfilled.push(text);
      }
    }
    check(rows.length > 100 && kinds.length > appKinds + 200 && goSaid.length > 5000, 'the refusals and the daemon\'s texts are read', `${rows.length} ${kinds.length} ${goSaid.length}`);
    check(!lost.length, 'every refusal page-errors.js translates is one the daemon sends', lost.join(' | '));
    check(!shadowed.length, 'no general rule answers before a refusal\'s own sentence', shadowed.join(' | '));
    // A value ends at its quotation mark: a longer text that only begins and ends like a refusal is another one.
    const answer = (s) => { const hit = kinds.find(([re]) => re.test(s)); return hit ? (typeof hit[1] === 'function' ? hit[1](s.match(hit[0])) : hit[1]) : ''; };
    check(answer('rule "lan": source interface "br-guest" not found') === '' && /«nl».*203\.0\.113\.1|203\.0\.113\.1.*«nl»/.test(answer('endpoint "nl": "nl" also reaches server 203.0.113.1 through provider channels; one route')),
      'a refusal\'s value does not run into the words after it', answer('rule "lan": source interface "br-guest" not found') + ' | ' + answer('endpoint "nl": "nl" also reaches server 203.0.113.1 through provider channels; one route'));
    check(!unfilled.length, 'a sentence about a refusal uses only values the daemon names', unfilled.join(' | '));
    // Every broken reference the validator names has its sentence: they block every Apply until fixed.
    const refs = goSaid.filter((s) => /^(?:group|rule|routing list|endpoint|dns server) "abc": .*(?:does not resolve|is disabled|targets a disabled endpoint)$/.test(s));
    check(refs.length >= 12 && refs.every((s) => answer(s)), 'every broken reference has its sentence', refs.length + ' ' + refs.filter((s) => !answer(s)).join(' | '));
    check(answer('tv now has the address 10.77.0.55, and this list knows it at 10.77.0.10')
      === 'tv now has the address 10.77.0.55, but this list knows it at 10.77.0.10. Enter the new address in the device group, then apply.'
      && /errNode\(say\)/.test(functionSource(app, 'paintRoutingStatus')),
      'a routing list says in words which device moved, and where', answer('tv now has the address 10.77.0.55, and this list knows it at 10.77.0.10'));
    // A list whose source is down works on with its copy, and without a core nobody counts for a list the
    // router itself carries: neither is an error or "nothing yet".
    const srcSaid = functionSource(app, 'paintRowStates') + functionSource(app, 'paintRoutingStatus'), matched = functionSource(app, 'paintRoutingTraffic');
    check(/toggle\("src-err", dead \|\| !s\.ok && !s\.kept\)/.test(srcSaid) && /if \(s\.kept\) e\.appendChild/.test(srcSaid)
      && matched.indexOf('if (idle && !d.demo && !kn)') > 0 && matched.indexOf('if (idle && !d.demo && !kn)') < matched.indexOf('t("nothing yet")'),
      'a list that works on its copy, or that the router carries without a core, is not shown as failing or idle');
    // The failure card of an Apply and of the routing switch: whatever the daemon answers there has its
    // sentence. Left out are the answers the panel gives its own card to, by their code, and what no
    // caller of the panel shows.
    const ownCard = /applyCode(Busy|RevStale|AckRequired|Blocked|RoutingOff|WindowChanged|RollbackOutstanding)\b/;
    const unsaid = [], ruWords = JSON.parse(fs.readFileSync('web/i18n/ru.json', 'utf8'));
    for (const f of ['apply', 'applyoff', 'routingswitch']) {
      const src = fs.readFileSync(`internal/server/${f}.go`, 'utf8');
      for (const [block] of src.matchAll(/applyError\{Status:[\s\S]*?\n\t*(?:\}|[^\n]*\}\n)/g)) {
        if (ownCard.test(block)) continue;
        for (const [, text] of block.matchAll(/(?:Message|Remedy):\s*"((?:[^"\\]|\\.)*)"/g)) if (!/ $/.test(text) && !answer(text) && !(text in ruWords)) unsaid.push(text);
      }
    }
    check(!unsaid.length, 'the failure card says every refusal of an Apply and of the routing switch in the panel\'s language', unsaid.join(' | '));
    check(answer('the sing-box core could not be applied; the previous configuration was restored') === 'Not applied: sing-box core.'
      && answer('the kernel routing plane could not be applied; routing stays off') === 'Not applied: kernel routing plane.'
      && /errNode\(msg\)/.test(functionSource(app, 'showApplyError')),
      'the failure card names the step that did not apply, in words', answer('the sing-box core could not be applied; the previous configuration was restored'));
    // The fence takes a daemon text that is a dictionary key out of the initial dictionary, where other pages need it.
    const keys = new Set(fs.readdirSync('web/i18n').filter((f) => f !== 'langs.json').flatMap((f) => Object.keys(JSON.parse(fs.readFileSync(`web/i18n/${f}`, 'utf8')))));
    const taken = rows.flatMap(([say, ...texts]) => texts.filter((x) => x !== say && keys.has(x)));
    check(!taken.length, 'no daemon text in page-errors.js is a dictionary key of its own', taken.join(' | '));
    // The words come with the first refusal, are not waited for longer than 2 s, and no shown error waits for them.
    const wait = new Function('loadChunk', 'setTimeout', functionSource(app, 'errWords') + functionSource(app, 'apiErr') + '; return { errWords, apiErr };');
    const asked = [], refusal = (status) => ({ status, statusText: 'x', json: async () => ({ error: 'no' }) });
    const stuck = wait((n) => { asked.push(n); return new Promise(() => {}); }, (f, ms) => { if (ms === 2000) f(); });
    const said = await stuck.apiErr(refusal(409));
    const gone = await wait(() => Promise.reject(new Error('gone')), () => {}).apiErr(refusal(400));
    await stuck.apiErr(refusal(401));
    check(said.message === 'no' && said.status === 409 && gone.message === 'no' && asked.join() === 'page-errors', 'a refusal loads its words once, and is said without them when they do not come');
    let put = null, arrive;
    const env = {};
    const node = new Function('t', 'hcText', 'errHuman', 'el', 'errWords', 'env', `with (env) { ${functionSource(app, 'errNode')}; return errNode; }`)(
      (s) => s, (s) => s, (s) => (env.REFUSALS ? { text: 'said', raw: s } : null), (tag, a, ...kids) => ({ tag, kids, replaceWith: (n) => { put = n; } }), () => ({ then: (f) => { arrive = f; } }), env);
    const first = node('raw text');
    arrive();
    const nothing = put;
    env.REFUSALS = [];
    arrive();
    check(first.kids[0] === 'raw text' && nothing === null && put.kids[0].kids[0] === 'said', 'an error stands as it came until its words arrive, then is said in them');
  }
}

// Names come from subscriptions and devices: none of them finds something of JavaScript's own in the
// dictionary, is filled in as a placeholder, or is translated where it is marked as a name.
{
  const words = { Down: 'Не работает', '«{0}» goes through «{1}»': '«{0}» идёт через «{1}»', '{0} of {1}': '{0} из {1}|{0} из {1}' };
  const own = app.match(/^const DICTS = [\s\S]*?\n(?=\n)/m)[0];
  const env = new Function('window', 'lang', 'pluralIndex', 'NodeFilter', 'document', 'i18nUserNames',
    `${own}${app.match(/^const i18nIsName = .*$/m)[0]}\n${functionSource(app, 't')}\n${functionSource(app, 'tn')}\n${functionSource(app, 'i18nApply')}; return { t, tn, i18nApply };`);
  const text = (nodeValue, name) => ({ nodeValue, parentElement: { closest: () => (name ? {} : null) } });
  const nodes = [text('Down', true), text('Down', false), text(' constructor ', false)];
  const { t, tn, i18nApply } = env({ WR_DICTS: { ru: words } }, () => 'ru', () => 0, { SHOW_TEXT: 4 },
    { createTreeWalker: () => { let i = 0; return { nextNode: () => nodes[i++] || null }; } }, () => null);
  const odd = ['constructor', '__proto__', 'toString', 'hasOwnProperty'].filter((n) => t(n) !== n);
  check(!odd.length, 'a name that is also a property of every object is shown as it is', odd.join(', '));
  check(t('«{0}» goes through «{1}»', 'A{1}', '$& $1') === '«A{1}» идёт через «$& $1»' && tn('{0} of {1}', 1, '{0}') === '1 из {0}',
    'a name with a placeholder or a replacement pattern in it is put in as it is', t('«{0}» goes through «{1}»', 'A{1}', '$& $1'));
  i18nApply({ querySelectorAll: () => [] });
  check(nodes.map((n) => n.nodeValue).join('|') === 'Down|Не работает| constructor ', 'a text marked as a name is not translated', nodes.map((n) => n.nodeValue).join('|'));
}

// Updating a connection from a new file: the preview says what changes without a key, a problem or an
// unchanged file leaves nothing to press, and Update saves the text that was previewed at its revision.
{
  const text = (n) => (n == null ? '' : typeof n !== 'object' ? String(n) : (n.children || []).map(text).join(''));
  const show = new Function('t', 'el', 'errNode', 'redactSecrets', 'hostPort', functionSource(connections, 'updatePreview') + '\nreturn updatePreview;')(
    (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]), tinyEl, (s) => 'said:' + s, (s) => s, new Function(functionSource(app, 'hostPort') + '\nreturn hostPort;')());
  const pre = (o) => Object.assign({ was: { protocol: 'amneziawg', server: '192.0.2.10', port: 51820 }, now: { protocol: 'amneziawg', server: '2001:db8::7', port: 443 },
    new_keys: true, changed: ['MTU'], kept: [], same_server: [], unchanged: false }, o);
  const said = text(show(pre({ kept: ['pin'], same_server: ['<b>Other</b>'] })));
  check(said.includes('192.0.2.10:51820 → [2001:db8::7]:443') && said.includes('Keys: new') && said.includes('Also changes: MTU')
    && said.includes('pinned stays') && said.includes('<b>Other</b>') && said.includes('are overwritten'), 'an update preview names the addresses, the keys, the settings and what stays', said);
  check(text(show(pre({ now: { protocol: 'vless', server: '192.0.2.10', port: 51820 } }))).includes('AMNEZIAWG 192.0.2.10:51820 → VLESS 192.0.2.10:51820'), 'another protocol is named even at the same address');
  const bad = text(show(pre({ problem: 'no core' })));
  check(bad.includes('said:no core') && !bad.includes('are overwritten'), 'a refused update says why and promises nothing', bad);
  check(text(show(pre({ unchanged: true }))).includes('nothing to update'), 'the same file has nothing to update');
  const src = functionSource(connections, 'openUpdateFrom');
  check(/go\.disabled = !!\(pre\.problem \|\| pre\.unchanged\);/.test(src) && /if \(mine !== gen\) return;\s*shown = \{ text, pre \};/.test(src),
    'only the newest preview, with nothing against it, can be saved');
  check(/api\.post\(path, \{ link: text \}, \{ "If-Match": pre\.rev \}\)/.test(src) && /undoUpdate\(snap, saved\.rev\)/.test(src),
    'an update saves the previewed text at the previewed revision, and Undo follows');
  check(/isExternal \|\| e\.engine === "byedpi" \? null\s*: el\("button"[^\n]*openUpdateFrom\(e\)/.test(functionSource(connections, 'exitPanelFor')),
    "a router's own tunnel and ByeDPI have no update from a file");
}

// Importing several files: read one after the other, one that is already here cannot be ticked, one that
// cannot be read is named and does not stop the rest, and what is ticked goes in one save with its group.
{
  const text = (n) => (n == null ? '' : Array.isArray(n) ? n.map(text).join('') : typeof n !== 'object' ? String(n) : (n.textContent || '') + (n.children || []).map(text).join(''));
  const fill = (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]);
  const posts = [], saved = [], toasts = [];
  let reading = 0, most = 0;
  const api = { post: async (p, body) => {
    posts.push([p, body]);
    if (p === '/api/endpoints/bulk') return { added: 2, ids: ['x', 'x-2'], group: 'grp-eu' };
    if (body.text === 'bad') throw Object.assign(new Error('unsupported PrivateKey'), { status: 400 });
    if (/^ovpn/.test(body.text)) return { endpoints: [{ id: body.text, name: body.text, protocol: 'openvpn', server: '192.0.2.1', port: 1, params: { auth_user_pass: true, ca: 'c', ...(body.text === 'ovpn-own' && { username: 'own', password: 'pw' }) } }], have: [''], errors: [], notes: [] };
    return { endpoints: [{ id: 'x', name: 'N' + body.text, protocol: 'wireguard', server: '192.0.2.1', port: 1 }], have: [body.text === 'mine' ? 'Home' : ''], errors: [], notes: [] };
  } };
  const boxes = (sel, root) => { const out = []; walk(root, (n) => { if (n.attrs && 'data-subpick' in n.attrs && !(sel.includes(':checked') && !n.checked) && !(sel.includes(':not(:disabled)') && n.disabled)) out.push(n); }); return out.map((n) => Object.assign(n, { value: n.attrs.value })); };
  const node = (tag, attrs, ...kids) => { const n = tinyEl(tag, attrs, ...kids); n.removeAttribute = (k) => { delete n.attrs[k]; }; n.focus = () => {}; if (tag === 'select') n.value = kids[0].attrs.value; return n; };
  const make = new Function('t', 'tn', 'el', '$$', 'api', 'toast', 'redactSecrets', 'hostPort', 'checkFields', 'fieldFromServer', 'friendlyImportError', 'skippedLines', 'fReveal',
    connections.match(/const IMPORT_FILE_KB = [^\n]*/)[0] + '\n' + connections.match(/const IMPORT_FILES_MAX = [^\n]*/)[0] + '\n'
    + ['readImportFile', 'fileLabel', 'pickBar', 'pickRow', 'bulkAdd', 'importFilesView'].map((n) => functionSource(connections, n)).join('\n') + '\nreturn { fileLabel, importFilesView };')(
    fill, (s, n) => fill(s.split('|')[n === 1 ? 0 : 1], n), node, boxes, api, (m) => toasts.push(m), (s) => 'safe', (h, p) => h + ':' + p,
    (pairs) => pairs.every(([, m]) => !m), () => false, () => ({ querySelector: () => ({ textContent: 'not supported' }) }), () => node('div', {}), () => node('span', {}));
  const file = (name, body, size = 10) => ({ name, size, text: async () => { most = Math.max(most, ++reading); await new Promise((r) => setTimeout(r, 0)); reading--; if (body === null) throw new Error('NotFoundError'); return body; } });
  const settle = async (view) => { for (let i = 0; i < 400 && /Reading file/.test(text(view)); i++) await new Promise((r) => setTimeout(r, 1)); };

  const view = make.importFilesView([file('a.conf', '1'), file('b.conf', '2'), file('m.conf', 'mine'), file('bad\u202e.conf', 'bad'), file('big.conf', '3', 300 * 1024), file('dir', null)],
    async (...a) => { saved.push(a); }, () => true);
  await settle(view);
  const ticks = boxes('', view), said = text(view);
  check(most === 1 && posts.length === 4, 'files are read one after the other, and one too large or unreadable is not sent', JSON.stringify([most, posts.length]));
  check(ticks.length === 3 && ticks[0].checked && ticks[1].checked && !ticks[2].checked && ticks[2].disabled && said.includes('already here as «Home»') && said.includes('2 of 2 selected'),
    'a file whose connection is already here is named and cannot be ticked', said);
  check(said.includes('3 files could not be imported') && said.includes('bad.conf: not supported') && said.includes('big.conf: The file is larger than 256 KB') && said.includes('dir: The file could not be read.') && !said.includes('PrivateKey'),
    'files that cannot be read are listed with the reason, redacted', said);
  let tick = null, name = null, go = null;
  walk(view, (n) => { if (n.tag === 'input' && n.attrs.type === 'checkbox' && !('data-subpick' in n.attrs) && !n.attrs['aria-label']) tick = n; if (n.attrs?.type === 'text') name = n; if (n.tag === 'button') go = n; });
  tick.checked = true; tick.listeners.change();
  await go.onclick();
  check(posts.length === 4, 'a group without a name is not sent');
  name.value = ' EU ';
  await go.onclick();
  const [path, body] = posts[4] || [];
  check(path === '/api/endpoints/bulk' && posts.length === 5 && body.endpoints.length === 2 && body.group.name === 'EU' && body.group.type === 'urltest' && body.group.interrupt_on_switch === true && !('id' in body.group),
    'the ticked connections and their group go in one save', JSON.stringify(posts.slice(4)));
  check(saved.length === 1 && saved[0][0] === 'Imported 2 connections. Created EU' && saved[0][1].join() === 'x,x-2' && saved[0][2] === true,
    'the import ends on the connections as they were stored', JSON.stringify(saved));

  // .ovpn files that ask for a login and do not hold it: one login is asked for, and only while such a file is ticked.
  posts.length = 0;
  const vpn = make.importFilesView([file('de.ovpn', 'ovpn-de'), file('nl.ovpn', 'ovpn-nl'), file('own.ovpn', 'ovpn-own'), file('w.conf', '9')], async () => {}, () => true);
  await settle(vpn);
  let box = null, user = null, pass = null, add = null;
  walk(vpn, (n) => { if ((n.children || []).length === 3 && /^Some of these files sign in/.test(text(n))) box = n; if (!user && n.attrs?.type === 'text') user = n; if (n.attrs?.type === 'password') pass = n; if (n.tag === 'button') add = n; });
  const vpnTicks = boxes('', vpn), tickAll = (on) => { vpnTicks[0].checked = vpnTicks[1].checked = on; vpnTicks[0].listeners.change(); };
  check(box.hidden === false, 'files that sign in and hold no login have it asked for');
  tickAll(false);
  check(box.hidden === true, 'the login is not asked for once no such file is ticked');
  tickAll(true);
  user.value = '  '; pass.value = 'pw 1';
  await add.onclick();
  check(posts.length === 4, 'such files are not added without a user name', posts.length);
  user.value = ' kim ';
  await add.onclick();
  const sent = (posts[4] || [])[1]?.endpoints || [];
  check(JSON.stringify(sent.map((e) => [e.id, e.params?.username, e.params?.password, e.params?.ca])) === '[["ovpn-de","kim","pw 1","c"],["ovpn-nl","kim","pw 1","c"],["ovpn-own","own","pw","c"],["x",null,null,null]]',
    'the login goes into the connections that need it and no other', JSON.stringify(sent));
  pass.value = '';
  await add.onclick();
  check(!('password' in posts[5][1].endpoints[0].params), 'no password typed, none stored');

  posts.length = 0;
  const many = make.importFilesView(Array.from({ length: 53 }, (_, i) => file(i + '.conf', String(i))), () => {}, () => true);
  await settle(many);
  check(posts.length === 50 && text(many).includes('At most 50 files are read at once: the last 3 were left out.'), 'at most 50 files are read, and the rest is said', posts.length);
  posts.length = 0;
  const gone = make.importFilesView([file('a.conf', '1'), file('b.conf', '2')], () => {}, () => false);
  await new Promise((r) => setTimeout(r, 20));
  check(posts.length === 1 && !boxes('', gone).length, 'closing the dialog stops the reading');
  check(make.fileLabel('a\u202egnp.\nconf\u0000') === 'agnp.conf' && [...make.fileLabel('x'.repeat(5000))].length === 77 && make.fileLabel('\u200b') === '?', 'a file name is shown without direction marks, and cut');

  const src = functionSource(connections, 'openAddConnection');
  check(/if \(files\.length === 1\) \{ ta\.value = await files\[0\]\.text\(\); parse\(\); return; \}/.test(src), 'one file is imported as it always was');
  check(/const gen = \+\+parseGen;/.test(src) && /\(\) => gen === parseGen && back\.isConnected/.test(src), 'a newer paste or a closed dialog ends an import of several files');
  check(/takeFiles\(back, files => \{ show\("paste"\); panels\.paste\.onFiles\(files\); \}\)/.test(src), 'files dropped on any tab of the dialog are imported');
  check(/const r = await bulkAdd\(chosen, one \? [^;]*;\s*await subImported\(r\.summary, r\.ids, r\.group, r\.group_waits && one\);/.test(src), 'the next step after a subscription import names the connections as stored');
}

{
  const ruInit = fs.readFileSync('web/dist/i18n/ru.js', 'utf8');
  for (const label of ['Local address', 'Obfs password', 'Peers']) {
    check(ruInit.includes(JSON.stringify(label) + ':'), `Review can name the setting ${label} before any page is opened`);
  }
  check(/ch\.after === "\(structured value\)" \? t\("contents updated"\)/.test(app), 'a nested setting that changed is said without the placeholder');
}

{
  // The health tick draws the Dashboard's status strip and "why it is down" every 5 s: equal links stay
  // the same elements (the keyboard focus and a begun click with them).
  {
    const link = (text, href, go) => ({ text, textContent: text, outerHTML: '<a ' + href + ' ' + go + '>' + text, getAttribute: (k) => ({ href, 'data-go': go })[k] || null, focus() { doc.activeElement = this; } });
    const doc = { activeElement: null };
    const box = { kids: [], drawn: 0, contains(n) { return this.kids.includes(n); }, querySelectorAll() { return this.kids; }, replaceChildren(...n) { if (this.contains(doc.activeElement)) doc.activeElement = null; this.kids = n; this.drawn++; } };
    const redraw = new Function('document', functionSource(app, 'redrawInto') + '; return redrawInto;')(doc);
    const at = (n) => [link(n + ' of 3 work', '#connections', null), link('NL is down', '#connections', 'nl'), link('DE is down', '#connections', 'de')];
    redraw(box, at(1)); box.kids[1].focus(); const held = box.kids[1];
    redraw(box, at(1));
    check(box.drawn === 1 && doc.activeElement === held, 'equal links are not replaced');
    redraw(box, at(0));
    check(box.drawn === 2 && doc.activeElement === box.kids[1] && box.kids[1] !== held, 'a change redraws them and the focus stays on the same link', String(doc.activeElement && doc.activeElement.text));
    box.kids[2].focus();
    redraw(box, [link('NL is down', '#connections', 'nl'), link('DE is down: no answer', '#connections', 'de')]);
    check(doc.activeElement === box.kids[1], 'a link whose words changed is known by what it opens', String(doc.activeElement && doc.activeElement.text));
    // Diagnostics: seventy problems that all open Connections, the one in focus solved meanwhile. The focus
    // went to the first of them, and Tab began again.
    const many = (...n) => n.map((x) => link(x + ' does not answer', '#connections', null));
    redraw(box, many('a', 'b', 'c', 'd')); box.kids[2].focus(); redraw(box, many('a', 'b', 'd'));
    check(doc.activeElement === box.kids[2], 'the focus stays at its place in the list when its line is gone', String(doc.activeElement && doc.activeElement.text));
    box.kids[2].focus(); redraw(box, [link('Settings', '#server', null)]);
    check(doc.activeElement === box.kids[0], 'and goes to the last line when the list got shorter');
    check(/querySelectorAll\("a, button, summary"\)/.test(functionSource(app, 'redrawInto')), 'a focus on "Show all" is kept too');
    redraw(box, []);
    check(box.kids.length === 0 && doc.activeElement === null, 'nothing is left when there is nothing to say');
    doc.activeElement = { textContent: 'NL is down', getAttribute: () => null };
    redraw(box, at(1));
    check(!box.contains(doc.activeElement), 'a focus that is elsewhere is not taken');
    for (const f of ['paintDashHealth', 'paintCause']) { const s = functionSource(app, f); check(/redrawInto\(/.test(s) && !/innerHTML|replaceChildren/.test(s), f + ' draws through it'); }
    check(/"data-go": id/.test(functionSource(app, 'dashItemLink')), 'a chip says what it opens');
  }
  // The Dashboard's list strip: painted from the lists' status, then again with every health poll.
  const chip = { cls: {}, ico: { style: {} }, note: {}, classList: { contains: () => false }, getAttribute: () => 'video',
    querySelector(s) { return s === '.rl-ico' ? this.ico : this.note; } };
  const env = { dead: false, polls: 0 };
  const strip = new Function('env', 'chip', `
    const document = { querySelector: () => chip, querySelectorAll: () => [chip], getElementById: () => null }, t = s => s, dashHealth = {};
    const api = { get: async () => { env.polls++; return [{ id: 'video', ok: true }]; } };
    const state = { profile: { routing_lists: [{ id: 'video', name: 'Video', outbound: 'nl' }] } };
    const dashListExitDead = () => env.dead, listExitReason = () => 'tunnel is down', paintDashHealth = () => {};
    let dashListStatus = null;
    ${functionSource(dashboard, 'paintDashRouting')}
    ${functionSource(dashboard, 'paintDashLists')}
    return { paintDashRouting, paintDashLists, dashHealth };`)(env, chip);
  strip.paintDashLists();
  check(chip.ico.textContent === undefined, 'nothing is painted before the lists were read');
  await strip.paintDashRouting();
  check(chip.ico.textContent === '✓' && strip.dashHealth.lists.ok === 1, 'a list whose exit is not known dead is green');
  env.dead = true; strip.paintDashLists();
  check(chip.ico.textContent === '✕' && chip.note.textContent === 'exit not working' && strip.dashHealth.lists.bad.join() === 'Video', 'its exit found dead turns it red');
  env.dead = false; strip.paintDashLists();
  check(chip.ico.textContent === '✓' && chip.note.textContent === '' && env.polls === 1, 'an exit that came back turns it green, with no new request');
  // What goes through a connection, on its tile: the lists aimed at it, at a group that picked it (any
  // member while the choice is not known), a list kept on its fastest tunnel, and the default route.
  {
    const env = { failoverState: { elected: { auto: 'nl' } }, state: { fastestInfo: null, profile: {
      groups: [{ id: 'auto', members: ['de', 'nl'] }, { id: 'outer', members: ['auto'] }],
      routing_lists: [{ id: 'a', name: 'A', outbound: 'de', enabled: true }, { id: 'b', outbound: 'auto', enabled: true }, { id: 'c', outbound: 'outer', enabled: true },
        { id: 'd', outbound: 'de', enabled: false }, { id: 'e', outbound: 'auto', enabled: true }],
      rules: [{ default: true, outbound: 'nl' }] } } };
    const lists = new Function('env', `const { failoverState, state } = env, t = s => s, findGroup = id => state.profile.groups.find(g => g.id === id);
      ${functionSource(dashboard, 'exitLists')}; return id => exitLists(id).map(l => l.id || l.label).join(' ');`)(env);
    check(lists('de') === 'a' && lists('nl') === 'b c e everything else', 'a tile names the lists that go through its connection', lists('de') + ' | ' + lists('nl'));
    env.state.fastestInfo = { lists: [{ id: 'e', active: true, applied: true, current: 'de' }] };
    check(lists('de') === 'a e' && lists('nl') === 'b c everything else', 'a list kept on its fastest tunnel is named there', lists('de') + ' | ' + lists('nl'));
    env.failoverState.elected = {};
    check(lists('de') === 'a b c e', 'without a known choice every member is named', lists('de'));
  }
  check(/dashboardTick\(\)/.test(functionSource(app, 'refreshPills')) && /paintDashLists\(\);/.test(functionSource(dashboard, 'dashboardTick')), 'every health poll repaints the strip');
}

// An engine plugin that did not come up has no message in its row: the banner under an Apply listed it as an
// empty line.
{
  const src = app.match(/const applyProblemText = p => \{[\s\S]*?\n\};/)[0];
  const text = new Function('state', 'findEndpoint', 'hcText', 't', src + ' return applyProblemText;')(
    { profile: {} }, id => (id === 'nl' ? { name: 'Amsterdam' } : undefined), s => '<' + s + '>', s => s);
  check(text({ id: 'nl', reason: 'why' }) === 'Amsterdam: <why>', 'an Apply problem names the connection and the reason');
  check(text({ id: 'gone', needs_binary: true }) === 'gone: needs binary', 'one with no reason says a binary is missing');
  check(/p\.message \|\| applyProblemText\(p\)/.test(app), 'the banner writes it');
}

// The first hour: the steps left before WayHop carries a site, judged from what the page already knows.
{
  const env = { state: { applyState: { routing: { restorable: false } }, health: { singbox: { available: false } }, profile: {} } };
  const steps = new Function('env', `const { state } = env, t = s => s, foGroupNeedsCore = g => g.members[0] === 'vless', location = {}, openReviewChanges = 0, setupMode = 0, el = () => 0;
    ${functionSource(app, 'setupLeft')}; ${functionSource(dashboard, 'setupSteps')}; return after => { const s = setupSteps(after); return s && s.map(x => x.id + (x.done ? '+' : x.wait ? '-' : '')).join(' '); };`)(env);
  const p = env.state.profile, rs = env.state.applyState.routing;
  check(steps() === 'add sites- apply-', 'an empty router starts with a connection', steps());
  p.endpoints = [{ id: 'vless', enabled: false }];
  check(steps() === 'add+ core on- sites- apply-', 'a connection switched off by hand asks for the core, then to be switched on', steps());
  p.endpoints[0].held = {};
  check(steps() === 'add+ core sites- apply-', 'one saved off for want of the core goes on with it: no step asks for that', steps());
  delete p.endpoints[0].held;
  env.state.health.singbox.available = true;
  check(steps() === 'add+ on sites- apply-', 'with the core there it only has to be switched on', steps());
  p.endpoints[0].enabled = true; p.routing_lists = [{ enabled: true, outbound: 'direct' }];
  check(steps() === 'add+ sites apply-', 'a direct list is not a choice of sites', steps());
  p.routing_lists.push({ enabled: true, outbound: 'vless' });
  check(steps() === 'add+ sites+ apply', 'then Apply is open', steps());
  rs.proxy_only = true; rs.suggest_mode = 'fast';
  check(steps() === 'add+ sites+ mode apply', 'a mode that routes no device is a step of its own', steps());
  env.state.health.singbox.available = false; p.endpoints = [{ id: 'wg', enabled: true }]; rs.suggest_mode = 'hybrid';
  check(steps() === 'add+ sites+ mode apply', 'KeeneticOS routes the lists in hybrid without sing-box', steps());
  rs.suggest_core = true;
  check(steps() === 'add+ core sites+ mode- apply', 'OpenWrt needs it there, and the mode waits for it: the daemon refuses hybrid without it', steps());
  env.state.health.singbox.available = true;
  check(steps() === 'add+ sites+ mode apply', 'with sing-box there the mode is open', steps());
  rs.mode_unset = true;
  check(steps() === 'add+ sites+ apply', 'one nobody chose is taken by the first Review: no step asks for it', steps());
  env.state.health.singbox.running = true;
  check(steps() === 'add+ sites+ mode apply', 'something runs already: it is asked for, not taken', steps());
  env.state.health.singbox.running = false; env.state.health.singbox.available = false;
  check(steps() === 'add+ core sites+ apply', 'the core that mode needs is still a step', steps());
  env.state.health.singbox.available = true; delete rs.mode_unset;
  rs.restorable = true;
  check(steps() === null, 'the card is gone after the first kept Apply');
  check(steps(true) === null, 'a mode somebody chose is left alone');
  rs.mode_unset = true;
  check(steps(true) === 'mode', 'nobody chose one: the step that takes the devices along stays', steps(true));
  p.routing_lists = [];
  check(steps(true) === null, 'and without lists there is nothing to switch on');
  check(/setupSteps\(\) \|\| setupSteps\(true\)/.test(functionSource(dashboard, 'paintSetup')) && /if \(review\) openReviewChanges\(\)/.test(functionSource(dashboard, 'setupMode')), 'its press leads on to the review');
  check(/state\.applyState\.previous/.test(functionSource(dashboard, 'paintSetup')) && /openReviewChanges\(\)/.test(functionSource(dashboard, 'previousLine')), 'then the way back to the settings before the last Apply takes its place, through the review');
  check(/api\.post\("\/api\/dns\/server\/test", o\)/.test(dns) && /r\.result === "silent"/.test(dns), 'a DNS server is asked once before it is saved');
}

// ── u1: settings that cut the panel off or stop everything ──
{
  const api = fs.readFileSync('web/dist/page-api.js', 'utf8'), routing = fs.readFileSync('web/dist/page-routing.js', 'utf8');
  const settings = functionSource(app, 'renderSettings'), fill = (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]);
  const mini = (tag, attrs, ...kids) => {
    const n = { tag, attrs: attrs || {}, kids: kids.filter((k) => k != null), hidden: !!(attrs && 'hidden' in attrs) };
    n.text = () => n.kids.map((k) => (typeof k === 'string' ? k : k.text ? k.text() : '')).join('');
    return n;
  };
  // Access through KeenDNS on a panel nobody signs in to: the box cannot be ticked; ticked already, a warning.
  const row = new Function('el', 't', 'disabledWithReason', functionSource(api, 'proxyAccessRow') + '; return proxyAccessRow;')(
    mini, fill, (r, why, fix) => ({ off: true, why, fix: fix && fix.label }));
  const open = { passwordless: true, configured: false };
  const off = row('row', { checked: false }, open), on = row('row', { checked: true }, open);
  check(off.off && /has no password/.test(off.why) && off.fix === 'Set a password' && on.tag === 'div' && /has no password/.test(on.text()),
    'without a password the box for KeenDNS is off with the reason, or warned about where it is on already');
  check(row('row', { checked: false }, { configured: true }) === 'row' && row('row', { checked: false }, null) === 'row'
    && row('row', { checked: false }, { configured: true, bypass: true }).fix === null, 'with a password the box is as it was');
  const opened = /Summary: ("[^"]+"),\s*Detail:\s*("[^"]+"),\s*Fix:\s*("[^"]+")/.exec(fs.readFileSync('internal/server/proxyhdr.go', 'utf8'));
  check(opened && opened.slice(1).every((s) => app.includes('  L(' + s + '),')), 'the full check\'s row about an open panel can be translated');
  check(/proxyRow\(el\("label", [^\n]*trustProxy/.test(settings) && !/they get the sign-in page/.test(app), 'Settings draws the box through it');
  // The refusals of a port, an address and a target land at their own fields.
  const pairs = [...settings.matchAll(/\[(\/(?:[^\/\\\n]|\\.)+\/i?), (\w+)\]/g)].map((m) => [new Function('return ' + m[1])(), m[2]]);
  const field = (msg) => (pairs.find(([re]) => re.test(msg)) || [])[1];
  const texts = { 'ports.ui: port 8080 is already in use on this router, choose another one': 'pUI',
    'ports.ui: WayHop could not open port 80 on this router, choose another one': 'pUI',
    'the panel address must be one your computer can open, and 127.0.0.1 opens on the router only: leave it empty': 'listen',
    'failsafe target: 192.0.2.1 is inside your home, so it cannot show whether the internet works. Use 1.1.1.1': 'fsTarget' };
  check(Object.entries(texts).every(([msg, f]) => field(msg) === f), 'each refusal is said at its field', Object.keys(texts).map(field).join(' '));
  check(/\\bentr\(y\|ies\)\\b/.test(functionSource(routing, 'openRoutingList')), 'a too broad entry is said under the entries');
  // The fail-safe target that did not answer: one line under its field, gone with the next save.
  {
    let line = null;
    const input = { value: ' ping.example.com ', parentNode: { querySelector: () => line }, after: (n) => { line = n; line.remove = () => { line = null; }; } };
    const note = new Function('el', 't', functionSource(api, 'fsTargetNote') + '; return fsTargetNote;')(mini, fill);
    note(input, true); note(input, true);
    const said = line && line.text();
    note(input, undefined);
    check(/^ping\.example\.com does not answer/.test(said) && line === null, 'a silent target is said under the field', String(said));
    check(/fsTargetNote\(fsTarget, r\.failsafe_silent\)/.test(settings), 'and Settings hands it the answer of the save');
  }
  // Reset: a copy first, the routing mode kept, the bridge it switched off named.
  {
    const seen = [];
    const reset = new Function('env', 'el', 't', 'const { modalConfirm, api, toast, route } = env; ' + functionSource(api, 'resetSettings') + '; return resetSettings;')({
      modalConfirm: async (msg, o) => { seen.push(msg, o.extra); return true; }, route: () => {}, toast: (m) => seen.push(m),
      api: { post: async () => ({ telegram_bridge_disabled: true }) } }, mini, fill);
    await reset();
    check(/the routing mode/.test(seen[0]) && /onclick: e => saveFile\(e\.currentTarget, "\/api\/config\/export\?secrets=1", "wayhop-settings"\)/.test(functionSource(api, 'resetSettings')) && seen[1].kids[0].attrs.type === 'button' && /Telegram bridge was switched off/.test(seen[2]),
      'the reset offers the settings first and says the bridge went off', JSON.stringify(seen[2]));
  }
  // The routing mode that leaves devices at home without lists says so as soon as it is chosen.
  const left = /const mode = routeMode[^\n]+\n\s+homeLeftOut\.hidden = !\((.+)\);/.exec(settings);
  const shown = left && new Function('verified', 'set', 'routeMode', 'cfg', 'state', left[0].replace('homeLeftOut.hidden = !', 'return '));
  const at = (platform, value, gateway, misses) => !!shown(true, { platform }, { value }, { gateway }, { applyState: { routing: { mixed_misses: misses } } });
  check(shown && at('openwrt', 'mixed') && at('openwrt', '') && !at('openwrt', '', true) && !at('openwrt', 'fast') && !at('keenetic', 'mixed'),
    'mixed, or no choice that means mixed, warns on OpenWrt');
  check(shown && ['mixed', 'tun', ''].every((m) => at('keenetic', m, false, true)) && !at('keenetic', 'hybrid', false, true) && !at('keenetic', 'tun'),
    'on KeeneticOS it warns when the lists are more than its own routes can say');
  check(!/derives the safe/.test(app) && /label\.replace\(modeMixed, /.test(settings), 'and KeeneticOS names that mode by what it does there');
  // IPv6 only on a router without IPv6; the demo switch only in the demo.
  check(/noV6\.hidden = strat\.value !== "ipv6_only" \|\| !resp \|\| resp\.ipv6 !== false/.test(functionSource(app, 'renderDNS')), 'IPv6 only is warned about without IPv6');
  check(/if \(cfg\.demo\) view\.appendChild\([^\n]*\n[^\n]*t\("Demo mode"\)/.test(settings), 'the demo card is shown only in the demo');
  const refusal = new Function('t', functionSource(dns, 'dnsRuleRefusal') + '; return dnsRuleRefusal;')(fill);
  check((refusal('This DNS rule would block every site. Add a site or a list to it.') || [])[0] === 'suf', 'a rule that blocks every site is refused under its sites');
  // The key box of the server page opens with the download of the key it is about.
  const harden = functionSource(server, 'openHarden');
  check(/keySaved\(false\);\s*dlBtn\.onclick = \(\) => \{ downloadText\(keyFile, installedKey\); keySaved\(true\); keyDue = false; \}/.test(harden)
    && /savedCb\.disabled = !yes/.test(harden) && /if \(!yes\) \{ savedCb\.checked = false; lockBtn\.style\.display = "none"; \}/.test(harden),
    'the key counts as saved only after its download, and a new key starts over');
  check(/back\.whyStay = \(\) => keyDue && \{/.test(harden) && /keyDue = true;\s*con\.run\(id,/.test(harden) && /sudo_password: sudo, host_key: hostKey/.test(harden),
    'closing the window before the new key is downloaded asks; the lockdown takes the password for sudo along');
  // A job on a server goes on without the window that started it and without an answer from the router for a while.
  {
    const node = () => ({ style: {}, append() {}, appendChild() {}, textContent: '', innerHTML: '' });
    const run = async (answers, long) => {
      let now = 0, ticks = null, done = null, cleaned = 0; const said = [], toasts = [];
      const box = { markClean: () => { cleaned++; } };
      const con = new Function('el', 't', 'api', 'sjText', 'sjHint', 'toast', 'document', 'setInterval', 'clearInterval', 'Date', functionSource(server, 'smartConsole') + '; return smartConsole;')(
        () => Object.assign(node(), { closest: () => box }), (k) => k,
        { get: async () => { const a = answers.length > 1 ? answers.shift() : answers[0]; if (a instanceof Error) throw a; return a; } }, (s) => s, (s) => s,
        (m, k) => toasts.push(k + ' ' + m), { body: { contains: () => false } }, (f) => { ticks = f; return 1; }, () => { ticks = null; }, { now: () => now })();
      await con.run('job-1', (v) => { done = v; }, long);
      const note = con.node; void note;
      for (let i = 0; i < 400 && ticks; i++) { now += 1000; await ticks(); }
      if (done && !done.ok) con.failed({ name: 'My VPS' }, done, 'see the console');
      return { done, cleaned, toasts, secs: now / 1000, said };
    };
    const lost = new Error('x'), forgotten = Object.assign(new Error('x'), { status: 404 }), busy = { steps: [], done: false }, end = { steps: [], done: true, ok: true };
    const blip = await run([busy, ...Array(60).fill(lost), busy, end]);
    check(blip.done && blip.done.ok && blip.cleaned === 1, 'a job is followed to its end with the window closed and after a minute without an answer, and what was typed counts as used');
    const gone = await run([busy, forgotten]);
    check(gone.done && !gone.done.ok && gone.secs <= 2 && /^err My VPS: WayHop was restarted/.test(gone.toasts[0]), 'a job the daemon no longer knows of is over at once, and the notice names the server and the reason');
    const never = await run([lost]);
    check(never.done && !never.done.ok && never.secs > 170 && never.secs < 200, 'three minutes without an answer end the wait');
    const bad = await run([{ done: true, ok: false, steps: [{ state: 'ok', name: 'a' }, { state: 'error', name: 'b', detail: 'why', hint: 'do this' }] }]);
    check(bad.toasts[0] === 'err My VPS: why. do this', 'a failure behind a closed window says what failed: ' + bad.toasts[0]);
  }
  check(/oneWarn\.hidden = members\.length !== 1 \|\| !!findGroup\(members\[0\]\)/.test(functionSource(failover, 'groupDialog')), 'a group with one connection says that it has no reserve');
  // Questions about what one click undoes are gone.
  check(!/modalConfirm/.test(functionSource(app, 'signOut')) && !/modalConfirm/.test(functionSource(dns, 'dnsBulkDelete')) && !/holds until the next failure\.", /.test(conns)
    && !/danger: true/.test(functionSource(app, 'restartService')), 'signing out, deleting DNS rules and choosing a path ask nothing; the restart is not red');
}

// --- long explanations: the first sentence stays, the rest opens at the "i" ---
{
  const end = new Function(functionSource(app, 'sentenceEnd') + '; return sentenceEnd;')();
  const first = (s) => s.slice(0, end(s));
  check(first('How LAN traffic is routed here. Fast keeps the tunnels and lets the rest pass.') === 'How LAN traffic is routed here.', 'a long hint is cut after its first sentence');
  check(first('Limit this list to certain devices, e.g. the TV and the console of the kids. All devices is the default here.') === 'Limit this list to certain devices, e.g. the TV and the console of the kids.'
    && first('Nur für bestimmte Geräte, z. B. Fernseher und Konsole. Alle Geräte sind der Standard hier.') === 'Nur für bestimmte Geräte, z. B. Fernseher und Konsole.', 'not after an abbreviation');
  check(first('局域网流量的路由方式就是这样决定的，请先阅读这里的说明。其余流量走内核快速路径而不经过用户空间代理，吞吐量更高，也更省电。') === '局域网流量的路由方式就是这样决定的，请先阅读这里的说明。', 'Chinese has its own full stop');
  check(end('One sentence that goes on and on for more than a hundred and ten characters and never stops before its very end.') === 0, 'a single sentence stays whole');
  // The dictionary holds the whole text, so a page translated after it was built kept the cut one in English.
  {
    const node = (tag) => ({ tag, attrs: {}, kids: [], setAttribute(k, v) { this.attrs[k] = v; }, addEventListener() {}, append(c) { this.kids.push(typeof c === 'string' ? { text: c } : c); }, appendChild(c) { this.kids.push(c); }, replaceChildren(...c) { this.kids = c; } });
    const long = 'Route lists of sites through any tunnel you have. Add a ready-made one or your own; choose which connection each of them uses.';
    const make = new Function('document', 't', 'let briefs = 0;' + ['el', 'sentenceEnd', 'briefly'].map((f) => functionSource(app, f)).join('\n') + '; return el;')(
      { createElement: node, createTextNode: (s) => ({ text: s }) }, (s) => (s === long ? 'Направляйте списки сайтов через любой туннель. Добавьте готовый список или свой и выберите подключение для каждого из них, это можно изменить позже.' : s));
    const kids = make('div', { class: 'desc' }, long).kids;
    check(kids[0] === 'Направляйте списки сайтов через любой туннель. ' && kids[1].tag === 'button', 'a page description is translated before it is cut');
  }
  const brief = functionSource(app, 'briefly');
  check(/"aria-describedby": id/.test(brief) && /el\("span", \{ id, hidden: "" \}/.test(brief) && /"aria-expanded": "false"/.test(brief), 'the rest stays in the page for a search and a screen reader');
  check(/\(\?:full\|qp-warn\|qp-ok\|err\)/.test(functionSource(app, 'el')), 'a warning, or a text marked full, is never cut');
  for (const [file, text] of [['page-connections.js', 'TCP only, no UDP (calls, games)'], ['page-server.js', 'Step 1 installs a fresh SSH key'], ['page-routing.js', 'Feeds and rule sets leave through this connection'], ['page-diagnostics.js', 'What WayHop and sing-box printed since they started']])
    check(new RegExp('class: "hint full[^"]*"[^;]{0,80}t\\("' + text.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&')).test(fs.readFileSync('web/dist/' + file, 'utf8')), 'what can cost something is said in full: ' + text);
}

// --- u2: the first hour of a new user ---
{
  const routing = fs.readFileSync('web/dist/page-routing.js', 'utf8');
  const fmt = (s, ...a) => String(s).replace(/\{(\d)\}/g, (_, i) => a[+i]);
  const said = (n) => (n == null ? '' : typeof n !== 'object' ? String(n) : (n.children || []).map(said).join(' '));
  const nodes = (n, ok) => { const out = []; walk(n, (x) => { if (ok(x)) out.push(x); }); return out; };
  const acts = (n) => nodes(n, (x) => x.tag === 'button' || x.tag === 'a').map((x) => (/btn-primary/.test(x.attrs.class) ? '*' : '') + said(x) + (x.attrs.href ? ' ' + x.attrs.href : ''));
  const el = (tag, attrs, ...kids) => { const n = formEl(tag, attrs || {}, ...kids.filter((c) => c != null)); n.hidden = !!attrs && 'hidden' in attrs; return n; };
  const base = (extra) => ({ el, t: fmt, tn: (k, n, ...a) => fmt(k.split('|')[n === 1 ? 0 : 1], n, ...a), encodeURIComponent, ...extra });
  const load = (ctx, src) => { const c = vm.createContext(base(ctx)); vm.runInContext(src, c); return c; };
  const ep = (id, more) => ({ id, name: id.toUpperCase(), enabled: true, engine: 'singbox', protocol: 'vless', ...more });

  // B1: the card after an add leads to choosing the sites; Exit groups only from two connections on, quiet.
  {
    const card = (profile, more = {}) => {
      const c = load({ state: { profile, health: { singbox: { available: more.core !== false } } }, exitState: (id) => ({ kind: (more.down || []).includes(id) ? 'down' : 'ok' }), findEndpoint: (id) => profile.endpoints.find((e) => e.id === id), findGroup: () => null },
        `let connJustAdded = 'a', connJustMany = ${JSON.stringify(more.many || null)}, byedpiPresent = null, connRouterCan = ${!!more.router}, connWgLacksCore = ${!!more.router};
        const letRouterRun = (cls) => el('button', { class: cls }, 'Let the router itself run it');
        ${oneLine(conns, 'connCouldGroup')}\n${oneLine(conns, 'chooseSitesLink')}\n${functionSource(conns, 'connGroupGuess')}\n${functionSource(app, 'foGroupNeedsCore')}
        ${functionSource(app, 'localDisableBlockers')}\n${functionSource(conns, 'deadBefore')}\nconst nameOf = (id) => (findEndpoint(id) || {}).name, hostPort = (h, p) => h + ':' + p;\n${oneLine(conns, 'takeName')}\n${oneLine(conns, 'takeText')}\n${conns.slice(conns.indexOf('const takeButton = '), conns.indexOf('function connectionNextStep('))}\n${functionSource(conns, 'connectionNextStep')}\nglobalThis.run = connectionNextStep;`);
      const n = c.run(profile.endpoints[0]);
      return { acts: acts(n).join(' | '), text: said(n) };
    };
    const one = card({ endpoints: [ep('a')], groups: [] }), two = card({ endpoints: [ep('a'), ep('b')], groups: [] });
    check(one.acts === '*Choose sites #routing | Close', 'after the first connection the one button leads to choosing the sites', one.acts);
    check(two.acts === '*Choose sites #routing | Open Exit groups #failover | Close', 'with two connections Exit groups is the quiet second one', two.acts);
    check(card({ endpoints: [ep('a')], groups: [] }, { core: false }).acts === '*Install sing-box #updater | Choose sites #routing | Close', 'a missing engine is still installed first');
    const off = card({ endpoints: [ep('a', { enabled: false })], groups: [] }, { core: false });
    check(/^\*Install sing-box #updater/.test(off.acts) && /Saved switched off: .*then turn the connection on/.test(off.text), 'one saved switched off for want of sing-box says so and leads to the install', off.text + off.acts);
    const wg = ep('a', { enabled: false, protocol: 'wireguard' });
    check(card({ endpoints: [wg], groups: [] }, { core: false, router: true }).acts === '*Let the router itself run it | Install sing-box #updater | Choose sites #routing | Close',
      'a WireGuard one the router could run itself has that way first', card({ endpoints: [wg], groups: [] }, { core: false, router: true }).acts);
    check(!/router itself/.test(card({ endpoints: [ep('a', { enabled: false })], groups: [] }, { core: false, router: true }).acts), 'a VLESS one has not');
    const many = card({ endpoints: [ep('a'), ep('b')], groups: [{ id: 'g', members: ['a', 'b'] }] }, { many: { ids: ['a', 'b'], msg: 'Imported 2 connections' } });
    check(/^Imported 2 connections/.test(many.text) && many.acts === '*Choose sites #routing | Close', 'an import of several gets the same card, with no group to make when they are in one', many.text + many.acts);
    // The provider's new file, added beside the connection that died: one press moves the lists.
    const lists = [{ id: 'l', outbound: 'b' }], pair = { endpoints: [ep('a'), ep('b')], groups: [], routing_lists: lists };
    const dead = card(pair, { down: ['b'] });
    check(dead.acts === '*Use it instead of «B» | Choose sites #routing | Close' && /«B» does not work, and your lists still go through it/.test(dead.text), 'a new connection offers to take the place of the one that died', dead.acts + dead.text);
    check(/_reviewPanelOpening = true;\n  _reviewPanelEl = null;\n  const ok = \$\("#toasts \.ok"\);[^\n]*\n  if \(ok\) ok\.remove\(\);/.test(functionSource(app, 'openReviewChanges')), 'the review opens with no "saved" toast over its Apply button');
    const twins = card({ ...pair, endpoints: [ep('a', { name: 'WG' }), ep('b', { name: 'WG', server: '192.0.2.7', port: 51820 })] }, { down: ['b'] });
    check(/^\*Use it instead of «192\.0\.2\.7:51820»/.test(twins.acts), 'two of one name are told apart by address', twins.acts);
    const plain = (p, more) => /^\*Choose sites/.test(card(p, more).acts);
    check(plain(pair), 'not of one that works');
    check(plain({ ...pair, routing_lists: [] }, { down: ['b'] }), 'nor of one nothing goes through');
    check(plain({ ...pair, endpoints: [ep('a'), ep('b', { enabled: false })] }, { down: ['b'] }), 'nor of one switched off');
    check(plain({ ...pair, endpoints: [ep('a'), ep('b'), ep('c')] }, { down: ['b', 'c'] }), 'with two dead ones nobody knows which: the internet itself may be out');
    check(!/instead/.test(card({ ...pair, endpoints: [ep('a', { enabled: false }), ep('b')] }, { down: ['b'] }).acts), 'one that is off itself takes no place');
    check(plain(pair, { down: ['a', 'b'] }), 'one that does not work itself takes no place');
    check(/box\.hidden = !old;/.test(functionSource(conns, 'exitPanelFor')) && /querySelector\("\.conn-next \[data-take\]"\) \? null : deadBefore\(e\.id, \[e\.id\]\)/.test(functionSource(conns, 'exitPanelFor')), 'the offer stays in the detail after the card is closed');
    const inGroup = card({ endpoints: [ep('a'), ep('b')], groups: [{ id: 'g', members: ['b'] }] }, { down: ['b'] });
    check(inGroup.acts === '*Use it instead of «B» | Choose sites #routing | Close', 'a group that holds the dead one takes the new one in its place', inGroup.acts);
    const three = { endpoints: [ep('a'), ep('b'), ep('c')], groups: [{ id: 'g', members: ['a', 'c'] }], routing_lists: lists }, imp = { ids: ['a', 'c'], msg: 'Imported 2 connections' };
    check(/^\*Use it instead of «B»/.test(card(three, { many: imp, down: ['b'] }).acts), 'an import that made a group moves the lists to the group');
    check(plain({ ...three, groups: [] }, { many: imp, down: ['b'] }), 'without a group nobody says which of several');
    check(/replace_with=" \+ encodeURIComponent\(to\), \{ enabled: false \}, 0, "PATCH"/.test(functionSource(conns, 'takePlace')) && /undoDisable\(old\.id, before\)/.test(functionSource(conns, 'takePlace')), 'the move is one save, with Undo');
    const named = (names, e) => load({ state: { profile: { endpoints: names.map((name, i) => ({ id: 'x' + i, name })) } } }, `${functionSource(conns, 'freeName')}\nglobalThis.f = freeName;`).f(e).name;
    check(named(['WG', 'WG (2)'], { id: 'n', name: 'WG' }) === 'WG (3)' && named(['WG'], { id: 'x0', name: 'WG' }) === 'WG' && named([], { id: 'n', name: 'WG' }) === 'WG', 'a pasted config from the same server gets a name of its own, a replaced one keeps its name');
    const sub = conns.slice(conns.indexOf('async function subImported('), conns.indexOf('const fetchBtn = '));
    check(/if \(made \|\| waits \|\| groups\.length \|\| connCouldGroup\(\)\) steps\.appendChild\(grp\);/.test(sub) && /chooseSitesLink\("btn btn-primary"\)/.test(sub), 'a subscription ends on the same step');
    const add = functionSource(conns, 'openAddConnection');
    check(/asOne\.checked = !groups\.length;/.test(add) && /oneBox\.hidden = \$\$\("input\[data-subpick\]:checked", list\)\.length < 2;/.test(add), 'the servers of a first subscription become one connection unless unticked');
    check(/asOne\.checked && chosen\.length > 1 && groupName/.test(add) && /type: "urltest", interrupt_on_switch: true \} : null\)/.test(add), 'two or more of them make a fastest group');
    check(/for \(let n = 2; taken\.includes\(groupName\.toLowerCase\(\)\); n\+\+\)/.test(add), 'its name is one no other group has');
    check(/if \(made\) await joinLater\(findGroup\(made\), grp\);/.test(sub) && /await joinLater\(g, row\);/.test(sub), 'servers the subscription brings later join it');
  }

  // B4, B5: the empty Routing page and the catalogue.
  {
    const opened = [];
    const c = load({ openRoutingCatalog: () => opened.push('catalogue'), openRoutingList: (x) => opened.push('form:' + x) },
      `${functionSource(app, 'emptyState')}\n${functionSource(routing, 'rlEmptyState')}\nglobalThis.run = rlEmptyState;`);
    const n = c.run(), buttons = nodes(n, (x) => x.tag === 'button');
    buttons.forEach((b) => b.attrs.onclick ? b.attrs.onclick() : b.onclick());
    check(/btn-primary/.test(buttons[0].attrs.class) && !/btn-primary/.test(buttons[1].attrs.class) && opened.join() === 'catalogue,form:null',
      'the empty Routing page opens the ready-made lists first, the own list second', opened.join());
    check(/card\.appendChild\(rlEmptyState\(\)\);/.test(functionSource(app, 'renderRouting')), 'the Routing page draws it');
    const cat = functionSource(routing, 'openRoutingCatalog');
    check(/if \(!document\.querySelector\("#toasts \.toast\.err"\)\) toastSavedPendingApply\(/.test(cat) && !/t\("kernel"\)/.test(cat), 'closing the catalogue says that the added lists wait for Apply');
  }

  // With nothing switched on a new list falls to "Direct": the form says so, at the exit it chose.
  {
    const sel = { value: 'direct', on: null, addEventListener: (_, f) => { sel.on = f; } }, state = { profile: { endpoints: [ep('nl', { enabled: false })] } };
    const n = load({ state }, 'globalThis.f = ' + functionSource(routing, 'rlDirectNote') + ';').f(sel);
    check(n.hidden === false && /goes out directly/.test(said(n)) && acts(n).join() === 'Open Connections #connections', 'a list chosen while no connection is on is said to go directly', said(n));
    sel.value = 'block'; sel.on(); check(n.hidden === true, 'a block list is not warned about');
    sel.value = 'direct'; state.profile.endpoints[0].enabled = true; sel.on(); check(n.hidden === true, 'nor a direct one chosen on purpose, with a connection on');
    check((routing.match(/rlDirectNote\(routeSel\)/g) || []).length === 2, 'the catalogue and the list form both say it');
  }

  // B2.2: the Routing page says that no list works while the mode only offers a proxy.
  {
    const state = { applyState: {} };
    const n = load({ state, modeSettles: () => false }, `${functionSource(routing, 'rlProxyOnlyNote')}\nglobalThis.n = rlProxyOnlyNote();`).n;
    const was = n.hidden;
    state.applyState = { routing: { enabled: true, proxy_only: true } }; n._live();
    check(was === true && n.hidden === false && acts(n).join() === 'Choose how lists work #settings?q=Routing%20mode', 'the note appears once /api/state says proxy only, and leads to the mode', acts(n).join());
    // Where the router can take the suggested mode, one press does it; the button is drawn once.
    {
      const made = [], st = { applyState: { routing: { enabled: true, proxy_only: true, suggest_mode: 'hybrid', suggest_core: true } }, health: { singbox: { available: false } } };
      const m = load({ state: st, modeSettles: () => false, loadChunk: () => ({ then: f => f() }), window: { cureButton: (_, f) => { made.push(f.action + ' ' + f.id); return { tag: 'div' }; } } }, `${functionSource(routing, 'rlProxyOnlyNote')}\nglobalThis.n = rlProxyOnlyNote();`).n;
      m.insertBefore = () => {};
      check(made.length === 0, 'hybrid is not offered without sing-box: the daemon refuses it');
      st.health.singbox.available = true; m._live(); m._live();
      check(made.join() === 'set_routing_mode hybrid', 'the Routing page switches the lists on with one press', made.join());
    }
    state.applyState = { routing: { enabled: true } }; n._live();
    check(n.hidden === true && /view\.appendChild\(rlProxyOnlyNote\(\)\);/.test(functionSource(app, 'renderRouting')), 'and goes with it');

    // On a router where nothing ran yet the first Review takes the mode the daemon suggests, and says what it does.
    const errs = fs.readFileSync('web/dist/page-errors.js', 'utf8');
    const fresh = { applyState: { routing: { enabled: true, proxy_only: true, mode_unset: true, suggest_mode: 'hybrid', suggest_core: true, restorable: false } }, health: { singbox: { available: true } },
      profile: { routing_lists: [{ outbound: 'nl' }] } };
    const settles = (more = {}, core = {}) => load({ state: { ...fresh, applyState: { routing: { ...fresh.applyState.routing, ...more } }, health: { singbox: { available: true, ...core } } } },
      `${functionSource(app, 'setupLeft')}\n${functionSource(app, 'modeSettles')}\nglobalThis.n = modeSettles();`).n;
    check(settles() === true && settles({ suggest_core: false }, { available: false }) === true, 'a mode nobody chose is taken before the first Apply');
    check(![settles({ mode_unset: false }), settles({ restorable: true }), settles({}, { running: true }), settles({}, { available: false }), settles({ suggest_mode: '' })].some(Boolean),
      'not one that was chosen, not on a router that already runs, not one the router cannot take');
    check(load({ state: fresh, modeSettles: () => true }, `${functionSource(routing, 'rlProxyOnlyNote')}\nglobalThis.n = rlProxyOnlyNote();`).n.hidden === true, 'the Routing page does not alarm over it');
    const puts = [], conf = { routing_mode: '', rev: 'r1', x: 1 };
    const mode = load({ state: fresh, refreshApplyState: async () => {}, api: { get: async () => ({ ...conf }), put: async (...a) => puts.push(JSON.stringify(a)) } },
      `${functionSource(app, 'noSitesChosen')}\n${functionSource(errs, 'settleMode')}\n${functionSource(errs, 'modeLine')}\nglobalThis.settleMode = settleMode; globalThis.modeLine = modeLine;`);
    await mode.settleMode();
    check(puts.join() === '["/api/config",{"routing_mode":"hybrid","rev":"r1","x":1},{"If-Match":"r1"}]', 'it is saved like a choice in Settings', puts.join());
    conf.routing_mode = 'mixed'; await mode.settleMode();
    check(puts.length === 1, 'a choice made meanwhile stays');
    const line = async (m, name, st = fresh) => { conf.routing_mode = m; const got = []; mode.state = st; await mode.modeLine({ appendChild: (x) => got.push(x) }, { platform: { name } }); return got.map(said).join('|'); };
    const fast = await line('fast', 'openwrt'), hyb = await line('hybrid', 'openwrt');
    check(/^The router does this by itself/.test(fast) && !/sing-box/.test(fast) && /lower the speed/.test(hyb) && await line('hybrid', 'keenetic') === fast, 'the first Review says what it means for the devices', fast + ' | ' + hyb);
    check(await line('mixed', 'openwrt') === '' && await line('', 'openwrt') === '', 'and nothing where the devices go direct');
    check(await line('fast', 'openwrt', { ...fresh, profile: { routing_lists: [] } }) === '', 'nor where no site is sent anywhere yet');
    const open = functionSource(app, 'openReviewChanges');
    check(/if \(modeSettles\(\) && !noSitesChosen\(\)\) await loadChunk\("page-errors"\)\.then\(\(\) => window\.settleMode\(\)\)\.catch\(\(\) => \{\}\);[^\n]*\n\s*await load\(false\);/.test(open), 'the mode is there before the plan is read');
  }

  // B3: nothing set up is not a fault, and "no sites chosen" has a way out.
  {
    const verdict = (profile, routing, singbox = {}) => load({ failoverState: {}, state: { profile, health: { singbox }, applyState: { routing } }, isNativeOnly: () => false, dashExitDead: () => false, findEndpoint: (id) => profile.endpoints.find((e) => e.id === id) },
      `${functionSource(app, 'foGroupNeedsCore')}\n${functionSource(app, 'exitsInUse')}\n${functionSource(app, 'coreWanters')}\n${functionSource(app, 'coreMissed')}\n${functionSource(app, 'noSitesChosen')}\n${functionSource(app, 'routeGap')}\n${functionSource(app, 'setupLeft')}\n${functionSource(app, 'listChoice')}\n${functionSource(app, 'listExit')}\n${functionSource(app, 'dashListExitDead')}\n${functionSource(app, 'computeVerdict')}\nglobalThis.v = computeVerdict();`).v;
    const none = verdict({ endpoints: [], routing_lists: [], rules: [] }, { enabled: true });
    const half = verdict({ endpoints: [ep('nl', { enabled: false })] }, { enabled: true, restorable: false }, { available: false });
    check(half.word === 'NOT SET UP' && /not finished yet/.test(half.verdict), 'half way through the setup it is not OFFLINE either', JSON.stringify(half));
    check(verdict({ endpoints: [ep('nl')], routing_lists: [{ outbound: 'nl' }] }, { enabled: true, restorable: true }, { available: false }).word === 'OFFLINE', 'a missing core after an Apply is still OFFLINE');
    check(none.word === 'NOT SET UP' && none.level === 'offline' && /as usual/.test(none.verdict), 'a new install reads as not set up, not as offline', JSON.stringify(none));
    check(verdict({ endpoints: [ep('a')] }, { enabled: true }).word === 'OFFLINE', 'a stopped core with a connection is still a fault');
    const open = verdict({ endpoints: [ep('a')] }, { enabled: true }, { running: true });
    check(open.word === 'UNPROTECTED' && open.href === '#routing' && /No sites/.test(open.sub), 'a connection with no list leads to choosing the sites', JSON.stringify(open));
    const proxy = verdict({ endpoints: [ep('a')] }, { enabled: true, proxy_only: true }, { running: true });
    check(proxy.word === 'PROXY ONLY' && proxy.href === '#settings?q=Routing%20mode', 'the proxy-only mode links to its setting', JSON.stringify(proxy));
    check(/v\.href \? el\("a", \{ href: v\.href \}, v\.hrefText\)/.test(functionSource(app, 'paintHero')), 'the hero draws that link');
    check(!/NO CHANGES/.test(app), 'the header pill says not set up too');
  }

  // Names the router's resolver does not take: every exit works, and the lists' sites go past them.
  {
    const nodes = {}; let fetched = 0;
    const paint = (level, off, words = {}) => {
      for (const id of ['hero-pill', 'hero-ico', 'hero-word', 'hero-verdict', 'hero-sub']) nodes[id] = { id, style: {}, replaceChildren() {} };
      load({ state: { applyState: off ? { names_off: off } : {} }, document: { getElementById: (id) => nodes[id] || null }, t: (x) => x,
        errSaid: (x) => words[x] || x, errWords: () => { fetched++; }, paintDashHealth: () => {}, exitState: () => ({}), el: () => ({}), dashItemLink: () => ({}), nameOf: (x) => x,
        computeVerdict: () => ({ level, ico: '✓', word: level.toUpperCase(), verdict: 'as computed', sub: '' }) }, `${functionSource(app, 'paintHero')}\npaintHero();`);
      return [nodes['hero-word'].textContent, nodes['hero-verdict'].textContent, nodes['hero-pill'].className].join(' | ');
    };
    check(paint('selective', 'raw') === 'PARTLY | raw | hero-pill hero-warn' && fetched === 1, 'the hero is not green while the lists\' names are off, and asks for the words it lacks', paint('selective', 'raw'));
    fetched = 0;
    check(paint('protected', 'raw', { raw: 'in words' }) === 'PARTLY | in words | hero-pill hero-warn' && fetched === 0, 'said in the reader\'s words once they are there');
    check(paint('degraded', 'raw') === 'DEGRADED | as computed | hero-pill hero-warn' && paint('offline', 'raw').startsWith('OFFLINE'), 'a dead exit or a stopped core is said first');
    check(paint('selective', '') === 'SELECTIVE | as computed | hero-pill hero-ok', 'and nothing changes while the names are in force');

    const chip = { ico: { style: {} }, note: {}, classList: { contains: () => false }, getAttribute: () => 'd', querySelector: (q) => (q === '.rl-ico' ? chip.ico : chip.note) };
    const lists = (st) => { const out = { lists: null };
      load({ state: { profile: { routing_lists: [{ id: 'd', name: 'D', outbound: 'g' }] } }, dashListStatus: [st], dashHealth: out, document: { querySelectorAll: () => [chip], getElementById: () => null }, t: (x, n) => x.replace('{0}', n),
        errSaid: (x) => 'said ' + x, dashListExitDead: () => false, listExitReason: () => '', dashFeedSize: () => 0, paintDashHealth: () => {} }, `${functionSource(dashboard, 'paintDashLists')}\npaintDashLists();`);
      return out.lists; };
    const past = lists({ id: 'd', ok: false, status: 200, error: 'raw', past: true });
    check(past.down === 1 && past.bad.join() === 'D' && chip.note.textContent === 'goes past its exit' && chip.title === 'said raw', 'the Dashboard counts such a list as one with a problem and says what it is', JSON.stringify([past, chip.note, chip.title]));
    check(lists({ id: 'd', ok: true }).ok === 1, 'and as a working one when its names are in force');
  }

  check(/routeY = window\.scrollY/.test(functionSource(app, 'route')) && /if \(routeY && !window\.scrollY\) window\.scrollTo\(0, routeY\)/.test(functionSource(app, 'route')),
    'a redraw of the same page keeps the place the reader was at');

  // B10: a stopped core has three causes, and Diagnostics does not send the person back.
  {
    const dash = functionSource(app, 'paintCoreNotice');
    check(/const down = !!\(state\.applyState \|\| \{\}\)\.routing && coreMissed\(\) && !setupLeft\(\);/.test(dash) && /if \(!known\) paintCoreNotice\(true\);/.test(functionSource(app, 'refreshApplyState')),
      'a core that never ran is not called stopped before the page knows that nothing was applied');
    check(/paintCoreNotice\(true\)/.test(functionSource(app, 'renderDashboard')) && /paintCoreNotice\(\)/.test(functionSource(app, 'loadHealth')) && /coreDownPolls < 2/.test(dash),
      'the card about a stopped core follows the health poll, and one poll during an Apply does not bring it');
    check(/keenetic_names_\|fast_path/.test(app) && /INSTALL_SIMPLE/.test(app), 'Review leads to the guide when names need dnsmasq');
    check(/absent \? act\("#updater", t\("Install sing-box"\)\)\s*: profileDirty \? el\("button"[\s\S]{0,120}openReviewChanges\(\)[\s\S]{0,60}: act\("#diagnostics", t\("Open Diagnostics"\)\)/.test(dash),
      'not installed, waiting for Apply and stopped each get their own button');
    const eps = [ep('a'), ep('off', { enabled: false }), ep('w', { protocol: 'wireguard' }), ep('x', { engine: 'external' }), ep('spare')];
    const want = load({ state: { profile: { endpoints: eps, routing_lists: eps.slice(0, -1).map((e) => ({ outbound: e.id })).concat({ outbound: 'spare', enabled: false }) }, health: { singbox: { available: false } } }, findEndpoint: (id) => eps.find((e) => e.id === id) },
      `${functionSource(app, 'foGroupNeedsCore')}\n${functionSource(app, 'exitsInUse')}\n${functionSource(app, 'coreWanters')}\nglobalThis.v = coreWanters().map(e => e.id).join();`).v;
    check(want === 'a', 'only the switched-on connections that something uses and that need sing-box are named', want);
    // sing-box given up on: no alarm for a connection nothing uses, nor while the router runs without it.
    const missed = (profile, singbox, applyState) => load({ state: { profile, health: { singbox }, applyState }, isNativeOnly: () => false, findEndpoint: (id) => profile.endpoints.find((e) => e.id === id) },
      `${functionSource(app, 'foGroupNeedsCore')}\n${functionSource(app, 'exitsInUse')}\n${functionSource(app, 'coreWanters')}\n${functionSource(app, 'coreMissed')}\nglobalThis.v = coreMissed();`).v;
    const on = { routing: { enabled: true } }, gone = { available: false };
    const via = (list) => ({ endpoints: [ep('a'), ep('x', { engine: 'external' })], groups: [{ id: 'g', members: ['a', 'x'] }], ...list });
    check(missed(via({}), gone, on) === false && missed(via({ routing_lists: [{ outbound: 'x' }] }), gone, on) === false, 'without sing-box a connection that nothing uses is not a fault');
    check(missed(via({ routing_lists: [{ outbound: 'g' }] }), gone, on) === true && missed(via({ dns: { enabled: true, servers: [{ detour: 'a' }] } }), gone, on) === true
      && missed(via({ routing_lists: [{ outbound: 'a', enabled: false }] }), gone, on) === false, 'one behind a list, a group or a DNS server is');
    check(missed(via({ routing_lists: [{ outbound: 'a' }] }), gone, { ...on, core_guard: { engaged: true } }) === false
      && missed(via({ routing_lists: [{ outbound: 'a' }] }), gone, { routing: { enabled: false } }) === false, 'nor while the router runs without it or routing is off');
    check(missed(via({}), { available: true }, on) === true, 'an installed core that stopped is still a fault');
    check(/t\("The proxy engine is not running"\), row: "core"/.test(diagnostics), 'the Diagnostics problem opens its own check, not the Dashboard');
  }

  // B6: the answer "opens through the VPN" has a button.
  {
    const run = (profile, trace, results, entry = 'example.org') => {
      const env = { posts: [], toasts: [], hash: '' };
      const c = load({ state: { profile }, findGroup: (id) => (profile.groups || []).find((g) => g.id === id), location: { set hash(v) { env.hash = v; } },
        api: { post: async (p, b) => { env.posts.push([p, JSON.parse(JSON.stringify(b))]); return {}; } }, keepRev: () => {}, ifMatch: () => ({}), updateDirty: () => {}, toast: () => {}, toastSavedPendingApply: (m) => env.toasts.push(m) },
      `${['diagAddToList', 'diagListPicker', 'diagNewList', 'askSendButton'].map((f) => functionSource(diagnostics, f)).join('\n')}\nglobalThis.run = askSendButton;`);
      return { env, state: c.state, n: c.run(entry, trace, { results }) };
    };
    const shut = { egress: 'direct', reachable: false }, nl = { egress: 'nl', name: 'NL', reachable: true };
    const lists = [{ id: 'l', name: 'Mine', outbound: 'nl', manual: ['a.example'] }, { id: 'dead', name: 'Dead', outbound: 'de' }, { id: 'kids', outbound: 'nl', scope_mode: 'only' }];
    const eps = [ep('nl'), ep('de')];
    const hit = run({ endpoints: eps, routing_lists: lists }, { configured: [], connections: [] }, [shut, nl]);
    const [send, add] = nodes(hit.n, (x) => x.tag === 'button'), sel = nodes(hit.n, (x) => x.tag === 'select')[0];
    check(said(send) === 'Send example.org through the VPN' && nodes(sel, (x) => x.tag === 'option').map(said).join() === 'Mine,New list',
      'a site that opens only through a connection is offered to the lists that use it', said(hit.n));
    sel.value = 'l'; send.onclick(); await add.onclick();
    check(hit.env.posts.length === 1 && hit.env.posts[0][1].manual.join() === 'a.example,example.org' && hit.env.toasts.length === 1 && send.textContent === 'Added, waits for Apply',
      'it is added to the chosen list and said to wait for Apply', JSON.stringify(hit.env));
    const fresh = run({ endpoints: eps, routing_lists: [] }, null, [shut, nl]);
    nodes(fresh.n, (x) => x.tag === 'button')[0].onclick();
    check(fresh.env.hash === '#routing' && JSON.stringify(fresh.state.newList) === '{"name":"example.org","manual":["example.org"],"outbound":"nl"}', 'with no list the form opens with the site and the connection filled in', JSON.stringify(fresh.state.newList));
    check(/if \(state\.newList\) \{ openRoutingList\(null, state\.newList\); state\.newList = null; \}/.test(functionSource(app, 'renderRouting')) && /Object\.assign\(\{ id: ""[^\n]*\}, fill\);/.test(functionSource(routing, 'openRoutingList')), 'Routing opens that form');
    const no = [run({ endpoints: eps }, null, [{ egress: 'direct', reachable: true }, nl]), run({ endpoints: eps }, null, [shut, { egress: 'nl', reachable: false }]),
      run({ endpoints: eps }, { configured: [{ kind: 'list', id: 'l', outbound: 'de' }] }, [shut, nl]), run({ endpoints: eps, rules: [{ default: true, outbound: 'nl' }] }, null, [shut, nl])];
    check(no.every((x) => x.n === null), 'no button where it opens directly, opens nowhere, or something routes it already');
    check(/href: "#diagnostics" \}, t\("A site does not open\?"\)/.test(functionSource(app, 'paintDashHealth')), 'the Dashboard has the way to that question');
  }

  // B7, B8, B9: the first Review, the note beside the buttons, and what a kept Apply says.
  {
    const src = `${functionSource(app, 'noSitesChosen')}\n${functionSource(app, 'routeGap')}\n`;
    const first = (profile) => load({ state: { profile }, exitLabel: (o) => ({ nl: 'My VPN' })[o] || o }, `${src}${functionSource(app, 'firstApplyList')}\nglobalThis.n = firstApplyList();`).n;
    const full = said(first({ endpoints: [ep('nl', { name: 'My VPN' }), ep('off', { enabled: false })], routing_lists: [{ id: 'yt', name: 'YouTube', outbound: 'nl' }] }));
    check(full === 'Connections: My VPN. Lists: YouTube → My VPN.', 'the first Review names the connections and where each list goes', full);
    const bare = first({ endpoints: [ep('nl')], routing_lists: [] });
    check(/No sites are sent/.test(said(bare)) && acts(bare).join() === 'Choose sites #routing', 'and says that no site is chosen yet', said(bare));
    check(/const first = firstApplyList\(\);\s*body\.appendChild\(first\);/.test(app) && !/baseline to compare against/.test(app), 'it does not speak of a baseline');
    const banner = (profile, more = {}) => {
      const host = { dataset: {}, hidden: true, children: [], setAttribute() {}, removeAttribute() {}, appendChild(x) { this.children.push(x); }, set textContent(_) { this.children = []; } };
      const c = load({ document: { getElementById: () => host }, state: { profile, applyPhase: more.phase || 'applied', applyProblems: [], applyState: { routing: {} } }, profileDirty: !!more.dirty, setApplyPhase: () => {}, applyStageText: (s) => s, routingIsOff: () => false,
        dashListExitDead: (l) => (more.down || []).includes(l.outbound), listExit: (l) => l.outbound, nameOf: (id) => (profile.endpoints.find((e) => e.id === id) || {}).name, dashOpenItem: (id) => { host.opened = id; } },
        `${src}${functionSource(app, 'renderApplyBanner')}\nglobalThis.run = renderApplyBanner;`);
      c.run();
      return host;
    };
    const ok = banner({ endpoints: [ep('nl')], routing_lists: [{ id: 'yt', outbound: 'nl' }] });
    check(!ok.hidden && /Saved and working on the router\. Reopen the site/.test(said(ok)) && acts(ok).join() === 'Check a site #diagnostics,Close', 'a kept Apply says to reopen the site, with a way to check it', said(ok));
    check(/No sites are sent/.test(said(banner({ endpoints: [ep('nl')], routing_lists: [] }))), 'and that no site goes through the VPN when none does');
    // The server's address as a letter from the provider or a terminal gives it: each part to its own field.
    {
      const c = load({}, functionSource(fs.readFileSync('web/dist/page-server.js', 'utf8'), 'sshTyped') + '\nglobalThis.run = (v) => { const r = sshTyped(v); return [r.host, r.port, r.user].join("|"); };');
      const rows = { 'vps.example.com': 'vps.example.com||', ' 203.0.113.10 ': '203.0.113.10||', 'root@203.0.113.10': '203.0.113.10||root', '203.0.113.10:2222': '203.0.113.10|2222|',
        'ssh root@203.0.113.10 -p 2222': '203.0.113.10|2222|root', 'ssh -p 2222 admin@vps.example.com': 'vps.example.com|2222|admin', 'ssh://root@vps.example.com:2222/': 'vps.example.com|2222|root',
        'https://vps.example.com:8443/panel': 'vps.example.com||', '2001:db8::1': '2001:db8::1||', '[2001:db8::1]:2222': '2001:db8::1|2222|', 'root@2001:db8::1': '2001:db8::1||root',
        'ssh -i key root@vps.example.com': 'ssh -i key root@vps.example.com||', 'my server': 'my server||', '': '||' };
      const off = Object.keys(rows).filter((k) => c.run(k) !== rows[k]).map((k) => k + ' -> ' + c.run(k));
      check(off.length === 0, 'a pasted server address is read into its parts', off.join('; '));
      check(/host\.addEventListener\("change", spread\);/.test(fs.readFileSync('web/dist/page-server.js', 'utf8')) && /const checks = \(withSecret\) => \{\n    spread\(\);/.test(fs.readFileSync('web/dist/page-server.js', 'utf8')), 'and the form does so when the field is left and before it is sent');
    }
    // The stages of an Apply in plain words, every one the daemon names (setStage and the executor's steps).
    {
      const go = fs.readdirSync('internal/server').filter((f) => /\.go$/.test(f) && !/_test\.go$/.test(f)).map((f) => fs.readFileSync('internal/server/' + f, 'utf8')).join('\n');
      const stages = [...new Set([...go.matchAll(/\bsetStage\("([a-z_]+)"\)/g), ...go.matchAll(/^\tstep[A-Z]\w+ += "([a-z_]+)"$/gm)].map((m) => m[1]))];
      const errs = fs.readFileSync('web/dist/page-errors.js', 'utf8'), at = errs.indexOf('const STAGE_WORDS = ['), end = errs.indexOf('\n];', at) + 3;
      const c = load({ window: {}, L: (s) => s }, `${errs.slice(at, end)}\n${functionSource(errs, 'stageWords')}\nwindow.stageWords = stageWords;\n${functionSource(app, 'applyStageText')}\nglobalThis.run = applyStageText;`);
      const raw = stages.filter((s) => c.run(s) === s.replace(/_/g, ' '));
      check(stages.length >= 18 && raw.length === 0 && c.run('native_prepare') === 'setting up the tunnels' && c.run('new_thing') === 'new thing', 'every stage of an Apply is said in plain words', stages.length + ' ' + raw.join());
      // The words came with a review that needed that file for something else: an ordinary Apply went on saying "kernel".
      let asked = 0;
      const ph = load({ state: {}, _applyPhaseTimer: null, errWords: () => { asked++; }, renderApplyBanner() {}, renderHeader() {}, clearTimeout() {}, setTimeout() {}, document: { getElementById: () => null } }, functionSource(app, 'setApplyPhase') + '\nglobalThis.run = setApplyPhase;');
      ph.run('applying'); const first = asked; ph.run('');
      check(first === 1 && asked === 1, 'an Apply that starts asks for the file with those words');
      check(load({ window: {} }, functionSource(app, 'applyStageText') + '\nglobalThis.run = applyStageText;').run('kernel_plane') === 'kernel plane', 'and as the daemon calls it until those words are loaded');
    }
    // 28.12: "the previous configuration is still active" stood over a card that said it was NOT restored.
    const still = (phase) => /still active/.test(said(banner({ endpoints: [] }, { phase })));
    check(still('failed') && !still('unrestored') && /Apply failed/.test(said(banner({ endpoints: [] }, { phase: 'unrestored' }))) && /setApplyPhase\(restored \? "failed" : "unrestored"\);/.test(app),
      'the bar of a failed Apply does not claim what was not restored');
    check(/if \(st\.rollback_failed\) \{ title = t\("The rollback did not finish\. Press «Roll back now» again\."\); detail = st\.rollback_error \|\| "";/.test(app), 'a failed rollback says what to press; the reason is in small print');
    // 28.12: with a mistyped key the bar said in green that all works, on the page where a newcomer waits for it.
    const dead = banner({ endpoints: [ep('nl', { name: 'My VPN' }), ep('de')], routing_lists: [{ id: 'a', name: 'A', outbound: 'de' }, { id: 'yt', name: 'YouTube', outbound: 'nl' }] }, { down: ['nl'] });
    check(/ab-warn/.test(dead.className) && /^Applied & saved\. The list «YouTube» goes through «My VPN», which is not working/.test(said(dead).trim()) && acts(dead).join() === 'Open «My VPN» #connections,Close',
      'nor does it say so while the server does not answer', dead.className + said(dead) + acts(dead));
    nodes(dead, (n) => n.tag === 'a')[0].attrs.onclick({ preventDefault() {} });
    check(dead.opened === 'nl' && /ab-ok/.test(ok.className), 'its button opens that connection', dead.opened);
    check(/dashListExitDead/.test(functionSource(app, 'renderApplyBanner')) && /renderApplyBanner\(\);\n\}/.test(functionSource(app, 'reflectDirty')), 'and it is read again with every look at the state');
    check(banner({ endpoints: [ep('nl')] }, { dirty: true }).hidden, 'it goes when something new waits');
    check((app.match(/setApplyPhase\("applied", first \? 0 : 10000\)/g) || []).length === 2, 'after the first Apply it stays until it is closed');
  }

  // 28.12: a verdict from before the Apply is not said of what runs after it, from the first second on.
  {
    let timer = null, drawn = 0; const asked = [];
    const c = load({ window: { dispatchEvent() {} }, CustomEvent: function () {}, clearTimeout() {}, setTimeout: (f) => { timer = f; return 1; }, findEndpoint: (id) => id !== 'gone',
      healthMap: { a: { state: 'down' }, b: { state: 'alive' }, gone: { state: 'down' } }, refreshPills: () => { drawn++; }, pollHealth: () => { asked.push('poll'); },
      api: { post: async (u) => { asked.push(u); return { id: 'a', state: 'alive' }; } } },
      `const afterFixProbing = new Set(); let afterFixTimer = 0;\n${functionSource(app, 'afterFix')}\nglobalThis.run = afterFix; globalThis.probing = afterFixProbing;`);
    c.run('apply');
    check([...c.probing].join() === 'a' && drawn === 1 && !asked.length, 'what was down reads "Checking" as soon as the Apply is done', [...c.probing].join());
    c.healthMap.b.state = 'down';
    await timer();
    check(asked.join() === '/api/health/test/a,/api/health/test/b' && c.probing.size === 0 && c.healthMap.a.state === 'alive', 'then it is asked again and gets its new verdict', asked.join());
    c.healthMap.b.state = 'alive'; asked.length = 0; c.run('apply'); await timer();
    check(asked.join() === 'poll', 'with none down the states are only read again', asked.join());
  }

  // B15: Add waits for the router's answer instead of refusing a good link a second after the paste.
  {
    const btn = el('button', {}, 'Add'), say = el('div', {});
    say.replaceChildren = (...k) => { say.children = k; };
    let form = { busy: true, verified: false }, fire = null, why = 'not checked';
    const c = load({}, `${functionSource(conns, 'gateAdd')}\nglobalThis.run = gateAdd;`);
    c.run(btn, { onSupport: (fn) => { fire = fn; fn(); }, support: () => form, supportError: () => why }, say);
    check(btn.disabled === true && btn.textContent === 'Checking your router…' && said(say) === '', 'while the check runs Add is off and says why', btn.textContent + said(say));
    form = { busy: false, verified: true }; why = ''; fire();
    check(btn.disabled === false && btn.textContent === 'Add' && said(say) === '', 'the answer turns it on');
    form = { busy: false, verified: false, retry: () => {} }; why = 'could not check'; fire();
    check(btn.disabled === true && /could not check/.test(said(say)) && acts(say).join() === 'Retry', 'a failed check has Retry beside it', said(say));
    form = { busy: false, verified: true, needsCore: true, other: () => '' }; why = 'needs sing-box'; fire();
    check(btn.disabled === true && /needs sing-box/.test(said(say)), 'one the daemon would refuse as it is stays refused', said(say));
    form.note = 'VLESS needs sing-box'; why = ''; fire();
    check(btn.disabled === false && btn.textContent === 'Save switched off' && said(say).trim() === 'VLESS needs sing-box', 'a pasted link that lacks only sing-box is saved switched off, not lost', btn.textContent + said(say));
    check(btn.className === 'btn btn-primary', 'which is the button to press when nothing else is offered', btn.className);
    form.other = () => el('button', {}, 'Let the router itself run it'); fire();
    check(acts(say).join() === 'Let the router itself run it', 'and where the router could run it, the button for that is beside it', said(say));
    check(btn.className === 'btn btn-ghost' && /letRouterRun\("btn btn-sm btn-primary", loadProtocolCapabilities\)/.test(conns), 'as the main one of the two', btn.className);
    form = { busy: false, verified: true, other: () => '' }; fire();
    check(btn.className === 'btn btn-primary' && btn.textContent === 'Add', 'after it Add is the main one again', btn.className);
    // Saved off for that alone, it is marked for the daemon to switch on (internal/server/heldon.go); one the
    // user switched off is not.
    check(/if \(needsCore && ep\.enabled !== false \|\| ep\.xhttp_held\) out\.held = \{\};/.test(functionSource(conns, 'manualForm')), 'a connection saved off for want of sing-box is marked to go on with it');
    {
      const toasts = []; let reads = 0;
      const u = load({ toast: (m, k) => toasts.push(k + ':' + m), reread: async () => { reads++; } }, functionSource(updater, 'updSwitchedOn') + '\nglobalThis.run = updSwitchedOn;');
      await u.run(['a', 'b', 'c', 'd', 'e']);
      check(toasts.join() === 'ok:Switched on: a, b, c +2.' && reads === 1, 'an install names the connections that went on with it', toasts.join());
      check((updater.match(/if \((?:r && )?r\.switched_on\) await updSwitchedOn\(r\.switched_on\);/g) || []).length === 2, 'on both ways to install');
      let now = { id: 'x', enabled: true }, asked = 0;
      const o = load({ reread: async () => {}, findEndpoint: () => now, toggleEndpoint: async () => { asked++; } }, functionSource(conns, 'switchOnNow') + '\nglobalThis.run = switchOnNow;');
      await o.run({ id: 'x', enabled: false });
      now = { id: 'x', enabled: false }; await o.run({ id: 'x', enabled: false });
      check(asked === 1, 'the switch is not flipped back off when the daemon was first', String(asked));
    }
    const form2 = functionSource(conns, 'manualForm');
    check(/saved \? t\("This saved or imported type is retained/.test(form2) && /t\("This router cannot run \{0\}: \{1\}"/.test(form2) && /manualForm\(ep, true\)/.test(functionSource(conns, 'openEditEndpoint'))
      && /enabled: ep\.enabled !== false && !needsCore, params/.test(form2) && /if \(needsCore && saved && ep\.enabled !== false\) return/.test(form2)
      && /protocolCheckBusy = false; protoRetry\.disabled = false; onSupport\(\);/.test(form2), '"retained" is said of a stored connection only, and the button hears every answer');
  }

  // B11: the Add dialog leads with what a provider gives.
  {
    const add = functionSource(conns, 'openAddConnection');
    check(/const tabKeys = \[\["paste", L\("Link or file"\)\], \["sub", "Subscription"\], \["manual", L\("Fill in by hand"\)\], \["warp",/.test(add), 'the tabs start with the link or file and the subscription');
    check(/url\), targetField, adv,\s*el\("div", \{ style: "display:flex;gap:10px" \}, fetchBtn\)/.test(add) && /const adv = el\("details", \{ class: "form-adv"[^}]*\}, el\("summary", \{\}, t\("Advanced"\)\),[\s\S]{0,260}ua,[\s\S]{0,200}hw,[\s\S]{0,120}ta\)\);/.test(add)
      && /if \(s && \(s\.user_agent \|\| s\.hwid\)\) adv\.open = true;/.test(add), 'the subscription tab asks for the address; the rest is folded, open when it is in use');
    check(!/under Paste link/.test(conns), 'no hint names a tab that is not there');
  }

  // B12: after an install the next step follows the state.
  {
    const step = (profile, dirty) => { const c = load({ state: { profile }, profileDirty: dirty, openReviewChanges: () => {} }, `${functionSource(app, 'noSitesChosen')}\n${functionSource(updater, 'installedNextStep')}\nglobalThis.n = installedNextStep(['NL'], false, false);`); return acts(c.n).join() + ' / ' + said(c.n); };
    const aimed = { routing_lists: [{ outbound: 'nl' }] };
    check(/^\*Choose sites #routing \//.test(step({}, true)), 'after installing sing-box with no list the next step is the sites', step({}, true));
    check(/^\*Review & Apply \/.*to start NL/.test(step(aimed, true)), 'with something waiting it is Review & Apply', step(aimed, true));
    check(/^ \/.*next time the configuration is applied/.test(step(aimed, false)), 'with nothing waiting it offers no button', step(aimed, false));
    const offStep = load({ state: { profile: { endpoints: [{ id: 'nl', name: 'NL', enabled: false }] } }, profileDirty: true, noSitesChosen: () => true, lang: () => 'ru' }, `${functionSource(app, 'usedByText')}\n${functionSource(updater, 'installedNextStep')}\nglobalThis.n = installedNextStep([usedByText('NL (off)')], false, false);`).n;
    check(acts(offStep).join() === '*Open Connections #connections' && /turn your connection on/.test(said(offStep)), 'after the install a connection saved switched off is turned on next', said(offStep));
    check(/coreWanters\(\)\.length \? null : el\("div", \{ class: "desc" \}/.test(functionSource(app, 'renderUpdater')), '"nothing installed is normal" is not said above a missing engine');
  }

  // A tunnel stopped on the router: its card says where the traffic goes and starts it.
  {
    const node = (tag, attrs, ...kids) => { const n = { tag, attrs: attrs || {}, kids: kids.filter(Boolean), replaceChildren(...k) { n.kids = k.filter(Boolean); draws++; } }; return n; };
    let draws = 0, kind = 'ok', refuse = '';
    const said = [], posted = [], tested = [], healthMap = { wg: {} }, failoverState = {};
    const ctx = vm.createContext({ el: node, t: (s, ...a) => a.reduce((x, v, i) => x.replace('{' + i + '}', v), s), L: (s) => s, healthMap, failoverState, exitState: () => ({ kind }), errSaid: (s) => 'said ' + s,
      toast: (s, k) => said.push(k + ' ' + s), testEndpoint: async (e) => { tested.push(e.id); }, api: { post: async (u) => { posted.push(u); if (refuse) throw new Error(refuse); } } });
    vm.runInContext(oneLine(conns, 'tunnelStopped') + functionSource(conns, 'stoppedBlock') + conns.slice(conns.indexOf('const TUNNEL_START_WHY'), conns.indexOf('async function startTunnel')) + functionSource(conns, 'startTunnel') + '\nglobalThis.block = stoppedBlock;', ctx);
    const box = ctx.block({ id: 'wg' }), words = () => (box.hidden ? '' : box.kids.map((k) => k.tag + ':' + k.kids.join('')).join(' '));
    check(words() === '', 'nothing under a connection that works');
    failoverState.past = { wg: true }; box._live();
    check(words() === '', 'nor before it is known to be down');
    delete failoverState.past; healthMap.wg.cause_id = 'no-response'; kind = 'down'; box._live();
    check(words() === '', 'nor under one whose server is silent');
    failoverState.past = { wg: true }; box._live();
    check(words() === 'div:What is sent through this connection goes through your provider now.', 'one the router routes past is said to be passed', words());
    healthMap.wg.cause_id = 'tunnel-stopped'; box._live();
    const was = draws; box._live();
    check(/ button:Start the tunnel$/.test(words()) && draws === was, 'a stopped one has the button, and it is not redrawn under the finger', words());
    const btn = { textContent: 'Start the tunnel' };
    await box.kids[1].attrs.onclick({ currentTarget: btn });
    check(posted.join() === '/api/endpoints/wg/start' && tested.join() === 'wg' && !said.length && btn.disabled === false && btn.textContent === 'Start the tunnel', 'which starts it and tests it', JSON.stringify([posted, tested, said]));
    for (const [why, want] of [["it is disabled in the router's network settings", "err The tunnel did not start: it is disabled in the router's network settings"], ['RESOLVE_FAILED', 'err The tunnel did not start: said RESOLVE_FAILED']]) {
      refuse = why; said.length = 0;
      await box.kids[1].attrs.onclick({ currentTarget: btn });
      check(said.join() === want && tested.length === 1 && btn.disabled === false, 'a refusal is said with its reason', said.join());
    }
  }

  // B14, B13 and the words.
  {
    const panel = functionSource(conns, 'exitPanelFor');
    check(/box\.hidden = st\.kind !== "down" \|\| !!st\.fix \|\| tunnelStopped\(e\.id\) \|\| core\.running === false && foGroupNeedsCore/.test(panel) && panel.indexOf('box._live = ') > panel.indexOf('causeLine(e)') && /!isExternal && e\.engine !== "byedpi"\) \{\s*const box/.test(panel),
      'a connection that is down offers the update from a file where its cause is said');
    check(/\{ label: t\("Turn it on"\), onclick: async \(\) => \{\s*await toggleEndpoint\(ep\);/.test(panel) && /t\("Use in WayHop"\)/.test(panel), 'a router tunnel taken into use is turned on from its notice');
    check(/tn\("\{0\} connection\|\{0\} connections", items\.length\)/.test(app) && /t\("Connections: \{0\} of \{1\} working", up, eps\.length\)/.test(app) && !/Select an exit|Add as exit"/.test(conns), 'Connections and the Dashboard say connection, not exit');
    check(/t\("At least 12 characters\."\)/.test(functionSource(app, 'showAuthGate')) && !/Argon2id/.test(functionSource(app, 'showAuthGate')), 'the first password screen speaks plainly');
    check(!/or route everything/.test(app), 'the first-run steps promise only what the panel can do');
  }
}
// --- end u2 ---

// --- the walk of a new user from an empty router to the first Apply (24.12) ---
{
  const app = fs.readFileSync('web/dist/app.js', 'utf8'), dash = fs.readFileSync('web/dist/page-dashboard.js', 'utf8'), conn = fs.readFileSync('web/dist/page-connections.js', 'utf8');
  const routing = fs.readFileSync('web/dist/page-routing.js', 'utf8'), upd = fs.readFileSync('web/dist/page-updater.js', 'utf8');
  const from = (src, a, b) => { const i = src.indexOf(a), j = src.indexOf(b, i); if (i < 0 || j < 0) throw new Error('moved: ' + a); return src.slice(i, j); };
  // The first step opens the dialog, and one connection is turned on where the step is.
  const run = (eps, sb) => {
    const state = { applyState: { routing: {} }, profile: { endpoints: eps }, health: { singbox: sb } };
    const seen = [];
    const steps = new Function('state', 't', 'foGroupNeedsCore', 'setupAdd', 'setupOn', 'setupMode', 'openReviewChanges', 'el', 'location',
      from(dash, 'function setupSteps(after) {', '// setupAdd opens') + 'return setupSteps();')(
      state, s => s, () => true, () => seen.push('add'), (b, e) => seen.push('on ' + e.length), () => {}, () => {}, () => ({}), { set hash(h) { seen.push(h); } });
    return { steps, seen, step: id => steps.find(x => x.id === id) };
  };
  let r = run([], { available: true });
  r.step('add').go();
  check(r.seen.join() === 'add', 'the first setup step opens the add dialog, not a page with one more button', r.seen.join());
  r = run([{ id: 'a', enabled: false }], { available: true });
  r.step('on').go({});
  check(r.seen.join() === 'on 1' && !r.step('core'), 'a connection saved switched off is turned on from its setup step', r.seen.join());
  r = run([{ id: 'a', enabled: false }], { available: true, start_failed: true });
  check(r.step('core') && r.step('core').title === 'sing-box does not start' && r.step('on').wait === 'sing-box does not start', 'a sing-box that cannot start is a setup step of its own', JSON.stringify(r.steps.map(x => [x.id, x.title, x.wait])));
  r = run([{ id: 'a', enabled: false }], { available: false });
  check(r.step('core') && r.step('core').title === 'Install sing-box', 'a missing sing-box is still the step to install it');

  check(/errorBox\.textContent = errSaid\(authErrorText\(error, t\("Authentication failed\."\)\)\)/.test(app), 'a refusal on the password screen is said in the reader language');
  check(/core\.reason_code === "BINARY_NOT_RUNNABLE"/.test(conn), 'the connection form knows a core that is installed and cannot start');
  check(/_unfetched\$\/\.test\(f\.id/.test(app) && /\{ enabled: false \}, 0, "PATCH"\)/.test(app), 'a list whose feed never came can be switched off in Review');

  // A component that cannot start outranks "up to date" in the summary of the page.
  const verdict = new Function('updRows', 't', from(upd, 'function updVerdict() {', '\nasync function ').split('\n}\n')[0] + '\n}\nreturn updVerdict();');
  const v = verdict(new Map([['sing-box', { id: 'sing-box', state: 'current', managed: true, broken: 'why' }]]), (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]));
  check(v.level === 'err' && /does not start/.test(v.word) && /why/.test(v.sub), 'Components leads with a core that cannot start', JSON.stringify(v));
  // Nor is a WayHop whose update was undone "current" because its package is.
  const undone = verdict(new Map([['wayhop', { id: 'wayhop', state: 'other', managed: true, runs: 'Version 1 runs' }]]), (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]));
  check(undone.level === 'warn' && /package's version/.test(undone.word) && /^Version 1 runs/.test(undone.sub), 'Components says that another WayHop runs than the package', JSON.stringify(undone));
  check(/s\.runs_another && \(rec\.state === "current" \|\| rec\.state === "ahead"\)/.test(upd), 'a newer package in the catalog is offered whatever runs');

  // The dialog of ready-made lists may be closed while a feed is still being fetched.
  check(/if \(adding\) loadProfile\(\)\.then\(redraw\)/.test(routing) && /finally \{ adding--; if \(!document\.contains\(back\)\) redraw\(\); \}/.test(routing), 'the Routing page is drawn again after an add that outlived the dialog');
  check(!/runs in the proxy core\./.test(fs.readFileSync('internal/server/profile.go', 'utf8')), 'ready-made lists carry the catalogue text, which has a translation');
}

// --- a list's source that is asked for through the list's own connection (24.12) ---
{
  const app = fs.readFileSync('web/dist/app.js', 'utf8'), words = fs.readFileSync('web/dist/page-errors.js', 'utf8');
  const kinds = app.slice(app.indexOf('const ERR_KINDS = ['), app.indexOf('// errNode renders an error message'));
  const said = new Function('t', 'L', 'state', 'nameOf', kinds + words.replace('"use strict";', '') + 'return errSaid;')(
    (s, ...a) => s.replace(/\{(\d)\}/g, (_, i) => a[i]), s => s, { profile: {} }, x => x);
  const both = 'refresh "yt" domains: Get "https://example.com/x": dial tcp: i/o timeout; through "NL 1": ';
  const lead = "The list's source opens neither directly nor through «NL 1».";
  const mem = said(both + 'not enough free memory to start a proxy core for it: 30 MB free, 64 MB needed');
  check(mem === lead + ' The router has too little free memory to download it that way.', 'a source that opens neither way says what stopped the connection', mem);
  const start = said(both + 'the proxy core did not start: start sing-box: fork/exec: no such file or directory');
  check(start === lead + ' sing-box failed to start', 'a helper core that did not start is not called a refused configuration', start);
  const two = said(both + 'dial tcp: connect: connection refused; through "DE": its interface is not up');
  check(two.startsWith("The list's source opens neither directly nor through «NL 1», «DE». The server refused the connection"), 'every way that was tried is named', two);
  const pair = said('refresh "yt": x: EOF; through "NL 1": no answer came through it\nrefresh "yt" domains: x: EOF; through "NL 1": no answer came through it');
  check(pair === lead + ' Nothing came back through it. Check this connection.', 'a list with two sources names its connection once', pair);
  check(!/neither/.test(said('refresh "yt" domains: Get "https://example.com/x": dial tcp: i/o timeout')), 'a source tried only directly is not said to have been tried twice');
  check(/list\.some\(f => f && f\.no_way\)\) await errWords\(\);/.test(app), 'the list rows have the words for a both-ways error before they are painted');
  check(/f\.through \? t\("downloaded \{0\} through «\{1\}»"/.test(app), 'the list row says which connection brought its source');
}

// --- a link of Review to the page that is already open (25.12) ---
{
  const app = fs.readFileSync('web/dist/app.js', 'utf8');
  const open = (hash, dirty) => {
    const seen = [], location = { get hash() { return hash; }, set hash(h) { seen.push(h); } };
    new Function('location', 'hasUnsavedPageEdits', 'route', 'findEndpoint', 'seen', 'let focusTarget, selectedExitId;'
      + functionSource(app, 'goPage') + functionSource(app, 'dashOpenItem') + '; dashOpenItem("b"); seen.push(selectedExitId, focusTarget.id);')(
      location, () => dirty, () => seen.push('drawn'), (id) => ({ id }), seen);
    return seen.join();
  };
  check(open('#dashboard') === '#connections,b,b', 'a link to a connection opens its page', open('#dashboard'));
  check(open('#connections') === 'drawn,b,b', 'a link to a connection on its own page selects it there', open('#connections'));
  check(open('#connections', true) === 'b,b', 'unsaved edits of the page are not lost to a link', open('#connections', true));
  const stats = (state) => {
    const said = [];
    new Function('healthMap', 'exitState', 'el', 't', 'div', functionSource(app, 'paintStats') + '; paintStats(div, { id: "a", enabled: true });')(
      { a: { probes: 0 } }, () => ({ kind: state }), (tag, a, s) => s, (s) => s, { appendChild: (s) => said.push(s) });
    return said.join();
  };
  check(stats('checking') === 'checking…' && stats('down') === '', 'a connection said not to work is not "checking…" as well', stats('down'));
}

// --- routing cannot be switched on because sing-box is not installed (25.12) ---
{
  const app = fs.readFileSync('web/dist/app.js', 'utf8');
  const gone = new Function('return ' + /const coreGone = (s => .*);/.exec(app)[1])();
  const real = 'core: sing-box binary not found (/usr/bin/sing-box) — the config was not written because nothing would run it';
  check(gone(real) && gone('routing could not be switched back on: ' + real) && !gone('') && !gone(undefined) && !gone('core: exit status 1'), 'a missing sing-box is told from other causes');
  check(fs.readFileSync('internal/server/applyexec.go', 'utf8').includes('"sing-box binary not found (%s)'), 'the daemon still says it in those words');
  const banner = functionSource(app, 'renderRoutingSwitch'), card = functionSource(app, 'showApplyError');
  const paused = new Function(oneLine(app, 'guardPaused') + '; return guardPaused;')();
  const guardGo = fs.readFileSync('internal/server/corefreeform.go', 'utf8');
  check(paused(['list "a" is blocked (kill switch)', 'connections only sing-box carries are paused ("nl", "de 2")']) === 'nl, de 2' && paused([]) === ''
    && guardGo.includes('"connections only sing-box carries are paused ("') && guardGo.includes('"DNS servers only '), 'the line about running without sing-box names what is paused');
  check(/g\.reason === "absent" && !g\.error && !rerouted/.test(banner) && /quiet && noCoreHidden\(\) === seen/.test(banner), 'it can be put away only while no list or name lost its way through the VPN');
  check(/coreGone\(r\.error\) \? el\("a", \{ class: "btn btn-primary btn-sm", href: "#updater" \}, t\("Install sing-box"\)\)/.test(banner)
    && /errNode\(r\.error\)/.test(banner), 'the banner leads to installing it, in the reader\'s words');
  check(/spec\.noCore\) acts\.appendChild\(el\("a", \{ class: "btn btn-primary btn-sm", href: "#updater" \}/.test(card), 'so does the card');
  const made = [], node = (tag, a, ...kids) => { const n = { a, kids: kids.flat(), childNodes: [], style: {}, dataset: {}, appendChild(k) { n.kids.push(k); n.childNodes.push(k); } }; made.push(n); return n; };
  new Function('$', 'el', 't', 'a11yClick', 'hideApplyError', 'errNode', 'errSaid', 'spec', card + '; showApplyError(spec);')(
    () => node('div'), node, (s) => s, (n) => n, () => {}, (s) => s, () => 'another cause', { note: 'said by the caller', noCore: true, review: false });
  check(made.some(n => n.a && n.a.class === 'hint ae-note' && n.kids.join() === 'said by the caller'), 'a sentence of the panel is not taken for a daemon text');
  check(!/note: (?:d|data)\.remedy/.test(app) && (app.match(/errSaid\((?:d|data)\.remedy\)/g) || []).length === 3, 'the daemon\'s remedy still comes in the reader\'s words');
}

// 26.12: a failing list source is told as the core's own download only where a core runs.
check(fs.readFileSync('web/dist/app.js', 'utf8').includes('if (err && sbx.running && coreFetched(lists[id])) {'), 'no core runs: the list warning does not speak of its download');

// 27.12: a routing mode that only lacks sing-box says so, and is not offered as ready to use.
{
  const app = fs.readFileSync('web/dist/app.js', 'utf8');
  const word = (mode, core, pbr, plat) => {
    const o = { value: mode, dataset: { capability: 'routing.mode.' + mode, baseLabel: 'TUNLABEL' } };
    const items = { 'engine.singbox': core, 'pbr.kernel': { state: pbr } };
    items[o.dataset.capability] = { state: core.state === 'supported' && pbr === 'supported' ? 'supported' : 'available_after_install', reason_code: 'MISSING_BINARY' };
    new Function('t', 'modeMixed', 'modeHybrid', 'o', 'items', 'plat', functionSource(app, 'modeLacksCore') + functionSource(app, 'setCapabilityOption') + 'setCapabilityOption(o, items, true, plat);')(
      (s) => s, 'M', 'H', o, items, plat);
    return [o.disabled, o.textContent.replace('TUNLABEL', '')].join();
  };
  const gone = { state: 'available_after_install', reason_code: 'MISSING_BINARY' }, here = { state: 'supported' };
  check(['mixed', 'tun', 'hybrid'].every(m => word(m, gone, 'supported', 'openwrt') === 'true, — needs sing-box'), 'without sing-box every mode it carries says what is missing');
  check(word('hybrid', gone, 'available_after_install', 'openwrt') === 'true, — unavailable on this router' && word('fast', gone, 'available_after_install', 'openwrt') === 'true, — unavailable on this router',
    'a mode the kernel plane fails is not promised for installing sing-box');
  check(word('tun', { state: 'available_after_install', reason_code: 'BINARY_NOT_RUNNABLE' }, 'supported', 'openwrt') === 'true, — unavailable on this router', 'nor one whose sing-box is there and does not start');
  check(word('tun', here, 'supported', 'keenetic') === 'false, — sing-box compatibility' && word('tun', gone, 'supported', 'keenetic') === 'true, — needs sing-box', 'KeeneticOS names it once');
  check(app.includes('(modeLacksCore(items, selectedID) ? t("Install sing-box on the Components page.") : capabilityExplanation(selected))'), 'a saved mode that lacks it says where to get it, in the reader\'s words');
}

// 28.12: "Report a problem" shows the very text it saves, names no address of its owner's, and lets
// itself be asked again; an empty router is not called working, nor broken.
{
  const fmt = (x, ...a) => String(x).replace(/\{(\d)\}/g, (_, i) => a[i]);
  const el = (tag, attrs, ...kids) => {
    const n = Object.assign(tinyEl(tag, attrs, ...kids), { isConnected: true, clicks: 0, focused: 0, remove() {}, click() { this.clicks++; }, focus() { this.focused++; },
      replaceChildren(...k) { this.children = k; }, querySelector: () => null });
    for (const f of ['hidden', 'disabled']) n[f] = (attrs || {})[f] != null;
    let own = ''; // as in a browser, setting the text drops the children
    Object.defineProperty(n, 'textContent', { get: () => own, set(x) { own = x; this.children = []; } });
    return n;
  };
  const words = (n) => n == null ? '' : typeof n === 'string' ? n : n.textContent && !(n.children || []).length ? n.textContent : (n.children || []).map(words).join(' ');
  const find = (n, p) => { let got = null; walk(n, (x) => { if (!got && x && x.attrs && p(x)) got = x; }); return got; };
  const report = (answers) => {
    const blobs = [], links = [], copied = [], asked = []; let shown = null;
    const context = vm.createContext({ el, t: fmt, Date, setTimeout: () => 0, waitForAuthentication: async () => {}, handleAuthAPIError: (e) => e, errNode: (m) => m, fmtBytes: (n) => n + ' B',
      apiErr: async (r) => new Error('HTTP ' + r.status), copyText: (x) => copied.push(x), modal: (o) => { shown = o; }, Blob: class { constructor(p, o) { this.text = p.join(''); this.size = this.text.length; blobs.push(this.text, o ? o.type : ''); } },
      URL: { createObjectURL: () => 'blob:1', revokeObjectURL() {} }, document: { body: { appendChild: (a) => links.push(a) } },
      fetchRead: async (p) => { asked.push(p); const a = answers.shift(); return a === undefined ? { ok: false, status: 500 } : { ok: true, text: async () => a }; } });
    vm.runInContext(`${functionSource(diagnostics, 'reportProblem')}\nreportProblem();`, context);
    const foot = shown.footer, by = (x) => foot.find((n) => words(n) === x);
    return { shown, blobs, links, copied, asked, save: by('Save the file'), copy: by('Copy'), hub: by('Write on GitHub'), say: find(shown.body, (n) => n.attrs.role === 'status'), look: find(shown.body, (n) => n.tag === 'details' || n.tagName === 'DETAILS'), pre: find(shown.body, (n) => n.attrs.class === 'log-view') };
  };
  const settle = () => new Promise((r) => setTimeout(r, 15));
  const file = '{\n  "log": "<b>ip1</b>"\n}\n';
  const r = report([file]);
  check(r.shown.title === 'Report a problem' && r.save.disabled && r.copy.disabled && r.look.hidden && /up to 20 seconds/.test(words(r.say)), 'nothing can be saved before there is a file');
  await settle();
  check(r.asked.join() === '/api/support-bundle' && !r.save.disabled && !r.copy.disabled && !r.look.hidden && r.pre.textContent === file && r.save.focused === 1 && /is ready: 26 B/.test(words(r.say)), 'then it can be read, saved and copied', words(r.say));
  r.blobs.length = 0; r.save.attrs.onclick(); r.copy.attrs.onclick();
  check(r.blobs[0] === file && r.copied[0] === file && r.links.length === 1 && r.links[0].clicks === 1 && /^wayhop-report-\d{4}-\d\d-\d\d\.json$/.test(r.links[0].attrs.download), 'what is saved and copied is what was shown, under a name that says nothing about the router', r.links[0] && r.links[0].attrs.download);
  check(r.hub.attrs.href === 'https://github.com/awadak3davra/wayhop/issues/new' && /noreferrer/.test(r.hub.attrs.rel) && r.hub.attrs.target === '_blank', 'GitHub is not told where the panel is');
  check(/hint full/.test(functionSource(diagnostics, 'reportProblem')) && /stay, and so do/.test(words(r.shown.body)), 'what stays in the file is said in full, not behind the (i)');
  const again = report([undefined, file]); await settle();
  const retry = find(again.say, (n) => words(n) === 'Retry');
  check(again.save.disabled && /HTTP 500/.test(words(again.say)) && !!retry, 'a failure is said, with a way to ask again', words(again.say));
  await retry.attrs.onclick(); await settle();
  check(!again.save.disabled && again.pre.textContent === file, 'and the second answer counts');
  check(/onclick: \(\) => reportProblem\(\) \}, t\("Report a problem"\)/.test(functionSource(diagnostics, 'diagRunControls')) && /diagCopyControls\(\)/.test(functionSource(diagnostics, 'healthBatteryCard')), 'it stands at the top of Diagnostics; the check\'s own report stands with its results');

  const now = async (st, core) => {
    const answers = { '/api/health': { singbox: core }, '/api/pbr/status': { installed: false, zones: 0 }, '/api/state': st, '/api/routing/traffic': {} };
    const context = vm.createContext({ el, t: fmt, state: { profile: { rules: [], dns: {}, routing_lists: [] } }, nameOf: (x) => x, api: { get: async (p) => answers[p] } });
    vm.runInContext(`${functionSource(diagnostics, 'diagNowCard')}\nglobalThis.card = diagNowCard();`, context);
    await settle(); return words(context.card);
  };
  const bare = await now({ nothing_configured: true }, { running: false }), off = await now({ nothing_configured: false }, { running: false });
  check(/does not route anything yet/.test(bare) && !/should be running|press Apply|expected but/.test(bare), 'an empty router is not told that sing-box should be running', bare);
  check(/should be running but is not/.test(off) && /press Apply/.test(off), 'one with settings is', off);
  const verdict = (nothing, problems) => {
    const nodes = {}; for (const id of ['diag-v-head', 'diag-v-list', 'diag-v-run', 'hbat-run']) nodes[id] = Object.assign(el('div', {}), { id });
    const context = vm.createContext({ el, t: fmt, tn: (k, n) => fmt(k.split('|')[n === 1 ? 0 : 1], n), document: { getElementById: (id) => nodes[id] }, diagLive: {}, diagProblems: () => problems, state: { applyState: { nothing_configured: nothing } },
      redrawInto() {}, statusPill: () => '', fmtAgo: () => '', diagGoTo() {}, diagOpenCheck() {} });
    vm.runInContext(`${functionSource(diagnostics, 'paintDiagVerdict')}\npaintDiagVerdict();`, context);
    return nodes['diag-v-head'].children[0].attrs.class + ' ' + words(nodes['diag-v-head']);
  };
  check(/hero-muted NOT SET UP Nothing is configured yet/.test(verdict(true, [])) && /hero-ok ✓ Everything/.test(verdict(false, [])) && /hero-err 1 problem/.test(verdict(true, [{ kind: 'err', text: 'x', href: '#a' }])),
    'the page\'s verdict says so too, and a problem still outranks it', verdict(true, []) + ' | ' + verdict(true, [{ kind: 'err', text: 'x', href: '#a' }]));
}

// 28.12: an idle line was drawn as 43 Mbit/s. The rate was counted over the time between two paints, so two
// answers in a row, or one slow one, made any figure of the same bytes.
{
  const node = { textContent: '', innerHTML: '', append(...k) { this.textContent = k.map((x) => x.textContent ?? x).join(''); }, closest: () => null };
  const sent = [], context = vm.createContext({ node, sent, Date: { now: () => { throw new Error('the page clock'); } }, el: (tag, a, x) => ({ textContent: x }), t: (x) => x, fmtRate: String, document: { getElementById: () => null },
    wanIface: (l) => l.find((f) => f.name === 'wan'), paintIfaceList() {}, pushIfaceRates: (m) => sent.push(m.wan ? Math.round(m.wan.down) : null), pushOutboundRates() {} });
  vm.runInContext(`let prevIfaces = {}, graphWan = ''; ${functionSource(app, 'paintThroughput')}
    globalThis.at = (now, rx) => { paintThroughput(node, [{ name: 'wan', rx_bytes: rx, tx_bytes: 0 }], 'wan', now); return node.textContent; };`, context);
  const said = [[100, 0], [100.01, 30000], [105, 5000], [110, 1255000], [110.4, 1300000], [111, 1505000], [150, 9e9], [155, 9e9], [3, 100], [8, 5100], [NaN, 6000], [13, 10100]].map(([now, rx]) => context.at(now, rx));
  check(sent.join() === [null, null, 1000, 250000, null, 250000, null, 0, null, 1000, null, null].join(), 'speed is counted by the router\'s clock, over a second at least, and not across a gap or a restart', JSON.stringify(sent));
  check(said[1] === '…' && said[2] === '↓8 ↑0 kbit/s' && said[3] === '↓2 ↑0 Mbit/s', 'and the tile says the same', said.join(' | '));
  check(/paintThroughput\(thru, si\.interfaces \|\| \[\], si\.wan, si\.uptime_ms \/ 1000\)/.test(functionSource(app, 'paintSystem')), 'the time comes with the counters');
}

// An address pasted as a provider gives it is taken apart into the form's own fields.
{
  const dnsSrc = fs.readFileSync('web/dist/page-dns.js', 'utf8');
  const split = new Function(functionSource(app, "splitAddress") + "; return splitAddress;")();
  const parts = v => { const a = split(v); return a && [a.scheme, a.host, a.port, a.path].join("|"); };
  for (const [v, want] of [["dns.example", null], ["192.0.2.7", null], ["2001:db8::7", null], ["dns example", null], ["vless://id@vpn.example:443?x=1", null], ["", null],
    [" https://dns.example/dns-query ", "https|dns.example||/dns-query"], ["192.0.2.7:5353", "|192.0.2.7|5353|"], ["[2001:db8::7]:853", "|2001:db8::7|853|"], ["[2001:db8::7]", "|2001:db8::7||"],
    ["dns.example/q", "|dns.example||/q"], ["https://dns.example/q{?dns}", "https|dns.example||/q{?dns}"], ["TLS://dns.example", "tls|dns.example||"], ["https://пример.рф:8443/", "https|пример.рф|8443|/"]])
    check(parts(v) === want, `"${v}" is taken apart into ${want} (got ${parts(v)})`);
  const schemes = dnsSrc.match(/const DNS_SCHEMES = .*;/)[0];
  const fit = new Function("splitAddress", "DNS_ENC_TYPES", "DNS_NET_TYPES", schemes + functionSource(dnsSrc, "dnsBootable") + functionSource(dnsSrc, "dnsFitAddress") + "; return dnsFitAddress;")(split, ["https", "tls", "quic", "h3"], ["https", "tls", "quic", "h3", "udp", "tcp"]);
  const others = [{ tag: "off", type: "https", server: "192.0.2.1", enabled: false }, { tag: "named", type: "https", server: "a.example", enabled: true }, { tag: "ip", type: "tls", server: "192.0.2.2", enabled: true }];
  const form = (server, type, more = {}) => { const f = Object.fromEntries(Object.entries({ type, server, port: "1", path: "/old", boot: "", ...more }).map(([k, v]) => [k, { value: v }])); fit(f, others); return Object.values(f).map(x => x.value).join("|"); };
  check(form("https://dns.example/dns-query", "tls") === "https|dns.example||/dns-query|ip", "a DoH address fills type, server, port, path, and the bootstrap a name needs");
  check(form("https://192.0.2.7/q{?dns}", "tls") === "https|192.0.2.7||/q|", "the template a provider documents its address with is no part of the path");
  check(form("192.0.2.7", "https", { path: "/q{?dns}" }) === "https|192.0.2.7|1|/q|", "nor when only the path was pasted");
  check(form("tls://192.0.2.7", "https") === "tls|192.0.2.7|||", "an address needs no bootstrap, and the old port and path do not stay");
  check(form("192.0.2.7:5353", "udp") === "udp|192.0.2.7|5353|/old|", "a port typed after the address moves to its field and changes nothing else");
  check(form("dns.example/q", "udp") === "https|dns.example|1|/q|ip", "an address with a path is DoH");
  check(form("dns.example", "tls", { boot: "named" }) === "tls|dns.example|1|/old|named", "a chosen bootstrap stays");
  check(form("dns.example", "udp") === "udp|dns.example|1|/old|", "a plain resolver needs none");
  check(form("sdns://AgcAAAA", "https") === "https|sdns://AgcAAAA|1|/old|", "what cannot be read stays as typed");
}

{
  const said = new Function('t', 'el', 'masqueTexts', 'redactSecrets', 'toast', 'copyText',
    `${functionSource(conns, 'appOnlyLink')}; ${functionSource(conns, 'friendlyImportError')}; return friendlyImportError;`)(
    (s) => s, tinyEl, () => [], (s) => s, () => {}, () => {});
  const words = JSON.stringify(said('this link is encrypted for one app only: ask the provider for the subscription address itself, which starts with https://', null), (k, v) => k === 'parentNode' || k === 'parent' ? undefined : v);
  check(words.includes('This link is encrypted for one app.'), 'a link made for one app is explained, not called an unsupported format', words.slice(0, 200));
  check(/answered with a web page\/\.test\(e\.message[^\n]*\n\s*fieldError\(url, t\("This address opens a web page/.test(conns), 'the address of a provider\'s page is explained under the field');
  const addressIn = (v) => { const m = conns.match(/!fetchedUrl && (\/\^.*?\/i)\.test\(ta\.value\)/); return !!m && new RegExp(m[1].slice(1, -2), 'i').test(v); };
  check(addressIn(' https://sub.example/s?a=1 \n') && !addressIn('https://sub.example/s\nvless://x') && !addressIn('vless://x'), 'a subscription address pasted into the text box is fetched');
  const tg = fs.readFileSync('web/dist/page-telegram.js', 'utf8'), tok = '123456789:' + 'A'.repeat(35), at = tg.match(/const m = (\/\\d\{6,\}:.*?\/)\.exec\(ev\.clipboardData/);
  check(!!at && (new RegExp(at[1].slice(1, -1)).exec('HTTP API:\n' + tok + '\nKeep your token secure') || [])[0] === tok, 'the token is taken out of the pasted message of @BotFather');
}
if (failures.length) {
  console.error(`interaction regressions FAILED (${failures.length}/${checks}):\n  - ${failures.join('\n  - ')}`);
  process.exit(1);
}
console.log(`interaction regressions OK: ${checks} assertions; plain-HTTP copy fallback, captured-query reclassification, safe language reload, the live-pill cache never memoizing an empty page, the Failover chain promising only switches something actually performs, and the Components section reading an ordinary router as ordinary`);
