// Test doubles: D1 over node:sqlite (so the real SQL runs), a fake Cloudflare API behind an
// injected fetch, a settable clock, and request builders that sign with real Ed25519 keys.

import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import { handleFetch, handleScheduled } from '../src/app.js';

const schema = readFileSync(new URL('../schema.sql', import.meta.url), 'utf8');

export const ZONE = 'wayhop.example';
export const BASE = 'https://names.wayhop.example';
export const T0 = 1_800_000_000;

export function fakeD1() {
  const db = new DatabaseSync(':memory:');
  db.exec(schema);
  return {
    raw: db,
    prepare(sql) {
      const st = db.prepare(sql);
      const make = (args) => ({
        bind: (...a) => make(a),
        async first() {
          return st.get(...args) ?? null;
        },
        async all() {
          return { results: st.all(...args) };
        },
        async run() {
          const r = st.run(...args);
          return { success: true, meta: { changes: Number(r.changes) } };
        },
      });
      return make([]);
    },
  };
}

export function fakeCloudflare() {
  const state = { records: new Map(), calls: [], fail: false, failAfter: Infinity, seq: 0 };
  state.fetch = async (url, init) => {
    const u = new URL(url);
    state.calls.push({ method: init.method, path: u.pathname });
    if (init.headers.authorization !== 'Bearer test-token') throw new Error('missing token');
    if (state.fail || state.calls.length > state.failAfter) {
      return new Response(JSON.stringify({ success: false, errors: [{ code: 10000 }] }), { status: 500 });
    }
    if (state.lose && init.method === 'POST') {
      const rec = JSON.parse(init.body); // made, but the answer never arrives
      state.records.set((++state.seq).toString(16).padStart(32, '0'), rec);
      state.lose = false;
      throw new Error('timeout');
    }
    if (state.hook) await state.hook(init.method, u);
    const m = /^\/client\/v4\/zones\/zone123\/dns_records(?:\/([A-Za-z0-9]+))?$/.exec(u.pathname);
    if (!m) return new Response('{}', { status: 400 });
    if (init.method === 'GET' && !m[1]) {
      const result = [...state.records].filter(([, r]) => r.type === u.searchParams.get('type') && r.name === u.searchParams.get('name'))
        .map(([id, r]) => ({ id, ...r, content: r.type === 'TXT' ? `"${r.content}"` : r.content }));
      return Response.json({ success: true, result });
    }
    if (init.method === 'POST' && !m[1]) {
      const rec = JSON.parse(init.body);
      if ([...state.records.values()].some((r) => r.type === rec.type && r.name === rec.name && r.content === rec.content)) {
        return Response.json({ success: false, errors: [{ code: 81058 }] }, { status: 400 });
      }
      const id = (++state.seq).toString(16).padStart(32, '0');
      state.records.set(id, rec);
      return Response.json({ success: true, result: { id, ...rec } });
    }
    if (init.method === 'DELETE' && m[1]) {
      if (state.refuse === m[1]) return Response.json({ success: false }, { status: 400 });
      if (!state.records.has(m[1])) return Response.json({ success: false }, { status: 404 });
      state.records.delete(m[1]);
      return Response.json({ success: true, result: { id: m[1] } });
    }
    return new Response('{}', { status: 400 });
  };
  // Records on "Cloudflare" as sorted "TYPE name content" strings.
  state.list = () => [...state.records.values()].map((r) => `${r.type} ${r.name} ${r.content}`).sort();
  return state;
}

export function setup(envOverrides = {}) {
  const db = fakeD1();
  const cf = fakeCloudflare();
  const clock = { now: T0 };
  const env = {
    DB: db,
    ZONE_NAME: ZONE,
    ZONE_ID: 'zone123',
    CF_API_TOKEN: 'test-token',
    IP_LIMIT: { limit: async () => ({ success: true }) },
    ...envOverrides,
  };
  const deps = { fetch: cf.fetch, now: () => clock.now };
  return {
    db,
    cf,
    clock,
    env,
    call: (req) => handleFetch(req, env, deps),
    scheduled: () => handleScheduled(env, deps),
    dbRecords: () =>
      db.raw
        .prepare('SELECT kind, name, content FROM records ORDER BY kind, name')
        .all()
        .map((r) => `${r.kind} ${r.name} ${r.content}`)
        .sort(),
  };
}

export function b64u(bytes) {
  return Buffer.from(bytes).toString('base64url');
}

export async function newKey() {
  const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const raw = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  return { kp, pub: b64u(raw) };
}

export async function signText(key, text) {
  const sig = await crypto.subtle.sign({ name: 'Ed25519' }, key.kp.privateKey, new TextEncoder().encode(text));
  return b64u(new Uint8Array(sig));
}

export async function sha256Hex(text) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Buffer.from(d).toString('hex');
}

export async function registerRequest(key, ts, opts = {}) {
  const signTs = opts.signTs ?? ts;
  const sig = opts.sig ?? (await signText(opts.signWith ?? key, `wayhop-names-v1\nregister\n${key.pub}\n${signTs}`));
  const headers = { 'content-type': 'application/json' };
  if (opts.ip) headers['cf-connecting-ip'] = opts.ip;
  return new Request(`${BASE}/v1/register`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ pubkey: key.pub, ts, sig }),
  });
}

export async function register(t, key, opts = {}) {
  const res = await t.call(await registerRequest(key, t.clock.now, opts));
  const body = await res.json();
  return { status: res.status, body, label: body.label };
}

// Builds a signed request. opts can tamper with what is signed vs. what is sent.
export async function signedRequest(key, label, method, path, body, ts, opts = {}) {
  const bodyText = body === undefined ? '' : typeof body === 'string' ? body : JSON.stringify(body);
  const signedBody = opts.signedBody ?? bodyText;
  const signedPath = opts.signedPath ?? path;
  const text = `wayhop-names-v1\n${opts.signedMethod ?? method}\n${signedPath}\n${ts}\n${await sha256Hex(signedBody)}`;
  const sig = await signText(opts.signWith ?? key, text);
  const headers = {
    authorization: opts.authorization ?? `WayHop-Ed25519 label=${opts.headerLabel ?? label},ts=${ts},sig=${sig}`,
  };
  if (bodyText !== '') headers['content-type'] = 'application/json';
  return new Request(`${BASE}${path}`, { method, headers, body: bodyText === '' ? undefined : bodyText });
}

// Sends a signed request with a fresh, increasing ts.
export async function send(t, key, label, method, path, body, opts = {}) {
  t.lastTs = Math.max((t.lastTs ?? t.clock.now - 100) + 1, t.clock.now - 100);
  const res = await t.call(await signedRequest(key, label, method, path, body, t.lastTs, opts));
  return { status: res.status, body: await res.json(), headers: res.headers };
}
