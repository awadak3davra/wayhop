// WayHop panel name service, protocol v1: request handling and the scheduled cleanup.
// `deps` lets tests inject { fetch, now }; in production both come from the runtime.

import {
  HttpError,
  jsonResponse,
  errorResponse,
  decodeCanonical,
  sha256Hex,
  verifyEd25519,
  readBodyLimited,
  parseJsonObject,
  checkJsonContentType,
  parseIPv4,
  isPrivateIPv4,
  clientNetworks,
  hmacHex,
  randomLabel,
  intVar,
} from './util.js';
import { makeStore } from './store.js';
import { makeCloudflare, CloudflareError } from './cloudflare.js';

export const MAX_BODY = 4096;
export const TS_WINDOW = 600;
export const IDLE_SECONDS = 180 * 86400;
export const UNUSED_SECONDS = 14 * 86400; // a label that never asked for a certificate
const DAY = 86400;
const HOUR = 3600;
const WEEK = 7 * DAY;
const MAX_ADDRESSES = 4;
const MAX_TXT = 1;
// Records of the zone that addresses may not take, so certificates can still be renewed when it is full.
const TXT_RESERVE = 20;
// Longer than one call to Cloudflare may take (10 s): the lock is prolonged before each of them.
const LOCK_SECONDS = 30;
const A_TTL = 300;
const TXT_TTL = 60;
const PREFIX = 'wayhop-names-v1';

const NAMES_RE = /^\/v1\/names\/([a-z2-7]{12})(?:\/(addresses|challenge))?$/;
const AUTH_RE = /^WayHop-Ed25519 label=([a-z2-7]{12}),ts=(0|[1-9][0-9]{0,11}),sig=([A-Za-z0-9_-]{86})$/;
const TXT_RE = /^[A-Za-z0-9_-]{43}$/;
const ZONE_RE = /^(?=.{3,200}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/;

function context(env, deps) {
  const zone = String(env.ZONE_NAME || '').trim().toLowerCase().replace(/\.$/, '');
  if (!ZONE_RE.test(zone) || !env.DB) {
    throw new HttpError(500, 'misconfigured', 'The service is not configured.');
  }
  const fetchFn = deps.fetch || ((url, init) => fetch(url, init));
  // Without its limit per address the service must not run: anybody could spend its database writes.
  if (!env.IP_LIMIT || typeof env.IP_LIMIT.limit !== 'function') {
    throw new HttpError(500, 'misconfigured', 'The service is not configured.');
  }
  const clock = deps.now || (() => Math.floor(Date.now() / 1000));
  return {
    zone,
    clock,
    now: clock(),
    ipSecret: String(env.CF_API_TOKEN || ''),
    db: makeStore(env.DB),
    cf: makeCloudflare(env, fetchFn),
    limits: {
      newPerDay: intVar(env.NEW_LABELS_PER_DAY, 20),
      newPerIpDay: intVar(env.NEW_LABELS_PER_IP_DAY, 3),
      requestsPerLabelHour: intVar(env.REQUESTS_PER_LABEL_HOUR, 60),
      challengesPerLabelDay: intVar(env.CHALLENGES_PER_LABEL_DAY, 10),
      addressUpdatesPerLabelHour: intVar(env.ADDRESS_UPDATES_PER_LABEL_HOUR, 12),
      newCertificatesWeek: intVar(env.NEW_CERTIFICATES_WEEK, 40),
      zoneRecords: intVar(env.ZONE_RECORDS, 190),
    },
  };
}

export async function handleFetch(request, env, deps = {}) {
  try {
    return await route(request, env, deps);
  } catch (e) {
    if (e instanceof HttpError) return errorResponse(e.status, e.code, e.message, e.headers);
    if (e instanceof CloudflareError) {
      return errorResponse(503, 'upstream_failed', 'The DNS provider API failed; try again later.');
    }
    console.error('internal error', e && e.name);
    return errorResponse(500, 'internal', 'Internal error.');
  }
}

function methodNotAllowed(allow) {
  return new HttpError(405, 'method_not_allowed', 'Method not allowed.', { allow });
}

async function route(request, env, deps) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;

  // Routers send none; a web page's request always has one. No page may use its visitors as clients.
  if (request.headers.get('origin') !== null) {
    throw new HttpError(403, 'no_browsers', 'This service is not for web pages.');
  }

  if (path === '/v1/health') {
    if (method !== 'GET') throw methodNotAllowed('GET');
    const ctx = context(env, deps);
    return jsonResponse(200, { ok: true, zone: ctx.zone });
  }

  if (path === '/v1/register') {
    if (method !== 'POST') throw methodNotAllowed('POST');
    const ctx = context(env, deps);
    await limitAddress(request, env);
    return register(request, ctx);
  }

  const m = NAMES_RE.exec(path);
  if (!m) throw new HttpError(404, 'not_found', 'No such endpoint.');
  const label = m[1];
  const sub = m[2] || '';
  const allowed = sub === 'addresses' ? ['PUT'] : sub === 'challenge' ? ['PUT', 'DELETE'] : ['DELETE'];
  if (!allowed.includes(method)) throw methodNotAllowed(allowed.join(', '));

  const ctx = context(env, deps);
  await limitAddress(request, env);
  const body = await readBodyLimited(request, MAX_BODY);
  if (method === 'PUT') checkJsonContentType(request);
  if (method === 'DELETE' && body.length !== 0) {
    throw new HttpError(400, 'bad_request', 'This request takes no body.');
  }
  const row = await authenticate(request, ctx, label, method, path, body);

  if (sub === 'addresses') return putAddresses(ctx, row, body);
  if (sub === 'challenge') return method === 'PUT' ? putChallenge(ctx, row, body) : deleteChallenge(ctx, row);
  return deleteLabel(ctx, row);
}

// Cloudflare's own counter per client address, asked before anything reads the body or the database.
async function limitAddress(request, env) {
  const [net] = clientNetworks(request.headers.get('cf-connecting-ip'));
  const { success } = await env.IP_LIMIT.limit({ key: net });
  if (!success) throw limited(60, 'Too many requests from this address.');
}

// ---------------------------------------------------------------------------------------------
// Register

async function register(request, ctx) {
  const body = await readBodyLimited(request, MAX_BODY);
  checkJsonContentType(request);
  const obj = parseJsonObject(body, ['pubkey', 'ts', 'sig']);

  const pub = typeof obj.pubkey === 'string' ? decodeCanonical(obj.pubkey, 32) : null;
  if (!pub) throw new HttpError(400, 'bad_pubkey', 'pubkey must be 32 bytes in base64url without padding.');
  if (!Number.isSafeInteger(obj.ts) || obj.ts < 0) {
    throw new HttpError(400, 'bad_ts', 'ts must be an integer number of unix seconds.');
  }
  const sig = typeof obj.sig === 'string' ? decodeCanonical(obj.sig, 64) : null;
  if (!sig) throw new HttpError(400, 'bad_signature', 'sig must be 64 bytes in base64url without padding.');
  if (Math.abs(ctx.now - obj.ts) > TS_WINDOW) {
    throw new HttpError(401, 'stale_ts', 'ts is too far from the service clock.');
  }
  const message = `${PREFIX}\nregister\n${obj.pubkey}\n${obj.ts}`;
  if (!(await verifyEd25519(pub, sig, message))) {
    throw new HttpError(401, 'bad_signature', 'The signature does not verify.');
  }

  const existing = await ctx.db.getByPubkey(obj.pubkey);
  if (existing) {
    await ctx.db.touch(existing.label, ctx.now);
    return jsonResponse(200, { label: existing.label, zone: ctx.zone });
  }

  // Asked first without counting: once today's names are gone, a request costs no write at all.
  const left = await ctx.db.room('reg-all', DAY, ctx.limits.newPerDay, ctx.now);
  if (!left.ok) throw limited(left.retryAfter, 'The service has issued its new labels for today.');
  // An address counts by itself (IPv6: its /64) and a /48 as a whole, which one customer may hold, at
  // twice as many.
  const nets = clientNetworks(request.headers.get('cf-connecting-ip'));
  for (let i = nets.length - 1; i >= 0; i--) {
    const take = await ctx.db.take(await addressKey(ctx, nets[i]), DAY, ctx.limits.newPerIpDay * (i + 1), ctx.now);
    if (!take.ok) throw limited(take.retryAfter, 'Too many new labels from this address today.');
  }
  const all = await ctx.db.take('reg-all', DAY, ctx.limits.newPerDay, ctx.now);
  if (!all.ok) throw limited(all.retryAfter, 'The service has issued its new labels for today.');

  for (let i = 0; i < 8; i++) {
    const label = randomLabel();
    if ((await ctx.db.insertLabel(label, obj.pubkey, ctx.now)) === 1) {
      return jsonResponse(201, { label, zone: ctx.zone });
    }
    // Either the label exists (retired or live) or a concurrent request registered this key.
    const raced = await ctx.db.getByPubkey(obj.pubkey);
    if (raced) return jsonResponse(200, { label: raced.label, zone: ctx.zone });
  }
  throw new Error('label allocation failed');
}

// The counter's name for an address: keyed with the service's own secret and the day, so whoever reads
// the database cannot find the address by trying them all.
async function addressKey(ctx, net) {
  const mac = await hmacHex(`${PREFIX}\nregister counter\n${ctx.ipSecret}`, `${ctx.now - (ctx.now % DAY)}\n${net}`);
  return 'reg-ip:' + mac.slice(0, 32);
}

function limited(retryAfter, message) {
  return new HttpError(429, 'rate_limited', message, { 'retry-after': String(retryAfter) });
}

// ---------------------------------------------------------------------------------------------
// Signed requests

async function authenticate(request, ctx, pathLabel, method, path, body) {
  const header = request.headers.get('authorization');
  if (header === null) throw new HttpError(401, 'bad_auth', 'Authorization header is missing.');
  const m = AUTH_RE.exec(header);
  if (!m) throw new HttpError(401, 'bad_auth', 'Authorization header is malformed.');
  const [, label, tsText, sigText] = m;
  if (label !== pathLabel) throw new HttpError(401, 'bad_auth', 'The label in the header does not match the path.');
  const ts = Number(tsText);
  if (Math.abs(ctx.now - ts) > TS_WINDOW) throw new HttpError(401, 'stale_ts', 'ts is too far from the service clock.');
  const sig = decodeCanonical(sigText, 64);
  if (!sig) throw new HttpError(401, 'bad_auth', 'The signature is not valid base64url.');

  const row = await ctx.db.getLabel(label);
  if (!row || row.retired || !row.pubkey) throw new HttpError(404, 'unknown_label', 'Unknown label.');
  const pub = decodeCanonical(row.pubkey, 32);
  if (!pub) throw new Error('stored pubkey invalid');

  const message = `${PREFIX}\n${method}\n${path}\n${tsText}\n${await sha256Hex(body)}`;
  if (!(await verifyEd25519(pub, sig, message))) {
    throw new HttpError(401, 'bad_signature', 'The signature does not verify.');
  }
  if ((await ctx.db.acceptRequest(label, ts, ctx.now, ctx.limits.requestsPerLabelHour)) !== 1) {
    const last = await ctx.db.getLabel(label);
    if (last && !last.retired && last.last_ts < ts) {
      throw limited(HOUR - (ctx.now % HOUR), 'Too many requests for this label.');
    }
    throw new HttpError(401, 'replay', 'ts must be greater than the last accepted ts.');
  }
  return row;
}

// ---------------------------------------------------------------------------------------------
// Records

function addressName(ip, label, zone) {
  return `${ip.replace(/\./g, '-')}.${label}.${zone}`;
}

// Runs fn while no other request changes the label's records. Two at once would each see the other's
// records missing, and so pass the limits or leave a retired label with records.
async function withLabel(ctx, label, fn) {
  const token = randomLabel();
  const take = () => ctx.db.lock(label, token, ctx.clock() + LOCK_SECONDS, ctx.clock());
  if (!(await take())) throw busy();
  return underLock(ctx, label, token, fn);
}

async function underLock(ctx, label, token, fn) {
  // Called before every call to Cloudflare: nothing is changed there without the label.
  const hold = async () => {
    if (!(await ctx.db.holdLock(label, token, ctx.clock() + LOCK_SECONDS))) throw busy();
  };
  try {
    return await fn(hold);
  } finally {
    await ctx.db.unlock(label, token);
  }
}

function busy() {
  return new HttpError(409, 'busy', 'Another request for this label is running; try again.', { 'retry-after': '5' });
}

// Makes a record: the row first, then the record on Cloudflare, then its id. When Cloudflare's answer
// is lost the row stays without an id, and the next request finds out what became of the record.
async function createRecord(ctx, hold, label, kind, name, content, ttl) {
  const rec = { label, kind, name, content, cf_id: '' };
  await hold();
  const [perLabel, inZone] =
    kind === 'A'
      ? [MAX_ADDRESSES, Math.max(0, ctx.limits.zoneRecords - TXT_RESERVE)]
      : [MAX_TXT, ctx.limits.zoneRecords];
  if ((await ctx.db.claimRecord(label, kind, name, content, perLabel, inZone)) !== 1) {
    throw new HttpError(503, 'zone_full', 'The service has no room for more records.', { 'retry-after': String(DAY) });
  }
  await makeRecord(ctx, hold, rec, ttl);
}

async function makeRecord(ctx, hold, rec, ttl) {
  let id;
  try {
    id = await ctx.cf.create(rec.kind, rec.name, rec.content, ttl);
  } catch (e) {
    if (!(e instanceof CloudflareError) || !e.refused) throw e;
    // Refused: usually because it is there already, from a request whose answer was lost.
    await hold();
    id = await ctx.cf.find(rec.kind, rec.name, rec.content);
    if (id === null) {
      await ctx.db.deleteRecord(rec);
      throw e;
    }
  }
  await ctx.db.setRecordId(rec, id);
}

// Removes on Cloudflare first, then the row, so the table never forgets a live record.
async function removeRecord(ctx, hold, rec) {
  let id = rec.cf_id;
  if (!id) {
    await hold();
    id = await ctx.cf.find(rec.kind, rec.name, rec.content);
  }
  if (id) {
    await hold();
    await ctx.cf.remove(id);
  }
  await ctx.db.deleteRecord(rec);
}

// Makes the label's records of one kind exactly `wanted` (name to content).
async function syncRecords(ctx, hold, label, kind, wanted, ttl) {
  const kept = new Set();
  for (const rec of await ctx.db.listRecords(label, kind)) {
    if (wanted.get(rec.name) !== rec.content || kept.has(rec.name)) {
      await removeRecord(ctx, hold, rec);
      continue;
    }
    if (!rec.cf_id) {
      await hold();
      const id = await ctx.cf.find(kind, rec.name, rec.content);
      if (id) await ctx.db.setRecordId(rec, id);
      else await makeRecord(ctx, hold, rec, ttl);
    }
    kept.add(rec.name);
  }
  for (const [name, content] of wanted) {
    if (!kept.has(name)) await createRecord(ctx, hold, label, kind, name, content, ttl);
  }
}

async function putAddresses(ctx, row, body) {
  const obj = parseJsonObject(body, ['addresses']);
  if (!Array.isArray(obj.addresses)) throw new HttpError(400, 'bad_request', 'addresses must be a list.');
  if (obj.addresses.length > MAX_ADDRESSES) {
    throw new HttpError(400, 'too_many_addresses', `At most ${MAX_ADDRESSES} addresses are allowed.`);
  }
  const seen = new Set();
  for (const a of obj.addresses) {
    const o = parseIPv4(a);
    if (!o) throw new HttpError(400, 'bad_address', 'Each address must be a dotted IPv4 address.');
    if (!isPrivateIPv4(o)) {
      throw new HttpError(400, 'not_private', 'Only 10/8, 172.16/12 and 192.168/16 addresses are allowed.');
    }
    if (seen.has(a)) throw new HttpError(400, 'duplicate_address', 'Addresses must not repeat.');
    seen.add(a);
  }

  const take = await ctx.db.take(
    `addr:${row.label}`,
    HOUR,
    ctx.limits.addressUpdatesPerLabelHour,
    ctx.now,
  );
  if (!take.ok) throw limited(take.retryAfter, 'Too many address updates for this label.');

  const wanted = new Map(obj.addresses.map((ip) => [addressName(ip, row.label, ctx.zone), ip]));
  await withLabel(ctx, row.label, (hold) => syncRecords(ctx, hold, row.label, 'A', wanted, A_TTL));
  if (wanted.size > 0 && !row.had_address) await ctx.db.setHadAddress(row.label);
  return jsonResponse(200, { names: [...wanted.keys()] });
}

async function putChallenge(ctx, row, body) {
  const obj = parseJsonObject(body, ['value']);
  if (typeof obj.value !== 'string' || !TXT_RE.test(obj.value)) {
    throw new HttpError(400, 'bad_value', 'value must be 43 characters of base64url.');
  }
  if (!row.had_address) {
    throw new HttpError(409, 'no_address', 'Publish at least one address before asking for a challenge.');
  }
  // Let's Encrypt gives a registered domain, here the whole zone, 50 new certificates a week. A renewal
  // (the same names again) does not count there, so a label takes a place once: many new labels cannot
  // keep the routers that have a certificate from renewing.
  if (row.cert_charged === null && !(await ctx.db.chargeCertificate(row.label, WEEK, ctx.limits.newCertificatesWeek, ctx.now))) {
    throw limited(await ctx.db.certificateRetryAfter(WEEK, ctx.now), 'The service has used its new certificates for this week.');
  }
  const take = await ctx.db.take(`chal:${row.label}`, DAY, ctx.limits.challengesPerLabelDay, ctx.now);
  if (!take.ok) throw limited(take.retryAfter, 'Too many challenges for this label today.');

  const wanted = new Map([[`_acme-challenge.${row.label}.${ctx.zone}`, obj.value]]);
  await withLabel(ctx, row.label, (hold) => syncRecords(ctx, hold, row.label, 'TXT', wanted, TXT_TTL));
  return jsonResponse(200, {});
}

async function deleteChallenge(ctx, row) {
  if ((await ctx.db.listRecords(row.label, 'TXT')).length > 0) {
    await withLabel(ctx, row.label, (hold) => syncRecords(ctx, hold, row.label, 'TXT', new Map(), TXT_TTL));
  }
  return jsonResponse(200, {});
}

async function deleteLabel(ctx, row) {
  await withLabel(ctx, row.label, async (hold) => {
    for (const rec of await ctx.db.listRecords(row.label)) await removeRecord(ctx, hold, rec);
    await ctx.db.retire(row.label);
  });
  return jsonResponse(200, {});
}

// ---------------------------------------------------------------------------------------------
// Scheduled cleanup: labels with no authenticated request for 180 days (14 when they never asked for a
// certificate) lose their records, then are retired. Bounded per run to stay within the Worker's
// subrequest limit; a label with more records than that is cleaned over several runs.

export const CLEANUP_MAX_LABELS = 25;
export const CLEANUP_MAX_CALLS = 40;
const CLEANUP_MAX_FAILURES = 3;

export async function handleScheduled(env, deps = {}) {
  const ctx = context(env, deps);
  const idle = ctx.now - IDLE_SECONDS;
  const unused = ctx.now - UNUSED_SECONDS;
  let calls = 0;
  let failures = 0;
  let retired = 0;
  for (const label of await ctx.db.staleLabels(idle, unused, CLEANUP_MAX_LABELS)) {
    if (calls >= CLEANUP_MAX_CALLS || failures >= CLEANUP_MAX_FAILURES) break;
    const token = randomLabel();
    if (!(await ctx.db.lockStale(label, token, ctx.clock() + LOCK_SECONDS, ctx.clock(), idle, unused))) continue;
    try {
      await underLock(ctx, label, token, async (hold) => {
        for (const rec of await ctx.db.listRecords(label)) {
          const cost = rec.cf_id ? 1 : 2; // a record without an id is looked for first
          if (calls + cost > CLEANUP_MAX_CALLS) return;
          calls += cost;
          await removeRecord(ctx, hold, rec);
        }
        retired += await ctx.db.retireIfIdle(label, idle, unused);
      });
    } catch (e) {
      // One label that cannot be cleaned must not keep the others from it.
      if (!(e instanceof CloudflareError) && !(e instanceof HttpError)) throw e;
      failures++;
    }
  }
  await ctx.db.pruneCounters(ctx.now - 2 * DAY); // the longest window is a day
  return { retired };
}
