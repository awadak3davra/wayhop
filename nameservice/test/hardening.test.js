// What a hostile client may try: many requests at once, spending the shared limits, answers that get
// lost, and what the cleanup makes of it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { setup, newKey, register, registerRequest, send, signedRequest, ZONE, BASE } from './helpers.js';

const DAY = 86400;
const VALUE = 'abcdefghijABCDEFGHIJ0123456789-_abcdefghijk'; // 43 chars

async function ready(env, opts) {
  const t = setup(env);
  return { t, ...(await label(t, opts)) };
}

async function label(t, opts) {
  const key = await newKey();
  const r = await register(t, key, opts);
  assert.equal(r.status, 201);
  const at = `/v1/names/${r.label}`;
  return {
    key,
    label: r.label,
    put: (addresses) => send(t, key, r.label, 'PUT', `${at}/addresses`, { addresses }),
    chal: (value) => send(t, key, r.label, 'PUT', `${at}/challenge`, { value }),
    del: () => send(t, key, r.label, 'DELETE', at),
  };
}

const labelRow = (t, l) => t.db.raw.prepare('SELECT * FROM labels WHERE label = ?').get(l);
const counters = (t) => t.db.raw.prepare('SELECT * FROM counters ORDER BY key').all();

test('requests at once cannot give a label more than 4 addresses', async () => {
  const { t, put } = await ready();
  const lists = [1, 2, 3, 4, 5, 6].map((n) => [1, 2, 3, 4].map((h) => `10.0.${n}.${h}`));
  const all = await Promise.all(lists.map((l) => put(l)));
  const codes = all.map((r) => r.status);
  assert.ok(codes.includes(200), String(codes));
  for (const r of all) {
    if (r.status === 200) continue;
    // Signatures are checked in parallel, so a later request can be accepted first: the older is a replay then.
    if (r.status === 401) { assert.equal(r.body.error, 'replay'); continue; }
    assert.equal(r.status, 409);
    assert.equal(r.body.error, 'busy');
    assert.equal(r.headers.get('retry-after'), '5');
  }
  assert.ok(t.cf.records.size <= 4, String(t.cf.records.size));
  assert.deepEqual(t.dbRecords(), t.cf.list());
  assert.equal((await put(['10.9.0.1'])).status, 200); // the label is free again
  assert.equal(t.cf.records.size, 1);
});

test('a label removed while its addresses are being set keeps no record', async () => {
  const { t, label: l, put, del } = await ready();
  let removal;
  t.cf.hook = async (method) => {
    if (method === 'POST' && !removal) removal = await del();
  };
  assert.equal((await put(['10.0.0.1', '10.0.0.2'])).status, 200);
  assert.equal(removal.status, 409);
  assert.equal(labelRow(t, l).retired, 0);
  assert.equal((await del()).status, 200);
  assert.equal(t.cf.records.size, 0);
});

test('a request that lost the label to another one changes nothing more', async () => {
  const { t, label: l, put } = await ready();
  t.cf.hook = async (method) => {
    if (method !== 'POST') return;
    t.cf.hook = null;
    t.db.raw.prepare("UPDATE labels SET lock_token = 'another' WHERE label = ?").run(l);
  };
  const r = await put(['10.0.0.1', '10.0.0.2']);
  assert.equal(r.status, 409);
  assert.equal(t.cf.records.size, 1);
  assert.equal(labelRow(t, l).lock_token, 'another'); // and it does not free the other one's
});

test('a label left locked by a request that died is free after 30 s', async () => {
  const { t, label: l, put } = await ready();
  t.db.raw.prepare("UPDATE labels SET lock_token = 'dead', lock_until = ? WHERE label = ?").run(t.clock.now + 30, l);
  assert.equal((await put(['10.0.0.1'])).status, 409);
  t.clock.now += 30;
  assert.equal((await put(['10.0.0.1'])).status, 200);
});

test('a record whose answer was lost is found again, not made twice nor forgotten', async () => {
  const { t, label: l, put } = await ready();
  t.cf.lose = true;
  assert.equal((await put(['10.0.0.1'])).status, 503);
  assert.equal(t.cf.records.size, 1);
  assert.equal(t.dbRecords().length, 1); // known, without an id
  assert.equal((await put(['10.0.0.1'])).status, 200);
  assert.equal(t.cf.records.size, 1);
  assert.equal(t.db.raw.prepare('SELECT cf_id FROM records WHERE label = ?').get(l).cf_id, [...t.cf.records.keys()][0]);
  // Lost and then no longer wanted: removed.
  t.cf.lose = true;
  assert.equal((await put(['10.0.0.1', '10.0.0.2'])).status, 503);
  assert.equal(t.cf.records.size, 2);
  assert.equal((await put([])).status, 200);
  assert.equal(t.cf.records.size, 0);
  assert.deepEqual(t.dbRecords(), []);
});

test('a lost challenge is found by its quoted value', async () => {
  const { t, put, chal } = await ready();
  await put(['10.0.0.1']);
  t.cf.lose = true;
  assert.equal((await chal(VALUE)).status, 503);
  assert.equal((await chal(VALUE)).status, 200);
  assert.equal(t.cf.records.size, 2);
});

test('a record Cloudflare already has is taken over', async () => {
  const { t, label: l, put } = await ready();
  t.cf.records.set('abc123', { type: 'A', name: `10-0-0-1.${l}.${ZONE}`, content: '10.0.0.1' });
  assert.equal((await put(['10.0.0.1'])).status, 200);
  assert.equal(t.cf.records.size, 1);
  assert.equal((await put([])).status, 200);
  assert.equal(t.cf.records.size, 0);
});

test('addresses leave room in the zone for challenges', async () => {
  const { t, put, chal } = await ready({ ZONE_RECORDS: '22' });
  assert.equal((await put(['10.0.0.1', '10.0.0.2'])).status, 200);
  const other = await label(t);
  const r = await other.put(['10.0.0.3']);
  assert.equal(r.status, 503);
  assert.equal(r.body.error, 'zone_full');
  assert.equal(t.cf.records.size, 2);
  assert.equal((await chal(VALUE)).status, 200);
});

test('new certificates are limited per week, retries and renewals are not', async () => {
  const t = setup({ NEW_CERTIFICATES_WEEK: '2', NEW_LABELS_PER_IP_DAY: '9' });
  const [a, b, c] = [await label(t), await label(t), await label(t)];
  for (const l of [a, b, c]) await l.put(['10.0.0.1']);
  t.clock.now += 1000;
  assert.equal((await a.chal(VALUE)).status, 200);
  assert.equal((await a.chal('B'.repeat(43))).status, 200); // a retry takes no second place
  t.clock.now += 2 * DAY;
  assert.equal((await b.chal(VALUE)).status, 200);
  const r = await c.chal(VALUE);
  assert.equal(r.status, 429);
  assert.match(r.body.message, /this week/);
  assert.equal(r.headers.get('retry-after'), String(5 * DAY));
  // The routers that have a certificate go on renewing.
  assert.equal((await a.chal('C'.repeat(43))).status, 200);
  // The window slides: one place is free seven days after the first, not two at a week's turn.
  t.clock.now += 5 * DAY;
  assert.equal((await c.chal(VALUE)).status, 200);
  const d = await label(t);
  await d.put(['10.0.0.1']);
  assert.equal((await d.chal(VALUE)).status, 429);
});

test('signed requests are limited per label, and a refused one writes nothing', async () => {
  const { t, label: l, put } = await ready({ REQUESTS_PER_LABEL_HOUR: '3', ADDRESS_UPDATES_PER_LABEL_HOUR: '9' });
  for (let i = 0; i < 3; i++) assert.equal((await put(['10.0.0.1'])).status, 200);
  const before = JSON.stringify([labelRow(t, l), counters(t)]);
  const r = await put(['10.0.0.1']);
  assert.equal(r.status, 429);
  assert.ok(Number(r.headers.get('retry-after')) >= 1);
  assert.equal(JSON.stringify([labelRow(t, l), counters(t)]), before);
  t.clock.now += 3600;
  assert.equal((await put(['10.0.0.1'])).status, 200);
});

test('a wrong signature does not spend the label\'s requests', async () => {
  const { t, label: l, put } = await ready({ REQUESTS_PER_LABEL_HOUR: '1' });
  const stranger = await newKey();
  for (let i = 0; i < 3; i++) {
    const req = await signedRequest(stranger, l, 'PUT', `/v1/names/${l}/addresses`, { addresses: [] }, t.clock.now + i);
    assert.equal((await t.call(req)).status, 401);
  }
  assert.equal((await put(['10.0.0.1'])).status, 200);
});

test('once the day\'s labels are gone a registration writes nothing', async () => {
  const t = setup({ NEW_LABELS_PER_DAY: '1' });
  await label(t, { ip: '198.51.100.1' });
  const before = JSON.stringify(counters(t));
  assert.equal((await register(t, await newKey(), { ip: '198.51.100.2' })).status, 429);
  assert.equal(JSON.stringify(counters(t)), before);
});

test('one /48 cannot take the day\'s labels with its many /64', async () => {
  const t = setup();
  for (let i = 0; i < 6; i++) {
    assert.equal((await register(t, await newKey(), { ip: `2001:db8:1:${i}::1` })).status, 201);
  }
  assert.equal((await register(t, await newKey(), { ip: '2001:db8:1:77::1' })).status, 429);
  assert.equal((await register(t, await newKey(), { ip: '2001:db8:2:1::1' })).status, 201);
});

test('stored counters do not give the address away', async () => {
  const t = setup();
  await label(t, { ip: '198.51.100.9' });
  const key = counters(t).find((c) => c.key.startsWith('reg-ip:')).key;
  const { sha256Hex } = await import('./helpers.js');
  assert.ok(!key.includes((await sha256Hex('198.51.100.9')).slice(0, 32)));
  // Another service secret, another key; the same address on another day, another key.
  const u = setup({ CF_API_TOKEN: 'other' });
  await label(u, { ip: '198.51.100.9' });
  assert.notEqual(counters(u).find((c) => c.key.startsWith('reg-ip:')).key, key);
  t.clock.now += DAY;
  await label(t, { ip: '198.51.100.9' });
  assert.equal(counters(t).filter((c) => c.key.startsWith('reg-ip:')).length, 2);
});

test('a web page cannot register labels through its visitors', async () => {
  const t = setup();
  const key = await newKey();
  const good = await registerRequest(key, t.clock.now);
  const body = await good.text();
  const req = (headers, b = new TextEncoder().encode(body)) => t.call(new Request(`${BASE}/v1/register`, { method: 'POST', headers, body: b }));
  // no-cors with an untyped body: no Content-Type at all.
  const untyped = await req({});
  assert.equal(untyped.status, 400);
  assert.equal((await untyped.json()).error, 'bad_content_type');
  const page = await req({ 'content-type': 'application/json', origin: 'https://evil.example' });
  assert.equal(page.status, 403);
  assert.equal((await req({ 'content-type': 'application/json', origin: 'null' })).status, 403);
  assert.equal(t.db.raw.prepare('SELECT COUNT(*) AS n FROM labels').get().n, 0);
  assert.equal((await req({ 'content-type': 'application/json' })).status, 201);
});

test('the limit per address is asked before the database, and must be configured', async () => {
  const asked = [];
  const t = setup({ IP_LIMIT: { limit: async ({ key }) => (asked.push(key), { success: false }) } });
  const res = await t.call(await registerRequest(await newKey(), t.clock.now, { ip: '2001:db8:1:2:3::4' }));
  assert.equal(res.status, 429);
  assert.deepEqual(asked, ['2001:db8:1:2::/64']);
  assert.deepEqual(counters(t), []);
  const bare = setup({ IP_LIMIT: undefined });
  for (const r of [await registerRequest(await newKey(), bare.clock.now), new Request(`${BASE}/v1/health`)]) {
    const a = await bare.call(r);
    assert.equal(a.status, 500);
    assert.equal((await a.json()).error, 'misconfigured');
  }
});

test('asking for a known key again writes at most once a day', async () => {
  const { t, key, label: l } = await ready();
  t.clock.now += 100;
  assert.equal((await register(t, key)).status, 200);
  assert.equal(labelRow(t, l).last_seen, t.clock.now - 100);
  t.clock.now += DAY;
  assert.equal((await register(t, key)).status, 200);
  assert.equal(labelRow(t, l).last_seen, t.clock.now);
});

// -- Cleanup -----------------------------------------------------------------------------------

test('a label that never asked for a certificate is retired after 14 days', async () => {
  const t = setup();
  const unused = await label(t);
  const used = await label(t);
  await unused.put(['10.0.0.1']);
  await used.put(['10.0.0.2']);
  await used.chal(VALUE);
  t.clock.now += 13 * DAY;
  assert.deepEqual(await t.scheduled(), { retired: 0 });
  t.clock.now += 2 * DAY;
  assert.deepEqual(await t.scheduled(), { retired: 1 });
  assert.equal(labelRow(t, unused.label).retired, 1);
  assert.equal(labelRow(t, used.label).retired, 0);
  assert.equal(t.cf.records.size, 2);
});

test('a label with more records than one run may remove is cleaned over several', async () => {
  const { t, label: l } = await ready();
  for (let i = 0; i < 50; i++) {
    const id = `rec${i}`;
    t.cf.records.set(id, { type: 'A', name: `n${i}`, content: '10.0.0.1' });
    t.db.raw.prepare("INSERT INTO records (label, kind, name, content, cf_id) VALUES (?, 'A', ?, '10.0.0.1', ?)").run(l, `n${i}`, id);
  }
  t.clock.now += 181 * DAY;
  assert.deepEqual(await t.scheduled(), { retired: 0 });
  assert.equal(t.cf.records.size, 10);
  assert.deepEqual(await t.scheduled(), { retired: 1 });
  assert.equal(t.cf.records.size, 0);
});

test('a label that cannot be cleaned does not keep the others from it', async () => {
  const t = setup({ NEW_LABELS_PER_IP_DAY: '9' });
  const labels = [];
  for (let i = 0; i < 4; i++) {
    labels.push(await label(t));
    await labels[i].put([`10.0.0.${i + 1}`]);
  }
  const stuck = [...t.cf.records].find(([, r]) => r.content === '10.0.0.1')[0];
  t.cf.refuse = stuck;
  t.clock.now += 181 * DAY;
  assert.deepEqual(await t.scheduled(), { retired: 3 });
  assert.deepEqual([...t.cf.records.keys()], [stuck]);
  t.cf.refuse = null;
  assert.deepEqual(await t.scheduled(), { retired: 1 });
});

test('records left under a retired label are removed', async () => {
  const { t, label: l, put } = await ready();
  await put(['10.0.0.1']);
  t.db.raw.prepare('UPDATE labels SET retired = 1, pubkey = NULL WHERE label = ?').run(l);
  await t.scheduled();
  assert.equal(t.cf.records.size, 0);
  assert.deepEqual(t.dbRecords(), []);
});

test('a router that comes back during the cleanup keeps its label', async () => {
  const { t, label: l, put } = await ready();
  await put(['10.0.0.1']);
  t.clock.now += 181 * DAY;
  let back;
  t.cf.hook = async (method) => {
    if (method === 'DELETE' && !back) back = await put(['10.0.0.1']);
  };
  assert.deepEqual(await t.scheduled(), { retired: 0 });
  assert.equal(back.status, 409);
  assert.equal(labelRow(t, l).retired, 0);
  assert.equal((await put(['10.0.0.1'])).status, 200);
  assert.equal(t.cf.records.size, 1);
});
