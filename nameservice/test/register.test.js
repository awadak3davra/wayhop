import { test } from 'node:test';
import assert from 'node:assert/strict';
import { setup, newKey, register, registerRequest, BASE, ZONE } from './helpers.js';

test('health answers without auth', async () => {
  const t = setup();
  const res = await t.call(new Request(`${BASE}/v1/health`));
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('content-type'), 'application/json');
  assert.deepEqual(await res.json(), { ok: true, zone: ZONE });
});

test('register a new key gets 201 and a 12-char base32 label', async () => {
  const t = setup();
  const r = await register(t, await newKey());
  assert.equal(r.status, 201);
  assert.match(r.label, /^[a-z2-7]{12}$/);
  assert.equal(r.body.zone, ZONE);
  assert.deepEqual(Object.keys(r.body).sort(), ['label', 'zone']);
});

test('same key registered again gets its existing label with 200', async () => {
  const t = setup();
  const key = await newKey();
  const a = await register(t, key);
  t.clock.now += 30;
  const b = await register(t, key);
  assert.equal(b.status, 200);
  assert.equal(b.label, a.label);
  // A second key gets a different label.
  const c = await register(t, await newKey());
  assert.equal(c.status, 201);
  assert.notEqual(c.label, a.label);
});

test('register with a signature from another key is 401', async () => {
  const t = setup();
  const res = await t.call(await registerRequest(await newKey(), t.clock.now, { signWith: await newKey() }));
  assert.equal(res.status, 401);
  assert.equal((await res.json()).error, 'bad_signature');
});

test('register with signature over another ts is 401', async () => {
  const t = setup();
  const res = await t.call(await registerRequest(await newKey(), t.clock.now, { signTs: t.clock.now - 1 }));
  assert.equal(res.status, 401);
});

test('register with ts outside 600 s is 401 stale_ts', async () => {
  const t = setup();
  for (const ts of [t.clock.now - 601, t.clock.now + 601]) {
    const res = await t.call(await registerRequest(await newKey(), ts));
    assert.equal(res.status, 401);
    assert.equal((await res.json()).error, 'stale_ts');
  }
  const ok = await t.call(await registerRequest(await newKey(), t.clock.now - 600));
  assert.equal(ok.status, 201);
});

test('register rejects malformed input with 400 and the error shape', async () => {
  const t = setup();
  const key = await newKey();
  const bad = [
    'not json',
    '[]',
    JSON.stringify({ pubkey: key.pub, ts: t.clock.now }),
    JSON.stringify({ pubkey: key.pub, ts: t.clock.now, sig: 'A'.repeat(86), extra: 1 }),
    JSON.stringify({ pubkey: 'short', ts: t.clock.now, sig: 'A'.repeat(86) }),
    JSON.stringify({ pubkey: key.pub, ts: String(t.clock.now), sig: 'A'.repeat(86) }),
    JSON.stringify({ pubkey: key.pub, ts: t.clock.now + 0.5, sig: 'A'.repeat(86) }),
    JSON.stringify({ pubkey: key.pub, ts: t.clock.now, sig: 'A'.repeat(85) }),
  ];
  for (const body of bad) {
    const res = await t.call(new Request(`${BASE}/v1/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body }));
    assert.equal(res.status, 400, body);
    const j = await res.json();
    assert.deepEqual(Object.keys(j).sort(), ['error', 'message']);
    assert.notEqual(j.error, 'bad_content_type');
  }
});

test('non-canonical pubkey spelling is refused', async () => {
  const t = setup();
  const key = await newKey();
  // The last char of 43-char base64url carries 2 padding bits; flipping them keeps the bytes.
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const last = alphabet.indexOf(key.pub[42]);
  const alt = { ...key, pub: key.pub.slice(0, 42) + alphabet[last ^ 1] };
  const res = await t.call(await registerRequest(alt, t.clock.now));
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error, 'bad_pubkey');
});

test('per-IP limit: 3 new labels per day, then 429 with Retry-After', async () => {
  const t = setup();
  for (let i = 0; i < 3; i++) {
    assert.equal((await register(t, await newKey(), { ip: '203.0.113.7' })).status, 201);
  }
  const res = await t.call(await registerRequest(await newKey(), t.clock.now, { ip: '203.0.113.7' }));
  assert.equal(res.status, 429);
  const ra = Number(res.headers.get('retry-after'));
  assert.ok(ra >= 1 && ra <= 86400);
  assert.equal((await res.json()).error, 'rate_limited');
  // Another IP is fine; re-registering an existing key is not limited.
  assert.equal((await register(t, await newKey(), { ip: '203.0.113.8' })).status, 201);
  // IPv6 counts by /64.
  for (let i = 0; i < 3; i++) {
    assert.equal((await register(t, await newKey(), { ip: `2001:db8:1:2::${i + 1}` })).status, 201);
  }
  assert.equal((await register(t, await newKey(), { ip: '2001:db8:1:2:ffff::9' })).status, 429);
  // Next day the window resets.
  t.clock.now += ra;
  assert.equal((await register(t, await newKey(), { ip: '203.0.113.7' })).status, 201);
});

test('global limit: NEW_LABELS_PER_DAY across all IPs', async () => {
  const t = setup({ NEW_LABELS_PER_DAY: '2' });
  const k1 = await newKey();
  assert.equal((await register(t, k1, { ip: '198.51.100.1' })).status, 201);
  assert.equal((await register(t, await newKey(), { ip: '198.51.100.2' })).status, 201);
  const res = await t.call(await registerRequest(await newKey(), t.clock.now, { ip: '198.51.100.3' }));
  assert.equal(res.status, 429);
  assert.ok(Number(res.headers.get('retry-after')) >= 1);
  // Existing key still gets its label.
  assert.equal((await register(t, k1, { ip: '198.51.100.3' })).status, 200);
  // The refused request did not use up the per-IP allowance of 198.51.100.3.
  const row = t.db.raw.prepare("SELECT SUM(n) AS s FROM counters WHERE key LIKE 'reg-ip:%'").get();
  assert.equal(row.s, 2);
});

test('wrong method and unknown path', async () => {
  const t = setup();
  const a = await t.call(new Request(`${BASE}/v1/register`));
  assert.equal(a.status, 405);
  const b = await t.call(new Request(`${BASE}/v1/nothing`));
  assert.equal(b.status, 404);
  assert.equal((await b.json()).error, 'not_found');
});

test('a Content-Type other than application/json is 400', async () => {
  const t = setup();
  const res = await t.call(new Request(`${BASE}/v1/register`, { method: 'POST', body: '{}' }));
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error, 'bad_content_type');
});
