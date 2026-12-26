import { test } from 'node:test';
import assert from 'node:assert/strict';
import { setup, newKey, register, send, signedRequest, ZONE, BASE } from './helpers.js';

async function ready(env) {
  const t = setup(env);
  const key = await newKey();
  const { label } = await register(t, key);
  const put = (addresses) => send(t, key, label, 'PUT', `/v1/names/${label}/addresses`, { addresses });
  const chal = (value) => send(t, key, label, 'PUT', `/v1/names/${label}/challenge`, { value });
  return { t, key, label, put, chal };
}

const VALUE = 'abcdefghijABCDEFGHIJ0123456789-_abcdefghijk'; // 43 chars

test('addresses: private IPv4 accepted, names returned, A records TTL 300 not proxied', async () => {
  const { t, label, put } = await ready();
  const r = await put(['192.168.77.1', '10.0.0.1', '172.16.5.4']);
  assert.equal(r.status, 200);
  assert.deepEqual(r.body, {
    names: [`192-168-77-1.${label}.${ZONE}`, `10-0-0-1.${label}.${ZONE}`, `172-16-5-4.${label}.${ZONE}`],
  });
  const recs = [...t.cf.records.values()];
  assert.equal(recs.length, 3);
  for (const rec of recs) {
    assert.equal(rec.type, 'A');
    assert.equal(rec.ttl, 300);
    assert.equal(rec.proxied, false);
  }
  assert.deepEqual(t.dbRecords(), t.cf.list());
});

test('addresses: public, IPv6, malformed, duplicate and more than 4 are 400', async () => {
  const { t, put } = await ready();
  const bad = [
    ['8.8.8.8'],
    ['172.32.0.1'],
    ['192.169.0.1'],
    ['fd00::1'],
    ['::ffff:192.168.50.1'],
    ['192.168.1'],
    ['192.168.01.1'],
    ['192.168.1.256'],
    [' 192.168.50.1'],
    [17],
    ['10.0.0.1', '10.0.0.1'],
    ['10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4', '10.0.0.5'],
  ];
  for (const list of bad) {
    const r = await put(list);
    assert.equal(r.status, 400, JSON.stringify(list));
  }
  assert.equal(t.cf.records.size, 0);
  assert.equal((await put(['10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4'])).status, 200);
  assert.equal(t.cf.records.size, 4);
});

test('addresses: sync adds missing, removes others, keeps unchanged', async () => {
  const { t, label, put } = await ready();
  await put(['192.168.50.1', '192.168.2.1']);
  const idsBefore = new Map([...t.cf.records].map(([id, r]) => [r.content, id]));
  t.cf.calls.length = 0;
  const r = await put(['192.168.2.1', '10.1.1.1']);
  assert.equal(r.status, 200);
  assert.deepEqual(t.cf.list(), [`A 10-1-1-1.${label}.${ZONE} 10.1.1.1`, `A 192-168-2-1.${label}.${ZONE} 192.168.2.1`]);
  assert.deepEqual(t.dbRecords(), t.cf.list());
  // The unchanged record kept its id; exactly one delete and one create were made.
  assert.ok(t.cf.records.has(idsBefore.get('192.168.2.1')));
  assert.deepEqual(t.cf.calls.map((c) => c.method).sort(), ['DELETE', 'POST']);
  // Same list again: no Cloudflare calls.
  t.cf.calls.length = 0;
  assert.equal((await put(['10.1.1.1', '192.168.2.1'])).status, 200);
  assert.equal(t.cf.calls.length, 0);
  // Empty list removes all A records.
  assert.deepEqual((await put([])).body, { names: [] });
  assert.equal(t.cf.records.size, 0);
  assert.deepEqual(t.dbRecords(), []);
});

test('addresses: 12 updates per hour, then 429', async () => {
  const { t, put } = await ready({ ADDRESS_UPDATES_PER_LABEL_HOUR: '2' });
  assert.equal((await put(['10.0.0.1'])).status, 200);
  assert.equal((await put(['10.0.0.2'])).status, 200);
  const r = await put(['10.0.0.3']);
  assert.equal(r.status, 429);
  assert.ok(Number(r.headers.get('retry-after')) >= 1);
  t.clock.now += 3600;
  assert.equal((await put(['10.0.0.3'])).status, 200);
});

test('challenge before any address is 409', async () => {
  const { t, chal, put } = await ready();
  const r = await chal(VALUE);
  assert.equal(r.status, 409);
  assert.equal(r.body.error, 'no_address');
  assert.equal(t.cf.records.size, 0);
  // Having had an address is enough, even after the list was emptied.
  await put(['10.0.0.1']);
  await put([]);
  assert.equal((await chal(VALUE)).status, 200);
});

test('challenge value must be exactly 43 base64url chars', async () => {
  const { put, chal } = await ready();
  await put(['10.0.0.1']);
  for (const v of [VALUE.slice(1), VALUE + 'a', VALUE.slice(1) + '=', VALUE.slice(1) + '+', 43, '']) {
    const r = await chal(v);
    assert.equal(r.status, 400, String(v));
  }
});

test('challenge sets one TXT value with TTL 60, replaces the old one, delete removes it', async () => {
  const { t, key, label, put, chal } = await ready();
  await put(['10.0.0.1']);
  const r = await chal(VALUE);
  assert.equal(r.status, 200);
  assert.deepEqual(r.body, {});
  const txt = () => [...t.cf.records.values()].filter((x) => x.type === 'TXT');
  assert.equal(txt().length, 1);
  assert.equal(txt()[0].name, `_acme-challenge.${label}.${ZONE}`);
  assert.equal(txt()[0].content, VALUE);
  assert.equal(txt()[0].ttl, 60);
  const v2 = 'Z'.repeat(43);
  await chal(v2);
  assert.deepEqual(txt().map((x) => x.content), [v2]);
  assert.deepEqual(t.dbRecords(), t.cf.list());
  const d = await send(t, key, label, 'DELETE', `/v1/names/${label}/challenge`);
  assert.equal(d.status, 200);
  assert.deepEqual(d.body, {});
  assert.equal(txt().length, 0);
  assert.equal(t.cf.records.size, 1);
});

test('challenges per label per day are limited', async () => {
  const { put, chal } = await ready({ CHALLENGES_PER_LABEL_DAY: '1' });
  await put(['10.0.0.1']);
  assert.equal((await chal(VALUE)).status, 200);
  const r = await chal(VALUE);
  assert.equal(r.status, 429);
  assert.ok(r.headers.get('retry-after'));
});

test('delete label removes every record and retires the label for good', async () => {
  const { t, key, label, put, chal } = await ready();
  await put(['10.0.0.1', '192.168.50.1']);
  await chal(VALUE);
  const d = await send(t, key, label, 'DELETE', `/v1/names/${label}`);
  assert.equal(d.status, 200);
  assert.deepEqual(d.body, {});
  assert.equal(t.cf.records.size, 0);
  assert.deepEqual(t.dbRecords(), []);
  assert.equal((await put(['10.0.0.1'])).status, 404);
  // The key can register again and gets a new label.
  t.clock.now += 10;
  const again = await register(t, key);
  assert.equal(again.status, 201);
  assert.notEqual(again.label, label);
});

test('DELETE with a body is 400', async () => {
  const { t, key, label } = await ready();
  const r = await send(t, key, label, 'DELETE', `/v1/names/${label}`, { x: 1 });
  assert.equal(r.status, 400);
});

test('Cloudflare failure is 503 and the table never forgets a record', async () => {
  const { t, label, put } = await ready();
  await put(['10.0.0.1', '10.0.0.2']);
  // Next sync needs 2 deletes and 2 creates; let the first 3 calls succeed.
  t.cf.calls.length = 0;
  t.cf.failAfter = 3;
  const r = await put(['10.0.0.3', '10.0.0.4']);
  assert.equal(r.status, 503);
  assert.equal(r.body.error, 'upstream_failed');
  assert.equal(t.cf.records.size, 1);
  // The one whose creation failed is written down too: what became of it is not known.
  assert.deepEqual(t.dbRecords(), [`A 10-0-0-3.${label}.${ZONE} 10.0.0.3`, `A 10-0-0-4.${label}.${ZONE} 10.0.0.4`]);
  // Total failure: nothing changes.
  t.cf.failAfter = Infinity;
  t.cf.fail = true;
  assert.equal((await put([])).status, 503);
  assert.equal(t.dbRecords().length, 2);
  // Recovery converges.
  t.cf.fail = false;
  const ok = await put(['10.0.0.3', '10.0.0.4']);
  assert.equal(ok.status, 200);
  assert.deepEqual(t.cf.list(), [`A 10-0-0-3.${label}.${ZONE} 10.0.0.3`, `A 10-0-0-4.${label}.${ZONE} 10.0.0.4`]);
  assert.deepEqual(t.dbRecords(), t.cf.list());
});

test('delete label with Cloudflare down is 503 and the label stays', async () => {
  const { t, key, label, put } = await ready();
  await put(['10.0.0.1']);
  t.cf.fail = true;
  assert.equal((await send(t, key, label, 'DELETE', `/v1/names/${label}`)).status, 503);
  t.cf.fail = false;
  assert.equal((await put(['10.0.0.1'])).status, 200);
});

test('body over 4 KiB is 413 before anything else', async () => {
  const { t, key, label } = await ready();
  const big = JSON.stringify({ addresses: [], pad: 'x'.repeat(4100) });
  const req = await signedRequest(key, label, 'PUT', `/v1/names/${label}/addresses`, big, t.clock.now);
  const r = await t.call(req);
  assert.equal(r.status, 413);
  assert.equal((await r.json()).error, 'too_large');
  const reg = await t.call(new Request(`${BASE}/v1/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: 'x'.repeat(5000) }));
  assert.equal(reg.status, 413);
  // Exactly 4096 bytes is read (and then refused for its content, not its size).
  const edge = await t.call(new Request(`${BASE}/v1/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: 'x'.repeat(4096) }));
  assert.equal(edge.status, 400);
});
