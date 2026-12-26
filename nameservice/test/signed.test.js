import { test } from 'node:test';
import assert from 'node:assert/strict';
import { setup, newKey, register, signedRequest, send } from './helpers.js';

async function ready() {
  const t = setup();
  const key = await newKey();
  const { label } = await register(t, key);
  return { t, key, label, path: `/v1/names/${label}/addresses`, body: { addresses: ['192.168.77.1'] } };
}

test('a correctly signed request is accepted', async () => {
  const { t, key, label, path, body } = await ready();
  const r = await send(t, key, label, 'PUT', path, body);
  assert.equal(r.status, 200);
});

test('signature from another key is 401', async () => {
  const { t, key, label, path, body } = await ready();
  const r = await send(t, key, label, 'PUT', path, body, { signWith: await newKey() });
  assert.equal(r.status, 401);
  assert.equal(r.body.error, 'bad_signature');
});

test('header label different from the path label is 401', async () => {
  const { t, key, label, path, body } = await ready();
  const other = await register(t, await newKey());
  const r = await send(t, key, label, 'PUT', path, body, { headerLabel: other.label });
  assert.equal(r.status, 401);
  assert.equal(r.body.error, 'bad_auth');
});

test('signing for another label with own key is 401', async () => {
  const { t, key, body } = await ready();
  const victim = await register(t, await newKey());
  const path = `/v1/names/${victim.label}/addresses`;
  const r = await send(t, key, victim.label, 'PUT', path, body);
  assert.equal(r.status, 401);
  assert.equal(r.body.error, 'bad_signature');
});

test('unknown label is 404', async () => {
  const { t, key, body } = await ready();
  const r = await send(t, key, 'aaaaaaaaaaaa', 'PUT', '/v1/names/aaaaaaaaaaaa/addresses', body);
  assert.equal(r.status, 404);
});

test('replayed ts is 401, equal or lower ts too', async () => {
  const { t, key, label, path, body } = await ready();
  const ts = t.clock.now;
  const req1 = await signedRequest(key, label, 'PUT', path, body, ts);
  const req2 = await signedRequest(key, label, 'PUT', path, body, ts);
  assert.equal((await t.call(req1)).status, 200);
  const res2 = await t.call(req2);
  assert.equal(res2.status, 401);
  assert.equal((await res2.json()).error, 'replay');
  const older = await t.call(await signedRequest(key, label, 'PUT', path, body, ts - 1));
  assert.equal(older.status, 401);
  const newer = await t.call(await signedRequest(key, label, 'PUT', path, body, ts + 1));
  assert.equal(newer.status, 200);
});

test('ts outside the 600 s window is 401 stale_ts', async () => {
  const { t, key, label, path, body } = await ready();
  for (const ts of [t.clock.now - 601, t.clock.now + 601]) {
    const res = await t.call(await signedRequest(key, label, 'PUT', path, body, ts));
    assert.equal(res.status, 401);
    assert.equal((await res.json()).error, 'stale_ts');
  }
});

test('body hash mismatch is 401', async () => {
  const { t, key, label, path, body } = await ready();
  const r = await send(t, key, label, 'PUT', path, body, {
    signedBody: JSON.stringify({ addresses: ['10.0.0.1'] }),
  });
  assert.equal(r.status, 401);
  assert.equal(r.body.error, 'bad_signature');
});

test('signature over another method or path is 401', async () => {
  const { t, key, label, path, body } = await ready();
  assert.equal((await send(t, key, label, 'PUT', path, body, { signedMethod: 'POST' })).status, 401);
  assert.equal(
    (await send(t, key, label, 'PUT', path, body, { signedPath: `/v1/names/${label}/challenge` })).status,
    401,
  );
});

test('query string is not part of the signed path', async () => {
  const { t, key, label, path, body } = await ready();
  const req = await signedRequest(key, label, 'PUT', path, body, t.clock.now);
  const withQuery = new Request(req.url + '?x=1', { method: 'PUT', headers: req.headers, body: JSON.stringify(body) });
  assert.equal((await t.call(withQuery)).status, 200);
});

test('missing or malformed Authorization is 401', async () => {
  const { t, key, label, path, body } = await ready();
  const variants = [
    '',
    `Bearer x`,
    `WayHop-Ed25519 ts=${t.clock.now},label=${label},sig=${'A'.repeat(86)}`,
    `WayHop-Ed25519 label=${label}, ts=${t.clock.now}, sig=${'A'.repeat(86)}`,
    `WayHop-Ed25519 label=${label},ts=0${t.clock.now},sig=${'A'.repeat(86)}`,
  ];
  for (const authorization of variants) {
    const r = await send(t, key, label, 'PUT', path, body, { authorization });
    assert.equal(r.status, 401, authorization);
  }
});

test('a failed signature does not advance last_ts or last_seen', async () => {
  const { t, key, label, path, body } = await ready();
  t.clock.now += 1000;
  const before = t.db.raw.prepare('SELECT last_ts, last_seen FROM labels WHERE label = ?').get(label);
  await send(t, key, label, 'PUT', path, body, { signWith: await newKey() });
  const after = t.db.raw.prepare('SELECT last_ts, last_seen FROM labels WHERE label = ?').get(label);
  assert.deepEqual({ ...after }, { ...before });
  await send(t, key, label, 'PUT', path, body);
  const ok = t.db.raw.prepare('SELECT last_seen FROM labels WHERE label = ?').get(label);
  assert.equal(ok.last_seen, t.clock.now);
});
