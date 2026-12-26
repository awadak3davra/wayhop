import { test } from 'node:test';
import assert from 'node:assert/strict';
import { setup, newKey, register, send } from './helpers.js';

const DAY = 86400;
const VALUE = 'abcdefghijABCDEFGHIJ0123456789-_abcdefghijk'; // 43 chars

// A label in real use: it published an address and asked for a certificate.
async function inUse(t, key, label, ip) {
  await send(t, key, label, 'PUT', `/v1/names/${label}/addresses`, { addresses: [ip] });
  await send(t, key, label, 'PUT', `/v1/names/${label}/challenge`, { value: VALUE });
  await send(t, key, label, 'DELETE', `/v1/names/${label}/challenge`);
}

test('labels idle 180 days lose their records and are retired; active ones stay', async () => {
  const t = setup();
  const idleKey = await newKey();
  const activeKey = await newKey();
  const idle = await register(t, idleKey);
  const active = await register(t, activeKey);
  await inUse(t, idleKey, idle.label, '10.0.0.1');
  await inUse(t, activeKey, active.label, '10.0.0.2');

  t.clock.now += 100 * DAY;
  await send(t, activeKey, active.label, 'PUT', `/v1/names/${active.label}/addresses`, { addresses: ['10.0.0.2'] });

  t.clock.now += 79 * DAY;
  assert.deepEqual(await t.scheduled(), { retired: 0 });
  assert.equal(t.cf.records.size, 2);

  t.clock.now += 2 * DAY;
  assert.deepEqual(await t.scheduled(), { retired: 1 });
  assert.deepEqual(t.cf.list(), [`A 10-0-0-2.${active.label}.wayhop.example 10.0.0.2`]);
  assert.deepEqual(t.dbRecords(), t.cf.list());
  const row = t.db.raw.prepare('SELECT retired, pubkey FROM labels WHERE label = ?').get(idle.label);
  assert.equal(row.retired, 1);
  assert.equal(row.pubkey, null);

  const r = await send(t, idleKey, idle.label, 'PUT', `/v1/names/${idle.label}/addresses`, { addresses: [] });
  assert.equal(r.status, 404);
});

test('idle cleanup with Cloudflare down keeps the label and its records', async () => {
  const t = setup();
  const key = await newKey();
  const { label } = await register(t, key);
  await send(t, key, label, 'PUT', `/v1/names/${label}/addresses`, { addresses: ['10.0.0.1'] });
  t.clock.now += 181 * DAY;
  t.cf.fail = true;
  assert.deepEqual(await t.scheduled(), { retired: 0 });
  assert.equal(t.dbRecords().length, 1);
  t.cf.fail = false;
  assert.deepEqual(await t.scheduled(), { retired: 1 });
  assert.equal(t.cf.records.size, 0);
});

test('a re-register counts as activity', async () => {
  const t = setup();
  const key = await newKey();
  const { label } = await register(t, key);
  await inUse(t, key, label, '10.0.0.1');
  t.clock.now += 170 * DAY;
  assert.equal((await register(t, key)).status, 200);
  t.clock.now += 20 * DAY;
  assert.deepEqual(await t.scheduled(), { retired: 0 });
  assert.equal((await register(t, key)).label, label);
});
