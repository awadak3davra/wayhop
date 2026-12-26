// Serves the Worker over HTTPS on 127.0.0.1 for the router client's interop test
// (internal/panelacme/service_interop_test.go), with the test doubles for D1 and the Cloudflare API.
// It prints one JSON line, {"url", "ca"}, and runs until killed. GET /_state answers what the fake
// Cloudflare holds. Not a server to deploy: no limits are configured beyond the defaults.
//
//   node nameservice/test/interop.mjs
//   WAYHOP_NAMES_INTEROP=<url> WAYHOP_NAMES_INTEROP_CA=<ca> go test -run Interop ./internal/panelacme/

import https from 'node:https';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { setup } from './helpers.js';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'names-interop-'));
const keyPath = path.join(dir, 'key.pem');
const certPath = path.join(dir, 'cert.pem');
execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
  '-days', '1', '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1',
  '-keyout', keyPath, '-out', certPath], { stdio: 'ignore' });

const t = setup();
const PASS = ['content-type', 'authorization'];

const server = https.createServer({ key: fs.readFileSync(keyPath), cert: fs.readFileSync(certPath) }, async (req, res) => {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const body = Buffer.concat(chunks);
  t.clock.now = Math.floor(Date.now() / 1000);
  if (req.url === '/_state') {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ cloudflare: t.cf.list(), db: t.dbRecords() }));
    return;
  }
  const headers = { 'cf-connecting-ip': '127.0.0.1' };
  for (const h of PASS) if (req.headers[h] !== undefined) headers[h] = req.headers[h];
  const r = await t.call(new Request('https://127.0.0.1' + req.url, {
    method: req.method,
    headers,
    body: body.length ? body : undefined,
  }));
  res.writeHead(r.status, Object.fromEntries(r.headers));
  res.end(Buffer.from(await r.arrayBuffer()));
});

server.listen(0, '127.0.0.1', () => {
  console.log(JSON.stringify({ url: `https://127.0.0.1:${server.address().port}`, ca: certPath }));
});
