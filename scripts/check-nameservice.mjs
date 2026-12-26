// check-nameservice.mjs — the panel name service (nameservice/, a Cloudflare Worker) passes its tests.
//
// It is JavaScript beside a Go project, so `go test ./...` never saw it: its tests, the ones that play a
// hostile client included, ran only when somebody thought of them.
//
// Usage: node scripts/check-nameservice.mjs   (Node 22.13 or newer: the tests use node:sqlite)
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const DIR = path.join(process.cwd(), 'nameservice', 'test');
const [major, minor] = process.versions.node.split('.').map(Number);
if (major < 22 || (major === 22 && minor < 13)) {
  console.error(`FAIL  Node ${process.versions.node} has no node:sqlite; the name service tests need 22.13 or newer`);
  process.exit(2);
}
const files = fs.readdirSync(DIR).filter((f) => f.endsWith('.test.js')).map((f) => path.join(DIR, f));
if (files.length === 0) {
  console.error(`FAIL  no tests in ${DIR}`);
  process.exit(2);
}
const r = spawnSync(process.execPath, ['--test', '--test-reporter=tap', ...files], { encoding: 'utf8', timeout: 90000 });
const out = String(r.stdout || '');
const count = (word) => Number((out.match(new RegExp(`^# ${word} (\\d+)$`, 'm')) || [])[1] ?? -1);
if (r.status !== 0 || count('fail') !== 0 || count('pass') < 1) {
  console.error(`FAIL  name service tests: ${count('pass')} passed, ${count('fail')} failed`);
  console.error(out.split('\n').filter((l) => /^\s*not ok|error:|expected:|actual:/.test(l)).slice(0, 30).join('\n') || String(r.stderr || r.error));
  process.exit(1);
}
console.log(`name service: ${count('pass')} tests pass`);
