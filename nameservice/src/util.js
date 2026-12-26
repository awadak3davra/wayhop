// Small helpers shared by the Worker modules. Workers runtime APIs only.

export const encoder = new TextEncoder();

export class HttpError extends Error {
  constructor(status, code, message, headers) {
    super(message);
    this.status = status;
    this.code = code;
    this.headers = headers || {};
  }
}

const JSON_HEADERS = {
  'content-type': 'application/json',
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
};

export function jsonResponse(status, obj, extraHeaders) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { ...JSON_HEADERS, ...(extraHeaders || {}) },
  });
}

export function errorResponse(status, code, message, extraHeaders) {
  return jsonResponse(status, { error: code, message }, extraHeaders);
}

export function b64urlEncode(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64urlDecode(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]*$/.test(str) || str.length % 4 === 1) return null;
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (str.length % 4)) % 4);
  let bin;
  try {
    bin = atob(b64);
  } catch {
    return null;
  }
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// Decodes base64url without padding into exactly `len` bytes. The string must be the canonical
// encoding (re-encoding the bytes gives the same string), so one value has one spelling only.
export function decodeCanonical(str, len) {
  const bytes = b64urlDecode(str);
  if (!bytes || bytes.length !== len) return null;
  if (b64urlEncode(bytes) !== str) return null;
  return bytes;
}

export async function hmacHex(secret, text) {
  const key = await crypto.subtle.importKey('raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, encoder.encode(text)));
  return [...mac].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export async function sha256Hex(bytes) {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  let hex = '';
  for (const b of digest) hex += b.toString(16).padStart(2, '0');
  return hex;
}

// Ed25519 verification. Returns false for any key or signature problem.
export async function verifyEd25519(pubBytes, sigBytes, message) {
  let key;
  try {
    key = await crypto.subtle.importKey('raw', pubBytes, { name: 'Ed25519' }, false, ['verify']);
  } catch {
    return false;
  }
  try {
    return await crypto.subtle.verify({ name: 'Ed25519' }, key, sigBytes, encoder.encode(message));
  } catch {
    return false;
  }
}

// Reads the request body as bytes, refusing more than `max` bytes. The body is read as a stream
// and the read stops as soon as the limit is passed, so a large body is never buffered.
export async function readBodyLimited(request, max) {
  const cl = request.headers.get('content-length');
  if (cl !== null) {
    if (!/^[0-9]{1,15}$/.test(cl.trim())) throw new HttpError(400, 'bad_request', 'Content-Length is not valid.');
    if (Number(cl.trim()) > max) throw tooLarge(max);
  }
  if (!request.body) return new Uint8Array(0);
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      try {
        await reader.cancel();
      } catch {
        // ignore
      }
      throw tooLarge(max);
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

function tooLarge(max) {
  return new HttpError(413, 'too_large', `The request body is larger than ${max} bytes.`);
}

// Parses a JSON object whose keys must be exactly `keys` (no missing, no extra).
export function parseJsonObject(bytes, keys) {
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new HttpError(400, 'bad_json', 'The body is not valid UTF-8.');
  }
  let obj;
  try {
    obj = JSON.parse(text);
  } catch {
    throw new HttpError(400, 'bad_json', 'The body is not valid JSON.');
  }
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new HttpError(400, 'bad_json', 'The body must be a JSON object.');
  }
  const got = Object.keys(obj);
  for (const k of got) {
    if (!keys.includes(k)) throw new HttpError(400, 'bad_request', `Unknown field "${k.slice(0, 32)}".`);
  }
  for (const k of keys) {
    if (!Object.prototype.hasOwnProperty.call(obj, k)) throw new HttpError(400, 'bad_request', `Missing field "${k}".`);
  }
  return obj;
}

export function checkJsonContentType(request) {
  // A missing one counts as wrong: a web page can send a body without it to any site unasked.
  const ct = request.headers.get('content-type') || '';
  if (ct.split(';')[0].trim().toLowerCase() !== 'application/json') {
    throw new HttpError(400, 'bad_content_type', 'Content-Type must be application/json.');
  }
}

// Strict dotted-quad IPv4: four decimal octets 0-255, no leading zeros. Returns octets or null.
export function parseIPv4(s) {
  if (typeof s !== 'string') return null;
  const m = /^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$/.exec(s);
  if (!m) return null;
  const o = m.slice(1).map(Number);
  if (o.some((x) => x > 255)) return null;
  return o;
}

export function isPrivateIPv4(o) {
  return o[0] === 10 || (o[0] === 172 && o[1] >= 16 && o[1] <= 31) || (o[0] === 192 && o[1] === 168);
}

// The networks an address counts in, smallest first: an IPv4 address by itself; an IPv6 one by its /64
// (one host usually holds a whole one) and its /48 (what one customer may be given).
export function clientNetworks(ip) {
  const s = String(ip || 'unknown').trim().toLowerCase();
  if (!s.includes(':') || s.includes('.')) return [s];
  const parts = s.split('::');
  if (parts.length > 2) return [s];
  const head = parts[0] ? parts[0].split(':') : [];
  const tail = parts.length === 2 && parts[1] ? parts[1].split(':') : [];
  let groups;
  if (parts.length === 2) {
    const fill = 8 - head.length - tail.length;
    if (fill < 1) return [s];
    groups = [...head, ...Array(fill).fill('0'), ...tail];
  } else {
    groups = head;
  }
  if (groups.length !== 8 || !groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return [s];
  const net = (n) => groups.slice(0, n).map((g) => parseInt(g, 16).toString(16)).join(':') + `::/${n * 16}`;
  return [net(4), net(3)];
}

const LABEL_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';

export function randomLabel() {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  let s = '';
  // 256 is a multiple of 32, so taking the low 5 bits is unbiased.
  for (const b of bytes) s += LABEL_ALPHABET[b & 31];
  return s;
}

export function intVar(value, dflt) {
  if (value === undefined || value === null || value === '') return dflt;
  const s = String(value).trim();
  if (!/^[0-9]{1,9}$/.test(s)) return dflt;
  return Number(s);
}
