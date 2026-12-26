// Cloudflare DNS API client: create a record, find one by name, delete one by id. Never logs the token.

const API = 'https://api.cloudflare.com/client/v4';
const ID_RE = /^[A-Za-z0-9]{1,64}$/;

// `refused` is true when Cloudflare answered and did not do it; false when the outcome is not known
// (no answer, a server error).
export class CloudflareError extends Error {
  constructor(message, refused = false) {
    super(message);
    this.refused = refused;
  }
}

export function makeCloudflare(env, fetchFn) {
  const zoneId = String(env.ZONE_ID || '');
  const token = String(env.CF_API_TOKEN || '');
  const base = `${API}/zones/${encodeURIComponent(zoneId)}/dns_records`;

  async function call(method, url, body) {
    if (!zoneId || !token) throw new CloudflareError('not configured', true);
    const init = {
      method,
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    };
    if (body !== undefined) init.body = JSON.stringify(body);
    if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function') {
      init.signal = AbortSignal.timeout(10000);
    }
    let res;
    try {
      res = await fetchFn(url, init);
    } catch {
      throw new CloudflareError(`${method} network error`);
    }
    let data = null;
    try {
      data = await res.json();
    } catch {
      data = null;
    }
    return { status: res.status, data };
  }

  return {
    async create(type, name, content, ttl) {
      const { status, data } = await call('POST', base, { type, name, content, ttl, proxied: false });
      const id = data && data.success === true && data.result ? data.result.id : null;
      if (status !== 200 || typeof id !== 'string' || !ID_RE.test(id)) {
        console.error('cloudflare create failed', status);
        throw new CloudflareError('create failed', status >= 400 && status < 500);
      }
      return id;
    },

    // The id of the record with exactly this type, name and content; null when there is none.
    async find(type, name, content) {
      const { status, data } = await call('GET', `${base}?type=${type}&name=${encodeURIComponent(name)}&per_page=100`);
      if (status !== 200 || !data || data.success !== true || !Array.isArray(data.result)) {
        console.error('cloudflare list failed', status);
        throw new CloudflareError('list failed');
      }
      for (const r of data.result) {
        // Cloudflare may give a TXT value in the quotes of a zone file.
        const value = r && typeof r.content === 'string' ? r.content.replace(/^"(.*)"$/, '$1') : null;
        if (r && r.type === type && r.name === name && value === content && ID_RE.test(String(r.id))) return String(r.id);
      }
      return null;
    },

    // Deleting a record Cloudflare no longer has counts as done.
    async remove(id) {
      if (typeof id !== 'string' || !ID_RE.test(id)) throw new CloudflareError('bad record id');
      const { status, data } = await call('DELETE', `${base}/${id}`);
      if (status === 404) return;
      if (status !== 200 || !data || data.success !== true) {
        console.error('cloudflare delete failed', status);
        throw new CloudflareError('delete failed');
      }
    },
  };
}
