// D1 access. Every statement lives here; `db` is the D1 binding (or a test double with the
// same prepare/bind/first/all/run surface).

// Labels the cleanup may retire: silent since ?idle, or silent since ?unused without ever having asked
// for a certificate.
const IDLE = (idle, unused) => `(last_seen < ${idle} OR (cert_charged IS NULL AND last_seen < ${unused}))`;

export function makeStore(db) {
  const q = (sql, ...args) => db.prepare(sql).bind(...args);
  const changes = (r) => (r && r.meta ? Number(r.meta.changes) : 0);

  return {
    async getLabel(label) {
      return q(
        'SELECT label, pubkey, last_ts, last_seen, had_address, retired, cert_charged FROM labels WHERE label = ?1',
        label,
      ).first();
    },

    async getByPubkey(pubkey) {
      return q('SELECT label FROM labels WHERE pubkey = ?1 AND retired = 0', pubkey).first();
    },

    // Returns 1 if inserted, 0 if the label or the pubkey already exists.
    async insertLabel(label, pubkey, now) {
      const r = await q(
        'INSERT OR IGNORE INTO labels (label, pubkey, created, last_seen) VALUES (?1, ?2, ?3, ?3)',
        label,
        pubkey,
        now,
      ).run();
      return changes(r);
    },

    // Marks the label as in use; at most one write a day, so asking again and again costs none.
    async touch(label, now) {
      await q(
        'UPDATE labels SET last_seen = ?2 WHERE label = ?1 AND retired = 0 AND last_seen < ?2 - 86400',
        label,
        now,
      ).run();
    },

    // Replay protection and the hourly limit in one write: accepts ts only if it is greater than the
    // stored one and the label has requests left in this hour. A refused request writes nothing.
    async acceptRequest(label, ts, now, perHour) {
      const r = await q(
        'UPDATE labels SET last_ts = ?2, last_seen = ?3, ' +
          'req_n = CASE WHEN req_window = ?4 THEN req_n + 1 ELSE 1 END, req_window = ?4 ' +
          'WHERE label = ?1 AND retired = 0 AND last_ts < ?2 AND (req_window <> ?4 OR req_n < ?5)',
        label,
        ts,
        now,
        now - (now % 3600),
        perHour,
      ).run();
      return changes(r);
    },

    async setHadAddress(label) {
      await q('UPDATE labels SET had_address = 1 WHERE label = ?1', label).run();
    },

    // Gives the label its place in the number of first certificates of the last `windowSec` seconds
    // (a sliding window), once for its whole life. Returns true when it has one.
    async chargeCertificate(label, windowSec, limit, now) {
      const r = await q(
        'UPDATE labels SET cert_charged = ?2 WHERE label = ?1 AND cert_charged IS NULL ' +
          'AND (SELECT COUNT(*) FROM labels WHERE cert_charged > ?2 - ?3) < ?4',
        label,
        now,
        windowSec,
        limit,
      ).run();
      if (changes(r) === 1) return true;
      const row = await q('SELECT cert_charged FROM labels WHERE label = ?1', label).first();
      return !!row && row.cert_charged !== null;
    },

    // Seconds until the oldest place of the window is free again.
    async certificateRetryAfter(windowSec, now) {
      const row = await q('SELECT MIN(cert_charged) AS t FROM labels WHERE cert_charged > ?1', now - windowSec).first();
      return Math.max(1, (row && row.t ? row.t : now) + windowSec - now);
    },

    // -- One request at a time per label -------------------------------------------------------

    async lock(label, token, until, now) {
      const r = await q(
        'UPDATE labels SET lock_token = ?2, lock_until = ?3 WHERE label = ?1 AND retired = 0 AND lock_until <= ?4',
        label,
        token,
        until,
        now,
      ).run();
      return changes(r) === 1;
    },

    // Prolongs the lock; false when it ran out and someone else took it.
    async holdLock(label, token, until) {
      const r = await q('UPDATE labels SET lock_until = ?3 WHERE label = ?1 AND lock_token = ?2', label, token, until).run();
      return changes(r) === 1;
    },

    async unlock(label, token) {
      await q("UPDATE labels SET lock_token = '', lock_until = 0 WHERE label = ?1 AND lock_token = ?2", label, token).run();
    },

    // -- Records -------------------------------------------------------------------------------

    async listRecords(label, kind) {
      const r = kind
        ? await q('SELECT label, kind, name, content, cf_id FROM records WHERE label = ?1 AND kind = ?2', label, kind).all()
        : await q('SELECT label, kind, name, content, cf_id FROM records WHERE label = ?1', label).all();
      return r.results || [];
    },

    // Writes the row of a record about to be made, if the label (perLabel of this kind) and the zone
    // (inZone in all) have room. Returns 1 if written.
    async claimRecord(label, kind, name, content, perLabel, inZone) {
      const r = await q(
        'INSERT OR IGNORE INTO records (label, kind, name, content) SELECT ?1, ?2, ?3, ?4 ' +
          'WHERE (SELECT COUNT(*) FROM records WHERE label = ?1 AND kind = ?2) < ?5 ' +
          'AND (SELECT COUNT(*) FROM records) < ?6',
        label,
        kind,
        name,
        content,
        perLabel,
        inZone,
      ).run();
      return changes(r);
    },

    async setRecordId(rec, cfId) {
      await q(
        'UPDATE records SET cf_id = ?5 WHERE label = ?1 AND kind = ?2 AND name = ?3 AND content = ?4',
        rec.label,
        rec.kind,
        rec.name,
        rec.content,
        cfId,
      ).run();
    },

    async deleteRecord(rec) {
      await q(
        'DELETE FROM records WHERE label = ?1 AND kind = ?2 AND name = ?3 AND content = ?4',
        rec.label,
        rec.kind,
        rec.name,
        rec.content,
      ).run();
    },

    // -- Retirement and cleanup ------------------------------------------------------------------

    async retire(label) {
      return changes(await q('UPDATE labels SET retired = 1, pubkey = NULL WHERE label = ?1', label).run());
    },

    // Labels to clean: idle ones, and retired ones that still have records. In random order, so labels
    // that cannot be cleaned do not keep the others waiting.
    async staleLabels(idle, unused, limit) {
      const r = await q(
        `SELECT label FROM (SELECT label FROM labels WHERE retired = 0 AND ${IDLE('?1', '?2')} ` +
          'UNION SELECT r.label FROM records r JOIN labels l ON l.label = r.label WHERE l.retired = 1) ' +
          'ORDER BY RANDOM() LIMIT ?3',
        idle,
        unused,
        limit,
      ).all();
      return (r.results || []).map((x) => x.label);
    },

    // Takes the label for the cleanup, if it is still to be cleaned and nobody is working on it.
    async lockStale(label, token, until, now, idle, unused) {
      const r = await q(
        'UPDATE labels SET lock_token = ?2, lock_until = ?3 ' +
          `WHERE label = ?1 AND lock_until <= ?4 AND (retired = 1 OR ${IDLE('?5', '?6')})`,
        label,
        token,
        until,
        now,
        idle,
        unused,
      ).run();
      return changes(r) === 1;
    },

    // Retires only if still idle (no authenticated request arrived during cleanup).
    async retireIfIdle(label, idle, unused) {
      const r = await q(
        `UPDATE labels SET retired = 1, pubkey = NULL WHERE label = ?1 AND retired = 0 AND ${IDLE('?2', '?3')}`,
        label,
        idle,
        unused,
      ).run();
      return changes(r);
    },

    // -- Counters --------------------------------------------------------------------------------

    // Reports whether the counter has room, without counting (no write).
    async room(key, windowSec, limit, now) {
      const ws = now - (now % windowSec);
      const row = await q('SELECT n FROM counters WHERE key = ?1 AND window_start = ?2', key, ws).first();
      return { ok: (row ? row.n : 0) < limit, retryAfter: Math.max(1, ws + windowSec - now) };
    },

    // Fixed-window counter. Returns { ok: true } and counts one, or { ok: false, retryAfter }. A refusal
    // writes nothing.
    async take(key, windowSec, limit, now) {
      const ws = now - (now % windowSec);
      await q(
        'INSERT INTO counters (key, window_start, n) VALUES (?1, ?2, 0) ' +
          'ON CONFLICT (key) DO UPDATE SET window_start = excluded.window_start, n = 0 ' +
          'WHERE counters.window_start < excluded.window_start',
        key,
        ws,
      ).run();
      const r = await q(
        'UPDATE counters SET n = n + 1 WHERE key = ?1 AND window_start = ?2 AND n < ?3',
        key,
        ws,
        limit,
      ).run();
      if (changes(r) === 1) return { ok: true };
      return { ok: false, retryAfter: Math.max(1, ws + windowSec - now) };
    },

    async pruneCounters(before) {
      await q('DELETE FROM counters WHERE window_start < ?1', before).run();
    },
  };
}
