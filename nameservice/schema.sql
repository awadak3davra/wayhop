-- WayHop panel name service, protocol v1. D1 (SQLite).
-- Apply with: wrangler d1 execute <database-name> --remote --file=schema.sql

-- One row per issued label. A retired label keeps its row so the label is never issued again;
-- its pubkey is cleared so the same key can register again (and gets a new label).
CREATE TABLE IF NOT EXISTS labels (
  label        TEXT PRIMARY KEY,
  pubkey       TEXT UNIQUE,
  created      INTEGER NOT NULL,
  last_seen    INTEGER NOT NULL,
  last_ts      INTEGER NOT NULL DEFAULT 0,
  had_address  INTEGER NOT NULL DEFAULT 0,
  retired      INTEGER NOT NULL DEFAULT 0,
  -- Signed requests accepted in the hour that starts at req_window.
  req_window   INTEGER NOT NULL DEFAULT 0,
  req_n        INTEGER NOT NULL DEFAULT 0,
  -- When the label took its place in the weekly number of first certificates; NULL: not yet.
  cert_charged INTEGER,
  -- One request at a time changes a label's records: who holds the label, and until when.
  lock_token   TEXT NOT NULL DEFAULT '',
  lock_until   INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS labels_idle ON labels (retired, last_seen);
CREATE INDEX IF NOT EXISTS labels_charged ON labels (cert_charged);

-- DNS records the service makes on Cloudflare, with their Cloudflare ids. The row is written before
-- the record is made, so a record whose creation got no answer is known too: its cf_id is ''.
-- kind is 'A' (address) or 'TXT' (DNS-01 challenge).
CREATE TABLE IF NOT EXISTS records (
  label   TEXT NOT NULL,
  kind    TEXT NOT NULL,
  name    TEXT NOT NULL,
  content TEXT NOT NULL,
  cf_id   TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (label, kind, name, content)
);

-- Fixed-window counters for the rate limits.
CREATE TABLE IF NOT EXISTS counters (
  key          TEXT PRIMARY KEY,
  window_start INTEGER NOT NULL,
  n            INTEGER NOT NULL
);
