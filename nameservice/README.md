# WayHop panel name service

A Cloudflare Worker that gives a WayHop router public DNS names for its private LAN addresses, so
the router can get a Let's Encrypt wildcard certificate through DNS-01 and serve its panel over
HTTPS with a trusted certificate.

A router registers an Ed25519 public key and gets a random 12-character label. With signed
requests it then publishes A records such as `192-168-77-1.<label>.<zone>` (private IPv4 only) and
the TXT value of a DNS-01 challenge at `_acme-challenge.<label>.<zone>`. The service never sees the
certificate or its private key.

## Layout

- `src/index.js`: Worker entry (`fetch`, `scheduled`).
- `src/app.js`: routing, authentication, record sync, idle cleanup.
- `src/store.js`: all D1 statements. `src/cloudflare.js`: DNS API client. `src/util.js`: helpers.
- `schema.sql`: D1 tables. `wrangler.toml.example`: configuration template.
- `test/`: tests (Node built-ins only).

## Endpoints

| Request | Answer |
|---|---|
| `POST /v1/register` `{pubkey, ts, sig}` | `201 {label, zone}`, or `200` with the existing label for a known key |
| `PUT /v1/names/<label>/addresses` `{addresses}` | `200 {names}` |
| `PUT /v1/names/<label>/challenge` `{value}` | `200 {}` |
| `DELETE /v1/names/<label>/challenge` | `200 {}` |
| `DELETE /v1/names/<label>` | `200 {}` |
| `GET /v1/health` | `200 {ok, zone}` |

Errors are `{"error": "<code>", "message": "<sentence>"}`. Codes: `bad_json`, `bad_request`,
`bad_content_type`, `bad_pubkey`, `bad_ts`, `bad_signature`, `bad_value`, `bad_address`,
`not_private`, `duplicate_address`, `too_many_addresses` (400); `bad_auth`, `bad_signature`,
`stale_ts`, `replay` (401); `unknown_label`, `not_found` (404); `method_not_allowed` (405);
`no_address`, `busy` (409, with `Retry-After`: another request for the label is running);
`no_browsers` (403: a request with an `Origin` header); `too_large` (413); `rate_limited` (429, with `Retry-After`);
`upstream_failed`, `zone_full` (503); `misconfigured`, `internal` (500).

## Operator setup

Not automated. Nothing here is deployed. Do not give the address to routers before step 9 is done.

1. Take two domains, or one domain and a second zone: the **names zone** holds the routers' names and
   nothing else; the service itself answers at a host in **another** zone. Put both on Cloudflare and turn
   on 2FA for the account. The plan of the names zone limits its records: a new Free zone holds 200, a
   Pro one 3500, and a router takes one to four, so set `ZONE_RECORDS` a little below that.
2. In the names zone switch **Universal SSL off** (SSL/TLS > Edge Certificates). With it on, Cloudflare
   adds CAA records for its own certificate authorities as soon as the zone has any, which undoes step 3.
3. Add CAA records at the names zone's apex: `0 issue ";"` and
   `0 issuewild "letsencrypt.org; validationmethods=dns-01"`. Routers only ever ask for the wildcard under
   their label, so nothing else is needed, and one label costs one new certificate, not several with
   different names. Check with `dig <zone> CAA +short` that these two are all there is.
4. Create an API token with Zone.DNS:Edit on the names zone only.
5. Create a D1 database and load the schema:
   `wrangler d1 create wayhop-names`, then
   `wrangler d1 execute wayhop-names --remote --file=schema.sql`.
6. Copy `wrangler.toml.example` to `wrangler.toml` and fill in the D1 database id, `ZONE_NAME` and
   `ZONE_ID` of the names zone, and the service's own host. Keep `workers_dev` and `preview_urls` off: at
   those addresses the rules of your zone do not apply. The `IP_LIMIT` binding is required; the service
   answers 500 without it.
7. `wrangler secret put CF_API_TOKEN` and paste the token, then `wrangler deploy`.
8. In the service's zone add a rate limiting rule for its host by client address (Security > WAF). The
   binding counts per Cloudflare location and roughly; the rule stops a flood before the Worker is paid for.
9. Ask Let's Encrypt for a higher "New Certificates per Registered Domain" limit for the names zone
   ([rate limits](https://letsencrypt.org/docs/rate-limits/), "Requesting an Override"; it takes weeks) and
   **wait for the answer**. Until then the zone gets 50 new certificates a week, which one person can use
   up. Afterwards raise `NEW_CERTIFICATES_WEEK` and `NEW_LABELS_PER_DAY`. Do not count on the Public Suffix
   List: its guidelines refuse entries made to get around that limit, and zones whose names spell IP
   addresses. Without an entry browsers treat all routers' names as one site, so the panel must not rely on
   `SameSite` alone; it does not (`__Host-` cookies over HTTPS, and the request's origin is checked).
10. Tell the router builds where it is: the repository variable `WAYHOP_NAMESERVICE` (Settings >
    Variables > Actions) set to `https://<the service's host>`, or the same environment variable for a
    local `make` or `build.ps1`. Builds without it do not offer the name service.

## Interop test

`node test/interop.mjs` serves this code over HTTPS on 127.0.0.1 (test doubles for D1 and Cloudflare)
and prints its address and certificate; the router client's test then runs against it:
`WAYHOP_NAMES_INTEROP=<url> WAYHOP_NAMES_INTEROP_CA=<ca> go test -run Interop ./internal/panelacme/`.

## Limits

Worker vars and their defaults:

| Variable | Default | What it limits |
|---|---|---|
| `NEW_LABELS_PER_DAY` | 20 | new labels in all |
| `NEW_LABELS_PER_IP_DAY` | 3 | new labels per address (IPv6: per /64, and twice as many per /48) |
| `REQUESTS_PER_LABEL_HOUR` | 60 | signed requests of one label |
| `ADDRESS_UPDATES_PER_LABEL_HOUR` | 12 | address updates of one label |
| `CHALLENGES_PER_LABEL_DAY` | 10 | challenges of one label |
| `NEW_CERTIFICATES_WEEK` | 40 | labels asking for their first certificate in any seven days |
| `ZONE_RECORDS` | 190 | records in the zone; addresses leave the last 20 for challenges |

`NEW_CERTIFICATES_WEEK` guards Let's Encrypt's 50 new certificates a week per registered domain. A label
takes a place once: its renewals (the same names again) do not count at Let's Encrypt, so a flood of new
labels never keeps a router that has a certificate from renewing it.

What stays open: someone with many addresses can use up the day's new labels, so that nobody else gets one
that day. Routers that have a label do not notice.

One request at a time changes a label's records (a second one gets 409 `busy`). A record's row is written
before the record is made on Cloudflare, so one whose answer was lost is found again by the next request.
The hourly cron removes the records of labels with no authenticated request for 180 days, or 14 days if
they never asked for a certificate, and retires those labels. Client addresses are kept for two days, only
as a hash keyed with the API token.

Whoever controls the zone (the Cloudflare account, its API token) can point any label's names
anywhere and obtain certificates for them. Routers accept those names only over HTTPS, so such an
attack needs a certificate and shows in the Certificate Transparency logs. Keep 2FA on the account
and the token limited to this zone.

## Tests

Node 22.13 or newer (uses the built-in `node:sqlite` as a stand-in for D1, and WebCrypto Ed25519).
No packages, no network.

```
node --test "test/*.test.js"
```

Node 24 does not accept a bare directory after `--test`; pass the glob as above.
