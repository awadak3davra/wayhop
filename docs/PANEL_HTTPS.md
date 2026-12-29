# The panel over HTTPS

WayHop can serve its panel over HTTPS as well as plain HTTP, from a certificate you keep current
yourself. A free Let's Encrypt certificate works for a panel that only your home network reaches:
the certificate is issued through a DNS record (the DNS-01 challenge), so the router never has to
be reachable from the internet.

## What WayHop does

- The panel's own port answers both: `http://<router>:8088` and `https://<name>:8088` are the same
  panel. No other port is opened and no firewall rule is needed. The update check, the installers and
  the init scripts keep talking plain HTTP to the same port.
- A browser that opens the panel over plain HTTP checks, before the sign-in form, whether it can use
  the HTTPS address: it fetches a one-time code from the HTTPS address and compares it with the one the
  plain page was given. When they match (the name leads to this router and the browser accepts the
  certificate), the page moves to HTTPS. When they do not (the device does not use the router's DNS,
  an old TV lacks the root certificate, the clock is wrong, the certificate expired), the page stays
  where it is. No redirect is sent, so nothing is cached in the browser and no device is locked out.
- Scripts and API tokens on `/api/*` see no change over plain HTTP.
- It reads the certificate and key from two PEM files at start. When a renewal writes new files over
  the old ones, the next connection after at most 30 seconds gets the new certificate: no restart and
  no reload hook.
- A renewal that does not load (a half-written file, a key that does not match) is logged once; the
  certificate already in service stays. A certificate with less than a day left is no longer offered
  to browsers on plain HTTP.
- The names in the certificate are names the panel answers to over HTTPS. You do not need to add them
  to `allowed_hosts`. Over plain HTTP they are refused: whoever controls their public DNS could
  otherwise point them at your router for a page of their own (DNS rebinding) with no certificate at
  all. Under a wildcard certificate (`*.<zone>`) only names that spell one of the router's own private
  addresses are accepted (`192-168-77-1.<zone>`); any other name goes in `allowed_hosts`.
- If the files cannot be used at start, the panel stays on plain HTTP; the log and Settings say why.
  WayHop looks at them again every hour and whenever Settings › Panel HTTPS is opened, so mended files
  go into service with no restart. A failed renewal never locks you out.
- When the certificate goes out of service while you are on the HTTPS page (switched off, removed, another
  name), that page goes back to the router's plain address by itself; sign in there again.

## WayHop gets the certificate itself (DuckDNS)

The simplest way: Settings › Account › **Panel HTTPS**.

1. Make a free name at duckdns.org (for example `myhome.duckdns.org`) and copy its token. Leave the
   name's IP address empty: WayHop answers the name inside your network itself.
2. Enter the name and the token, and press Save. Within about a minute WayHop has a Let's Encrypt
   certificate for the name, issued through a DNS record that the DuckDNS API sets (DNS-01): no port
   of the router is opened to the internet.
3. Open the panel as before, at `http://<router>:8088` or `http://wayhop.lan:8088`. A browser that can
   use the name moves to `https://myhome.duckdns.org:8088` by itself. The name typed without
   `https://` leads there too.

What WayHop does for it:

- **The router's own DNS answers the name** with the router's LAN address, and `wayhop.lan` as well
  (on OpenWrt: a hosts file in `/tmp/hosts`, in RAM, read by dnsmasq on SIGHUP; a guest network gets
  the guest address). That record is needed: OpenWrt's dnsmasq drops answers from the internet that
  point into private ranges. On KeeneticOS the same names are static records of the router's own
  resolver (`ip host <name> <address>` at the home segment's address), sent like a native Apply's
  commands (through the router's local RCI when ndmc cannot start); the configuration is saved only
  when a record changed. Only those two names' records are WayHop's: any other `ip host` stays yours.
  The names WayHop keeps records for are listed in `tls/ndm-host-names`, so the records go when
  HTTPS is switched off, even while WayHop was stopped, and when WayHop is removed. A Keenetic whose
  network asks Entware's dnsmasq ("dns-proxy filter engine opkg") never sees `ip host` records, so the
  same names also go into `/opt/etc/dnsmasq.d/wayhop-panel.conf` as `host-record` lines; dnsmasq is
  checked with `--test` and restarted only when they change, and the previous file comes back if it
  does not answer afterwards.
- **Optionally the public record too.** "Also publish the router's LAN address" sets the DuckDNS
  address to the LAN address, for devices that do not ask the router's DNS (Android's Private DNS, a
  browser's own DNS over HTTPS). It makes your LAN address public, which is harmless but visible. It
  is set again when the LAN address changes, and cleared when you switch it off.
- **Renewal** starts when a third of the certificate's lifetime is left, or earlier when Let's
  Encrypt's renewal information (ARI, RFC 9773) asks for it, for example before it revokes
  certificates after an incident on its side. ARI only brings renewal forward; when it cannot be read,
  the fixed schedule holds. Settings shows the planned date. A failed attempt is retried
  after an hour, then two, up to a day; the certificate in service stays, and Settings follows the
  attempt and shows why it failed. Changing the token or the name stops an attempt that is still
  running, and the new setting is tried at once. Let's Encrypt is asked again a few times within
  seconds when it answers with a server error, never in a loop; a router clock far ahead (a new
  certificate that already looks due) is reported, and the next order waits a day. ARI alone brings a
  renewal at most once a day. Nothing is ordered with less than 64 KiB of flash free. "Renew now" tries at once, unless the certificate in service is younger than three days and
  not due (Let's Encrypt issues five certificates a week for one name).
- The certificate, its key and the ACME account key live beside `config.json` in `tls/` (keys readable
  by root only). The account key is kept across renewals.
- The token is stored in `config.json` and never shown again, and no backup carries it: with it, a
  copy of the backup would get a certificate for the panel's name. Without it WayHop sends nothing and
  Settings asks for it.
- The name is public: every certificate is listed in Certificate Transparency logs. WayHop reads them
  once a week (crt.sh, expired ones included) and Settings warns about any certificate for the name that
  WayHop did not obtain: whoever controls the name's DNS can get one. Certificates older than the first
  one WayHop obtained are not counted. Settings also shows when the logs were last read, and says so when
  crt.sh does not answer or its answer lacks the router's own certificate.

## The name service (no account at all)

WayHop can also take its name from a name service (the code is in `nameservice/`, a Cloudflare
Worker). Settings > Account > Panel HTTPS then offers "Get a name automatically", and nothing else is
asked: no account, no token. The button appears only in a build that knows a running service, or
when `panel_tls.acme.service` in `config.json` names one you run yourself.

- The router makes an Ed25519 key and registers it once; the service gives it a random label. Every
  later request is signed with that key. The key is kept in `config.json` like a token (a backup
  without secrets leaves it out, and the router then gets a new name).
- Each LAN address gets its own public name, `192-168-77-1.<label>.<zone>`, pointing at that private
  address, and the router's own DNS answers the same names. The certificate is the wildcard
  `*.<label>.<zone>`, obtained through DNS-01 as with DuckDNS.
- The panel accepts such a name only over HTTPS and only when it spells one of the router's own
  private addresses. Whoever controls the zone could still point a router's names elsewhere and get
  a certificate for them, but not without a trace in the Certificate Transparency logs. WayHop counts
  every certificate for its label there, also one from before the router got the label.
- Switching HTTPS off and on keeps the name: the key is also kept in `tls/name-service.json`.
- An address still in public DNS after the switch-off (no internet at that moment) is kept with its token in
  `tls/uncleared-names.json` and tried every hour, for up to 30 days; the file goes once the record is cleared.
- What the service learns: the router's public address (it makes the requests), its private LAN
  addresses and the short-lived challenge value. Never the certificate or its key.
- Switching HTTPS off removes the public address records; the label stays with the router. A label
  unused for 180 days (14 if it never asked for a certificate) is retired by the service; switching HTTPS
  off and on then gets a new one.

## Your own certificate, no domain

A certificate from a CA of your own works without any domain or account: it is issued for
`wayhop.lan` and the router's LAN addresses, and the devices where you install your CA's certificate
trust it. Those devices move to HTTPS by themselves; every other device stays on plain HTTP and sees
no warning, because nothing sends it to the HTTPS address unless its check succeeds.

1. Make the CA once and keep its key off the router, then a certificate for the router (here its LAN
   address is `192.168.50.1`; list every LAN address you open the panel at):

   ```sh
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
     -subj "/CN=Home CA" -keyout ca.key -out ca.crt
   openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=wayhop.lan" \
     -keyout router.key -out router.csr
   printf 'subjectAltName=DNS:wayhop.lan,IP:192.168.50.1\nextendedKeyUsage=serverAuth\n' > router.ext
   openssl x509 -req -in router.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 825 \
     -extfile router.ext -out router.crt
   ```

   Apple devices refuse a server certificate valid for more than 825 days, or one without
   `serverAuth`, even from your own CA; Settings says so when yours is one of those.
2. In Settings › Account › Panel HTTPS, under **Your own certificate**, paste `router.crt` and
   `router.key` (or pick the files, PEM or the binary `.cer` and `.der`) and press **Add the
   certificate**. A `.pfx` has to become a PEM file first, which then holds both:
   `openssl pkcs12 -in file.pfx -nodes -out router.pem`. WayHop checks that the key belongs to one of
   the certificates, that browsers accept its kind (RSA of 2048 bits or more, EC P-256 or P-384; not
   Ed25519), that the certificate is for a web server, valid now and for more than a day, and that it
   names at least one address; a refusal is shown at its field. Then Settings shows which of the
   panel's own addresses it covers and until when it is valid.
3. Install `ca.crt` as a trusted root on the devices that should use HTTPS.

The pair is kept in `tls/own-cert.pem` and `tls/own-key.pem` beside `config.json` (readable by root
only), with a second copy (`.good`) that goes back by itself when a file is lost or damaged, and `panel_tls` points at them, so it stays in service after a restart. It is in service at
once, with no restart. When it carries `wayhop.lan`, the router's own DNS answers that name, as for a
certificate WayHop obtains. A plain page opened at an address the certificate carries is moved to
that same address over HTTPS. **Replace the certificate** puts a new pair in service at once;
**Remove** returns the panel to plain HTTP and deletes both files, their second copies included. WayHop does not renew this
certificate: replace it before it expires.

## Setting it up by hand

You need a domain whose DNS is at a provider that acme.sh can update through an API (Cloudflare,
DuckDNS and many more; see the acme.sh DNS API list). The steps below use `wayhop.example.org` and
Cloudflare; put your own name and provider in their place.

1. **Point the name at the router, inside your network.** Add a local DNS record on the router's
   resolver, so the name resolves to the router's LAN address for your devices only, for example
   `wayhop.example.org` → `192.168.50.1`. A public A record to a private address works too, but many
   resolvers drop such answers as DNS rebinding (OpenWrt's dnsmasq does by default).

2. **Issue the certificate with acme.sh** on the router or on any machine that copies the files to
   it. The API token is a secret: type it yourself, and give it access to this one DNS zone only.

   ```sh
   export CF_Token='your Cloudflare API token'
   acme.sh --issue --server letsencrypt --dns dns_cf -d wayhop.example.org --keylength ec-256
   mkdir -p /etc/wayhop/tls
   acme.sh --install-cert -d wayhop.example.org --ecc \
     --fullchain-file /etc/wayhop/tls/fullchain.pem \
     --key-file /etc/wayhop/tls/key.pem
   ```

   acme.sh keeps the renewal itself (its cron job) and writes the renewed files to the same paths;
   WayHop picks them up on its own. On KeeneticOS use a path on the Entware disk, such as
   `/opt/etc/wayhop/tls/`.

3. **Tell WayHop where the files are.** Add to `config.json` and restart WayHop once:

   ```json
   "panel_tls": {
     "cert": "/etc/wayhop/tls/fullchain.pem",
     "key": "/etc/wayhop/tls/key.pem"
   }
   ```

   The log says `panel HTTPS on :8088 for [wayhop.example.org]`. Open
   `http://192.168.50.1:8088`: a browser that can use the name moves to
   `https://wayhop.example.org:8088` by itself.

4. **Optional: an HTTPS-only port as well.** `"listen": ":8443"` in `panel_tls` opens one more port
   that speaks HTTPS alone. It is not needed for the move above.

## Backups

After a restore the panel asks before it puts the certificate back. It does not ask when this router
serves that certificate already, and says why when it cannot be used: it ran out, its key is of
another certificate, or this router has its own HTTPS setting.

The full backup carries the certificate in service and its key (and for a certificate WayHop obtains,
the name and provider, not the token or the ACME account key). A restore does not put it back by
itself: the panel shows the names it is for and asks, because it changes which names the panel
answers to and where browsers are sent. Say yes only for a backup of your own router. It goes back
only where it takes nothing away: a router with no panel HTTPS, or one whose certificate was added in
Settings. A restored certificate WayHop obtains serves until it is due; Settings then asks for the
token.

## A step back to an older WayHop

0.6.6 and older know nothing of `panel_tls`: the first setting saved there drops it from `config.json`,
and the panel is on plain HTTP. The certificate and its key are files in `tls/` and stay, and WayHop
keeps a copy of the settings beside them (`tls/panel-tls.json`, readable by root only), so after the next
update HTTPS is back as it was. Switching HTTPS off in Settings removes the copy, and with it the DuckDNS
name and token: switching it on again asks for them. The certificate stays in `tls/` and goes back into
service with no new order. To switch it off by
hand, take `panel_tls` out of `config.json` and leave `panel_tls_kept` in it.

Two more settings are new in 0.6.7 and have no such copy: an exit group's backup check addresses and "Also
check that data gets through". The first change saved on 0.6.6 drops them; set them again after the update.

## Notes

- A certificate set by hand in `config.json` (`cert` and `key`) is read at start; Settings shows it but
  does not change it.
- HTTPS is HTTP/1.1 with TLS 1.2 or newer.
- Over HTTPS the sign-in cookie is `__Host-wayhop_session`, marked `Secure`: the browser takes it only
  from a secure page of this exact name, and a page served over plain HTTP under the same name cannot
  set or replace it. Signing in over HTTPS ends the session the plain page held.
- "Remember this browser" gives a second cookie (`__Host-wayhop_remember` over HTTPS;
  `wayhop_remember` over plain HTTP, sent to `/api/auth/resume` only) whose token is worth one thing:
  a new session. Its hash is kept in `remembered-browsers.json` beside `config.json` (root only).
  A plain page that moves to HTTPS drops its own remembered sign-in first; Sign out over HTTPS also
  asks the browser to drop every cookie of the host (`Clear-Site-Data`).
- A request that changes something must come from a page of its own connection's scheme: a plain page
  cannot post to the HTTPS one, nor the other way round.
- No `Strict-Transport-Security` header is sent: if a renewal failed, it would keep browsers off the
  name until it expired.
