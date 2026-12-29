/* WayHop UI: the daemon's refusals in the panel's language, one plain sentence that says what to do.
 *
 * Not a page: app.js loads this chunk with the first refusal (errWords) and puts its rows into
 * ERR_KINDS, so every toast, field and card that shows a refusal finds the words. Its dictionary comes
 * with it (i18n/<lang>/page-errors.js), so none of this is in the initial payload. The rows are fenced
 * as page-only: the texts are the daemon's, but nothing shows them before this chunk is here.
 *
 * A row is [what the panel says, the daemon's texts that mean it]. {0}, {1}, {2} stand for the values
 * the daemon puts in; an id among them is shown as its name. How a text ends says what it is:
 *   "…"      the daemon's text goes on, and this sentence is the answer whatever follows;
 *   a space  the cause follows: a cause ERR_KINDS already knows (a timeout, a full disk) is said
 *            instead, and this sentence is for all the others;
 *   else     the whole text, alone or as the cause in an error chain ("refresh x: …").
 * scripts/check-interaction-fixes.mjs holds every text against the Go source.
 */
"use strict";

/* i18n:page-only */
const REFUSALS = [
  [L("WayHop is still working on this server. Wait until it is done."), "WayHop is still working on this server; wait until it is done"],
  // ── the Apply and the routing switch: the failure card (showApplyError) ──
  [L("Fix the connection or rule the details name, then apply again. The running configuration was not touched."),
    "Fix the connection or rule named in the output; the running configuration was not touched."],
  [L("There are no earlier settings to put back."), "there are no earlier settings to put back"],
  [L("The earlier settings could not be read."), "the earlier settings could not be read"],
  [L("The configuration was just being saved. Apply again."), "the saved configuration is changing"],
  [L("Correct or switch off what the details name, then apply again."), "Correct or disable the object named in the detail.",
    "Check the router tools named in the detail and try again.", "Read the detail, fix the cause and apply again."],
  [L("The configuration is invalid"), "the configuration is invalid"],
  // ── the notes of a routing list (/api/routing/status), the first two also in the state's names_off ──
  [L("The lists' sites go past their exits now: the router's dnsmasq cannot tell them. Install dnsmasq-full in its place (a firmware update puts the plain one back)."),
    "The lists' sites go past their exits now: the router's dnsmasq cannot tell them. Install dnsmasq-full in its place (a firmware update puts the plain one back)."],
  [L("The lists' sites go past their exits now: the router's resolver did not take their names. Diagnostics says more."),
    "The lists' sites go past their exits now: the router's resolver did not take their names. Diagnostics says more."],
  [L("{0} now has the address {1}, but this list knows it at {2}. Enter the new address in the device group, then apply."),
    "{0} now has the address {1}, and this list knows it at {2}"],
  // ── the tick "Look up this list's names through its own exit" ──
  [L("The router's resolver asks for all devices at once, so the names of a list for some devices only cannot be looked up through its exit. Set the list to all devices, or clear the tick."),
    "The router's resolver asks for all devices at once, so the names of a list for some devices only cannot be looked up through its exit. Set the list to all devices, or clear the tick."],
  [L("This list holds addresses only, so it has no names to look up. Clear the tick."),
    "This list holds addresses only, so it has no names to look up. Clear the tick."],
  [L("The names of this list are in a text file sing-box cannot read, so they cannot be looked up through the list's exit. Use a .srs or .json rule set, or clear the tick."),
    "The names of this list are in a text file sing-box cannot read, so they cannot be looked up through the list's exit. Use a .srs or .json rule set, or clear the tick."],
  [L("WayHop does not manage DNS yet, so it cannot look this list's names up through its exit. Turn DNS management on on the DNS page first."),
    "WayHop does not manage DNS yet, so it cannot look this list's names up through its exit. Turn DNS management on on the DNS page first."],
  [L("The home's devices do not ask WayHop's resolver yet, so it cannot look this list's names up through its exit. Turn on \"Answer clients through these encrypted resolvers\" on the DNS page first."),
    "The home's devices do not ask WayHop's resolver yet, so it cannot look this list's names up through its exit. Turn on \"Answer clients through these encrypted resolvers\" on the DNS page first."],
  [L("No resolver on the DNS page can be asked through this list's exit. Add an encrypted one (DoH or DoT) with a public address there first."),
    "No resolver on the DNS page can be asked through this list's exit. Add an encrypted one (DoH or DoT) with a public address there first."],
  [L("Looking a list's names up through its exit needs sing-box, which cannot run here. Install it on the Components page first."),
    "Looking a list's names up through its exit needs sing-box, which cannot run here. Install it on the Components page first."],
  [L("The list is not being updated: the connection it is downloaded through is down."), "The feed is waiting: "],
  [L("This connection has no network link of its own, so the list is downloaded through your provider."),
    "This connection has no network link to bind to, so the feed leaves over your provider."],
  [L("The router's state could not be read, so nothing was changed. The details name the cause."), "the router state could not be read, nothing was changed"],
  [L("Some lists go to access policies this router does not have: {0}. Open the review and pick another target for them."),
    "routing lists are sent to access policies this router does not have: {0}"],
  [L("This configuration does not fit this router. The details name what stands in the way."), "the configuration cannot be materialized on this router"],
  [L("The panel lost its connection before anything was changed. Apply again."), "the request ended before anything was changed"],
  // {0} is one of the daemon's stage labels (stageLabel, apply.go), said by its own key below.
  [L("Not applied: {0}."), "the {0} could not be applied…"],
  [L("Fix what the details name, then apply again. Routing stays off until then."),
    "Read the detail, fix the cause and apply again; routing stays off until an Apply or the switch succeeds."],
  [L("Switch routing off again to finish the removal, then fix what the details name and apply again."),
    "Switch routing off again to retry the removal, then fix the cause named in the detail and apply again."],
  [L("Routing is off, but part of WayHop's rules is still on the router."), "routing is switched off, but part of WayHop's routing could not be removed"],
  [L("Switch routing off once more. Until that works, some traffic may still go WayHop's way."),
    "Read the detail, then switch routing off again to retry; until it succeeds some traffic may still follow WayHop's routes."],
  [L("Routing is off, but this could not be saved: a restart would switch it back on."),
    "routing is switched off, but the switch could not be recorded — a restart would switch it back on"],
  [L("Routing could not be switched on, so it stays off."), "routing could not be switched back on; it stays off"],
  [L("Fix what the details name, then switch routing on again. A missing engine can be installed on the Components page."),
    "Fix the cause named in the detail (a missing engine can be reinstalled from Components) and switch routing on again."],
  [L("Routing is on, but this could not be saved: a restart would switch it off again."),
    "routing is switched on, but the switch could not be recorded — a restart would switch it off again"],
  [L("The router's storage is full. Free some space (remove unused components on the Components page), then try again."),
    "Free space in the configuration directory, then switch routing off again.", "Free space in the configuration directory, then switch routing on again.",
    "Free some space on the router, then apply again; the running configuration was not touched."],
  [L("The router's storage is read-only now, so nothing can be saved. A failing flash chip or USB drive usually causes this: restart the router, and if it happens again, replace the drive or the router."), "The router's storage is read-only: restart the router, then apply again; the running configuration was not touched."],
  // ── updating a connection from a file (Connections) ──
  [L("This connection comes from a subscription. Refresh the subscription to get the provider's new settings, or import the file as a new connection."),
    "this connection comes from the subscription…"],
  [L("The file has {0} connections, and this one can only be updated from one. Take the one you need out of it, or import them as new connections."),
    "the file has {0} connections, and one connection can only be updated from one: take the one you need out of it"],
  [L("The file is larger than {0} KB, more than a connection can be."), "the file is larger than {0} KB, more than a connection can be"],
  [L("The file is for another kind of connection ({0}, and this one is {1}), so what uses this connection could stop working. Import the file as a new connection."),
    "the file is {0} and this connection is {1}, which run in different ways…"],
  [L("«{0}» already has this server and these keys. Delete it first, or use it instead."),
    "the connection {0} already has this server and these keys: delete it first, or use it instead"],
  [L("This is the router's own tunnel, and WayHop only routes into it. Change its server and keys where the tunnel was made."),
    "this connection is the router's own tunnel, which WayHop only routes into: change its server and keys where the tunnel was made"],
  [L("A ByeDPI connection has no server or keys to update."), "a ByeDPI connection has no server or keys to update"],
  // ── on any page ──
  [L("The change could not be saved on the router. Check that its storage is not full, then try again."),
    "save failed: ", "could not save the setting: ", "the setting could not be saved: ", "the change could not be saved: ",
    "the token could not be saved: ", "the subscription could not be saved: ", "the choice could not be persisted: ",
    "credentials could not be persisted: ", "the certificate could not be kept: ", "restore profile failed: ", "undo saved the profile but the settings write failed: ",
    "registered at Cloudflare, but the registration could not be saved: ", "deleted at Cloudflare, but the change could not be saved: "],
  [L("This is no longer on the router: it was changed or deleted in another tab or on another device. Reload the page."),
    "no such token", "no such group", "no such list", "no such subscription", "no such chat", "no such exit", "no connection with this id",
    "connection {0} does not exist", "connection not found", "endpoint not found", "routing list {0} does not exist",
    "endpoint {0} not found", "group {0} not found", "rule {0} not found", "routing list {0} not found", "device group {0} not found",
    "this browser is not remembered any more", "iface not currently discovered", "that tunnel is not on the router now",
    "no certificate was added in Settings", "no carried tunnel {0}", "{0} is not one of this list's tunnels", "this list is not in fastest mode",
    "tunnel {0} does not exist", "group {0} does not exist", "no endpoint with id {0}", "{0} is not a path of this tunnel",
    "WayHop does not obtain this panel's certificate itself"],
  [L("Something else saved this first (another tab, device or script), and saving would have put the older version back. Nothing was saved: the page now shows the current version, so make the change again."),
    "the DNS settings changed after you loaded them…", "the router's dnsmasq configuration changed after this page read it…"],
  [L("The saved settings are changing right now. Try again in a few seconds."), "the saved configuration is changing — retry"],
  [L("Another apply is still running on the router. Wait for it to finish, then retry."),
    "Apply in progress: finish it first, then make this change again.", "underlay: an Apply is running", "an Apply is still running"],
  [L("This check is already running. Wait until it finishes."),
    "a DNS check is already running", "an encrypted-resolver measurement is already running", "a tunnel test is already running", "this one is being checked already"],
  [L("Another package operation is running. Wait until it finishes, then try again."),
    "another package operation is running; try again when it finishes", "could not verify WayHop package ownership; retry when the package manager is idle"],
  [L("WayHop is still checking what this router can run. Try again in a minute."),
    "capabilities are still unknown, so this refresh would be a guess", "this host has not finished reporting whether it can run…",
    "this host has not verified capability…"],
  [L("The router's own settings could not be read. Try again in a minute."),
    "cannot read the router's access policies", "cannot read the router's running-config", "cannot read the router's uci configuration: ", "uci show {0}: no answer in {1}",
    "tunnel discovery failed: ", "list interfaces: "],
  [L("The sign-in of this page is out of date. Reload the page and try again."), "a valid session CSRF token is required"],
  [L("This file is too large: the limit is {1}."), "{0} is larger than the {1} upload limit", "the pasted file is larger than {1}"],
  [L("sing-box is not running. Apply the configuration to start it, then try again."),
    "the proxy core is not running, so there is nothing to switch"],
  [L("«{0}» is still used by «{1}». Change that first, then delete this."),
    "endpoint {0} is used by rule {1}; repoint it first", "endpoint {0} is the only member of group {1}; remove or repoint that group first",
    "endpoint {0} is used by routing list {1} (route/download via); repoint it first", "endpoint {0} is used by DNS server {1} (detour); repoint it first",
    "endpoint {0} is used by DNS server {1} (its pushed resolvers)…", "endpoint {0} is the only carrier path of {1}; remove that tunnel's carrier first",
    "group {0} is used by rule {1}; repoint it first", "group {0} is the only member of group {1}; remove or repoint that group first",
    "group {0} is used by routing list {1} (route/download via); repoint it first", "group {0} is used by DNS server {1} (detour); repoint it first",
    "routing list {0} is used by DNS rule {1} (rule_set); remove or repoint that DNS rule first"],
  [L("The DNS server «{1}» asks the resolvers of the connection «{0}», so this change would leave it without an answer. On the DNS page point it at another connection or delete it, then repeat the change."),
    "connection {0} is used by DNS server {1}, which asks the resolvers that connection pushes…"],
  [L("«{0}» goes through «{1}», which is switched off. Switch it on, or choose another exit."),
    "group {0}: member {1} is disabled", "rule {0}: outbound {1} targets a disabled endpoint", "routing list {0}: outbound {1} targets a disabled endpoint",
    "dns server {0}: detour {1} targets a disabled endpoint", "routing list {0}: candidate {1} targets a disabled endpoint",
    "routing list {0}: download_via {1} targets a disabled endpoint", "endpoint {0}: carrier path {1} is disabled"],
  // ── what a Review says of a configuration that does not hold together (finding profile.invalid) ──
  [L("«{0}» uses «{1}», which does not exist any more. Choose another exit for it, or take it out."),
    "group {0}: member {1} does not resolve", "rule {0}: outbound {1} does not resolve", "routing list {0}: outbound {1} does not resolve",
    "routing list {0}: candidate {1} does not resolve", "routing list {0}: download_via {1} does not resolve",
    "dns server {0}: detour {1} does not resolve", "endpoint {0}: carrier path {1} does not resolve"],
  [L("«{0}» names a device group that does not exist any more: «{1}». Choose its devices again."), "routing list {0}: scope references unknown device group {1}"],
  [L("The groups «{0}» and «{1}» contain each other. Take one of them out of the other."), "group {0} is part of a cycle (via {1})"],
  [L("Open what is named here, choose an exit that exists or take the missing one out, then review again."),
    "{0} {1} points at {2}, which is not in the profile. Point it at an exit that exists, or remove the reference. Then review again."],
  [L("Switch it back on, or choose another exit where it is used, then review again."),
    "Something switched off is still being pointed at. Either switch it back on, or remove the reference: take the member out of the group, or point the rule or routing list at another exit. Then review again."],
  [L("This rule is not shown on any page: remove it here, or bring «{0}» back."),
    "This rule has no row on any page, so no screen can correct it. Either bring back {0} so the reference resolves, or remove the rule."],
  [L("With this change the configuration could not be applied, so it was not saved. The details name what is wrong."), "this change would leave the profile unappliable: "],

  // ── Review and apply, the Safe Test ──
  [L("There is nothing to go back to yet: apply the configuration once first."), "no applied baseline to undo against — apply once first"],
  [L("The router's configuration has changed since you opened this list. Reload it and look again."),
    "the applied configuration changed since you reviewed it — reload the change list and review again"],
  [L("This change could not be undone. The details name what stands in the way."), "undo failed: "],
  [L("The list of changes could not be built. The details name the cause."), "the plan could not be built: "],
  [L("A newer test has started meanwhile, so nothing was changed. Decide about the new one."),
    "a newer test Apply replaced the one this decision was for, so nothing was changed"],
  [L("The test is already over, so there is nothing left to keep or extend."), "there is no unsaved configuration to keep", "there is no test window to extend"],
  [L("The rollback stopped part way, so this configuration cannot be kept. Roll back again, or apply the configuration once more."),
    "the rollback of this test configuration failed part way, so it no longer runs as tested and cannot be kept: roll back again to finish, or apply the configuration again",
    "the committed configuration could not be fully restored"],
  [L("The configuration could not be saved, so it is still a test. Free some space in the router's storage, then press Keep again."),
    "the configuration could not be saved, so it is still a test: free space in the router's storage and press Keep again",
    "the router-native configuration could not be saved"],
  [L("There is too little free space in {0} for this configuration. Make the large lists smaller or free some space on the router, then apply again."),
    "not enough free space in {0} for the proxy core's config…"],

  // ── Settings that would cut the panel off or stop the internet at home ──
  [L("This panel has no password. Set one first, or anyone on the internet could control your router."),
    "this panel has no password: set one first, or anyone on the internet could control your router"],
  [L("This panel can be opened from the internet through the router (KeenDNS), so it needs a password."),
    "this panel can be opened from the internet through a proxy on this router (KeenDNS), so it needs a password"],
  [L("Port {0} is already in use on this router. Choose another one."), "ports.ui: port {0} is already in use on this router, choose another one"],
  [L("WayHop cannot open port {0} on this router. Choose another one."), "ports.ui: WayHop could not open port {0} on this router, choose another one"],
  [L("With this address only the router itself can open the panel, not your computer. Leave the field empty."),
    "the panel address must be one your computer can open, and {0} opens on the router only: leave it empty"],
  [L("{0} is inside your home, so it cannot show whether the internet works. Use 1.1.1.1."),
    "failsafe target: {0} is inside your home, so it cannot show whether the internet works. Use 1.1.1.1"],
  [L("{0} covers almost the whole internet. To send everything one way, change the default route instead, or choose the devices this list is for."),
    "Entry {0} covers almost the whole internet. To send everything one way, change the default route instead, or choose the devices this list is for."],
  [L("This rule would block every site. Add a site or a list."), "This DNS rule would block every site. Add a site or a list to it."],
  // ── Settings, panel access, HTTPS ──
  [L("Too many attempts. Try again in a few minutes."), "too many attempts; try again in…"],
  [L("Set a panel password first: without one, anyone on the network gets in without a token."),
    "set a panel password first: without one every request is let in and a token means nothing"],
  [L("Give the token a name of up to 40 characters."), "a token needs a name of up to 40 characters and the scope read or write"],
  [L("There are {0} tokens already. Delete one you do not use, then create a new one."), "there are {0} tokens already; delete one first"],
  [L("The user name takes up to 64 Latin letters, digits, dots, dashes and underscores, the first one a letter or a digit. The password takes at least 12 characters."),
    "username or password does not meet the policy", "username or password does not meet the setup policy"],
  [L("The panel already has a password. Reload the page and sign in."), "operator credentials are already configured"],
  [L("This page is open through the router's own proxy (KeenDNS), and switching that access off would close it. Open the panel from the home network and switch it off there."),
    "this page is open through a proxy on the router (KeenDNS), and switching that access off would cut this session; switch it off from the local network"],
  [L("Enter a full address such as https://hook.example.com/path, with no spaces."),
    "watchdog notify_url: enter a full address such as https://hook.example.com/path, with no spaces", "the webhook address is not a valid one"],
  [L("WayHop writes this file at every Apply, and its name has to end in .json."),
    "the sing-box config path must name a .json file: WayHop writes the generated config there at every Apply"],
  [L("This file has to stay in WayHop's own directory: the data directory, or beside the present file."),
    "the sing-box config must stay{0}: WayHop writes it as root at every Apply"],
  [L("There is another file at {0} already, and WayHop would overwrite it. Choose a different name."),
    "a file that is not a sing-box config is already at {0}; the next Apply would overwrite it"],
  [L("This is not the sing-box program. Enter the full path of the program file itself, such as /usr/bin/sing-box."),
    "{0} is a directory, not the sing-box binary", "the sing-box binary path must name a sing-box executable"],
  [L("{0} is not an address of this router, so the panel could not start on it. Enter one of the router's own addresses, or leave the field empty."),
    "{0} is not an address of this router: the panel could not start on it"],
  [L("This router cannot run the «{0}» routing mode. Choose another one; the details say what is missing."), "this host cannot run {0} routing…"],
  [L("WayHop cannot restart itself here. Restart its service on the router, or reboot the router."),
    "service restart is not available in this environment", "could not start restart: "],
  [L("This router uses a certificate set by hand in config.json (panel_tls). Change it there."),
    "this router serves a certificate set by hand in config.json (panel_tls cert and key): change it there"],
  [L("Enter the token: this router does not have it."), "enter the DNS provider token: this router does not have it",
    "the DNS provider token is not stored here (a backup restored without secrets): enter it in Settings"],
  [L("This certificate is less than three days old. It renews by itself when the time comes."),
    "the certificate in service was obtained less than three days ago: it is renewed when due"],
  [L("The HTTPS settings have changed meanwhile. Reload the page."), "the panel's HTTPS setting changed meanwhile: reload the page"],
  [L("The name service did not register this router. Try again later."),
    "the name service takes no new routers right now: try again later", "the name service could not register this router: "],
  // Restoring a file. The first text's cause is often one ERR_KINDS knows ("a port is out of range: enter
  // …"), which is advice for a form, not for a file.
  [L("That is not a WayHop full backup."), "there is no profile in this backup: nothing was changed",
    "this is not a WayHop backup: nothing was changed"],
  [L("This backup was made by another version of WayHop and cannot be read here. Nothing was changed."), "this backup is of another version (wayhop_backup={0}, want {1})"],
  [L("The file holds something this version of WayHop cannot use, so nothing was changed. The details name it."),
    "invalid profile in backup: …", "invalid config in backup: …", "invalid profile: …"],
  [L("This file is not a WayHop profile. Nothing was changed."), "this is not a WayHop profile (it has no \"endpoints\"): nothing was changed"],

  // ── Connections and subscriptions ──
  [L("sing-box is installed, but it does not start on this router. Open Components: the reason is there."), "sing-box is installed, but it does not start on this router…"],
  [L("This router cannot run this connection now. Save it switched off, or install what is missing: the details name it."), "this host cannot activate this connection…",
    "XHTTP needs sing-box-extended…", "protocol {0} requires the sing-box compatibility add-on…", "ByeDPI is not available on KeeneticOS yet…"],
  [L("This kind of connection is no longer supported, so it cannot be switched on. Delete it, or keep it switched off."), "olcRTC is no longer supported…", "protocol {0} is not supported by this WayHop build…"],
  [L("sing-box has no such transport: «{0}». Ask your provider for a link with WebSocket, gRPC, HTTP or HTTPUpgrade."), "sing-box cannot run the transport {0}; …"],
  [L("sing-box cannot use the connection «{0}»."), "sing-box cannot use the connection {0}"],
  [L("Switch that connection off or correct its settings, then apply again. The running configuration was not touched."),
    "Switch that connection off or correct its settings, then apply again; the running configuration was not touched."],
  [L("The settings of the Shadowsocks plugin cannot be used. Copy the link from your provider again."), "the settings of the Shadowsocks plugin cannot be used: …"],
  [L("{0}: this is not a WireGuard key. A key has 44 characters; copy it again from the provider's file."), "{0} is not a WireGuard key: it must be 44 characters of base64 (32 bytes), as wg genkey prints it."],
  [L("«{0}» is not an address. Enter it as 10.0.0.2/32 or fd00::2/128, several separated by commas."),
    "Local address {0} is not an IP address or prefix. Use a form such as 10.0.0.2/32 or fd00::2/128, several separated by commas."],
  [L("Enter an MTU from 576 to 9200, or leave it blank."), "MTU {0} is out of range: use a value from {1} to {2}, or leave it blank for the default."],
  [L("Enter the Reality public key the provider gave: 43 or 44 characters."),
    "the Reality public key is missing: enter the one your provider gave (base64, 43-44 characters).", "the Reality public key is not a valid key: it must be base64 of 32 bytes (43-44 characters)."],
  [L("{0} takes a whole number from 0 to {2}, not «{1}»."), "{0} is {1}; it takes a whole number from 0 to {2}."],
  [L("Jmin ({0}) cannot be larger than Jmax ({1})."), "Jmin {0} is above Jmax {1}: the smallest junk packet cannot be larger than the largest."],
  [L("H{0} takes a number or a range such as 100-200."), "H{0}: {1}; it takes a number or a lo-hi range up to {2}."],
  [L("The SSH key is protected with a passphrase: enter it in its field."), "private_key is encrypted: enter its passphrase"],
  [L("This is not an SSH private key WayHop can read. Paste the whole file, from BEGIN to END, in the OpenSSH format."),
    "private_key is not a PEM private key (-----BEGIN ... PRIVATE KEY-----)", "private_key is not a valid OpenSSH private key",
    "private_key: an encrypted PKCS#8 key cannot be read; save it in the OpenSSH format with ssh-keygen -p -f <key file>"],
  [L("This kind of connection has no link or file to share."), "this protocol has no shareable link or .conf"],
  [L("WayHop keeps at most {0} subscriptions. Delete one in Settings first."), "this router keeps at most {0} subscriptions; delete one in Settings first"],
  [L("The device ID takes 10 to 64 Latin letters, digits, = or -."),
    "hwid must be 10 to 64 letters, digits, '=' or '-': a provider panel ignores any other value, as if none were sent",
    "the stored hwid is not 10 to 64 letters, digits, '=' or '-'", "subscription hwid is not 10 to 64 letters, digits, '=' or '-'"],
  [L("The User-Agent takes Latin letters, digits and signs, up to 256 characters."), "user_agent must be printable ASCII, at most 256 characters"],
  [L("The subscription is too large for this router, so nothing was added. Ask the provider for a shorter one."),
    "the subscription is larger than {0} bytes", "the subscription lists {0} servers; WayHop takes at most {1}, so none was added",
    "the subscription's servers take more than {0} MiB to store, so none was added"],
  [L("The answer holds no connections WayHop can read. Check the subscription's address with the provider."),
    "subscription returned nothing usable: {0} line(s) failed to parse, first: …", "subscription returned no connections ({0} bytes of unrecognised content)"],
  [L("The provider answered with a web page instead of the list of servers. Try again later. If it stays so, ask the provider for a new subscription address."),
    "the subscription address answered with a web page, not with servers"],
  [L("The provider's server answered with an error. Check the subscription's address, or try again later."), "subscription returned status "],
  [L("The subscription could not be downloaded. Check its address and the router's internet connection."),
    "fetch failed: ", "refresh failed: ", "the subscription download broke off before the end: "],
  [L("The group is set, but the subscription's present servers were not added to it. Refresh the subscription."),
    "the group was set, but its current servers could not be added: "],
  [L("A manual group does not take new servers by itself. Choose a fastest or an in-order group."),
    "a manual group takes no new servers by itself; pick a fastest or in-order group"],
  [L("Enter from 0 (off) to 168 hours."), "hours must be between 0 (off) and 168 (one week)"],
  [L("A WARP registration is already running. Wait until it finishes."), "a WARP registration is already under way", "a WARP registration is under way"],
  [L("Cloudflare no longer knows this router's registration. Delete the registration here, then add WARP again."),
    "the stored WARP registration is gone at Cloudflare; registering again accepts its terms: …"],
  [L("Cloudflare's answer could not be used. Try again later."), "Cloudflare's answer does not make a connection: "],
  [L("WayHop made this tunnel for one of its own connections, so there is nothing to add."),
    "this tunnel is the one WayHop runs for its own connection; it cannot be adopted"],
  [L("«{0}» is down now, so the tunnel cannot go through it."), "path {0} is down"],
  [L("WayHop can send a tunnel only through another tunnel of the router itself. Apply «{0}» first, or choose another one."),
    "carrier path {0} runs on WayHop's own AmneziaWG engine or is not applied as a KeeneticOS interface yet…", "carrier path {0} has no KeeneticOS interface name (WireguardN); re-adopt it from the Connections page"],
  [L("Only one tunnel can choose the channel to the server {1}, and «{0}» already does."), "{0} also reaches server {1} through provider channels…"],
  [L("Set the address to check inside the tunnel first, in the tunnel's own settings."), "no probe address inside the tunnel (set one in the tunnel's cascade settings)"],

  // ── Failover groups and routing ──
  [L("Enter a whole number of seconds from 5 to 3600"), "the probe interval must be {0} to {1} seconds"],
  [L("Enter at most 3 full addresses such as https://1.1.1.1/, one per line."), "at most {0} backup check addresses"],
  [L("Enter a full address such as http://cp.cloudflare.com/generate_204, with no spaces."), "the probe URL {0} must be a full http:// or https:// address with a host and no spaces"],
  [L("The group could not be switched. Try again in a minute."), "switch back: "],
  [L("Another list is already named {0}."), "A list named {0} already exists. Choose another name, so the two can be told apart in every list."],
  [L("Another device group is already named {0}."), "A device group named {0} already exists. Choose another name, so the two can be told apart in every list."],
  [L("The list's source sent nothing WayHop can use, so the list keeps what it had. Check the source's address."),
    "source returned 0 valid entries…", "source returned 0 usable names…"],
  // Why a list's own connection could not bring its source (the second half of a both-ways error, below).
  [L("This tunnel's interface is not up on the router."), "its interface is not up"],
  [L("The running sing-box holds this connection, so nothing else can be downloaded through it now."), "the running proxy core holds this connection and has no port to ask it through"],
  [L("The router has too little free memory to download it that way."), "not enough free memory to start a proxy core for it: {0} MB free, {1} MB needed"],
  [L("The address of its server was not found."), "the name of its server was not found"],
  [L("A connection of this kind can bring a list only while it runs on the router."), "this kind of connection cannot be started for one download"],
  [L("This connection cannot be started. Check its settings."), "this connection cannot be started, check its settings"],
  [L("sing-box failed to start"), "the proxy core did not start: …"],
  [L("Nothing came back through it. Check this connection."), "no answer came through it"],
  [L("The source's name was not found through it."), "the source's name was not found through it: …"],
  [L("Enter from {0} to {1} hours, or 0 for once a day."), "refresh_hours must be 0 (default 24h) or {0}–{1} hours for a CIDR-source list (flash protection)"],
  [L("This list is on the router again already, so nothing was put back."), "routing list {0} exists again; nothing was restored"],
  [L("It is too late to undo: the deleted list is no longer kept. Add it again, or restore a backup."), "too late to undo: the deleted list is no longer kept"],
  [L("The list could not be put back: something it used has changed since. Add it again."), "the list cannot be put back as it was, so nothing was restored: "],
  [L("The router does not choose between this list's tunnels yet. Open Review and apply first."),
    "the router does not run the fastest-tunnel choice for this list, so there is nothing to measure: Review and Apply first"],
  [L("This list cannot be kept on «{0}»: that tunnel has no interface of its own on the router. Choose another one."),
    "{0} has no interface of its own on the router, so a list cannot be pinned to it; the list chooses among its other tunnels"],
  [L("Enter a site such as example.com or an address such as 192.0.2.1."), "not a site name or an address", "a valid domain is required",
    "invalid extra name {0}", "enter a host or SNI to check", "invalid host"],
  [L("No more sites can be hidden here. If you do not need the hints, turn them off below."), "the set-aside list is full"],
  [L("The checks for this hour are used up. Try again later."), "the hour's checks are used up; the next one frees up within the hour"],
  [L("There is no connection to check it through. Add one on the Connections page first."), "there is no exit to check it through: add a connection first"],
  [L("There is nothing to import here. Paste the text of HydraRoute's domain.conf or ip.list."), "nothing to import: paste HydraRoute's domain.conf or ip.list"],

  // ── DNS ──
  [L("WayHop's resolver gets no answer from its DNS servers."), "WayHop's resolver does not answer: {0}"],
  [L("Through WayHop's resolver the router could not look names up, so it went back to its own servers."), "names did not resolve through WayHop's resolver: {0}"],
  [L("WayHop's resolver is not running."), "WayHop's resolver is not running"],
  [L("The router's dnsmasq is not running."), "dnsmasq is not running"],
  [L("Another program answers the home network on port 53: dnsmasq is set to port {0}."), "dnsmasq is set to port {0}, so another resolver answers the LAN on port 53"],
  [L("The tag \"reject\" means Block in the rules: choose another tag."), "dns server tag \"reject\" is reserved: it means Block in the rules"],
  [L("The DoH path starts with / and has no spaces, for example /dns-query."), "dns server {0}: the DoH path {1} must start with / and hold no spaces, such as /dns-query"],
  [L("Another resolver already has the tag {0}."), "dns: duplicate server tag {0}"],
  [L("Leak protection allows only encrypted resolvers: choose DoH, DoT, DoQ or HTTP/3, or turn leak protection off first."),
    "dns: leak protection requires an ENCRYPTED final resolver…", "dns: leak protection requires an ENCRYPTED default resolver…",
    "dns server {0}: plaintext {1} is not allowed with leak protection (use https/tls/quic)"],
  [L("To answer clients, WayHop needs an encrypted default resolver (DoH, DoT or DoQ) that is switched on."),
    "dns: serve_clients requires at least one enabled encrypted resolver (https/tls/quic/h3)", "dns: serve_clients requires an encrypted final resolver…",
    "dns: serve_clients requires an encrypted default resolver…"],
  [L("The default resolver «{0}» is switched off. Switch it on, or choose another default."), "dns: final {0} targets a disabled server — enable it or choose an active default resolver"],
  [L("A DNS rule uses the resolver «{1}», which is switched off. Switch it on, or choose another one in the rule."),
    "dns rule {0}: server {1} is a disabled resolver — enable it or point the rule elsewhere"],
  [L("The resolver «{0}» looks its server up through «{1}», which cannot do it now. Choose another bootstrap resolver."),
    "dns server {0}: domain_resolver {1} targets a disabled server", "dns server {0}: domain_resolver {1} targets a {2} server, which cannot bootstrap a hostname (use an https/tls/quic/udp resolver)"],
  [L("«{0}» answers only the names of its VPN, so it cannot be the default. Choose another default resolver, and send the VPN's names to «{0}» with a DNS rule."),
    "dns: the default resolver {0} only answers names its VPN connection pushes, and nothing while it is down…"],
  [L("The connection of the resolver «{0}» is switched off. Switch it on, or switch the resolver off."),
    "dns server {0}: connection {1} is switched off; switch it on, or switch this resolver off"],
  [L("«{0}» and «{1}» both ask the connection «{2}», and only one resolver can. Delete one of them."), "dns servers {0} and {1} both ask connection {2}; the proxy core allows one DNS server per connection"],
  [L("Enter an address or a prefix, such as 192.0.2.0/24."), "dns: client_subnet {0} must be an IP or CIDR"],
  [L("Enter the FakeIP range as a prefix, such as 198.18.0.0/15 or fc00::/18."),
    "dns server {0}: fakeip needs an inet4_range (e.g. 198.18.0.0/15)", "dns server {0}: fakeip inet4_range {1} must be a CIDR (e.g. 198.18.0.0/15)", "dns server {0}: fakeip inet6_range {1} must be a CIDR (e.g. fc00::/18)"],
  [L("Row {0} of the DNS chain cannot go through «{1}» now: it is switched off, deleted or has no interface of its own. Choose another path."),
    "upstream {0}: {1} is switched off", "upstream {0}: {1} has no network link, and dnsmasq can only bind to one", "upstream {0}: {1} is no longer in the profile", "upstream {0}: no member of {1} has a network link"],
  [L("Enter no more than 10 extra names."), "at most {0} extra names may be checked"],

  // ── the Telegram bot and its bridge ──
  [L("Paste the token from @BotFather first."), "paste the token from @BotFather first", "telegram: a bot token is required to enable the bot"],
  [L("Save the bot token first."), "set up the bot token first: there is no bot to send a pairing code to"],
  [L("No chat is paired yet. Get a pairing code below and send it to the bot."), "no chat is paired yet"],
  [L("That chat is no longer in the list. Write to the bot from it again."), "that chat is no longer in the list; ask it to write to the bot again"],
  [L("A group or a channel cannot be an owner: anyone in it could press the owner's buttons."), "a group or channel cannot be an owner: everyone in it could press the owner's buttons"],
  [L("A channel can only receive alerts: anyone who sees it could press the buttons."), "a channel can only receive alerts: anyone who can see it could press its buttons"],
  [L("Quiet hours must start and end at different times: the same time for both means no quiet time at all. Pick another end time, or untick Quiet hours."),
    "quiet hours must start and end at different times: the same time for both means no quiet time at all; pick an end time, or untick Quiet hours"],
  [L("Quiet hours need both a start and an end time."), "telegram: quiet hours need both a start and an end"],
  [L("The bot cannot go through «{0}» now: it is switched off, down or has no interface of its own. Choose another path."),
    "via: no member of {0} is up right now, so it cannot carry the bot; choose it again once one is", "via: {0} is disabled, so it cannot carry the bot",
    "via: {0} has no network link of its own to bind the bot to", "via: no member of {0} has a network link of its own to bind the bot to"],
  [L("The path chosen for the bot does not work now. Choose another one, or wait until it is back."), "the path chosen for the bot cannot carry it now…"],
  [L("Port {0} is already used by «{1}»."), "telegram bridge: port {0} is {1}'s port; choose another"],
  [L("WayHop keeps port {0} for its own programs. Choose another one."), "telegram bridge: port {0} is in the engine plugins' block ({1}-{2}); choose another"],
  [L("Enter only the domain name, such as example.com."), "{0}: give the domain name only, without https:// or a path", "{0} is not a domain name"],

  // ── Diagnostics and speed ──
  [L("An address inside your own network cannot be checked here. Enter a public one."), "internal hosts are not allowed"],
  [L("This connection could not be closed: it may have ended already."), "close connection: "],
  [L("A speed measurement is already running."), "a speed test is already running", "the throughput measurement queue is full"],
  [L("The monthly traffic budget for speed measurements is spent."), "the monthly throughput-measurement budget is exhausted"],
  [L("Speed is measured only through a tunnel with an interface of its own."), "tunnel has no kernel interface"],
  [L("This router cannot bind a download to a tunnel, so speed is not measured here."), "interface-bound downloads are unsupported on this platform"],
  [L("There is no switched-on tunnel here to measure."), "the scope has no enabled tunnels", "tunnel {0} is disabled"],
  [L("Apply the configuration once, then measure again."), "the running core has no probe user for this connection: Apply once"],
  [L("The router has too little free memory for this measurement. Try again later."), "the router has too little free memory for a measurement through the proxy core…"],

  // ── Components and updates ──
  [L("The plan has changed since you saw it. Open it again and check what will be done."),
    "mode must be the path the plan showed: one of {0} here", "the package refresh command changed; review it again"],
  [L("The release source did not answer. Check the router's internet connection, or set a mirror in Settings."),
    "could not reach the release source (try a mirror in config): ", "could not reach the release source: ", "lookup wayhop {0}: …"],
  [L("Too little free space for the update: free at least {0} MB more, for example by removing components you do not use, or run the WayHop installer over SSH."),
    "not enough free space to self-update safely on {1} (~{2} MiB free counting the leftovers and the rollback copy this update replaces, need ~{3} MiB for the new binary — free at least {0} MiB more)…",
    "not enough free space for wayhop {1} on {2}: ~{3} MiB free, the package needs ~{4} MiB with head-room — free at least {0} MiB more, then retry"],
  [L("Too little free memory for the update. Restart the router and try again, or run the WayHop installer over SSH."),
    "not enough free memory to self-update safely (~{0} MiB free, need ~{1} MiB)…"],
  [L("The router's package manager is busy. Try again in a minute."), "could not verify which package owns the running binary; retry once the package manager is idle"],
  [L("WayHop does not run as a service here, so it cannot restart itself. Update it with the installer over SSH."), "no WayHop init script here to restart through…"],
  [L("The new version could not be downloaded, and nothing was changed. Check the router's internet connection, then try again."), "download wayhop-{0}: …"],
  [L("The downloaded release could not be confirmed as WayHop's own, so it was not installed and nothing was changed. Try again later; if this repeats, tell the WayHop project."), "not confirmed as WayHop's own release: …"],
  [L("The downloaded file does not run on this router, and nothing was changed. Try again later."), "staged wayhop binary failed its sanity check (corrupt or wrong arch): …"],
  [L("The update could not be made, and nothing was changed. Restart the router, then try again."),
    "the update supervisor could not be written: ", "the update could not be recorded: ", "the update supervisor did not start: ", "record the update before the swap: ", "swap binary: "],
  [L("The newest version is {0}, and this router runs {1}: nothing to update."), "the newest release is {0} and this is {1}: nothing to update"],
  [L("WayHop's release list was not found at {0}. If config.json names a source of its own (self_repo), check it there; otherwise try again later."), "this build has no release channel: the release list at {0} answers 404…"],
  [L("Press “Check updates” above: it fetches them too."), "package catalog could not be read; refresh package lists and retry"],
  [L("The package lists could not be refreshed. Check the router's internet connection and its package repositories."),
    "package lists could not be refreshed; check the router's internet connection and repository configuration"],
  [L("The last update is still being checked. Wait for its result, then try again."), "an update is still being judged…"],
  [L("Enter two different times, such as 03:00 and 05:00."), "the window must read HH:MM-HH:MM, with two different times"],
  [L("WayHop is installed as a package, so the router's package manager updates it."), "WayHop is managed by {0}; automatic updates must use that package channel"],
  [L("sing-box did not stop, so nothing was removed. Try again, or reboot the router."), "could not stop sing-box first: …", "could not stop sing-box before removal: …"],
  [L("AmneziaWG cannot be installed from here: this router runs neither OpenWrt nor Entware."), "WayHop's AmneziaWG installer supports OpenWrt and Entware, and this router is neither"],
  [L("The router's network service did not restart. Reboot the router."), "could not restart the network service: "],
  [L("dnsmasq-full is here already, or WayHop cannot install it on this router."), "dnsmasq-full is here already, or WayHop cannot install it on this router"],
];
// stageWords says what a running Apply is doing (server/applyexec.go and the callers of setStage): "native
// prepare" told nobody anything. A stage it does not know is shown as the daemon calls it.
const STAGE_WORDS = [
  [/^(check|capture|plan|materialize|postcheck)$/, L("checking")],
  [/^native_(prepare|persist)$/, L("setting up the tunnels")],
  [/^plugins$/, L("starting the helper programs")],
  [/^core/, L("starting sing-box")],
  [/^(kernel|converge|routing_on)$/, L("setting the routes")],
  [/^(plugins_retire|native_commit|routing_off)$/, L("removing what is no longer needed")],
  [/^dns_/, L("setting up DNS")],
  [/^list_/, L("refreshing the lists")],
  [/^rollback$/, L("going back to the previous configuration")],
];
function stageWords(stage) {
  const w = STAGE_WORDS.find(x => x[0].test(stage));
  return w ? t(w[1]) : stage;
}

// ── dnsmasq-full in dnsmasq's place, offered beside a list or a finding that needs it (fixButton in app.js) ──
const DNSMASQ_FAILED = {
  room: L("There is no room for it: dnsmasq-full needs about 3 MB of the router's storage."),
  install: L("dnsmasq-full could not be downloaded, and nothing was changed. Check that the router has Internet access. If it has, its package source does not offer dnsmasq-full for this firmware."),
  busy: L("Another Apply is running, and nothing was changed. Try again when it finishes."),
  back: L("dnsmasq-full did not work on this router, so the former dnsmasq is back. For the lists' sites choose the routing mode hybrid in Settings."),
  lost: L("The router's DNS does not answer: neither dnsmasq-full nor the former dnsmasq works. Reboot the router. If sites still do not open, install the package dnsmasq on the router's own page, under System, Software."),
};
async function dnsmasqFull() {
  if (!await modalConfirm(t("WayHop will put dnsmasq-full in the place of the router's dnsmasq. It downloads the package first, so sites stop opening for a few seconds only. Your DNS and DHCP settings stay. If the new one does not answer, the former one is put back."),
    { title: t("Install dnsmasq-full") + "?", okLabel: t("Install") })) return false;
  let note = null;
  try {
    await api.post("/api/native/dnsmasq", {});
    note = toast(t("Installing dnsmasq-full on the router. This takes up to a minute…"), "info", { keep: 8e5 });
    for (let i = 0; i < 390; i++) {
      await new Promise(r => setTimeout(r, 2000));
      let now = null;
      try { now = await api.get("/api/native/dnsmasq"); } catch (_) {} // without DNS the panel's own name does not open
      if (!now || now.busy) continue;
      // Still on offer and no reason given: the daemon was restarted half way.
      if (now.failed || now.offer) { toast(t(DNSMASQ_FAILED[now.failed || "install"]), "err"); return false; }
      toast(t("dnsmasq-full is installed."), "ok");
      return true;
    }
    toast(t(DNSMASQ_FAILED.lost), "err");
  } catch (e) { toast(errSaid(e.message), "err"); } finally { if (note) note.remove(); }
  return false;
}
function dnsmasqButton(done) {
  const b = el("button", { class: "btn btn-sm", type: "button" }, t("Install dnsmasq-full"));
  b.addEventListener("click", async () => {
    b.disabled = true;
    try { if (await dnsmasqFull()) await done(); } finally { b.disabled = false; }
  });
  return b;
}
// The daemon's stage labels, which stand in "Not applied: {0}." as {0}.
[L("router-native tunnels"), L("engine plugins"), L("sing-box core"), L("kernel routing plane"), L("post-apply verification")];
/* /i18n:page-only */

// cureButton is the one press a finding offers: the routing mode that takes every device along, or dnsmasq-full.
function cureButton(done, fix) {
  if (!fix || fix.action === "install_dnsmasq_full") return dnsmasqButton(done);
  if (fix.action !== "set_routing_mode") return ""; // a newer daemon's: nothing here knows it
  const b = el("button", { class: "btn btn-sm", type: "button" }, fix.label || t("Switch your lists on for all devices"));
  b.addEventListener("click", async () => {
    b.disabled = true;
    try {
      const cfg = await api.get("/api/config");
      await api.put("/api/config", Object.assign(cfg, { routing_mode: fix.id }), { "If-Match": cfg.rev });
      await refreshApplyState();
      await done();
    } catch (e) { toast(errSaid(e), "err"); }
    b.disabled = false;
  });
  return b;
}

// settleMode saves the routing mode the daemon suggests, before the first Review reads its plan (modeSettles).
async function settleMode() {
  const cfg = await api.get("/api/config");
  if (cfg.routing_mode) return;
  await api.put("/api/config", Object.assign(cfg, { routing_mode: state.applyState.routing.suggest_mode }), { "If-Match": cfg.rev });
  await refreshApplyState();
}
// modeLine says in the first Review what the mode does to the devices, whoever chose it: nothing has run yet,
// so this is where it is learnt that the whole house follows the lists.
async function modeLine(host, plan) {
  if (noSitesChosen()) return;
  const mode = (await api.get("/api/config")).routing_mode;
  if (!/^(fast|hybrid|tun)$/.test(mode || "")) return;
  const all = mode !== "fast" && (plan.platform || {}).name === "openwrt";
  host.appendChild(el("div", {}, t("The router does this by itself: nothing needs to be set up on your devices."),
    all ? " " + t("All their traffic passes through sing-box then, which can lower the speed on a weak router.") : "", " ",
    el("a", { href: "#settings?q=" + encodeURIComponent(t("Routing mode")) }, t("Other modes"))));
}

// refusalKind makes an ERR_KINDS row of one daemon text. %q's quotation marks stay out of the value, and a value
// holds none: past one, it ran into the daemon's next words ("rule "a": source interface "b" not found").
function refusalKind(words, text) {
  const order = [];
  const re = text.replace(/…$/, "").split(/\{(\d)\}/).map((p, i) => {
    if (i % 2) { order.push(Number(p)); return '"?([^"]+)"?'; }
    return p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }).join("");
  const say = m => {
    const args = [];
    order.forEach((n, i) => { const v = m[i + 1], name = nameOf(v); args[n] = name !== v ? name : rlNameOf(v) || t(v); });
    return t(words, ...args);
  };
  say.of = text; // which text answered, for the check
  return [new RegExp("(?:^|: )" + re + (/[… ]$/.test(text) ? "" : "$")), say];
}
for (const [words, ...texts] of REFUSALS) {
  for (const text of texts) ERR_KINDS[/ $/.test(text) ? "push" : "unshift"](refusalKind(words, text));
}
// The gate puts this one together from the capability's own words, so it is no row above.
ERR_KINDS.unshift([/engine\.singbox is unavailable: sing-box is not installed/, L("This connection needs sing-box, which is not installed. Install it on Components.")]);
// A list's source that opened neither directly nor through the list's own connections: the daemon joins
// one reason per way (bothWaysError). The connection's own reason is the one the reader can act on.
ERR_KINDS.unshift([/; through "/, m => {
  // A list with two sources has a line for each; the first one tells it.
  const ways = m.input.split("\n").find(l => l.includes('; through "')).split(/; through (?=")/).slice(1).map(w => /^"((?:[^"\\]|\\.)*)": ([^]*)$/.exec(w)).filter(Boolean);
  const why = ways.length ? errHuman(ways[0][2]) : null;
  return t("The list's source opens neither directly nor through {0}.", ways.map(w => "«" + w[1] + "»").join(", ")) + (why ? " " + why.text : "");
}]);
