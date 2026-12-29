# Changelog

All notable changes to WayHop are documented here. This project adheres to
[Semantic Versioning](https://semver.org/).

## [0.6.8] — 2026-12-29

**Upgrading: press Review & Apply once after the update.** Until then the router keeps the routing and DNS
rules the previous version made, and part of the fixes below waits for new ones.

**A chat paired as owner may now change the settings, not only watch and maintain the router.** Set a PIN for
changes in Settings → Telegram bot, or clear "Owners may change the settings" there to keep it as it was.

### Added
- **The Telegram bot sets WayHop up.** An owner's private chat can now do most of what the panel does:
  - Send a `.conf` file, a link, a subscription address or a photo of a QR code: the bot shows what is
    inside without the keys, deletes the message that held them, and adds the connection on one press. A
    newer file for a connection you already have can take its place, with its name, lists and groups kept.
  - `/setup` goes from an empty router to a working one in steps: a connection, what goes through it, DNS,
    and a test that rolls back by itself unless you press Keep. It can be left and continued at any time.
  - `/settings`: connections, ready-made and own lists, groups, everything else, DNS, components, and the
    list of changes not applied yet, each of which can be undone.
  - "Why does youtube.com not open?" compares the provider's line with a tunnel, names the reason, and
    offers the button that fixes it.
- **A PIN for changes from the chat**, set in Settings → Telegram bot. It is typed on buttons, so the chat
  does not keep it. Deleting, taking protection away and sending a backup ask for it every time.
- Settings → Telegram bot lists the changes made from the chats, and can limit the bot to status and
  maintenance.
- **The address of the provider's page is explained and no longer saved as a subscription.** Pasted instead
  of the subscription link, it was saved, and every refresh failed; given for an existing subscription, it
  replaced the working address. The panel now says to copy the link from that page. An answer with no servers
  in it is not saved either, and a refresh that gets a web page says so.
- **A subscription address pasted into the box for the subscription's text is fetched** instead of being
  reported as one bad line.
- **The bot's token is taken out of whatever was pasted:** the whole message of @BotFather, a token in quotes,
  or one with "bot" before it.
- **An app's subscription link works in WayHop too.** A provider's page often has only buttons such as
  `happ://add/…` or `sing-box://import-remote-profile?url=…`. Paste such a link: WayHop takes the
  subscription address, or the connection, out of it. For a link encrypted for one app the panel says
  what to ask the provider for.
- **A DuckDNS name can be typed as duckdns.org lists it.** `myhome` and `https://myhome.duckdns.org/`
  are both read as `myhome.duckdns.org`.
- **Review names the program that holds a port sing-box needs.** Another VPN client left on the router
  usually holds 7890 or 9090, and Apply then failed in the core's own words. Review now stops before
  that and shows the program with the port.
- **Settings from a file or the API no longer keep sing-box from starting.** An MTU under 1280, an
  interface address the core cannot use or one inside the home network, and a download exit that no
  longer exists each did. An address that suits the other router only is left out of an import.
- **A DNS server's address can be pasted as its provider gives it.** `https://dns.example/dns-query`,
  `tls://dns.example` or `192.0.2.7:5353` fills the type, the server, the port and the path, and the
  resolver a host name is looked up with is chosen. The server field of a connection takes
  `vpn.example:8443` the same way. A mistyped address (`1.1.1`) is refused instead of passing for a host name.
- **One odd value no longer makes sing-box refuse the whole configuration.** An address with a space
  around it in a rule, a DNS record type given as a number, a DNS path with a stray `%` and a huge
  refresh interval did. An IPv4 address written as `::ffff:192.0.2.1` matched nothing in sing-box.
- **A site is matched however its name is written.** sing-box compares names letter by letter, so "Example.com" as a phone
  types it, a name with a final dot or one in Cyrillic ("пример.рф") was saved in a list and matched nothing: the site
  went past the VPN without a word. WayHop now writes every name the way DNS carries it, in lists, rules, DNS rules, fetched
  lists and the route check in Diagnostics. "*.example.com" is read as example.com with everything under it. A router
  already set up takes this over with the next Review & Apply.
- **On Keenetic a Cyrillic name in a list no longer switches off all its DNS rules:** dnsmasq refused the whole file over it.
- A VPN server whose address is in Cyrillic is reached by its DNS name.
- An address range written like 10.0.0.0/08 is refused where it is typed. It used to be saved, and sing-box then refused
  the whole configuration.
- **One odd connection no longer stops everything.** sing-box loads all connections from one file and refuses
  the whole file over a single one it cannot read, so Review & Apply failed for every connection. An ordinary
  WireGuard entry of a Clash subscription did that (its address comes without a prefix length), and so did a
  path with a lone "%". Both now work. A connection with a transport sing-box does not have, unusable
  Shadowsocks plugin settings or a cut-off WireGuard key is imported switched off, with the reason.
- **If sing-box still refuses a connection, the panel names it** instead of showing only its place in the file.
- **Diagnostics by keyboard:** the list of problems keeps the focus and its open parts when it is redrawn.
- **A list for some devices only stays with those devices.** A device group stores a device's MAC address and the
  IP address it had. Once DHCP gave that IP address to another device, the list applied to that one too, and with
  "all except" it went past the VPN, a kill switch included. WayHop now looks at the router's DHCP leases every minute: the
  stored address follows the device, or is dropped when it became another device's. The rules change by themselves, without a
  restart and without your unapplied changes; only where sing-box carries the list does it wait for Review & Apply. A device
  that keeps changing its address is followed three times a day at most.
- Device groups: a device keeps its name in the group instead of turning into a MAC address, and one that is in the group is
  no longer offered. A new group is named after its devices until you type a name. In the form of a list, a new group is ticked
  once it is saved, "Create" saves the group you are filling in together with the list, "+ New group" is there beside the
  existing groups, and "Applies to" comes first under Advanced. Review shows which device or address changed, not "1 device → 1
  device".
- **The router's DNS connects to the encrypted servers by itself on OpenWrt.** "Secure defaults" or one switch on the
  DNS page is enough: WayHop points the router's dnsmasq at its own resolver once that resolver has answered, checks that
  names open, and takes it back if they do not. Nothing is typed in LuCI or written to its settings, and with routing off,
  WayHop stopped or the router restarted the router asks its own servers again. Servers
  the router had of its own are not asked meanwhile; those set for one domain are kept. When the tunnel is down the encrypted servers
  are asked without it, unless a kill switch forbids that.
- **Paste a site's address as it is.** A routing list takes a link copied from the browser, a name with a port or a
  path, and several names on one line, and keeps the site's name; the panel says what it became. Before, it answered
  "not a site name" and put that under the list's name. The address of a ready list (.srs, .json) is sent to its own
  field. A DNS rule takes the same.
- **Paste a server's address as you got it.** "Add a server" reads `ssh root@203.0.113.10 -p 2222`,
  `203.0.113.10:2222` or a link into the address, the port and the user name. Before, `203.0.113.10:2222` was taken
  for a host name, and the answer was that there is no such server.
- **Report a problem in one file.** Diagnostics has a button that collects what a person who helps asks for first: the
  router and its firmware, what does not work, why changes were not applied and the end of WayHop's and sing-box's logs.
  Passwords, keys, links, the servers' addresses, your own address, MAC addresses and the names of sites are replaced, the
  text can be read before it is saved, and nothing is sent by itself. The file could be had before by its address only and
  held neither the log nor the reasons.
- **On a fresh router your lists work from the first Apply.** WayHop used to start in a mode that only offers a
  proxy, and the devices at home went past the lists until somebody pressed one more button. The first review
  now takes the mode that suits the router and says in a line what it means for the devices; another one is a
  click away. A router that already runs WayHop, and a mode somebody chose, are left as they are.
- **The servers of a new subscription become one connection.** After an import the panel offers the whole list as
  one group (ticked when there is no group yet): WayHop uses the fastest server that works, moves to another
  when it fails, and a list of sites goes through the group by default. Until now the last step only pointed to
  another page, and a new list took the first server, working or not.
- **A build for a distribution's own package feed.** Built with a feed's name, WayHop leaves programs to the
  router's package manager: it downloads none from GitHub, does not update itself, and names the command that
  does. The builds from this project work as before.
- `wayhop licenses` prints the licenses of the code of others inside the program.
- **OpenWrt: `wayhop routing-off` leaves nothing behind.** It also removes the kill switch's boot guard, the
  panel's name and the fast path from dnsmasq, and WayHop's rules from the firewall, so a package only has to run
  that one command before it is removed.

### Security
- Buttons that change something work once, for the person and the message they were made for, and run out.
  The router checks the chat's role again for every change.
- Switching a kill switch off, sending a list past it, or switching the DNS off asks separately, says what
  it exposes, and is reported to the other owners.
- When somebody else reads the bot's messages with its token, the bot stops taking files and links for an
  hour and tells the owners to replace the token.

### Changed
- An owner's chat may change the settings, not only watch and maintain the router. To keep it as it was,
  clear "Owners may change the settings". The panel's password, HTTPS, the bot's token, its server and its
  chats still change only in the panel.
- Refreshing the lists or the subscription from a chat asks for the PIN when one is set, and is in the journal.
- A backup goes to a chat only when a PIN is set, without the panel's certificate and its key, and the bot
  deletes that message after 15 minutes.
- With a Bot API server reached over plain HTTP outside the local network, the chats can only read, and
  nobody can be paired as an owner.
- The Dashboard's Traffic card shows the router's whole internet traffic beside its VPN connections: a tile
  with the speed each way and a line on the graph. It is there without any connection too.
- **A smaller program.** The panel's files, most of them its ten languages, are kept compressed inside the
  program. Unpacked it is 6.7 MB smaller, and an update needs that much less memory; flash that compresses its
  files itself, as most routers' does, gains about half a megabyte. The panel's first page comes at once instead
  of being compressed by the router, and the open panel takes less memory. The download is the same size.
- The routing lists are looked at ten minutes after a start, not an hour: a router that is switched off at night
  or restarted often no longer waits that hour each time with lists that are due.
- **A list that keeps working is not shown as broken.** When the address of a list does not answer for a while,
  Routing and the Dashboard say that the list works with what it downloaded before, and that WayHop asks again.

### Fixed
- **A cancelled test opened a kill switch after the record of the last Apply was lost.** When a power cut had damaged
  both copies of that record, the lists with a kill switch stayed blocked until the next Apply, as they should. A test
  that was then cancelled, or ran out with nobody there, took the block away and they went out past the VPN. They now
  stay blocked, and the Dashboard says so.
- **"All with backup" stood in green beside a dead backup.** A connection that does not answer or is switched off no
  longer counts as the backup of an exit group on the Dashboard.
- **Diagnostics warned about DNS that was already taken care of.** On OpenWrt in fast mode WayHop itself sends the DNS of
  every device at home to the router, and Diagnostics still said that the router does not answer it and asked for a switch
  to be turned on.
- **"Secure defaults" for DNS did nothing on a router without sing-box.** The servers were saved and nobody asked them.
  They now answer the devices at home there, and the review warns when the chosen DNS servers would serve nobody.
- **WayHop's own resolver skipped "direct" in an exit group**, so its names stopped with the group's last tunnel.
- **A server with a full disk could lose the connections set up on it earlier** when another one was added: the service file
  was emptied before the new one was written.
- **The panel no longer says that all works while it does not.** After an Apply the green bar stood even when the
  server of a list did not answer (a mistyped key is enough). It now names the list and the connection and opens it.
  An Apply that failed and could not be undone no longer claims that the previous configuration is still active, and
  the steps of a running Apply are said in plain words.
- **A tunnel stopped by a rollback that did not finish runs again.** On a busy OpenWrt router the rollback could stop
  the router's own tunnel and go no further. The next Apply found nothing to change and reported success over a
  stopped tunnel. WayHop now remembers that it owes the tunnel a start.
- **`.example.com` in a list covers example.com itself.** With sing-box it covered the subdomains only, without it the
  site as well, and the hint in the panel promised the second. Now it is the same in every mode.
- **Without sing-box, the button that makes a WireGuard connection work is the main one.** It used to be "Save switched
  off", with "Let the router itself run it" beside it.
- **The fast mode does not warn at every Review.** A note about how the mode tells sites apart, which nobody could act
  on, turned each Review into a warning. It is now said where the mode is chosen.
- **An idle line is not drawn as 43 Mbit/s.** The Dashboard divided the bytes by the time between two paintings of the
  page, not between the router's two answers.
- **An empty router is not called working or broken.** Before anything was set up, Diagnostics said "Everything's working"
  and, further down, that sing-box should be running but is not and that Apply had to be pressed. It says now that nothing
  is configured yet.
- **No false alarm after the first Apply of a large subscription.** While most of its servers had not been asked
  yet, the panel already said that no connection answers and that the group does not work. It says so now only
  when every one of them was asked and stayed silent, and otherwise names the server that does not answer.
- **A large subscription no longer keeps the router busy.** With 75 servers in a "fastest" group about 460 test
  connections a minute went out, roughly 5 GB a day. The server in use is still checked every 10 seconds, those
  in reserve take turns: about 100 MB a day.
- **A "fastest" group leaves a dead server in about 25 seconds, not in more than a minute,** and after an import
  the first server that answers is used at once, however many dead ones stand before it in the list.
- **The form of a list stays short with dozens of connections.** The extra tunnels are folded away.
- **A power cut or a restart while dnsmasq-full is being installed no longer leaves the network without DNS and
  addresses.** The button takes the ordinary dnsmasq away before the new one is there, and nothing put it back when the
  router lost power, or WayHop was stopped, between the two. Now a copy of the former package and of the DNS and DHCP
  settings is kept until the new one works, the next start puts them back without the Internet, and WayHop waits for a
  replacement under way before it stops.
- **"Start the tunnel" had less time than the router's network service may need.** Making a deleted tunnel again could be
  cut off half way, which left the tunnel without its firewall zone.
- **A list with a fastest connection stayed off its tunnels after they recovered.** When every tunnel had died and the
  addresses the list measures answered nobody afterwards, the list kept to its "when everything is down" choice, and a
  pinned connection was ignored too. A tunnel that works again now takes the list back.
- **A replaced panel certificate could come back.** With little free flash the second copy of the certificate and its key
  was left as it was, so the former pair returned to service if the new files were damaged. A copy that cannot be renewed
  is removed.
- **A tunnel WayHop had stopped to restart it stayed down if WayHop itself was restarted at that moment.**
- **Turning on WireGuard support no longer restarts the network in the middle of an Apply.** The DNS provider's token kept
  for names that are still to be removed is now readable by its owner only, like the other secrets.
- **Keenetic: the installer no longer advises against the routing modes that work there.** It said that Fast
  and Hybrid need nftables and named Mixed instead, the mode in which lists of site names reach no device. It
  also says now when dnsmasq, which such lists need, is missing.
- **A tunnel stopped on the router is said to be stopped, and starts from the panel.** When a WireGuard or
  AmneziaWG tunnel that WayHop made was stopped in the router's own settings, or did not come back after a
  restart of the network service, its lists went out through the provider while the panel said that the
  server does not answer and that the traffic stops. The Dashboard, the lists, the exit groups and the
  connection's card now say which of the two it is: the sites do not open until the connection is back, or
  they go through your provider meanwhile. The card of a stopped tunnel has a button that starts it; Apply
  had nothing to apply there, so the way back was a command over SSH. All tunnels stopped at once are no longer
  called a router without internet. A group with the kill switch on still sends nothing past the tunnels.
 **Settings put back by hand stayed readable by every program on the router.** A file copied over scp or unpacked from an
  archive comes out open to all users; WayHop now closes the ones with keys, passwords and tokens when it starts.
- **A panel without a password had no HTTPS settings at all.** Settings › Account now shows them there too, and the search
  in Settings finds what a card shows after it has loaded: "HTTPS", "DuckDNS" and "token" found nothing.
- **The panel's certificate has a second copy.** A certificate or key file lost or damaged on the flash is put
  back at the next start; until now HTTPS was off until the certificate was added again. Settings says in plain
  words why certificate files cannot be used, also when they go bad while WayHop runs.
- **A list on its fastest tunnel always leaves a dead one.** Where none of the list's check addresses answered, it
  stayed on the tunnel that had died beside one that worked, and pinning or excluding a tunnel did nothing. The
  tunnels' own checks decide there now.
- **The Routing page says when a list's connection does not work.** The Dashboard counted such a list and sent the
  reader to a green row. The row now names the reason, opens the connection, and offers the list's other tunnels
  with one press. Both pages judge a list by the tunnel it goes through now, not by the first one it names.
- Routing and Diagnostics follow the connections' health while they are open. They showed what was true when the
  page was opened.
- **When every connection stops at once, the panel says so everywhere.** Only one line of the Dashboard did; its
  verdict, the lists, the groups and Diagnostics stayed green.
- An exit group with no working connection says so, and what happens to its traffic. It named a dead one as "the
  fastest of the working ones".
- Choosing a second tunnel for a list is enough: the switch that makes the router use it is set with it.
- The review before an Apply says "off → on" for a list's fastest tunnel, not a line of default numbers, and the note
  that names stay on the first tunnel no longer appears where they follow the choice.
- **A new connection takes the place of a dead one with one press.** A provider's new file added with "Add
  connection" stood beside the old one, and the lists stayed on the tunnel that no longer worked. The new one now
  offers to be used instead: its lists, groups and DNS move over and the old one is switched off, with Undo. A second
  configuration from the same server also gets a name of its own instead of the same one twice.
- The review before an Apply no longer says that sing-box restarts on a router that runs without it, and the "saved"
  message no longer covers its Apply button.
- **sing-box starts again after a power cut that damaged its cache.** sing-box before 1.14 ended on every start when its
  `cache.db` was damaged, so the VPN stayed down until somebody removed the file by hand. WayHop now removes it and
  starts sing-box again within seconds; downloaded lists are fetched again.
- **The VPN comes back after a power cut that damaged its record.** When the file that says what was applied last, or
  one it names, was emptied, WayHop started with "nothing applied yet": sites of the VPN lists went past the tunnel, or
  with a kill switch did not open, until somebody pressed Review & Apply. A second copy now takes its place. The boot
  copy of the kill switch has one too: with the first one damaged, a few packets could get out before WayHop started.
  With both copies lost, Review & Apply on OpenWrt takes the tunnel back by its key instead of asking for sing-box.
- **A damaged settings file no longer opens the panel or keeps WayHop down.** After a power cut that emptied config.json the
  panel had no password, and whoever in the network opened it first within half an hour could set one. A file with a typing
  mistake, a mistyped panel address or lost blocks kept WayHop from starting at all. WayHop now keeps a copy of the
  last good settings beside them, starts with it, sets the damaged file aside and says so on the Dashboard, with the
  line of the mistake. Lost connections and lists come back from the last Apply. The installers look at the copy
  before they write default settings.
- **OpenWrt 25.12: a package added from a downloaded file is updated too.** apk keeps such a package at that very file and
  skips it without a word, so "Update now" for WayHop ended with a command to type over SSH, an update of sing-box was
  called done and changed nothing, and `wayhop.sh update` said the newest version was already there. The same happened to
  a sing-box put back to an older version from the panel. All of them now update it. A WayHop version somebody fixed by
  hand stays, and the script says so.
- **A failed daily update check is repeated within the hour.** It waited a day, so a router whose line was down at that
  minute heard of a new version a day late. Each further failure doubles the wait, up to a day.
- **Updates of packages are noticed.** OpenWrt keeps its package lists in RAM, so after a restart of the router there are
  none, and WayHop never fetched them: an outdated WayHop or sing-box installed as a package was called up to date, and
  the daily check never told of a new version. The daily check and "Check updates" now fetch the lists first, once a week
  where they lie on flash (Entware). When they cannot be fetched, the page says so and claims nothing. "Update now" for a
  WayHop installed as a package no longer needs GitHub to answer.
- **A new router gets to a working VPN by itself.** On a freshly started OpenWrt the Components page had no button to
  install sing-box, because no package was known yet. The button is there now, and its press fetches the lists too. Two
  questions to opkg at once no longer make one of them fail.
- **Review says when devices would go past the VPN.** Until a routing mode was chosen, WayHop only offered a proxy, and
  Review still said "ready" over lists that no phone or TV would follow. It now says so, with a button that switches the
  lists on for all devices. The Routing page and the Dashboard have the same button.
- **Connections added before sing-box go on by themselves.** A connection saved on a router that could not run it yet
  stayed switched off for good: after installing sing-box each one had to be switched on by hand, and the group asked for
  with an import was never made. Both now follow the install, or the switch that lets the router itself run WireGuard.
  Nothing is routed until Review & Apply, and what you switched off yourself stays off. The Dashboard of a router that
  was never set up no longer says for its first seconds that the program carrying your connections has stopped.
- **Pages stand still while they load.** On a slow connection to the router the grey placeholder pushed what a page
  had already drawn down and let it jump up at the end; on Settings it stood above the finished page. It is now below.
- **Plain words.** The question before a WayHop update no longer speaks of a running binary, and the Russian, Ukrainian
  and Belarusian panels say "program" and "WayHop" where they said "binary" and "daemon".
- **OpenWrt: dnsmasq-full in one press.** Lists of sites in fast mode need this package in the place of the router's
  dnsmasq. The panel advised two commands, remove and install; a router whose only DNS was dnsmasq could not download
  the second one after the first and was left without DNS. Review and the list's row now have a button: WayHop
  downloads first, swaps, keeps the DNS and DHCP settings, checks that the new one answers, and puts the old one back
  if it does not.
- **OpenWrt: after a firmware update the panel says what is missing.** The update keeps WayHop and its settings and
  removes installed packages. A WireGuard or AmneziaWG connection the router ran itself then read as "timeout or
  blocking", and lists of sites without dnsmasq-full went past the VPN while the panel called everything verified.
  Both are now named, with what to install. A button brings WireGuard back; once dnsmasq-full is there, the lists
  work again within seconds, with no Apply.
- **The Dashboard's exits keep up on a page left open.** A connection that stopped stayed "working" on its tile, and
  one that recovered stayed "not working", until the page was opened again.
- **OpenWrt: WireGuard on a router as it comes, in one press.** OpenWrt ships without the WireGuard packages, so
  "Let the router itself run it" was not offered there. Now it is: WayHop installs them, restarts the network
  service after asking, and gives the tunnel to the router. And where they were installed by hand, an Apply no
  longer says it succeeded while the tunnel never comes up: the panel offers the restart that was missing.
- **"Handshake not received" is said only when it is so.** The panel wrote it under every connection that did
  not work, even while the VPN server answered, and advised hiding the traffic better. WayHop now asks the
  tunnel itself. When the server answers but nothing opens through it, the card says that, and what to check:
  the server's Internet access, IP forwarding and masquerading, and the address of the connection.
- **OpenWrt: a WireGuard connection works without sing-box, with no file to edit.** The router can hold the
  tunnel itself, which takes less memory, but WayHop did that only after a firewall zone was written into
  config.json by hand; otherwise the connection could not be switched on without sing-box. The connection form,
  the switch and the import now offer "Let the router itself run it", and Settings has the choice: "Who runs
  WireGuard and AmneziaWG". Only a firewall zone that is closed from outside is offered. The review says when the
  chosen zone is gone from the router, or lets the VPN side in.
- **A tunnel the router runs itself is no longer reported as "install sing-box".** Without sing-box a WireGuard
  connection waiting for its first Apply was shown as down for that reason, and so was a running one after
  "Test".
- **OpenWrt: a tunnel whose interface something else on the router switched off or deleted is started
  again.** The router's network service went on calling such a tunnel up, and an Apply had nothing to
  change, so it stayed dead until someone ran `ifup`. WayHop now notices within a minute. A tunnel you
  stopped yourself stays stopped.
- **A list goes on sooner when its tunnel's interface goes down or is restarted.** WayHop looked at that every
  20 seconds, and until then the list had no way out, or went past the VPN when its group has no kill
  switch. Now the kernel says so: a tunnel that comes back is used again within about a second, and
  another tunnel of the group takes over about three seconds after one goes down. Such a move is now also
  told in the group's history and in Telegram.
- **OpenWrt: after a restart of the router's network service the lists went past the VPN for up to half a
  minute.** The service takes every routing rule off the router, and WayHop looked for that only every
  30 seconds. It now hears of it from the kernel and puts the rules back within a second or two (in the TUN
  mode after a restart of sing-box).
- **OpenWrt: removing WayHop left the tunnels it had made in the router's configuration.** They stayed up, with their
  keys in `/etc/config/network`, also when the settings were deleted, and a WayHop installed again could not use
  them. They now go with it, and so does their firewall zone entry; tunnels of your own are not touched.
- WayHop installed again over kept settings starts routing by itself. After a removal it stayed switched off until
  someone switched it on in the panel. Routing you had switched off yourself stays off.
- OpenWrt: a tunnel deleted by hand on the router comes back with the next start instead of keeping all of WayHop's
  routing from starting.
- **OpenWrt: the capture interface could take an address the router already uses.** Its own lies in the range Docker
  gives its networks: with such a network on the router, or a provider that uses that range, devices could lose the
  internet after an Apply in the TUN or hybrid mode. WayHop now takes a free address by itself and shows the change
  in the review.
- OpenWrt: an Apply made while the router was still starting could be undone because reloading the network took
  longer than 15 seconds. It has 45 now, and the message says when that was the reason.
- **OpenWrt: a tunnel the router runs itself could not be removed.** Deleting or switching off such a connection
  failed at Apply, and the tunnel went on running. An AmneziaWG connection WayHop's engine runs could not be put
  into its firewall zone for the same reason.
- **OpenWrt, hybrid mode: a list sent to a WireGuard connection the router runs itself went past the tunnel,** out
  by the provider. In the fast mode the same list asked for sing-box, which it does not need.
- A first Apply on OpenWrt that failed half way takes its tunnels away again, as it said it had. They stayed, with
  their keys, and every Apply after it failed too.
- On an OpenWrt router without sing-box a WireGuard connection only sing-box could run is no longer saved as
  switched on, and the review names what to install; Apply failed with «sing-box rejected the generated config».
- Removing the last connection on such a router no longer asks for sing-box in the fast mode.
- Resetting the settings on OpenWrt, or losing `config.json` to a power cut, gave the router KeeneticOS's paths
  (`/opt/…`), and no Apply went through after it. A reset also keeps the firewall zone of the router's own tunnels.
- An OpenVPN file with the login inside it (`<auth-user-pass>`), or with its servers listed as `<connection>` blocks, is imported. It was refused as a whole; the login comes in with it now.
- An OpenVPN file that signs in with a user name and password but does not hold them asks for them when it is added, and several such files ask once for all of them. They were added without a login, never connected, and nothing said why.
- On OpenWrt a WireGuard or AmneziaWG tunnel's private and preshared keys are written to the network settings without passing through a command line, where any program on the router could read them for a moment.
- On a panel without a password, another website opened in the house could make the router ping, trace or look up a host of that website's choosing, and so learn the provider's address even when the browser goes through a VPN. Only the panel's own page starts such a check now.
- A connection that is off reads «Switched off», not «Switched off by you»: WayHop itself saves one switched off when the router cannot run it.
- A backup made while a group's member or a list's exit was switched off is restored on any router. A router whose own settings were in order refused the whole file with an error 500.
- A save that nothing can complete later is refused at once and says why: a list under the id of a connection, a port of 70000, a connection without a protocol. The panel never sends one, but a script with an API token could: it was stored, every Apply then failed, and the backup of such settings could not be restored.
- Adding servers on a router without sing-box said «sing-box refused the configuration». The panel now says that they were saved switched off because sing-box is not installed, and offers to install it.
- A Clash or mihomo list of servers is read however it was written. A list whose entries stand flush left under `proxies:` (PyYAML and go-yaml v2 write it so) was refused as empty, entries in compact JSON as malformed, a name or password broken over two lines was cut short, a password of digits kept subconverter's `!<str>` in front of it, and flags written as escapes stayed escapes. A value that only points to another place of the file (a YAML alias) is now refused by name instead of being taken for text.
- A Hysteria2 server that names only a range of ports is imported from sing-box and Clash configs.
- The exported file of an AmneziaWG connection to an IPv6 address can be imported again: the address stands in brackets. A VMess connection with Reality is no longer given out as a link that could not connect.
- Restoring a settings file that was saved with its secrets offers the subscription links it holds. They used to be dropped without a word, so a router set up again kept its connections and never refreshed them.
- A backup brings back the daily choice of the fastest DNS server and the switch of the "does not open directly" hints. Neither file restored them.
- After a settings file is restored, the list of what was left as it was names every setting in the panel's words.
- Disabling the password sign-in on a server now works for a user whose sudo asks for a password, and so does everything done with a key after that: the sign-in form has a field for that password.
- Setting up a server no longer depends on its window: it can be closed, a notice says how the work ended, and a second set-up is not started beside the first. A few seconds without an answer from the router used to be reported as a failure.
- Set up Server waits when a new server is still installing its own updates, instead of failing at once. It also has 15 minutes instead of 4, which small servers need to build AmneziaWG.
- Closing the window of a finished set-up no longer warns that changes will be lost. Closing the window with a new SSH key that was not downloaded does warn.
- Set up Server now works for a user who has sudo instead of root, as many hosting providers set it up. It used to end at the first step with an unclear error, and so did disabling the password sign-in and the updates on a server.
- A new SSH key for a server could end up useless when the last line of the server's authorized_keys had no line end: it was joined to the key before it. The file was also sorted and written anew each time; the key is only added to it now.
- Setting up a protocol on a server where another program already used its port (a web server on 443, for example) stopped every connection WayHop had set up there, and the panel still said it was done. The port is checked first now. A protocol that does not start is taken back, the others keep working, and the panel gives the reason.
- Set up Server wrote over a sing-box, or a WireGuard or AmneziaWG tunnel named wg0 or awg0, that the server already had of its own. Such a tunnel is left alone and WayHop's gets another name. Next to someone else's sing-box the set-up stops and says what to do.
- The ports of the servers set up from the panel were closed again by a restart of the server when its firewall was on (Hysteria2, TUIC, MTProto) or never opened (the rest). The services open them themselves now. For a server you already have, press Set up once more: its keys stay.
- An update of sing-box on a server could be called done while sing-box kept dying at the start. The earlier version is put back in that case.
- A server set up from the Set up Server page let everyone who holds its link reach the server itself: programs that listen on 127.0.0.1 only, and the address a cloud gives a machine's keys out at (169.254.169.254). Both are refused now. For a server you already have, press Set up once more: its keys stay, and the connections keep working.
- A WireGuard or AmneziaWG server set up from the Set up Server page had no internet behind it after the server was restarted, and none at all next to Docker or ufw. The firewall rules now come up together with the tunnel. For a server you already have, press Set up once more.
- With FakeIP switched on for the DNS (routing through the core's TUN), a device in the home network could reach services the router keeps for itself: it was enough to open a name that points at 127.0.0.1. On KeeneticOS that can include the router's own control interface, which asks no password there. Such connections are refused now, on the direct way out, through tunnels of the kernel, through ByeDPI and through groups of these. A group that also holds other kinds of connections is not covered yet. Press Apply after the update.
- After a power cut in the seconds after a write, the known keys of your servers, or on a disk without hard
  links the copy an update goes back to, could be left empty. Both are flushed to the disk first.
- "Suggest the fastest resolver once a day" stopped for good if it had once done so while the router's clock
  was ahead.
- A browser remembered while the router's clock was behind (after a power cut, until the internet is back)
  was asked for the password as soon as the clock was set.
- A router whose clock is wrong after a power cut got its panel certificate up to an hour late: the first
  try failed by the old date and the next one waited, though the clock was right a minute later. WayHop now
  looks again as soon as the clock is set. A certificate refused for its dates by such a clock says so.
- Switching HTTPS off, or giving the panel another name, while the internet was down could leave the router's
  address in public DNS for good: WayHop tried again every hour, but a restart forgot it. It is now
  remembered, for the owner only, until the record is cleared or a month has passed.
- A password or an access token that could not be stored said "check that its storage is not full" even when
  the router's storage had become read-only. The panel now says which of the two it is.
- Components told in English, whatever the panel's language, why the look for a new WayHop had failed
  ("UPDATE CHECK FAILED: NAME NOT RESOLVED"), and so did the Telegram bot. It is now one plain sentence in your
  language with what to check, and a connection that is switched off is no longer named as the reason.
- Signing in from a phone: "Admin" for "admin", or a space the keyboard added after the name or the
  password, was "Wrong username or password", and five such tries locked sign-in for five minutes. Letter
  case in the name and outer spaces no longer matter. The form can show the password, says when Caps Lock
  is on, and names what is wrong with a new password before sending it.
- While WayHop was getting the panel's certificate, "Save" pressed again (or the LAN address box ticked)
  stopped the order, showed "context canceled" and put the next try an hour off; "Renew now" ordered a
  second certificate the moment the first one came, out of the five a week Let's Encrypt gives. The order
  under way now goes on, and there is one. Each "Renew now" during an outage also doubled the pause before
  WayHop's own next try, up to a day; it no longer does.
- After every restart or update of WayHop each connection read "up 1 min", as if the tunnel had just dropped. While a
  tunnel has been up since before that, the panel and the Telegram bot now say when WayHop started.
- When the router's storage had become read-only, a remembered browser you had forgotten was let in again without the
  password after a restart, and nothing said so. The list of remembered browsers now warns about it and tries again.
- Apply on a read-only storage said that sing-box had rejected the configuration. Now the panel names the storage as the
  cause, there and wherever a change cannot be saved.
- A double click on a button that opens a dialog or a menu closed it again at once, so it looked as if the button did
  nothing. Selecting text in a field and letting go of the mouse outside the dialog closed it too.
- Closing the question "what to do with what uses this connection" with × or Escape left the connection's switch dead
  until the page was opened again.
- When a change was saved and the panel then could not read the page again, it showed only an error, as if the change had
  been refused, and "Undo" was never offered. Now it says what was done, and the page says what it could not read.
- Opening another page right after "Save" in Settings asked about unsaved changes, and the question stayed after "Saved".
- "Refresh sources" said that no list has a source when the lists had only domain feeds, and it passed over the
  ready-made rule-sets that WayHop downloads itself (OpenWrt, "fast" mode). Settings counted only lists with a feed.
  It now also names the list that failed and says why, on the list's row too, and shows that it is running.
- In "fast" mode a ready-made list whose source does not open directly is asked for once more through the list's own
  connection, as lists with a feed are, unless you chose how to download it.
- A ready-made list whose source is gone was asked for every minute, with a line in the log each time.
- A ready-made list saved while the router's clock stood years ahead was not downloaded again until that date.
- Diagnostics called a list broken while it kept working with the copy it had downloaded before its source failed.
- An exit group no list uses showed its working connection in the colour of a warning.
- A certificate of your own that was refused because the router's storage was full could leave its private key on
  the router, with nothing in Settings to remove it.
- On the Dashboard the links of the status line, and "Install" beside a connection that is down, were replaced every
  5 seconds: the keyboard focus fell off them, and a click that fell on that moment did nothing.
- With the router's storage full, a browser forgotten in Settings (a lost phone, say) was let in without the password
  again after a restart: the list could not be written, and the panel said it was forgotten. It stays forgotten now.
- Opened while WayHop was restarting, the panel stayed an empty page until it was loaded again by hand. It now waits
  for WayHop and opens by itself; a refusal is shown, with "Retry".
- "Check again" on a connection whose tunnel is missing said "is running again" when the router had not answered.
- A button whose request failed no longer ends in silence.
- The descriptions at the top of Routing and Server setup are in the panel's language again: since 0.6.7 they were
  in English in every one of the ten.
- In Persian the "More" menus on Routing and Server setup opened half outside the screen, and on a phone a
  switch that is on stopped short of its edge. A menu near the edge of a phone's screen stays inside it now.
- Settings no longer offers the "only a proxy on the router (mixed)" routing mode on an OpenWrt router without
  sing-box: that proxy is sing-box, so the change was refused only at Apply. The modes that lack nothing but
  sing-box now say so, instead of "unavailable on this router".
- The first-setup card on the Dashboard no longer offers "Switch on" for the lists before sing-box is installed where
  that mode needs it: the click was answered with a refusal.
- Four pieces of advice in Review and Diagnostics led nowhere. On KeeneticOS the way to a working kill switch named the
  routing mode by words Settings does not show there. On OpenWrt a router without nftables was sent to the mixed mode, where
  no list works for the devices at home; it is told to install nftables. In that mode Diagnostics now says why the lists
  do nothing, and an Apply that cannot build its rules no longer suggests it.
- The DNS page said "the provider can read your lookups" when the router's dnsmasq was pointed at WayHop's own resolver, as Review advises. It now follows the lookup through that resolver, and a forward to another program on the router is called that.
- On a router that works without sing-box the DNS page no longer says that the resolvers belong to sing-box: it names WayHop's own resolver and says whether dnsmasq asks it. Diagnostics says how many protocols need sing-box instead of "via sing-box", and the log no longer reports sing-box's traffic stream as unavailable there.
- On the DNS page the buttons of a DNS rule no longer stand over the text of the "Leaves through" column.
- After an update that was undone, Components says which version runs. It compared the package, which still names
  the version that did not stay, and said "up to date".
- **A list set to download through a proxy really does.** With a VLESS, Hysteria2 or other proxy connection in
  "Download the list via", the download went over the provider. It now goes through the connection, and waits
  while that is down, as it does with a tunnel. A group whose tunnels are all down downloads through its proxies.
  Without sing-box it goes over the provider as before, and the Routing page says so.
- **A list downloaded through a group of groups keeps to its tunnels.** With "Download the list via" set to a group
  that holds other groups, the download went over the provider with every tunnel up, and so did WayHop's own
  updates and the Telegram bot's messages. A list never downloads over the provider now when a kill switch covers
  its group, even with "direct" among its members or without sing-box for its proxies: it keeps what it has and waits.
  On KeeneticOS a DNS server can be asked through such a group too.
- **OpenWrt: lists update by themselves again after a connection was added or changed.** WayHop took the tunnel
  it had just written for a change still to be applied: the automatic list updates waited, and each update of
  WayHop asked for an Apply that changed nothing.
- **An update of WayHop from its archive no longer holds Apply while it downloads.** On a slow link, saving a change
  or switching to a backup connection waited for up to three minutes. Only the swap of the program does now.
- **A list whose source did not answer is asked again within the hour.** It waited a whole interval, up to a
  week. The tries go further apart while the source stays down.
- **Without sing-box, Routing and Diagnostics no longer read the settings of an old one.** Every list showed
  "nothing yet" under Matched on such a router. It now says that the router itself carries the list.
- Routing no longer asks to turn on the router's own tunnels when lists are already set up.
- **Exit groups say what really happens when every connection is down.** Without the kill switch the page
  promised that the traffic goes through the provider. It stops: the sites do not open until a connection is
  back, and only a tunnel the router itself removed lets the traffic out through the provider. A group no list
  uses says so instead of warning about a missing backup.
- **The Dashboard no longer counts the router's own traffic as a device's.** The packets of the VPN tunnels
  headed "Top talkers" and made up most of "direct". They have a line of their own now, and what a device sends
  to a network behind a tunnel is counted for that tunnel. A server on the internet is no longer listed among
  the devices either.
- Components: no "installed by itself" about an older version, no red line about sing-box where nothing needs
  it, and no advice to attach a USB disk to a router without USB.

## [0.6.7] — 2026-12-25

**Upgrading: press Review & Apply once after the update.** Until then the router keeps the routing and
DNS rules the previous version made, and most of the kill switch and DNS fixes below wait. The panel
offers it about a minute after the update.

### Added
- **The Telegram bot tells the owners when a chat gets access.** A chat paired with a code, let in from
  the panel, or given a role that can do more is named to every other owner, at any hour and whatever
  alerts are switched off.
- `wayhop reset-password`, run on the router over SSH, gives the panel a new random password when the
  old one is forgotten: settings, connections and API tokens stay, every browser signs in again. The
  sign-in page names it under "Forgot the password?".
- KeeneticOS: the simple guide says how to set up dnsmasq for lists of sites, and Review links to it
  when such a list needs it.
- **KeeneticOS: lists can use proxy connections.** A routing list or an address rule sent to VLESS,
  Hysteria2, Shadowsocks or another proxy connection, or to a group of them, now takes the devices at
  home there: each such exit gets a tunnel interface of its own from the proxy core, up to 8 at once.
  Before, only WireGuard and AmneziaWG connections worked for the devices, and a list sent to a proxy
  went to the provider without a word. Lists of site names need dnsmasq from Entware, as before. Tested
  on a stand with KeeneticOS's firewall rules, not yet on a router. Review says what KeeneticOS cannot
  carry this way: rules by name, country set or port, downloaded rule-set lists, everything no list
  names.
- **KeeneticOS: Review says when the lists do not reach your devices.** In the default routing mode
  KeeneticOS carries only lists of addresses, for all devices, into its own tunnels. With a list of site
  names, chosen devices or a proxy connection the panel said the settings work while the devices went
  past every list. Review, the Dashboard and Settings now say so and name the mode that carries them,
  and the modes are named by what they do.
- Review says when a device you send past the VPN also asks for addresses of a list under a kill switch:
  the kill switch decides there.
- **The panel stops settings that would cut you off.** A panel port that another program holds, or an
  address only the router can open, is refused when it is saved. KeenDNS access cannot be switched on
  while the panel has no password; a router that already has both is warned in Settings and in the full
  check. A list for all devices no longer takes an entry that covers almost the whole internet (a list
  for chosen devices still does), and a DNS rule that would block every site is refused.
- **A site can be sent through the VPN from Diagnostics.** When a site opens only through a connection,
  one button adds it to a list.
- **Each step says what comes next.** After a connection is added, after sing-box is installed, on the
  empty Routing page and after the first Apply the panel names the next step and has the button for it.
  The first review lists what goes to the router, and "Test safely" says that it undoes itself.
- **The Dashboard walks a new user through the setup.** Until the first kept Apply a card lists what is
  left, in order: add a connection, install sing-box if the connection needs it, choose sites, switch
  the lists on for all devices (one button, when the routing mode serves none), Review & Apply. A step
  that is not possible yet says why.
- **A way back after "Apply & Save".** For a day the Dashboard offers to put back the settings from
  before the last Apply. They return as pending changes, so the review shows what goes back before the
  router is touched. Downloaded list contents stay current.
- **A DNS server is asked one name before it is saved.** If it does not answer the router, the form says
  so and saves only on "Save anyway". A change to the default resolver or the address family now makes
  the review lead with "Test safely".
- **The Dashboard shows which lists go through each connection.** Every exit tile names its routing
  lists (also the ones that reach it through a group, and "everything else" when it is the default
  route), and a live connection names the list that sent it, the site when the proxy core knows it, and
  the device. Lists, connections and groups there are links to their details; so are the lines of
  "Depended on by" on a connection.
- **A list can look up its names through its own exit.** With the new tick in the list's settings its
  sites answer with addresses near that exit. The question goes to your default DNS resolver through the
  list's tunnel; behind a kill switch it never goes to the provider. Needs WayHop's DNS answering the
  home and a list for all devices; where it cannot work the tick says why. The same on sing-box 1.12,
  1.13 and 1.14.
- **A new file from the provider goes into the connection you already have.** Connections, the
  connection, More, "Update from a file or link" takes the new server, keys and protocol settings;
  groups, lists, rules and DNS stay, and so does a name you gave it. What changes is shown before
  anything is saved and can be undone.
- **Several connection files at once,** up to 50, chosen together or dropped on the dialog, and put into
  a new exit group in the same step if you like.
- **`masque://` links are recognised** and the import says what they need instead of calling the format
  unknown: no released sing-box can carry them yet.
- **One line installs, updates and removes WayHop** on OpenWrt, Keenetic and other Entware routers:
  `wget -qO- https://awadak3davra.github.io/wayhop-feed/wayhop.sh | sh`. It names what is wrong with a
  router before it changes anything, in English or Russian, and deletes settings only after a yes. It
  does not need github.com, which the `wget` of OpenWrt before 25.12.7 cannot read. Step-by-step guides
  for people who never opened a terminal: `docs/INSTALL_SIMPLE.md`, `docs/INSTALL_SIMPLE.ru.md`.
- **The panel over HTTPS, on the panel's own port.** `panel_tls` in `config.json` names a certificate
  you keep current (for example a free Let's Encrypt certificate issued by acme.sh through a DNS
  record, so the panel stays inside your network), and the panel's port then answers HTTPS beside
  plain HTTP: no other port, no firewall rule. A browser that opens the panel over plain HTTP moves to
  the HTTPS address by itself, but only after checking that the name leads to this router and that it
  accepts the certificate; a device that cannot use it stays on plain HTTP, and no redirect is cached.
  A renewed certificate is picked up without a restart, and the names it carries are allowed as panel
  addresses over HTTPS (not over plain HTTP, where a DNS rebind would need no certificate). Over HTTPS the sign-in cookie is `__Host-` prefixed, and a change must come from a page of
  the connection's own scheme. See `docs/PANEL_HTTPS.md`.
- **WayHop gets the panel certificate itself.** Settings › Account › Panel HTTPS takes a free DuckDNS
  name and its token; WayHop then obtains a Let's Encrypt certificate through a DNS record (no port
  open to the internet), renews it when a third of its lifetime is left (earlier when Let's Encrypt's renewal information asks for it), and answers the name and
  `wayhop.lan` from the router's own DNS at its LAN address (OpenWrt: in RAM; KeeneticOS: `ip host`
  records, saved only when they change, and removed with WayHop, plus Entware's dnsmasq when that is
  what the network asks). A failed renewal is retried with growing pauses and never takes the
  certificate in service away; Settings follows each attempt and says why one failed (a token DuckDNS
  refused, a record Let's Encrypt has not seen yet, a router clock that runs ahead). A corrected token
  is tried at once. The token is never shown again and never put in a backup.
- **A panel name without any account (name service).** A build that knows WayHop's name service
  (`nameservice/`, a Cloudflare Worker; none is running yet) offers "Get a name automatically" in
  Settings: the router registers its own key once, each LAN address gets a public name pointing at
  that private address, and the certificate is a wildcard under the router's label. The service sees
  the private addresses and the challenge value, never the certificate or its key. Once a week WayHop
  reads the Certificate Transparency logs and Settings warns about a certificate for the panel's name
  that WayHop did not obtain.
- **Your own certificate for the panel, added in Settings.** No domain needed: paste a certificate
  from your own CA (for `wayhop.lan` and the router's LAN addresses) and its key, or pick the files.
  WayHop checks that the key matches, that the certificate is valid and names an address, says any
  refusal at its field, and shows which of the panel's addresses it covers and until when. It is in
  service at once; devices that trust your CA move to HTTPS by themselves, the rest stay on plain
  HTTP without warnings. Removing it returns the panel to plain HTTP.
- **Remember this browser.** The sign-in form has "Remember this browser for 30 days" (ticked):
  the browser then opens the panel without the password, after a restart or an update too, for 30
  days from its last visit. The router keeps only a hash of the browser's token; the token changes
  at every use, and a copied one that is used after the owner moved on forgets the browser for both.
  Changing the password forgets every browser, however it is changed. Settings › Account lists the
  remembered browsers, forgets one, or signs out everywhere else; Sign out forgets the browser it is
  pressed in. Over plain HTTP the token can be read on the way, like the password, so there its
  cookie goes to one address only, and the list marks such browsers.
- **The panel's certificate in the full backup.** The certificate and its key travel in the full
  backup (the DNS provider token and the ACME account key do not). After a restore the panel says
  which names the certificate is for and puts it back only if you say so: a backup from someone
  else must not make the panel answer to their name. A certificate WayHop obtains then serves until
  it is due, and Settings asks for the token.
- **A tunnel is judged by more than one address.** An exit group's check can have up to three backup
  addresses: a tunnel counts as down only when none of them answers through it, so one blocked or
  broken site no longer takes a working tunnel out. A group left at the default address has two built
  in. WireGuard and AmneziaWG links only; exits inside sing-box are still measured by the first address.
- **"Also check that data gets through",** a setting of an exit group, off by default. Some networks let
  a small check pass and hold everything larger. WayHop then downloads 64 KB through the tunnel in use,
  and only when the tunnel's own traffic has not proved it lately: at most once an hour while all is
  well, and once in three hours when the tunnel is busy. Two failures in a row, while another tunnel of the group passes, move the group off it, and its
  row says "no data". The traffic counts towards the monthly limit of the speed tests. WireGuard and
  AmneziaWG links only.
- **WayHop finds its own servers when the router's DNS is silent.** Some providers drop plain DNS to
  anyone but themselves; list downloads, updates, DuckDNS and the Telegram bot then stopped although
  the connection worked. A lookup of WayHop's own that the router leaves unanswered for 2 seconds is
  now asked over HTTPS at 1.1.1.1, 8.8.8.8 or 9.9.9.9. What the router does answer stands, home names
  are never sent out (the router's own zones included), nothing is asked while any kill switch is set,
  and devices on the network are not affected: they, and `opkg`, still need a working DNS on the router.
- The README lists the firmware WayHop has really been tested on, and what was tested there.
- **Set up Server shows the server's key before your password goes there.** The first sign-in to a
  server shows its SSH host key and how to compare it in the server's console; a key that has changed
  since the last sign-in is shown beside the old one. The password or private key is sent only after
  you confirm. Before, a new key was accepted without a word and shown when the password had already
  been sent.
- **Set up Server signs in by itself.** The router no longer needs the `ssh` client or `sshpass`, which
  OpenWrt does not ship: signing in with a password works on a stock router. A failed sign-in says
  which it was: no answer, a refused user or password, a private key with a passphrase, or text that is
  not a key.

### Security
- **The check for foreign certificates says when it has not worked.** Settings shows when the public
  certificate logs were last read for the panel's name; a search that fails, or answers without the
  router's own certificate, no longer counts as a clean one. For a name of the name service every
  certificate counts, also one from before the router got the name, and the search follows no redirect.
- **The name service (`nameservice/`, not running yet) withstands a hostile client.** Requests at once
  cannot get past the four addresses of a label or leave records behind; new labels cannot use up the
  certificates other routers need for renewal; a full zone keeps room for challenges; every client
  address and label has a limit; a web page cannot register names through its visitors; a cleanup that
  fails for one label goes on with the rest. Its README lists what the operator must do before it goes
  live.
- **A subscription, list or rule set from a broken or hostile server can no longer use up the router's
  memory.** A small file could unpack into more than a gigabyte and take WayHop down on every refresh.
  Each is now read within fixed bounds and refused whole past them (10,000 entries, 250,000 addresses,
  65,536 rules).
- **The address in a WireGuard or AmneziaWG config no longer routes other networks into the tunnel.** An
  address such as `1.1.1.1/1` took all traffic that no list names. Only a private network keeps its
  prefix now, and in tunnels WayHop runs itself only one that does not overlap the router's own.
- **A flood of wrong passwords no longer keeps the owner out.** A device on the network that kept
  guessing could hold every other sign-in back for as long as it went on. A browser you have signed in
  from before now goes straight through, the form says how long a lockout lasts, and the API answers
  with `Retry-After`. IPv6 link-local addresses count together.
- **An API token with write access can no longer change who may reach the panel** (the listen address,
  new allowed hosts, access from any host, trust in a proxy's headers): such a change needs the panel's
  sign-in. The settings export with secrets no longer holds the panel password's hash.
- **An older WayHop release published again under a newer version's number is refused.** An update from
  the panel could go back to a version with known holes that way.
- One device on the network can no longer keep everyone else out of the panel by holding its connections
  open.
- Imported connection and subscription names can no longer carry marks that reverse the text after them,
  so a hostile subscription cannot rearrange the panel's questions. Names are cut to 200 characters.
- A new panel password needs 12 characters, not 12 bytes: six Cyrillic letters used to pass.
- Addresses with a key in them (lists, the update mirror, the Telegram relay) no longer show whole in
  the log, in alerts or to a read-only API token when something fails, and the core's lines in the
  router's system log have their links cut to the host. The reason for a skipped subscription entry no
  longer quotes the entry.
- **An imported settings file no longer chooses whose updates this router installs.** The repository
  WayHop updates itself from stays the router's own, and a core override that makes the core write
  files is left out of an import; the answer names both. Before, a file from someone else with
  automatic updates on could replace WayHop with their program.
- **KeeneticOS: a list's fetched contents in a restored backup cannot add lines to dnsmasq's
  configuration.** An entry with a line break in it could name a DNS server for the whole network.
- A subscription may list at most 2000 servers; a larger answer is refused whole.
- A remote list's address no longer reaches the log with its token, a read-only API token sees only
  the host of the speed test's own files (in the results and their errors too), and the shared settings
  export masks signed links. The error of a failed subscription import no longer repeats the link, and
  the core's log and the DNS page's counters name a list or a resolver by its host.
- The rollback of a failed update unpacks the previous version in a directory only root can enter.
- **An update from the panel is installed only with the maintainer's signature.** Until now the panel
  relied on the checksum GitHub reports; if someone else got hold of the release page, that would have
  been theirs too. The same goes for the AmneziaWG program taken from WayHop's releases. A repository
  of your own set in the settings is not affected.
- **Set up Server: the checksum of sing-box comes from GitHub directly, never from a mirror.** A mirror
  that answered both questions could have installed its own program on the server as root.
- **A server being set up cannot touch other connections.** From its answer WayHop takes one connection
  per protocol you asked for, to that server only, and never over a connection that is already there.
- "Disable password login" also switches off the keyboard-interactive way to type the same password,
  puts the SSH settings back if the server refuses them, and reports success only once the server
  itself no longer offers a password. The generated key leaves the panel's memory after 15 minutes.
- **OpenWrt: what the router's firewall blocks stays blocked while the proxy core runs.** The core takes
  the devices' traffic before the firewall sees it, so a rule that keeps a device off the internet,
  hours included, and a network with no way out had no effect in hybrid and tun modes. WayHop now leaves
  such connections to the firewall and follows its changes within seconds. A rule with an IP set or a
  rate limit cannot be followed; Review names it.
- **Logs: text from outside cannot pass for a log line or fill the log.** An HTTP method of any length
  went into the router's log before sign-in; it is cut now, as the path is. A line break or a terminal
  code inside a message no longer starts a new line, and what WayHop keeps of the proxy core's output is
  bounded (16 KB per line, 1 MB in all): a long name sent through the core's own proxy port could make a
  line of megabytes.
- **A subscription cannot add lines to a file you export.** A key or address with a line break in it
  went into the WireGuard and OpenVPN files as it was, so a hostile server list could add a `PostUp`
  command that runs as root on the computer the file is used on. A value now ends at the line break, as
  it already did in AmneziaWG files.
- **Diagnostics names a router firmware with known holes (OpenWrt).** Before OpenWrt 25.12.7 any device
  in the home network could run commands on the router through its own web server, without a password;
  the row looks at the installed version of that server, so a router with the fixed package is not
  alarmed. Releases older than 25.12 get no fixes at all and are named too.

### Changed
- **Long explanations in the panel are one sentence with an "i".** The rest opens when you point at the
  "i" or press it, on a phone too, and the settings search still finds its words. Warnings stay in full.
  On Components the lines that were repeated for every component are gone.
- **A router that does without sing-box is not told off for it.** No "Proxy core not running" on the
  Dashboard and no red banner on Components when nothing in use needs sing-box, or while routing runs
  without it. One line says which connections are paused, and you can hide it. It stays in sight while a
  list is blocked or goes past the VPN because of that.
- **An API token with write access no longer decides who controls the router or what runs on it.**
  Pairing a Telegram chat, changing a chat's role, another bot or its server, another source for
  WayHop's own updates, another sing-box program, and a core override that writes files or starts a
  program now need a signed-in panel: what a leaked token set there would have stayed after the token
  was deleted. Taking access away, alerts, quiet hours and everything about connections and routing work
  with a token as before.
- **Keenetic: the router's own AmneziaWG first.** Where KeeneticOS cannot run a connection yet, the
  panel now asks for what makes it: the WireGuard component, or the KeeneticOS release that takes its
  settings (4.2, 5.1 or 5.2 for AmneziaWG 1, 2 and 3). `amneziawg-go`, slower and heavier on memory, is
  named only for a router with no such update, and no longer offered as optional. After the update
  WayHop asks for one Apply, which moves the connection to the router's own AmneziaWG.
- **The Telegram bot tells when an update of WayHop was rolled back or failed.** The result is written a
  few seconds after the start, when the bot had already sent its message about the restart, and a
  package update that fails restarts nothing, so the bot had called it installed and said no more. It
  now says so as soon as the result is there, in the language of the chat.
- **Your own HTTPS certificate is easier to add.** Binary files (.cer, .der), files PowerShell saved,
  text copied with an indent or in one line, and a chain in any order are all read, and for a .pfx the
  form gives the command that turns it into a file it can read. Settings says when iPhone, iPad and Mac
  will not accept the certificate (valid for more than 825 days, or not marked for a web server).
- **The full backup comes first in Settings.** The file with this page's settings now says that
  connections, groups and lists are not in it, saved files are named after the router and the day, and
  the question before a restore offers to save the current setup first.
- **The panel's HTTPS name works without typing https://.** A browser opens `myhome.duckdns.org:8088`
  over plain HTTP, and the answer was the two words "host not allowed". It now goes to the HTTPS
  address. By any other name the router does not know, a page in the reader's language gives the address
  to open and the setting where the name can be added; outside the home network, and for scripts, the
  answer stays the same two words.
- **A session that ends while you work costs nothing.** The sign-in form opens over the page; after it
  the button you pressed does its work, with what you had typed still in place. It used to answer
  "authentication is required" in English, and the change was not saved. The form remembers the user
  name, and goes by itself when you signed in in another tab. A change whose sign-in took more than ten
  minutes is not done: the panel says so.
- **Switching the panel's HTTPS off says what goes with it.** The question names the DuckDNS name and
  token, which WayHop forgets, and removing your own certificate says that the certificate and its key
  are deleted from the router.
- **The Telegram bot shows warnings and refusals of the router in the chat's language** (Russian,
  Ukrainian), in the panel's own words. They came in English.
- **Before the first Apply the Telegram bot says "Not set up yet"**, like the panel. It said "All good".
- KeeneticOS: a site that is both in a FakeIP list and in another list asks for a confirmation in
  Review; it refused the Apply.
- **KeeneticOS: a kill switch on what the router cannot tell apart is refused.** A rule by name, country
  set or port, or a downloaded rule-set list, under a kill switch now stops Apply with the reason.
  Before, this traffic could leave by the provider past the kill switch. Put the addresses and names
  into a routing list with its own entries or a text feed, or switch the kill switch off for its group.
- KeeneticOS: a list of site names needs an answer from dnsmasq. Without dnsmasq Apply is refused with
  the lists' names; where dnsmasq does not answer the router's DNS or does not read WayHop's file,
  Review asks for a tick, and refuses for a list under a kill switch.
- **The full backup says what is not in it.** The card was titled "everything", but the panel password,
  the other settings of the page, the Telegram bot and subscription links are not in the file. The card
  and the question before a restore now say so. When the router already serves the certificate from the
  backup, the restore no longer asks about it.
- **The setup steps do the step.** "Add a connection" on the Dashboard opens the dialog right there, and
  a connection that was saved switched off is turned on from its step or from its card. Both used to
  lead to a page with one more button.
- **Fewer notes about things that work.** Review no longer warns that a list through a proxy connection
  "falls back" to sing-box, which is the only thing that can carry it. Before the first Apply the
  Dashboard does not count working connections and lists. A list form with a single tunnel does not ask
  about other tunnels.
- **Installing sing-box is one button and one confirmation.** The second button says "Install sing-box"
  beside the command, and pressing the first one early no longer takes the GitHub release instead of the
  router's package.
- **Ready-made lists say what is in them.** The descriptions no longer talk about proxy cores, the badge
  says sites or addresses, and "needs sing-box" is shown only while sing-box is missing.
- **A link that needs sing-box is saved before sing-box is installed.** It is kept switched off, and the
  panel leads through the install and switching it on. It used to be refused, and the link had to be
  pasted again.
- **A new list says when it would go past the VPN.** With no connection switched on, a list falls to
  "Direct"; the list form and the ready-made lists now say so, and the setup card asks for the
  connection first.
- **"Not set up" instead of "Offline".** Until the first Apply the Dashboard says that the setup is not
  finished and that traffic goes out as usual. After it, "Proxy core not running" says which of three
  causes it is and has the button for it.
- **The Add dialog names its tabs by what you have**: a link or file, a subscription, filling in by
  hand. Add waits for the router's check instead of refusing a good link pasted a second ago. A
  connection that is down offers the update from a new file or link where its cause is shown.
- **The routing modes have plain names**, and a choice that leaves the devices at home without their
  lists says so in Settings and in the review. "Reset to defaults" keeps the routing mode and offers a
  copy of the settings first.
- **Fewer questions and more checks.** Signing out, the first install, deleting DNS rules and choosing a
  path no longer ask. The connectivity check refuses a target inside the home and warns when the target
  does not answer; "IPv6 only" on a router without IPv6 and a group with one connection are pointed out.

### Fixed
- The SSH library behind "Set up Server" is updated: a hostile server could hang the connection
  (GO-2026-6354, GO-2026-6355).
- The warning under a list whose source does not answer no longer says that sing-box downloads it and
  the Apply would roll back where no sing-box runs: WayHop goes on with the copy it has.
- **Editing an encrypted resolver keeps it working.** The editor dropped the name its certificate is
  checked against: a resolver given by address, such as Control D or NextDNS from the list, then failed
  the test and, saved anyway, answered nothing. "Change" on the resolver in use also keeps its way out
  instead of offering the one it was measured through.
- **OpenWrt: routing can be switched on without sing-box when the DNS default goes through an imported
  WireGuard connection.** The router carries such a connection itself, and the refusal named no reason;
  now it says what still needs sing-box.
- **OpenWrt: a WireGuard connection stays up when wireguard-tools was installed after the last reboot.**
  The network service does not know that protocol until it restarts, and the connection went down at the
  next Apply. It is written for the AmneziaWG protocol the service does know, which carries plain
  WireGuard.
- **Without sing-box, routing can be switched on when the default resolver goes through one of its
  connections.** After a firmware update of OpenWrt, which removes sing-box, "Switch on" was refused
  with leak protection on, even with another encrypted resolver on the DNS page. WayHop's own resolver
  now answers the home through that other one, encrypted, until sing-box is back. A default reached
  through a kill-switched connection is still refused, never asked another way.
- **Routing that cannot be switched on for want of sing-box offers to install it.** The banner showed
  the technical English text, and neither the banner nor the message led to the Components page.
- **An update of WayHop goes on when the page that started it is gone.** A release archive was
  downloaded for as long as the page waited: a phone that locked its screen or lost the Wi-Fi ended the
  update, and the page came back without a word about it. The router now finishes it by itself, every
  open page shows that it is under way, and a failure nobody saw is shown on the Components page and
  told by the Telegram bot.
- **The reason an update failed stays on the page in the panel's language.** The message that goes away
  said it in plain words, while the line that stayed on the Components page was the technical English
  text. A release that is not signed by WayHop is now refused in plain words as well.
- **A long restart after an update says what is going on.** When the new version did not start, the page
  asked to be reloaded. It now says that the router puts the previous version back by itself within a
  few minutes and must stay switched on.
- **The Components page follows an update until it ends.** When the package manager needed more than a
  second or two, the page came back while it was still at work, said nothing about it and offered
  "Update now" again; and when the service stopped at that very moment, the browser's own error page
  stayed there. The row now says that the new version is being installed and checked, waits through the
  restart and shows the result by itself.
- **How an update of WayHop ended is said in plain words and in the panel's language.** The Components
  page and the bot showed one English sentence with an exit code and a file name in it. They now say
  what went wrong, whether the previous version is back and what to do; the technical text and the end
  of the update log are under "What happened". The refusals of the update button (too little space or
  memory, a failed download, a busy package manager) are translated too.
- **An earlier failed update is no longer shown beside the version that got in.** After a second,
  successful try the page said "up to date" and "the update failed" at once until it was opened again.
- **A mistyped number was saved as an empty field.** Firefox lets letters into number fields, and such a
  field reads as empty: "14x0" for the MTU became "automatic", and a letter in an AmneziaWG parameter
  became no parameter at all, with no word about it. Number fields now take digits only, in every
  browser.
- **A certificate no browser accepts was taken as good.** An EC key other than P-256 and P-384, and a
  certificate that is not for a web server, are now refused with the reason. Before, the panel said
  HTTPS was on and browsers stayed on http or showed an error.
- **Automatic backups could remove your own files.** Retention in the backup folder also counted, and
  removed, files named like “wayhop-backup-…” that WayHop did not put there: one sent by the Telegram
  bot, or one renamed to keep. Only the scheduled ones are cleaned up now.
- **A backup could silently not be saved.** When the sign-in had ended, “Download full backup” and the
  settings download saved nothing and said nothing. The panel now asks for the password and then saves
  the file.
- **Diagnostics no longer calls a running core stopped when an answer did not come.** After a restart of
  WayHop the "Right now" card could say "sing-box should be running but is not", and
  a ping answered "authentication is required" in English. Both now wait for the sign-in and ask again.
- **Publishing the router's address under the DuckDNS name can be switched off together with a new
  token.** The address was cleared with the old token; DuckDNS refused it every hour, and the record
  stayed in public DNS.
- **A short request to the panel's HTTPS settings no longer switches HTTPS off.** A body without
  `provider` did, and the DuckDNS name and token were gone; now it changes only what it names.
- **A switch set through the API needs its field.** With `enabled` missing or misspelled, automatic
  updates and the automatic choice of the fastest DNS server were switched off with a 200, and so were a
  subscription's refresh (`hours`), its group and its name. Such a request is refused and changes
  nothing.
- **Importing the same subscription link again through the API keeps its User-Agent** when the request
  does not name one. It was wiped, and a provider that answers by it could send later refreshes
  something else.
- **A settings save through the API changes only what it names.** A script that sent one setting got
  "saved", and the rest went back to empty: the Telegram bot lost its path through a tunnel, its quiet
  hours and its daily summary, the Telegram bridge its port and domain (the links on the phones stopped
  working), a subscription its filter, the general settings the webhook, the gateway and the connection
  check's address. The bot can now be switched off with `{"enabled": false}` also when it uses a Bot API
  server of its own. A setting is emptied by sending it empty. General settings sent back with the `rev`
  they were read with, as the panel does, still replace them all.
- **Two settings saves at the same moment no longer undo each other.** A save through the API without a
  revision is refused when the settings changed while it was being checked; repeat it.
- **Applying from the Telegram bot confirms only the warnings it showed.** A warning that appeared after
  the question was confirmed too, without anyone having seen it. Now nothing is applied, and the bot
  asks to open Apply again.
- **Pairing codes of the Telegram bot stop working after a password change** and after "Sign out
  everywhere else". One made before stayed valid for up to ten minutes.
- **"Secure defaults" on an unused DNS page no longer asks to replace a DNS setup.** Where there is one,
  the question names only what is really lost, in the page's own words, and says when it can be undone.
- **A link in Review opens its connection, group or list on the page you are already on.** It closed
  Review and left another one selected. A connection that is not working no longer says "checking…" as
  well.
- **A tunnel moved to another provider channel really goes by it (OpenWrt).** The router keeps a route
  of its own to the server of every tunnel it runs, by the channel that was the default when the tunnel
  came up. WayHop's route was the weaker of the two: the panel showed the tunnel on the second channel
  while its traffic stayed on the first, dead one. WayHop's route now stands in front of the router's,
  which stays for the way back.
- **One tunnel that is not up no longer undoes the whole routing on a stock OpenWrt.** Its `ip`
  (BusyBox) words a missing device differently from `ip-full`, and WayHop knew only the second. A tunnel
  whose engine is not installed or that was still starting made the Apply answer 500, and a restart
  could take the other tunnels' routes and the kill switch's own route down with it.
- A first Apply that fails no longer leaves WayHop's firewall table on the router.
- **Review names a connection whose tunnel the router no longer has.** One tunnel of the router's own
  that was switched off, deleted, or came with a backup from another router stopped every Apply with
  "the router state could not be read", and Review said nothing. On OpenWrt a connection from a
  KeeneticOS backup now also says that the router does not have its tunnel and offers another one.
- Removing WayHop on KeeneticOS also removes the kill switch's stamps and the work folder from `/tmp`,
  which stayed there until a reboot.
- When none of two or more connections has answered since WayHop started (an expired subscription, for
  example), the panel says so. It kept saying "Checking…" with the lists shown as working. The Dashboard
  now says "No connection answers", and no longer blames the router's internet for it.
- Pages keep their place when a switch, an undo or a removal redraws them. "Intercept clients' DNS" on
  the DNS page threw the reader to the top.
- KeeneticOS: Review's notes about lists that share addresses and about the kill switch are in the
  panel's language and name the lists. They came in English with internal ids; the full account is under
  "Technical details".
- Dashboard: the card "Proxy core not running" goes away as soon as the core runs. It stayed until the
  page was opened again.
- KeeneticOS: when the router's DNS does not restart after an Apply, Diagnostics says that the site
  names in lists do not work yet. Only the log said it.
- DNS page: "Provider" in the resolver measurement is translated.
- **KeeneticOS: the router's firewall lets the home into WayHop's own tunnels.** KeeneticOS drops
  traffic to interfaces it did not make, so a tunnel WayHop runs itself (the AmneziaWG plugin, a proxy
  exit) got the devices' traffic and passed none of it on. WayHop now adds its own rules for these
  tunnels and puts them back when the router rebuilds its firewall.
- KeeneticOS: answers from such a tunnel are no longer dropped by the reverse-path check while a kill
  switch is on.
- **Installer on Entware: WayHop is always started by its start script.** When the new start script
  could not be written, the program was started by hand: it stopped with the terminal, and a rollback
  did not start it again. After a rollback the last line now says whether the previous version runs.
- A second Ctrl+C or a closed terminal no longer leaves the installer's temporary folder and lock
  behind.
- The chip "With an error" on the Routing page also shows lists whose last download failed.
- A ready-made list is saved with its name in the panel's language.
- **KeeneticOS: a sing-box installed after WayHop is found.** Entware puts it in `/opt/bin`, the
  settings name `/opt/sbin`, and Apply said it was not installed.
- **KeeneticOS: WayHop no longer stops with the terminal it was started from.** Closing the SSH window
  after an install or a restart could end the daemon and sing-box with it.
- **KeeneticOS: the panel can update itself on a firmware without root certificates.** Entware's own
  certificate list is used when the firmware has none.
- **KeeneticOS: what is taken away after an Apply no longer blocks WayHop.** A static route you removed,
  a WireGuard component that went with a firmware update, or an interface you deleted made every start
  or Apply fail until the configuration was changed.
- **KeeneticOS: a restart of dnsmasq is never cut short.** Stopping WayHop at the wrong moment could
  leave the network without DNS.
- **KeeneticOS: a command the router did not run is no longer taken for done** when `ndmc` fails with
  exit code 0.
- **An installation or update that was interrupted can be finished.** Ctrl+C, a closed terminal, a full
  flash or a power cut in the middle no longer leaves WayHop stopped: the installers start it again, and
  the same install line finishes what was cut short or starts a WayHop that stands still.
- **A failed install no longer breaks later package installs on OpenWrt 25.** The name of a package that
  could not be installed stayed in apk's list, and every later `apk add` on the router failed.
- **An update on a slow router is not undone too early.** The installers waited about 7 seconds for the
  new build to answer; now they wait up to 82.
- **The installers no longer take another program on port 8088 for WayHop**, and removal on Entware also
  deletes what an interrupted update left beside the program.
- **The panel knows your lists after a reload on the Components or Settings page.** Review & Apply
  opened there said that no sites go through the VPN and hid the buttons of its cards.
- **A missing sing-box is said in your language in Review & Apply**, with a button to the Components
  page.
- **A settings file from another router is no longer refused over what it does not bring.** The Telegram
  bot and the panel's HTTPS are never taken from such a file, yet a fault in them, or an HTTPS port
  equal to this panel's port, refused the whole file. The other settings are now restored, and the panel
  says that the bot and HTTPS were left as they are.
- Dashboard: "Kernel routing" went on saying "not applied" after a safe test had started and was kept,
  until the page was opened again; the "WAN now" rate ran over the edge of its tile in a narrow window.
- **A restored backup says when its HTTPS certificate cannot be used.** If the certificate had run out
  since the backup was made, its key belonged to another certificate, or the router had its own HTTPS
  setting, the restore said nothing about it or asked first and refused after. It now gives the reason
  at once.
- The first password screen says which user names fit: a name in Cyrillic was refused with the browser's
  words, which do not say why.
- **A list whose source does not open directly downloads through its own connection.** The ready-made
  lists live on GitHub. Where GitHub does not open, the first Apply waited for a list that could only
  come through the VPN that was waiting for that Apply. When no download path is chosen and the source
  does not answer, WayHop now asks for it once more through the list's connection, before the first
  Apply too. It needs about 64 MB of free memory for that while sing-box is not running. If neither way
  works, the Routing page and Review say so and name the reason, and Review can try again or switch the
  list off.
- **A sing-box that cannot start on the router is named.** With a build for another C library or
  processor the panel said "still checking what this router can run, try again in a minute" for ever,
  while Components called it up to date. Components, the Dashboard, the connection form and the refusal
  now say that it does not start, and Components gives the reason.
- **Review can switch off a list whose feed cannot be downloaded.** Such a list blocked the whole Apply,
  and the only advice was to download it again.
- **A list added from the ready-made ones shows up at once.** With the dialog closed before its feed had
  loaded, the Routing page went on saying that there are no lists. The Dashboard counted a list whose
  feed never came as working.
- **The password screen refuses in your language**, and the buttons in the header no longer wrap or run
  off the edge in a narrow window.
- **Routing: the Matched column counts what the proxy core carries.** The core reports the rule it
  matched in another field than WayHop read, so no list was ever credited with a connection or a byte
  that went through the core.
- **A list limited to some devices is recognised as in force.** Diagnostics called such a list inert in
  fast mode although the kernel routed it, and its packet counts and memory on KeeneticOS were missing.
- **UDP through a tunnel is no longer labelled "direct" in hybrid mode.** The proxy core overwrites
  WayHop's mark on such a connection; the Dashboard and the trace now read the tunnel from the
  connection itself.
- **Review says in the panel's language what is wrong with the configuration.** An exit that is gone or
  switched off, a missing device group or groups inside each other were named in English and by id. The
  object is now a link to where it is edited, and each cause has its own entry: a switched-off exit is
  no longer listed under the advice for a missing one.
- **A subscription address pasted as a connection link is told where it goes**, with a button that opens
  it on the Subscription tab, instead of "This connection format is not supported". A link or a
  WireGuard file that lacks something is told what.
- **An imported settings file cannot make sing-box start a program.** The import already left out a core
  override that writes files, but not one whose Tor outbound names a program to run (as root), nor a few
  other settings that write files.
- **Review no longer shows the token in a list's address.** The note about a downloaded list the kernel
  does not route printed the whole address, with its sign-in and query. The same note stood in the
  routing preview.
- **No answer of the panel's API stays in the browser's disk cache.** The DNS page's answer, which can
  hold a private DNS profile's address, and a few others came without `Cache-Control: no-store`.
- **Removing WayHop from OpenWrt waits until it has stopped.** The cleanup began while the service and
  its sing-box were still finishing, so the firewall file sing-box writes for WayHop's TUN stayed in
  `/etc/nftables.d`. The same for `opkg remove` and `apk del`.
- **A short break no longer costs a filled-in form.** After a lost connection to the router, a restart
  or an update the panel loaded itself again as soon as WayHop answered, and unsaved settings or an open
  connection form were gone. Now the page stays when something on it is not saved; after an update it is
  loaded again when you go to another page.
- **Settings no longer show unsaved changes after "Keep :port".** Saving another setting while a new
  panel port waited for a restart asked whether to move the panel; after "Keep" everything was saved, but
  the page went on saying that it was not.
- **The sign-in screen is in one language.** The menu behind the form stayed English until you signed
  in.
- **Names in the bot, of subscriptions and of paired chats can no longer turn the text around them.**
  Marks that change the writing direction are dropped or kept inside the name.
- **KeeneticOS: an AmneziaWG connection that leaves some settings out runs as AmneziaWG.** A `.conf`
  with only Jc, Jmin and Jmax, or without S1 and S2, was given to the router as plain WireGuard, and
  nothing said so: the panel showed AmneziaWG, while the tunnel hid nothing or was not answered. What is
  left out is now written as the value every other client takes it for (no junk, no padding, WireGuard's
  own message types). Such a tunnel is set up anew by the first Apply after the update.
- **One WireGuard server whose name is not found no longer stops the whole proxy core.** sing-box before
  1.14 looks such a name up as it starts and ends if there is no answer, so a router that had just
  booted without DNS, or a DuckDNS name that was gone, took every other connection in the core down with
  it, over and over, while the Apply was reported as done. WayHop now keeps the addresses of these
  servers for the core in `tunnel-names`, beside `singbox.json`: the core always starts, the tunnel
  alone is down, and the panel gives the name as the reason. When the name is found the core is
  restarted with it.
- **A WireGuard connection inside sing-box before 1.14 follows its server to a new address.** When the
  server is silent and its name has had the same new address for a minute, the core is restarted, as
  these versions look a name up only then. That stops other proxied traffic for a few seconds, so
  restarts are at least two minutes apart, and further apart while they keep coming. sing-box 1.14 does
  this itself.
- **An AmneziaWG tunnel follows its server to a new address.** A server at home, on a DuckDNS name,
  changes its address, and the tunnel kept calling the old one until it was restarted, while the panel
  called it running. When the server has been silent for over two minutes its name is asked again, once
  a minute, and the running tunnel is given the new address. A tunnel that works asks nothing. This is
  for tunnels WayHop runs itself, not for those KeeneticOS runs.
- **The support file and the copied Diagnostics report no longer give the servers away.** An imported
  connection's id is made of its server's address (`vless-198-51-100-4-443`), and both printed it; the
  report also printed servers' names. Each server is now `server1`, `server2` and so on, the same one
  everywhere in the file.
- **An AmneziaWG tunnel whose server name is not found yet comes up by itself.** A router that has just
  started often has no DNS, and such a tunnel stayed down until the next Apply. A list sent into it
  stopped the whole Apply, and after a restart kept the routing of every other tunnel from starting. The
  tunnel's interface is now made at once, traffic for it waits there rather than going to the provider,
  and the server is given to it when its name is found.
- **An AmneziaWG connection calls every server of its .conf.** Of several [Peer] sections only the first
  was used, and the networks behind the others could not be reached. Each server now carries its own
  AllowedIPs, as in a WireGuard connection. A tunnel that KeeneticOS runs itself still gets the first
  alone, and Review says so.
- **The banner after an Apply says which connection did not come up, and why.** It showed an empty line.
- **WireGuard and AmneziaWG connections need no router packages on OpenWrt.** sing-box runs a WireGuard
  connection and amneziawg-go an AmneziaWG one, but the panel asked for `kmod-wireguard` and netifd's
  handlers all the same: such a connection could not be saved switched on or edited while it ran, and
  one from a backup blocked every Apply.
- **Review says when an AmneziaWG connection has nothing to run it on OpenWrt**: with the awg tools
  installed and no kernel module it kept silent, and the connection did not come up after the Apply.
- **A connection refused for a missing package can be saved as soon as the package is installed**, not
  up to five minutes later.
- **A Hysteria2 connection with port hopping says so.** Its server is called on the hop ports and never
  on the Port field, so a new port typed there was saved and changed nothing. The form shows the hop
  ports, says that they replace the port, and lets them be changed or removed.
- **Undoing the server or port of an OpenVPN connection with several servers takes effect**: the
  profile's list kept the new one.
- **The Dashboard's list marks follow their exits while the page is open.** They were painted once: a
  list whose tunnel was found dead a moment later kept its green mark until the page was reloaded, and
  one whose tunnel came back stayed red.
- **A new server or key typed into an imported AmneziaWG tunnel reaches the router.** A tunnel from a
  .conf keeps its peer in two places, and the form, Undo and the API changed one of them. OpenWrt's own
  AmneziaWG interface, and any tunnel with several peers, were made from the other, so the change was
  saved, shown and applied while the tunnel went on calling the old server. Existing connections are put
  right at start, and Review shows what the next Apply changes.
- **Review shows one row for a tunnel's new server**, not a second one for the copy of it in the list of
  peers.
- **Review names a tunnel's new addresses.** A changed tunnel address read "contents updated
  ((structured value))", and its name stayed in English until the Connections page had been opened.
- **Fast mode: a DNS rule for a list that goes through a kernel tunnel works.** It was left out of the
  core's configuration without a word, so "ask this list's names at the office's resolver" and "Block"
  did nothing, and the names went to the default resolver, also past a kill switch that Review had
  checked against the rule.
- **`bootstrap.sh` does nothing when its download was cut short.** The shell ran the part that had
  arrived.
- **"Add to group" after a subscription import takes the connections just imported.** It could take
  another one with the same server and port. The file picker now offers `.ovpn` files.
- **OpenWrt 25.12: an update no longer needs every package source of the router to answer.** With one of
  them unreachable `apk` updates nothing, so "Update now", the bot's update and the update of sing-box
  failed. A refresh that got only part of the lists is now shown as such.
- **The feed's packages for Entware on MIPS (little-endian), ARMv7 and x86-64 install.** They carried a
  name of the processor that Entware does not accept. The AmneziaWG installer looked for the first of
  two names and found no folder on the same MIPS routers.
- **`bootstrap.sh` picks the right build on big-endian MIPS routers with OpenWrt.** It took the one for
  little-endian, which cannot run there.
- **A failed connection shows its own reason.** The reason came from the newest line of the core's log,
  whichever connection it was about: a WireGuard tunnel that went quiet could carry the Reality error of
  the connection beside it, with advice that cannot help. Lines about another connection are not used now.
- **IPv6 of the tunnelled lists works next to Tailscale 1.98 and later (OpenWrt).** Tailscale puts a
  connection's mark back on every packet, and the replies went into the tunnel they had come from.
  Replies now lose the tunnel's mark right before they are routed.
- **Devices with an address outside the private ranges can use the tunnelled lists (OpenWrt).** A phone
  that uses the router as its Tailscale exit node, or a home network on 100.64.x.x, never got an answer
  through a WireGuard or AmneziaWG tunnel.
- **A seventh exit no longer takes Tailscale's own traffic (OpenWrt).** WayHop gave it the mark
  Tailscale puts on its own packets. An exit that has this mark already keeps it until its routing is
  set up anew.
- **A list that cannot be downloaded no longer comes with the advice to clear the core's cache.** With the
  source blocked that deleted the last good copies of every other list; the advice is now to choose
  another exit in "Download via" or to switch the list off for the time being.
- **KeeneticOS 5.1.9 and later: the reason is named when a command cannot reach the router.** These
  versions take local commands without an access token only from `ndmc`; if `ndmc` does not start
  either, the Apply says so and no longer asks the router again and again.
- **OpenWrt: the home network keeps its DNS while the proxy engine runs.** With a proxy connection in the
  default routing mode sing-box took every DNS question, to the router and from the router to its
  provider, and nobody answered them, unless another package had its own redirect of DNS. Questions now
  go to the router's resolver as before. A device with a resolver of its own on the internet is answered
  by the router. Needs one Apply after the update.
- **KeeneticOS: lists of names work for devices in an access policy.** KeeneticOS answers such a
  device's DNS from the policy's own resolver, so WayHop never learned the names it asked for and its
  traffic went past the lists. Its DNS now goes where every other device's goes. Needs one Apply after
  the update. If KeeneticOS also has a content filter set for a device in a policy, that filter no
  longer sees its requests while the lists are on. Tested on a stand with KeeneticOS's rules, not yet
  on a router.
- **Removing the OpenWrt package takes the routing with it:** the kill switch and dnsmasq's forward to
  WayHop's resolver. Before, the addresses behind a kill switch stayed blocked until a reboot, and a
  network whose DNS went through WayHop was left without any. An upgrade through opkg keeps the routing
  up while the new version starts.
- Uninstalling by the script on KeeneticOS also removes the compressed copy of the previous version.
- **Telegram bot: people it does not know cannot keep the owner waiting.** All chats that are not paired
  get 20 answers a minute together, a disconnected chat pressing its old buttons included, and a group
  member's forged Keep presses no longer take the slot kept for private chats. A pairing code always works.
- **Telegram bot: a chat that asks to connect is shown with its username and number apart from its name,**
  so nobody passes for somebody else by writing "@their_name" into their own.
- **The alert webhook reaches a device at home, such as Home Assistant.** Such an address was saved, every
  notification to it was refused, and nothing said so. A failed delivery is now in the log, Settings has
  «Send a test message», and an address that redirects is no longer taken for a delivery.
- **A backup taken with something unfinished can be restored.** A group with no members yet, or a list
  whose exit was deleted, is saved and only holds back Apply; a backup of that state was refused.
- **A profile restore refuses a file that is not a profile.** `POST /api/profile` took any JSON object,
  a settings export included, erased every connection and answered "restored".
- **The live traffic stream ends with the sign-in.** After signing out everywhere, or deleting an API
  token, a stream that was already open went on. It now closes within 15 seconds.
- **A deleted connection's key does not stay on the router.** After a power cut the file with an
  AmneziaWG connection's private key could outlive the connection. Such files are now removed.
- **WayHop's folder in /tmp is taken over when the daemon starts.** Another program on the router that
  made `/tmp/wayhop` first could leave a file there that WayHop then ran as root. Such a folder is now
  moved aside, and an unpacked program is reused only from WayHop's own.
- **A full backup is checked further before it is restored.** Its saved servers go through the same
  check as the form, and those it would refuse are left out and counted. A file with no profile in it
  is refused; it used to erase every connection, group and list.
- **The SSH port and user typed for a saved server were ignored.** Its dialogs let you change them and
  then used the saved ones. The typed ones are used now and saved once the sign-in works.
- **OpenWrt: a power loss during Apply no longer leaves the router without its VPN.** The next start
  undoes the unfinished Apply and restores the saved configuration.
- OpenWrt: a test that deleted a tunnel can be rolled back.
- Keep and Apply & Save say so when the router's storage is full and the configuration could not be
  saved; both used to report success, and the next restart returned to the previous one.
- A damaged copy of an unsaved test no longer loses the saved configuration.
- Kill switch: addresses learned for names are kept when the router's clock is set after a start.
- **KeeneticOS: with a kill switch on, WayHop starts after a reboot even while the kill switch's own
  boot step is running.** That step could be taken for WayHop itself, and WayHop then stayed off.
- **Updating a large list no longer stalls sing-box 1.13.** The kill switch's routes on KeeneticOS and
  the large lists' routes on OpenWrt change in small groups while the core runs, not all at once.
- KeeneticOS: a quote, a tab or a closing backslash in a connection's name no longer stops the Apply.
- KeeneticOS: an update rolled back by the installer is no longer rolled back a second time two minutes
  later, and updating the package with `opkg` is not taken for a removal, which would take the tunnels
  down.
- A subscription refresh takes a server's new Hysteria2 obfuscation password; it was read as unchanged, and the
  connection stayed dead.
- Each fetch of a subscription or a list left a connection open until the other side closed it.
- Saving works after you sign in again in another tab; the first tab refused every save until it was
  reloaded.
- The sign-in, change-password and DuckDNS forms say why they refused in the panel's language.
- A connection name of one very long word no longer makes Routing, Components and Diagnostics scroll
  sideways.
- The READMEs and the KeeneticOS installer give the free space WayHop really needs: about 30 MB.
- **When the router refuses something, the panel says why and what to do in your language.** The
  router's own words stay under «Technical details».
- **A subscription refresh takes every setting the provider changes.** A new preshared key, AmneziaWG
  value, VLESS flow, port range or certificate pin was read as "unchanged", and the connection stayed
  dead. If you changed such a setting by hand in a connection from a subscription, the first refresh
  puts the provider's value back once.
- A subscription refresh that failed is tried again within the hour instead of after its whole interval.
- A subscription's server keeps its place in groups when its password changes, also when another
  connection uses the same address.
- A list whose update has to wait for Apply no longer holds back the automatic updates of the other
  lists.
- **KeeneticOS: a connection WayHop created can be edited.** An edit that kept the tunnel's own address,
  such as a new server, port or key, was refused.
- **KeeneticOS: Roll back restores the saved tunnels after any test.** After two tests in a row the
  second one's tunnel could sit in the saved one's place, and a test's tunnels came back after a reboot
  when the router's configuration had been saved while the test ran.
- **Kill switch: a failed "apply and switch routing on" no longer ends the hold that protects you while
  routing is off.**
- **Kill switch: the IPv6 addresses of a list limited to some devices are held too** when its tunnel
  carries only IPv4. They went past the tunnel before.
- An Apply that was to switch routing on and was cut short by a power loss leaves nothing behind:
  routing stays off and can be switched on.
- Kill switch: an Apply that removed a list while its addresses were being renewed could stop WayHop.
- **KeeneticOS: a kill switch is refused where nothing can hold it.** In the default routing mode
  (`mixed`), in `tun`, and without Entware's ipset and iptables, a kill-switched list went by an
  ordinary route, and its traffic would have gone to the provider while the tunnel was down. Review now
  stops such an Apply and names the mode to choose; what already runs is not touched.
- **The status line, the causes of trouble, the advice and the review before Apply speak all ten
  languages.** 634 of these sentences existed in English and Russian only.
- A failed Apply that was to switch routing on no longer forgets what an earlier unfinished one left on
  the router.
- KeeneticOS: with routing switched off and a kill switch on, the kill-switched destinations stay
  blocked over a reboot, also before WayHop has started, and for access policies and interfaces added
  since.
- KeeneticOS: a power cut in the middle of an Apply no longer lets the next boot release the kill switch
  with a list missing, and learned addresses stay blocked when a set cannot be read right after a start.
- KeeneticOS: an Apply checks the routing file with dnsmasq before restarting it. When dnsmasq refuses
  the file, it keeps running and the Apply fails with the reason, instead of leaving the network without
  DNS.
- OpenWrt: the review refuses kill-switched downloaded lists the kill switch has no room for (100000
  addresses and prefixes for all of them) instead of leaving one out silently.
- **KeeneticOS: with a kill switch on, ordinary traffic comes back after a reboot.** While the router
  boots, everything from the home network is held until the kill-switched addresses are blocked one by
  one. WayHop then reported the general hold as removed, but it stayed, and devices had no internet
  outside the lists.
- KeeneticOS: a rebuild of the router's firewall no longer rewrites the kill switch's rules each time.
  On routers with a newer kernel every second rebuild also lost one of them.
- **With routing off, undoing a Test that had no kill switch no longer lets the kill-switched lists out
  to the provider.** The saved configuration's kill switch holds again as soon as routing is off.
- KeeneticOS fast mode: when dnsmasq stalls after an Apply and the previous names file comes back, names
  put under a kill switch by that Apply still go by their tunnel or not at all.
- KeeneticOS: a kill-switched name answered with very many addresses can no longer fill the list's
  address set. Names resolved after that left by the provider.
- KeeneticOS: a kill-switched name answered with an address of your own network no longer cuts that
  device off from the other segments.
- Switching routing off twice no longer says that nothing is held while the kill-switched lists are
  still blocked, and a hold that failed at a restart no longer keeps its addresses blocked after the
  lists are gone.
- OpenWrt fast mode: a dnsmasq that stays silent after a refused Apply is restarted until it answers.
- A power cut while a failed update is being undone is finished at the next boot. This covers updates
  made from this version on.
- **IPv6 through a tunnel works for devices with a public IPv6 address.** The answers to them went back
  into the tunnel, so addresses of your lists did not open over IPv6 on a network whose provider gives
  IPv6. On KeeneticOS it needs a router whose kernel can translate IPv6 addresses.
- **A list set to "Block" when all its tunnels are down blocks with one tunnel left too.** Once its
  other tunnel was deleted or switched off, the list went to the provider while the last tunnel was
  down. Apply once.
- **Kill switch, KeeneticOS: the IPv6 addresses of a "fastest" list are held when its first tunnel
  carries only IPv4.** They went to the provider. Apply once.
- **Kill switch, OpenWrt: a device left out of an "everything" list keeps its IPv6.** The answers to its
  public IPv6 address were dropped.
- OpenWrt: a tunnel that is down, or has IPv6 switched off, no longer makes the whole routing setup roll
  back. Only its own route waits.
- With tens of thousands of kill-switched or routed addresses, WayHop again moves lists off a dead
  tunnel and puts lost routes back.
- A group's tunnel without an IPv6 address refuses IPv6 at once, so devices use IPv4 instead of waiting.
- OpenWrt: with a list that covers all of IPv6, connections from outside to a home server and between
  home segments no longer go into the tunnel.
- **OpenWrt: adding a tunnel no longer cuts the internet off when the WAN zone is written in the older
  one-line form.** The firewall zone lost its other networks, the WAN among them. Removing a tunnel from
  such a zone works too.
- **Kill switch: a list or rule keeps its block when the kill switch is on a group inside its group,
  when only one of its tunnels can carry it, or with more than 32 "fastest" lists.** Its traffic went to
  the provider while the tunnel was down. Apply once.
- **Kill switch, OpenWrt: addresses of lists that go through proxies stay blocked while the proxy core
  is not running.** Apply once.
- **Kill switch: a group never uses the provider's connection, even when "direct" is one of its
  members.** The proxy core could pick it as the fastest. Apply once.
- "Block when every tunnel is down" also holds while WayHop runs without the proxy core.
- The review names what a kill switch cannot hold: the default route, some routing modes, proxy-only
  lists on KeeneticOS, IPv6 of a device known by its IPv4 address alone, a device known by its MAC
  address alone in a proxy list.
- KeeneticOS: on routers with many interfaces or WireGuard peers WayHop no longer loses sight of the
  protocols the router supports itself.
- KeeneticOS: an empty answer from the router no longer marks tunnels taken over from its settings as
  deleted, and a configuration save the router refused is reported as refused.
- OpenWrt with apk: one unreachable package source no longer blocks installs and updates from the
  others, nor switches off the free-space check.
- **Kill switch, OpenWrt hybrid mode: a device known by its MAC address alone, or whose IP address has
  changed since, no longer goes out through the provider.** Its TCP did for lists at WireGuard and
  AmneziaWG connections, and everything it sent did for lists and rules that go through proxies. The
  first now takes the tunnel. The second is blocked: the proxy core cannot tell a device by its MAC
  address, so give the device a fixed IP address and add it too. Apply once.
- OpenWrt hybrid mode: "block" and "direct" lists for a device known by its MAC address alone work for
  TCP too.
- **Kill switch, OpenWrt: addresses of a list that goes through proxies no longer leave by the provider
  when a wider "direct" list below it covers them.** Apply once.
- **Kill switch: a list set to block when every tunnel is down keeps its block when its group starts
  with a proxy and also has a WireGuard tunnel.** Apply once.
- DNS: a server reached through a kill-switched group that has "direct" among its members no longer goes
  out through the provider.
- **OpenWrt: a kill-switched proxy list no longer lets UDP out by the provider when an app uses one
  socket for several addresses.** The core keeps one exit per client address and port, chosen by the
  first packet. An app that asked an ordinary address first (calls, games and torrents do) then had its
  packets to a kill-switched list sent by the provider too. That traffic now has a port of its own on
  the way into the core.
- **OpenWrt: at boot, TCP of a device known by its MAC address no longer leaves by the provider** in the
  seconds between the core's start and WayHop's own rules, when its list goes through a kill-switched
  tunnel. The rules loaded before the firewall now keep it out of the core.
- **A tunnel that went down and came back is used again even while its check address is silent.** The
  list's or group's routes were gone with the device, and nothing put them back until the next Apply:
  the list stayed blocked under a kill switch, and went by the provider without one.
- **OpenWrt: stopping or removing WayHop no longer can cut off all TCP of the home network.** A core that
  did not finish in 3 seconds was killed and left its redirect to a port nobody listened on: until the
  next start, or after an uninstall until a reboot. The service now removes it when it stops, and so
  do the uninstaller and the package's removal.
- An upgrade no longer warns that WayHop's own ports are in use.
- Diagnostics on OpenWrt say when the router's DNS goes to WayHop's resolver and that resolver is not
  running, and what to do. A firmware upgrade causes it: it keeps the DNS settings and drops the
  sing-box package, so no site opens by name and Components cannot download the core back.
- `uninstall.sh --purge` on OpenWrt also removes WayHop's line from the list of files a firmware upgrade
  keeps.
- **DNS: a rule that blocks a list, or sends it to a resolver, no longer takes every name when the list
  also holds addresses.** With "Block" no site at home opened by name. With a resolver, that resolver
  was shown every name asked, those of kill-switched lists too. Apply once.
- **OpenWrt with sing-box 1.14: UDP of lists that go through WireGuard or AmneziaWG keeps its tunnel
  after an Apply.** It could be blocked under a kill switch, and go out through the provider without
  one.
- **OpenWrt: after a restart the home gets its DNS back when WayHop answers it through a tunnel whose
  server is given by name.** The tunnel waited for DNS, and DNS for the tunnel. Apply once.
- FakeIP can be the default resolver: the core refused to start with it.
- One device at home that keeps guessing the password no longer locks the panel for another device that
  has already signed in over IPv6, and cannot take all IPv6 connections to the panel.
- KeeneticOS: the keys of a tunnel are handed to the router over its local interface and no longer show
  in the list of running programs.
- Keys and passwords that a power cut left in temporary files are removed at the next start.
- The settings file saved without secrets also hides the path of the Telegram relay's address: it can
  hold a password.
- **OpenWrt and KeeneticOS without sing-box: after a restart the home gets its DNS back when the DNS
  server is reached through a tunnel whose server is given by name.**
- Review names DNS settings that apply cleanly and leave names unanswered: a DNS rule on a list with
  bare IP addresses, names sent back to the router's resolver that asks WayHop, a DNS server behind the
  tunnel it has to look up, office names that the router's rebind protection drops, and a router
  resolver whose address is in a kill-switched list.
- **OpenWrt: Review says when the router's dnsmasq asks other DNS servers next to WayHop.** With "Ignore
  resolv file" left off every name, those under a kill switch included, was also sent to the provider's
  DNS in plain text, and the panel said nothing.
- **OpenWrt, fast mode: lists keep their tunnels when the router restarts after an update.** The rules
  made by the previous version were not loaded again, so until the next Apply the lists at a WireGuard
  or AmneziaWG tunnel went by the provider.
- **KeeneticOS: after an update the panel offers the Apply that puts the new routing rules in service.**
  The router went on with the old ones, and with nothing pending there was no Apply to press.
- **A proxy list above a wider direct list keeps its addresses.** They went by the provider, because the
  direct list's whole range left the router before the proxy engine could see it.
- **OpenWrt: UDP comes back after the router's network service is restarted.** `/etc/init.d/network
  restart` removes sing-box's routing rules, and calls, games and QUIC of the whole network then stayed
  dead until sing-box was restarted by hand. WayHop now notices within a minute and restarts it.
- **An Apply refused because the router's storage is full says so.** It used to say that sing-box
  rejected the configuration and to look for a broken connection or rule.
- **A failed Apply and a failed routing switch are explained in the panel's language.** The card that
  stays on the page used to keep the daemon's English text.
- **A device that got a new address is named.** A list for one device stops finding it in the proxy core
  once the device's address changes. The Routing page and Review now say which device it is, with both
  addresses.
- **The panel's name never leads to the proxy core's own address.** Where the home network is no bridge,
  or had no address for a moment, the name could answer with the core's or the provider's side of the
  router.
- **A panel left open over an update loads itself again.** A second tab or a phone used to mix the old
  page with the new one and stop at an error until it was reloaded by hand.
- **OpenWrt: a guest network has TCP again while the proxy core runs.** With a zone that may use the
  internet but not the router (`input REJECT`), only UDP worked.
- **Panel: names from a subscription are shown as they are.** A server named "constructor" showed a
  piece of JavaScript in the import list, a name equal to a word of the panel was translated there, and
  "{1}" inside a name was replaced in messages.
- **Reality: the hint for "reality verification failed" names the new cause.** Servers with Xray 26.9.8
  or newer refuse sing-box before 1.14.5 and most uTLS fingerprints, with the right keys. The hint spoke
  of keys and the clock only.
- **Import: a keepalive range is read.** `PersistentKeepalive = 15-25`, as AmneziaWG 3.1 servers write
  it, was dropped, and an idle tunnel behind NAT stopped answering. The shorter interval is used.

## [0.6.6] — 2026-12-16

Several subscriptions, a traffic history for each connection, Cloudflare WARP, provider channels,
API tokens, route hints, an AmneziaWG helper, and access through a proxy on the router switched off
until you allow it.

### Upgrade note
- **If you open the panel through KeenDNS** (or another proxy on the router, such as an nginx in
  Entware), it now answers "403" until you switch on Settings › Security › "Allow access through a
  proxy on this router (KeenDNS)". Switch it on from your home network. If you had already switched
  that setting on in 0.6.5, nothing changes.

### Added
- **Several subscriptions** (up to 16). Each one has its own name, refresh interval, filter, removal
  setting, target group and status. Settings › Subscription has a picker, Rename and Delete; the
  import dialog asks whether a fetched link is a new subscription or a new link for one you already
  have; a link one subscription already has is not stored as a second one. Deleting a subscription
  keeps its connections. The first subscription stays where 0.6.5
  reads it, so going back to 0.6.5 keeps it working.
- **Traffic history per connection:** the connection's detail shows the total, average and busiest
  minute over 5 minutes, an hour and a day, with a bar per minute for the last hour. It is kept in
  memory only and is never written to flash.
- **Cloudflare WARP as a ready-made exit:** a WARP tab in "Add connection" registers a free WARP
  device from the router and makes a WireGuard or AmneziaWG connection to the WARP address that
  answers the handshake fastest. The registration is kept, so making the connection again does not
  make another account; it can be deleted at Cloudflare from the same tab. Registering accepts
  Cloudflare's terms.
- **Provider channels (Multi-WAN, OpenWrt):** a WireGuard or AmneziaWG tunnel's path to its server
  can be a list of provider channels (wan, wwan, lte) in order of preference. When the channel in use
  fails, the tunnel moves to the next one, and back when the first works again. Only the route to the
  tunnel's server changes, in memory; with mwan3 running, WayHop leaves the channels to it.
- **API tokens for scripts** in Settings › Panel access: read-only or read and write, shown once and
  stored as a hash. A read-only token never reaches keys, links or passwords. The same card lists
  every API route with the access it needs.
- **Hints for sites that do not open directly** on the Routing page: direct web connections that
  hang are counted per site, and a site that fails directly but opens through your exit is offered
  for a routing list. Checks are rate-limited and only your choices are written to flash. Hints need
  WayHop's own DNS resolver; with the proxy core they stay empty.
- **AmneziaWG helper** in the connection form: "Check settings" lists every problem the settings
  have at once, and "Make a signature" fills the first empty I1-I5 with a packet shaped like a QUIC
  Initial or a DNS query. A pasted AmneziaWG config shows its errors above Add.

### Changed
- **Switching routing off keeps the kill-switched lists blocked.** Off from the panel, the Telegram
  bot or a fail-safe rollback, everything else still goes straight out through the provider, but
  the lists with a kill switch stay blocked, on KeeneticOS and on OpenWrt; the question, the banner
  and the bot say so. While routing is off, WayHop asks the router's resolver for those lists' names
  every 15 seconds and blocks the new answers too; the addresses it already knew stay blocked, after
  a reboot as well. In `tun` mode the kill switch is still sing-box's own and does not hold while
  routing is off.
- **A list that updates itself takes a big update too.** How much of the list an update changes no
  longer holds it for review: a feed that downloaded and is not empty goes in, then is checked as
  before. A failed download keeps the list in service; an empty one still waits.
- **A request forwarded by a proxy on the router is refused** unless the setting above is on. A
  request from your network or made on the router itself is not affected. A save that would switch
  the setting off from a page opened through that proxy is refused, and Reset to defaults keeps it.
- **A subscription refresh leaves another subscription's servers alone:** a server listed by two
  subscriptions stays with the one that has it, and a server one subscription drops while another
  still lists it moves to that one with its switch and groups instead of being removed.
- The Diagnostics subscription check names the subscription in the worst state; the Telegram bot's
  refresh refreshes all of them.
- **A subscription's group takes the servers it has now:** choosing the group in Settings ›
  Automation adds the subscription's current servers too, not only the ones a later refresh brings,
  and the exit group dialog names the subscriptions that feed it.
- **A subscription given a new link starts its refresh status over** instead of showing the old
  link's error and counts.
- **The full backup keeps each subscription's own HWID,** not only the first one's. Restored onto a
  fresh router, a subscription's HWID waits for its link, which the import dialog offers to attach.

### Fixed
- **Refresh sources, from the panel or the Telegram bot, puts a self-updating list's update in at
  once.** It used to wait up to an hour for the refresh loop, while the panel asked you to press
  Apply; the panel now asks that only when a list that changed waits for review.
- **KeeneticOS:** a route you already had (for example your own route to the VPN server through the
  provider) is no longer taken for WayHop's and removed by a failed Apply, a later Apply or routing
  off; a host route the router prints without its mask is recognised as the one WayHop wrote; a
  failed write of the netfilter.d hook leaves the running policy and the kill switch in place for
  the rollback instead of removing them.
- **DNS:** with "IPv4 only" or "IPv6 only", HTTPS and SVCB answers no longer carry address hints of
  the family left out; the daily switch to the fastest resolver no longer takes a switched-off
  server for the default and replaces your own resolver.
- **DNS after routing on:** an upstream bound to a tunnel that is still coming up stays in the DNS
  page's chain while another tunnel row works, instead of being dropped for good.
- **Components:** a warning line with a version number of its own before `sing-box version` is no
  longer read as the core's version.
- **Subscription import:** a server whose address came out as 0.0.0.x (a host written as a bare
  number, such as `120`) is listed as a line not imported, with the reason, instead of being taken
  for one of the provider's info messages.
- **Components:** the installed core's version is read within the same 15 s the daemon allows, so a
  slow first start on a router with little free RAM no longer shows an installed sing-box with no
  version.
- **KeeneticOS Apply:** when the router's own `ndmc` cannot start ("system failed [0x...]"), the
  error says so, with the code, instead of "ndmc failed or timed out"; a timeout and an error exit
  are named apart too.
- **Settings, Telegram cards:** the 15-second refresh no longer rebuilds the card, so keyboard focus
  and the Components link stay where they were.
- **Values that used to be saved and fail later are refused when typed:** a connection's server
  with a space, a path or a scheme; an exit group's probe URL without a host (every probe then
  failed and the group looked down) and a probe interval under 5 s; a list's fastest-tunnel dwell or
  thresholds out of range (Apply was blocked afterwards); a resolver's DoH path that is not a URL
  path; a rule-set or CIDR source the core cannot fetch; a crash-alert webhook without a host; a
  fail-safe target that cannot be pinged; a quoted ByeDPI strategy word; a Shadowsocks link without
  credentials.
- **DNS resolvers:** renaming a resolver moves the default, the rules and other resolvers'
  bootstrap to the new name; deleting one that others look their server up through moves them to
  another; switching off the default or a bootstrap resolver is refused at the switch; the bootstrap
  and default lists offer only resolvers that can serve. "IP strategy" shows an unset strategy as
  "Default (the core decides)" and can go back to it.
- **Refusals are said under the field they are about, in the panel's language,** across Settings,
  DNS, Routing, exit groups, server setup, subscriptions and the Telegram card, including a field
  folded under "Advanced", which now opens. A save refused because something else saved first is
  translated too.
- **Restore and list saves** name the entries they kept that match nothing; "Where does a domain
  go?" takes a pasted link by its host; Diagnostics names lists by their names and translates more of
  the full check.
- **Keyboard:** menus skip disabled items with the arrow keys, Escape closes the mobile menu, and a
  redraw that removes the focused control puts focus on the page title.
- **Smaller download:** 68 unused dictionary texts are gone from the first page load.

## [0.6.5] — 2026-12-13

Panel access through a proxy on the router, a log view, closing connections, and the fixes of a
click-through review of every page.

### Added
- **Log view** in Diagnostics: the last lines of WayHop and of sing-box, kept in memory only, with a
  level filter, search and download.
- **Close connections** from the Dashboard's live connections: a destination's connections that go
  through the proxy core are closed, and the apps reconnect under the current rules.
- **"Behind a proxy on this router (KeenDNS)"** in Settings > Security: failed sign-ins through
  Keenetic's KeenDNS or another reverse proxy on the router count per visitor
  (`X-Forwarded-For`), not for all visitors at once.

### Security
- **A request forwarded by a proxy on the router is no longer treated as coming from the router
  itself.** KeenDNS connects from 127.0.0.1, so before this an unconfigured panel reached through it
  accepted first-run setup past its 30-minute window. The session cookie is now `Secure` when such a
  proxy reports HTTPS.

### Changed
- **Undo** of a delete or switch-off also restores DNS resolvers, DNS rules and carried connections.
- **Review** names connections, groups and resolvers instead of ids and says which fields changed;
  the Safe Test banner counts what the test applied.
- **Dialogs say what they do:** switching off a group member asks first, a sole member gets a
  replacement choice, deleting a resolver in use offers to move its rules, Reset to defaults lists
  what it keeps, and a restore names the secret values it kept.
- Network errors, refused imports and refused undos are explained in words.

### Fixed
- Values that only Apply used to refuse are now refused when saved: routing-list sources that
  cannot be fetched and entries that are neither names nor addresses, DNS rules with an unknown type
  or a malformed name, duplicate group names, WireGuard/AmneziaWG key shape, address and MTU, allowed
  hosts that can never match, a Telegram API base without a host.
- Adding a server on a host and port that already exist asks for confirmation.
- The `-demo` and `-listen` start flags are no longer written into `config.json` by a Settings save
  or a reset.
- Import refuses several links pasted into the single-link field, and an IPv6 host without brackets,
  with its own message; Import shows the lines it skipped and why.
- A routing list whose source failed its last check is marked, and Review asks before applying.

## [0.6.4] — 2026-12-13

A fix from the second round of issue #1, a dependency update and translations.

### Fixed
- **Servers written as one number were dropped from subscriptions.** An IPv4 address in a numeric
  form other clients accept (a single number such as `3405803777`, a short form such as
  `203.0.28929`, hex or octal parts) was taken for a provider's info entry. sing-box cannot read
  that form either, so it is now imported as the dotted address (`203.0.113.1`). A number that
  names no usable address, such as `120` (0.0.0.120), is still an info entry.
- **32-bit routers:** a core-override routing mark past 32 bits was cut to its low bits and could
  pass for WayHop's own mark. Marks are now read as 32-bit values.
- **Settings:** the subscription filter's fields are named for screen readers.

### Changed
- **Russian translation reviewed:** 100 strings corrected, terms made consistent.
- **README in Russian**, and short READMEs in Ukrainian, Belarusian, German, Spanish, French,
  Portuguese, Turkish, Persian and Chinese.
- **golang.org/x/crypto 0.52.0.** Building from source needs Go 1.25 or newer.

## [0.6.3] — 2026-12-12

Fixes from the first public bug report (issue #1) and a review of both routers' install, uninstall
and routing planes.

### Added
- **XHTTP import from more formats.** Clash/mihomo `network: xhttp` with `xhttp-opts` is imported
  instead of refused, a sing-box-extended JSON `xhttp` transport is read back in full, and Xray's
  `downloadSettings` (a separate download server) is carried as the fork's `download`. The download
  server gets its own anti-loop bypass route.
- **`wayhop routing-off`** (KeeneticOS) takes WayHop's routing off; the package removal runs it.

### Changed
- **Working exits first.** A fastest group's card and the Dashboard list the exits that answer
  first, in their saved order; the rest fold under "Show all".
- **Subscription filter is easier to reach.** The card is now "Subscription: filter and
  auto-refresh", shows the filter before the first import, and the import dialog links to it.
- **Provider info entries** (placeholder addresses such as 127.0.0.1 or 0.0.0.0, the all-zero UUID,
  status-message names) and entries the filter leaves out are taken out of fastest and in-order
  groups; with "Remove entries that disappeared" they are removed. A manual group is never changed,
  a group is never emptied, and an endpoint you added yourself is never removed.
- **XHTTP endpoints held off on a stock core are marked**, and a refresh switches them on once
  sing-box-extended is installed. Switching one off yourself keeps it off.
- **Installers:** `install.sh -y` no longer installs sing-box on a fresh install; `--with-sing-box`
  opts in. OpenWrt sysupgrade keeps the binary, its service and the feed files.

### Fixed
- **Subscription filter could not be saved.** Settings dropped the card's Save filter, Refresh now
  and checkbox controls on most page loads.
- **XHTTP disabled and Apply blocked on a slow core.** A 4 s `sing-box version` probe timed out on a
  cold KeeneticOS core, so XHTTP endpoints could not be saved and Apply refused. One shared 15 s
  probe now serves every check, its last answer is kept across restarts, and a retry no longer
  stalls the panel.
- **hysteria2 `fm=`** with top-level obfs was dropped on import.
- **Uninstall** removes WayHop's ip rules, nftables/iptables plane, DNS forward and fast-path files,
  and only WayHop's, on both OpenWrt and KeeneticOS.
- **Routing planes:** replies and router-addressed flows are never marked into a tunnel; IPv6 is
  masqueraded out of tunnel devices of a dual-stack plan; teardown finishes past a failed command.
- **OpenWrt:** kill-switched remote rule-set lists are protected while the core is absent; with
  "IPv4 only" / "IPv6 only" the dropped family is answered locally; routing off sets dnsmasq's
  forward to WayHop's resolver aside; named firewall zones are parsed and a tunnel is moved out of
  its old zone.
- **Shutdown** saves state before the HTTP drain; the traffic stream backs off while the core is down.

## [0.6.2] — 2026-12-11

WayHop no longer depends on sing-box unless a connection needs it. Removing sing-box from a router
whose setup is WireGuard/AmneziaWG-only used to break DNS and routing; now the panel, DNS and every
list keep working without it, and WayHop cleans up after a core that is gone.

### Added
- **OpenWrt: WayHop's own resolver answers the DNS plane.** DoH, DoT and plain DNS no longer need
  sing-box in fast mode, and the DNS page's "IPv4 only" / "IPv6 only" strategy is applied by it too.
- **Native `.srs` rule-set reader.** Remote lists in sing-box's binary format (versions 1 to 5) are
  read by WayHop itself, kept on flash (rewritten only when they change) and filled at boot, so a
  remote list is no longer a reason to run the core.
- **Apply and switch routing on.** While routing is off, the saved configuration can be applied as
  the switch-on, instead of replaying the last applied one. A failure leaves routing off.
- **Core-absent protection.** When sing-box is removed or stays down, WayHop moves what it carried
  to a core-free form and puts it back when the core returns. Kill-switched lists stay blocked: the
  router's resolver refuses their names, and where that is impossible WayHop alerts instead of acting.
  The panel shows this state in the routing banner.

### Changed
- **Routing off also turns WayHop's DNS steering off** (OpenWrt fast DNS, Keenetic dnsmasq chain);
  switching on restores it.
- **Components and Diagnostics say why sing-box is needed**, from the same rule Apply uses, and an
  update check refused at once explains the likely cause. The installers no longer recommend
  `kmod-wireguard` beside AmneziaWG, and an upgrade no longer reinstalls a removed sing-box.

### Fixed
- **Leftover sing-box rules after removal.** A core that died without cleaning up could leave its
  nftables redirect and `ip rule` behind, resetting every connection and sending DNS to a dead
  address. WayHop records what the core installs and removes it when the core should be gone.
- **Panel:** a failed routing switch shows its reason and remedy instead of a raw log toast; small
  layout, wording and contrast fixes.

## [0.6.1] — 2026-12-11

A fix release: a review loop over 0.6.0 (security first, then correctness) and the components
WayHop builds moved to their newest releases.

### Changed
- **AmneziaWG userspace engine** built from amneziawg-go v3.1.20261116 (fixes only: junk sizes with
  jmin above jmax refused instead of underflowing, negative tag lengths refused, I1-I5 and S4 safe to
  change while handshakes run). A tunnel set with Jmin above Jmax now fails to start with
  an error on the userspace engine, where it used to send malformed junk packets.
- **Built with Go 1.27.5**, the newest Go release. The sing-box check in CI now also runs 1.14.9.
- **Uninstall puts dnsmasq back.** Removing WayHop restores the dnsmasq files from before its DNS page
  and restarts dnsmasq; if dnsmasq refuses them, both files stay as they were and `--purge` keeps the
  originals.

### Fixed
- **Security.** The subscription download guard also refuses the router's LAN neighbours; one LAN
  host can no longer take the panel's whole connection budget; the change review no longer shows an
  AmneziaWG 3 header protection key, or credentials inside URLs, in clear; the OpenWrt plan preview is
  not cacheable; a local user can no longer block updates with a stale lock file.
- **Subscriptions.** A short or partial answer no longer wipes the working set; a credential reset no
  longer duplicates every server; endpoints imported on 0.5.x and servers in a group that is in use
  are handled; two refreshes at once no longer overwrite each other.
- **Engine installs.** The old binary is not removed before the new one is safely in place; an install no
  longer stages on the install directory's own filesystem; a failed first start on a new core rolls back.
- **Safe Test.** The check after a rollback asks through the restored configuration; window timing
  survives the clock being stepped; a window whose check cannot run still closes; Keep and Roll back
  no longer race.
- **Health and failover.** No false "local fault" from exits already down; manual tests during a local
  fault no longer bypass the gate; a clock set back no longer stalls failover or fastest-list cycles;
  members inside a nested group are elected by the kernel plane (a group of groups had no failover);
  an all-down list no longer rides a re-seeded dead tunnel between its cycles; group decisions no
  longer use another list's stale measurement; the probe rotation reaches every tunnel under load.
- **KeeneticOS.** The same route is no longer written twice; endpoints on one server address,
  non-ASCII names and hand-deleted routes no longer fail an Apply; unchanged tunnels are no longer
  recreated under new names; the default-route order stays stable across Applies.
- **OpenWrt.** A rotated peer key is seen; a stored plan is refused when the firewall zones were reordered since it was built; peer
  sections added in LuCI are left alone; a failed commit step no longer leaves changes staged; an
  emptied option is removed; a change of protocol is applied cleanly.
- **DNS page.** A write is refused when the `conf-dir` filter would make dnsmasq skip the chain file;
  files the main config includes are named; the interception verdict reads nftables per family and
  interface (fw4's IPv4-only redirect with IPv6 on the LAN is reported as open over IPv6) and no
  longer counts the router's own lookups as interception.
- **Telegram bot, store, backups.** Keep / Roll back survive a bot restart; an oversized update no
  longer stalls the bot; deleting an endpoint that carries a tunnel prunes its paths; Undo of a list
  delete and a failed backup restore leave a valid profile.

## [0.6.0] — 2026-12-09

### Upgrade note
- **Going back to 0.5.x is not a binary swap.** A 0.5.x build does not know FakeIP or WayHop's own
  DNS forwarder: it replays the FakeIP rules with no resolver behind them and drops both settings on
  its first save. Before installing an older build, turn FakeIP off on every list and the native
  resolver off, Apply & Save on 0.6.0, then swap the binary.

### Added
- **KeeneticOS without sing-box.** In fast routing mode the proxy core now starts only when something
  needs it. WayHop's own DNS forwarder serves DoH, DoT and plain resolvers (direct, or through a
  native tunnel or group), so encrypted DNS alone no longer keeps sing-box running. Review & Apply
  says when an Apply stops a core nothing needs any more. On OpenWrt a fast plan that pins nothing to
  the core runs without it as well.
- **FakeIP for a routing list** (KeeneticOS fast mode, the list editor's Advanced section). Each name
  gets an address of its own from 198.18.0.0/15, resolved through the list's own tunnel, so sites that
  share a CDN address with a listed name no longer follow it into the tunnel. Only the LAN's bridges
  reach the translation; WAN, second uplinks and tunnels are refused, and a flood of random names
  cannot evict mappings in use.
- **Path to server: a native tunnel over other tunnels** (KeeneticOS). A WireGuard or AmneziaWG
  connection can name an ordered list of carrier tunnels. When its path fails twice WayHop moves the
  peer to the next working carrier, uses the direct path only when no carrier works and never behind
  a kill switch, retries the preferred carrier on a timer and reports each switch in the journal and
  the Telegram bot. Shown as "Path to server" on the connection card.
- **Routing lists update themselves.** A list whose downloaded source changed is applied on its own
  (on for catalogue lists, off for custom ones), on top of what is in service and without touching
  other pending edits, then checked for 60 seconds and put back if connectivity drops. An update is
  held for review when it changes more than a quarter of the list, shrinks it below half, covers your
  network, the router, its gateway or a server, comes during a Safe Test, or comes within 6 hours of
  the previous one. On sing-box routers the downloaded part of a list lives in its own rule-set file,
  so an update goes in without restarting the core.
- **Component updates.** A daily check for each component, and an optional install inside a window
  (04:00-05:00 router time by default) with a health check and a return to the previous build. It
  never runs during a Safe Test or an Apply; sing-box is offered for review, never installed by itself.
- **DNS: optional daily switch to the fastest encrypted resolver** with the same filtering (it must be
  20% faster), staged for Review & Apply, and a warning when the default resolver fails three
  measurements in a row while others answer.
- **Subscriptions** remember which entries they brought; a refresh can remove servers the provider
  dropped (kept while a list or group uses them), filter by name or regular expression, and shows
  the provider's traffic and expiry lines instead of importing them. New servers join the group chosen
  at import.
- **Imports:** vless, trojan and vmess links with the XHTTP transport (used on the sing-box-extended
  core; kept switched off with the reason on vanilla sing-box), and hysteria2 `fm=` (salamander and
  packet-size masks). A switch to block QUIC so browsers fall back to TCP.
- **The sing-box-extended fork** is recognised, updated from its own releases and never replaced by
  upstream without a confirm. Installs are sized by the real binary, about half the space they asked
  for before.
- **Panel:** search, state filters with counts, multi-select and batch actions with undo on
  Connections and Routing; deleting a list can be undone for 10 seconds; keyboard navigation in the
  connections list ("/" searches, arrows move, Delete deletes the selection); an Automation block in
  Settings; Telegram alerts for component updates and for changes left unapplied for a day.

### Changed
- **Safe Test is commit-confirmed.** When the test window ends without Keep & Save the router rolls
  back, healthy or not. The banner counts down and offers Extend (up to three windows) and Roll back
  now, and stays on every page and after a reload.
- **Review & Apply lists every saved but unapplied change**, DNS settings included, each with its own
  Undo; the header button shows how many there are. A new WayHop build that would generate a
  different configuration shows one "WayHop update" row, and one Apply puts it in use. An Apply leaves
  a core whose configuration did not change running.
- **Exit groups keep their choice.** A fastest group no longer flips between two near-equal exits on
  every Apply and restart; the current member is left only after a set number of failed checks
  (default 3) or at once when its link is down. "In order" groups on the sing-box core now keep the
  operator's order instead of picking the fastest, return to the first member after 5 minutes and
  write each switch to the journal.
- **"Failover" is now "Exit groups"**, and a tunnel's own underlay moved to "Path to server" on its
  connection card. Every page answers its main question on the first screen; an exit's state is worded
  the same everywhere (switched off by you, not working and why, checking, working), and a list whose
  exit cannot work turns the Dashboard amber.
- **The panel loads less.** Each page's strings load with the page, and every file URL carries the
  build, so a new build never runs with a stale script or dictionary. The Russian translation is
  complete.

### Security
- **A client without a session can no longer run the router out of memory.** Requests for files the
  panel does not have each left an entry behind, up to a megabyte a request. Nothing is kept for a
  missing file, request headers are limited to 32 KiB, and the panel holds at most 64 connections
  from one address and 512 in all.
- **A stalled login no longer blocks everyone else's.** A connection that sent half a login and
  stopped held the lock that logins, the first-run setup and the password change share.
- **The request log cannot be written into from outside.** A percent-encoded newline in a request
  path started a log line of the sender's choosing; paths are logged escaped and cut at 256 bytes.
- **A Settings save checks the paths it changes.** The core config must stay a `.json` file inside
  WayHop's own directory, and the core binary must be a sing-box executable: the daemon writes the
  one and runs the other as root, and any path was accepted. The data directory is no longer
  changed from the panel.

### Fixed
- **Imports refuse what is not a connection.** A sing-box config's outbound with no server was
  stored and then failed every Apply until it was deleted by hand. Share links, Clash lists and
  sing-box configs now refuse an entry with no server, with `0.0.0.0` or a bare number for one (a
  provider's "Expires" and "Traffic" lines), or with no uuid or password, each with its reason.
- **A password with a colon is kept whole** in `trojan://` and `anytls://` links. A VMess port that
  is not a number is an error instead of 443. One unreadable entry of a Clash list no longer
  discards the list. TCP with an HTTP header (`headerType=http`) imports as the http transport.
- **A subscription refresh says what it left out.** A scheduled refresh that imported something
  said nothing about the lines it refused; the count and the first reason are in the log and on the
  Settings card. A download that breaks off is an error in the manual import too.
- **A config imported from another router keeps this router's panel address and paths.** The other
  router's listen address was stored, and the daemon could not start on it. A Settings save refuses
  a panel address the router does not hold.
- **"Update WayHop" installs only a newer release**, and a release candidate is older than its
  release (a build on `-rc1` was told it was up to date when the release came out).
- **An engine update that the core does not start with is rolled back.** The previous binary is
  kept until the core has restarted and is put back if it does not.
- **A group steered by the router's own routing table** no longer moves to a member that the last
  probe found dead when a probe cycle runs out of time, and the core's own election of such a group
  is no longer logged, or alerted, as a switch.
- **Telegram bot:** one chat that Telegram is rate-limiting no longer holds back the other chats'
  alerts (its own arrive as a summary afterwards); a group cannot occupy every handler; in a group
  only an owner changes the alert switches, the language and the mute; settings presses no longer
  rewrite the config file each time; an Apply started from Telegram survives a restart of the bot.
- **Scheduled backups are written when something changed**, not every interval, and `keep_n` is
  bounded at 100. A backup restore that fails part-way puts the profile back, and a restore writes
  the lists' contents at once.
- **An Apply no longer fails when a downloaded list crosses a size step.** A kernel set is sized from
  its member count, and a feed that grew or shrank past a power of two made the whole Apply fail on
  KeeneticOS; such a set is now rebuilt under a temporary name and swapped in.
- **A tunnel that did not come back after a power cut is reported as down**, and its recovery is told.
  Only connections added or switched on while the daemon runs keep the quiet first reading.
- **Connections WayHop created for its own endpoints** on KeeneticOS are no longer listed as the
  router's tunnels on the Connections page and cannot be adopted as exits.
- **Health, exit probes, speed tests, diagnostics, Review and the Telegram bot** read the plane the
  router actually runs: on a router without a core they no longer report sing-box results, and a
  group the kernel carries is measured through its member in use.
- **Component update state survives a reboot on OpenWrt**, and an update made by an earlier build is
  no longer announced again. Settings no longer counts as changed while it loads.

## [0.5.12] — 2026-11-26

### Fixed
- **Exits are measured again when many of them are dead.** One health check had 10 seconds for all
  exits, eight at a time, and a dead exit used 5 of them. With more than 16 dead exits (a
  subscription whose provider rotated its servers, or a network that blocks most of them) the check
  ended with nothing recorded: every exit stayed at "checking", failover saw no change, and the
  "Local network problem" notice stayed up until a restart. Each exit's check now has its own time
  limit and every answer is recorded.
- **Dead exits no longer hold up the health check.** An exit that failed three checks in a row is
  asked again in its turn, eight per check, while the others are asked every time, so a check takes
  about one timeout whatever the list holds. Checks that fail while the local network is down do not
  count, so the working exits are asked the moment it comes back.

## [0.5.11] — 2026-11-24

**Upgrading: press Review & Apply once after the update.** In fast mode, on OpenWrt and Keenetic alike, the same
one Apply is what turns on the fast-mode changes below; until then the router keeps the fast plane it had.

### Security
- **A server WayHop sets up checks the sing-box it installs.** The VPS install and update scripts
  fetched sing-box through mirrors, some over plain HTTP, and installed it as root unchecked. They
  now need its published SHA-256 and refuse a download that does not match; server mirrors are
  HTTPS only.
- **Root's working directories in /tmp must be root's own.** WayHop unpacks and runs binaries in
  `/tmp/wayhop`, and the installers keep their rollback copy in `/tmp/wayhop-upgrade.<pid>`. A local
  process that made either directory first could swap what root ran or deleted. A directory that is
  a link, another user's or writable by others is now refused, with the path to remove.
- **AmneziaWG I1-I5 values that crash older kernel modules are refused.** Before module
  3.1.20261113 a negative tag length, or tags summing past 65535 bytes, corrupted kernel memory on
  the router instead of being refused. WayHop now refuses both at save, import and Apply.
- **Update mirror addresses no longer leak.** A mirror prefix can carry an access token. Download
  errors shown in the panel and written to the log no longer print it, and the shareable config
  export keeps only each mirror's scheme and host; importing such an export keeps the mirrors the
  router already has.
- **A bad answer from a provider can no longer stop the daemon.** The background loops that parse
  subscriptions, rule lists and DNS data now log a panic and start again a minute later instead of
  taking the whole process down.

### Added
- **Fast mode routes domain lists on OpenWrt.** Until now fast mode left sing-box out by giving up
  lists of names. Now the router's dnsmasq puts the addresses it resolves for a list's names into
  nftables sets, and the kernel routes them like the list's own addresses, with the same tunnel and
  precedence. General traffic never enters sing-box; only lists that need it (a proxy connection, a
  sing-box endpoint) keep a TUN, and only their destinations reach it. Remote rule-sets are read with
  the installed core into RAM. It needs `dnsmasq-full`, and Review gives the command to install it.
  What the kernel cannot express (keyword and regex matchers, a kill switch over names) is refused in
  Review rather than dropped. Names are matched with their subdomains, so an exact name widens to a
  suffix, and Review says so.
- **Large lists become kernel routes in fast mode (OpenWrt).** A list with more than 256 prefixes at
  one tunnel or block now lives in a routing table of its own instead of an nftables set, which made
  every resolved address cost dnsmasq a quarter of a second. Precedence is unchanged.
- **Fast mode makes devices use the router's DNS.** With domain lists in fast mode, LAN DNS sent
  elsewhere is redirected to the router, and DNS over TLS (port 853) from the LAN is refused so phones
  fall back to plain DNS. On Keenetic forwarded IPv6 DNS is refused too, so clients fall back to IPv4.
  The router's own lookups are untouched. `fast_dns_enforce: false` turns it off, with a Review
  warning. DNS over HTTPS cannot be closed by port.
- **Fast mode watches dnsmasq.** Before a restart the new configuration is tested; after it dnsmasq
  must answer, or the previous file goes back and the Apply step fails. For a minute after an install
  DNS is checked every five seconds, and a silent dnsmasq gets the previous working file back, with
  bounded retries and a Diagnostics failure. On Keenetic, if dnsmasq stays silent for three minutes,
  DNS enforcement is suspended (lists keep routing) until it answers again; a reboot clears it.
- **Fast mode on Keenetic catches up with OpenWrt.** Addresses dnsmasq resolves for a list go into
  sets of their own whose entries live six hours and are renewed by every new connection, so active
  sites keep their route. Connections opened before an address entered a set are reset, so they
  reconnect through the list's tunnel, and the sets are warmed after a change and at start. Review and
  Diagnostics show the sets, their counts, the reset count and dnsmasq's health. Remote and proxy lists
  keep the compatibility routing they had.
- **Fastest tunnel per routing list.** A list with two or more tunnels can pick, while it runs, the
  fastest working one by handshakes to its own destinations, on KeeneticOS and OpenWrt. The list panel
  shows tunnels against targets, lets you probe now, pin a tunnel for a while or exclude one, and keeps
  a journal of switches. When all are down the list goes to the provider (the default), blocks, or
  stays on its last tunnel; a kill-switched list blocks.
- **Speed measurement for tunnels.** Connections and Failover show download speed beside latency, and
  a tunnel, group or list can be measured on demand. A measurement keeps nothing it downloads, stays
  inside a monthly budget, and can run on an opt-in schedule only while the router is idle. Groups and
  fastest lists can be elected by latency, speed or both.
- **Keenetic: AmneziaWG 3.1 tunnels on KeeneticOS 5.2, and Replace tunnel.** WayHop writes the 3.1
  settings the router's own AmneziaWG takes from firmware 5.2. A connection can be pointed at another
  router tunnel with Replace tunnel, folding a duplicate record into it. Deleting a failover group or
  list that others use offers to replace, detach or send them straight to the provider instead of
  blocking, and the exit and Download via of several lists can be changed at once.

### Changed
- **A tunnel list wins shared addresses over a direct list.** Lists now apply weakest first: direct,
  tunnels, kill-switched tunnels, blocks. A direct domain list can no longer pull a shared CDN address
  out of a tunnel list. Review lists such overlaps with the list that wins them, and refuses a kill
  switch that would lose addresses this way.
- **Kernel-routed failover groups follow their type.** A group's table used to follow the first
  member the monitor called alive, so an automatic group stayed on its first member. Now an automatic
  group takes the fastest working member, a fallback group the first working one, and a manual group
  your pick. The Failover page names the member in use.
- **The kill switch holds through Apply and reboot.** Its blocking routes go in before the new rules,
  a new plane replaces the old one without a gap, and at boot listed destinations are held until
  WayHop has filled them in. On OpenWrt the kill switch has its own table, loaded before the network
  comes up and kept through a rollback. A kill-switched list may not use direct DNS, and Review refuses
  setups the kill switch cannot hold (on KeeneticOS, a kill-switched list limited to some devices).
- **Fewer flash writes.** List feed caches moved out of the profile into their own file, written at
  most once a day when changed; the applied state is kept as small content-addressed pieces, so a
  status change writes about 2 KB instead of megabytes; an unchanged file is never rewritten.
- **Hardware flow offload in fast mode is flagged as experimental on OpenWrt** in Review.
- **The OpenWrt AmneziaWG kernel module is 3.1.20261113-02.** Its package version reads
  `3.1.20261113.02`, since apk and opkg versions cannot carry the hyphen.

### Fixed
- **Keenetic: an address removed from a list stops taking its tunnel.** An edit only ever added to
  the router's sets, so a removed range kept its route; the Apply now deletes what it no longer
  needs. A refused `ip rule` no longer passes the Apply unseen, and a rule that combines an address
  with a domain or port is no longer routed by its address alone.
- **A scripted Apply is no longer cut off after two minutes.** A request without a body got a read
  deadline that, when it fired, cancelled the request and rolled the Apply back.
- **The panel keeps what you typed.** Cancelling "leave without saving", editing while Settings
  saves, switching Add connection tabs and deleting a DNS rule no longer lose or bring back edits, and
  the Host allow-list hint now says what the server does.

## [0.5.10] — 2026-11-11

**Upgrading on OpenWrt: press Review & Apply once after the update.** 0.5.10 draws the routing plane
differently, and the plane stored by an earlier version does not pass its check until it is applied
again. Until then the installed plane keeps working, but after a reboot the router would come up
without it, and listed traffic would go direct.

### Security
- **First-run setup is open only for 30 minutes after start, or from the router itself.** Until a
  password was set, any device on the LAN could choose one, or switch the password off for good, with
  a single request. Now the setup screen accepts a choice only in the first 30 minutes after the
  daemon starts, or from the router itself (an SSH tunnel to it); afterwards it says to restart
  WayHop or reboot the router to reopen it. Once "no password" is chosen, changing it needs a session.
- **Logins are limited router-wide.** Besides the per-address limit, after 20 failed logins from any
  mix of addresses within ten minutes every further attempt waits two seconds, and IPv6 clients are
  counted per /64, so rotating addresses no longer buys more guesses.
- **A manual list entry with a control character is refused.** On KeeneticOS manual entries are
  written into dnsmasq's configuration, where a line break inside one added a configuration line
  nobody reviewed (an upstream resolver, say).
- **Subscription and feed downloads refuse the router's own addresses.** A source URL pointing at one
  of the router's interface addresses is no longer fetched.
- **The OpenWrt apk package installs its files as root's.** Every file it installed was owned by
  nobody, including the init script and the binary root runs, so any process running as nobody could
  rewrite them and gain root. Packing now runs as root in its sealed container and refuses to run
  otherwise. An existing install is corrected by the next package update.
- **Built with Go 1.26.11.** It fixes GO-2026-6859 (CVE-2026-97054), a race in `net/http` through
  which a crafted request could crash an HTTP/1 server, the panel's included.

### Added
- **DNS privacy check.** A unique test lookup shows in the connection table which way DNS really
  leaves, so the page says who can read lookups from a measurement: the provider, the VPN exit and
  the resolver, or the resolver alone. Warnings and options follow from that, and every option opens
  the control that fixes it, already filled in.
- **Are these resolvers real?** Each resolver is checked on each way out by what only it can do: its
  operator's fingerprint, DNSSEC, NXDOMAIN, one answer per question, a certificate proof for popular
  names, and a decoy address where nothing serves DNS. Silence and failures the router could cause
  itself read as "cannot tell", never as forged. Popular blocked names are not sent past the provider
  unless asked.
- **Encrypted DNS quick list.** Nineteen resolvers measured through a chosen way out, fastest first,
  DoH and DoT separately, with the certificate verified and a real answer read. Use it with one
  dialog, and a strip shows what is left before devices use it. No operator a state owns, funds or has
  a way to read is offered, here or in the add-resolver presets: Yandex, AliDNS, DNSPod, DNS4EU and
  Shecan are gone, and an address can still be typed by hand.
- **Encrypted resolvers can answer clients.** A new switch gives sing-box a loopback DNS inbound for
  dnsmasq to forward to. Off, the generated config does not change by one byte. Resolver names reach
  sing-box through `tls.server_name`, so a pinned address works when its certificate holds only a name.
- **Client DNS through tunnels, from the panel (Keenetic).** The DNS page now edits the upstream chain
  of the dnsmasq that answers your devices, and a row can be bound to a connection or failover group
  (`server=IP@iface`). The chain replaces the upstreams in `/opt/etc/dnsmasq.conf`, which are kept as
  comments, instead of landing behind them. Each change is reviewed, each tunnel row is tried through
  a throwaway dnsmasq, and the old files go back if dnsmasq stops answering; Restore original undoes
  it. If a bound tunnel is deleted and recreated, WayHop restarts dnsmasq, which would otherwise never
  use it again. The router's own lookups keep using `/etc/resolv.conf`.
- **The DNS page says who answers your devices.** It now opens with the program holding port 53 and
  where its lookups go first, and says that the profile's resolvers and rules, Secure defaults
  included, serve only sing-box's own lookups when dnsmasq holds the port.
- **TLS 1.0-1.2 cipher-suite links.** VLESS and VMess links now preserve `cs=`, and sing-box configs
  preserve `cipher_suites`, through import, re-import, generation and export. The option is emitted
  only for the standard Go TLS client, never for uTLS or Reality; TLS 1.3 suites remain Go's defaults.

### Changed
- **The panel loads faster.** Its files are served without code comments, so the first visit moves
  about a quarter less (278 to 204 KB compressed); the page draws before its first requests answer;
  the routing-list status no longer downloads every rule set to report it; and a folded live
  connections table is no longer rebuilt every five seconds.
- **Importing a link is one click.** After a link is read, Save sits at the top; the form for
  changing what was read is folded under Advanced and opens by itself when something needs a fix.
- **A new routing list starts with its own entries.** The feed, scope and download fields moved under
  Advanced (open when one is set), and a list with only manual entries shows no download choice.
- **Plainer panel.** Speeds are in bits per second everywhere, dates follow the panel's language, the
  phone menu closes when you pick a page, page heads are one sentence and a row of actions, Escape
  closes the dialog in front, and the dashboard no longer says "protected" while devices go direct or
  the tunnel is down. The Russian panel gained more than 260 translations and lost its jargon;
  Simplified Chinese covers the whole current panel.

### Fixed
- **Two router tunnels sharing a key no longer swap connections.** Interfaces built from one
  private key share a public key, and an adopted connection matched by that key first moved to
  whichever such tunnel the router listed first, silently, on any page that listed the tunnels; the
  next Apply then sent its lists through the other tunnel. A connection now keeps its own interface
  while it is there; the key alone follows a renamed tunnel only when exactly one tunnel has it.
- **An adopted router tunnel can be edited again.** Saving one asked for the private key of the
  protocol it was discovered with, which such a connection never has, so its interface or endpoint
  could not be changed from the panel.
- **A missing tunnel no longer takes the whole routing plane down.** When an Apply found a tunnel
  device not there yet, it rolled back everything, kill switch included; now that one route is
  skipped and put back once the device appears.
- **Startup keeps trying to restore the applied configuration.** A converge that failed at boot was
  not retried until the next Apply; it now tries again after one and two minutes and then every five.
- **Closing the browser tab no longer cuts an Apply short.** A started Apply runs to its end (up to
  ten minutes) instead of stopping halfway when the page goes away.
- **Device-scoped lists route in hybrid mode.** An IP list limited to some devices and sent to a
  tunnel the kernel carries was dropped from sing-box but still captured by its TUN, so those devices'
  TCP to the listed addresses followed the default route. Such lists now stay in sing-box.
- **Private ranges a list names go through its connection.** 10.0.0.0/8, 172.16.0.0/12,
  192.168.0.0/16 and fc00::/7 were pinned to the main table ahead of the list rules, so a list that
  named one of them sent it out through the provider. A range a list names now reaches the list's
  tunnel, while the router's own LAN routes still win; unlisted private space is unchanged.
- **The kill switch stays in place during a repeated Apply (OpenWrt).** Re-applying deleted every
  WayHop rule and route, the kill switch's blocking route included, before adding them back; rules and
  routes are now installed first and stale ones removed after.
- **IPv6 of a list whose tunnel has no IPv6 is refused instead of leaking.** Such a list's IPv6 table
  stayed empty, so its marked IPv6 left by whatever held the IPv6 default route; the table now answers
  "unreachable", and devices fall back to IPv4 through the list's own tunnel.
- **A sing-box stuck at full CPU now gets restarted.** On sing-box 1.13 a burst of route changes can
  overflow the core's route monitor, after which it spins for good: most of a CPU core gone until
  someone restarts it, with nothing else looking wrong and nothing in any log. The watchdog now checks
  once a minute, and when the core stays busy for about four minutes with an overflowed route monitor
  it is not reading, it restarts the core, at most once in 30 minutes. It says so in the system log,
  through the watchdog's notification URL when one is set, and as `wedge_restarts` in `/api/watchdog`
  and the support bundle. sing-box 1.14 keeps reading after the same overflow and is not affected.
- **List feeds follow "Download via".** CIDR and domain feeds, their name lookups and the Routing
  page's source check ignored it and went over the provider, which saw a router fetch antifilter on
  every refresh. They now use a socket bound to that connection's link. **If it is down the list keeps
  what it has and is asked again at the next hourly tick; it never falls to the provider.** A failover
  group ending in `direct` is how to ask for that fallback. A proxy connection has no link to bind to,
  so its feeds stay on the provider's path, and the Routing page says so. A list with no choice of its
  own follows the Rule-set download route.
- **Keenetic: fast and hybrid routing use the tunnel NDM created.** A list routed through an
  AmneziaWG connection that KeeneticOS runs itself (`interface WireguardN`, device `nwgN`) had its
  table seeded with the `wr_` device WayHop's own engine would have created, which does not exist
  there, so the list's traffic went out through the provider (or nowhere, under a kill switch) while
  the check still passed. The kernel plane, the list failover, the component downloader, the LAN
  prefix filter, the DNS page and check, the encrypted-DNS quick list and the Telegram bot's group view
  now name `nwgN`. Health checks and the compatibility core reach such a tunnel through `nwgN` too.
- **Keenetic: the check after Apply reads a tunnel's peer settings where the router prints them.** A
  peer's endpoint, keepalive, allowed IPs and `connect` must now appear inside that peer's group in
  the running configuration; one printed after the group closed, or only under another peer, used to
  pass. An AmneziaWG 2.0 I1-I5 value holding a quote or a control character is refused when the
  tunnel is written.
- **Keenetic rollback.** A committed interface whose slot now has a different public key is left out
  of the rollback, so a replacement tunnel is not removed; a native Test revision is rolled back after
  a reboot instead of being discarded.
- **OpenWrt rollback and native interfaces.** Committed kernel teardown commands join the rollback,
  so stale `ip rule` entries left by an earlier configuration are retired. When the router-native plan
  cannot carry a configuration, Apply now stops and names each native interface with its connection
  instead of running everything through sing-box and losing track of them; moving AmneziaWG from
  WayHop's engine to the router's own is refused only when it would actually happen.
- **The Keep & Save banner goes away.** On a slow link a status request sent before Keep & Save could
  answer after it and bring the "applied live (not saved)" banner back for good.
- **Smaller fixes.** A profile restore of `null` no longer erases the profile; an API body with more
  than one JSON value and a group probe interval under five seconds are refused; native DNS on OpenWrt
  reads the WAN's servers from dnsmasq's resolv file; the review warns before sing-box fails over a
  taken DNS port; re-import names the WireGuard settings it cleared and keeps TLS cipher suites.

## [0.5.9] — 2026-10-31

### Added
- **Certificate pinning on TLS connections.** A connection can now accept its server only when the
  server's certificate matches a pin, instead of checking the certificate's chain and name: the way
  to reach a server with a self-signed certificate without turning certificate checks off. The
  connection form takes the pins of VLESS, VMess, Trojan, AnyTLS, Hysteria2 and TUIC connections
  (the SHA-256 of the server's whole certificate: 64 hex digits, colons allowed, or padded base64;
  several separated by commas or spaces), and saving refuses one that is not a SHA-256 hash; the
  field is hidden under Reality, which uses no pin. Share links bring them in and sharing writes them
  back: Hysteria2's `pinSHA256`, and `pcs=` on VLESS, VMess, Trojan, AnyTLS, TUIC and Hysteria2 links
  as Xray and v2rayN write them; so do the `fingerprint` of a Clash or mihomo proxy (a pin, not a
  browser fingerprint, which is `client-fingerprint`) and the `certificate_sha256` and
  `certificate_public_key_sha256` of a sing-box config. sing-box checks a whole-certificate pin from
  1.15 and a public-key pin from 1.13; an older core would refuse the whole configuration over them,
  so there they are left out and nothing else changes: a connection that checks certificates still
  does, and refuses a self-signed server, while one whose link turned checks off still accepts any
  certificate. The Apply review and the connection check say so. Where the pin is applied it takes
  the place of "insecure", and of the chain check: with Hysteria's `pinSHA256` and certificate checks
  on, Hysteria checks both, while sing-box accepts a certificate that matches the pin even once it
  has expired, which the Apply review says. sing-box compares a pin with the server's own
  certificate only, while Xray's `pcs=` and mihomo's `fingerprint` also accept a CA's, and it checks
  the certificate against the SNI, while a link's `vcn=` names another name to check; the Apply
  review says when either can make a connection fail, and when a Reality connection carries pins it
  does not use. A public-key pin has no share-link form, so a connection whose only pin is one, with
  certificate checks off, is not shared: the link would accept any certificate, and the export says
  so instead. A Hysteria2 pin imported before this release is applied too; one that is not a
  SHA-256 hash is ignored, and the Apply review asks for it to be entered again.
- **DNS through an OpenVPN or OpenConnect connection's own resolvers.** A company VPN usually tells
  its clients which DNS servers answer its private names (intranet hosts, internal domains), and
  those servers can only be reached through the VPN. The DNS page now has two resolver types for
  that, one per protocol: pick the connection, then send the VPN's domains to it with a DNS rule.
  The lookup goes through that connection's tunnel to whatever its server pushes. Two switches
  decide the rest: whether names outside the VPN's own domains are answered too (a VPN that pushes
  servers but no domains needs it, or every lookup sent there comes back "no such name"), and
  whether a short name such as `intranet` is completed with the VPN's search domains. While the
  connection is down these lookups get "no such name"; they do not fall back to another resolver.
  Such a resolver cannot answer the names no rule matches (as the default resolver, or as the first
  one when the default is left out), cannot bootstrap another one, and a connection takes one of
  them; saving refuses each of these, because the proxy core accepts them at its check and then
  refuses to start or answers every lookup with "no such name". Deleting or switching off the
  connection offers to switch the resolver and its rules off with it, and changing the
  connection's protocol is refused while the resolver uses it. They need sing-box 1.14 or newer,
  like the OpenVPN and OpenConnect connections they use.
- **QUIC packet size on Hysteria2 and TUIC connections.** On PPPoE, LTE or a VPN inside a VPN,
  large UDP packets can vanish without any error. QUIC raises its packet size by probing the path,
  and on such a link it can settle on a size the path then drops, so the connection starts and
  then stalls. The connection form now has two settings for these two protocols: the size QUIC
  starts at and never goes below (1200 to 1452 bytes; unset, it starts at 1280), and a switch that
  turns probing off so packets stay at that size. Saving refuses a size outside that range. They
  need sing-box 1.14 or newer. An older core would refuse the whole configuration over them, so
  there they are left out, the connection comes up as before, and the Apply review and the
  connection check say so. On Hysteria2 the starting size applies only with "No Chrome QUIC
  fingerprint" on, because the Chrome handshake brings its own size; the form and the Apply review
  say so, and turning probing off works either way. sing-box configs bring both settings with them;
  a size there outside the range comes in as the size the proxy core actually used. Clash and
  mihomo configs bring a TUIC connection's `disable-mtu-discovery`. Share links have no such
  parameters, so they neither bring nor carry them.
- **Multiplex on VLESS, VMess, Trojan and Shadowsocks connections.** A connection can now carry
  many connections over a few to its server (sing-box's multiplex, the sing-mux protocol), which
  saves a handshake per connection and can hide how many there are. The connection form has a
  Multiplex section on these four protocols: the protocol (h2mux, smux or yamux), how many
  connections and streams, padding, and TCP Brutal with its upload and download rates. It starts
  at 4 connections of at least 4 streams; without that, only an idle connection is reused. The
  server needs multiplex switched on in its sing-box inbound, or mihomo, which always takes it;
  Xray, 3x-ui and Marzban servers drop every connection, and the form says so. TCP Brutal holds
  one connection, so the form hides the pool while it is on, and it needs Linux, the tcp-brutal
  kernel module and Brutal switched on at the server. Clash and mihomo configs bring their `smux:`
  settings with them and sing-box configs their `multiplex` block; what sing-box cannot carry
  (`only-tcp`, multiplex on Hysteria2 and the other protocols without it) is listed when the
  subscription is previewed. Share links neither bring nor carry multiplex: Hiddify adds its
  `muxtype` parameters to a link only for an Xray server, which would drop every connection.
  Saving refuses a setting the proxy core would fail on. One that arrives another way (a restored
  backup) is left out of the configuration and named in the Apply review, as is multiplex on
  Shadowsocks with UDP over TCP, where sing-box never uses it. Servers made with Set up Server now
  accept multiplexed connections, and still accept connections without it.
- **A device ID (HWID) for subscriptions with a device limit.** Provider panels such as Remnawave
  can limit how many devices use one subscription; with that limit on, a download that carries no
  device ID gets "404 Not Found", so WayHop could not fetch such a subscription at all. The
  Subscription tab now has an HWID choice: off (as before), generated, or your own. A generated ID
  is 16 random hex digits, made once and kept: it is not taken from the router's serial number or
  MAC address, and it never changes on its own, because a new ID would take another device slot.
  Switching to off or to your own ID and back to generated brings the same ID back. Your own ID
  must be 10 to 64 letters, digits, `=` or `-`; anything else is refused, since the provider would
  ignore it. The import and the scheduled refresh both send it as `x-hwid`, with the router
  platform (KeeneticOS, OpenWrt or Linux) as `x-device-os`; the firmware version and the router
  model are not sent, and neither header follows a redirect to another host. A new choice takes
  effect only with a download that succeeds, so a failed one leaves the refresh asking as before.
  A "404 Not Found" to a download without an ID now says that a device limit may be the reason.
  The settings export masks the IDs unless "Include secrets" is ticked. The full backup always
  carries them, so restoring it on a reflashed router brings them back and the router is still
  the same device to the provider; a backup without them leaves the current ones as they are.
- **Telegram bridge on the router: Telegram without a tunnel.** The router can run
  tg-ws-proxy-rs (MIT), a local MTProto proxy on its LAN address. A phone or desktop on the LAN
  adds it as a Telegram proxy (a `tg://proxy` link with the LAN address, the port and the
  secret). The bridge reads the data center from each client's obfuscated handshake and carries
  the connection over WebSocket and TLS to Telegram's own web domains, or through a Cloudflare
  domain or Worker of your own, so Telegram works where its servers are blocked. Its connections
  leave the router like the router's own: by the main table unless your routing sends them
  elsewhere. Install it on the Components page ("Telegram bridge (tg-ws-proxy-rs)": the static
  musl build for the router's CPU, the soft-float one on ARMv7, never the UPX one, checked against
  GitHub's digest and the release's own SHA256SUMS). It listens only on the LAN bridge's address
  (`br-lan` on OpenWrt, `br0` on KeeneticOS), never on all interfaces, refuses to start where
  that address is public, and runs as uid/gid 65531, not root, with no supplementary groups; the
  secret reaches it through its environment, not its command line. It dies with the daemon however
  the daemon ends, and a daemon that starts ends any bridge an earlier one left running (on or off),
  so turning it off or making a new secret always reaches the process that serves the old one. Turning it on generates a 32-hex secret, kept in the config
  and masked in a shared export; the default port is 1443, and WayHop's own ports and ports below
  1024 are refused (a reset to defaults whose ports land on the bridge's turns the bridge off). A save takes effect at once, not through Apply: the bridge routes nothing, so
  there is nothing for the fail-safe window to roll back. It starts with the daemon, is restarted
  with backoff when it exits, and the review says when it is on but not installed, keeps exiting
  (with the reason it printed, e.g. a port another program holds), or listens on a network the
  router's default route also leaves by. Settings → Telegram bridge, next to the Telegram bot,
  says whether it runs (or is not installed, with a link to Components, or why it stopped, or that
  it keeps exiting, with how it last ended) and
  opens a dialog with the switch, the port, the optional Cloudflare domain and Worker, and New
  secret, which asks first because every device then needs the new link. While it runs, the
  dialog shows the `tg://proxy` link with Copy and a QR code; the secret appears only inside that
  link, never as a field of its own. The bridge's row on the Components page is shown whatever
  the router runs, with one-click Install. (API: `GET`/`PUT /api/telegram-bridge`, which return
  the link, its QR code, the listen address, the last error and `crash_loop`.)
- **Override the sing-box config WayHop generates.** A core override is JSON saved with the
  settings: a merge patch (RFC 7396 - objects merge, `null` deletes a key, anything else, a list
  included, replaces) plus a `prepend` object whose lists go in front of the generated
  `outbounds`, `route.rules`, `dns.rules` and `dns.servers`, e.g.
  `{"log":{"level":"info"},"prepend":{"route.rules":[{"domain_suffix":["example.org"],"outbound":"direct"}]}}`.
  Prepended route rules go ahead of the profile's rules and lists but after WayHop's own guards
  (the service check's probe rules, the TUN's sniff, and the bypass that keeps each tunnel's own
  server traffic out of the tunnels), so a domain rule needs no sniff of its own.
  It is applied last, to every core config WayHop writes, the preview included; a malformed
  override (not an object, over 64 KiB, an unknown prepend path, a prepend the patch would
  discard) is refused at save. On KeeneticOS the devices NDM routes into are not the override's
  to change: each connection's wrtunN TUN, its local SOCKS inbound and its route rule are put
  back after it, and an override that cannot keep them (a TUN of its own that routes, say) is
  refused at Apply. Apply checks the result with `sing-box check` inside the fail-safe window, and
  the review says the override is active and which keys it touches, names any listener it opens
  beyond loopback (inbounds and services), and warns when it takes what WayHop runs the core
  through - the Clash API, the probe inbound, the generated inbounds or route rules - naming
  what stops working. A shared config export masks it, since a prepended outbound carries a
  server's credentials. Edited in Settings -> Proxy core -> Core override (JSON); an override the
  daemon cannot read is refused on save with the reason. (API: `core_override` in `PUT /api/config`.)
- **Send a routing list to one of the Keenetic's own access policies.** The Routing page's exit
  picker lists them by their description ("⌂ VPN · Keenetic access policy"); saved, the exit is
  `ndm-policy:<name>`, e.g. `ndm-policy:Policy1`: the kernel
  plane marks the list's destinations with that policy's own mark, so KeeneticOS routes them by the
  policy - its connection failover, fail-back and its drop when nothing the policy allows is up - and
  WayHop installs no routing table of its own for it. With the proxy core in the path, the core's
  connections for the list carry the same mark. Only the policy's name is saved; its mark is read
  from the router at every Apply, and a list sent to a policy the router no longer has, or on a
  router that is not KeeneticOS, blocks Apply with the list named. A connection keeps its policy
  when its destination later leaves the list (a domain's address expiring), and should the policy
  disappear from the router between Applies its traffic is dropped, not sent to the internet
  connection. Rules cannot use a policy yet.
  (API: `GET /api/keenetic/policies`.)
- **Import routing lists you already keep.** Routing -> Import shows this Keenetic's own
  `object-group fqdn` lists (names and prefixes, and the interface the router routed each by), or
  reads a pasted HydraRoute Neo `domain.conf` or `ip.list`, one list per target; tick the ones to
  bring over, pick the exit, and each becomes an ordinary routing list. Reading changes nothing on
  the router. What cannot be carried is counted with the reason: geosite and geoip tags, `.domain`
  names, disabled blocks, and prefixes no list should hold - the default route or a large share of
  the internet, private and CGNAT ranges, loopback, link-local and multicast. (API:
  `GET /api/routing/import/keenetic`, `POST /api/routing/import/hydraroute`.)
- **Routing presets that keep RU services on your own ISP.** For a router that sends everything
  through a tunnel, "RU services (keep on your ISP)" lists the banks, Mir and SBP, Gosuslugi, FNS,
  VK, MAX and Rutube (lite, ~480 names) or also Ozon, Wildberries, Yandex, Avito and the operators
  (standard, ~1.6k names), plus the standard tier's networks for apps that connect by address. They
  come from kyoresuas/ru-direct, rebuilt daily, need no proxy core and suggest Direct; on a router
  abroad, point them at the RU exit instead.
- **A routing preset for a router in Ukraine.** "UA inside (itdoginfo)" lists the domains blocked
  inside Ukraine, mostly Russian services (1555 names when added), refreshed weekly; its category is
  "UA-blocked (route abroad)".
- **Routing presets for Roblox and Google Meet calls by address.** "Roblox networks" is what
  Roblox's own ASN announces (IPv4 and IPv6; the file list it replaces missed three networks), and
  "Google Meet media" is Google's published Meet media ranges. Both are plain CIDR lists the
  router routes without a core, and both catch what the domain presets cannot: game and call
  traffic goes to raw UDP addresses, not to a name.
- **Set up Server can add an MTProto proxy for Telegram** (TCP 8449): telemt 3.5.15 from its static
  build, checked against the sha256 GitHub publishes before it is installed, fake-TLS imitating
  www.bing.com (a stranger is shown Bing's real certificate), its own user under systemd, the secret
  kept across re-runs. The result is a `tg://proxy` link for phones - Telegram on mobile data with no
  VPN app - handed back in the setup result and never imported as a connection. A telemt already
  on the server that WayHop did not install is left alone (the step stops and says so).
- **Restart the proxy core on a schedule.** Settings -> Reliability -> Scheduled core restart: a
  daily time in router time (`04:30`) or every N hours (`6h`); empty, the default, never. For a core
  that keeps running but degrades over days - the watchdog already restarts one that crashes. A
  restart drops every live connection, so it is opt-in; it is skipped while an Apply runs or with
  routing switched off, and a failed one is alerted.
- **ByeDPI as an exit.** Add connection -> ByeDPI runs ByeDPI's `ciadpi` on the router as a local
  proxy that reshapes the start of each connection so DPI cannot read the site name; send a routing
  list to it like to any other exit. Its strategy is ciadpi's own flags (three upstream presets in
  the form), checked on save. Install the ByeDPI component from Components (static builds for
  aarch64, ARMv7, MIPS and x86-64 from hufrea/byedpi). In tun and hybrid mode it runs as its own
  uid, which the TUN skips - without that its own connections came straight back into sing-box -
  and with none of the daemon's supplementary groups.
  OpenWrt only for now: on KeeneticOS WayHop does not start `ciadpi`, so a ByeDPI connection there
  can be saved only disabled, and the review blocks Apply on one stored enabled.
- **See which services work through which exit.** Diagnostics -> Run all checks has a row "Services
  through each exit": for the WAN and every tunnel and group, the country the internet places it in
  and whether ChatGPT, Claude and YouTube Premium work there. "Blocked" is only ever the service's
  own refusal; an exit that cannot be asked says why (not Applied since, core not running, interface
  not up). Tunnels sing-box carries are asked through a loopback-only port (17890 by default) that
  appears after the next Apply.
- **Connections follow a route change.** The kernel plane keeps each connection on the exit it
  started on, so after moving a list to another tunnel (or removing one) a call or a QUIC session
  stayed on the old route, or on none, until it ended. Apply, Roll back, the fail-safe and switching
  routing off or on now drop the connections the new plan would route elsewhere, so they reconnect on
  the new route. Only what the plan can prove moved is touched: devices outside a list's scope,
  addresses added by the resolver, private destinations, tunnel servers and the router's own
  connections are left alone, and one change touches at most 4096. Needs the kernel's conntrack
  netlink: built into KeeneticOS; on OpenWrt the installer offers `kmod-nf-conntrack-netlink`, and
  without it connections keep their old route until they end, as before.
- **Choose the User-Agent a subscription is downloaded with.** Some provider panels pick the format
  by it (sing-box JSON for "sing-box", Clash YAML for "clash.meta") or refuse a client they do not know.
  It is set on the Subscription tab, kept with the subscription, and used by the scheduled refresh too.
- **Split the TLS handshake for a list routed direct.** A routing list going straight out can have
  the router fragment its TLS handshake, as TLS records or as TCP segments, against DPI that reads
  the site name there - for a blocked site that is still reachable directly, without a VPN. It works
  where the traffic passes through sing-box (tun or hybrid mode); the review says so when a list's
  traffic would not.
- **Set up Server can install AnyTLS** (TCP 8447, self-signed TLS, like Trojan) **and Snell v6**
  (TCP 8448, sing-box 1.14 on the server and the router), and imports the client each prints. AnyTLS
  pads the record pattern that shows a TLS connection carried inside another. A server whose
  existing sing-box is too old for the chosen one (1.12 for AnyTLS, 1.14 for Snell) is refused before
  anything is written, since an inbound type it does not know would stop every protocol on it.
- **OpenConnect (needs sing-box 1.14 or newer):** Cisco AnyConnect and ocserv, GlobalProtect,
  Fortinet, F5, Pulse and NC servers, set up in the connection form - user name and password, group,
  a TOTP secret, a pin for a server certificate no public CA signs, TLS only. A router cannot answer an
  interactive sign-in prompt, and the form says so.
- **An SSH server as an exit:** any VPS that takes an SSH login becomes an exit with nothing
  installed on it (sing-box's ssh outbound, 1.12 or newer). It carries TCP only: UDP sent to it -
  calls, games, DNS over UDP, QUIC (browsers fall back to TCP) - does not pass. The form says so, and
  the Apply review notes it, without holding Apply, when a rule, a routing list or a DNS server over
  UDP sends traffic to the exit. Set up in the connection form - the user
  (root when empty), a password or a pasted private key with its passphrase, the server's host keys
  one per line as `ssh-keyscan` prints them, an optional client version - or pasted as
  `ssh://user[:password]@host[:port]`, or read from a sing-box config. Without a host key sing-box
  accepts any server, so whoever can intercept the way to it can read the tunnel: the form says so,
  and the Apply review lists it as a privacy finding that holds nothing back. Only the pinned key
  types are offered in the handshake, since a server with both an ECDSA and an Ed25519 key otherwise
  answers with the one nobody pinned. What sing-box would refuse to load - a key that is not PEM, an
  encrypted PKCS#8 key, a passphrase missing or set for a key without one, a host key line that is
  malformed or cut short - is refused when saved, since it would stop every exit at Apply; so is a
  user name with a line break, which no server has. The algorithm limits sing-box 1.14
  added (`cipher`, `mac`, `kex_algorithm`, from an import or the API) are written only for a 1.14+
  core; on an older one they are left out and the review says so. Nothing is exported as a link: an
  `ssh://` URI cannot carry the key or the pinned host keys. The password, key and passphrase are
  masked in the change review like every other secret, and Diagnostics explains a host key that does
  not match, a refused login, and a server that does not allow port forwarding.
- **Encrypted Client Hello (ECH) on TLS connections.** ECH hides the real server name in the TLS
  handshake, so a firewall that reads it sees only the server's public cover name. VLESS, VMess,
  Trojan and AnyTLS can take the server's ECH config pasted into the connection form (base64, or the
  PEM block sing-box prints) or look it up in DNS (kept for the record's TTL); Hysteria 2 and TUIC
  take a pasted config only, since sing-box never runs the lookup over QUIC, and a link that asks
  them for the lookup is imported switched off with a request for the server's config. Share links
  bring it in (`ech=`, as Xray, v2rayN and Hysteria write it), and so do Clash / mihomo `ech-opts`
  and sing-box `tls.ech`; sharing a connection writes `ech=` back. A config that is not a real ECH
  config is refused when saved, because sing-box would load it and then fail every connection. Of
  the uTLS fingerprints only chrome and firefox can carry ECH (with the others every handshake
  fails), so a connection with ECH and another fingerprint is applied with chrome, and the Apply
  review says so. ECH cannot be combined with Reality: a Reality link that also carries `ech=` keeps
  it switched off, which the import and the connection form say. With a DNS lookup, the router's
  own DNS rules answer it, and a connection whose name has no ECH record fails instead of going out
  unencrypted; the Apply review warns about this, asks for an acknowledgement when the DNS server
  that answers is reached through the connection itself or a group holding it (as WayHop's secure
  DNS default is through the main exit), and says when that server is plain DNS, which sends the
  name ECH hides in the clear. A query server name needs sing-box 1.13 or newer, and a sing-box 1.12
  built with Go older than 1.24 has no ECH at all, so it is left out there; the Apply review and the
  connection's Check say which applies.
- **Snell v4 and v6 (needs sing-box 1.14 or newer)**, from the connection form, a Clash / mihomo
  subscription, or Surge `[Proxy]` lines (pasted, or a whole Surge profile, which also brings its
  Shadowsocks, Trojan, Hysteria 2, TUIC v5 and AnyTLS entries). v5 runs as v4, which it is on the
  wire; v1-v3, TLS obfuscation and Shadow TLS are refused by name, since sing-box does not carry them.
- **Hysteria 2 servers with no public address, through a Hysteria realm (needs sing-box 1.14 or
  newer).** Paste a `hysteria2+realm://` link, Hysteria's realm-mode share link (`hy2+realm://` and
  the plain-HTTP `+http` forms too): the router asks the rendezvous in the link where the server is
  and punches a UDP hole to it, so a server behind NAT with no port forwarding works as an exit. The
  link's `stun=` servers are used, or Hysteria's three defaults; `lport=` is not carried. On an older
  core the connection is applied without a server and the Apply review says it will not come up;
  every other connection keeps working. Sharing it gives the same kind of link back. The Hysteria2
  form has the realm address and its STUN servers (server and port are not needed then), and the
  connection's card shows the rendezvous host - never the realm name, which reveals the server. A Hysteria 2 link that pins
  the server certificate (`pinSHA256`) keeps the pin and exports it again; the proxy core cannot
  enforce it, so with certificate checks off the Apply review says the connection accepts any
  certificate.
- **OpenVPN client connections (needs sing-box 1.14 or newer).** Paste an `.ovpn` profile under
  Paste link: UDP or TCP, several servers, `tls-auth` / `tls-crypt` / `tls-crypt-v2`, a user name and
  password or a client certificate, or a static key, with the certificates inline. The connection form
  edits the transport and the sign-in. A profile that needs what the core cannot do - a certificate in
  a separate file, TAP, PKCS#12, a proxy to reach the server - is refused with the reason, and on an
  older sing-box the protocol reads unavailable with the version it needs.
- **Simplified Chinese (简体中文, zh-CN).** The panel ships a tenth translation, every key translated
  with the terms mainland router UIs use (路由, 故障转移, 订阅, 隧道, 出口); protocol and product names
  stay as they are. A browser set to any Chinese variant (zh, zh-CN, zh-Hans, zh-SG, and zh-TW/zh-HK,
  for which no Traditional dictionary exists) opens in it; the Settings picker switches back. The
  language resolver now matches the exact code before the language alone, so a region-tagged code
  can be shipped at all, and a browser language with no dictionary no longer requests a missing file.
- **Switch WayHop's routing off, and back on.** A Routing switch in the panel's header (and
  `/routing` in the Telegram bot, for owners) takes WayHop's routing off the router: sing-box and its
  TUN stop, the kernel routing plane is removed, and on KeeneticOS the native routes and the
  default-route priorities WayHop raised go back below the router's own connections. Every device
  then goes straight out through the WAN. The tunnels WayHop owns stay up, carrying nothing, and the
  panel, the bot and the health checks keep running. Switching back on restores the last applied
  configuration; saved changes that were not applied stay pending, and Apply is refused while routing
  is off. Each step asks first, a banner says routing is off on every page, and the switch survives a
  restart or a reboot. Nothing in the background (boot, the fail-safe, the kernel-plane reconcile,
  the routing lists' failover) puts routing back while it is off.
- **Routing presets re-checked against their sources.** Telegram's networks come from what
  Telegram's five ASNs announce (IPv4 and IPv6): the list Telegram publishes, and the mirror the
  preset used, both omit a /20 that Telegram's main ASN announces. Two
  RKN feeds that stopped updating early in 2026 (antizapret-sing-box, vernette's rkn) are replaced by
  runetfreedom's RU-blocked rule-sets, rebuilt every six hours. New presets that need no proxy core:
  the Cloudflare, CloudFront, Hetzner, DigitalOcean and OVH networks for sites that stall on throttled
  hosting, the matching per-site list, and itdoginfo's news, anime, geo-block, Roblox, Google Meet
  and Google Play lists. Presets refresh at the pace their sources change: twice a day for
  antifilter and runetfreedom, once a day for Re:filter, the RU bundle and itdoginfo's lists,
  which change every few weeks. Lists already added keep their source and their refresh interval.

### Removed
- **olcRTC.** Its project ended (the upstream repository was archived on 2026-09-30, its author
  calling it end of life), and WayHop could not run it in 0.5.8 either. The engine is gone from
  Components, the importer, the connection form and the build. A connection saved by an older build
  still loads and is shown with a note; while it is enabled, Apply asks to delete or disable it. An
  `olcrtc` binary a panel install left beside sing-box stays on the router until you delete it
  (`rm /usr/bin/olcrtc` on OpenWrt, or the same name in the directory sing-box runs from).

### Security
- **Set up Server's TLS connections check the server's certificate.** VMess, Trojan,
  Hysteria2, TUIC and AnyTLS run on a self-signed certificate, and the connection Set up Server added
  carried only `insecure=1`, so it accepted any certificate: anyone on the path could stand in for the
  server. The installer now hashes the certificate after making it and prints its pins with each
  client config: the whole certificate's SHA-256 inside the link (`pinSHA256=` on Hysteria2, `pcs=` on
  Trojan, TUIC and AnyTLS, `"pcs"` in the VMess JSON) and the public key's SHA-256 on a
  `WR_PUBKEY_SHA256=` line of its own, which the panel puts on the imported connection. The router
  then checks the server by its public key from sing-box 1.13 and by the whole certificate from 1.15,
  and leaves `insecure` out there; on 1.12 nothing changes. The links keep `insecure=1` for clients
  that cannot pin. The pins come from the certificate on disk every run, so a server whose
  certificate was regenerated gets new pins, never the old ones. The installer reads the certificate
  once and writes no file of its own, so two setups of one server at once cannot hand each other's
  half-written input to openssl. A pin openssl cannot compute exactly is not printed (the hash of
  empty input, which a failed step would produce, is refused by value), and one that is not a
  SHA-256 hash is left out with a line in the console instead of failing the setup. The connection
  form shows the public-key pin read-only, under "Server public-key pin", with Remove: a pin is
  checked whatever "Allow insecure TLS" says, so after the server's certificate changes outside Set up
  Server, clear the pins there or run Set up Server again. Run Set up Server again on an existing
  server to pin its connections; the certificate and passwords stay the same, so other clients keep
  working.

### Fixed
- **A failed manual Roll back stays reported as failed.** After pressing Roll back in the safety
  window and having it fail, the next connectivity checks relabelled the window "armed" (or
  "degraded"), and it could close as "live, not saved" while the test configuration was still
  partly on the router. The window now keeps reporting the failed rollback until it closes.
- **Importing a link again no longer undoes your changes to its connection.** Importing the
  same subscription or link a second time put the connection back as the link had it: the name you gave
  it, its on/off switch, its health target and multiplex were lost, and the panel said "Imported 1".
  Now what the link's format can say comes from the link, including what it no longer carries (a
  dropped Vision flow, allowInsecure, fingerprint or certificate pin is removed, not kept), and
  everything that format cannot say stays as you set it: name, switch, health target, group membership,
  the amneziawg-go choice, an SSH host key or private key, Hysteria2's QUIC tuning, and the pins you
  added (a pin from a sing-box JSON config cannot be told from one you added and is kept too). Each
  format (share links per scheme, Clash, sing-box, Surge, .conf, .ovpn) has its own list, checked
  against its parser's code, so a Clash or sing-box config also brings its multiplex setting. A
  WireGuard MTU or keepalive the format can carry is always the link's, also after the connection was
  saved in the form, so a provider's new MTU takes effect. An import that does not say which format it
  came from, as a script's may not, never keeps "accept any certificate", a fingerprint or an imported
  pin the link no longer has. The panel says how many were added, updated and unchanged, and says when
  a server public-key pin from Set up Server was kept, so a server whose key changed is not a mystery.
- **Editing a failover group keeps its nested groups and Direct.** A group whose members
  included another group or Direct lost them on any save, even one with no change, because the edit
  dialog listed only connections. They are now listed in their place, checked, and say what they are.
- **Changing a routing preset's URL no longer stops the proxy core.** A preset's list kept its
  "binary" format when you pointed it at a .json list, so sing-box read the JSON as binary, and a list
  that fails to load stops the whole core. On a new URL, in the panel and in the daemon alike, the
  format stays when the new file name has no extension (a mirror or a query-string feed, which would
  otherwise vanish from the core's rule sets) or names the same format, and is dropped and read from the
  URL again when it names the other format or is a plain-text list such as .lst; a different format
  sent with the new URL is kept.
- **An OpenVPN profile with several servers takes the server you type.** The form said its
  Server, Port and Transport fields edit the profile's first server, but the router kept dialling the
  old one. They now change that first server; the others stay as the profile gave them.
- **A page left open no longer saves over newer changes.** A connection's on/off switch, a
  connection, group or routing list edit, and Settings each sent back the copy the page had loaded, so
  they quietly put back what another tab, device or script had saved since (a switch restored an old
  server; a Settings save undid the download route chosen on Components). A switch now changes only
  its on/off state, and an edit of a connection, group or routing list that was saved by someone else
  after you opened it, or a Settings save after another settings save, is refused with nothing saved:
  the panel says so and shows the current version to edit again. Only that object counts: saving
  anything else, a new device group made from inside the form, or the automatic feed refresh does not
  stop your save. Scripts that do not send a revision keep working as before; the new switch requests
  refuse any field but `enabled`.
- **A full restore says when it did not restore the routing mode.** A backup whose routing
  mode this router cannot run is restored without it, and the daemon said why, but the panel showed
  only "Restored". It now shows that the mode was kept and why.
- **A routing list with both a URL and its own entries keeps the entries.** Editing such a
  list, which the API and backups can create, saved it without its manual entries. Both are now shown
  and saved.
- **A DNS rule that matches by domain or geosite can be saved again.** The panel refused it as
  having no match condition although the daemon accepts it; it now counts every condition the daemon
  counts.
- **A boot retry no longer undoes what you changed while it waited.** When the router came up
  before its network, WayHop tried again 30 seconds later to bring back the applied configuration, the
  one it had read before the first try. Switching routing off, or applying and saving a change, during
  those 30 seconds was undone: routing came back on while the switch said off, or the old
  configuration ran while the panel said the new one was applied. The retry now looks again and stands
  down when either changed.
- **An Apply whose rollback also failed is no longer forgotten.** When an Apply failed part
  way and putting the previous configuration back failed too, WayHop went on saying the saved
  configuration was running: Roll back answered that there was nothing to roll back, the background
  check put the saved routing back under the failed Apply's sing-box, and with a test window open, Keep
  saved a test that no longer ran as tested. The failed Apply, or the open test, now stays on record
  as a rollback that failed part way, as after a failed Roll back: the panel and the Telegram bot say
  so, Keep is refused, the background check leaves the routing as the rollback left it, and Roll back
  finishes the job. The next Apply also removes what either of them left on the router that it no
  longer uses: before, a saved tunnel the failed Apply had not yet removed stayed behind for good.
- **Keep no longer deletes a test's tunnels on Keenetic that were changed in KeeneticOS.**
  When a tunnel the test created was changed during the window (switched off in KeeneticOS, for
  example), Keep or Apply & Save rightly refused to save it, but also deleted the tunnel and its
  routes while still saying the configuration ran: sing-box and the routing pointed at an interface
  that was gone, and Keep could never succeed. The save is now refused with everything left as it is:
  the window goes on checking the connection, Roll back still undoes the test, and Keep works once the
  change is undone.
- **Installing sing-box during a test window no longer runs the saved configuration.**
  Installing or updating sing-box while an unsaved test ran started the saved configuration's sing-box
  and routing under a panel that still showed the test, and Keep would then have saved the test. The
  install now brings back what is applied, the test; a test that does not use sing-box is left alone,
  and so is one whose rollback failed part way.
- **The fail-safe window no longer reboots a router that recovered on its rollback.** When a
  test whose sing-box crashed was rolled back to a saved configuration that runs without sing-box (fast
  mode, or router-native tunnels only), the window went on taking the stopped sing-box for an outage:
  it never closed as recovered and, with auto-reboot on, rebooted the router with "no connectivity
  even after rollback". The window now judges what actually runs: the saved configuration after a
  rollback, and the test while a Roll back that failed early left it in place.
- **A rollback that could not remove a test's router-native tunnels says so.** Rolling a
  test back to a saved configuration without router-native tunnels removes the test's tunnels, routes
  and connection priorities. When that failed (a KeeneticOS command timing out, say), Roll back still
  answered "rolled back" and WayHop forgot them. It is now a failed rollback, with the saved
  configuration's sing-box and routing back in place, and Roll back tries the removal again. A retry
  on Keenetic asks only for what is still on the router and sends each removal on its own, so one
  refused removal, or a tunnel already deleted in KeeneticOS, no longer stops the rest. Switching
  routing back on with such a test left from before still switches it on, with the leftover shown as
  a rollback to finish.
- **Links with an Xray finalmask no longer import as connections that cannot work.** v2rayN
  and 3x-ui put Xray's finalmask in a share link as `fm=` (VLESS, VMess, Trojan, Shadowsocks, AnyTLS;
  v2rayN reads it on TUIC and Hysteria2 links too). The import dropped it without a word, so a link
  whose server undoes a mask (salamander, sudoku, xdns, xicmp, xmc, realm, header-custom, mkcp-legacy)
  became a connection that failed every handshake with nothing to say why. Such a link is now refused,
  naming the mask, and so is `fm=` that Xray itself would refuse (not JSON, a mask type it does not
  know, or a value of the wrong type in `quicParams` or a mask's settings). `fm=` is read as v2rayN
  reads it, so a raw `;`, a stray `%`, a raw `+` or the key in capitals does not lose or change it.
  Masks that change only what the client sends (fragment, noise, udphop) or do nothing on a
  client (filter) import: sing-box has no masks, so they are not applied, the connection works without
  that evasion, and the Apply review names them. `fm=` is kept as it came and shared back with the
  link, and an edit of the connection keeps it. Hysteria2's own `obfs=salamander` is unchanged.
- **Certificate pin field, three fixes.** The field is hidden on an AnyTLS connection with
  Reality, as on the other Reality connections. A pin typed beside imported `pcs=` or `fingerprint`
  pins no longer drops the Apply review's warning that those may name a CA certificate: it stays while
  one of the imported pins remains. And a connection holding a Hysteria2 pin an older WayHop kept as
  its link held it, one that is not a SHA-256 hash (such as `deadbeef`), can be edited again without
  clearing the pin first: left as it was, the field keeps it as stored, and the Apply review still
  reports it; an edited field is checked as before.
- **VMess links read v2rayN's `insecure`.** v2rayN writes a VMess link with certificate checks off as
  `"insecure": "1"` in its JSON and reads only that key; WayHop read only `allowInsecure`, so such a
  connection checked the certificate and failed against a self-signed server. Both are read now, and a
  shared VMess link carries both.
- **Surge `server-cert-fingerprint-sha256` imports as a certificate pin.** A Surge `[Proxy]` line with
  it was refused. Surge's manual gives it as the SHA-256 fingerprint (64 hex digits) of the server's
  certificate, checked instead of the certificate chain, which is how sing-box checks a
  whole-certificate pin; it is now read like the other formats' pins, refusing one that is not a
  SHA-256 hash on any line (on Shadowsocks and Snell, which have no TLS, a valid one is not kept).
- **Xray links to a self-signed server import with their pin.** Xray dropped
  `allowInsecure`, so a current Xray panel's link to a server with a self-signed certificate carries
  only the certificate's hash, `pcs=` (with, sometimes, `vcn=`, the name to check it against). The
  import ignored both: the connection checked the certificate against public authorities and failed
  every handshake, with nothing to say why. Both are now read and written back, the pin as above.
  Since sing-box checks the pin from 1.15, on an older core such a connection still fails, and the
  Apply review names the version it needs. A link whose pin is not a SHA-256 hash (Hysteria's
  documentation example carries `pinSHA256=deadbeef`) is refused with that reason instead of being
  imported with a pin nothing could match.
- **A backup too large to upload says so.** A backup over the 16 MiB upload limit, which large
  address-list caches can produce, was refused as "invalid JSON", as if the file were damaged. Both
  restore routes now answer that it is larger than the 16 MiB limit.
- **Hysteria2 speeds from Clash and mihomo configs are read in the right unit.** `up` and `down`
  were read up to the first non-digit, so "1 Gbps" became 1 Mbps and "10 MBps" (megabytes) 10 Mbps.
  They are now read as mihomo reads them: a bare number is Mbps, "1 Gbps" is 1000 Mbps and
  "10 MBps" is 80 Mbps.
- **A redirected subscription download no longer passes the subscription link on.** When a
  provider answered the import or the scheduled refresh with a redirect, WayHop sent the full
  subscription URL, with the account token in it, as `Referer` to wherever it was redirected (a
  CDN, for example). No `Referer` is sent on a redirect now; the same goes for the other downloads
  from addresses you give (routing-list sources and the watchdog webhook).
- **Keenetic: WayHop can create the router's own WireGuard and AmneziaWG tunnels.** In 0.5.7 every
  Apply that needed a new native tunnel on KeeneticOS failed at the "router-native tunnels" step
  before anything was sent: the check on the commands WayHop sends to the router refused the
  indented peer settings (`endpoint`, `allow-ips`, `connect`) that every such tunnel has. They are
  now accepted, and each one is sent under its own peer, as `interface WireguardN wireguard peer
  <key> endpoint …`. KeeneticOS does not print private or pre-shared keys in its configuration, so
  WayHop no longer looks for them there (that would have deleted every tunnel right after creating
  it); it checks the private key against the public key the router reports for the interface
  instead. Not yet tried on a router: that KeeneticOS takes the one-line form for `endpoint`,
  `keepalive-interval` and `connect` (a Keenetic developer has confirmed it for `allow-ips`), and
  that a created tunnel still reads back unchanged after the router reboots. Tunnels that were
  already on the router and that WayHop only uses are not affected.
- **Keenetic: a tunnel WayHop created stays where it is.** An Apply that does not change a native
  tunnel's own settings leaves it on the same `WireguardN` interface, connected, with whatever you
  attached to it in the Keenetic web UI (an access rule, for example): WayHop neither moves it nor
  sends its settings again. A tunnel whose own settings changed, or whose position among the native
  tunnels did, is created on a new interface and the old one is removed. When an Apply fails, and
  when WayHop re-applies its configuration at boot or after a failed Apply, it removes only what
  that run created, never a tunnel that was already on the router. Pointing the default route away
  from such a tunnel puts its priority back to the one it was created with, so traffic really
  leaves it.
- **Keenetic: a tunnel changed in the Keenetic web UI is never overwritten.** If the settings or the
  key of a tunnel WayHop created were changed in the Keenetic web UI, an Apply stops before
  changing anything, names the interface and says that nothing was changed (no rollback, no "could
  not be fully restored"). At boot and after a failed Apply, WayHop leaves that tunnel as it is and
  starts everything else, where it used to stop at the first step and leave sing-box down. The
  notification webhook, if one is set, is told, and Diagnostics has a row, "WayHop's KeeneticOS
  tunnels are as it created them", that reads the router each time it runs, so it clears as soon as
  the change is undone. Undo the change in the Keenetic web UI, or delete the interface there and
  Apply again to have it created anew. If the router's configuration or interface list cannot be
  read, an Apply stops the same way, having changed nothing and without a rollback; at boot and
  after a failed Apply an unreadable interface list only leaves the keys unchecked, which the log
  and that Diagnostics row say.
- **Keenetic: a native tunnel's IPv6 address is sent as an IPv6 address.** It went out as
  `ip address <address> 128`; it is now `ipv6 address <address>/<length>`, the form and the place
  in the interface's settings in which KeeneticOS prints the IPv6 address of its own WireGuard
  interfaces (all of them `/128` on the router read). Not yet tried on a router: creating a tunnel
  with an IPv6 address from WayHop, and how the router takes and prints a prefix other than `/128`,
  such as `/64`.
- **Keenetic: AmneziaWG 2.0 settings I1-I5 are sent the way the router keeps them.** Unset ones went
  out as `0` and now go out as empty values, `""`, which is how KeeneticOS prints them on its own
  AmneziaWG 2.0 interfaces. Set ones that contain spaces, such as `<b 0x…>`, went out bare, so the
  router split them and every later value landed in the wrong place; they are now quoted, as the
  router prints any value with spaces. Not yet tried on a router: creating such a tunnel from
  WayHop, the router accepting `""` and a quoted I1-I5 as input, and how it prints S3/S4 when they
  are not set (WayHop sends `0`).
- **The routing catalog no longer promises "no proxy core needed" where it is needed.** Off
  KeeneticOS a domain-list preset runs in the proxy core and is badged "needs sing-box", yet twelve
  of them still said they were carried by the router's resolver without it. Their text now says that
  on this router they run in the proxy core.
- **A sing-box left behind by a crashed daemon is stopped at start.** After an out-of-memory kill or
  a forced kill of WayHop, the old sing-box kept running on the old configuration and held its
  ports, so the new one failed at every start and the watchdog restarted it in a loop, alerting on
  each attempt. sing-box now stops together with the daemon however the daemon ends, and a new
  daemon also ends any leftover sing-box (for example one left by an older version) before it
  starts its own.
- **A plugin that crashes a few seconds after each start is slowed down.** The crash-loop backoff for
  nfqws2, ByeDPI, amneziawg-go and the Telegram bridge was reset whenever the process was seen alive
  once, so one that lived 3 to 6 seconds was restarted every 6 seconds forever. It is now reset only
  after the process has stayed up for 30 seconds.
- **No reinstall of the routing rules on top of a Keenetic firewall rebuild.** KeeneticOS rebuilds
  its firewall every two and a half minutes and WayHop's hook puts the rules back within a second. A
  check that landed inside that second took the rules for missing and reinstalled them while the hook
  was doing the same; the router logged reinstalls in bursts (five in twenty minutes) with the hook
  failing beside them. WayHop now looks again a few seconds later and reinstalls only rules that are really gone.
- **Leak protection and the Apply check now see the resolver that answers when no default is
  chosen.** Deleting the default resolver (or picking "(first resolver)") leaves the first resolver
  in the list answering every name no rule covers, routing lists sent to a tunnel included. When that
  was the router's own plain resolver, leak protection and the Apply check both let it through; the
  same setup with that resolver chosen by name was refused. Both now judge the resolver that will
  really answer, and the DNS page shows that resolver as the catch-all: the first switched-on one,
  skipping a FakeIP resolver in fast and mixed mode, where it is not used.
- **FakeIP DNS rules no longer block Apply as a plaintext leak.** A FakeIP resolver sends no query
  anywhere (the name is looked up at the tunnel exit), but the Apply check read it as a plain, direct
  lookup, so the catalog's "FakeIP (domain routing, TUN only)" setup could not be applied. In tun and
  hybrid mode, and on KeeneticOS in every mode, it now raises nothing; in fast and mixed mode
  elsewhere, where FakeIP is not used, the list is judged by the resolver it falls back to, and the
  finding says the FakeIP rule is left out instead of claiming no rule covers the list. A DNS rule
  that blocks a list is likewise no longer treated as letting its lookups through, also when it
  names extra domains, which add to the list rather than narrow it.
- **The DNS page no longer says clients cannot get around the router's DNS when IPv6 is open.**
  WayHop's DNS redirect and its DoT/DoH refusals are IPv4 only. On a LAN with a routable IPv6 address
  a device can still reach its own resolver over IPv6, yet the page reported every bypass as closed.
  It now reads the IPv6 firewall too, flags the leak risk and says which IPv6 routes are open.
  KeeneticOS's own IPv6 DNS rules, which apply only to some devices, do not count as the redirect.
  IPv6 forwarding refused outright for the LAN counts as every route shut, and an uplink whose IPv6
  default route sits in a routing table of its own is no longer taken for the LAN.
  Where IPv4 is all there is, the page now says what the DoH refusal really does: the well-known
  resolvers are refused, any other DoH resolver still gets through.
- **A routing list's IP feed can no longer send all traffic through the list's exit.** A fetched
  feed (an address or `asn:`) that carried the default route (`0.0.0.0/0`, `::/0`, or
  `::ffff:0.0.0.0/96`, the same route written as IPv6), two `/1` halves, or any other prefix
  shorter than an IPv4 /4 or an IPv6 /8 (an eighth or more of the IPv4 space, a sixteenth or more
  of the IPv6 internet) went into the list as it came. After Apply every destination went through
  the list's exit, or past every tunnel when the list goes direct; on Keenetic, where the kernel
  refuses a /0, every Apply failed until the list was switched off. A refresh now leaves such lines
  out and loads the rest of the feed. Its answer names them by list under `refused`, apart from its
  `errors`, and the panel's toasts name the list and the lines instead of counting a failure; the
  log names them too. A feed with nothing else keeps what it last loaded. A country feed's
  aggregates (ipdeny's US list carries /6 and /7 prefixes) are not such lines and still load. The
  routing-list import holds pasted prefixes to the same lengths, where it refused anything shorter
  than an IPv4 /8 or an IPv6 /16 and so dropped those aggregates, and it now judges an `::ffff:`
  prefix as the IPv4 prefix it stands for. A refresh that changed a list while reporting an error
  for it now says the list changed, where the panel said "No changes" over a list that needed Apply.
- **The panel's speed test says which way it went.** On a split-tunnel profile (no default rule, or
  a list sending Cloudflare straight out) the test's site leaves by the provider's line, and the
  result was still marked "(proxy)", as if it were the tunnel's speed. The result is now marked by
  where the rules send the test's site, and when the router chooses, a test whose site goes direct
  is measured past the proxy core, as a direct test is. When the rules send the site to a kernel
  tunnel (in hybrid mode, a list routed to an adopted `awg1`, which the core does not carry), the
  test runs bound to that tunnel, as the Telegram bot's does, and is marked with the exit's name.
  Pinning one exit of a selector for a test (the API's `id`) switches the selector only when the
  test's site is routed through it, and otherwise answers `pinned: false`.
- **The Routing page's Matched column no longer counts packets as connections.** Where the kernel
  routes a list, its counters are packets since the rules were installed; the column showed them as
  connections ("52341 conns"). The API now returns them on their own (`kernel: {packets, bytes}` for
  each list), and the column shows them as packets ("52341 pkts") until the proxy core counts a
  connection for the list, then the core's connections, each under its own unit. Diagnostics' "Lists
  matching traffic" shows each list's kernel packets where it has some, else the core's
  connections, so a hybrid router's idle kernel lists no longer hide a rule-set list's traffic
  behind "none yet".
- **Telegram tells a fail-safe rollback as the alarm it is, and its buttons act on the Test they
  show.** An automatic rollback after lost connectivity used to end as a quiet "Rolled back" edit;
  it is now the critical alert, and the message loses its Keep / Roll back buttons as soon as the
  rollback starts. Keep or Roll back pressed on an older Test's message no longer acts on a newer
  Test (the router answers WINDOW_CHANGED and the message shows the present one); a second Test
  inside the first one's window gets its own message; a double tap counts once; an outcome edit that
  fails on a network error is retried. A channel stays alerts-only whatever role it was given (its
  subscribers could press its buttons), and replies to strangers or to members of an alerts-only
  group never wait out Telegram's flood control, which could delay the owner's Keep past the window.
- **Keenetic: turning DNS interception off takes it off at once.** Switching off "Intercept clients' DNS"
  or "Break hardcoded encrypted resolvers", moving to the tun or mixed mode, or turning routing off left the rules in
  place until the router next rebuilt its firewall: clients' DNS was still answered by the router
  whatever server they asked, and DoT and DoH to the well-known public resolvers were still refused.
  They are now removed with the rest of WayHop's rules, every copy of them, including on a router
  whose rules an earlier version installed.
- **Keenetic: refused DoT and DoH stay refused after a firewall rebuild.** With "Break hardcoded
  encrypted resolvers" on, KeeneticOS rebuilding its firewall dropped the refusals, and nothing put them back until a
  later rebuild of another table, so devices could reach DoT and the public DoH resolvers and walk
  past the DNS redirect. WayHop now restores them on that rebuild (without redoing its routing
  rules), and the background check that watches WayHop's rules now also looks for the DNS redirect
  and the refusals and reinstalls them when they are gone.
- **Undo in the change review undoes what it shows.** Rules, device groups, the DNS settings and
  many field rows (keepalive, transport, kill switch, feeds, ...) could not be undone, and Discard
  all reported success while keeping them. A restored routing list or rule now returns between the
  neighbours it had, instead of at its old index (which reordered rule evaluation), and Undo on a
  Position row no longer gets refused. An Undo no longer overwrites a Settings save or a list
  refresh made meanwhile, and a restored list keeps its refresh times instead of re-fetching.
- **Keenetic: a group's routing table no longer stays on a dead member.** BusyBox `ip` lists IPv6
  routes together with IPv4 ones unless asked for one family, so after an outage moved a group's
  IPv4 table to its second member, the failover loop read the untouched IPv6 route, took the table
  for already fine, and never moved it back; IPv6 tables are now re-pointed too. The loop also
  reads the applied plan instead of the saved profile, so an unapplied edit that renumbers the
  tables can no longer make it write into another exit's table, and the Failover card no longer says
  a group "does not switch" exactly while all its members are down. With the kill switch on and
  IPv6 in use, IPv6 was dropped while the tunnel was up; it now passes.
- **Editing connections and groups.** Disabling a group member no longer offers to move it into a
  group that contains itself, and an edit refused by validation can no longer change the DNS
  settings in use. The DNS page's conflict check no longer repeats its numbers after a restart.
- **The fail-safe Test window keeps its word.** A Roll back clicked while a new Test Apply was
  starting reported success and cancelled the new window's timer, leaving an untested configuration
  live with no automatic rollback; it now leaves the new window armed. On OpenWrt, a power cut
  during a Test window left the tested settings on flash and the core stopped after boot; boot now
  rolls the Test back first. A rollback that fails no longer forgets the Test it was undoing: the
  router keeps following whichever routing it actually runs, Keep is refused until the rollback is
  finished (the panel and Telegram offer Roll back only, and Telegram alerts once), and a later
  Apply that fails restores the saved configuration rather than that Test. The window no longer
  reports "rebooting" when auto-reboot is off, a check that cannot run no longer hides a failed
  rollback, and the webhook alert names the rollback's real outcome.
- **Auto-update no longer reinstalls a release that was just rolled back.** A build that crashed on
  start was rolled back by the supervisor and then installed again every 15 minutes, each time
  stopping the proxy core for over a minute and rewriting the binary on flash. Releases the
  installers rolled back are recognised too. A second update can no longer start while the
  supervisor is still finishing the last one's rollback or clean-up, which could lose the copy a
  rollback restores; the refusal shows the router's local time. Companion and core binary installs,
  the update record and the installers' update marker are now flushed to disk in an order a power
  cut cannot break, and an install no longer leaves its copy in RAM.
- **Apply refuses a proxy core config that would not fit on the router's flash**, before writing
  anything, and says how much it needs and how much is free. Large downloaded lists sent to a proxy
  can make a config of megabytes; an Apply holds about three copies of it at its peak.
- **Files survive a power cut mid-write.** The Keenetic routing hook and its dnsmasq file, and the
  live sing-box config, were rewritten in place: KeeneticOS could run half a script, and a power cut
  could leave an empty or cut-off file. They are now written aside and swapped in by rename. Temp
  files a killed write left behind are cleaned up at the next start. A corrupt `servers.json` no
  longer stops the daemon from starting (it is set aside and logged), and two simultaneous first
  server set-ups can no longer lose one protocol.
- **Lists fed by a downloaded list now route on OpenWrt.** A list filled from a domain feed (every
  itdoginfo preset such as "RU outside" or "Google AI"), and a list filled from an IP feed when it
  went to a proxy connection or the router ran in tun mode, applied cleanly and matched nothing: the
  proxy core read only typed entries. The core now carries the downloaded entries too; in hybrid and
  fast an IP feed at a WireGuard or AmneziaWG connection stays with the kernel, as before. On a
  router without the proxy core the domain presets are now marked as needing it. The review warns
  when the core would hold more than 20,000 entries (memory, flash and check time).
- **Keenetic: duplicate firewall rules from a lock race.** The routing plane's iptables commands
  did not wait for the firewall lock, so one that met KeeneticOS's own rebuild took "busy" for
  "missing" and added the jump again (four IPv6 copies after ten hours on a test router). They now
  wait, and switching routing off removes every copy.
- **"LAN clients use the router's DNS" no longer passes on the setting alone.** It counted DNS
  interception as enforced whenever the profile asked for it, though WayHop installs the redirect
  only on KeeneticOS in hybrid and fast; it now checks that the applied plane carries it (or, on
  OpenWrt, that the firewall itself redirects port 53).
- **The review names a block list that hybrid mode can bypass.** A list that blocks by name is
  matched only in the proxy core, and in hybrid the kernel routes the address ranges of the IP lists
  before the core sees the connection, so a blocked service hosted in one of those ranges was routed
  through the tunnel while the review said "No action needed". The remedy: add the service's IP
  ranges to the block list, since a block the kernel carries wins any overlap.
- **A DNS rule naming only switched-off lists no longer applies to every query** of its type, and
  one naming a plain-text list no longer stops the proxy core's config check.
- **A rule-set compiled for a newer sing-box** is now named as such when the core stops, instead
  of advice to clear the cache, which downloads the same file again.
- **KeeneticOS in tun or mixed mode with Entware's ipset installed routed no list at all.** WayHop
  took the tools' presence for its kernel plane, which only hybrid and fast build, so neither the
  router's own routes nor the proxy core carried the lists and they left by the internet
  connection with a clean review. The plane is now counted on only in hybrid and fast.
- **sing-box no longer logs every connection's destination** on KeeneticOS's fallback core or on
  servers made by Set up Server. With no log level set, sing-box logs at trace, and its info lines
  alone name where each client connects; both now log warnings only, like the router's main core.
- **Ready for sing-box 1.16:** the TUN `stack` option, deprecated in 1.15 (sing-tun has its own
  stack now) and refused by 1.16, is left out for a 1.16+ core. Every core that still accepts it
  keeps the stack WayHop has measured (system on OpenWrt, gvisor on KeeneticOS); 1.15 only warns.
- **The per-exit reachability check names a missing tunnel interface** before it dials, instead of
  relying on the bind to fail: where the bind is ignored (the panel's demo off Linux) a missing
  interface answered through the WAN and read as reachable.
- **Editing a connection no longer drops settings the form does not show.** Saving an imported
  connection from the editor, even unchanged, turned an HTTPS proxy into plain HTTP, removed Reality
  from an AnyTLS connection, and dropped TLS fragmentation imported from a sing-box config. They are
  now kept, while a field the form does show still clears when emptied.
- **Keenetic: a WireGuard or AmneziaWG tunnel keeps its MTU and keepalive after an edit.** The
  editor stores them as the connection's own settings, which the Keenetic tunnel setup did not read.
- **A sing-box built without a protocol is caught before Apply.** OpenWrt can build sing-box without
  QUIC, WireGuard, OpenVPN or OpenConnect support; a connection needing one was accepted and then the
  whole configuration failed to load. The check now reads the core's build options, keeps such a
  connection off with the reason, and Diagnostics names it too.
- **The Telegram bot no longer hands out a pairing code before it has a token.** The code came with
  "send it to your bot" on a router that had no bot yet; the button now waits for the token, and the
  daemon refuses the request the same way.
- **Adding a preset list fetches that list only, and says when it cannot.** It used to refetch every
  feed (tens of seconds with the large RKN lists, Apply blocked meanwhile) and ignored the fetch
  errors, so a list whose feed failed was found empty only at Apply.
- **Components installs the right build on ARM and MIPS routers.** mihomo on ARM picked its `.deb`
  package, which was written out as the binary and could not run; Xray on 32-bit ARM picked the
  ARMv5 build over ARMv7; and on MIPS a hardfloat build could win over softfloat, which FPU-less
  router chips need. Distro packages are no longer candidates, the ARM level is read correctly, and
  softfloat is preferred.
- **A subscription entry that cannot load no longer blocks every Apply.** An imported connection
  missing what its protocol requires (an OpenVPN client from a sing-box config with no certificate)
  was stored enabled, and the next Apply refused the whole configuration. It is now stored disabled,
  like a protocol this router cannot carry, and the import says which entries were disabled and why.
  The scheduled subscription refresh does the same, and saving one connection by hand (a TUIC with no
  UUID, say) is refused with the missing field named instead of being accepted.
  The Subscription tab also lists why each skipped line was skipped instead of only counting them.
- **An update that does not come up is rolled back by itself.** The panel's update, the bot's,
  auto-update, an installer re-run and the panel's package-manager update are judged by a supervisor
  that outlives the daemon it replaces (`update-verify.sh` beside the config): a new build that crashes,
  hangs or does not answer with its own commit within 90 s is replaced by the previous one, once, and
  the Components page and the bot say why. A power cut inside that window is finished by the init at
  boot. After a good update on a nearly full flash the rollback copy is kept compressed.
- **A feed-installed WayHop updates from the panel.** "Update now" (and the bot's Install) runs
  `apk upgrade wayhop` / `opkg update && opkg upgrade wayhop` outside the service, with the space
  check first, a log, and on apk the same automatic rollback; demo mode changes nothing.
- **The Entware installer** keeps its rollback copy as a hard link (or `wayhop.bak.gz`), reclaims its
  own leftovers before measuring, refuses with the MiB to free, and has `--cleanup [--dry-run]`.
- **Updating on a nearly full OpenWrt overlay.** Re-running the installer (or the bootstrap) needed
  room for two more binaries and, when it ran out, left WayHop stopped with a partial `wayhop.new`
  holding the room. It now decides before stopping anything: WayHop's own leftovers are removed first,
  the rollback copy is a hard link (no extra space) or, below that, a verified `wayhop.bak.gz`, and a
  refusal says how many MiB to free and leaves the running WayHop untouched. The init restores the
  binary from the rollback copy if power is lost mid-swap. The panel's self-update needs room for the
  new binary alone (it used to ask ~31 MiB on the test router) and measures it exactly in RAM first. The
  apk package keeps one copy of the binary instead of two, and an opkg upgrade measures the file
  system the binary lands on (opkg's own check measures the root, so with /usr elsewhere it wrote a
  truncated binary and reported success).
- **A feed-installed WayHop on apk is recognised as the package's.** The panel no longer self-updates
  a binary the package database still describes as the old version; update it with
  `apk upgrade wayhop` (a targeted `apk add` keeps the installed build).
- **`install.sh --cleanup [--dry-run]`** (OpenWrt) reclaims what earlier installs and updates left
  behind without updating, keeping one rollback copy compressed.
- **The Components page no longer says a generation-2 router carries AmneziaWG with nothing to
  install.** "This router's kernel carries AmneziaWG itself" appeared over a module that cannot carry
  a single 3.x setting. The page now names the generation the router's own AmneziaWG carries next to
  the one amneziawg-go runs, and where the router's is older it offers amneziawg-go as optional,
  with what it is for and what it costs. Only a router whose own AmneziaWG is already the newest
  generation gets "nothing to install".
- **OpenWrt: the native DNS write-back preview no longer throws away settings WayHop does not
  manage.** The commands shown under "Preview write-back" deleted dnsmasq's whole server list and
  every https-dns-proxy instance and rebuilt them from what WayHop reads, which leaves out split-DNS
  entries (`/domain/address`) and every instance setting except the resolver address and port. Anyone
  who ran those commands lost their split-DNS entries, each instance's `bootstrap_dns` and the rest,
  and the preview did not say so. The commands now change each https-dns-proxy instance in place and
  leave its address and port alone, point dnsmasq at that address and port, and remove from dnsmasq's
  lists only the entries WayHop itself writes, one by one; everything else stays. Only the first
  dnsmasq instance is read and written: a second one keeps its own servers and switches instead of
  having them copied onto the first. A server bound to an interface (`address#53@wan`) keeps its
  binding. WayHop never runs these commands itself.
- **OpenWrt: the DNS loop check no longer reports a loop on every router.** It read the router's
  `/etc/resolv.conf` as the upstreams dnsmasq forwards to, but on OpenWrt that file points the
  router's own programs at the local dnsmasq (`127.0.0.1` and `::1`), so every OpenWrt router showed
  two confirmed loops. The check now reads where dnsmasq really forwards (its `server` list and,
  unless `noresolv` is on, the WAN's resolv file; on KeeneticOS the `server=` lines of the Entware
  dnsmasq), and still reports dnsmasq told to forward to the router itself. Each dnsmasq instance is
  judged on its own port, and only an address dnsmasq itself listens on counts: a local service on
  another port, such as `127.0.0.1#5053` for https-dns-proxy, another resolver on `127.0.0.1:53`
  while dnsmasq is bound to the LAN address, or a second instance on 5353 forwarding to the first, is
  not a loop. The
  result appears only in `GET /api/dns/native` for now; nothing else reads it.
- **Keenetic: AmneziaWG on older KeeneticOS runs on WayHop's own engine instead of failing every
  Apply.** WayHop treated any Keenetic with the WireGuard component as able to run AmneziaWG itself,
  but KeeneticOS before 4.2 has WireGuard and no `wireguard asc` command, so the router refused the
  tunnel and every Apply rolled back. WayHop now reads the firmware release (`firmware_release` in
  `/api/native/capabilities`): before 4.2 an AmneziaWG connection runs on WayHop's AmneziaWG engine,
  and the review says why and that updating KeeneticOS to 4.2 would let the router run it. A new one
  can be added there too: the panel offers AmneziaWG for a new connection and a pasted config, saying
  it will run on WayHop's engine and why, a subscription stores its AmneziaWG entries switched on,
  and switching one on is accepted - the save check asks the planner where the connection runs
  rather than only whether the router's own AmneziaWG can create it. If amneziawg-go is not yet
  installed, the panel and the review say to install it from the Components page. Only where WayHop's
  engine cannot run either (no `/dev/net/tun`) is the connection refused, naming both reasons. The same
  holds one step up: KeeneticOS 4.2 to 5.0 takes only the AmneziaWG 1 settings, so a connection with
  AmneziaWG 2 settings (S3/S4, H ranges, I1-I5) runs on the engine there as well, with 5.1 named as
  the release that takes them. Such a connection, and one set to run on amneziawg-go by hand, is now
  refused when switched on where the engine cannot run it (no `/dev/net/tun`), saying why the engine
  would run it; it was accepted before, though the router's own never runs it, and every Apply then
  failed to bring it up. Where the router's own creates an AmneziaWG connection, the panel no longer
  says it will run there and can be rolled back: it says that newer settings or amneziawg-go move it
  to WayHop's engine, and that the review says which. Not yet tried on such a router: the 4.2
  threshold is from Amnezia's instructions for older KeeneticOS, and the 5.1 one from reports about
  the 5.1 test releases. Routers on 5.1 or newer, and any whose release WayHop cannot read, run
  AmneziaWG where they did before.
- **OpenWrt: a WAN that is down during Apply no longer moves the router's own tunnels to sing-box.**
  With offload set to auto, software or hardware and no offload devices listed, Apply looks for the
  WAN and LAN devices to attach the flowtable to. When the WAN had no default route, that failure
  marked every router capability as unknown, so Apply dropped the reviewed plan, ran the tunnels
  through sing-box and the engine plugins instead, and left the previous router-native interfaces in
  place under the names the plugins then wanted. The failure now only turns flow offload off for that
  Apply, and the Apply says so in its warnings; the tunnels stay as reviewed.
- **Fast and hybrid routing are offered again after installing what the review asked for.** Whether
  the router can run the kernel routing plane (nftables, or ipset and iptables on KeeneticOS) and
  which flow-offload accelerator it has were checked once, when WayHop started. After running the
  install command the review prints, the review kept refusing fast and hybrid until WayHop was
  restarted, even with a refresh, while the panel's routing mode list already offered them; a
  flow-offload module installed later was never used either. Both are now checked again
  with the rest of the router capabilities, at most five minutes apart and on every refresh.
- **A wrong router clock is no longer reported as an untrusted certificate.** After a power cut a
  router without a battery-backed clock starts with the wrong time, and every secure exit fails with
  "certificate has expired or is not yet valid". The card for a down exit, the Test button and the
  bot's exits view named that "TLS certificate verification failed" and suggested turning on
  'insecure', which switches off certificate checking for a server that is fine. They now say the
  clock is wrong and to set it (NTP). For a router whose clock is right they tell the two cases
  apart by the end of the message: "is after" is a server certificate that has expired and is
  renewed on the server; "is before" is one that is not valid yet, usually because the server's
  clock was wrong when it was issued, so the server's clock is checked and the certificate issued
  again. A certificate the router does not trust is still reported as before.
- **Update times are shown in the router's time.** "The update was rolled back at …" (Updater page,
  the bot's /update and its start-up message) and "GitHub's request allowance is used up until …"
  were written in UTC on Keenetic and OpenWrt, three hours off on a router in UTC+3, with no zone
  shown. Both now use the router's time zone, like the bot's other times, and also name the zone
  (MSK, or an offset such as +03), which those other times do not.
- **The init scripts raise the open-files limit, and the advice for "too many open files" no longer
  breaks OpenWrt's start-up script.** It told owners to put a `limits { … }` block in the init
  script, which is not procd syntax: the script then fails to parse and WayHop does not start. The
  OpenWrt init script now sets the limit itself (`procd_set_param limits nofile="16384 16384"`, up
  from the usual 4096), the Entware one runs `ulimit -n 16384` before it starts the daemon, and the
  advice shows those lines. An init script reaches the router only with an install or a package
  upgrade (install.sh, opkg, apk): an update from the panel or the bot replaces only the binary, so
  a router updated that way keeps its old script until the owner adds the line or runs install.sh of
  this release again, and the advice says so. Other advice that named a command the routers do not
  have was corrected: `ss` (routers have BusyBox `netstat`), `modprobe` on Keenetic, a `resolvconf`
  package that neither Entware nor OpenWrt provides, `awg-quick` for a tunnel WayHop brings up with
  `ip link` and `awg setconf` (a leftover interface is removed with `ip link del`), and a TPROXY mode
  WayHop does not offer. The advice for a wrong clock no longer says WayHop warns about it at
  start-up; the Diagnostics clock check does.

## [0.5.8-r5] — 2026-10-26

A rebuild of 0.5.8-r4 with a newer Go. The product version stays 0.5.8.

### Security
- **Go 1.26.10** for every build. It fixes GO-2026-6809 in `crypto/x509` (compromised intermediate
  certificates were not distrusted), which govulncheck reports against 1.26.9 through every TLS dial
  WayHop makes.

## [0.5.8-r4] — 2026-10-26

A rebuild of 0.5.8-r3 with one fix. The product version stays 0.5.8.

### Fixed
- **A kernel exit is pinged at the address its health-check target names.** The connection editor
  offers "or 1.1.1.1 / gateway IP" as the target and calls it what the tunnel pings, but an exit the
  router carries in its kernel (an adopted or native WireGuard/AmneziaWG tunnel) was always pinged at
  1.1.1.1. An exit that does not reach 1.1.1.1 (a VPS that forwards only some networks) read Down at
  0% while it carried its traffic. A target that is an address, or a URL whose host is one, is now
  what the probe pings; a hostname or an empty target still means 1.1.1.1.

## [0.5.8-r3] — 2026-10-25

A rebuild of 0.5.8-r2 with two fixes. The product version stays 0.5.8; routers on 0.5.8-r2 see `-r3`
as the newer build.

### Fixed
- **A Keenetic can route through a tunnel it runs outside KeeneticOS.** An Entware AmneziaWG tunnel
  (such as `awg1` from 0.5.8's AmneziaWG 3.1 install) could be added as an exit, and then every
  Apply was refused with "Native Keenetic tunnel needs re-adoption", a repair that did not exist for
  it: such a tunnel has no NDM interface at all. Apply now proves instead that its live link is the
  one the connection names and that it lies outside NDM's own tunnels, and routes lists into it on
  the kernel policy plane by its device. What would need NDM to name the device (a default route on
  the connection ladder, a failover group, static routes without the kernel plane) goes to the
  compatibility core instead, as for WayHop's own userspace AmneziaWG. A Keenetic tunnel that only
  lacks its captured NDM name still asks for re-adoption.
- **The Google AI preset no longer needs the proxy core.** It shipped as a sing-box `.srs` rule-set,
  which a router in routing mode "fast" dropped with nothing routed. It is now itdoginfo's plain-text
  `google_ai.lst`, the file that rule-set is compiled from, carried by the router's own resolver.
  A Google AI list added before this keeps its old source: remove it and add the preset again.

## [0.5.8-r2] — 2026-10-19

A rebuild of 0.5.8 with one fix. The product version stays 0.5.8; routers on 0.5.8 see `-r2` as
the newer build.

### Fixed
- **The router's own VPN connections stay in step with the router.** On a Keenetic that also runs an
  Entware `awg` tunnel (as 0.5.8's AmneziaWG install allows), WayHop listed that one tunnel and none
  of the Keenetic's own: the NDM listing was read only when the `awg`/`wg` dumps found nothing, so
  connections added or deleted in the Keenetic web UI never reached the panel. Every source is now
  read every time (the dumps, `ndmc show interface`, and on OpenWrt `uci show network`, so a tunnel
  that is down is still listed). An adopted connection follows its tunnel: a new name, interface or
  peer address is picked up, and the router's label replaces a name WayHop made (never one you
  chose). A connection whose tunnel was deleted on the router is removed when it is off and nothing
  uses it; otherwise it is marked "deleted on the router" until you repoint what uses it. A new
  Keenetic tunnel that reuses a deleted one's `WireguardN` slot is told apart by its public key and
  offered as new. WayHop's own `wr_` devices are no longer offered for adoption, and a Keenetic
  tunnel that is switched on but has no handshake reads as idle rather than up.
- **The QEMU end-to-end test reads the `awg0` link from sysfs**, since `ip link show` failed on
  OpenWrt 24.10 while the tunnel carried traffic (test-only).

## [0.5.8] — 2026-10-17

### Added
- **AmneziaWG 3.1 from WayHop's own feed, kernel module included.** WayHop's CI now builds the
  newest AmneziaWG from pinned upstream commits (kernel module 3.1.20260906, tools 3.1.20260812,
  amneziawg-go 3.1.20260828) and the feed carries it: on OpenWrt `kmod-amneziawg`,
  `amneziawg-tools` with netifd's `amneziawg` protocol and `luci-proto-amneziawg`, built per release
  and target (24.10.8 and 25.12.5 on thirteen targets, listed in packaging/awg/targets.txt);
  for every other router `amneziawg-go`, and on Entware also a static `awg`. The kernel module is
  about 0.3 MB installed, which makes it the path for routers with little flash or RAM. Every build
  is tested on real OpenWrt in QEMU, a 64 MB mipsel router among them: install from the feed, an
  AmneziaWG 3.1 tunnel with every 3.1 setting, and an uninstall that leaves nothing behind.
- **`install-awg.sh`, one installer for all of it.** It picks the kernel module where the feed has
  one for the router's exact kernel and `amneziawg-go` otherwise, checks flash and RAM before
  anything is downloaded, verifies what it installed, rolls back on failure, and with `--uninstall`
  removes exactly what it added. `--dry-run` shows the plan, `--mode` forces a path,
  `--restart-network` restarts netifd so a new protocol takes effect at once. The WayHop installers
  take `--with-awg`, and the release carries the script next to `bootstrap.sh`, listed in the
  signed `SHA256SUMS.txt`.
- **Components installs AmneziaWG 3.1.** The AmneziaWG row says which path this router gets and
  why ("kernel module AmneziaWG 3.1 for OpenWrt 25.12.5 x86/64, about 0.3 MB", or userspace with
  its memory profile, or why it does not fit), installs and removes it, offers to restart the
  network service when the new protocol needs it, and says which connections still run on
  amneziawg-go and when they move to the kernel module. A running tunnel is never moved by force.
- **OpenWrt runs AmneziaWG 3 connections as its own interfaces** once its kernel module carries
  them: the header protection key, content padding, the timers, random trailers and disabling
  cookies are written to netifd only when both the module and the installed protocol handler carry
  them. Older modules keep such a connection on amneziawg-go, as before.
- **Choose the AmneziaWG engine per connection.** A connection's editor now has an AmneziaWG engine
  setting: Automatic runs it on the router's own AmneziaWG (the kernel module, or KeeneticOS's and
  OpenWrt's native tunnels) whenever that can carry its settings, as before; amneziawg-go runs it on
  the newest AmneziaWG WayHop ships (3.1) even where the router's own could carry it. The router's own
  AmneziaWG is often generation 1 or 2. The Apply review says which engine each connection runs on
  and why. A running connection moves on the next Apply, except on OpenWrt when it already runs on
  OpenWrt's own AmneziaWG: both use the same device name there, so the review asks for two Applies,
  one with the connection off and one with it back on.

### Changed
- **amneziawg-go uses a fraction of the memory.** WayHop's build caps its packet buffers and queues
  through a small patch, and WayHop sizes them by the router's RAM. Under sustained traffic on a
  test stand the peak went from over 1 GiB unpatched to about 28 MiB below 128 MB of RAM, 33-39 MiB
  below 256 MB and about 75 MiB above.
- **`awg` and amneziawg-go agree on where the userspace socket lives** through one variable,
  `AWG_SOCKET_DIR`, so netifd's fallback to amneziawg-go works with either build of `awg`.
- **Go 1.26.9** for every build, which closes the `net/http` advisories reported against 1.26.6.

### Fixed
- **The feed page's apk line works.** It lacked `/packages.adb`, so apk 3 read it as an old-style
  repository and fetched an index that does not exist. The Entware snippet no longer runs
  `opkg-key`, which writes under `/etc` and does nothing there: Entware does not check feed
  signatures.
- **Self-update and the amneziawg-go list read only `v` releases.** The AmneziaWG package releases
  (`awg-v…`, never marked latest) cannot be mistaken for a WayHop version.
- **The Components page no longer says a generation-2 router carries AmneziaWG with nothing to
  install.** "This router's kernel carries AmneziaWG itself" appeared over a module that cannot carry
  a single 3.x setting. The page now names the generation the router's own AmneziaWG carries next to
  the one amneziawg-go runs, and where the router's is older it offers amneziawg-go as optional,
  with what it is for and what it costs. Only a router whose own AmneziaWG is already the newest
  generation gets "nothing to install".

## [0.5.7] — 2026-09-29

### Added
- **A Telegram bot for the router** (Settings → Telegram bot). Status, exits and the failover log
  from the phone, and alerts that read as a story: a recovery replies to its outage, a burst of
  failures is one message, quiet hours hold what can wait and sum it up afterwards. `/route` says
  where a site goes and why, `/devices` who is using the line right now, `/diag` runs the
  Diagnostics. Owners can keep or roll back a test Apply while its countdown runs, apply saved
  changes as a test, refresh lists and the subscription, receive a backup, restart, update, and run
  `/speed`: the provider's line against the route through WayHop, or against one WireGuard or
  AmneziaWG tunnel, measured bound to it so nobody's traffic moves. Chats pair with a one-time code
  or its QR code as owner, viewer or alerts only; a daily summary is optional; English, Russian and
  Ukrainian. The router long-polls Telegram, so no port is opened, and the bot can reach Telegram
  through a tunnel where it is blocked. The token is write-only.
- **AmneziaWG 3.** A `.conf` carrying the 3.x settings (header protection key, random trailers,
  disabled cookies, content padding and the new timers) imports with them instead of losing them,
  and the connection runs. Where the router's own AmneziaWG cannot carry it (KeeneticOS and
  OpenWrt's native writers stop at 2.0, and a kernel module can be older than the config needs),
  WayHop runs it on `amneziawg-go` next to the tunnels the firmware keeps. The generation is read
  from the loaded kernel module itself, never from a package version, and the review says before
  Apply which path a connection takes. Upstream publishes no `amneziawg-go` binaries, so every
  WayHop release now carries a reproducible build for each router arch (v3.1.20260828, pinned by
  commit), installed and updated from Components; on a flash too small for it the compressed build
  is stored and unpacked into RAM at start. A relaunched `amneziawg-go` gets its routing-list routes
  back, and its device MTU is lowered when padding would push a full-size packet past the path to
  the server, where the kernel drops its batched sends outright.

### Fixed
- **Apply works on a Keenetic with Entware.** Every Apply stopped at "capture - the router state
  could not be read". Entware starts its services with its own libraries first on the library path,
  and the daemon passed that on to the firmware's `ndmc`, which then failed to start
  (`system failed [0xcffd0062]`); the configuration writer, interface discovery and the capability
  probe broke the same way. The daemon is statically linked and never used the variable, so it now
  drops it before it starts anything; Entware's own tools were checked to run without it.
- **UDP and ICMP to a routed list leave through its tunnel.** sing-box's auto-redirect rewrites the
  packet mark on UDP and ICMP after WayHop has classified the packet, so on a kernel-routed list
  every UDP service, calls included, and every traceroute left by the WAN while TCP to the same
  address went through the tunnel. The classification is now applied again after the engine's chain
  for UDP and ICMP; TCP is untouched.
- **The dashboard no longer shows the router's own WAN address as a tunnel's exit.** On a gateway
  router the engine's transparent redirect caught the exit probe before it entered the tunnel and
  answered with the uplink's address, flag and provider included. The probe now carries the
  engine's bypass mark, an answer equal to the router's own exit is not believed, and the probe
  leads with an echo service that is not behind Cloudflare. A kernel tunnel that records no server
  address falls back to its live peer instead of vanishing from the grid.
- **Each tunnel's exit tile is measured through the device the router runs it on**, taken from the
  applied plan as the health monitor and the bot's speed test take it. An AmneziaWG tunnel imported
  from a `.conf` and a tunnel a native Apply created under its own name were never measured before,
  and an interface edited but not yet applied was probed in place of the tunnel's.
- **Update on a package-managed component updates it.** On apk routers the panel ran
  `apk add <package>`, which keeps the installed build and exits 0, and reported success. Each
  action now has its own command, the command shown is the one that runs, and afterwards the panel
  says so when the build did not move.
- **A component that does not fit twice can still be updated.** A package manager writes the new
  build beside the old one, so on a small overlay an upgrade could never succeed. When the new build
  fits only in the room the installed one holds, the panel plans removal then install, shows the
  arithmetic, asks before taking the core down and restarts it afterwards; when not even that fits,
  it says how much must be freed.
- **Remove and Roll back are offered for a package-managed component**; no control led to them, so
  an engine owned by opkg or apk could only be removed over SSH.
- **A component that matches its feed no longer reports that no repository offers it.**
- **A routing list given a new feed is fetched within the hour.** The refresh loop kept the list's
  old schedule, so the new feed waited up to its interval (a day by default) while the list held
  nothing and Apply refused it. A feed that has never loaded is now asked on every hourly pass
  until it does, and after a restart a list with a name feed only is scheduled from that feed's
  last load instead of being fetched again at every boot.
- **A feed's credentials stay out of the log and the panel's errors.** A failed list refresh wrote
  the feed's full address, user, password and tokens included, to the log, the refresh answer and
  the lists' status; the address is now cut to its host there.
- **Speed tests run one at a time.** Two started together shared the line and each reported about
  half of it; the second is now refused with "a speed test is already running". A test that asks for
  the direct path is no longer carried into sing-box by the engine's transparent redirect on a
  gateway router; it leaves by the router's own routes, over IPv4.
- **An SSH port outside 1-65535 is refused when a server is saved**, naming the field. Any value an
  integer could hold was stored before, and the first symptom was a dial failing much later, during
  provisioning, with an error that named neither the field nor the value.
- **A share link carrying a bare IPv6 address is refused, and the message says what to do**
  (`[2001:db8::1]:443`). It used to import "successfully" as a server that cannot exist — `::1`
  became host `:` on port 1 — and the generated config carried that into both server and SNI.
- **Engine log lines reach `logread` and the Diagnostics page without colour codes.** sing-box
  colours its output unconditionally and has no switch for it; the escape sequences are stripped on
  the way through, including one split across two writes.
- **"Depended on by" names each routing list once**, listing every role it plays — routes through
  this exit, downloads its list through it — instead of printing the same list twice.

### Removed
- `POST /api/qr`, a server-side QR renderer no screen ever called, and with it the only dependency
  outside `golang.org/x` (`go-qrcode`). The Clash-Meta config renderer, complete but never wired to
  a route, is set aside the same way. Both are parked, not deleted, and can return with a caller.
- Code the daemon could not reach: the functions named by the reachability analyzer, the unused
  Keenetic `kernel.go` plane with its tests, and five panel functions left behind by the page-chunk
  split (about 1.7 KB less initial payload).

## [0.5.6] — 2026-08-22

### Added
- **Full UI translation.** 321 strings that had been left in English while their wording settled are
  now translated into all nine languages (Russian, Ukrainian, Belarusian, German, Spanish, French,
  Portuguese, Turkish, Persian). Plural forms follow each language's own rules rather than a
  singular/plural guess.
- **"IPv6 works where it is routed"** — a diagnostics row that answers the question the IPv6-leak row
  deliberately left open. A router whose IPv6 default route egresses a tunnel that does not actually
  carry IPv6 will fail its own outbound requests — routing-list refreshes, update checks, engine
  downloads — intermittently, depending on which address a resolver hands back first. The row says so
  and names the two ways out.
- **"Latency limits one connection"** — the arithmetic behind a download that looks stalled but is
  not. A single TCP connection cannot exceed its receive window divided by the round trip, and when
  the far end answers without window scaling that window is pinned at 64 KB. On a distant exit this
  caps one connection well below the link's capacity; the row states the ceiling for the fastest
  exit currently answering, and says to use several connections for large files.
- **Routing lists report when they were last CHECKED**, not only when they last changed. A list whose
  upstream is stable is fetched every cycle and written to disk by none of them (rewriting identical
  bytes costs router flash), which made a working refresh read as one that had not run in days.

### Changed
- **One number decides "is there room to install"**, shared by the Components page and the
  diagnostics battery. They previously judged the same disk by two different thresholds, so the same
  free space could read as "enough" on one page and "little room" on the other.
- The storage row now says which question it answered: above the space needed to replace WayHop but
  below what a component install needs, it passes and says so rather than reporting a bare
  "enough free space".
- Counters are pluralised properly. "1 pending changes" is gone; languages with three plural forms
  get three.

### Fixed
- **The OpenWrt installer finishes.** It called two command-line flags the daemon no longer has, so
  every OpenWrt install exited 2 with the binary and config already written and the service never
  started — and the retry diagnosed it as a datapath mismatch, sending the user to verify a problem
  that did not exist. The flags were removed from the Entware installer and the package scripts a
  while ago; the tarball installer, which is what the one-line command runs, was missed. The check
  that should have caught it listed the flags we remembered to delete, in the files we remembered to
  look at; it now derives the permitted set from the daemon's own flag definitions and checks every
  script that runs the binary.
- **One command now installs a working router, not a panel with a to-do list.** Piped from `curl`
  there is no terminal to answer prompts, so every prompt took its default — and the default for
  "install the missing routing packages" was no. The router ended up without `ip`/`nft`/`ipset` and
  the kernel plane had nothing to write with. Those packages, and sing-box, are now installed by
  default. On OpenWrt sing-box is skipped when the overlay has less than 25 MB free, because filling
  a 16 MB flash is how an installer takes a router down.

- **The diagnostics filter filters.** Typing a check's name marked the non-matching rows hidden and
  left every one of them on screen: the `hidden` attribute lost to an explicit `display` rule, so the
  field looked dead. A global rule now makes the attribute win everywhere, which also retires two
  earlier one-selector patches for the same defeat.
- **The router is no longer reported as a client bypassing its own DNS.** Connection tracking writes
  IPv6 expanded while the interface list reports it compressed, so one address in two spellings never
  matched and the router's own encrypted resolver was flagged as a LAN device evading the panel.
- **Domain-based routing lists say when nothing is enforcing them.** Those lists work by the router
  answering the client's DNS; where interception is not in force, a client that asks another resolver
  gets a different address for the same name and its traffic leaves the ordinary way, silently.
- Deleting a failover group now lists every object still pointing at it instead of refusing with one
  reason at a time, and deleting a connection mentions group removal only when a group actually holds
  it.
- Saving a broken profile reports every reference problem at once, so a review cycle no longer fixes
  them one per pass.
- A router refusing to start against a foreign configuration directory now names the directory it
  requires.

## [0.5.5] — 2026-07-25

### Added
- **Per-interface throughput graph** — the dashboard's Internet graph now draws one colour-keyed line
  per tunnel from live `/proc/net/dev` counters, with a hover crosshair + readout of every interface's
  rate at the pointed moment, over a fixed 5-minute scrolling window with a nice-stepped Y axis and
  gently smoothed lines.
- **Per-egress exit tiles** — one tile per enabled exit showing its name, the real WAN exit IP (a live
  per-egress probe on the router, else the connection's server address), country flag, provider, a
  green/red health ring, and its live throughput. Proxy exits (VLESS/SOCKS, no kernel interface) get
  their rate from the sing-box Clash API.
- **Check config** on each connection — validates that one connection's config compiles + passes
  `sing-box check`, replacing the per-row Share/QR export.
- **RAM-only traffic history** — a fresh dashboard seeds the graph with the last few minutes from an
  in-memory ring (`GET /api/system/recent`); nothing is written to flash.
- **Ukrainian + Belarusian** UI translations.

### Changed
- The on-demand **Speedtest** moved from the dashboard to Diagnostics (the graph already shows live
  throughput continuously).
- Quieter 1px exit-tile health rings, uniform tile heights, and the graph/exit-tile palette trimmed to
  eight distinct hues.

### Fixed
- Eight dashboard bugs from an adversarial bug-hunt: stale per-outbound rates on a Clash outage, the
  graph Y-axis/lines not clipped to the visible window, stale series lingering, a first-sample
  over-report, exit-tile dot-colour collisions, an exit bound to a non-tunnel interface stuck on "—",
  and a redundant 1 Hz poll — plus a stray graph-hover crosshair on keyboard navigation.

### Removed
- Per-row throughput sparklines under the failover/connection rows (the exit tiles carry the live rate now).
- **The Plugins catalog and the IPTV module are deferred and no longer ship.** They were already absent
  from the panel — no navigation entry, no route, no mounted `/api/features` or `/api/iptv/*` — while
  ~5.9k lines of backend still compiled into every binary behind a setter nothing called. The code is
  preserved in the development repository, out of the build and out of this one, and the translations
  for those screens are gone from the shipped dictionaries. This retracts the **IPTV plugin** entry
  under 0.5.0 below: that feature is not available in 0.5.5. `internal/plugin` — the AmneziaWG and
  olcRTC engine manager, and `/api/plugins` — is a different subsystem and is unaffected.

## [0.5.4] — 2026-07-23

### Fixed
- Correctness fixes and IPv6 teardown hardening; built on Go 1.26.5; CHANGELOG + release-CI hardening.

## [0.5.3] — 2026-07-22

### Added
- **Signed releases** — the release manifest (`SHA256SUMS.txt`) is signed with usign (openssl-free) and
  verified on-router by the installer; applied-state v2.

### Fixed
- Security + reliability hardening from an external review + bug hunt: injection-safe endpoint
  interface/ID validation, updater install serialization, atomic backup restore, atomicfile/config/demo
  hardening, full UI i18n coverage, and a CI secret scan; installer / kernel-PBR / accessibility fixes.

## [0.5.2] — 2026-07-19

### Added
- Routing + streaming **presets**, **scheduled auto-backup**, a **redacted support bundle**, a
  Reality-destination picker, diagnostics **domain-trace** + **per-device views**, and a per-OS
  subscription page.

### Fixed
- Assorted routing/diagnostics correctness fixes.

## [0.5.1] — 2026-07-14

### Added
- **Device-group routing scope** — apply/block a routing list for only a named set of LAN devices.
- **Kernel-PBR self-heal** — the nft policy-routing plane reinstalls itself if flushed out-of-band
  (fw4 reload / adblock / https-dns-proxy).

## [0.5.0] — 2026-07-06

### Changed
- **Renamed WayHop → WayHop.** Same project, new name. The Go module, binary, service, config paths
  (`/opt/etc/wayhop`, `/etc/wayhop`, …), and self-update repository are all `wayhop` now. The installer
  **migrates an existing WayHop (or older WakeRoute) install in place** — it moves your saved config and
  runtime state to the new paths, removes the old service, and treats a running `wayhop` on the UI port
  as an upgrade — so your connections, groups, and routing rules carry over untouched. (One-time note:
  because the self-update download source is renamed too, a device on the old name needs a single manual
  reinstall to pick up the new update channel; after that, self-update tracks WayHop releases as usual.)

### Added
- **IPTV plugin** — assemble a filtered, de-duplicated M3U playlist from public country / language /
  category catalogs, your own list URLs, or Xtream Codes accounts, and serve it at a private token URL.
  A catalog picker (the same browse-and-add UX as the routing-list catalog) makes public sources one
  click; pin and keep categories, optionally probe streams for liveness, and merge EPG guide data.
  Credentials embedded in Xtream / list URLs never reach logs, error messages, or the UI.
- **Complete translations for all 13 languages** — the panel *and* the new IPTV plugin are fully
  localized (ru, zh, fa, ar, tr, vi, es, fr, de, pt, hi, ja, ko), and a CI guard now blocks a missing
  key or a dropped `{0}`/`{1}` placeholder from ever shipping.
- **Memory ceiling** — the daemon caps its own heap so it stays light on RAM-constrained routers.

## [0.4.0] — 2026-06-29

### Changed
- **Renamed WakeRoute → WayHop.** Same project, new name. The Go module, binary, service, config
  paths (`/opt/etc/wayhop`, `/etc/wayhop`, …), and self-update repository are all `wayhop` now. The
  installer **migrates an existing WakeRoute install in place** — it moves your saved config and runtime
  state to the new paths, removes the old service, and treats a running `wakeroute` on the UI port as an
  upgrade — so your connections, groups, and routing rules carry over untouched.

### Added
- **Low-memory guard for self-update** — a pre-download RAM check refuses an engine or self update that
  wouldn't fit in available memory, instead of risking an out-of-memory kill mid-install on tight routers.
- **Engine uninstall** — installed engines can be removed from the Updater (the running core and
  source-only engines are guarded).

## [0.3.7] — 2026-06-28

### Added
- **Source-based routing** — route by *who's asking*, not just where to. A routing rule can now
  match the **source**: a device IP or subnet, a MAC address, a LAN interface, or a source port —
  so you can send one device (or your whole guest network) out a specific tunnel while everything
  else routes normally, and combine it with the usual destination match. Enforced natively in the
  kernel (nftables on OpenWrt, iptables + ipset on Keenetic / Entware) and by sing-box in TUN mode,
  with the anti-loop and kill-switch carve-outs preserved.
- **Network pickers for routing rules** — two read-only endpoints (`/api/interfaces`,
  `/api/devices`) list the router's network interfaces and DHCP-leased devices, so a rule editor
  can offer dropdowns instead of hand-typed IPs / MACs / interface names.
- **Device-discovery view** — see what each LAN device has actually been reaching (per-client
  external destinations from the live connection table, with the egress each took and the sniffed
  domain where known), so you can spot a service and turn it into a routing rule instead of
  guessing its IPs.
- **DNS-bypass diagnostics** — the "Run all checks" battery now flags two silent
  rule-won't-fire causes: a source-routing rule whose interface doesn't exist, and a LAN client
  resolving names through its own public DoH/DoT resolver (which bypasses the router so
  domain-based rules never apply to it). A curated public-resolver list is available to build a
  one-click block.
- **Per-domain trace** — type a domain and see where its traffic actually goes: the resolved IPs,
  the live connections to them and the exit each took (the observed truth, from the connection
  table), plus the configured rules / lists / kernel carve-outs that reference it. Answers "why
  isn't *this* site going through the VPN" without nslookup + manual CIDR tests.
- **Correct install commands in recommendations** — when WayHop suggests installing a package
  for native routing, it now shows the command for *your* router's package manager (`apk add …` on
  newer OpenWrt, `opkg install …` elsewhere) instead of a hardcoded one.
- **Restore a routing-profile backup** — the whole routing config (endpoints, groups, rules, lists)
  can now be restored from a backup, so you can roll back a bad change or migrate a complete setup to
  another router. The download side already existed; this adds the upload/restore side, validated
  before it lands (a bad backup is rejected, your current config untouched).
- **Optional drop-on-failover for groups** — a failover or selector group can now be set to drop its
  existing connections when it switches exits, so in-flight connections move off a just-failed exit
  onto the healthy one immediately instead of hanging until they time out. Off by default, which
  keeps long-lived transfers alive across a switch.
- **Kill switch for kernel-routed groups** — a group can now be set to fail closed: if its tunnel
  goes down, traffic that was using it is dropped rather than falling back to your normal internet
  connection. Off by default; turn it on for a group whose traffic must never leave unprotected.
- **TLS handshake fragmentation (anti-DPI)** — a TLS-based connection can now split its handshake so
  a firewall that blocks by inspecting the server name in the first packet can't see it. Off by
  default; enable it on a TLS endpoint that a network is blocking by SNI. (Not used with Reality,
  which already hides the server name.)
- **AnyTLS protocol** — import an `anytls://` link (or add one by hand) and route through AnyTLS, a
  newer TLS-based protocol designed to resist traffic-analysis fingerprinting of proxied TLS.
- **Detects your router's native VPN support** — WayHop now checks which protocols your router can
  run directly in its kernel (WireGuard, AmneziaWG) versus which need sing-box, and tailors its
  install recommendations to that.
- **Route through a VPN tunnel your router already has** — if WireGuard / AmneziaWG tunnels are
  already configured on the router, WayHop can detect them and route through one directly without
  re-entering its keys. It never modifies or tears down a tunnel the system owns.
- **Runs without sing-box when your setup is fully native** — a fast-mode profile that uses only
  kernel-native tunnels now runs entirely on the router's own routing, and WayHop stops sing-box
  instead of leaving it running as a redundant path — less memory and CPU for the same result.

### Fixed
- **Kill switch enforced on the iptables routing plane too** — a fail-closed group on a Keenetic / Entware
  (iptables) router could still leak to the WAN when its tunnel dropped; the fail-closed drop is now
  rendered on that plane as well, matching the nftables path.
- **Fail-safe rollback no longer double-starts sing-box** — on a fully kernel-routed (native) profile, an
  automatic rollback no longer brings a redundant sing-box core up over the kernel datapath.
- **TCP MSS clamped on tunnel egresses** — SYN packets leaving any tunnel get their MSS clamped to the path
  MTU, fixing stalls / hangs from oversized packets over WireGuard/AmneziaWG.
- **Established flows keep their tunnel** — a connection re-adopts its chosen exit from the connmark, so it
  no longer falls back to the WAN mid-connection when its destination later leaves an auto-refreshing list.
- **No routing loop for a peer IP inside a routed range** — the anti-loop bypass is now applied first and is
  terminating, so a tunnel's own server IP can't be marked back into the tunnel.
- **SSRF guards cover NAT64 / 6to4** — the subscription-fetch and reachability-probe guards now decode the
  IPv4 embedded in NAT64 (`64:ff9b::/96`) and 6to4 (`2002::/16`) addresses and refuse internal targets.
- **Share links import despite odd node names** — a link whose name contains `[Interface]` or olcRTC-like
  text is no longer misclassified as a `.conf` / olcRTC config and dropped.
- **Source-routed IPv6 no longer leaks to the WAN (OpenWrt)** — a rule matched only by source (a LAN
  interface, MAC address, or source port) or by a source IPv6 range marked IPv6 packets for the tunnel,
  but the OpenWrt nftables path didn't install the matching IPv6 policy rule — so those packets fell
  through to your normal internet connection instead of the tunnel. The IPv6 datapath is now emitted
  whenever the rules mark IPv6 (matching the Keenetic path), closing the leak.
- **A group's chosen exit now survives a reboot** — when a profile had failover/selector groups but
  no list-based routing, the selected member reset to the first one on every restart or config apply.
  The selection is now remembered across reboots.
- **Health and throughput now shown for kernel-routed tunnels** — a WireGuard / AmneziaWG tunnel
  routed entirely in the kernel (fast mode) previously showed Unknown health and zero traffic on the
  dashboard, because both readings came only from the proxy engine, which such a tunnel bypasses. Its
  health is now probed directly through the interface and its throughput read from the interface's own
  counters, so the dashboard and metrics reflect the real state — for the tunnels and for the failover
  groups built on them.
- **The share-safe config backup no longer leaks the subscription URL** — the default (redacted) config
  export masked the subscription token but not the subscription URL, which often embeds a per-account
  token in its path. The URL is now masked too; the full value is still included with the explicit
  "include secrets" option.
- **A configuration edit that fails to save no longer appears applied** — if writing the profile failed
  (e.g. a full router overlay), the edit stayed in memory and the panel showed it as applied while it
  silently vanished on the next reboot. A failed save now leaves the configuration exactly as it was.
- **A second Apply in quick succession can no longer trigger a stale rollback of the previous one** — if
  a new "Apply (until reboot)" landed while an earlier apply's fail-safe window was deciding to roll
  back, the old window could roll back (or even reboot) on top of the just-applied config. Each Apply
  now cleanly supersedes the previous fail-safe window.
- **Clash/mihomo subscriptions with HTTP/2 endpoints or nested failover groups now load** — two export
  defects could make a strict mihomo client reject the WHOLE subscription: an HTTP/2 endpoint's host
  was emitted as a quoted string instead of a list, and a failover group that nested an unexportable
  group left a dangling reference. Both are fixed.

### Security
- **Remote-server provisioning now rejects a malformed SSH username** — the "set up a server" form
  validated the host but not the SSH user, so a crafted username could be misread by the ssh client as
  a command-line option and run a command on the router. The user is now validated (matching every other
  SSH action), with an extra end-of-options guard on the ssh invocation as a second layer.
- **The Reality dest/SNI checker can no longer be steered at internal addresses** — its block on
  internal targets was applied at name-resolution time and could be sidestepped by a hostname that
  re-resolved to an internal IP at connect time. The check now also runs on the address actually dialed,
  matching the subscription fetcher.

## [0.3.3]

### Added
- **Subscription auto-refresh** — keep an imported subscription current automatically. Turn it
  on in Settings (pick an interval, or hit *Refresh now*) and WayHop periodically re-fetches
  the URL and adds any servers the provider has rotated in, with no manual re-import. The card
  shows when it last ran and how many connections it added.
- **Failover groups in the Clash subscription** — a Clash / Clash-Meta client subscribed to
  WayHop now receives your failover groups as real `url-test` / `fallback` / `select` groups,
  so it keeps the same automatic best-server selection the panel does instead of a flat list.
- **SSH host-key pinning for the server provisioner** — provisioning a remote VPS now pins its
  SSH host key to a persistent file (so a later changed key is caught) and prints the key's
  SHA-256 fingerprint, so you can verify it out-of-band against your provider's console.
- **A larger error knowledgebase** — Diagnostics now explains more common sing-box / AmneziaWG
  failures in plain language with a fix: config parse errors, connection-reset (DPI) drops,
  IPv6 *network unreachable*, TLS-handshake timeouts, AmneziaWG `awg-quick` DNS/route conflicts,
  and a failover tier whose health check can't reach its target.

### Changed
- **Diagnostics show how often each problem occurred** — a recurring error now carries a ×N
  count and rises to the top, so a persistent failure stands out from a one-off blip.

### Fixed
- **The Clash subscription now imports cleanly into real Clash / Clash-Meta clients** — boolean
  fields (`tls`, `skip-cert-verify`, `udp-over-tcp`) and the WARP `reserved` list are emitted in
  the exact YAML shapes the client expects; before, they were quoted in a way a strict parser
  rejected, which could fail the whole config.
- **Importing two variants of the same server no longer drops one** — e.g. a WebSocket entry and
  a Reality entry on the same host:port are kept as distinct connections (and auto-refresh
  likewise picks up a server that switched transport or TLS).
- **A corrupt or empty config no longer blocks start-up** — a zero-length `config` / `profile` /
  `servers` file (the typical result of a power loss) is recreated with defaults instead of
  bricking the panel; a failed config save no longer leaves memory and disk out of sync.
- **OpenWrt routers with AmneziaWG are no longer told to install plain WireGuard** they already
  have — the AmneziaWG kernel module carries vanilla WireGuard too.
- **Share links escape special characters** in passwords and connection names correctly.
- **A Reality connection imported with a standard-base64 public key now generates a valid config** —
  the key is normalized to the url-safe base64 the proxy core requires, so a `+/=`-style key (rather
  than the url-safe form) no longer produces a config that fails to load on apply.
- **Sturdier failover & supervision** — the Apply rollback can no longer fire twice, and the
  sing-box watchdog won't restart a core you deliberately stopped; a boot-time config-generation
  error is logged instead of silently leaving routing down.
- More accurate per-interface ping latency and per-connection speed tests.

### Security
- **Self-update is checksum-verified** — the WayHop binary is replaced only when its release
  asset's SHA-256 digest is present and matches; the update tag and release metadata are now
  validated and size-capped.
- The subscription-fetch and reachability-probe guards also block carrier-grade-NAT
  (`100.64.0.0/10`) targets, closing an SSRF gap.

## [0.3.2]

### Added
- **Flow-offload controls in Settings** — turn on the kernel/hardware fast path for general
  (non-tunnel) traffic from the Routing-mode card: Off / Software / Hardware, with optional
  device pinning (blank auto-detects the WAN uplink + LAN bridge). Your tunnel carve-outs
  (calls, VoWiFi, blocked sites) are mark-routed and automatically excluded from the
  flowtable, so they keep working while everything else gets the line-rate forwarding path.
- **Flow-offload status check** in the Diagnostics health battery — shows whether the fast
  path is active and flags the throughput left on the table when it is off.

### Changed
- **Design system** — spacing, typography and headings are now a documented token scale (a
  4px spacing grid and a six-step type scale replacing ~14 ad-hoc font sizes), for a cleaner,
  more consistent look across every page in both themes.
- **Richer empty states** — first-run placeholders show a clear title plus a short how-to
  hint instead of a single long sentence.

### Fixed
- The sidebar no longer shifts a few pixels between pages when the scrollbar appears or
  disappears (the scrollbar gutter is now reserved).
- The Add/Edit-connection form's Server/Port row no longer overflows on narrow phones.
- Mobile polish — modals use dynamic viewport height (no clipping on landscape phones),
  respect the safe-area inset, and meet the 44px touch-target minimum.
- A boot-time config-generation failure is now logged instead of silently leaving routing
  down with no trace after a reboot.

### Accessibility
- The reachability-matrix latency column conveys its quality with a non-color cue and a
  screen-reader label, not color alone.

## [0.3.1]

### Added
- **Settings backup & restore** — download the whole configuration as a file (secrets
  redacted by default, included only on request), restore it from a backup, or reset to
  defaults. Reset keeps your panel address, UI port, host allow-list and subscription
  token, so it can never lock you out.

### Changed
- **Settings page** — secret fields (Clash secret, watchdog webhook) are masked with a
  reveal toggle; client-side validation catches a bad listen/port/URL before saving; an
  unsaved-changes guard; and a clearer split between **Save** (store config) and **Apply**
  (regenerate routing), with a prompt to Apply after a routing-mode change.
- **Accurate "restart needed"** — saving reports a restart only when a startup-time field
  actually changed (bind / ports / proxy core / demo); hot fields apply without one.
- **Host allow-list is now hot** — a saved allow-list takes effect on the next request (no
  restart), and a too-narrow one is recoverable straight from the UI instead of via SSH.

### Fixed
- Config validation (`listen`/`clash` host:port, port range + uniqueness, routing-mode and
  offload enums, webhook URL) is enforced fail-closed by the API and warned-only at load.
- Persist the `offload` / `offload_devices` fast-mode settings the config API used to drop.

### Security
- Config export redacts the Clash secret, subscription token and watchdog webhook by default.

## [0.3.0]

### Added
- **Keenetic kernel-PBR backend** *(built and tested, **not wired into the apply path** — see the
  platform matrix in the README; `fast`/`hybrid` are refused on Keenetic and `tun`/`mixed` are used
  instead)* — native iptables + ipset policy routing for KeeneticOS
  routers (which ship no nftables), compiled from the same routing model as the OpenWrt path:
  `hash:net` ipsets, mangle fwmark marking, per-list `ip rule`/`ip route` tables, a 1-minute
  **load-independent failover cron** (RX-counter → WireGuard-handshake → ICMP liveness, with
  miss-hysteresis so a transient probe miss can't flap a list onto the WAN), a `netfilter.d`
  re-assert hook, and a scripted cutover/rollback that leaves the default path untouched.
- **Summarise live connections by destination IP** — each remote IP groups the ports it used,
  with per-port byte counts on hover.
- **DPI-desync engine (nfqws2)** — supervised as a long-running plugin (groundwork for a
  direct-path desync routing target).

### Fixed
- **Per-exit reachability test** now probes native kernel tunnels iface-bound
  (`curl --interface`) instead of only through the proxy core, so AmneziaWG/WireGuard exits
  report reachability correctly — with an **SSRF guard** (internal/metadata targets refused,
  the resolved public IP pinned to defeat DNS-rebind) and IPv4 preference so a v6-first host
  isn't a false negative.
- **Monitor mode** — detect an independently-running proxy core via the Clash API, so the UI
  no longer shows "core not running" while live traffic is flowing.
- **Kernel-plane forwarding correctness** — NAT forwarded LAN traffic on every failover-member
  tunnel; keep LAN/private-destination replies on the main routing table (so a re-marked reply
  can't loop back out the tunnel); and wire a symmetric IPv6 datapath so a marked v6 packet
  routes through the tunnel instead of leaking to the WAN.

## [0.2.0]

### Added
- **Diagnostics health battery** — a one-click *"Run all checks"* that fans out across the
  core, internet, tunnels, exit IP, clock, IPv6, DNS and system resources, then shows a
  verdict-first banner with expandable per-check rows (cause, fix and deep links) and a
  copyable Markdown report.
  - **Exit-IP geolocation** — the active exit's country (flag), ISP and AS number.
  - **Blocked-sites reachability** — probes representative censored hosts through every exit
    so you can see at a glance whether a tunnel still carries them.
  - **DNS-over-HTTPS health** — confirms encrypted DNS resolvers actually answer
    (DNS rcode checked, not just HTTP 200), plus **IPv6-leak** and **router clock-skew**
    checks the browser can't run itself.
  - **Per-row re-check** and a **support-grade report** with default-on redaction of public
    IPs, keys and tokens.
  - **Sortable reachability matrix** (Exit · Status · Latency) with a mobile card layout.
- **Redesigned Dashboard** — status hero, live RAM/CPU/uptime strip, per-tunnel latency
  sparklines, grouped health with severity, a live connections table with top talkers, and
  the public exit IP.
- **Kernel-native policy routing** — an optional `hybrid` mode that programs per-destination
  carve-outs directly with `nft` + `ip rule` fwmark tables, alongside the sing-box TUN gateway.
- **Self-update** — WayHop can check for and install its own releases, with opt-in auto-update.
- **Mobile-responsive panel** and additional UI translations.

### Changed
- Import/validation hardening across transports (ws/gRPC/httpupgrade), TLS/Reality/uTLS,
  TUIC ALPN, IPv6 hosts and WireGuard keys.
- Backend health probes now run concurrently.

### Fixed
- Numerous generator and config round-trip fixes.

### Security
- **Same-origin (CSRF) guard** — state-changing requests carrying a cross-origin
  `Origin`/`Referer` are rejected, so another site open in a LAN browser can't drive
  Apply / Rollback / Restart through the panel.
- **Anti-clickjacking + hardening headers** on every response — `X-Frame-Options: DENY`
  and a `frame-ancestors 'none'` CSP, plus `X-Content-Type-Options: nosniff` and
  `Referrer-Policy: no-referrer`.
- **Content-Security-Policy `script-src 'self'`** — neutralises injected/reflected scripts
  (the bundled UI loads only same-origin scripts).
- **Request-body size cap** — bounds memory so one oversized request can't OOM a low-RAM
  router and take the proxy core down with it.
- **SSRF guard** on subscription fetches — a user-supplied URL can't be turned into a
  request against the router's own control API, other LAN hosts or cloud metadata.
- **Optional Host allow-list** (`allowed_hosts`, Settings → Security) — pin which Host
  headers the panel serves, as a DNS-rebinding defense; empty (default) allows any.
- See the **Security** section of the README for the trust model. The panel is
  unauthenticated and LAN-trust by design — do not expose `:8088` to the internet without
  fronting it with authentication + TLS.

## [0.1.0] — Initial public release

First public release of WayHop: a self-hosted web panel for configuring any VPN/proxy
protocol on Entware/OpenWrt routers, with failover, health checks and live traffic graphs.

### Added
- Go daemon with the dark/light web UI embedded in a single static binary.
- **Connections** — paste-link / subscription / `.conf` import for VLESS-Reality, Hysteria2,
  TUIC, AmneziaWG, WireGuard, Shadowsocks, Trojan, VMess and more, including olcRTC.
- **Failover groups** built on sing-box `urltest`, with a watchdog that autostarts and
  crash-restarts the core with backoff.
- **Selective routing** — list-based, per-destination routing through any tunnel, namespaced
  away from an existing policy-routing setup via a dedicated fwmark + table.
- **Dashboard** with a live traffic graph and per-tunnel health, **Diagnostics** (per-tunnel
  speedtests), **Updater**, **Init Server** (SSH-provision a VPS into an endpoint) and **Settings**.
- Per-Apply fail-safe rollback and a researched error knowledgebase.
- CI: `go vet` + `go test -race`, cross-builds for `mipsle`, `mips`, `arm` v7, `arm64`, `amd64`,
  and tagged GitHub Releases with per-arch Entware + OpenWrt tarballs and `SHA256SUMS.txt`.
