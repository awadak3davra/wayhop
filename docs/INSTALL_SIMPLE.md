# WayHop, step by step

[Русский](INSTALL_SIMPLE.ru.md)

For a router with OpenWrt, or a Keenetic (its own part is [below](#keenetic-first-entware)). You need a
computer connected to the router, the router's password, and 10 minutes. The router needs about 30 MB of free space
and 128 MB of memory or more. If something does not fit, the installer says so and changes nothing.

## Install

1. **Open a terminal.** Windows: press the Windows key, type `powershell`, press Enter. macOS: press
   Cmd+Space, type `terminal`, press Enter.

2. **Find the router's address.** Windows: type `ipconfig` and press Enter, the address is after "Default
   Gateway". macOS: type `route -n get default` and press Enter, the address is after "gateway".

3. **Log in to the router.** Type this with your router's address, then press Enter:

   ```sh
   ssh root@ROUTER-ADDRESS
   ```

   To the question about continuing answer `yes`. Then type the router's password (it is the one of its web page).
   Nothing appears on the screen while you type, that is normal.

4. **Paste this line and press Enter.** In PowerShell the right mouse button pastes, on macOS Cmd+V.

   ```sh
   wget -qO- https://awadak3davra.github.io/wayhop-feed/wayhop.sh | sh
   ```

   It takes a minute or two. If it asks about sing-box, press Enter to agree: many kinds of connections need it.

5. **Open the address it prints**, like `http://ROUTER-ADDRESS:8088`, in a browser on the same network. Make
   up a login and a password of 12 characters or more. Then add your first connection there.

## Update and remove

Log in again (step 3) and paste the same line: it shows a menu. Type `1` to update or `2` to remove.
Removing keeps your settings and connections, unless you answer `y` to the question about deleting them.

## Keenetic: first Entware

WayHop runs inside Entware, a set of extra programs for the router. Entware is set up once:

1. In the router's web page add the component "Open Package support" (OPKG).
2. Put Entware on a USB drive formatted as ext4:
   [Keenetic's own guide](https://support.keenetic.com/titan/kn-1811/en/20980.html). Some models can use their
   [internal storage](https://support.keenetic.com/titan/kn-1811/en/18482-installing-opkg-entware-in-the-router-s-internal-memory.html)
   instead (KeeneticOS 3.7 or newer); check that it has 30 MB free. Both pages are for one model; the
   installer file depends on the router's processor, so choose your model on that site.
3. Log in with `ssh root@ROUTER-ADDRESS -p 222`. If that does not connect, leave out `-p 222`. The first
   password is `keenetic`. Change it at once: type `passwd`, press Enter, and type a new one twice.
4. Paste this line instead of the one in step 4 above. It first adds curl, because the router's own
   `wget` does not check that the site is the real one:

   ```sh
   opkg update && opkg install curl ca-bundle && curl -fsSL https://awadak3davra.github.io/wayhop-feed/wayhop.sh | sh
   ```

## Keenetic: lists of sites

A Keenetic routes by address. To send a site by its name (YouTube, your own sites) WayHop has to learn the site's
addresses, and it learns them from dnsmasq, a small DNS program from Entware. You set it up once. Lists of
addresses, marked "Addresses" among the ready-made lists, work without it.

1. Log in to Entware (step 3 above) and paste these lines:

   ```sh
   opkg update && opkg install dnsmasq-full
   F=/opt/etc/dnsmasq.conf; [ -e $F.before ] || cp $F $F.before; mkdir -p /opt/etc/dnsmasq.d
   grep -q '^server=' $F || printf '\nno-resolv\nserver=9.9.9.9\nserver=1.1.1.1\nlocal-service\n' >> $F
   grep -q '^conf-dir=/opt/etc/dnsmasq.d' $F || printf '\nconf-dir=/opt/etc/dnsmasq.d/,*.conf\n' >> $F
   dnsmasq --test -C $F
   ```

   The last line must be `dnsmasq: syntax check OK.` If it is not, stop here: nothing on the router has changed yet.

2. Open `http://ROUTER-ADDRESS/a` in the browser, log in as on the router's web page, and run these two commands
   one after the other. They hand the home's DNS to dnsmasq:

   ```
   opkg dns-override
   system configuration save
   ```

3. Restart the router. Then open WayHop and press "Review & Apply".

If sites stop opening, go back: on the same page run these, then restart the router.

   ```
   no opkg dns-override
   system configuration save
   ```

The home's DNS questions now go to 9.9.9.9 and 1.1.1.1 unencrypted. To encrypt them, open the DNS page in WayHop.

## If something goes wrong

| What you see | What to do |
|---|---|
| `Connection refused` or `timed out` after `ssh` | Check the address (step 2) and that the computer is on this router's network. On a Keenetic try with and without `-p 222`. |
| `Permission denied` | The password is wrong. OpenWrt: the password of its web page. Keenetic: the Entware one, at first `keenetic`. |
| `REMOTE HOST IDENTIFICATION HAS CHANGED` | Normal after the router was reset or got new firmware. Type `ssh-keygen -R ROUTER-ADDRESS`, then log in again. |
| "No internet on the router", or "WayHop's site does not open" | Check that sites open on a phone connected to this router. If they do, set the DNS server 1.1.1.1 in the router's internet settings. |
| "Not enough free space" | Remove packages you do not use. On a Keenetic use a USB drive instead of the internal storage. |
| The panel asks for a password you do not remember | Log in to the router over SSH (steps 1 to 3) and run `wayhop reset-password`. It prints a new password; settings and connections stay. |

Something else? Open an [issue](https://github.com/awadak3davra/wayhop/issues) and paste the last lines from the terminal.
