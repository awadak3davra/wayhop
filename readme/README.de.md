<div align="center">

<img src="../.github/assets/banner.png" alt="WayHop" width="760">

**Ein Router-Webpanel für moderne VPN- und Proxy-Protokolle, mit Failover, selektivem Routing und einem „Anwenden“, das sich selbst zurücknimmt.**

[English](../README.md) · [Русский](../README.ru.md) · [Українська](README.uk.md) · [Беларуская](README.be.md) · **Deutsch** · [Español](README.es.md) · [Français](README.fr.md) · [Português](README.pt.md) · [Türkçe](README.tr.md) · [فارسی](README.fa.md) · [简体中文](README.zh-CN.md)

[![License: MIT](https://img.shields.io/badge/license-MIT-22a06b?style=flat-square)](../LICENSE)
[![Release](https://img.shields.io/badge/release-v0.6.8-0097dc?style=flat-square)](../../../releases/latest)
[![Go](https://img.shields.io/badge/go-1.25+-00ADD8?style=flat-square&logo=go&logoColor=white)](../go.mod)
[![Platforms](https://img.shields.io/badge/router-OpenWrt%20%C2%B7%20Keenetic%20%C2%B7%20Entware-151c28?style=flat-square)](#unterstützte-plattformen-und-cpus)
[![Arches](https://img.shields.io/badge/arch-mipsle%20%C2%B7%20mips%20%C2%B7%20arm%20%C2%B7%20arm64%20%C2%B7%20amd64-555?style=flat-square)](#unterstützte-plattformen-und-cpus)

</div>

<div align="center">
<img src="../.github/assets/wayhop-demo.gif" alt="Rundgang durch das WayHop-Webpanel" width="820">
</div>

## Was es ist

WayHop ist eine einzelne statische Go-Binärdatei, in die die Weboberfläche bereits eingebaut ist. Es
läuft als Dienst auf Ihrem Router und steuert [sing-box](https://github.com/SagerNet/sing-box) vom
Browser aus. Sie fügen einen Freigabelink, eine Abonnement-URL oder eine `.conf` ein, wählen aus, was
darüber laufen soll, und klicken auf „Anwenden“.

WayHop lauscht auf einem eigenen Port (standardmäßig `:8088`) und schreibt seine eigene Konfiguration
und seine eigenen Routing-Regeln im Kernel. Die VPN-Einstellungen der Router-Firmware verändert es
nicht, und es leitet nur den Datenverkehr um, den es selbst markiert. So verträgt es sich mit allem,
was die Firmware bereits tut.

**Für wen es ist.** Für alle, die schon OpenWrt oder Entware unter `/opt` nutzen (dazu gehören die
meisten Keenetic-Router mit Originalfirmware) und die JSON-Dateien für sing-box, Skripte für
Policy-Routing und SSH-Sitzungen bisher von Hand pflegen.

**Was es nicht ist.** Kein VPN-Dienst: Die Server bringen Sie selbst mit. Kein Ersatz für die
Firmware. Keine eigene Umsetzung von Protokollen: WayHop steuert Cores, die andere pflegen.

**Wie ausgereift es ist.** Noch vor 1.0, und die Versionsnummer sagt das auch so. Das Panel, die
Routing-Ebenen und das Anwenden mit Zurücknehmen sind täglich auf OpenWrt- und Keenetic-Geräten im
Einsatz, und jedes Release durchläuft eine Reihe von Prüfungen, bei der ein Rückschritt den Build
scheitern lässt. Was „vor 1.0“ in der Praxis heißt: Das Format der gespeicherten Konfiguration kann
zwischen zwei Releases noch neue Felder bekommen (sie werden übernommen, nicht verworfen), und eine
Einstellung kann umbenannt werden, wenn ihr alter Name in die Irre führte. Bei Updates bleibt Ihre
Konfiguration erhalten; das Installationsprogramm legt eine Sicherung an, bevor es die Binärdatei
austauscht.

<div align="center">
<img src="../.github/assets/dashboard.png" alt="WayHop-Übersicht" width="820">
</div>

<details align="center">
<summary><b>Weitere Screenshots</b></summary>

| Verbindungen | Failover-Gruppen |
|:---:|:---:|
| <img src="../.github/assets/connections.png" width="400"> | <img src="../.github/assets/failover.png" width="400"> |
| **Routing** | **Diagnose** |
| <img src="../.github/assets/routing.png" width="400"> | <img src="../.github/assets/diagnostics.png" width="400"> |

</details>

## Was es besonders macht

- **Anwenden lässt sich standardmäßig rückgängig machen.** Normales Anwenden gilt bis zum Neustart; in
  den Flash wird nichts geschrieben, bis Sie auf „Speichern“ klicken. Verliert der Router nach dem
  Anwenden die Internetverbindung, stellt WayHop die vorherige Konfiguration von selbst wieder her
  (standardmäßig nach etwa 45 s fehlgeschlagener Verbindungsprüfungen). Als letzten Ausweg gibt es
  einen abgesicherten automatischen Neustart, der aber ausgeschaltet ist, solange Sie ihn nicht
  einschalten.

- **Routing im Kernel, wo der Kernel es kann.** Routing-Regeln werden in einen Policy-Routing-Plan
  übersetzt (eine `nftables`-Tabelle auf OpenWrt, Mangle-Markierungen mit `ipset` + `iptables` auf
  KeeneticOS), unter einem eigenen Tabellennamen von WayHop und mit einer eigenen fwmark. Im Modus
  `fast` gelangt gewöhnlicher LAN-Datenverkehr gar nicht erst in den Userspace; umgeleitet werden nur
  die Ziele, die Sie herausgreifen.

- **Das Panel lehnt ab, was das Gerät nicht kann.** Jeder Routing-Modus, jede Bedingung und jedes
  Protokoll wird anhand von drei getrennten Fragen geprüft: Kann dieses Betriebssystem das, ist es in
  diesem Build in das Anwenden eingebunden, und sind die nötigen Binärdateien und Module gerade
  vorhanden? Ein Modus, für den die Antwort kein klares Ja ist, wird von der API abgelehnt und nicht
  bloß in der Oberfläche ausgegraut. So kann das Anwenden keinen Erfolg melden, wenn in Wirklichkeit
  kein Datenverkehr fließen würde.

- **Es sagt, wenn es etwas nicht sehen kann.** Eine Diagnose, die nichts zu messen hatte, meldet `n/a`
  statt eines grünen Häkchens. Eine Routing-Liste, die vollständig vom Kernel getragen wird, trägt den
  Vermerk *vom Kernel geroutet*, statt einen irreführenden Zähler mit `0` Bytes zu zeigen.

- **Keine Abhängigkeiten bis zum Anwenden.** Die Binärdatei braucht zur Laufzeit nichts weiter;
  Oberfläche, Diagnose, Import und Konfiguration funktionieren schon, bevor sing-box installiert ist.
  sing-box wird gebraucht, um eine Proxy-Konfiguration tatsächlich auszuführen. WireGuard/AmneziaWG,
  das vollständig im Kernel läuft, braucht es nicht, und im Modus `fast` (KeeneticOS und OpenWrt)
  brauchen es auch verschlüsseltes DNS und entfernte `.srs`-Listen nicht: Der eigene DNS-Forwarder von
  WayHop bedient DoH, DoT und einfache Resolver und liest Regelsätze selbst. Der Proxy-Core startet
  also nur, wenn eine Verbindung oder eine Funktion, die nur er hat, ihn wirklich benötigt.

- **FakeIP für eine Liste, bei der gemeinsam genutzte Adressen stören** (Modus `fast` auf KeeneticOS).
  Jeder Name der Liste bekommt eine eigene Adresse aus `198.18.0.0/15` und wird über den Tunnel dieser
  Liste aufgelöst. Eine Website, die sich eine CDN-Adresse mit einem Namen aus der Liste teilt, folgt
  ihm deshalb nicht in den Tunnel.

## Protokolle

| Protokoll | Hinweise | Läuft auf |
|---|---|---|
| **VLESS** | Reality oder TLS, uTLS-Fingerprints; TCP, WebSocket, gRPC, HTTP/2, HTTPUpgrade | sing-box |
| **VMess** | dieselben Transporte | sing-box |
| **Trojan** | TLS, mit denselben Transporten | sing-box |
| **Shadowsocks** | AEAD- und SS-2022-Chiffren; `obfs-local` / `v2ray-plugin` werden durchgereicht | sing-box |
| **Hysteria2** | QUIC, Salamander-Verschleierung, Port-Hopping; ein Server ohne öffentliche Adresse über einen Hysteria-Realm (sing-box 1.14+) | sing-box |
| **TUIC v5** | QUIC, wählbare Staukontrolle, UDP-Relay `native`/`quic` | sing-box |
| **AnyTLS** | TLS mit Optionen für SNI und uTLS-Fingerprint | sing-box |
| **Snell** | v4 (optionale HTTP-Verschleierung) und v6 (Traffic-Shaping); v5 aus einer Clash- oder Surge-Konfiguration läuft als v4 | sing-box 1.14+ |
| **WireGuard** | Kernel-Schnittstelle, wo vorhanden, sonst ein sing-box-Endpoint | Kernel / sing-box |
| **AmneziaWG** | WireGuard plus Verschleierung durch Junk-Pakete (Parameter 1.x, 2.0 und 3.x) | Kernel / `amneziawg-go` |
| **ByeDPI** | kein Tunnel: ein lokaler Proxy auf dem Router, der den Anfang jeder Verbindung umformt (Aufteilen von Paketen und ähnliche Verfahren); eine Routing-Liste lässt sich wie an jeden anderen Ausgang dorthin leiten (auf KeeneticOS noch nicht) | `ciadpi` (Komponenten) |
| **OpenConnect** | Cisco AnyConnect / ocserv, GlobalProtect, Fortinet, F5, Pulse und NC: Benutzer + Passwort, Gruppe, TOTP, ein Pin des Serverzertifikats; Eingabe im Formular (ein Profilformat gibt es nicht) | sing-box 1.14+ |
| **SSH** | jeder Server, der eine SSH-Anmeldung annimmt, ohne dass dort etwas installiert wird: Benutzer + Passwort oder ein privater Schlüssel (und seine Passphrase), die Host-Schlüssel des Servers werden festgelegt. Ohne sie wird jeder Server akzeptiert, und die Übersicht vor dem Anwenden weist darauf hin. Nur TCP: kein UDP, daher laufen Anrufe, Spiele und DNS über UDP nicht hindurch | sing-box |
| **OpenVPN** | Client-Profile (`.ovpn`) mit eingebetteten Zertifikaten: UDP oder TCP, mehrere Server, `tls-auth` / `tls-crypt` / `tls-crypt-v2`, Benutzer + Passwort oder ein Client-Zertifikat, statischer Schlüssel | sing-box 1.14+ |

Importieren lässt sich aus: `vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, `hy2://`,
`hysteria2+realm://`, `tuic://`, `anytls://`, `wireguard://`, `ssh://` (Benutzer und Passwort; der
private Schlüssel und die Host-Schlüssel gehören ins Formular); einer WireGuard- oder
AmneziaWG-`.conf`; einem Clash- / Clash-Meta-YAML; einer sing-box-Konfiguration; einem
OpenVPN-Profil `.ovpn`; Surge-Zeilen `[Proxy]` oder einem Surge-Profil; oder einer Abonnement-URL.
Bei Abonnements erkennt WayHop selbst, ob base64 oder Klartext vorliegt, importiert jeden Link
einzeln, damit ein fehlerhafter Eintrag nicht den ganzen Import scheitern lässt, und entfernt
Duplikate anhand des Inhalts (gleiches Protokoll, gleicher Server, gleicher Port und gleiche
Zugangsdaten), niemals anhand des Anzeigenamens.

Das Panel kann auch einen Server für Sie aufsetzen: **„Server einrichten“** erzeugt ein idempotentes
Installationsskript und führt es (per SSH) auf einem frischen Debian/Ubuntu-VPS aus, für AmneziaWG,
WireGuard, VLESS-Reality, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, AnyTLS oder Snell. Anschließend
importiert es die Client-Konfiguration, die das Skript ausgibt. Es kann außerdem einen MTProto-Proxy
(telemt) hinzufügen und dessen Link `tg://proxy` für Telefone liefern. Zugangsdaten werden weder
gespeichert noch protokolliert.

Der Router selbst kann Telegram ohne Tunnel übertragen: Die **„Telegram-Brücke“** betreibt
[tg-ws-proxy-rs](https://github.com/valnesfjord/tg-ws-proxy-rs) (Komponenten) als lokalen
MTProto-Proxy auf der LAN-Adresse. Er reicht die Verbindung jedes Clients über WebSocket und TLS an
die eigenen Web-Domains von Telegram weiter oder nutzt dafür eine Cloudflare-Domain oder einen
Cloudflare-Worker. Die Brücke lauscht nur im LAN, läuft ohne root und liefert einen Link
`tg://proxy` mit QR-Code (Einstellungen → Telegram-Brücke).

## Unterstützte Plattformen und CPUs

| | OpenWrt | Entware unter `/opt` (auch Keenetic) |
|---|:---:|:---:|
| Installieren, als Dienst laufen, sich selbst aktualisieren | ja | ja |
| Alle Protokolle, Failover, Zustandsüberwachung, Diagnose | ja | ja |
| Routing `mixed` und `tun` | ja | ja |
| Policy-Routing im Kernel (`fast` / `hybrid`) | braucht `nftables` | braucht `ipset` + `iptables` |
| Einzelne Domains im Modus `fast` herausgreifen (ohne TUN) | über nftables-Sets von `dnsmasq-full` | über ipsets von `dnsmasq` |

Init-Systeme: `procd` auf OpenWrt (`/usr/sbin`, `/etc/wayhop`, `/etc/init.d`), busybox sysvinit auf
Entware (`/opt/sbin`, `/opt/etc/wayhop`, `/opt/etc/init.d/S99wayhop`). Paketmanager: `opkg` (OpenWrt
bis 24.10 und Entware) oder `apk` (OpenWrt 25.12+).

CPUs: `mipsle`, `mips` (Big-Endian), `arm` (ARMv7), `arm64`, `amd64`. Die MIPS-Builds nutzen
Softfloat. **ARMv6, ARMv5 und 32-Bit-x86 werden abgelehnt**: Der veröffentlichte `arm`-Build ist für
ARMv7 und würde auf einem älteren Prozessor abstürzen, deshalb bricht das Installationsprogramm ab,
statt ihn zu installieren. Ein bloßes `arm` aus `uname -m` ist mehrdeutig und wird ebenfalls
abgelehnt. Wenn Sie sicher sind, dass die CPU ein ARMv7 ist, übergeben Sie `--arch arm`.

### Getestete Firmware

Hier steht nur, was wirklich gelaufen ist. Alles andere funktioniert vielleicht, aber hier hat es
niemand ausprobiert.

| Firmware | CPU | Was getestet wurde |
|---|---|---|
| OpenWrt 25.12.6, davor 25.12.2 | arm64 (MediaTek Filogic) | Auf einem Heimrouter: Installation und Update, Routing im Modus `fast` mit Domainlisten, WireGuard und AmneziaWG, Failover, das Panel über HTTPS |
| KeeneticOS 5.2.1, davor 5.1 | arm64, mit Entware | Auf einem Heimrouter: Installation und Update, Routing im Modus `fast` mit Domainlisten, die eigenen WireGuard- und AmneziaWG-Verbindungen von KeeneticOS, Failover, das Panel über HTTPS |
| OpenWrt 25.12.0, 24.10.4, 23.05.5, 22.03.6, 21.02.7 | x86-64 | In einem Container, vor jedem Release: Das Paket wird installiert, aktualisiert und entfernt. Kein Routing |

**Nicht auf einem Router getestet:** die Builds `mipsle`, `mips` und `arm`, KeeneticOS vor 5.1 und
nach 5.2.1 sowie Entware auf anderer Firmware. Sie werden für jedes Release gebaut und geprüft, mehr
nicht. Wenn WayHop bei Ihnen läuft oder nicht läuft, hilft ein Issue mit Modell und
Firmware-Version, diese Tabelle zu füllen.

## Voraussetzungen

- **Root-Shell auf dem Router** (SSH). Das Installationsprogramm schreibt ein Init-Skript und
  Routing-Regeln im Kernel; einen Betrieb ohne Root-Rechte gibt es nicht.
- **Etwa 30 MB frei** in dem Dateisystem, in das WayHop installiert wird (`/opt` bei Entware, das
  Overlay bei OpenWrt): Die Binärdatei belegt etwa 26 MB auf arm64 und 30 MB auf MIPS, der Download
  etwa 10 MB. Das Installationsprogramm misst zuerst den Platz und ändert nichts, wenn er nicht
  reicht. Ist bei einem Update zu wenig Platz, wird die alte Binärdatei komprimiert aufbewahrt statt
  neben der neuen. sing-box, falls Sie es brauchen, belegt etwa 45 MB zusätzlich; das
  Installationsprogramm für OpenWrt bietet es nur an, wenn genug Platz dafür da ist.
- **Ein bereits eingerichtetes Entware**, wenn Sie Keenetic oder eine andere Originalfirmware nutzen.
  WayHop wird nach `/opt` installiert und richtet Entware nicht für Sie ein. Auf OpenWrt ist nichts
  weiter nötig.
- **RAM**: Im Leerlauf belegt WayHop einige Dutzend Megabyte. Das Installationsprogramm zeigt den RAM
  nur an und verlangt keine Mindestgröße, denn die eigentliche Grenze setzt der Core, der daneben
  läuft: Speicherhungrig ist sing-box, nicht WayHop. Die eine Zeile unten verlangt einen Router mit
  128 MB oder mehr.
- `curl` oder `wget` sowie `sha256sum` oder `openssl` für das Installationsprogramm selbst.

## Installation

Eine Zeile für jeden Router, per SSH auf dem Router, als root:

```sh
wget -qO- https://awadak3davra.github.io/wayhop-feed/wayhop.sh | sh
```

Das Skript prüft zuerst den Router, installiert dann WayHop und gibt die Adresse des Panels aus.
Später zeigt dieselbe Zeile ein Menü zum Aktualisieren und Entfernen. Sie machen das zum ersten Mal?
Es gibt eine [Anleitung Schritt für Schritt](../docs/INSTALL_SIMPLE.md) in einfachen Worten.

Auf Entware (Keenetic und andere) installieren Sie zuerst curl: Das dortige `wget` prüft keine
Zertifikate.

```sh
opkg update && opkg install curl ca-bundle && curl -fsSL https://awadak3davra.github.io/wayhop-feed/wayhop.sh | sh
```

Ohne Menü steht der Befehl hinter `sh -s --`:

```sh
wget -qO- https://awadak3davra.github.io/wayhop-feed/wayhop.sh | sh -s -- update     # oder: status, remove, remove --all, install
```

`remove` behält Einstellungen und Verbindungen; `remove --all` löscht nach einer Rückfrage auch diese.
`--dry-run` sagt, was getan würde, und ändert nichts, `--yes` beantwortet die Fragen, `--lang ru` oder
`--lang en` legt die Sprache fest. Bei einem Router, der nicht in Frage kommt (32-Bit-x86, ARMv6, ein
Keenetic ohne Entware, weniger als 128 MB Arbeitsspeicher, zu wenig freier Platz, eine falsch gehende
Uhr), nennt das Skript den Grund, bevor irgendetwas geändert wird.

Auf OpenWrt installiert es das Paket aus dem signierten Feed von WayHop: Die Schlüssel stecken im
Skript, und der Paketmanager prüft die Signatur. Auf Entware, dessen `opkg` keine Signaturen prüft,
startet es das Installationsprogramm des Releases, das als Nächstes beschrieben ist.

### Aus einem Release

Dasselbe ohne den Feed, direkt aus dem neuesten Release:

```sh
curl -fsSL https://github.com/awadak3davra/wayhop/releases/latest/download/bootstrap.sh | sh
```

Auf OpenWrt vor 25.12.7 bleibt das mitgelieferte `wget` bei den Antworten von github.com hängen, daher
braucht dieser Weg `curl` (`apk add curl` oder `opkg install curl`). Auf anderen Systemen geht an
seiner Stelle auch `wget -qO-`.

Das Bootstrap-Skript erkennt die CPU und die Art des Systems (OpenWrt oder Entware), ermittelt das
neueste stabile Release und lädt `SHA256SUMS.txt` **vor** dem Archiv herunter. Es bricht ab, wenn die
Datei dort nicht genau einmal aufgeführt oder ihre Prüfsumme fehlerhaft ist. Dann prüft es die
SHA-256-Prüfsumme des heruntergeladenen Archivs und verweigert bei einer Abweichung die Installation.
Diese Prüfung wird nie übersprungen. Wo `usign` oder `signify` installiert ist (OpenWrt), prüft es
zusätzlich `SHA256SUMS.txt.sig` mit einem öffentlichen Schlüssel, der im Skript steckt. Auf diesen
Geräten führt eine fehlende oder ungültige Signatur zum Abbruch und nicht nur zu einer Warnung. Auf
allen anderen warnt es, dass die Echtheit nicht unabhängig geprüft wurde, und besteht auf der
SHA-256-Prüfsumme, die über HTTPS von GitHub kommt. Auszufüllen ist nichts: keine Version, keine
Architektur, kein Paketname.

Das Skript braucht `curl` oder `wget` sowie `sha256sum` oder `openssl`. Fehlt eines davon, bricht es
mit einer Erklärung ab.

Optionen:

```sh
curl … | WAYHOP_VERSION=vX.Y.Z sh     # ein bestimmtes Release festlegen
curl … | WAYHOP_PRERELEASE=1 sh       # die neueste Vorabversion zulassen
```

Die Umgebungsvariable steht **vor `sh`**, nicht vor `curl`: Vor `curl` erreicht sie die Shell nie, in
der das Installationsprogramm läuft. Für Optionen des Installationsprogramms laden Sie das Skript
zuerst herunter und geben sie nach einem `--` an:

```sh
curl -fsSLO https://github.com/awadak3davra/wayhop/releases/latest/download/bootstrap.sh
sh bootstrap.sh -- --port 8089
```

`--arch mipsle`, `--openwrt` und `--entware` am Bootstrap-Skript selbst setzen die automatische
Erkennung außer Kraft.

### Was das Installationsprogramm tut

Zuerst laufen Vorprüfungen: freier Flash, RAM, Uhr/NTP, Erreichbarkeit des Internets und die für das
Routing nötigen Werkzeuge `ip` / `ipset` / `iptables`. Dann sucht es nach Konflikten (etwas lauscht
bereits auf dem Port der Oberfläche, `keen-pbr`, ein fremdes `sing-box`, eine frühere Installation)
und bietet für jeden eine Lösung an. Beim Aufruf über `curl` gibt es kein TTY, deshalb gilt bei
jeder Frage die Standardantwort. Eine dieser Standardantworten ist Ja, weil sie zur Installation
selbst gehört und nichts an der Einrichtung des Routers ändert: die fehlenden Routing-Pakete. Bei
sing-box ist es Nein (der Modus fast braucht es nicht); mit `--with-sing-box` wird es installiert.
Alles Übrige bleibt vorsichtig: WayHop weicht auf einen freien Port aus (8089, 8090, 8091, 8099 oder
18088), statt das zu stören, was `:8088` belegt, und schaltet niemals einen fremden Dienst ab.
Danach installiert es die Binärdatei mit einem atomaren Austausch und einer einzelnen, jeweils
ersetzten Sicherung, legt das Init-Skript und eine Standardkonfiguration an, startet den Dienst und
prüft, ob die Oberfläche antwortet.

Am Ende steht etwa Folgendes:

```
  == Done ==
  + version:  wayhop 0.6.x (abc1234, 2026-12-11T00:00:00Z)
  + UI is up (HTTP 200 on :8088)
  open  ->  http://198.51.100.1:8088
```

Der Exit-Code gibt das tatsächliche Ergebnis wieder: Kam die Oberfläche nicht hoch, ist er ungleich
null.

## Nach der Installation

1. **Öffnen Sie die ausgegebene Adresse.** Der erste Bildschirm heißt *WayHop-Panel absichern*, und
   bis Sie ihn beantworten, ist das Panel geschlossen: Jeder API-Aufruf liefert `operator setup is
   required`, und am Router lässt sich nichts ändern. Ein Panel, das die privaten Schlüssel aller
   Tunnel enthält, öffnet sich nicht von selbst, nur weil noch niemand geantwortet hat. Es gibt zwei
   Antworten:

   - **Ein Betreiberkonto anlegen.** Das ist die übliche Wahl. Ein Standardpasswort gibt es nicht;
     Passwörter haben mindestens 12 Zeichen und werden nur als Argon2id-Hash gespeichert.
   - **Ohne Passwort betreiben.** Das ist bewusst möglich, für ein Panel, das schon durch etwas
     anderes geschützt ist. Nötig sind zwei ausdrückliche Klicks, das Formular nennt, was dadurch
     offen steht, und die Entscheidung wird festgehalten und lässt sich unter Einstellungen → Konto
     zurücknehmen. Ein gespeichertes Passwort hat immer Vorrang: Sobald ein Konto existiert, wird
     dieser Schalter ignoriert.

2. **sing-box** trägt die Proxy-Protokolle, und das Installationsprogramm hat die Installation
   bereits angeboten. Beim Aufruf über `curl` überspringt es sing-box, sofern Sie nicht
   `--with-sing-box` angeben (und ebenso auf OpenWrt, wenn das Overlay dafür zu klein ist). Wenn Sie
   abgelehnt haben oder es für den Router kein Paket gab, holen Sie es später mit `opkg install
   sing-box` nach oder auf der Seite **Komponenten**, die sing-box und `amneziawg-go` auf dem Router
   installieren und aktualisieren kann. WayHop erkennt den Core und gibt das Anwenden frei.
   (WireGuard und AmneziaWG laufen direkt im Kernel und brauchen nichts davon, außer bei einer
   Verbindung mit neueren Einstellungen, als das AmneziaWG des Routers annimmt: Diese läuft auf
   `amneziawg-go`. Auf Keenetic sehen Sie zuerst nach einem Update von KeeneticOS: 4.2 bringt
   AmneziaWG 1, 5.1 AmneziaWG 2 und 5.2 AmneziaWG 3.)

3. **Fügen Sie eine Verbindung hinzu**: einen Link, eine Abonnement-URL, eine `.conf` oder eine
   Clash-Konfiguration.

4. **Erstellen Sie eine Failover-Gruppe und klicken Sie auf „Anwenden“.** Es gibt drei Arten von
   Gruppen: *schnellste* (der funktionierende Teilnehmer mit der geringsten Latenz), *der Reihe
   nach* (der erste funktionierende Teilnehmer in Ihrer Reihenfolge; zum ersten geht es zurück,
   sobald er wieder 5 Minuten funktioniert hat) und *manuell* (Sie wählen). Ein Teilnehmer wird erst
   nach einer festgelegten Zahl fehlgeschlagener Prüfungen verlassen (standardmäßig 3) oder sofort,
   wenn seine Verbindung unterbrochen ist, und die Auswahl übersteht Anwenden und Neustart. Eine
   Gruppe kann einen Kill-Switch haben, der ihren Datenverkehr verwirft, wenn alle Teilnehmer
   ausgefallen sind.

5. Das Angewendete gilt bis zum Neustart. **„Speichern“** macht es dauerhaft. Bricht die Verbindung
   dazwischen ab, kommt die vorherige Konfiguration von selbst zurück. **„Sicher testen“** geht einen
   Schritt weiter: Wenn Sie nicht vor Ablauf der Frist auf „Behalten & Speichern“ klicken (sie lässt
   sich verlängern), nimmt der Router die Änderung zurück, selbst wenn alles gut aussieht.

Das Panel gibt es auf Englisch und in zehn Übersetzungen (Russisch, Ukrainisch, Belarussisch,
Persisch, Türkisch, Spanisch, Französisch, Deutsch, Portugiesisch, vereinfachtes Chinesisch). An den
Browser wird nur die gewählte Sprache geschickt, und Persisch wird von rechts nach links
dargestellt.

## Aktualisieren

Fügen Sie dieselbe Zeile noch einmal ein und wählen Sie 1, oder rufen Sie sie mit `update` auf. Ein
Paket bleibt beim Paketmanager; eine Installation aus einem Release wird aus einem Release
aktualisiert. Bei einem solchen Update behält das Installationsprogramm Ihre Konfiguration und den
Port der Oberfläche, sichert die aktuelle Binärdatei, tauscht sie atomar gegen die neue aus und
prüft, ob sie läuft. Kommt die neue Version nicht hoch, stellt es die vorherige Binärdatei wieder
her, startet sie neu und endet mit einem Exit-Code ungleich null; die alte Version läuft weiter.
Angehalten wird nur der eigene Dienst von WayHop, ein fremdes `sing-box` wird nie angerührt.

Auch die Seite **Komponenten** kann WayHop selbst aus dem Panel heraus aktualisieren, mit einer
optionalen automatischen Suche. Sie installiert ein Release nur mit der Signatur des Entwicklers, auf
jedem Router. Installationen aus dem Paket-Feed können stattdessen `opkg upgrade wayhop` nutzen (oder
`apk upgrade wayhop` auf OpenWrt 25.12+).

Öffnen Sie nach einem Update **„Prüfen & anwenden“** und wenden Sie einmal an: Bis dahin behält der
Router die Regeln, die die vorherige Version angelegt hat. Was sich geändert hat, steht im
[Änderungsprotokoll](../CHANGELOG.md).

## Deinstallieren

Fügen Sie dieselbe Zeile noch einmal ein und wählen Sie 2, oder rufen Sie sie mit `remove` auf
(`remove --all` löscht auch Einstellungen und Verbindungen). Sie entfernt ein Paket, eine Installation
aus einem Release oder beides übereinander.

Von Hand: Das Installationsprogramm aus dem Release legt das Deinstallationsskript neben Ihre
Konfiguration und gibt am Ende den Pfad aus:

```sh
sh /opt/etc/wayhop/uninstall.sh     # OpenWrt: sh /etc/wayhop/uninstall.sh
```

Es hält nur WayHop an und entfernt nur die eigenen Pfade von WayHop: die Binärdatei, ihre Sicherung,
das Init-Skript, die eigene `nft`-Tabelle und die eigenen `ip`-Regeln mit fwmark (für IPv4 und IPv6).
Gemeinsam genutzte Abhängigkeiten (`ip`, `ipset`, `iptables`, `sing-box`) werden nie entfernt, und
fremde Tabellen oder Regeln werden nie angerührt. Konfiguration und gespeicherte Verbindungen bleiben
standardmäßig **erhalten**; `--purge` löscht auch sie. Am Ende meldet das Skript, was es behalten hat.

### Offline oder von Hand installieren

Laden Sie auf einem Rechner mit Internet zwei Dateien für Ihre Architektur von der Seite
[Releases](../../../releases/latest) (`wayhop-<ver>-<arch>[-openwrt].tar.gz` und `SHA256SUMS.txt`),
kopieren Sie beide auf den Router, prüfen und installieren Sie dann:

```sh
grep " $(ls wayhop-*.tar.gz)$" SHA256SUMS.txt | sha256sum -c -    # muss OK ausgeben
mkdir -p wr && tar -xzf wayhop-*.tar.gz -C wr && cd wr && sh ./install.sh
```

In `SHA256SUMS.txt` stehen auch die Pakete `.ipk` und `.apk`. Prüfen Sie deshalb nur die eine Datei,
die Sie heruntergeladen haben, und nicht die ganze Liste.

| `uname -m` | Architektur | Entware / Keenetic | OpenWrt |
|---|---|---|---|
| `mips` (Little-Endian) | `mipsle` | `wayhop-<ver>-mipsle.tar.gz` | `…-mipsle-openwrt.tar.gz` |
| `mips` (Big-Endian) | `mips` | `wayhop-<ver>-mips.tar.gz` | `…-mips-openwrt.tar.gz` |
| `armv7l` | `arm` | `wayhop-<ver>-arm.tar.gz` | `…-arm-openwrt.tar.gz` |
| `aarch64` | `arm64` | `wayhop-<ver>-arm64.tar.gz` | `…-arm64-openwrt.tar.gz` |
| `x86_64` | `amd64` | `wayhop-<ver>-amd64.tar.gz` | `…-amd64-openwrt.tar.gz` |

MIPS-Router melden in beiden Fällen nur `mips`; das Bootstrap-Skript liest die Byte-Reihenfolge aus
dem ELF-Header von busybox und wählt danach zwischen den beiden Builds. Wenn Sie das Archiv von Hand
auswählen und unsicher sind: Meist ist es `mipsle` (MT7621 und die meisten Keenetic-Geräte).

Es gibt außerdem einen signierten Paket-Feed. Den Schlüssel und die Repository-Zeile finden Sie auf
der [Seite des Feeds](https://awadak3davra.github.io/wayhop-feed/), danach genügt `opkg install
wayhop` oder `apk add wayhop`. Zusätzlich hängen an jedem Release die Pakete `.ipk` und `.apk` für
die Installation ohne Internet.

### AmneziaWG 3.1

Derselbe Feed enthält das neueste AmneziaWG (3.1), gebaut von der eigenen CI von WayHop aus
festgelegten Commits des Originalprojekts:

- **OpenWrt: das Kernel-Modul.** `kmod-amneziawg`, `amneziawg-tools` (mit dem Protokoll `amneziawg`
  für netifd) und `luci-proto-amneziawg`, gebaut je Release und Target, denn ein Kernel-Modul lässt
  sich nur in genau den Kernel laden, für den es gebaut wurde. Es gibt Builds für OpenWrt 24.10.8,
  25.12.5 und 25.12.7 auf ramips/mt7621, ramips/mt76x8, mediatek/filogic, mediatek/mt7622,
  ath79/generic, ipq40xx/generic, qualcommax/ipq807x, mvebu/cortexa9, bcm27xx/bcm2711, x86/64,
  rockchip/armv8, malta/le und armsr/armv8 (die vollständige Liste steht in
  packaging/awg/targets.txt). Installiert belegt es etwa 0,3 MB und kaum RAM, es ist also der
  richtige Weg für Router mit wenig Flash oder Arbeitsspeicher.
- **Überall sonst** (andere OpenWrt-Releases oder Targets, Keenetic und andere Router mit Entware):
  `amneziawg-go`, die Engine im Userspace, etwa 1,4 MB zum Herunterladen und 3,3-3,8 MB installiert,
  gebaut mit einem Patch, der ihre Paketpuffer begrenzt (siehe [Einschränkungen](#einschränkungen)).

In der Shell des Routers wählt `install-awg.sh` den Weg, prüft vorab Flash und RAM, kontrolliert,
was es installiert hat, und macht bei einem Fehler alles rückgängig:

```sh
curl -fsSL https://github.com/awadak3davra/wayhop/releases/latest/download/install-awg.sh | sh -s -- --dry-run
curl -fsSL https://github.com/awadak3davra/wayhop/releases/latest/download/install-awg.sh | sh -s -- --yes
```

`--mode kmod` oder `--mode userspace` erzwingt einen Weg, `--uninstall` entfernt, was installiert
wurde, und `--restart-network` startet netifd neu, damit ein neues Protokoll `amneziawg` sofort
wirkt (sonst geschieht das beim nächsten Neustart des Routers; der Neustart von netifd unterbricht
kurz alle Verbindungen). Die Installationsprogramme von WayHop kennen `--with-awg`, und die Seite
**Komponenten** plant, installiert und entfernt dieselben Pakete.

## Routing

Listen treffen ihre Auswahl nach Domain, IP/CIDR, GeoSite/GeoIP, Quell-IP, Quellport, Quell-MAC oder
Eingangsschnittstelle. Die Auswahl nach MAC und Eingangsschnittstelle gibt es nur auf der
Kernel-Ebene; für Domains und Geo-Daten wird der Proxy-Core gebraucht.

Das Panel bringt rund fünfundvierzig ausgewählte Regelsätze mit, zusammengestellt aus öffentlichen
Domainlisten und IP-Listen von Diensten. Regelsätze aus einfachen IP/CIDR- oder Domainlisten brauchen
gar keinen Proxy-Core, kompilierte `.srs`-Regelsätze schon. Herausgegriffene IP-Bereiche können sich
selbst aktualisieren, aus einer Präfixliste per HTTPS oder aus den bei RIPEstat angekündigten Präfixen
für eine Liste von ASNs.

Listen, die Sie schon haben, übernehmen Sie mit **Routing → Importieren**: die eigenen Listen
`object-group fqdn` des Keenetic oder eine eingefügte `domain.conf` / `ip.list` aus HydraRoute Neo.
Jede ausgewählte Gruppe wird zu einer gewöhnlichen Routing-Liste auf dem Ausgang, den Sie wählen.
Was sich nicht übernehmen lässt, wird mit dem Grund gezählt, auch Präfixe, die in keine Liste
gehören (die Standardroute, private und CGNAT-Bereiche, Loopback, Multicast).

Vier Routing-Modi wägen Durchsatz gegen die Genauigkeit der Auswahl ab:

| Modus | Gewöhnlicher LAN-Datenverkehr | Herausgegriffener Datenverkehr | Benötigt |
|---|---|---|---|
| `mixed` | wird nicht abgefangen; nur Apps, die auf den lokalen SOCKS/HTTP-Proxy eingestellt sind | keiner | nichts |
| `tun` | vollständig durch das TUN von sing-box | Domains oder IP | sing-box |
| `hybrid` | durch das TUN | IP/CIDR im Kernel, dazu Domains, die das TUN erkennt | sing-box + Kernel-Ebene |
| `fast` | bleibt auf dem schnellen Weg im Kernel | IP/CIDR im Kernel, dazu Domains, die das `dnsmasq` des Routers auflöst | Kernel-Ebene |

`fast` hat kein TUN, das alles abfängt. Genau deshalb ist es schnell, und genau das ist der Preis:
Ohne ein TUN, das die SNI liest, wird ein Name dann erkannt, wenn das `dnsmasq` des Routers ihn
auflöst (`dnsmasq-full` auf OpenWrt, das `dnsmasq` aus Entware auf KeeneticOS). Ein Name, den eine
App über ihr eigenes verschlüsseltes DNS nachschlägt, wird also übersehen. Auf einem neuen Router
wählt die erste Prüfung `fast` oder `hybrid`, je nachdem, was der Router kann. Ein anderer Modus wird
in den Einstellungen gewählt und gilt ab dem nächsten Anwenden; ein Modus, den der Router nicht umsetzen
kann, wird abgelehnt und nicht gespeichert.

Eine Liste lässt sich auch auf benannte Gerätegruppen beschränken, sodass eine Regel für manche Geräte
im LAN gilt und für andere nicht. Die Beschränkung auf Geräte sowie die Auswahl nach Quell-MAC und
Eingangsschnittstelle sind Funktionen der Kernel-Ebene und stehen nicht zur Verfügung, wo diese Ebene
nicht nutzbar ist.

## DNS

Die Seite DNS legt die Kette der Resolver fest: DoH-, DoT-, DoQ- und DoH3-Server, optional fake-IP und
ein Modus zum Schutz vor Lecks. Dieser verlangt verschlüsselte Server und lässt nicht zu, dass am Ende
ein unverschlüsselter lokaler Resolver antwortet. Die Seite zeichnet den Weg der Anfrage, sodass Sie
sehen, welcher Resolver worauf antwortet und ob das verschlüsselt geschieht. Die Grenze nennt sie
offen: Ein Client mit einem eigenen DoH- oder DoT-Resolver geht an allen Zeilen darüber vorbei, und
nichts hier blockiert das. Im Modus `fast` bedient der eigene Forwarder von WayHop einfache, DoH- und
DoT-Server ohne Core; für DoQ, DoH3, fake-IP und ein Client-Subnet wird der Proxy-Core gebraucht.

Auch die eigenen Anfragen von WayHop (Herunterladen von Listen, Updates, DuckDNS, der Telegram-Bot)
nutzen das DNS des Routers. Bleibt es stumm, schlägt WayHop diese Namen per HTTPS bei 1.1.1.1, 8.8.8.8
oder 9.9.9.9 nach; Geräte im Netzwerk sind davon nicht betroffen.

## Failover-Gruppen, Zustand und Diagnose

Den Ausgang einer Gruppe wählt der Daemon, ganz gleich, ob der Kernel oder sing-box sie trägt. Ein
Supervisor startet den Core und startet ihn nach einem Absturz mit exponentiell wachsender Wartezeit
neu. Die Überwachung hält für jeden Ausgang Latenz, Erfolgsquote und den Verlauf der Umschaltungen
fest, und die Karte einer Gruppe zeigt, welcher Teilnehmer gerade benutzt wird und warum. Auf
KeeneticOS kann eine native WireGuard- oder AmneziaWG-Verbindung ihren eigenen Server auch über
andere Tunnel erreichen (*Pfad zum Server* auf ihrer Karte): Fällt dieser Pfad aus, wechselt WayHop
zum nächsten und nimmt den direkten Weg nur, wenn keiner funktioniert und kein Kill-Switch es
verbietet. Ein Core, der weiterläuft, aber schlechter wird, lässt sich auch nach Zeitplan neu
starten (Einstellungen → Zuverlässigkeit: täglich zu einer Uhrzeit oder alle N Stunden;
standardmäßig aus, weil ein Neustart laufende Verbindungen trennt).

Die Diagnose führt eine Reihe von Prüfungen auf dem Router selbst aus: Ping, Traceroute, DNS-Auflösung
und Prüfungen auf Lecks, IPv6-Lecks (die Tunnel arbeiten nur mit IPv4, daher kann funktionierendes
globales IPv6 unbemerkt an ihnen vorbeilaufen), die Abweichung der Uhr anhand des HTTP-Headers `Date`
eines entfernten Servers (NTP ist oft gesperrt), die Erreichbarkeit der Server, den Zustand von
Kernel-Ebene und Offload sowie die Prüfung der Konfiguration mit `sing-box check`. Die Zeile *Dienste
über jeden Ausgang* fragt über das WAN und über jeden Tunnel und jede Gruppe ab, in welchem Land das
Internet den Anschluss sieht und ob ChatGPT, Claude und YouTube Premium dort funktionieren. Eine
Prüfung, die nichts messen konnte, meldet `n/a` und zählt nicht als bestanden. Dazu kommen ein
Support-Paket ohne Geheimnisse und Prometheus-Metriken unter `GET /metrics`.

## Telegram-Bot

Ein Bot, den Sie selbst anlegen, antwortet Ihnen auf dem Handy: der Zustand des Routers, seine
Ausgänge und das Failover-Protokoll, Benachrichtigungen, sobald etwas passiert, und einige
Bedienbefehle. Der Router fragt die Bot API selbst ab (Long Polling), daher wartet nichts auf
Verbindungen von Telegram, und es wird kein Port geöffnet. Wo Telegram nicht erreichbar ist, kann
der eigene API-Verkehr des Bots durch einen Ihrer Tunnel gehen oder an einen Bot-API-Server, den Sie
selbst betreiben.

Die Einrichtung finden Sie unter **Einstellungen → Telegram-Bot**:

1. Erstellen Sie einen Bot mit [@BotFather](https://t.me/BotFather) und fügen Sie sein Token ein.
   Das Token lässt sich nur schreiben: Das Panel zeigt es nie wieder an und schickt es nicht an
   einen anderen Bot-API-Server, solange Sie es nicht neu eingeben.
2. Koppeln Sie jeden Chat mit einem Einmalcode oder dessen QR-Code als **„Besitzer“**,
   **„Beobachter“** oder **„Nur Benachrichtigungen“**. Eine Gruppe kann Beobachter oder
   Benachrichtigungskanal sein, niemals Besitzer. Alle anderen, die dem Bot schreiben, weist er ab,
   höchstens einmal in zehn Minuten, und das Panel führt sie einen Tag lang auf (im Arbeitsspeicher,
   die letzten zwanzig). Dort können Sie sie zulassen.

**Was er beantwortet.** `/status` (nennt auch eine Routing-Liste, deren Quelle sich wiederholt nicht
laden lässt: Eine solche Liste enthält nur, was zuletzt ankam, oder nichts, wenn sie nie geladen
wurde), `/exits` (die Karte jedes Ausgangs hat die Schaltfläche *Test now*, „jetzt testen“),
`/events`, `/summary` der letzten 24 Stunden, `/route youtube.com` (die Regel und der Ausgang, die
eine Website nimmt, und die laufenden Verbindungen dorthin), `/devices` (wer im Netzwerk ist und wer
die Leitung gerade nutzt), `/diag`, `/ping` und `/dns`. Er spricht Englisch, Russisch und
Ukrainisch, wählbar je Chat.

**Benachrichtigungen.** Ein Ausgang fällt aus und kommt zurück (die Wiederherstellung kommt als
Antwort auf die Ausfallmeldung), eine Gruppe wechselt den Ausgang, kein Internet am Uplink, ein
Absturz von sing-box, ein testweises Anwenden, das auf „Behalten“ oder „Zurücksetzen“ wartet, der
Router ist nach einem Ausfall wieder da, der Arbeitsspeicher wird knapp, ein Update von WayHop.
Mehrere Ausfälle kurz hintereinander kommen als eine Nachricht. Die Ruhezeiten halten zurück, was
warten kann, und fassen es danach zusammen. `/mute` stellt einen Chat für eine Stunde stumm,
kritische Meldungen ausgenommen. Jeder Chat schaltet unter `/alerts` ein, welche Arten er haben
will. Auf Wunsch gibt es eine tägliche Zusammenfassung zu einer Uhrzeit Ihrer Wahl.

**Besitzer** können außerdem ein testweises Anwenden direkt im Chat behalten oder zurücksetzen,
solange der Countdown läuft, die gespeicherten Änderungen als Test anwenden, Routing-Listen und das
Abonnement aktualisieren, eine Sicherungsdatei erhalten, WayHop neu starten und ein Update
installieren. Vor dem Anwenden, einem Neustart, einem Update und dem Senden einer Sicherung fragt
der Bot nach, mit einer Schaltfläche, die nach einer Weile verfällt. Das Aktualisieren von Listen
und Abonnement stellt neue Inhalte nur bis zum nächsten Anwenden bereit.

**WayHop aus dem Chat einrichten.** Ein Besitzer kann dem Bot eine `.conf`-Datei, einen Verbindungslink,
eine Abonnement-Adresse oder ein Foto eines QR-Codes schicken. Der Bot zeigt den Inhalt ohne die
Schlüssel, löscht die Nachricht mit ihnen und fügt die Verbindung auf Knopfdruck hinzu. `/setup` führt
Schritt für Schritt vom leeren zum funktionierenden Router; `/settings` öffnet Verbindungen, Listen,
Gruppen, DNS und Komponenten; auf „Warum öffnet sich youtube.com nicht?“ nennt der Bot den Grund und
bietet eine Lösung an. Änderungen warten wie im Panel auf das Anwenden. Legen Sie im Panel eine **PIN für
Änderungen** fest: Löschen, ein Lockern des Schutzes und das Senden einer Sicherung fragen jedes Mal
danach. Passwort, HTTPS sowie Token und Chats des Bots ändern sich nur im Panel. Soll der Bot nur Status
und Wartung behalten, entfernen Sie das Häkchen bei **Besitzer dürfen die Einstellungen ändern**.

`/speed` misst die Leitung des Anbieters im Vergleich zu dem Weg, den die Website des Tests durch
WayHop nimmt, oder im Vergleich zu einem einzelnen WireGuard- oder AmneziaWG-Tunnel (über dessen
Karte). Die Messung ist an diesen Tunnel gebunden, es wird also niemandes Datenverkehr umgelenkt.
Ginge die Website des Tests direkt hinaus, wegen einer eigenen Regel oder weil Websites ohne Regel
direkt hinausgehen, sagt der Bot, was davon zutrifft, statt die Leitung zweimal zu messen. Sind die
Verbindungen der Leitungsmessung selbst durch einen Tunnel gegangen, wird das Ergebnis als dieser
Tunnel ausgewiesen, und ein Weg, der nicht antwortet, zeigt nach 8 Sekunden „keine Antwort“.

## Zugriff und Sicherheit

**WayHop ist ein Verwaltungspanel für das LAN und läuft über einfaches HTTP, bis Sie ihm ein
Zertifikat geben** (Einstellungen > Konto > HTTPS für das Panel: ein eigenes oder ein kostenloses
über einen DuckDNS-Namen). Danach antwortet derselbe Port auch über HTTPS.

> [!IMPORTANT]
> Machen Sie das Panel nicht aus dem Internet erreichbar. Greifen Sie per VPN auf den Router zu oder
> setzen Sie das Panel hinter einen Reverse-Proxy, der TLS beendet und Benutzer anmeldet. Über einfaches
> HTTP kann jeder, über den der Datenverkehr läuft, das Passwort lesen, und die API gibt Schlüssel und
> Zugangsdaten zum Bearbeiten an die eigene Oberfläche heraus.

Innerhalb dieser Grenze:

- **Betreiberkonto.** Alle Routen außer `/api/auth/status`, `/api/auth/setup`, `/api/auth/login`,
  `GET /api/health` und den statischen Dateien verlangen eine Sitzung. Eine Sitzung läuft nach 30
  Minuten ohne Aktivität oder spätestens nach 12 Stunden ab. Das Cookie ist `HttpOnly` und
  `SameSite=Strict`; Anfragen, die etwas ändern, müssen zusätzlich das CSRF-Token der Sitzung als
  Header mitschicken. Fünf fehlgeschlagene Anmeldungen von einer Adresse innerhalb von zehn Minuten
  sperren diese Adresse für fünf Minuten. Passwörter werden mit Argon2id gehasht (16 MiB, 2
  Durchläufe).
- **Liste erlaubter Hosts, standardmäßig an.** Eine Anfrage muss einen `Host` tragen, unter dem dieses
  Gerät wirklich antwortet: eine Adresse seiner Schnittstellen, Loopback oder seinen Hostnamen.
  `allowed_hosts` ergänzt diese Grundlage und ersetzt sie nicht, daher kann eine fehlerhafte Liste Sie
  nicht aussperren. Das ist der Schutz vor DNS-Rebinding, den eine Same-Origin-Prüfung nicht leisten
  kann.
- **Ein Reverse-Proxy auf dem Router selbst** (der HTTPS-Zugang KeenDNS von Keenetic, ein nginx in
  Entware) verbindet sich über Loopback mit dem Panel und stellt es ins Internet. Deshalb ist der
  Zugriff darüber **standardmäßig aus**: Jede Anfrage, die ein solcher Proxy weiterreicht, wird
  abgelehnt. Schalten Sie aus dem lokalen Netzwerk Einstellungen > Sicherheit > „Zugriff über einen
  Proxy auf diesem Router erlauben (KeenDNS)“ ein und fügen Sie die Domain des Proxys zu den
  Adressen hinzu, über die das Panel geöffnet wird. Dann zählen fehlgeschlagene Anmeldungen je
  Besucher (nach der letzten Adresse in `X-Forwarded-For`), eine weitergereichte Anfrage gilt nie
  als Anfrage vom Router selbst (die Ersteinrichtung schließt weiterhin 30 Minuten nach dem Start),
  und das Sitzungscookie ist `Secure`, wenn der Proxy `X-Forwarded-Proto: https` meldet. KeenDNS
  bringt HTTPS mit, aber keine eigene Anmeldung: Das Passwort des Panels ist die einzige Hürde.
- **Schutz vor SSRF.** Beim Abrufen von Abonnements und bei der TLS-Probe werden Verbindungen zu
  Loopback-, privaten, CGNAT- und Link-Local-Adressen (auch `169.254.169.254`) verweigert, und in
  NAT64 / 6to4 eingebettete IPv4-Adressen werden dekodiert, damit kein Hostname ein internes
  Ziel an der Prüfung vorbeischmuggelt.
- **Sicherheits-Header.** `Content-Security-Policy: script-src 'self'; frame-ancestors 'none';
  base-uri 'none'; object-src 'none'`, dazu `X-Frame-Options: DENY`, `X-Content-Type-Options:
  nosniff` und `Referrer-Policy: no-referrer`.
- **Grenzen für Ressourcen.** Der Inhalt einer Anfrage ist auf 16 MiB begrenzt, zum Lesen bleiben zwei
  Minuten, und der Daemon setzt anhand des RAM des Routers eine weiche Grenze für den Heap, damit ein
  Massenimport nicht dazu führt, dass der OOM-Killer ihn beendet.

Für die Entwicklung gibt es die Option `--dev-no-auth`. Sie gilt nur für den Prozess (in
`config.json` lässt sie sich nicht setzen, nach einem Neustart ist die Anmeldung also immer wieder
aktiv), und der Daemon schreibt bei jedem Start damit eine Zeile `SECURITY:` ins Protokoll.
Betreiben Sie keinen Router damit.

## Einschränkungen

- Das Panel hat keinen eingebauten Fernzugriff; von außen liefert der [Telegram-Bot](#telegram-bot)
  den Zustand, Benachrichtigungen und einige Bedienbefehle.
- Im Modus `fast` erfasst eine Domainliste nur Namen, die das `dnsmasq` des Routers auflöst. Nutzen
  Sie `hybrid` oder `tun`, wenn Apps in Ihrem Netzwerk Namen über ihr eigenes verschlüsseltes DNS
  nachschlagen.
- Für `amneziawg-go` gibt es keine fertigen Builds des Originalprojekts; die Releases und der Feed von
  WayHop enthalten einen Build für jede Router-Architektur. Unter Dauerlast hält es Paketpuffer, die
  WayHop anhand des RAM des Routers begrenzt: Auf einem Prüfstand lag die Spitze bei etwa 28 MiB unter
  128 MB RAM, bei 33-39 MiB unter 256 MB und bei etwa 75 MiB darüber (ohne Patch überstieg sie 1 GiB).
  Viel niedriger geht es nicht, daher ist auf einem Router mit 64-128 MB das Kernel-Modul vorzuziehen.
  Eine Verbindung läuft automatisch darauf, wenn ihre Einstellungen ein neueres AmneziaWG brauchen als
  das des Routers, oder immer, wenn in ihrem Editor „AmneziaWG-Engine“ auf amneziawg-go steht.
- ARMv6, ARMv5 und 32-Bit-x86 werden nicht unterstützt.
- Root ist nötig: Das Installationsprogramm schreibt in Systemverzeichnisse und richtet
  Routing-Regeln im Kernel ein.
- Der Plugin-Katalog und das IPTV-Modul sind nicht Teil dieses Builds.

## Aus dem Quellcode bauen

Nötig ist Go 1.26 oder neuer (die CI baut mit Go 1.27.5). Die Oberfläche ist in die Binärdatei
eingebettet, eine Änderung daran erfordert also einen neuen Build.

```powershell
./build.ps1            # Windows: alle Architekturen cross-kompilieren und nach dist\ packen
```
```sh
make package           # dasselbe auf einem Unix-Rechner
```

Eine einzelne Architektur von Hand:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath \
  -ldflags "-s -w -X wayhop/internal/version.Version=0.6.8" \
  -o wayhop-arm64 ./cmd/wayhop
```

So starten Sie das Panel lokal mit künstlichen Daten und ohne sing-box. Der Zustand landet in einem
temporären Wegwerfverzeichnis, und eine Demo auf Loopback überspringt die Anmeldung:

```sh
go run ./cmd/wayhop --demo --listen 127.0.0.1:8088
```

Drei einmalige CLI-Befehle helfen, einen Parser ohne Router zu prüfen: `wayhop import <link>` gibt
den gelesenen Endpoint als JSON aus, `wayhop gen <link>` gibt die sing-box-Konfiguration aus, die
daraus entstünde, und `wayhop gen-profile <profile.json> [tun]` erzeugt ein ganzes gespeichertes
Profil, damit `sing-box check` es offline prüfen kann.

Die CI führt `go vet` und `go test -race` aus, prüft die erzeugten Konfigurationen mit zwei Releases
von sing-box und baut bei jedem Push alle Router-Architekturen. Ein Tag `v*` veröffentlicht
zusätzlich ein Release mit den Archiven je Architektur, den Paketen `.ipk` und `.apk`,
`SHA256SUMS.txt` und dessen Signatur.

## Mitwirken und Lizenz

Issues und Pull Requests sind willkommen. Der Kern des Codes ist nicht an Protokolle gebunden: Ein
neues Protokoll betrifft `model` → `importer` → `generator` → `exporter`, und die Validierung bleibt
allgemein.

**Probleme melden.** Fehler und Fragen gehören in die [Issues](../../../issues).
Hängen Sie die Datei aus **Diagnose → Problem melden** an: Sie enthält den Router und seine Firmware,
was nicht funktioniert und das Ende des Protokolls; Schlüssel, Links, öffentliche Adressen und Namen von
Websites sind ersetzt.
Bei allem, was die
Sicherheit betrifft (ein Weg an der Anmeldung vorbei, ein Leck von Datenverkehr, der durch einen
Tunnel hätte gehen sollen, alles rund um die Schlüssel, die das Panel speichert), eröffnen Sie bitte
ein [Security Advisory](../../../security/advisories/new) statt eines öffentlichen Issues, damit das
Problem behoben werden kann, bevor es beschrieben wird.

Lizenziert unter der [MIT-Lizenz](../LICENSE). WayHop baut auf den Cores unter MIT- und Apache-Lizenz
auf, die es steuert: sing-box und amneziawg-go. Die Geschichte der Releases steht im
[Änderungsprotokoll](../CHANGELOG.md).
