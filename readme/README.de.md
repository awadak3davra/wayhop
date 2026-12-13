<div align="center">

<img src="../.github/assets/banner.png" alt="WayHop" width="760">

**Ein Router-Webpanel für moderne VPN- und Proxy-Protokolle, mit Failover, selektivem Routing und einem „Anwenden“, das sich selbst zurücknimmt.**

[English](../README.md) · [Русский](../README.ru.md) · [Українська](README.uk.md) · [Беларуская](README.be.md) · **Deutsch** · [Español](README.es.md) · [Français](README.fr.md) · [Português](README.pt.md) · [Türkçe](README.tr.md) · [فارسی](README.fa.md) · [简体中文](README.zh-CN.md)

</div>

> Dies ist eine kurze Übersicht. Die vollständige Dokumentation gibt es auf [Englisch](../README.md) und [Russisch](../README.ru.md).

## Was es ist

WayHop ist eine einzelne Go-Binärdatei mit integriertem Webpanel. Es läuft als Dienst auf Ihrem Router
und verwaltet [sing-box](https://github.com/SagerNet/sing-box), WireGuard und AmneziaWG im Browser:
Fügen Sie einen Freigabelink, eine Abonnement-URL oder eine `.conf` ein, wählen Sie aus, was darüber
laufen soll, und klicken Sie auf „Anwenden“.

Es läuft auf OpenWrt und auf Entware unter `/opt` (dazu gehören die meisten Keenetic-Router mit
Originalfirmware). Es ersetzt die Firmware nicht und verändert nicht die VPN-Einstellungen des
Routers selbst. Es ist kein VPN-Dienst: Die Server bringen Sie selbst mit.

<div align="center">
<img src="../.github/assets/dashboard.png" alt="WayHop-Übersicht" width="820">
</div>

## Hauptfunktionen

- **„Anwenden“ nimmt sich selbst zurück.** Angewendete Änderungen gelten bis zum Neustart und werden
  erst mit „Speichern“ in den Flash geschrieben. Verliert der Router nach dem Anwenden die
  Internetverbindung, stellt WayHop die vorherige Konfiguration von selbst wieder her.
- **Failover-Gruppen.** Modus „schnellste“, „der Reihe nach“ oder „manuell“; ein ausgefallener
  Ausgang wird automatisch ersetzt, und ein Kill-Switch kann den Datenverkehr sperren, wenn alle
  Ausgänge ausgefallen sind.
- **Selektives Routing.** Leiten Sie nur ausgewählte Websites, Listen oder LAN-Geräte durch einen
  Tunnel. Wo der Kernel es kann, läuft das Routing im Kernel (`nftables` auf OpenWrt, `ipset` +
  `iptables` auf Keenetic), und gewöhnlicher Datenverkehr verlässt ihn nie.
- **Abonnements.** Importieren Sie das Abonnement eines Anbieters, filtern Sie es nach Namen und
  aktualisieren Sie es nach Zeitplan.
- **Diagnose und ein Telegram-Bot.** Zustandsprüfungen, Live-Datenverkehr und Verbindungslisten im
  Panel; ein eigener Bot sendet Warnmeldungen und liefert Status, Ausgänge und Diagnose aufs Handy.
- **Das Panel in 11 Sprachen.** Englisch, Russisch, Ukrainisch, Belarussisch, Deutsch, Spanisch,
  Französisch, Portugiesisch, Türkisch, Persisch und vereinfachtes Chinesisch.

## Protokolle

VLESS (Reality, TLS, XHTTP), VMess, Trojan, Shadowsocks, Hysteria2, TUIC v5, AnyTLS, Snell,
WireGuard, AmneziaWG (1.x, 2.0, 3.x), OpenVPN, OpenConnect, SSH und ByeDPI.

## Plattformen

- **Firmware:** OpenWrt (`opkg` bis 24.10, `apk` ab 25.12) und Entware (Keenetic und andere).
- **CPUs:** `mipsle`, `mips`, `arm` (ARMv7), `arm64`, `amd64`.
- **Voraussetzungen:** Root-Shell (SSH), etwa 20 MB freier Flash-Speicher, `curl` oder `wget`. Auf
  Keenetic muss Entware bereits eingerichtet sein.

## Installation

Auf dem Router, per SSH, als root:

```sh
curl -fsSL https://github.com/awadak3davra/wayhop/releases/latest/download/bootstrap.sh | sh
```

oder, ohne `curl`:

```sh
wget -qO- https://github.com/awadak3davra/wayhop/releases/latest/download/bootstrap.sh | sh
```

Das Installationsprogramm erkennt CPU und Firmware, prüft die SHA-256-Prüfsumme des Downloads (und
auf OpenWrt auch dessen Signatur) und gibt am Ende die Adresse des Panels aus, zum Beispiel
`http://192.168.1.1:8088`. Wird derselbe Befehl erneut ausgeführt, aktualisiert er WayHop und behält
Ihre Einstellungen bei.

## Erste Schritte

1. Öffnen Sie die vom Installationsprogramm ausgegebene Adresse und legen Sie ein Betreiberkonto an
   (es gibt kein Standardpasswort).
2. Fügen Sie eine Verbindung hinzu: einen Link, eine Abonnement-URL, eine `.conf` oder eine
   Clash-Konfiguration.
3. Erstellen Sie eine Failover-Gruppe und klicken Sie auf **Anwenden**. Wenn alles funktioniert,
   klicken Sie auf **Speichern**.

## Links

- [Vollständige Dokumentation (Englisch)](../README.md) · [Полная документация (русский)](../README.ru.md)
- [Änderungsprotokoll](../CHANGELOG.md)
- [Releases](https://github.com/awadak3davra/wayhop/releases)
- [Problem melden](https://github.com/awadak3davra/wayhop/issues)
- Lizenz: [MIT](../LICENSE)
