<div align="center">

<img src="../.github/assets/banner.png" alt="WayHop" width="760">

**Un panneau web pour routeur, compatible avec les protocoles VPN et proxy modernes, avec bascule, routage sélectif et un « Appliquer » qui s'annule de lui-même.**

[English](../README.md) · [Русский](../README.ru.md) · [Українська](README.uk.md) · [Беларуская](README.be.md) · [Deutsch](README.de.md) · [Español](README.es.md) · **Français** · [Português](README.pt.md) · [Türkçe](README.tr.md) · [فارسی](README.fa.md) · [简体中文](README.zh-CN.md)

</div>

> Ceci est un aperçu rapide. La documentation complète est disponible en [anglais](../README.md) et en [russe](../README.ru.md).

## De quoi s'agit-il

WayHop est un binaire Go unique doté d'un panneau web intégré. Il tourne comme service sur votre
routeur et gère [sing-box](https://github.com/SagerNet/sing-box), WireGuard et AmneziaWG depuis le
navigateur : collez un lien de partage, une URL d'abonnement ou un `.conf`, choisissez ce qui passe
par cette connexion et cliquez sur « Appliquer ».

Il fonctionne sous OpenWrt et sous Entware dans `/opt` (ce qui couvre la plupart des routeurs Keenetic
avec le firmware d'origine). Il ne remplace pas le firmware et ne touche pas aux réglages VPN propres
au routeur. Ce n'est pas un service VPN : vous fournissez vos propres serveurs.

<div align="center">
<img src="../.github/assets/dashboard.png" alt="Tableau de bord de WayHop" width="820">
</div>

## Fonctionnalités principales

- **« Appliquer » s'annule de lui-même.** Une configuration appliquée reste active jusqu'au
  redémarrage et n'est écrite en flash que lorsque vous cliquez sur « Enregistrer ». Si le routeur
  perd l'accès à Internet après une application, WayHop rétablit de lui-même la configuration
  précédente.
- **Groupes de bascule.** Mode « le plus rapide », « dans l'ordre » ou « manuel » ; une sortie en
  panne est remplacée automatiquement, et un arrêt d'urgence peut bloquer le trafic quand toutes les
  sorties sont hors service.
- **Routage sélectif.** Faites passer par un tunnel uniquement les sites, listes ou appareils du
  réseau local de votre choix. Là où le noyau le permet, le routage se fait dans le noyau
  (`nftables` sous OpenWrt, `ipset` + `iptables` sous Keenetic) et le trafic ordinaire n'en sort
  jamais.
- **Abonnements.** Importez l'abonnement d'un fournisseur, filtrez-le par nom, actualisez-le selon un
  calendrier.
- **Diagnostics et bot Telegram.** Contrôles d'état, trafic en direct et listes de connexions dans le
  panneau ; votre propre bot envoie des alertes et vous donne sur le téléphone l'état, les sorties et
  les diagnostics.
- **Le panneau en 11 langues.** Anglais, russe, ukrainien, biélorusse, allemand, espagnol, français,
  portugais, turc, persan et chinois simplifié.

## Protocoles

VLESS (Reality, TLS, XHTTP), VMess, Trojan, Shadowsocks, Hysteria2, TUIC v5, AnyTLS, Snell,
WireGuard, AmneziaWG (1.x, 2.0, 3.x), OpenVPN, OpenConnect, SSH et ByeDPI.

## Plateformes

- **Firmware :** OpenWrt (`opkg` jusqu'à 24.10, `apk` à partir de 25.12) et Entware (Keenetic et
  autres).
- **Processeurs :** `mipsle`, `mips`, `arm` (ARMv7), `arm64`, `amd64`.
- **Prérequis :** shell root (SSH), environ 20 Mo de flash libre, `curl` ou `wget`. Sur Keenetic,
  Entware doit déjà être installé.

## Installation

Sur le routeur, via SSH, en tant que root :

```sh
curl -fsSL https://github.com/awadak3davra/wayhop/releases/latest/download/bootstrap.sh | sh
```

ou, sans `curl` :

```sh
wget -qO- https://github.com/awadak3davra/wayhop/releases/latest/download/bootstrap.sh | sh
```

L'installateur détecte le processeur et le firmware, vérifie le SHA-256 du téléchargement (et sa
signature sous OpenWrt), puis affiche à la fin l'adresse du panneau, par exemple
`http://192.168.1.1:8088`. Relancer la même commande met WayHop à jour en conservant vos réglages.

## Premiers pas

1. Ouvrez l'adresse affichée par l'installateur et créez le compte opérateur (il n'y a pas de mot de
   passe par défaut).
2. Ajoutez une connexion : collez un lien, une URL d'abonnement, un `.conf` ou une configuration
   Clash.
3. Créez un groupe de bascule et cliquez sur **Appliquer**. Quand tout fonctionne, cliquez sur
   **Enregistrer**.

## Liens

- [Documentation complète (anglais)](../README.md) · [Полная документация (русский)](../README.ru.md)
- [Journal des modifications](../CHANGELOG.md)
- [Versions publiées](https://github.com/awadak3davra/wayhop/releases)
- [Signaler un problème](https://github.com/awadak3davra/wayhop/issues)
- Licence : [MIT](../LICENSE)
