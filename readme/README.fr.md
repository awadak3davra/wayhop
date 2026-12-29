<div align="center">

<img src="../.github/assets/banner.png" alt="WayHop" width="760">

**Un panneau web pour routeur, compatible avec les protocoles VPN et proxy modernes, avec bascule, routage sélectif et un « Appliquer » qui s'annule de lui-même.**

[English](../README.md) · [Русский](../README.ru.md) · [Українська](README.uk.md) · [Беларуская](README.be.md) · [Deutsch](README.de.md) · [Español](README.es.md) · **Français** · [Português](README.pt.md) · [Türkçe](README.tr.md) · [فارسی](README.fa.md) · [简体中文](README.zh-CN.md)

[![License: MIT](https://img.shields.io/badge/license-MIT-22a06b?style=flat-square)](../LICENSE)
[![Release](https://img.shields.io/badge/release-v0.6.8-0097dc?style=flat-square)](../../../releases/latest)
[![Go](https://img.shields.io/badge/go-1.25+-00ADD8?style=flat-square&logo=go&logoColor=white)](../go.mod)
[![Platforms](https://img.shields.io/badge/router-OpenWrt%20%C2%B7%20Keenetic%20%C2%B7%20Entware-151c28?style=flat-square)](#plateformes-et-processeurs-pris-en-charge)
[![Arches](https://img.shields.io/badge/arch-mipsle%20%C2%B7%20mips%20%C2%B7%20arm%20%C2%B7%20arm64%20%C2%B7%20amd64-555?style=flat-square)](#plateformes-et-processeurs-pris-en-charge)

</div>

<div align="center">
<img src="../.github/assets/wayhop-demo.gif" alt="Visite du panneau web de WayHop" width="820">
</div>

## De quoi s'agit-il

WayHop est un binaire Go statique et unique, avec l'interface web compilée à l'intérieur. Il tourne
comme service sur votre routeur et pilote [sing-box](https://github.com/SagerNet/sing-box) depuis un
navigateur. Vous collez un lien de partage, une URL d'abonnement ou un `.conf`, vous choisissez ce qui
passe par cette connexion et vous cliquez sur « Appliquer ».

Il écoute sur son propre port (`:8088` par défaut) et écrit sa propre configuration et ses propres
règles de routage dans le noyau. Il ne modifie pas la configuration VPN d'origine de votre routeur
et ne route que le trafic qu'il marque lui-même : il cohabite donc avec tout ce que le firmware fait
déjà.

**À qui il s'adresse.** À ceux qui utilisent déjà OpenWrt, ou Entware dans `/opt` (ce qui couvre la
plupart des routeurs Keenetic avec le firmware d'origine), et qui entretiennent aujourd'hui à la main
le JSON de sing-box, des scripts de routage par politique et des sessions SSH.

**Ce qu'il n'est pas.** Pas un service VPN : vous fournissez vos propres serveurs. Pas un remplacement
du firmware. Pas une implémentation de protocoles : il orchestre des cœurs que d'autres maintiennent.

**Où en est-il.** Avant la 1.0, et numéroté en conséquence. Le panneau, les plans de routage et le
mécanisme d'application avec retour en arrière servent tous les jours sur du matériel OpenWrt et
Keenetic, et chaque version passe une série de contrôles qui fait échouer la compilation à la moindre
régression. En pratique, « avant la 1.0 » veut dire ceci : le format de la configuration enregistrée
peut encore gagner des champs d'une version à l'autre (ils sont convertis, pas supprimés), et un
réglage peut changer de nom si l'ancien induisait en erreur. Les mises à jour conservent votre
configuration ; l'installateur fait une sauvegarde avant de remplacer le binaire.

<div align="center">
<img src="../.github/assets/dashboard.png" alt="Tableau de bord de WayHop" width="820">
</div>

<details align="center">
<summary><b>Plus de captures d'écran</b></summary>

| Connexions | Groupes de bascule |
|:---:|:---:|
| <img src="../.github/assets/connections.png" width="400"> | <img src="../.github/assets/failover.png" width="400"> |
| **Routage** | **Diagnostics** |
| <img src="../.github/assets/routing.png" width="400"> | <img src="../.github/assets/diagnostics.png" width="400"> |

</details>

## Ce qui le distingue

- **L'application est réversible par défaut.** Une application simple reste active jusqu'au
  redémarrage ; rien n'est écrit en mémoire flash tant que vous ne cliquez pas sur « Enregistrer ».
  Si le routeur perd Internet après une application, WayHop rétablit de lui-même la configuration
  précédente (par défaut, après environ 45 s de contrôles de connectivité en échec). Un redémarrage
  automatique encadré existe en dernier recours, mais il reste désactivé tant que vous ne l'activez
  pas.

- **Le routage dans le noyau, là où le noyau sait le faire.** Les règles de routage sont compilées en
  un plan de routage par politique (une table `nftables` sous OpenWrt, des marques mangle `ipset` +
  `iptables` sous KeeneticOS), sous un nom de table propre à WayHop et avec sa propre fwmark. En mode
  `fast`, le trafic ordinaire du réseau local n'entre jamais dans l'espace utilisateur ; seules les
  destinations que vous mettez à part sont dirigées ailleurs.

- **Le panneau refuse ce que l'appareil ne sait pas faire.** Chaque mode de routage, chaque critère et
  chaque protocole est évalué selon trois questions distinctes : ce système sait-il le faire, est-ce
  relié au mécanisme d'application de cette version, et les binaires et modules nécessaires sont-ils
  présents en ce moment ? Un mode dont la réponse n'est pas un oui franc est rejeté par l'API, pas
  seulement grisé dans l'interface. Une application ne peut donc pas annoncer un succès alors
  qu'aucun trafic ne passerait.

- **Il dit quand il ne voit pas quelque chose.** Un diagnostic qui n'avait rien à mesurer affiche
  `n/a` plutôt qu'un succès en vert. Une liste de routage entièrement portée par le noyau est
  signalée comme *routé par le noyau*, au lieu d'afficher un compteur trompeur de `0` octet.

- **Aucune dépendance avant l'application.** Le binaire n'a besoin de rien d'autre pour fonctionner ;
  l'interface, les diagnostics, l'import et la configuration marchent avant même l'installation de
  sing-box. sing-box est nécessaire pour faire réellement tourner une configuration de proxy.
  WireGuard/AmneziaWG entièrement dans le noyau n'en a pas besoin, et en mode `fast` (KeeneticOS et
  OpenWrt), le DNS chiffré et les listes `.srs` distantes non plus : le relais DNS de WayHop prend en
  charge DoH, DoT et les résolveurs simples et lit lui-même les jeux de règles. Le cœur proxy ne
  démarre donc que si une connexion, ou une fonction qu'il est seul à offrir, en a vraiment besoin.

- **FakeIP pour une liste gênée par des adresses partagées** (mode `fast` de KeeneticOS). Chaque nom
  de la liste reçoit une adresse à lui dans `198.18.0.0/15` et se résout par le tunnel de cette
  liste. Un site qui partage une adresse CDN avec un nom de la liste ne le suit donc pas dans le
  tunnel.

## Protocoles

| Protocole | Notes | Fonctionne avec |
|---|---|---|
| **VLESS** | Reality ou TLS, empreintes uTLS ; TCP, WebSocket, gRPC, HTTP/2, HTTPUpgrade | sing-box |
| **VMess** | mêmes transports | sing-box |
| **Trojan** | TLS, avec les mêmes transports | sing-box |
| **Shadowsocks** | chiffrements AEAD et SS-2022 ; `obfs-local` / `v2ray-plugin` transmis tels quels | sing-box |
| **Hysteria2** | QUIC, obfuscation Salamander, changement de port (port hopping) ; un serveur sans adresse publique grâce à un realm Hysteria (sing-box 1.14+) | sing-box |
| **TUIC v5** | QUIC, contrôle de congestion au choix, relais UDP `native`/`quic` | sing-box |
| **AnyTLS** | TLS avec options de SNI et d'empreinte uTLS | sing-box |
| **Snell** | v4 (obfuscation HTTP facultative) et v6 (mise en forme du trafic) ; la v5 d'une configuration Clash ou Surge fonctionne en v4 | sing-box 1.14+ |
| **WireGuard** | interface du noyau quand elle existe, sinon un endpoint sing-box | noyau / sing-box |
| **AmneziaWG** | WireGuard plus une obfuscation par paquets de remplissage (paramètres 1.x, 2.0 et 3.x) | noyau / `amneziawg-go` |
| **ByeDPI** | pas un tunnel : un proxy local sur le routeur qui remodèle le début de chaque connexion (découpage de paquets et techniques proches) ; on y envoie une liste de routage comme vers n'importe quelle sortie (pas encore sous KeeneticOS) | `ciadpi` (Composants) |
| **OpenConnect** | Cisco AnyConnect / ocserv, GlobalProtect, Fortinet, F5, Pulse et NC : utilisateur + mot de passe, groupe, TOTP, empreinte du certificat du serveur ; à saisir dans le formulaire (il n'existe pas de format de profil) | sing-box 1.14+ |
| **SSH** | tout serveur qui accepte une connexion SSH, sans rien y installer : utilisateur + mot de passe ou clé privée (et sa phrase de passe), avec les clés d'hôte du serveur épinglées. Sans elles, n'importe quel serveur est accepté, et la vérification avant application le signale. TCP uniquement : pas d'UDP, donc les appels, les jeux et le DNS sur UDP n'y passent pas | sing-box |
| **OpenVPN** | profils client (`.ovpn`) avec certificats intégrés : UDP ou TCP, plusieurs serveurs, `tls-auth` / `tls-crypt` / `tls-crypt-v2`, utilisateur + mot de passe ou certificat client, clé statique | sing-box 1.14+ |

Import depuis : `vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, `hy2://`,
`hysteria2+realm://`, `tuic://`, `anytls://`, `wireguard://`, `ssh://` (utilisateur et mot de
passe ; la clé privée et les clés d'hôte se saisissent dans le formulaire) ; un `.conf` WireGuard ou
AmneziaWG ; un YAML Clash / Clash-Meta ; une configuration sing-box ; un profil OpenVPN `.ovpn` ;
des lignes Surge `[Proxy]` ou un profil Surge ; ou une URL d'abonnement. Pour un abonnement, WayHop
reconnaît de lui-même le base64 ou le texte simple, importe chaque lien séparément pour qu'une
entrée défectueuse ne fasse pas échouer tout le lot, et élimine les doublons d'après leur contenu
(même protocole, même serveur, même port et mêmes identifiants), jamais d'après le nom affiché.

Le panneau peut aussi mettre en place un serveur pour vous : **« Configurer le serveur »** génère un
installateur idempotent et l'exécute (via SSH) sur un VPS Debian/Ubuntu neuf, pour AmneziaWG,
WireGuard, VLESS-Reality, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, AnyTLS ou Snell, puis importe
la configuration client qu'il affiche. Il peut aussi ajouter un proxy MTProto (telemt) et vous
rendre son lien `tg://proxy` pour les téléphones. Les identifiants ne sont ni conservés ni écrits
dans les journaux.

Le routeur peut lui-même acheminer Telegram sans tunnel : le **« Pont Telegram »** fait tourner
[tg-ws-proxy-rs](https://github.com/valnesfjord/tg-ws-proxy-rs) (Composants) comme proxy MTProto
local sur l'adresse du réseau local. Il conduit la connexion de chaque client vers les domaines web
propres à Telegram par WebSocket et TLS, ou par un domaine ou un Worker Cloudflare. Il n'écoute que
le réseau local, fonctionne sans root et fournit un lien `tg://proxy` avec un code QR (Paramètres →
Pont Telegram).

## Plateformes et processeurs pris en charge

| | OpenWrt | Entware dans `/opt` (Keenetic compris) |
|---|:---:|:---:|
| Installation, exécution comme service, mise à jour automatique | oui | oui |
| Tous les protocoles, bascule, suivi d'état, diagnostics | oui | oui |
| Routage `mixed` et `tun` | oui | oui |
| Routage par politique dans le noyau (`fast` / `hybrid`) | demande `nftables` | demande `ipset` + `iptables` |
| Domaines mis à part en mode `fast` (sans TUN) | par les ensembles nftables de `dnsmasq-full` | par les ensembles ipset de `dnsmasq` |

Systèmes d'init : `procd` sous OpenWrt (`/usr/sbin`, `/etc/wayhop`, `/etc/init.d`), busybox sysvinit
sous Entware (`/opt/sbin`, `/opt/etc/wayhop`, `/opt/etc/init.d/S99wayhop`). Gestionnaires de
paquets : `opkg` (OpenWrt jusqu'à 24.10, et Entware) ou `apk` (OpenWrt 25.12+).

Processeurs : `mipsle`, `mips` (big-endian), `arm` (ARMv7), `arm64`, `amd64`. Les versions MIPS sont
en softfloat. **ARMv6, ARMv5 et x86 32 bits sont refusés** : la version `arm` publiée vise ARMv7 et
planterait sur un processeur plus ancien, et l'installateur s'arrête plutôt que de l'installer. Un
simple `arm` renvoyé par `uname -m` est ambigu et lui aussi refusé ; passez `--arch arm` si vous
savez que le processeur est un ARMv7.

### Firmwares testés

Seulement ce qui a réellement tourné. Le reste fonctionne peut-être, mais personne ici ne l'a essayé.

| Firmware | Processeur | Ce qui a été testé |
|---|---|---|
| OpenWrt 25.12.6, avant cela 25.12.2 | arm64 (MediaTek Filogic) | Sur un routeur domestique : installation et mise à jour, routage `fast` avec listes de domaines, WireGuard et AmneziaWG, bascule, le panneau en HTTPS |
| KeeneticOS 5.2.1, avant cela 5.1 | arm64, avec Entware | Sur un routeur domestique : installation et mise à jour, routage `fast` avec listes de domaines, les connexions WireGuard et AmneziaWG propres à KeeneticOS, bascule, le panneau en HTTPS |
| OpenWrt 25.12.0, 24.10.4, 23.05.5, 22.03.6, 21.02.7 | x86-64 | Dans un conteneur, avant chaque version : le paquet s'installe, se met à jour et se supprime. Pas de routage |

**Non testés sur un routeur :** les versions `mipsle`, `mips` et `arm`, KeeneticOS avant 5.1 et après
5.2.1, et Entware sur d'autres firmwares. Elles sont compilées et contrôlées à chaque version, rien de
plus. Si WayHop fonctionne chez vous, ou ne fonctionne pas, une issue avec le modèle et la version du
firmware aide à compléter ce tableau.

## Prérequis

- **Un shell root sur le routeur** (SSH). L'installateur écrit un script d'init et des règles de
  routage dans le noyau ; il n'existe pas de mode sans privilèges.
- **Environ 30 Mo libres** sur le système de fichiers où WayHop s'installe (`/opt` sous Entware,
  l'overlay sous OpenWrt) : le binaire pèse environ 26 Mo sur arm64 et 30 Mo sur MIPS, le
  téléchargement environ 10 Mo. L'installateur mesure d'abord la place et ne change rien si elle ne
  suffit pas ; lors d'une mise à jour à l'étroit, l'ancien binaire est gardé compressé au lieu de
  rester à côté du nouveau. sing-box, si vous en avez besoin, prend environ 45 Mo de plus ;
  l'installateur OpenWrt ne le propose que s'il y a assez de place.
- **Entware déjà en place** si vous êtes sur Keenetic ou un autre firmware d'origine. WayHop
  s'installe dans `/opt` et n'installe pas Entware à votre place. Sous OpenWrt, rien de plus n'est
  nécessaire.
- **RAM** : au repos, WayHop occupe quelques dizaines de mégaoctets. L'installateur indique la RAM
  sans imposer de minimum, car la vraie limite vient du cœur qui tourne à côté : c'est sing-box, pas
  WayHop, qui consomme la mémoire. La ligne unique ci-dessous demande un routeur avec 128 Mo ou
  plus.
- `curl` ou `wget`, et `sha256sum` ou `openssl`, pour l'installateur lui-même.

## Installation

Une seule ligne pour tous les routeurs, via SSH sur le routeur, en tant que root :

```sh
wget -qO- https://awadak3davra.github.io/wayhop-feed/wayhop.sh | sh
```

Elle contrôle d'abord le routeur, installe WayHop et affiche l'adresse du panneau. Plus tard, la même
ligne affiche un menu pour le mettre à jour ou le supprimer. C'est nouveau pour vous ? Suivez le guide
[pas à pas](../docs/INSTALL_SIMPLE.md), écrit avec des mots simples.

Sous Entware (Keenetic et autres), installez d'abord curl : le `wget` fourni n'y vérifie pas les
certificats.

```sh
opkg update && opkg install curl ca-bundle && curl -fsSL https://awadak3davra.github.io/wayhop-feed/wayhop.sh | sh
```

Sans le menu, la commande se place après `sh -s --` :

```sh
wget -qO- https://awadak3davra.github.io/wayhop-feed/wayhop.sh | sh -s -- update     # ou : status, remove, remove --all, install
```

`remove` garde les réglages et les connexions ; `remove --all` les supprime aussi, après une
question. `--dry-run` dit ce qui serait fait et ne change rien, `--yes` répond aux questions,
`--lang ru` ou `--lang en` fixe la langue. Si un routeur ne convient pas (x86 32 bits, ARMv6, un
Keenetic sans Entware, moins de 128 Mo de mémoire, trop peu de place libre, une horloge fausse), le
script en donne la raison avant de changer quoi que ce soit.

Sous OpenWrt, il installe le paquet depuis le dépôt signé de WayHop : les clés sont intégrées au
script et le gestionnaire de paquets vérifie la signature. Sous Entware, dont l'`opkg` ne vérifie
pas les signatures, il lance l'installateur de la version publiée, décrit ci-après.

### Depuis une version publiée

La même chose sans le dépôt, directement depuis la dernière version publiée :

```sh
curl -fsSL https://github.com/awadak3davra/wayhop/releases/latest/download/bootstrap.sh | sh
```

Sous OpenWrt avant 25.12.7, le `wget` d'origine se bloque sur les réponses de github.com : cette
méthode demande donc `curl` (`apk add curl` ou `opkg install curl`). Ailleurs, `wget -qO-` convient
à sa place.

Le script bootstrap détecte le processeur et la variante du système (OpenWrt ou Entware), trouve la
dernière version stable et télécharge `SHA256SUMS.txt` **avant** l'archive. Il refuse de continuer
si le fichier n'y figure pas exactement une fois ou si son empreinte est mal formée, puis vérifie le
SHA-256 de l'archive téléchargée et refuse d'installer en cas d'écart. Cette vérification n'est
jamais sautée. Là où `usign` ou `signify` est installé (OpenWrt), il vérifie aussi
`SHA256SUMS.txt.sig` avec une clé publique intégrée au script. Sur ces appareils, une signature
absente ou incorrecte arrête tout, au lieu d'un simple avertissement. Ailleurs, il avertit que
l'authenticité n'est pas vérifiée de façon indépendante et impose le SHA-256 obtenu de GitHub en
HTTPS. Rien à remplir : ni version, ni architecture, ni nom de paquet.

Il lui faut `curl` ou `wget`, et `sha256sum` ou `openssl`. S'il en manque un, il s'arrête et explique
pourquoi.

Options :

```sh
curl … | WAYHOP_VERSION=vX.Y.Z sh     # fixer une version précise
curl … | WAYHOP_PRERELEASE=1 sh       # autoriser la préversion la plus récente
```

La variable d'environnement se place **avant `sh`**, pas avant `curl` : devant `curl`, elle
n'atteint jamais le shell qui exécute l'installateur. Pour passer des options à l'installateur,
téléchargez d'abord le script et donnez-les après un `--` :

```sh
curl -fsSLO https://github.com/awadak3davra/wayhop/releases/latest/download/bootstrap.sh
sh bootstrap.sh -- --port 8089
```

`--arch mipsle`, `--openwrt` et `--entware` sur le bootstrap lui-même remplacent la détection
automatique.

### Ce que fait l'installateur

Il commence par des contrôles préalables : flash libre, RAM, horloge/NTP, accès à Internet et les
outils de routage `ip` / `ipset` / `iptables`. Il cherche ensuite les conflits (quelque chose écoute
déjà sur le port de l'interface, `keen-pbr`, un `sing-box` étranger, une installation précédente) et
propose de résoudre chacun d'eux. Lancé depuis `curl`, il n'a pas de TTY, et chaque question prend
donc sa réponse par défaut. L'une de ces réponses est oui, parce qu'il s'agit de l'installation
elle-même et non d'un changement dans les réglages du routeur : les paquets de routage manquants.
Pour sing-box, c'est non (le mode fast n'en a pas besoin) ; ajoutez `--with-sing-box` pour
l'installer. Le reste demeure prudent : il déplace WayHop vers un port libre (8089, 8090, 8091, 8099
ou 18088) plutôt que de déranger ce qui occupe `:8088`, et il ne désactive jamais un service
étranger. Il installe ensuite le binaire par un échange atomique avec une seule sauvegarde,
remplacée à chaque fois, installe le script d'init et une configuration par défaut, démarre le
service et vérifie que l'interface répond.

Il se termine par quelque chose comme ceci :

```
  == Done ==
  + version:  wayhop 0.6.x (abc1234, 2026-12-11T00:00:00Z)
  + UI is up (HTTP 200 on :8088)
  open  ->  http://198.51.100.1:8088
```

Le code de sortie reflète le vrai résultat : si l'interface n'a pas démarré, il est différent de zéro.

## Après l'installation

1. **Ouvrez l'adresse affichée.** Le premier écran s'appelle *Sécuriser ce panneau WayHop*, et tant
   que vous n'y avez pas répondu, le panneau est fermé : chaque appel à l'API renvoie `operator
   setup is required` et rien ne peut être modifié sur le routeur. Un panneau qui détient la clé
   privée de chaque tunnel ne s'ouvre pas tout seul parce que personne n'a encore répondu. Il y a
   deux façons de répondre :

   - **Créer un compte opérateur.** C'est le choix ordinaire. Il n'y a pas de mot de passe par
     défaut ; les mots de passe font au moins 12 caractères et ne sont conservés que sous forme
     d'empreinte Argon2id.
   - **Choisir de fonctionner sans mot de passe.** Cette possibilité est voulue, pour un panneau
     déjà protégé par autre chose. Il faut deux clics explicites, le formulaire indique ce que cela
     ouvre, et le choix est enregistré et réversible dans Paramètres → Compte. Un mot de passe
     enregistré l'emporte toujours : dès qu'un compte existe, cette option est ignorée.

2. **sing-box** est ce qui porte les protocoles proxy, et l'installateur vous a déjà proposé de
   l'installer. Lancé depuis `curl`, il le saute sauf si vous passez `--with-sing-box` (et de même
   sur un overlay OpenWrt trop petit pour le contenir). Si vous avez refusé ou si aucun paquet
   n'existait pour le routeur, ajoutez-le plus tard avec `opkg install sing-box`, ou depuis la page
   **Composants**, qui sait installer et mettre à jour sing-box et `amneziawg-go` sur le routeur.
   WayHop détecte le cœur et active l'application. (WireGuard et AmneziaWG sont routés directement
   dans le noyau et n'ont besoin de rien de tout cela, sauf pour une connexion aux réglages plus
   récents que ceux qu'accepte l'AmneziaWG du routeur : celle-là tourne sur `amneziawg-go`. Sur
   Keenetic, cherchez d'abord une mise à jour de KeeneticOS : la 4.2 apporte AmneziaWG 1, la 5.1
   AmneziaWG 2 et la 5.2 AmneziaWG 3.)

3. **Ajoutez une connexion** : collez un lien, une URL d'abonnement, un `.conf` ou une configuration
   Clash.

4. **Créez un groupe de bascule et cliquez sur « Appliquer ».** Il existe trois sortes de groupes :
   *le plus rapide* (le membre en état de marche dont la latence est la plus basse), *dans l'ordre*
   (le premier membre en état de marche selon votre ordre, avec retour au premier une fois qu'il a
   fonctionné 5 minutes) et *manuel* (c'est vous qui choisissez). On ne quitte un membre qu'après un
   nombre fixé de contrôles en échec (3 par défaut), ou aussitôt si son lien est coupé, et le choix
   survit à une application et à un redémarrage. Un groupe peut avoir un arrêt d'urgence qui rejette
   son trafic quand tous les membres sont hors service.

5. L'application reste active jusqu'au redémarrage. **« Enregistrer »** la rend définitive. Si la
   connexion tombe entre-temps, la configuration précédente revient d'elle-même. **« Tester en toute
   sécurité »** va un cran plus loin : si vous ne cliquez pas sur « Conserver et enregistrer » avant
   la fin du délai (que vous pouvez prolonger), le routeur revient en arrière même si tout semble
   bien aller.

Le panneau est en anglais et en dix traductions (russe, ukrainien, biélorusse, persan, turc,
espagnol, français, allemand, portugais, chinois simplifié). Seule la langue choisie est envoyée au
navigateur, et le persan s'affiche de droite à gauche.

## Mise à jour

Collez de nouveau la même ligne et choisissez 1, ou lancez-la avec `update`. Un paquet reste du
ressort du gestionnaire de paquets ; une installation faite depuis une version publiée se met à jour
depuis une version publiée. Dans ce second cas, l'installateur conserve votre configuration et le
port de l'interface, sauvegarde le binaire actuel, le remplace par le nouveau de façon atomique et
vérifie qu'il répond. Si la nouvelle version ne démarre pas, il rétablit le binaire précédent, le
relance et se termine avec un code différent de zéro ; l'ancienne version continue de tourner. Seul
le service de WayHop est arrêté ; un `sing-box` étranger n'est jamais touché.

La page **Composants** peut aussi mettre à jour WayHop lui-même depuis le panneau, avec une recherche
automatique facultative. Elle n'installe une version que si elle porte la signature du mainteneur, sur
tous les routeurs. Les installations faites depuis le dépôt de paquets peuvent utiliser à la place
`opkg upgrade wayhop` (ou `apk upgrade wayhop` sous OpenWrt 25.12+).

Après une mise à jour, ouvrez **« Vérifier et appliquer »** et appliquez une fois : jusque-là, le
routeur garde les règles créées par la version précédente. Ce qui a changé se trouve dans le
[journal des modifications](../CHANGELOG.md).

## Désinstallation

Collez de nouveau la même ligne et choisissez 2, ou lancez-la avec `remove` (`remove --all` supprime
aussi les réglages et les connexions). Elle supprime un paquet, une installation faite depuis une
version publiée, ou l'une par-dessus l'autre.

À la main : l'installateur de la version publiée place le script de désinstallation à côté de votre
configuration et affiche son chemin à la fin :

```sh
sh /opt/etc/wayhop/uninstall.sh     # OpenWrt : sh /etc/wayhop/uninstall.sh
```

Il n'arrête que WayHop et ne supprime que les chemins propres à WayHop : le binaire, sa sauvegarde,
le script d'init, sa table `nft` et ses propres règles `ip` à fwmark (en IPv4 et en IPv6). Les
dépendances partagées (`ip`, `ipset`, `iptables`, `sing-box`) ne sont jamais supprimées, et une
table ou une règle étrangère n'est jamais touchée. La configuration et les connexions enregistrées
sont **conservées** par défaut ; `--purge` les supprime aussi. Le script indique ce qu'il a gardé.

### Installation hors ligne ou manuelle

Sur une machine reliée à Internet, prenez les deux fichiers de votre architecture sur la page
[Releases](../../../releases/latest) (`wayhop-<ver>-<arch>[-openwrt].tar.gz` et `SHA256SUMS.txt`),
copiez-les tous les deux sur le routeur, puis vérifiez et installez :

```sh
grep " $(ls wayhop-*.tar.gz)$" SHA256SUMS.txt | sha256sum -c -    # doit afficher OK
mkdir -p wr && tar -xzf wayhop-*.tar.gz -C wr && cd wr && sh ./install.sh
```

`SHA256SUMS.txt` répertorie aussi les paquets `.ipk` et `.apk` : vérifiez donc le seul fichier que
vous avez téléchargé, pas toute la liste.

| `uname -m` | Architecture | Entware / Keenetic | OpenWrt |
|---|---|---|---|
| `mips` (little-endian) | `mipsle` | `wayhop-<ver>-mipsle.tar.gz` | `…-mipsle-openwrt.tar.gz` |
| `mips` (big-endian) | `mips` | `wayhop-<ver>-mips.tar.gz` | `…-mips-openwrt.tar.gz` |
| `armv7l` | `arm` | `wayhop-<ver>-arm.tar.gz` | `…-arm-openwrt.tar.gz` |
| `aarch64` | `arm64` | `wayhop-<ver>-arm64.tar.gz` | `…-arm64-openwrt.tar.gz` |
| `x86_64` | `amd64` | `wayhop-<ver>-amd64.tar.gz` | `…-amd64-openwrt.tar.gz` |

Les routeurs MIPS affichent un simple `mips` dans les deux cas ; le bootstrap lit l'ordre des octets
dans l'en-tête ELF de busybox pour choisir entre les deux versions. Si vous choisissez l'archive à
la main et hésitez, `mipsle` est le cas courant (MT7621 et la plupart des appareils Keenetic).

Il existe aussi un dépôt de paquets signé. Voyez la
[page du dépôt](https://awadak3davra.github.io/wayhop-feed/) pour la clé et la ligne à ajouter, puis
faites `opkg install wayhop` ou `apk add wayhop`. Chaque version publiée comporte en plus les paquets
`.ipk` et `.apk`, pour une installation hors ligne.

### AmneziaWG 3.1

Le même dépôt fournit le tout dernier AmneziaWG (3.1), compilé par la CI de WayHop à partir de commits
précis du projet d'origine :

- **OpenWrt : le module du noyau.** `kmod-amneziawg`, `amneziawg-tools` (avec le protocole
  `amneziawg` de netifd) et `luci-proto-amneziawg`, compilés pour chaque version et chaque cible,
  car un module du noyau ne se charge que dans le noyau exact pour lequel il a été compilé. Compilés
  pour OpenWrt 24.10.8, 25.12.5 et 25.12.7 sur ramips/mt7621, ramips/mt76x8, mediatek/filogic,
  mediatek/mt7622, ath79/generic, ipq40xx/generic, qualcommax/ipq807x, mvebu/cortexa9,
  bcm27xx/bcm2711, x86/64, rockchip/armv8, malta/le et armsr/armv8 (la liste complète est dans
  packaging/awg/targets.txt). Environ 0,3 Mo une fois installé et presque pas de RAM : c'est la
  bonne voie pour les routeurs qui ont peu de flash ou de mémoire.
- **Partout ailleurs** (autres versions ou cibles d'OpenWrt, Keenetic et autres routeurs Entware) :
  `amneziawg-go`, le moteur en espace utilisateur, environ 1,4 Mo à télécharger et 3,3-3,8 Mo une fois
  installé, compilé avec un correctif qui plafonne ses tampons de paquets (voir [Limites](#limites)).

Depuis le shell du routeur, `install-awg.sh` choisit la voie, contrôle d'abord la flash et la RAM,
vérifie ce qu'il a installé et revient en arrière en cas d'échec :

```sh
curl -fsSL https://github.com/awadak3davra/wayhop/releases/latest/download/install-awg.sh | sh -s -- --dry-run
curl -fsSL https://github.com/awadak3davra/wayhop/releases/latest/download/install-awg.sh | sh -s -- --yes
```

`--mode kmod` ou `--mode userspace` impose une voie, `--uninstall` supprime ce qui a été installé,
et `--restart-network` relance netifd pour qu'un nouveau protocole `amneziawg` prenne effet aussitôt
(sinon, ce sera au prochain redémarrage ; la relance coupe brièvement tous les liens). Les
installateurs de WayHop acceptent `--with-awg`, et la page **Composants** planifie, installe et
supprime les mêmes paquets.

## Routage

Les listes sélectionnent le trafic par domaine, IP/CIDR, GeoSite/GeoIP, IP source, port source, MAC
source ou interface d'entrée. La sélection par MAC et par interface d'entrée n'existe que sur le
plan du noyau ; celle par domaine et par données géographiques demande le cœur proxy.

Le panneau est livré avec environ quarante-cinq jeux de règles prédéfinis et choisis avec soin,
tirés de listes publiques de domaines et d'adresses IP de services. Ceux qui reposent sur de simples
listes IP/CIDR ou de domaines n'ont besoin d'aucun cœur proxy ; les jeux de règles `.srs` compilés,
si. Les plages IP mises à part peuvent s'actualiser d'elles-mêmes, à partir d'une liste de préfixes
en HTTPS ou des préfixes annoncés que donne RIPEstat pour une liste d'ASN.

Les listes que vous tenez déjà se reprennent avec **Routage → Importer** : les listes `object-group
fqdn` du Keenetic lui-même, ou un `domain.conf` / `ip.list` de HydraRoute Neo collé dans le panneau.
Chaque groupe choisi devient une liste de routage ordinaire sur la sortie que vous désignez ; ce qui
ne peut pas être repris est compté avec sa raison, y compris les préfixes qu'aucune liste ne devrait
contenir (la route par défaut, les plages privées et CGNAT, le loopback, le multicast).

Quatre modes de routage arbitrent entre le débit et la finesse de la sélection du trafic :

| Mode | Trafic ordinaire du réseau local | Trafic mis à part | Nécessite |
|---|---|---|---|
| `mixed` | pas intercepté ; seulement les applications réglées sur le proxy SOCKS/HTTP local | aucun | rien |
| `tun` | tout par le TUN de sing-box | domaine ou IP | sing-box |
| `hybrid` | par le TUN | IP/CIDR mis à part dans le noyau, plus les domaines reconnus par le TUN | sing-box + plan du noyau |
| `fast` | reste sur la voie rapide du noyau | IP/CIDR mis à part dans le noyau, plus les domaines que résout le `dnsmasq` du routeur | plan du noyau |

`fast` n'a pas de TUN qui capte tout : c'est exactement pour cela qu'il est rapide, et exactement ce
qu'il coûte. Sans TUN pour lire le SNI, un nom est reconnu quand le `dnsmasq` du routeur le résout
(`dnsmasq-full` sous OpenWrt, le `dnsmasq` d'Entware sous KeeneticOS) ; un nom qu'une application
cherche par son propre DNS chiffré est donc manqué. Sur un routeur neuf, la première
vérification choisit `fast` ou `hybrid`, selon ce que le routeur permet ; un autre mode se choisit dans
Paramètres et prend effet à la prochaine application ; un mode que le routeur ne peut pas réaliser est refusé, pas
enregistré.

Une liste peut aussi être limitée à des groupes d'appareils nommés, pour qu'une règle vaille pour
certains appareils du réseau local et pas pour d'autres. La limitation par appareil et la sélection
par MAC source et par interface d'entrée sont des fonctions du plan du noyau, indisponibles là où ce
plan n'est pas utilisable.

## DNS

La page DNS définit la chaîne des résolveurs, avec des serveurs amont DoH, DoT, DoQ et DoH3, le
fake-IP facultatif et un mode de protection contre les fuites, qui exige des serveurs amont chiffrés
et refuse de laisser un résolveur local en clair donner la réponse finale. Elle dessine le trajet de
la requête : vous voyez quel résolveur répond à quoi, et si l'échange est chiffré. Elle énonce aussi
la limite clairement : un client qui utilise son propre résolveur DoH ou DoT passe à côté de toutes
les lignes ci-dessus, et rien ici ne l'en empêche. En mode `fast`, le relais propre à WayHop prend
en charge les serveurs amont simples, DoH et DoT sans aucun cœur ; DoQ, DoH3, le fake-IP et un
client subnet demandent le cœur proxy.

Les requêtes de WayHop lui-même (téléchargement des listes, mises à jour, DuckDNS, le bot Telegram)
passent aussi par le DNS du routeur. S'il reste muet, WayHop cherche ces noms en HTTPS auprès de
1.1.1.1, 8.8.8.8 ou 9.9.9.9 ; les appareils du réseau ne sont pas concernés.

## Groupes de bascule, état et diagnostics

La sortie d'un groupe est élue par le démon, que ce soit le noyau ou sing-box qui le porte, et un
superviseur démarre le cœur puis le relance après un plantage, avec un délai qui croît de façon
exponentielle. Le suivi d'état enregistre pour chaque sortie la latence, le taux de réussite et
l'historique des bascules, et la carte d'un groupe dit quel membre est utilisé et pourquoi. Sous
KeeneticOS, une connexion WireGuard ou AmneziaWG native peut aussi atteindre son propre serveur par
d'autres tunnels (*Chemin vers le serveur* sur sa carte) : quand ce chemin tombe, WayHop la fait
passer au suivant, et n'emprunte le chemin direct que si aucun ne fonctionne et qu'aucun arrêt
d'urgence ne l'interdit. Un cœur qui tourne encore mais se dégrade peut aussi être relancé selon un
calendrier (Paramètres → Fiabilité : une heure fixe chaque jour ou toutes les N heures ; désactivé
par défaut, car une relance coupe les connexions en cours).

Les diagnostics lancent une série de contrôles sur le routeur lui-même : ping, traceroute,
résolution DNS et recherche de fuites, fuite IPv6 (les tunnels sont en IPv4 seulement, donc un IPv6
global qui fonctionne peut passer à côté d'eux sans bruit), décalage de l'horloge lu dans l'en-tête
HTTP `Date` d'un serveur distant (NTP est souvent bloqué), accessibilité des serveurs, état du plan
du noyau et de l'offload, et validation de la configuration par `sing-box check`. Une ligne
*Services par chaque sortie* demande, par le WAN puis par chaque tunnel et chaque groupe, dans quel
pays Internet le situe et si ChatGPT, Claude et YouTube Premium y fonctionnent. Un contrôle qui n'a
rien pu mesurer affiche `n/a` et ne compte pas comme réussi. S'y ajoutent un dossier d'assistance
expurgé de ses secrets et des métriques Prometheus sur `GET /metrics`.

## Bot Telegram

Un bot que vous créez vous-même vous répond sur votre téléphone : l'état du routeur, ses sorties et
le journal des bascules, des alertes au moment où les choses arrivent, et quelques commandes. C'est
le routeur qui interroge la Bot API (long polling) : rien n'attend de connexion de Telegram et aucun
port n'est ouvert. Là où Telegram est injoignable, le trafic API du bot lui-même peut sortir par
l'un de vos tunnels, ou aller vers un serveur Bot API que vous hébergez.

Configurez-le dans **Paramètres → Bot Telegram** :

1. Créez un bot avec [@BotFather](https://t.me/BotFather) et collez son jeton. Le jeton est en
   écriture seule : le panneau ne le montre plus jamais, et il n'est pas envoyé à un autre serveur
   Bot API à moins que vous ne le saisissiez de nouveau.
2. Associez chaque discussion avec un code à usage unique, ou son code QR, comme
   **« Propriétaire »**, **« Observateur »** ou **« Alertes uniquement »**. Un groupe peut être
   observateur ou canal d'alerte, jamais propriétaire. Toute autre personne qui écrit au bot est
   refusée, au plus une fois toutes les dix minutes, et figure dans le panneau pendant un jour (en
   mémoire, les vingt dernières), où vous pouvez la laisser entrer.

**Ce qu'il répond.** `/status` (qui nomme aussi une liste de routage dont la source échoue sans
cesse : une telle liste n'a que ce qu'elle a reçu en dernier, ou rien si elle ne s'est jamais
chargée), `/exits` (la carte de chaque sortie a un bouton *Test now*, « tester maintenant »),
`/events`, `/summary` des dernières 24 heures, `/route youtube.com` (la règle et la sortie
qu'emprunte un site, et les connexions en cours vers lui), `/devices` (qui est sur le réseau et qui
utilise la ligne en ce moment), `/diag`, `/ping` et `/dns`. Il parle anglais, russe et ukrainien, au
choix pour chaque discussion.

**Alertes.** Une sortie qui tombe et qui revient (le rétablissement arrive en réponse au message de
panne), un groupe qui change de sortie, plus d'Internet sur la liaison montante, un plantage de
sing-box, une application à l'essai qui attend « Conserver » ou « Restaurer », le routeur de retour
après une panne, la mémoire qui s'épuise, une mise à jour de WayHop. Une rafale de pannes arrive en
un seul message ; les heures de silence retiennent ce qui peut attendre et le résument ensuite ;
`/mute` fait taire une discussion pendant une heure, sauf pour les alertes critiques ; chaque
discussion active les types d'alertes qu'elle veut dans `/alerts`. Un résumé quotidien à l'heure de
votre choix est facultatif.

Les **propriétaires** peuvent aussi conserver ou annuler une application à l'essai depuis la
discussion pendant le compte à rebours, appliquer les modifications enregistrées à titre d'essai,
actualiser les listes de routage et l'abonnement, recevoir un fichier de sauvegarde, relancer WayHop
et installer une mise à jour. Avant d'appliquer, de relancer, de mettre à jour ou d'envoyer une
sauvegarde, le bot demande confirmation avec un bouton qui expire ; une actualisation ne fait que
préparer le nouveau contenu jusqu'à la prochaine application.

**Configurer WayHop depuis le chat.** Un propriétaire peut envoyer au bot un fichier `.conf`, un lien de
connexion, l'adresse d'un abonnement ou la photo d'un code QR. Le bot montre ce qu'il contient sans les
clés, supprime le message qui les portait et ajoute la connexion quand vous appuyez sur le bouton.
`/setup` mène pas à pas d'un routeur vide à un routeur qui fonctionne ; `/settings` ouvre les connexions,
les listes, les groupes, le DNS et les composants ; à « Pourquoi youtube.com ne s'ouvre pas ? », il
nomme la cause et propose une correction. Les modifications attendent l'application, comme dans le
panneau. Définissez dans le panneau un **code PIN pour les modifications** : supprimer, affaiblir la
protection et envoyer une sauvegarde le demandent à chaque fois. Le mot de passe, HTTPS, le jeton du bot
et ses chats ne se changent que dans le panneau. Pour ne laisser au bot que l'état et la maintenance,
décochez **Les propriétaires peuvent modifier les réglages**.

`/speed` compare la ligne du fournisseur au trajet que le site du test emprunte à travers WayHop, ou
à un seul tunnel WireGuard ou AmneziaWG depuis sa carte ; la mesure est liée à ce tunnel, et le
trafic de personne n'est déplacé. Si le site du test devait sortir directement, à cause d'une règle
à lui ou parce que les sites sans règle sortent directement, le bot dit lequel des deux cas
s'applique au lieu de mesurer la ligne deux fois. Une mesure de la ligne dont les propres connexions
sont sorties par un tunnel est présentée comme celle de ce tunnel, et un trajet qui ne répond pas
affiche « pas de réponse » au bout de 8 secondes.

## Accès et sécurité

**WayHop est un panneau d'administration pour le réseau local, servi en HTTP simple tant que vous ne
lui donnez pas de certificat** (Paramètres > Compte > HTTPS pour le panneau : le vôtre, ou un
certificat gratuit grâce à un nom DuckDNS). Le même port répond alors aussi en HTTPS.

> [!IMPORTANT]
> N'exposez pas le panneau à Internet. Accédez au routeur par un VPN, ou placez le panneau derrière un
> proxy inverse qui termine le TLS et authentifie les utilisateurs. En HTTP simple, quiconque transporte
> le trafic peut lire le mot de passe, et l'API renvoie les clés et les identifiants à sa propre
> interface pour les modifier.

Dans ces limites :

- **Compte opérateur.** Toutes les routes, sauf `/api/auth/status`, `/api/auth/setup`,
  `/api/auth/login`, `GET /api/health` et les fichiers statiques, exigent une session. Une session
  expire après 30 minutes d'inactivité ou au bout de 12 heures dans tous les cas ; le cookie est
  `HttpOnly` et `SameSite=Strict` ; les requêtes qui modifient quelque chose doivent aussi porter le
  jeton CSRF de la session dans un en-tête. Cinq connexions ratées depuis une même adresse en dix
  minutes bloquent cette adresse pendant cinq minutes. Les mots de passe sont hachés avec Argon2id
  (16 Mio, 2 passes).
- **Liste des hôtes autorisés, active par défaut.** Une requête doit porter un `Host` auquel cette
  machine répond réellement : l'une des adresses de ses interfaces, le loopback ou son nom d'hôte.
  `allowed_hosts` ajoute des entrées à cette base sans la remplacer, si bien qu'une liste erronée ne
  peut pas vous enfermer dehors. C'est la défense contre le DNS rebinding qu'un contrôle same-origin
  ne peut pas offrir.
- **Un proxy inverse sur le routeur lui-même** (l'accès HTTPS KeenDNS de Keenetic, un nginx dans
  Entware) se connecte au panneau depuis le loopback et le met sur Internet ; l'accès par ce biais
  est donc **désactivé par défaut** : toute requête qu'un tel proxy transmet est refusée. Activez
  Paramètres > Sécurité > « Autoriser l'accès via un proxy sur ce routeur (KeenDNS) » depuis le
  réseau local, et ajoutez le domaine du proxy aux adresses par lesquelles le panneau s'ouvre. Les
  connexions ratées sont alors comptées par visiteur (d'après la dernière adresse de
  `X-Forwarded-For`), une requête transmise n'est jamais prise pour une requête faite sur le routeur
  (la première configuration se ferme toujours 30 minutes après le démarrage), et le cookie de
  session est `Secure` quand le proxy annonce `X-Forwarded-Proto: https`. KeenDNS ajoute le HTTPS,
  mais aucune authentification à lui : le mot de passe du panneau est la seule barrière.
- **Protection contre le SSRF.** Le téléchargement des abonnements et la sonde TLS refusent de se
  connecter aux adresses loopback, privées, CGNAT et link-local (y compris `169.254.169.254`) et
  décodent l'IPv4 contenu dans les adresses NAT64 / 6to4, pour qu'un nom d'hôte ne fasse pas passer
  une cible interne à travers le contrôle.
- **En-têtes de sécurité.** `Content-Security-Policy: script-src 'self'; frame-ancestors 'none';
  base-uri 'none'; object-src 'none'`, plus `X-Frame-Options: DENY`, `X-Content-Type-Options:
  nosniff` et `Referrer-Policy: no-referrer`.
- **Plafonds de ressources.** Le corps d'une requête est limité à 16 Mio avec un délai de lecture de
  deux minutes, et le démon fixe une limite souple du tas d'après la RAM du routeur, pour qu'un
  import massif ne le fasse pas tuer faute de mémoire (OOM).

Une option `--dev-no-auth` existe pour le développement. C'est une option du processus seulement
(rien dans `config.json` ne peut l'activer, donc un redémarrage revient toujours avec
l'authentification), et le démon écrit une ligne `SECURITY:` dans son journal à chaque démarrage qui
l'utilise. Ne faites pas tourner un routeur avec elle.

## Limites

- Pas d'accès à distance intégré au panneau ; le [bot Telegram](#bot-telegram) couvre l'état, les
  alertes et quelques commandes depuis l'extérieur.
- En mode `fast`, une liste de domaines ne reconnaît que les noms que résout le `dnsmasq` du
  routeur ; utilisez `hybrid` ou `tun` si des applications de votre réseau cherchent les noms par
  leur propre DNS chiffré.
- Le projet d'origine d'`amneziawg-go` ne publie pas de binaires tout prêts ; les versions publiées
  et le dépôt de WayHop en contiennent un pour chaque architecture de routeur. Sous un trafic
  soutenu, il retient des tampons de paquets, que WayHop plafonne d'après la RAM du routeur : sur un
  banc d'essai, le pic était d'environ 28 Mio en dessous de 128 Mo de RAM, de 33-39 Mio en dessous
  de 256 Mo et d'environ 75 Mio au-dessus (sans le correctif, il dépassait 1 Gio). On ne peut pas
  descendre beaucoup plus bas : sur un routeur de 64-128 Mo, préférez donc le module du noyau. Une
  connexion l'utilise automatiquement quand ses réglages demandent un AmneziaWG plus récent que
  celui du routeur, ou toujours quand son éditeur règle « Moteur AmneziaWG » sur amneziawg-go.
- ARMv6, ARMv5 et x86 32 bits ne sont pas pris en charge.
- Root est obligatoire : l'installateur écrit dans des répertoires système et installe des règles de
  routage dans le noyau.
- Le catalogue de plugins et le module IPTV ne font pas partie de cette version.

## Compiler depuis les sources

Il faut Go 1.26 ou plus récent (la CI compile avec Go 1.27.5). L'interface est intégrée au binaire :
la modifier demande donc une nouvelle compilation.

```powershell
./build.ps1            # Windows : compiler et empaqueter toutes les architectures dans dist\
```
```sh
make package           # la même chose, sur une machine Unix
```

Une seule architecture à la main :

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath \
  -ldflags "-s -w -X wayhop/internal/version.Version=0.6.8" \
  -o wayhop-arm64 ./cmd/wayhop
```

Lancez le panneau en local avec des données synthétiques et sans sing-box. L'état va dans un
répertoire temporaire jetable, et une démo sur le loopback saute l'écran de connexion :

```sh
go run ./cmd/wayhop --demo --listen 127.0.0.1:8088
```

Trois commandes CLI ponctuelles permettent de vérifier un analyseur sans routeur : `wayhop import
<link>` affiche l'endpoint analysé en JSON, `wayhop gen <link>` affiche la configuration sing-box
qu'il produirait, et `wayhop gen-profile <profile.json> [tun]` génère un profil enregistré entier
pour que `sing-box check` puisse le valider hors ligne.

La CI exécute `go vet` et `go test -race`, vérifie les configurations générées avec deux versions de
sing-box et compile toutes les architectures de routeur à chaque push. Un tag `v*` publie en plus une
version avec les archives par architecture, les paquets `.ipk` et `.apk`, `SHA256SUMS.txt` et sa
signature.

## Contribuer et licence

Les issues et les pull requests sont les bienvenues. Le cœur du code ne dépend d'aucun protocole : en
ajouter un touche `model` → `importer` → `generator` → `exporter`, et la validation reste générique.

**Signaler un problème.** Les bugs et les questions ont leur place dans les
[issues](../../../issues).
Joignez le fichier de **Diagnostics → Signaler un problème** : il contient le routeur et son
micrologiciel, ce qui ne fonctionne pas et la fin du journal ; les clés, les liens, les adresses publiques
et les noms de sites y sont remplacés.
Pour tout ce qui touche à la sécurité (un moyen de passer l'écran de
connexion, une fuite de trafic qui aurait dû passer par un tunnel, tout ce qui concerne les clés que
garde le panneau), ouvrez un [avis de sécurité](../../../security/advisories/new) plutôt qu'une
issue publique, pour que le problème soit corrigé avant d'être décrit.

Sous [licence MIT](../LICENSE). WayHop repose sur les cœurs sous licence MIT ou Apache qu'il
orchestre : sing-box et amneziawg-go. L'historique des versions est dans le [journal des
modifications](../CHANGELOG.md).
