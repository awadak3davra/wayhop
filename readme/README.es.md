<div align="center">

<img src="../.github/assets/banner.png" alt="WayHop" width="760">

**Un panel web para el router con protocolos VPN y proxy modernos, conmutación por error, enrutamiento selectivo y un «Aplicar» que se deshace solo.**

[English](../README.md) · [Русский](../README.ru.md) · [Українська](README.uk.md) · [Беларуская](README.be.md) · [Deutsch](README.de.md) · **Español** · [Français](README.fr.md) · [Português](README.pt.md) · [Türkçe](README.tr.md) · [فارسی](README.fa.md) · [简体中文](README.zh-CN.md)

[![Licencia: MIT](https://img.shields.io/badge/license-MIT-22a06b?style=flat-square)](../LICENSE)
[![Versión](https://img.shields.io/badge/release-v0.6.8-0097dc?style=flat-square)](../../../releases/latest)
[![Go](https://img.shields.io/badge/go-1.25+-00ADD8?style=flat-square&logo=go&logoColor=white)](../go.mod)
[![Plataformas](https://img.shields.io/badge/router-OpenWrt%20%C2%B7%20Keenetic%20%C2%B7%20Entware-151c28?style=flat-square)](#plataformas-y-cpu-compatibles)
[![Arquitecturas](https://img.shields.io/badge/arch-mipsle%20%C2%B7%20mips%20%C2%B7%20arm%20%C2%B7%20arm64%20%C2%B7%20amd64-555?style=flat-square)](#plataformas-y-cpu-compatibles)

</div>

<div align="center">
<img src="../.github/assets/wayhop-demo.gif" alt="Recorrido por el panel web de WayHop" width="820">
</div>

## Qué es

WayHop es un único binario estático de Go, con la interfaz web compilada dentro, que se ejecuta como
servicio en su router y gestiona [sing-box](https://github.com/SagerNet/sing-box) desde el
navegador. Pegue un enlace para compartir, una URL de suscripción o un `.conf`, elija qué tráfico
pasa por él y pulse «Aplicar».

Escucha en su propio puerto (`:8088` de forma predeterminada) y escribe su propia configuración y
sus propias reglas de enrutamiento en el kernel. No modifica la configuración VPN nativa del router
y solo enruta el tráfico que él mismo marca, así que puede convivir con lo que el firmware ya esté
haciendo.

**Para quién es.** Para quienes ya usan OpenWrt, o Entware bajo `/opt` (lo que incluye la mayoría de
los routers Keenetic con el firmware original), y hoy mantienen a mano el JSON de sing-box, los
scripts de enrutamiento por políticas y las sesiones SSH.

**Qué no es.** No es un servicio VPN: los servidores los pone usted. No sustituye el firmware. No
implementa protocolos: coordina núcleos que mantienen otras personas.

**En qué punto está.** Es anterior a la versión 1.0 y se numera en consecuencia. El panel, los
planos de enrutamiento y el mecanismo de aplicar y revertir se usan a diario en equipos con OpenWrt
y Keenetic, y cada versión pasa por un conjunto de comprobaciones que detiene la compilación si algo
empeora. Lo que significa en la práctica «anterior a 1.0»: el formato de la configuración guardada
aún puede ganar campos entre versiones (se migran, no se descartan) y un ajuste puede cambiar de
nombre si el anterior confundía. Las actualizaciones conservan su configuración; el instalador hace
una copia de seguridad antes de cambiar el binario.

<div align="center">
<img src="../.github/assets/dashboard.png" alt="Panel de WayHop" width="820">
</div>

<details align="center">
<summary><b>Más capturas de pantalla</b></summary>

| Conexiones | Grupos de conmutación por error |
|:---:|:---:|
| <img src="../.github/assets/connections.png" width="400"> | <img src="../.github/assets/failover.png" width="400"> |
| **Enrutamiento** | **Diagnóstico** |
| <img src="../.github/assets/routing.png" width="400"> | <img src="../.github/assets/diagnostics.png" width="400"> |

</details>

## Qué lo hace diferente

- **«Aplicar» es reversible de forma predeterminada.** Lo aplicado está activo hasta el reinicio;
  nada se escribe en la memoria flash hasta que usted pulse «Guardar». Si el router pierde internet
  después de aplicar, WayHop restaura por sí mismo la configuración anterior (de forma
  predeterminada, tras unos 45 s de comprobaciones de conectividad fallidas). Existe también un
  reinicio automático con protecciones, como último recurso, pero está desactivado mientras usted no
  lo active.

- **Enrutamiento en el kernel donde el kernel puede hacerlo.** Las reglas de enrutamiento se
  compilan en un plan de enrutamiento por políticas (una tabla `nftables` en OpenWrt, marcas mangle
  de `ipset` + `iptables` en KeeneticOS) con un nombre de tabla y un fwmark propios de WayHop. En el
  modo `fast`, el tráfico general de la LAN nunca entra en el espacio de usuario; solo se desvían
  los destinos que usted separa.

- **El panel rechaza lo que el equipo no puede hacer.** Cada modo de enrutamiento, criterio de
  coincidencia y protocolo se evalúa con tres preguntas distintas: si este sistema operativo puede
  hacerlo, si está integrado en el mecanismo de aplicación de esta compilación y si los binarios y
  módulos están presentes en este momento. Un modo cuya respuesta no sea un sí claro lo rechaza la
  API, no solo aparece en gris en la interfaz, de modo que «Aplicar» no puede anunciar éxito sobre
  una ruta de datos que no transportaría nada.

- **Dice cuándo no puede ver algo.** Un diagnóstico que no tuvo nada que medir muestra `n/a` en
  lugar de un resultado correcto en verde. Una lista de enrutamiento que lleva por completo el
  kernel se marca como *enrutado por el kernel* en lugar de mostrar un engañoso contador de `0`
  bytes.

- **Sin dependencias hasta que aplique.** El binario no tiene dependencias en ejecución; la
  interfaz, el diagnóstico, la importación y la configuración funcionan antes de instalar sing-box.
  sing-box hace falta para ejecutar de verdad una configuración de proxy. Una ruta de datos
  WireGuard/AmneziaWG puramente nativa del kernel no lo necesita, y en el modo `fast` (KeeneticOS y
  OpenWrt) tampoco lo necesitan el DNS cifrado ni las listas `.srs` remotas: el reenviador propio de
  WayHop atiende resolvedores DoH, DoT y sin cifrar y lee él mismo los conjuntos de reglas, así que
  el núcleo solo arranca cuando lo necesita de verdad una conexión o una función que solo él tiene.

- **FakeIP para una lista cuando las direcciones compartidas estorban** (modo `fast` de KeeneticOS).
  Cada nombre de la lista recibe una dirección propia de `198.18.0.0/15`, resuelta a través del
  túnel de la propia lista, de modo que un sitio que comparte una dirección de CDN con un nombre de
  la lista no lo sigue hacia el túnel.

## Protocolos

| Protocolo | Notas | Se ejecuta en |
|---|---|---|
| **VLESS** | Reality o TLS, huellas uTLS; TCP, WebSocket, gRPC, HTTP/2, HTTPUpgrade | sing-box |
| **VMess** | los mismos transportes | sing-box |
| **Trojan** | TLS, con los mismos transportes | sing-box |
| **Shadowsocks** | cifrados AEAD y SS-2022; `obfs-local` / `v2ray-plugin` se pasan tal cual | sing-box |
| **Hysteria2** | QUIC, ofuscación Salamander, salto de puertos; un servidor sin dirección pública a través de un realm de Hysteria (sing-box 1.14+) | sing-box |
| **TUIC v5** | QUIC, control de congestión seleccionable, retransmisión UDP `native`/`quic` | sing-box |
| **AnyTLS** | TLS con opciones de SNI y huella uTLS | sing-box |
| **Snell** | v4 (ofuscación HTTP opcional) y v6 (modelado del tráfico); la v5 de una configuración de Clash o Surge funciona como v4 | sing-box 1.14+ |
| **WireGuard** | interfaz del kernel donde está disponible; si no, un endpoint de sing-box | kernel / sing-box |
| **AmneziaWG** | WireGuard más ofuscación con paquetes de relleno (parámetros 1.x, 2.0 y 3.x) | kernel / `amneziawg-go` |
| **ByeDPI** | no es un túnel: un proxy local en el router que cambia la forma del inicio de cada conexión (división de paquetes y técnicas similares); envíele una lista de enrutamiento como a cualquier otra salida (todavía no en KeeneticOS) | `ciadpi` (Componentes) |
| **OpenConnect** | Cisco AnyConnect / ocserv, GlobalProtect, Fortinet, F5, Pulse y NC: usuario + contraseña, grupo, TOTP, fijación del certificado del servidor; se introduce en el formulario (no existe un formato de perfil) | sing-box 1.14+ |
| **SSH** | cualquier servidor que acepte un inicio de sesión SSH, sin instalar nada en él: usuario + contraseña o una clave privada (y su frase de contraseña), con las claves de host del servidor fijadas; sin ellas se acepta cualquier servidor, y la revisión previa a aplicar lo indica. Solo TCP: no hay UDP, así que las llamadas, los juegos y el DNS por UDP no pasan por él | sing-box |
| **OpenVPN** | perfiles de cliente (`.ovpn`) con certificados incluidos: UDP o TCP, varios servidores, `tls-auth` / `tls-crypt` / `tls-crypt-v2`, usuario + contraseña o un certificado de cliente, clave estática | sing-box 1.14+ |

Se puede importar desde: `vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, `hy2://`,
`hysteria2+realm://`, `tuic://`, `anytls://`, `wireguard://`, `ssh://` (usuario y contraseña; la
clave y las claves de host se indican en el formulario); un `.conf` de WireGuard o AmneziaWG; un
YAML de Clash / Clash-Meta; una configuración de sing-box; un perfil `.ovpn` de OpenVPN; líneas
`[Proxy]` de Surge o un perfil de Surge; o una URL de suscripción. Las suscripciones distinguen
entre base64 y texto sin formato, importan cada enlace por separado para que una entrada errónea no
eche a perder el resto y eliminan los duplicados por contenido (mismo protocolo, servidor, puerto y
credenciales), nunca por el nombre visible.

El panel también puede montarle un servidor: **Configurar servidor** genera y ejecuta (por SSH) un
instalador idempotente en un VPS Debian/Ubuntu recién creado para AmneziaWG, WireGuard,
VLESS-Reality, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, AnyTLS o Snell, y después importa la
configuración de cliente que este muestra; también puede añadir un proxy MTProto (telemt) y
devolverle su enlace `tg://proxy` para los teléfonos. Las credenciales no se guardan ni se escriben
en los registros.

El propio router puede llevar Telegram sin túnel: el **Puente de Telegram** ejecuta
[tg-ws-proxy-rs](https://github.com/valnesfjord/tg-ws-proxy-rs) (Componentes) como proxy MTProto
local en la dirección de la LAN, que lleva la conexión de cada cliente a los dominios web del propio
Telegram por WebSocket y TLS, o a través de un dominio o un Worker de Cloudflare. Escucha solo en la
LAN, se ejecuta sin root y devuelve un enlace `tg://proxy` con un código QR (Ajustes → Puente de
Telegram).

## Plataformas y CPU compatibles

| | OpenWrt | Entware bajo `/opt` (incl. Keenetic) |
|---|:---:|:---:|
| Instalación, ejecución como servicio, autoactualización | sí | sí |
| Todos los protocolos, conmutación por error, estado, diagnóstico | sí | sí |
| Enrutamiento `mixed` y `tun` | sí | sí |
| Enrutamiento por políticas en el kernel (`fast` / `hybrid`) | necesita `nftables` | necesita `ipset` + `iptables` |
| Dominios separados en el modo `fast` (sin TUN) | mediante conjuntos nftables de `dnsmasq-full` | mediante ipsets de `dnsmasq` |

Sistemas de inicio: `procd` en OpenWrt (`/usr/sbin`, `/etc/wayhop`, `/etc/init.d`) y sysvinit de
busybox en Entware (`/opt/sbin`, `/opt/etc/wayhop`, `/opt/etc/init.d/S99wayhop`). Gestores de
paquetes: `opkg` (OpenWrt hasta 24.10, y Entware) o `apk` (OpenWrt 25.12+).

CPU: `mipsle`, `mips` (big-endian), `arm` (ARMv7), `arm64`, `amd64`. Las compilaciones para MIPS son
softfloat. **ARMv6, ARMv5 y x86 de 32 bits se rechazan**: la compilación `arm` publicada es ARMv7 y
fallaría en un núcleo más antiguo, así que el instalador se detiene en lugar de instalarla. Un
simple `arm` en la salida de `uname -m` es ambiguo y también se rechaza; añada `--arch arm` si sabe
que la CPU es ARMv7.

### Firmware probado

Solo lo que se ha ejecutado de verdad. Lo demás puede funcionar, pero aquí nadie lo ha probado.

| Firmware | CPU | Qué se probó |
|---|---|---|
| OpenWrt 25.12.6, antes 25.12.2 | arm64 (MediaTek Filogic) | En un router doméstico: instalación y actualización, enrutamiento `fast` con listas de dominios, WireGuard y AmneziaWG, conmutación por error, el panel por HTTPS |
| KeeneticOS 5.2.1, antes 5.1 | arm64, con Entware | En un router doméstico: instalación y actualización, enrutamiento `fast` con listas de dominios, las conexiones WireGuard y AmneziaWG propias de KeeneticOS, conmutación por error, el panel por HTTPS |
| OpenWrt 25.12.0, 24.10.4, 23.05.5, 22.03.6, 21.02.7 | x86-64 | En un contenedor, antes de cada versión: el paquete se instala, se actualiza y se elimina. Sin enrutamiento |

**No probado en un router:** las compilaciones `mipsle`, `mips` y `arm`, KeeneticOS anterior a 5.1 y
posterior a 5.2.1, y Entware en otros firmwares. Se compilan y se comprueban en cada versión, nada
más. Si WayHop funciona, o no, en el suyo, abrir una incidencia con el modelo y la versión del
firmware ayuda a completar esta tabla.

## Requisitos

- **Shell de root en el router** (SSH). El instalador escribe un script de inicio y reglas de
  enrutamiento del kernel; no existe un modo sin privilegios.
- **Unos 30 MB libres** en el sistema de archivos donde se instala WayHop (`/opt` en Entware, el
  overlay en OpenWrt): el binario ocupa unos 26 MB en arm64 y 30 MB en MIPS, y la descarga, unos 10
  MB. El instalador mide primero el espacio y no cambia nada si no cabe; si al actualizar hay muy
  poco espacio, guarda el binario anterior comprimido en lugar de dejarlo junto al nuevo. sing-box,
  si lo necesita, ocupa unos 45 MB más; el instalador de OpenWrt lo ofrece solo cuando hay sitio
  para él.
- **Entware ya configurado** si usa Keenetic u otro firmware original: WayHop se instala en `/opt` y
  no prepara Entware por usted. En OpenWrt no hace falta nada más.
- **RAM**: en reposo usa unas decenas de megabytes. El instalador informa de la memoria en lugar de
  exigir un mínimo, porque el límite real lo pone el núcleo que ejecute a su lado: la parte que
  consume mucha memoria es sing-box, no WayHop. La línea de instalación de más abajo pide un router
  con 128 MB o más.
- `curl` o `wget`, y `sha256sum` u `openssl`, para el propio instalador.

## Instalación

Una sola línea para cualquier router, por SSH en el router, como root:

```sh
wget -qO- https://awadak3davra.github.io/wayhop-feed/wayhop.sh | sh
```

Primero comprueba el router, después instala WayHop y muestra la dirección del panel. Más adelante,
la misma línea muestra un menú para actualizarlo o eliminarlo. ¿Es nuevo en esto? [Paso a
paso](../docs/INSTALL_SIMPLE.md), con palabras sencillas.

En Entware (Keenetic y otros), instale antes curl: el `wget` de allí no comprueba los certificados.

```sh
opkg update && opkg install curl ca-bundle && curl -fsSL https://awadak3davra.github.io/wayhop-feed/wayhop.sh | sh
```

Para no usar el menú, la orden se escribe después de `sh -s --`:

```sh
wget -qO- https://awadak3davra.github.io/wayhop-feed/wayhop.sh | sh -s -- update     # o bien: status, remove, remove --all, install
```

`remove` conserva los ajustes y las conexiones; `remove --all` también los borra, después de
preguntar. `--dry-run` dice lo que se haría y no cambia nada, `--yes` responde a las preguntas, y
`--lang ru` o `--lang en` fija el idioma. Si el router no es apto (x86 de 32 bits, ARMv6, un
Keenetic sin Entware, menos de 128 MB de memoria, muy poco espacio libre, un reloj mal puesto), se
le explica el motivo antes de cambiar nada.

En OpenWrt instala el paquete desde el repositorio firmado de WayHop: las claves están incluidas en
el script y el gestor de paquetes comprueba la firma. En Entware, cuyo `opkg` no comprueba firmas,
ejecuta el instalador propio de la versión publicada, que se describe a continuación.

### Desde una versión publicada

Lo mismo sin el repositorio, directamente desde la última versión:

```sh
curl -fsSL https://github.com/awadak3davra/wayhop/releases/latest/download/bootstrap.sh | sh
```

En OpenWrt anterior a 25.12.7, el `wget` del sistema se queda colgado con las respuestas de
github.com, así que este método necesita `curl` (`apk add curl` u `opkg install curl`). En los demás
casos, `wget -qO-` sirve en su lugar.

El script de arranque detecta la CPU y la variante (OpenWrt o Entware), averigua cuál es la última
versión estable y descarga `SHA256SUMS.txt` **antes** que el archivo tar. Se niega a continuar si el
archivo no figura exactamente una vez o si su resumen está mal formado; después verifica el SHA-256
del archivo descargado y se niega a instalarlo si no coincide. La verificación nunca se omite. Donde
está instalado `usign` o `signify` (OpenWrt), también verifica `SHA256SUMS.txt.sig` con una clave
pública incluida en el script. En esos dispositivos, una firma ausente o incorrecta es un error que
detiene la instalación, no una advertencia. En los demás, avisa de que la autenticidad no se ha
verificado de forma independiente y exige que coincida el SHA-256 obtenido de GitHub por HTTPS. No
hay nada que rellenar: ni versión, ni arquitectura, ni nombre de paquete.

Necesita `curl` o `wget`, y `sha256sum` u `openssl`. Si falta alguno, se detiene con una
explicación.

Opciones:

```sh
curl … | WAYHOP_VERSION=vX.Y.Z sh     # fijar una versión concreta
curl … | WAYHOP_PRERELEASE=1 sh       # permitir la versión preliminar más reciente
```

La variable de entorno va **delante de `sh`**, no delante de `curl`: delante de `curl` nunca llega
al shell que ejecuta el instalador. Para usar opciones del instalador, descárguelo primero y páselas
después de un `--` literal:

```sh
curl -fsSLO https://github.com/awadak3davra/wayhop/releases/latest/download/bootstrap.sh
sh bootstrap.sh -- --port 8089
```

`--arch mipsle`, `--openwrt` y `--entware`, indicados al propio script de arranque, anulan la
detección automática.

### Qué hace el instalador

Hace comprobaciones previas (flash libre, RAM, reloj/NTP, acceso a internet y las dependencias de
enrutamiento `ip` / `ipset` / `iptables`), después busca conflictos (lo que ya escuche en el puerto
de la interfaz, `keen-pbr`, un `sing-box` suelto, una instalación anterior) y ofrece resolver cada
uno. Si se ejecuta por una tubería desde `curl` no hay TTY, así que cada pregunta toma su respuesta
predeterminada. Una de ellas es «sí», porque forma parte de la instalación y no es un cambio en la
configuración propia del router: los paquetes de enrutamiento que falten. Para sing-box la respuesta
predeterminada es «no» (el modo `fast` no lo necesita); añada `--with-sing-box` para instalarlo. Las
demás son conservadoras: mueve WayHop a un puerto libre (8089, 8090, 8091, 8099 o 18088) en lugar de
molestar a lo que ocupe `:8088`, y nunca desactiva un servicio ajeno. Después instala el binario con
un cambio atómico y una única copia de seguridad rotatoria, instala el script de inicio y una
configuración predeterminada, arranca el servicio y comprueba que la interfaz responde.

Al terminar muestra algo así:

```
  == Done ==
  + version:  wayhop 0.6.x (abc1234, 2026-12-11T00:00:00Z)
  + UI is up (HTTP 200 on :8088)
  open  ->  http://198.51.100.1:8088
```

El código de salida refleja el resultado real: si la interfaz no arrancó, es distinto de cero.

## Después de instalar

1. **Abra la URL que mostró.** La primera pantalla es *Protege este panel de WayHop* y, hasta que
   usted responda, el panel está cerrado: cada llamada a la API devuelve
   `operator setup is required` y no se puede cambiar nada en el router. Un panel que guarda la
   clave privada de cada túnel no se abre solo porque nadie haya respondido todavía. Hay dos formas
   de responder:

   - **Crear una cuenta de operador**: la opción habitual. No hay contraseña predeterminada; las
     contraseñas tienen al menos 12 caracteres y se guardan únicamente como hash Argon2id.
   - **Elegir funcionar sin contraseña**: existe a propósito, para un panel que ya está detrás de
     otra protección. Requiere dos clics explícitos, el formulario indica qué deja abierto, y la
     elección queda registrada y se puede revertir en Ajustes → Cuenta. Una contraseña guardada
     siempre prevalece: en cuanto existe una cuenta, esta opción se ignora.

2. **sing-box** es lo que lleva los protocolos proxy, y el instalador ya le ofreció instalarlo; si
   se ejecuta por una tubería desde `curl`, lo omite salvo que añada `--with-sing-box` (también lo
   omite si el overlay de OpenWrt es demasiado pequeño para él). Si lo rechazó o no había un paquete
   para su router, añádalo más tarde con `opkg install sing-box` o desde la página **Componentes**,
   que puede instalar y actualizar sing-box y `amneziawg-go` en el router. WayHop detecta el núcleo
   y habilita «Aplicar». (WireGuard y AmneziaWG se enrutan de forma nativa en el kernel y no
   necesitan nada de esto, salvo una conexión con ajustes más nuevos de los que admite el AmneziaWG
   propio del router: esa funciona con `amneziawg-go`. En Keenetic, busque primero una actualización
   de KeeneticOS: 4.2 trae AmneziaWG 1, 5.1 trae AmneziaWG 2 y 5.2 trae AmneziaWG 3.)

3. **Añada una conexión**: pegue un enlace, una URL de suscripción, un `.conf` o una configuración
   de Clash.

4. **Cree un grupo de conmutación por error y pulse Aplicar.** Hay tres tipos de grupo: *la más
   rápida* (el miembro que funciona con la menor latencia), *en orden* (el primer miembro que
   funciona según su orden, con regreso al primero cuando este lleva 5 minutos funcionando) y *de
   forma manual* (elige usted). Un miembro se abandona solo tras un número fijado de comprobaciones
   fallidas (3 de forma predeterminada), o de inmediato si su enlace está caído, y la elección se
   mantiene después de aplicar y de reiniciar. Un grupo puede llevar un interruptor de emergencia
   (kill switch) que descarta su tráfico cuando todos los miembros están caídos.

5. Lo aplicado está activo hasta el reinicio. **Guardar** lo hace permanente. Si entretanto se
   pierde la conectividad, la configuración anterior vuelve por sí sola. La **Prueba segura** va un
   paso más allá: si usted no pulsa «Conservar y guardar» antes de que termine su plazo (que se
   puede ampliar), el router vuelve atrás aunque todo parezca funcionar bien.

El panel está en inglés y en otros diez idiomas (ruso, ucraniano, bielorruso, persa, turco, español,
francés, alemán, portugués y chino simplificado); al navegador solo se envía el idioma elegido, y el
persa se muestra de derecha a izquierda.

## Actualización

Pegue de nuevo la misma línea y elija 1, o ejecútela con `update`. Un paquete sigue a cargo del
gestor de paquetes; una instalación hecha desde una versión publicada se actualiza desde una versión
publicada. En una actualización así, el instalador conserva su configuración y el puerto de la
interfaz, hace una copia del binario actual, lo cambia por el nuevo de forma atómica y comprueba que
funciona. Si la versión nueva no arranca, restaura el binario anterior, lo reinicia y termina con un
código distinto de cero; la versión anterior sigue funcionando. Solo se detiene el servicio propio
de WayHop; un `sing-box` ajeno no se toca nunca.

La página **Componentes** también puede actualizar el propio WayHop desde el panel, con una
comprobación automática opcional. Solo instala una versión si lleva la firma del responsable del
proyecto, en cualquier router. Las instalaciones hechas desde el repositorio de paquetes pueden usar
en su lugar `opkg upgrade wayhop` (o `apk upgrade wayhop` en OpenWrt 25.12+).

Después de actualizar, abra **Revisar y aplicar** y aplique una vez: hasta entonces, el router
conserva las reglas que creó la versión anterior. Lo que ha cambiado está en el [registro de
cambios](../CHANGELOG.md).

## Desinstalación

Pegue de nuevo la misma línea y elija 2, o ejecútela con `remove` (`remove --all` borra también los
ajustes y las conexiones). Elimina un paquete, una instalación hecha desde una versión publicada, o
una puesta encima de la otra.

A mano: el instalador de la versión publicada guarda el desinstalador junto a su configuración y
muestra la ruta al final:

```sh
sh /opt/etc/wayhop/uninstall.sh     # OpenWrt: sh /etc/wayhop/uninstall.sh
```

Detiene solo WayHop y elimina solo las rutas propias de WayHop: el binario, su copia de seguridad
rotatoria, el script de inicio, su tabla `nft` y sus reglas `ip` con fwmark propio (tanto IPv4 como
IPv6). Las dependencias compartidas (`ip`, `ipset`, `iptables`, `sing-box`) no se eliminan nunca, y
una tabla o regla ajena no se toca nunca. La configuración y las conexiones guardadas se
**conservan** de forma predeterminada; `--purge` también las borra. Al terminar informa de lo que ha
conservado.

### Instalación sin conexión o manual

En un equipo con internet, descargue dos archivos para su arquitectura desde la página de
[versiones](../../../releases/latest) (`wayhop-<ver>-<arch>[-openwrt].tar.gz` y `SHA256SUMS.txt`),
copie ambos al router y después verifique e instale:

```sh
grep " $(ls wayhop-*.tar.gz)$" SHA256SUMS.txt | sha256sum -c -    # debe mostrar OK
mkdir -p wr && tar -xzf wayhop-*.tar.gz -C wr && cd wr && sh ./install.sh
```

`SHA256SUMS.txt` incluye también los paquetes `.ipk` y `.apk`, así que compruebe solo el archivo que
descargó y no la lista completa.

| `uname -m` | Arquitectura | Entware / Keenetic | OpenWrt |
|---|---|---|---|
| `mips` (little-endian) | `mipsle` | `wayhop-<ver>-mipsle.tar.gz` | `…-mipsle-openwrt.tar.gz` |
| `mips` (big-endian) | `mips` | `wayhop-<ver>-mips.tar.gz` | `…-mips-openwrt.tar.gz` |
| `armv7l` | `arm` | `wayhop-<ver>-arm.tar.gz` | `…-arm-openwrt.tar.gz` |
| `aarch64` | `arm64` | `wayhop-<ver>-arm64.tar.gz` | `…-arm64-openwrt.tar.gz` |
| `x86_64` | `amd64` | `wayhop-<ver>-amd64.tar.gz` | `…-amd64-openwrt.tar.gz` |

Los routers MIPS muestran simplemente `mips` en ambos casos; el script de arranque lee el orden de
bytes en la cabecera ELF de busybox para elegir entre las dos compilaciones. Si elige el archivo tar
a mano y no está seguro, `mipsle` es el caso habitual (MT7621 y la mayoría de los equipos Keenetic).

También hay un repositorio de paquetes firmado. Consulte la [página del
repositorio](https://awadak3davra.github.io/wayhop-feed/) para obtener la clave y la línea del
repositorio, y después ejecute `opkg install wayhop` o `apk add wayhop`. Además, cada versión
publicada incluye directamente los paquetes `.ipk` y `.apk` para instalarlos sin conexión.

### AmneziaWG 3.1

El mismo repositorio ofrece el AmneziaWG más reciente (3.1), compilado por la CI propia de WayHop a
partir de commits fijados del proyecto original:

- **OpenWrt: el módulo del kernel.** `kmod-amneziawg`, `amneziawg-tools` (con el protocolo
  `amneziawg` de netifd) y `luci-proto-amneziawg`, compilados para cada versión y cada plataforma,
  porque un módulo del kernel solo se carga en el kernel exacto para el que se compiló. Está
  compilado para OpenWrt 24.10.8, 25.12.5 y 25.12.7 en ramips/mt7621, ramips/mt76x8,
  mediatek/filogic, mediatek/mt7622, ath79/generic, ipq40xx/generic, qualcommax/ipq807x,
  mvebu/cortexa9, bcm27xx/bcm2711, x86/64, rockchip/armv8, malta/le y armsr/armv8 (la lista completa
  está en packaging/awg/targets.txt). Ocupa unos 0,3 MB instalado y casi nada de RAM, así que es la
  opción para routers con poca flash o memoria.
- **En todo lo demás** (otras versiones o plataformas de OpenWrt, Keenetic y otros routers con
  Entware): `amneziawg-go`, el motor de espacio de usuario, con una descarga de unos 1,4 MB y
  3,3-3,8 MB instalado, compilado con un parche que limita sus búferes de paquetes (vea
  [Limitaciones](#limitaciones)).

Desde el shell del router, `install-awg.sh` elige el método, comprueba antes la flash y la RAM,
verifica lo que instaló y lo revierte si algo falla:

```sh
curl -fsSL https://github.com/awadak3davra/wayhop/releases/latest/download/install-awg.sh | sh -s -- --dry-run
curl -fsSL https://github.com/awadak3davra/wayhop/releases/latest/download/install-awg.sh | sh -s -- --yes
```

`--mode kmod` o `--mode userspace` fuerza un método, `--uninstall` elimina lo que instaló y
`--restart-network` reinicia netifd para que un protocolo `amneziawg` nuevo surta efecto de
inmediato (si no, lo hace en el siguiente reinicio del router; reiniciar netifd corta brevemente
todos los enlaces). Los instaladores de WayHop aceptan `--with-awg`, y la página **Componentes**
planifica, instala y elimina los mismos paquetes.

## Enrutamiento

Las listas seleccionan el tráfico por dominio, IP/CIDR, GeoSite/GeoIP, IP de origen, puerto de
origen, MAC de origen o interfaz de entrada. La selección por MAC y por interfaz de entrada existe
solo en el plano del kernel; la selección por dominio y por geodatos necesita el núcleo proxy.

El panel incluye unos cuarenta y cinco conjuntos de reglas preparados y revisados, tomados de
fuentes públicas de listas de dominios y de direcciones IP de servicios. Los que se basan en fuentes
sencillas de IP/CIDR o de dominios no necesitan ningún núcleo proxy; los conjuntos de reglas
compilados `.srs`, sí. Los destinos separados por IP pueden actualizarse solos desde una fuente de
prefijos por HTTPS o desde los prefijos anunciados de RIPEstat para una lista de ASN.

Las listas que ya tiene se traen con **Enrutamiento → Importar**: las listas `object-group fqdn`
propias de Keenetic, o un `domain.conf` / `ip.list` de HydraRoute Neo pegado como texto. Cada grupo
elegido se convierte en una lista de enrutamiento normal en la salida que usted indique; lo que no
se puede trasladar se cuenta con su motivo, incluidos los prefijos que ninguna lista debería
contener (la ruta predeterminada, los rangos privados y de CGNAT, loopback, multicast).

Cuatro modos de enrutamiento equilibran el rendimiento y la precisión con que se puede seleccionar
el tráfico:

| Modo | Tráfico general de la LAN | Qué se separa | Necesita |
|---|---|---|---|
| `mixed` | no se intercepta; solo las aplicaciones configuradas con el proxy SOCKS/HTTP local | nada | nada |
| `tun` | todo a través del TUN de sing-box | dominio o IP | sing-box |
| `hybrid` | a través del TUN | IP/CIDR separados en el kernel, más los dominios que el TUN detecta | sing-box + plano del kernel |
| `fast` | permanece en la ruta rápida del kernel | IP/CIDR separados en el kernel, más los dominios que resuelve el `dnsmasq` del router | plano del kernel |

`fast` no tiene un TUN que lo capture todo: justo por eso es rápido, y justo ese es su precio. Sin
un TUN que lea el SNI, un nombre se reconoce cuando lo resuelve el `dnsmasq` del router
(`dnsmasq-full` en OpenWrt, el `dnsmasq` de Entware en KeeneticOS), así que se pasa por alto un
nombre que una aplicación consulte por su propio DNS cifrado. En un router nuevo la primera
revisión elige `fast` o `hybrid`, según lo que admita el router; otro modo se elige en Ajustes y surte
efecto la próxima vez que aplique; un modo que el router no puede llevar a cabo se rechaza en lugar
de guardarse.

Una lista también puede limitarse a grupos de dispositivos con nombre, de modo que una regla se
aplique a unos dispositivos de la LAN y a otros no. El alcance por dispositivo y la selección por
MAC de origen y por interfaz de entrada son funciones del plano del kernel y no están disponibles
donde ese plano no se puede usar.

## DNS

La página DNS configura la cadena de resolvedores, con servidores DoH, DoT, DoQ y DoH3, FakeIP
opcional y un modo de protección contra fugas que exige servidores cifrados y no permite dejar un
resolvedor local sin cifrar como respuesta final. Dibuja el camino de la consulta para que vea qué
resolvedor responde a qué y si va cifrado, e indica el límite con claridad: un cliente que usa su
propio resolvedor DoH o DoT no pasa por ninguna de las filas de arriba, y nada aquí lo bloquea. En
el modo `fast`, el reenviador propio de WayHop atiende servidores sin cifrar, DoH y DoT sin ningún
núcleo; DoQ, DoH3, FakeIP y la subred de clientes necesitan el núcleo proxy.

Las consultas propias de WayHop (descargas de listas, actualizaciones, DuckDNS, el bot de Telegram)
también usan el DNS del router. Cuando este no responde, WayHop busca esos nombres por HTTPS en
1.1.1.1, 8.8.8.8 o 9.9.9.9; los dispositivos de la red no se ven afectados.

## Grupos de conmutación por error, estado y diagnóstico

La salida de cada grupo la elige el servicio de WayHop, tanto si el tráfico lo lleva el kernel como
si lo lleva sing-box, y un supervisor arranca el núcleo y lo reinicia tras un fallo con esperas cada
vez más largas. El seguimiento del estado registra la latencia, la tasa de éxito y el historial de
cambios de cada salida, y la tarjeta del grupo dice qué miembro está en uso y por qué. En
KeeneticOS, una conexión WireGuard o AmneziaWG nativa también puede llegar a su propio servidor a
través de otros túneles (*Ruta al servidor* en su tarjeta): cuando ese camino falla, WayHop la pasa
al siguiente, y usa el camino directo solo cuando no funciona ninguno y ningún kill switch lo
prohíbe. Un núcleo que sigue en marcha pero se degrada también puede reiniciarse de forma programada
(Ajustes → Fiabilidad: a una hora diaria o cada N horas; desactivado de forma predeterminada, porque
un reinicio corta las conexiones activas).

El diagnóstico ejecuta una serie de pruebas en el propio router: ping, traceroute, resolución DNS y
pruebas de fugas, fuga de IPv6 (los túneles son solo IPv4, así que un IPv6 global que funcione puede
pasar fuera de ellos sin que se note), desfase del reloj leído de la cabecera HTTP `Date` de un
servidor remoto (NTP suele estar bloqueado), acceso a los servidores, estado del plano del kernel y
de la descarga de flujo, y validación de la configuración con `sing-box check`. La fila *Servicios
por cada salida* pregunta, a través de la WAN y de cada túnel y grupo, en qué país la sitúa internet
y si allí funcionan ChatGPT, Claude y YouTube Premium. Una comprobación que no pudo medir nada
muestra `n/a` y no cuenta como superada. También hay un paquete de soporte con los datos sensibles
ocultos y métricas para Prometheus en `GET /metrics`.

## Bot de Telegram

Un bot que crea usted mismo responde en su teléfono: el estado del router, sus salidas y el registro
de conmutaciones, alertas en el momento en que ocurren y algunos controles. El router consulta la
API de bots mediante long polling, así que nada queda a la escucha para Telegram ni se abre ningún
puerto. Donde Telegram no es accesible, el tráfico de la API del propio bot puede salir por uno de
sus túneles o ir a un servidor de la API de bots que aloje usted.

Se configura en **Ajustes → Bot de Telegram**:

1. Cree un bot con [@BotFather](https://t.me/BotFather) y pegue su token. El token solo se puede
   escribir: el panel nunca lo vuelve a mostrar, y no se envía a otro servidor de la API de bots a
   menos que usted lo introduzca de nuevo.
2. Vincule cada chat con un código de un solo uso, o con su código QR, como **Propietario**,
   **Observador** o **Solo alertas**. Un grupo puede ser observador o canal de alertas, nunca
   propietario. A cualquier otra persona que escriba al bot se le deniega el acceso, con una
   respuesta como máximo cada diez minutos, y aparece en el panel durante un día (en memoria, las
   últimas veinte), donde usted puede darle acceso.

**A qué responde.** `/status` (que además nombra una lista de enrutamiento cuya fuente falla una y
otra vez: esa lista tiene solo lo último que recibió, o nada si nunca se cargó), `/exits` (la
tarjeta de cada salida tiene *Test now*, «probar ahora»), `/events`, `/summary` de las últimas 24
horas, `/route youtube.com` (la regla y la salida que toma un sitio, y las conexiones activas con
él), `/devices` (quién está en la red y quién usa la línea en este momento), `/diag`, `/ping` y
`/dns`. Habla inglés, ruso y ucraniano, a elegir en cada chat.

**Alertas.** Una salida que cae y se recupera (el aviso de recuperación responde al de la caída), un
grupo que cambia de salida, la falta de internet en el enlace del proveedor, un fallo de sing-box,
una aplicación de prueba que espera que la conserve o la revierta, el router de vuelta tras un
corte, poca memoria, una actualización de WayHop. Una ráfaga de fallos llega en un solo mensaje; las
horas de silencio retienen lo que puede esperar y lo resumen después; `/mute` silencia un chat
durante una hora, salvo las alertas críticas; cada chat activa en `/alerts` los tipos que quiere. Se
puede añadir un resumen diario a la hora que usted elija.

**Los propietarios** también pueden conservar o revertir desde el chat una aplicación de prueba
mientras corre su cuenta atrás, aplicar como prueba los cambios guardados, actualizar las listas de
enrutamiento y la suscripción, recibir un archivo de copia de seguridad, reiniciar WayHop e instalar
una actualización. Aplicar, reiniciar, actualizar y enviar una copia de seguridad piden antes
confirmación, con un botón que caduca; actualizar las listas solo deja preparado el contenido nuevo
hasta la próxima vez que aplique.

**Configurar WayHop desde el chat.** Un propietario puede enviar al bot un archivo `.conf`, un enlace de
conexión, la dirección de una suscripción o una foto de un código QR. El bot muestra lo que hay dentro sin
las claves, borra el mensaje que las contenía y añade la conexión cuando pulsas el botón. `/setup` lleva
paso a paso de un router vacío a uno que funciona; `/settings` abre las conexiones, listas, grupos, DNS y
componentes; a «¿Por qué no se abre youtube.com?» responde con la causa y ofrece una solución. Los cambios
esperan a que los apliques, como en el panel. Define en el panel un **PIN para los cambios**: borrar,
debilitar la protección y enviar una copia de seguridad lo piden siempre. La contraseña, HTTPS, el token
del bot y sus chats solo se cambian en el panel. Para dejar al bot solo el estado y el mantenimiento,
desmarca **Los propietarios pueden cambiar los ajustes**.

`/speed` compara la línea del proveedor con la ruta que el sitio de la prueba toma a través de
WayHop, o con un túnel WireGuard o AmneziaWG concreto desde su tarjeta, vinculando la prueba a ese
túnel para que no se mueva el tráfico de nadie. Cuando el sitio de la prueba saldría directamente,
por una regla propia o porque los sitios sin regla salen directamente, indica cuál de los dos casos
es en lugar de medir la línea dos veces. Si las conexiones con las que se mide la línea salieron en
realidad por un túnel, el resultado se atribuye a ese túnel, y una ruta que no contesta aparece como
«sin respuesta» a los 8 segundos.

## Acceso y seguridad

**WayHop es un panel de administración para la LAN, servido por HTTP sin cifrar hasta que usted le
dé un certificado** (Ajustes > Cuenta > HTTPS para el panel: uno propio, o uno gratuito mediante un
nombre de DuckDNS). A partir de entonces, el mismo puerto responde también por HTTPS.

> [!IMPORTANT]
> No exponga el panel a internet. Acceda al router por una VPN, o póngalo detrás de un proxy inverso
> que termine el TLS y autentique. Por HTTP sin cifrar, cualquiera por quien pase el tráfico puede
> leer la contraseña, y la API devuelve claves y credenciales a su propia interfaz para editarlas.

Dentro de ese límite:

- **Cuenta de operador.** Todas las rutas salvo `/api/auth/status`, `/api/auth/setup`,
  `/api/auth/login`, `GET /api/health` y los archivos estáticos requieren una sesión. Las sesiones
  caducan tras 30 minutos de inactividad o 12 horas en total; la cookie es `HttpOnly` y
  `SameSite=Strict`; las peticiones que modifican algo deben llevar además el token CSRF de la
  sesión en una cabecera. Cinco inicios de sesión fallidos desde una misma dirección en diez minutos
  bloquean esa dirección durante cinco minutos. Las contraseñas se guardan como hash Argon2id (16
  MiB, 2 pasadas).
- **Lista de hosts permitidos, activada de forma predeterminada.** Una petición debe llevar un
  `Host` al que esta máquina responda de verdad: una de las direcciones de sus interfaces, loopback
  o su nombre de host. `allowed_hosts` añade entradas en lugar de sustituir esa base, así que una
  lista equivocada no puede dejarle fuera. Es la defensa contra el DNS rebinding que una
  comprobación de mismo origen no puede dar.
- **Un proxy inverso en el propio router** (el acceso HTTPS de KeenDNS en Keenetic, un nginx en
  Entware) se conecta al panel desde loopback y lo publica en internet, así que el acceso a través
  de él está **desactivado de forma predeterminada**: se rechaza cada petición que reenvíe un proxy
  así. Active Ajustes > Seguridad > «Permitir el acceso a través de un proxy en este router
  (KeenDNS)» desde la red local y añada el dominio del proxy a las direcciones por las que se abre
  el panel. Entonces los inicios de sesión fallidos se cuentan por visitante (la última dirección de
  `X-Forwarded-For`), una petición reenviada nunca se toma por una hecha en el router (la
  configuración inicial sigue cerrándose 30 minutos después del arranque) y la cookie de sesión es
  `Secure` cuando el proxy indica `X-Forwarded-Proto: https`. KeenDNS añade HTTPS, pero ningún
  inicio de sesión propio: la contraseña del panel es la única barrera.
- **Protección contra SSRF.** Las descargas de suscripciones y la prueba de TLS se niegan a conectar
  con direcciones de loopback, privadas, de CGNAT y de enlace local (incluida `169.254.169.254`), y
  descodifican el IPv4 incrustado en NAT64 / 6to4 para que un nombre de host no pueda colar un
  destino interno por la comprobación.
- **Cabeceras de seguridad.**
  `Content-Security-Policy: script-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'`,
  además de `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` y
  `Referrer-Policy: no-referrer`.
- **Límites de recursos.** El cuerpo de las peticiones se limita a 16 MiB con un plazo de lectura de
  dos minutos, y el servicio fija un límite flexible de memoria según la RAM del router, para que
  una importación masiva no haga que el sistema lo cierre por falta de memoria.

Existe la opción `--dev-no-auth` para el desarrollo. Es solo una opción del proceso (nada en
`config.json` puede activarla, así que tras un reinicio siempre vuelve con autenticación), y el
servicio escribe una línea `SECURITY:` en el registro en cada arranque que la use. No use un router
con ella.

## Limitaciones

- No hay acceso remoto integrado al panel; el [bot de Telegram](#bot-de-telegram) cubre desde fuera
  el estado, las alertas y algunos controles.
- En el modo `fast`, una lista de dominios solo reconoce los nombres que resuelve el `dnsmasq` del
  router; use `hybrid` o `tun` si las aplicaciones de su red consultan los nombres por su propio DNS
  cifrado.
- `amneziawg-go` no tiene versiones compiladas del proyecto original; las versiones publicadas y el
  repositorio de WayHop incluyen una compilación para cada arquitectura de router. Con tráfico
  sostenido retiene búferes de paquetes, que WayHop limita según la RAM del router: en un banco de
  pruebas, el máximo fue de unos 28 MiB con menos de 128 MB de RAM, 33-39 MiB con menos de 256 MB y
  unos 75 MiB por encima (sin el parche superaba 1 GiB). No puede bajar mucho más, así que en un
  router con 64-128 MB es preferible el módulo del kernel. Una conexión funciona con él
  automáticamente cuando sus ajustes necesitan un AmneziaWG más nuevo que el propio del router, o
  siempre cuando en su editor el «Motor de AmneziaWG» es amneziawg-go.
- ARMv6, ARMv5 y x86 de 32 bits no son compatibles.
- Se necesita root: el instalador escribe en directorios del sistema e instala reglas de
  enrutamiento del kernel.
- El catálogo de plugins y el módulo de IPTV no forman parte de esta compilación.

## Compilar desde el código fuente

Requiere Go 1.26 o posterior (la CI compila con Go 1.27.5). La interfaz va incluida en el binario,
así que un cambio en ella exige volver a compilar.

```powershell
./build.ps1            # Windows: compila y empaqueta todas las arquitecturas en dist\
```
```sh
make package           # lo mismo, en un equipo Unix
```

Una sola arquitectura, a mano:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath \
  -ldflags "-s -w -X wayhop/internal/version.Version=0.6.8" \
  -o wayhop-arm64 ./cmd/wayhop
```

Para ejecutar el panel en local con datos sintéticos y sin sing-box. El estado se guarda en un
directorio temporal desechable, y una demostración en loopback omite la pantalla de inicio de
sesión:

```sh
go run ./cmd/wayhop --demo --listen 127.0.0.1:8088
```

Hay tres órdenes auxiliares para comprobar un analizador sin un router: `wayhop import <link>`
muestra como JSON el servidor interpretado, `wayhop gen <link>` muestra la configuración de sing-box
que generaría, y `wayhop gen-profile <profile.json> [tun]` genera la de un perfil guardado completo
para que `sing-box check` pueda validarla sin conexión.

La CI ejecuta `go vet` y `go test -race`, comprueba las configuraciones generadas con dos versiones
de sing-box y compila para todas las arquitecturas de router en cada push. Además, una etiqueta `v*`
publica una versión con los archivos tar de cada arquitectura, los paquetes `.ipk` y `.apk`,
`SHA256SUMS.txt` y su firma.

## Contribuir y licencia

Las incidencias y las pull requests son bienvenidas. La base no depende de ningún protocolo: añadir
uno afecta a `model` → `importer` → `generator` → `exporter`, y la validación sigue siendo genérica.

**Informar de problemas.** Los errores y las preguntas van en las [incidencias](../../../issues).
Adjunte el archivo de **Diagnóstico → Informar de un problema**: contiene el router y su firmware, qué no
funciona y el final del registro, con las claves, los enlaces, las direcciones públicas y los nombres de
sitios sustituidos.
Para todo lo que afecte a la seguridad (una forma de entrar sin pasar por el inicio de sesión, una
fuga de tráfico que debía ir por un túnel, cualquier cosa relacionada con las claves que guarda el
panel), abra un [aviso de seguridad](../../../security/advisories/new) en lugar de una incidencia
pública, para que se pueda corregir antes de describirlo.

Publicado bajo la [licencia MIT](../LICENSE). Se apoya en los núcleos con licencias MIT/Apache que
coordina: sing-box y amneziawg-go. El historial de versiones está en el [registro de
cambios](../CHANGELOG.md).
