<div align="center">

<img src="../.github/assets/banner.png" alt="WayHop" width="760">

**Un panel web para el router con protocolos VPN y proxy modernos, conmutación por error, enrutamiento selectivo y un «Aplicar» que se deshace solo.**

[English](../README.md) · [Русский](../README.ru.md) · [Українська](README.uk.md) · [Беларуская](README.be.md) · [Deutsch](README.de.md) · **Español** · [Français](README.fr.md) · [Português](README.pt.md) · [Türkçe](README.tr.md) · [فارسی](README.fa.md) · [简体中文](README.zh-CN.md)

</div>

> Esto es un resumen breve. La documentación completa está en [inglés](../README.md) y en [ruso](../README.ru.md).

## Qué es

WayHop es un único binario de Go con un panel web integrado. Se ejecuta como servicio en su router y
gestiona [sing-box](https://github.com/SagerNet/sing-box), WireGuard y AmneziaWG desde el navegador:
pegue un enlace para compartir, una URL de suscripción o un `.conf`, elija qué tráfico pasa por él y
pulse «Aplicar».

Funciona en OpenWrt y en Entware bajo `/opt` (lo que incluye la mayoría de los routers Keenetic con
el firmware original). No sustituye el firmware ni toca la configuración VPN propia del router. No es
un servicio VPN: los servidores los pone usted.

<div align="center">
<img src="../.github/assets/dashboard.png" alt="Panel de WayHop" width="820">
</div>

## Funciones principales

- **«Aplicar» se deshace solo.** Lo aplicado está activo hasta el reinicio y solo se escribe en la
  memoria flash al pulsar «Guardar». Si el router pierde internet después de aplicar, WayHop
  restaura por sí mismo la configuración anterior.
- **Grupos de conmutación por error.** Modo «la más rápida», «en orden» o «de forma manual»; una
  salida que falla se sustituye automáticamente, y un interruptor de emergencia (kill switch) puede
  cortar el tráfico cuando todas las salidas están caídas.
- **Enrutamiento selectivo.** Envíe por un túnel solo los sitios, listas o dispositivos de la red
  local que elija. Donde el kernel lo permite, el enrutamiento se hace en el kernel (`nftables` en
  OpenWrt, `ipset` + `iptables` en Keenetic) y el tráfico normal nunca sale de él.
- **Suscripciones.** Importe la suscripción de un proveedor, fíltrela por nombre y actualícela de
  forma programada.
- **Diagnóstico y un bot de Telegram.** Comprobaciones de estado, tráfico en directo y listas de
  conexiones en el panel; un bot propio envía alertas y responde en el móvil con el estado, las
  salidas y el diagnóstico.
- **El panel en 11 idiomas.** Inglés, ruso, ucraniano, bielorruso, alemán, español, francés,
  portugués, turco, persa y chino simplificado.

## Protocolos

VLESS (Reality, TLS, XHTTP), VMess, Trojan, Shadowsocks, Hysteria2, TUIC v5, AnyTLS, Snell,
WireGuard, AmneziaWG (1.x, 2.0, 3.x), OpenVPN, OpenConnect, SSH y ByeDPI.

## Plataformas

- **Firmware:** OpenWrt (`opkg` hasta 24.10, `apk` desde 25.12) y Entware (Keenetic y otros).
- **CPU:** `mipsle`, `mips`, `arm` (ARMv7), `arm64`, `amd64`.
- **Requisitos:** shell de root (SSH), unos 20 MB libres en la flash, `curl` o `wget`. En Keenetic,
  Entware ya debe estar instalado.

## Instalación

En el router, por SSH, como root:

```sh
curl -fsSL https://github.com/awadak3davra/wayhop/releases/latest/download/bootstrap.sh | sh
```

o, sin `curl`:

```sh
wget -qO- https://github.com/awadak3davra/wayhop/releases/latest/download/bootstrap.sh | sh
```

El instalador detecta la CPU y el firmware, comprueba el SHA-256 de la descarga (y su firma en
OpenWrt) y al final muestra la dirección del panel, por ejemplo `http://192.168.1.1:8088`. Si vuelve
a ejecutar el mismo comando, WayHop se actualiza y conserva su configuración.

## Primeros pasos

1. Abra la dirección que mostró el instalador y cree una cuenta de operador (no hay contraseña
   predeterminada).
2. Añada una conexión: pegue un enlace, una URL de suscripción, un `.conf` o una configuración de
   Clash.
3. Cree un grupo de conmutación por error y pulse **Aplicar**. Cuando todo funcione, pulse
   **Guardar**.

## Enlaces

- [Documentación completa (inglés)](../README.md) · [Полная документация (русский)](../README.ru.md)
- [Registro de cambios](../CHANGELOG.md)
- [Versiones](https://github.com/awadak3davra/wayhop/releases)
- [Informar de un problema](https://github.com/awadak3davra/wayhop/issues)
- Licencia: [MIT](../LICENSE)
