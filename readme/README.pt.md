<div align="center">

<img src="../.github/assets/banner.png" alt="WayHop" width="760">

**Um painel web para roteador com protocolos VPN e proxy modernos, failover, roteamento seletivo e um "Aplicar" que se desfaz sozinho.**

[English](../README.md) · [Русский](../README.ru.md) · [Українська](README.uk.md) · [Беларуская](README.be.md) · [Deutsch](README.de.md) · [Español](README.es.md) · [Français](README.fr.md) · **Português** · [Türkçe](README.tr.md) · [فارسی](README.fa.md) · [简体中文](README.zh-CN.md)

</div>

> Este é um resumo rápido. A documentação completa está em [inglês](../README.md) e em [russo](../README.ru.md).

## O que é

O WayHop é um único binário Go com um painel web embutido. Ele roda como serviço no seu roteador e
gerencia o [sing-box](https://github.com/SagerNet/sing-box), o WireGuard e o AmneziaWG pelo
navegador: cole um link de compartilhamento, uma URL de assinatura ou um `.conf`, escolha o que vai
passar por ele e clique em "Aplicar".

Ele roda no OpenWrt e no Entware em `/opt` (o que inclui a maioria dos roteadores Keenetic com o
firmware original). Ele não substitui o firmware nem mexe nas configurações de VPN do próprio
roteador. Não é um serviço de VPN: os servidores são seus.

<div align="center">
<img src="../.github/assets/dashboard.png" alt="Painel do WayHop" width="820">
</div>

## Principais recursos

- **"Aplicar" se desfaz sozinho.** O que foi aplicado vale até a reinicialização e só é gravado na
  flash quando você clica em "Salvar". Se o roteador perder a internet depois de aplicar, o WayHop
  restaura sozinho a configuração anterior.
- **Grupos de failover.** Modo "mais rápido", "em ordem" ou "manualmente"; uma saída com falha é
  substituída automaticamente, e um kill switch (bloqueio de emergência) pode bloquear o tráfego
  quando todas as saídas estão fora do ar.
- **Roteamento seletivo.** Envie por um túnel apenas os sites, listas ou dispositivos da rede local
  que você escolher. Onde o kernel permite, o roteamento roda no kernel (`nftables` no OpenWrt,
  `ipset` + `iptables` no Keenetic) e o tráfego comum nunca sai dele.
- **Assinaturas.** Importe a assinatura de um provedor, filtre por nome e atualize de forma
  agendada.
- **Diagnósticos e um bot do Telegram.** Verificações de saúde, tráfego ao vivo e listas de conexões
  no painel; um bot próprio envia alertas e responde no celular com o status, as saídas e os
  diagnósticos.
- **O painel em 11 idiomas.** Inglês, russo, ucraniano, bielorrusso, alemão, espanhol, francês,
  português, turco, persa e chinês simplificado.

## Protocolos

VLESS (Reality, TLS, XHTTP), VMess, Trojan, Shadowsocks, Hysteria2, TUIC v5, AnyTLS, Snell,
WireGuard, AmneziaWG (1.x, 2.0, 3.x), OpenVPN, OpenConnect, SSH e ByeDPI.

## Plataformas

- **Firmware:** OpenWrt (`opkg` até 24.10, `apk` a partir de 25.12) e Entware (Keenetic e outros).
- **CPUs:** `mipsle`, `mips`, `arm` (ARMv7), `arm64`, `amd64`.
- **Requisitos:** shell root (SSH), cerca de 20 MB livres na flash, `curl` ou `wget`. No Keenetic, o
  Entware já precisa estar instalado.

## Instalação

No roteador, via SSH, como root:

```sh
curl -fsSL https://github.com/awadak3davra/wayhop/releases/latest/download/bootstrap.sh | sh
```

ou, sem `curl`:

```sh
wget -qO- https://github.com/awadak3davra/wayhop/releases/latest/download/bootstrap.sh | sh
```

O instalador detecta a CPU e o firmware, verifica o SHA-256 do download (e a assinatura no OpenWrt)
e, no final, mostra o endereço do painel, por exemplo `http://192.168.1.1:8088`. Executar o mesmo
comando de novo atualiza o WayHop e mantém suas configurações.

## Primeiros passos

1. Abra o endereço mostrado pelo instalador e crie uma conta de operador (não há senha padrão).
2. Adicione uma conexão: cole um link, uma URL de assinatura, um `.conf` ou uma configuração do
   Clash.
3. Crie um grupo de failover e clique em **Aplicar**. Quando tudo estiver funcionando, clique em
   **Salvar**.

## Links

- [Documentação completa (inglês)](../README.md) · [Полная документация (русский)](../README.ru.md)
- [Registro de alterações](../CHANGELOG.md)
- [Versões](https://github.com/awadak3davra/wayhop/releases)
- [Relatar um problema](https://github.com/awadak3davra/wayhop/issues)
- Licença: [MIT](../LICENSE)
