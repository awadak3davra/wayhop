<div align="center">

<img src="../.github/assets/banner.png" alt="WayHop" width="760">

**Um painel web para roteador com protocolos VPN e proxy modernos, failover, roteamento seletivo e um "Aplicar" que se desfaz sozinho.**

[English](../README.md) · [Русский](../README.ru.md) · [Українська](README.uk.md) · [Беларуская](README.be.md) · [Deutsch](README.de.md) · [Español](README.es.md) · [Français](README.fr.md) · **Português** · [Türkçe](README.tr.md) · [فارسی](README.fa.md) · [简体中文](README.zh-CN.md)

[![Licença: MIT](https://img.shields.io/badge/license-MIT-22a06b?style=flat-square)](../LICENSE)
[![Versão](https://img.shields.io/badge/release-v0.6.8-0097dc?style=flat-square)](../../../releases/latest)
[![Go](https://img.shields.io/badge/go-1.25+-00ADD8?style=flat-square&logo=go&logoColor=white)](../go.mod)
[![Plataformas](https://img.shields.io/badge/router-OpenWrt%20%C2%B7%20Keenetic%20%C2%B7%20Entware-151c28?style=flat-square)](#plataformas-e-cpus-compatíveis)
[![Arquiteturas](https://img.shields.io/badge/arch-mipsle%20%C2%B7%20mips%20%C2%B7%20arm%20%C2%B7%20arm64%20%C2%B7%20amd64-555?style=flat-square)](#plataformas-e-cpus-compatíveis)

</div>

<div align="center">
<img src="../.github/assets/wayhop-demo.gif" alt="Demonstração do painel web do WayHop" width="820">
</div>

## O que é

O WayHop é um único binário Go estático, com a interface web compilada dentro dele, que roda como
serviço no seu roteador e gerencia o [sing-box](https://github.com/SagerNet/sing-box) pelo
navegador. Cole um link de compartilhamento, uma URL de assinatura ou um `.conf`, escolha o que vai
passar por ele e clique em "Aplicar".

Ele escuta na própria porta (`:8088` por padrão) e grava a própria configuração e as próprias regras
de roteamento no kernel. Não altera a configuração de VPN nativa do roteador e roteia somente o
tráfego que ele mesmo marca, então pode conviver com o que o firmware já faz.

**Para quem é.** Para quem já usa OpenWrt, ou Entware em `/opt` (o que inclui a maioria dos
roteadores Keenetic com o firmware original), e hoje mantém na mão o JSON do sing-box, scripts de
roteamento por política e sessões SSH.

**O que não é.** Não é um serviço de VPN: os servidores são seus. Não substitui o firmware. Não
implementa protocolos: ele coordena núcleos mantidos por outras pessoas.

**Em que estágio está.** Ainda antes da versão 1.0, e numerado de acordo. O painel, os planos de
roteamento e o mecanismo de aplicar e reverter são usados todos os dias em equipamentos com OpenWrt
e Keenetic, e cada versão passa por um conjunto de verificações que interrompe a compilação se algo
regredir. Na prática, "antes da 1.0" significa que o formato da configuração salva ainda pode ganhar
campos entre versões (eles são migrados, não descartados) e que uma configuração pode mudar de nome
quando o antigo confundia. As atualizações mantêm a sua configuração; o instalador faz um backup
antes de trocar o binário.

<div align="center">
<img src="../.github/assets/dashboard.png" alt="Painel do WayHop" width="820">
</div>

<details align="center">
<summary><b>Mais capturas de tela</b></summary>

| Conexões | Grupos de failover |
|:---:|:---:|
| <img src="../.github/assets/connections.png" width="400"> | <img src="../.github/assets/failover.png" width="400"> |
| **Roteamento** | **Diagnósticos** |
| <img src="../.github/assets/routing.png" width="400"> | <img src="../.github/assets/diagnostics.png" width="400"> |

</details>

## O que o torna diferente

- **"Aplicar" é reversível por padrão.** O que foi aplicado vale até a reinicialização; nada é
  gravado na flash até você clicar em "Salvar". Se o roteador perder a internet depois de aplicar, o
  WayHop restaura sozinho a configuração anterior (por padrão, após cerca de 45 s de verificações de
  conectividade com falha). Existe também uma reinicialização automática com proteções, como último
  recurso, mas ela fica desligada a menos que você a ative.

- **Roteamento no kernel onde o kernel consegue fazê-lo.** As regras de roteamento são compiladas em
  um plano de roteamento por política (uma tabela `nftables` no OpenWrt, marcas mangle de `ipset` +
  `iptables` no KeeneticOS) com nome de tabela e fwmark próprios do WayHop. No modo `fast`, o
  tráfego geral da LAN nunca entra no espaço de usuário; só são desviados os destinos que você
  separa.

- **O painel recusa o que o equipamento não consegue fazer.** Cada modo de roteamento, critério de
  correspondência e protocolo passa por três perguntas distintas: este sistema operacional consegue
  fazer isso, isso está integrado ao mecanismo de aplicação desta compilação, e os binários e
  módulos estão presentes neste momento. Um modo cuja resposta não seja um sim claro é rejeitado
  pela API, não apenas mostrado em cinza na interface; assim, "Aplicar" não consegue anunciar
  sucesso sobre um caminho de dados que não levaria nada.

- **Ele diz quando não consegue ver algo.** Um diagnóstico que não teve o que medir mostra `n/a` em
  vez de um resultado verde. Uma lista de roteamento levada inteiramente pelo kernel é marcada como
  *roteado pelo kernel* em vez de mostrar um contador enganoso de `0` bytes.

- **Sem dependências até você aplicar.** O binário não tem dependências de execução; a interface, os
  diagnósticos, a importação e a configuração funcionam antes de o sing-box ser instalado. O
  sing-box é necessário para rodar de fato uma configuração de proxy. Um caminho de dados
  WireGuard/AmneziaWG puramente nativo do kernel não precisa dele, e no modo `fast` (KeeneticOS e
  OpenWrt) o DNS criptografado e as listas `.srs` remotas também não: o encaminhador do próprio
  WayHop atende resolvedores DoH, DoT e sem criptografia e lê ele mesmo os conjuntos de regras,
  então o núcleo só inicia quando uma conexão ou um recurso que só ele tem realmente precisa dele.

- **FakeIP para uma lista quando endereços compartilhados atrapalham** (modo `fast` do KeeneticOS).
  Cada nome da lista recebe um endereço só dele em `198.18.0.0/15`, resolvido pelo túnel da própria
  lista; assim, um site que divide um endereço de CDN com um nome da lista não vai junto para o
  túnel.

## Protocolos

| Protocolo | Observações | Roda em |
|---|---|---|
| **VLESS** | Reality ou TLS, impressões digitais uTLS; TCP, WebSocket, gRPC, HTTP/2, HTTPUpgrade | sing-box |
| **VMess** | os mesmos transportes | sing-box |
| **Trojan** | TLS, com os mesmos transportes | sing-box |
| **Shadowsocks** | cifras AEAD e SS-2022; `obfs-local` / `v2ray-plugin` são repassados como estão | sing-box |
| **Hysteria2** | QUIC, ofuscação Salamander, salto de portas; um servidor sem endereço público por meio de um realm do Hysteria (sing-box 1.14+) | sing-box |
| **TUIC v5** | QUIC, controle de congestionamento selecionável, retransmissão UDP `native`/`quic` | sing-box |
| **AnyTLS** | TLS com opções de SNI e de impressão digital uTLS | sing-box |
| **Snell** | v4 (ofuscação HTTP opcional) e v6 (modelagem de tráfego); a v5 de uma configuração do Clash ou do Surge roda como v4 | sing-box 1.14+ |
| **WireGuard** | interface do kernel onde disponível; caso contrário, um endpoint do sing-box | kernel / sing-box |
| **AmneziaWG** | WireGuard mais ofuscação com pacotes de preenchimento (parâmetros 1.x, 2.0 e 3.x) | kernel / `amneziawg-go` |
| **ByeDPI** | não é um túnel: um proxy local no roteador que muda a forma do início de cada conexão (divisão de pacotes e técnicas parecidas); envie uma lista de roteamento para ele como para qualquer saída (ainda não no KeeneticOS) | `ciadpi` (Componentes) |
| **OpenConnect** | Cisco AnyConnect / ocserv, GlobalProtect, Fortinet, F5, Pulse e NC: usuário + senha, grupo, TOTP, fixação do certificado do servidor; preenchido no formulário (não existe um formato de perfil) | sing-box 1.14+ |
| **SSH** | qualquer servidor que aceite login SSH, sem instalar nada nele: usuário + senha ou uma chave privada (e a frase secreta dela), com as chaves de host do servidor fixadas; sem elas qualquer servidor é aceito, e a revisão antes de aplicar avisa disso. Somente TCP: não há UDP, então chamadas, jogos e DNS por UDP não passam por ele | sing-box |
| **OpenVPN** | perfis de cliente (`.ovpn`) com certificados embutidos: UDP ou TCP, vários servidores, `tls-auth` / `tls-crypt` / `tls-crypt-v2`, usuário + senha ou um certificado de cliente, chave estática | sing-box 1.14+ |

É possível importar de: `vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, `hy2://`,
`hysteria2+realm://`, `tuic://`, `anytls://`, `wireguard://`, `ssh://` (usuário e senha; a chave e
as chaves de host são informadas no formulário); um `.conf` do WireGuard ou do AmneziaWG; um YAML do
Clash / Clash-Meta; uma configuração do sing-box; um perfil `.ovpn` do OpenVPN; linhas `[Proxy]` do
Surge ou um perfil do Surge; ou uma URL de assinatura. As assinaturas distinguem base64 de texto
simples, importam cada link separadamente, para que uma entrada ruim não derrube o lote inteiro, e
removem duplicatas pelo conteúdo (mesmo protocolo, servidor, porta e credenciais), nunca pelo nome
exibido.

O painel também pode montar um servidor para você: **Configurar servidor** gera e executa (por SSH)
um instalador idempotente em um VPS Debian/Ubuntu recém-criado para AmneziaWG, WireGuard,
VLESS-Reality, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, AnyTLS ou Snell e depois importa a
configuração de cliente que ele mostra; também pode adicionar um proxy MTProto (telemt) e devolver o
link `tg://proxy` dele para os celulares. As credenciais não são armazenadas nem registradas em log.

O próprio roteador pode levar o Telegram sem um túnel: a **Ponte do Telegram** executa o
[tg-ws-proxy-rs](https://github.com/valnesfjord/tg-ws-proxy-rs) (Componentes) como um proxy MTProto
local no endereço da LAN, que leva a conexão de cada cliente aos domínios web do próprio Telegram
por WebSocket e TLS, ou por meio de um domínio ou Worker da Cloudflare. Ela escuta somente na LAN,
roda sem root e devolve um link `tg://proxy` com um código QR (Configurações → Ponte do Telegram).

## Plataformas e CPUs compatíveis

| | OpenWrt | Entware em `/opt` (incl. Keenetic) |
|---|:---:|:---:|
| Instalação, execução como serviço, autoatualização | sim | sim |
| Todos os protocolos, failover, saúde, diagnósticos | sim | sim |
| Roteamento `mixed` e `tun` | sim | sim |
| Roteamento por política no kernel (`fast` / `hybrid`) | precisa de `nftables` | precisa de `ipset` + `iptables` |
| Domínios separados no modo `fast` (sem TUN) | por conjuntos nftables do `dnsmasq-full` | por ipsets do `dnsmasq` |

Sistemas de inicialização: `procd` no OpenWrt (`/usr/sbin`, `/etc/wayhop`, `/etc/init.d`) e sysvinit
do busybox no Entware (`/opt/sbin`, `/opt/etc/wayhop`, `/opt/etc/init.d/S99wayhop`). Gerenciadores
de pacotes: `opkg` (OpenWrt até 24.10, e Entware) ou `apk` (OpenWrt 25.12+).

CPUs: `mipsle`, `mips` (big-endian), `arm` (ARMv7), `arm64`, `amd64`. As compilações MIPS são
softfloat. **ARMv6, ARMv5 e x86 de 32 bits são recusados**: a compilação `arm` publicada é ARMv7 e
travaria em um núcleo mais antigo, então o instalador para em vez de instalá-la. Um simples `arm` na
saída de `uname -m` é ambíguo e também é recusado; passe `--arch arm` se souber que a CPU é ARMv7.

### Firmware testado

Somente o que foi executado de verdade. O resto pode funcionar, mas ninguém aqui experimentou.

| Firmware | CPU | O que foi testado |
|---|---|---|
| OpenWrt 25.12.6, antes 25.12.2 | arm64 (MediaTek Filogic) | Em um roteador doméstico: instalação e atualização, roteamento `fast` com listas de domínios, WireGuard e AmneziaWG, failover, o painel por HTTPS |
| KeeneticOS 5.2.1, antes 5.1 | arm64, com Entware | Em um roteador doméstico: instalação e atualização, roteamento `fast` com listas de domínios, as conexões WireGuard e AmneziaWG do próprio KeeneticOS, failover, o painel por HTTPS |
| OpenWrt 25.12.0, 24.10.4, 23.05.5, 22.03.6, 21.02.7 | x86-64 | Em um contêiner, antes de cada versão: o pacote é instalado, atualizado e removido. Sem roteamento |

**Não testado em um roteador:** as compilações `mipsle`, `mips` e `arm`, o KeeneticOS anterior ao
5.1 e posterior ao 5.2.1, e o Entware em outros firmwares. Eles são compilados e verificados a cada
versão, nada além disso. Se o WayHop funcionar, ou não, no seu, uma issue com o modelo e a versão do
firmware ajuda a completar esta tabela.

## Requisitos

- **Shell root no roteador** (SSH). O instalador grava um script de inicialização e regras de
  roteamento no kernel; não existe um modo sem privilégios.
- **Cerca de 30 MB livres** no sistema de arquivos em que o WayHop é instalado (`/opt` no Entware, o
  overlay no OpenWrt): o binário tem cerca de 26 MB em arm64 e 30 MB em MIPS, e o download, cerca de
  10 MB. O instalador mede o espaço primeiro e não altera nada se não couber; em uma atualização com
  pouco espaço, ele guarda o binário antigo compactado em vez de deixá-lo ao lado do novo. O
  sing-box, se você precisar dele, ocupa cerca de 45 MB a mais; o instalador do OpenWrt só o oferece
  quando há espaço para ele.
- **Entware já configurado**, se você usa Keenetic ou outro firmware original: o WayHop é instalado
  em `/opt` e não prepara o Entware para você. No OpenWrt não é preciso mais nada.
- **RAM**: em repouso ele usa algumas dezenas de megabytes. O instalador informa a memória em vez de
  exigir um mínimo, porque o limite real é o núcleo que você roda ao lado dele: a parte que consome
  muita memória é o sing-box, não o WayHop. A linha de instalação abaixo pede um roteador com 128 MB
  ou mais.
- `curl` ou `wget`, e `sha256sum` ou `openssl`, para o próprio instalador.

## Instalação

Uma linha para qualquer roteador, via SSH no roteador, como root:

```sh
wget -qO- https://awadak3davra.github.io/wayhop-feed/wayhop.sh | sh
```

Ela primeiro verifica o roteador, depois instala o WayHop e mostra o endereço do painel. Mais tarde,
a mesma linha mostra um menu para atualizar ou remover. É a sua primeira vez? [Passo a
passo](../docs/INSTALL_SIMPLE.md), em palavras simples.

No Entware (Keenetic e outros), instale antes o curl: o `wget` de lá não verifica certificados.

```sh
opkg update && opkg install curl ca-bundle && curl -fsSL https://awadak3davra.github.io/wayhop-feed/wayhop.sh | sh
```

Para não usar o menu, o comando vai depois de `sh -s --`:

```sh
wget -qO- https://awadak3davra.github.io/wayhop-feed/wayhop.sh | sh -s -- update     # ou: status, remove, remove --all, install
```

`remove` mantém as configurações e as conexões; `remove --all` também as apaga, depois de perguntar.
`--dry-run` diz o que seria feito e não altera nada, `--yes` responde às perguntas, e `--lang ru` ou
`--lang en` define o idioma. Se o roteador não puder ser atendido (x86 de 32 bits, ARMv6, um
Keenetic sem Entware, menos de 128 MB de memória, pouco espaço livre, um relógio errado), o motivo é
explicado antes de qualquer alteração.

No OpenWrt, ela instala o pacote do repositório assinado do WayHop: as chaves estão embutidas no
script e o gerenciador de pacotes verifica a assinatura. No Entware, cujo `opkg` não verifica
assinaturas, ela executa o instalador da própria versão publicada, descrito a seguir.

### A partir de uma versão publicada

O mesmo sem o repositório, direto da versão mais recente:

```sh
curl -fsSL https://github.com/awadak3davra/wayhop/releases/latest/download/bootstrap.sh | sh
```

No OpenWrt anterior ao 25.12.7, o `wget` do sistema trava com as respostas do github.com, então este
caminho precisa do `curl` (`apk add curl` ou `opkg install curl`). Nos demais casos, `wget -qO-`
serve no lugar dele.

O script de bootstrap detecta a CPU e a variante (OpenWrt ou Entware), descobre a versão estável
mais recente e baixa o `SHA256SUMS.txt` **antes** do arquivo tar. Ele se recusa a continuar se o
arquivo não constar exatamente uma vez na lista ou se o hash estiver malformado; depois verifica o
SHA-256 do arquivo baixado e se recusa a instalar se não coincidir. A verificação nunca é pulada.
Onde o `usign` ou o `signify` está instalado (OpenWrt), ele também verifica o `SHA256SUMS.txt.sig`
com uma chave pública embutida no script. Nesses dispositivos, uma assinatura ausente ou inválida é
um erro fatal, não um aviso. Nos demais, ele avisa que a autenticidade não foi verificada de forma
independente e exige o SHA-256 obtido do GitHub por HTTPS. Não há nada para preencher: nem versão,
nem arquitetura, nem nome de pacote.

Ele precisa de `curl` ou `wget`, e de `sha256sum` ou `openssl`. Se faltar algum deles, para com uma
explicação.

Opções:

```sh
curl … | WAYHOP_VERSION=vX.Y.Z sh     # fixar uma versão
curl … | WAYHOP_PRERELEASE=1 sh       # permitir a versão preliminar mais recente
```

A variável de ambiente vai **antes de `sh`**, não antes de `curl`: na frente do `curl` ela nunca
chega ao shell que executa o instalador. Para usar opções do instalador, baixe primeiro e passe-as
depois de um `--` literal:

```sh
curl -fsSLO https://github.com/awadak3davra/wayhop/releases/latest/download/bootstrap.sh
sh bootstrap.sh -- --port 8089
```

`--arch mipsle`, `--openwrt` e `--entware`, passados ao próprio script de bootstrap, substituem a
detecção automática.

### O que o instalador faz

Ele faz verificações prévias (flash livre, RAM, relógio/NTP, acesso à internet e as dependências de
roteamento `ip` / `ipset` / `iptables`), depois procura conflitos (o que já estiver escutando na
porta da interface, `keen-pbr`, um `sing-box` avulso, uma instalação anterior) e se oferece para
resolver cada um. Quando ele é executado por um pipe a partir do `curl`, não há TTY, então cada
pergunta fica com a resposta padrão. Uma dessas respostas é "sim", porque faz parte da instalação e
não é uma mudança na configuração do próprio roteador: os pacotes de roteamento que faltam. Para o
sing-box, o padrão é "não" (o modo `fast` não precisa dele); adicione `--with-sing-box` para
instalá-lo. As demais são conservadoras: ele muda o WayHop para uma porta livre (8089, 8090, 8091,
8099 ou 18088) em vez de perturbar o que ocupa a `:8088` e nunca desativa um serviço alheio. Em
seguida, instala o binário com uma troca atômica e um único backup rotativo, instala o script de
inicialização e uma configuração padrão, inicia o serviço e verifica se a interface responde.

No final aparece algo assim:

```
  == Done ==
  + version:  wayhop 0.6.x (abc1234, 2026-12-11T00:00:00Z)
  + UI is up (HTTP 200 on :8088)
  open  ->  http://198.51.100.1:8088
```

O código de saída reflete o resultado real: se a interface não subiu, ele é diferente de zero.

## Depois de instalar

1. **Abra a URL mostrada.** A primeira tela é *Proteja este painel do WayHop* e, até você responder,
   o painel fica fechado: toda chamada à API devolve `operator setup is required` e nada no roteador
   pode ser alterado. Um painel que guarda a chave privada de todos os túneis não se abre só porque
   ninguém respondeu ainda. Há duas formas de responder:

   - **Criar uma conta de operador**: a escolha comum. Não há senha padrão; as senhas têm pelo menos
     12 caracteres e são armazenadas somente como hash Argon2id.
   - **Optar por rodar sem senha**: existe de propósito, para um painel que já está atrás de outra
     proteção. Exige dois cliques explícitos, o formulário informa o que isso deixa aberto, e a
     escolha fica registrada e pode ser desfeita em Configurações → Conta. Uma senha armazenada
     sempre vence: assim que existe uma conta, essa opção é ignorada.

2. O **sing-box** é o que leva os protocolos de proxy, e o instalador já ofereceu instalá-lo; quando
   executado por um pipe a partir do `curl`, ele o pula, a menos que você passe `--with-sing-box` (e
   também quando o overlay do OpenWrt é pequeno demais para ele). Se você recusou ou se não havia um
   pacote para o roteador, adicione-o depois com `opkg install sing-box` ou pela página
   **Componentes**, que pode instalar e atualizar o sing-box e o `amneziawg-go` no roteador. O
   WayHop detecta o núcleo e habilita "Aplicar". (O WireGuard e o AmneziaWG são roteados nativamente
   no kernel e não precisam de nada disso, exceto uma conexão com configurações mais novas do que o
   AmneziaWG do próprio roteador aceita: essa roda no `amneziawg-go`. No Keenetic, procure primeiro
   uma atualização do KeeneticOS: o 4.2 traz o AmneziaWG 1, o 5.1 traz o AmneziaWG 2 e o 5.2 traz o
   AmneziaWG 3.)

3. **Adicione uma conexão**: cole um link, uma URL de assinatura, um `.conf` ou uma configuração do
   Clash.

4. **Crie um grupo de failover e clique em Aplicar.** Há três tipos de grupo: *mais rápido* (o
   membro funcionando com a menor latência), *em ordem* (o primeiro membro funcionando na sua ordem,
   com volta ao primeiro depois que ele funciona por 5 minutos) e *manualmente* (você escolhe). Um
   membro só é abandonado depois de um número definido de verificações com falha (3 por padrão), ou
   de imediato quando o link dele cai, e a escolha sobrevive a uma nova aplicação e a um reinício.
   Um grupo pode ter um kill switch (bloqueio de emergência) que descarta o tráfego dele quando
   todos os membros estão fora do ar.

5. O que foi aplicado vale até a reinicialização. **Salvar** torna isso permanente. Se a
   conectividade cair nesse meio-tempo, a configuração anterior volta sozinha. O **Teste seguro**
   vai um passo além: a menos que você clique em "Manter e salvar" antes do fim do prazo (que pode
   ser estendido), o roteador volta atrás mesmo quando tudo parece bem.

O painel está em inglês e em mais dez idiomas (russo, ucraniano, bielorrusso, persa, turco,
espanhol, francês, alemão, português e chinês simplificado); só o idioma escolhido é enviado ao
navegador, e o persa é exibido da direita para a esquerda.

## Atualização

Cole a mesma linha de novo e escolha 1, ou execute-a com `update`. Um pacote continua sob o
gerenciador de pacotes; uma instalação feita a partir de uma versão publicada é atualizada a partir
de uma versão publicada. Nesse tipo de atualização, o instalador mantém a sua configuração e a porta
da interface, faz backup do binário atual, troca-o pelo novo de forma atômica e verifica se ele
funciona. Se a versão nova não subir, ele restaura o binário anterior, reinicia-o e termina com um
código diferente de zero; a versão antiga continua funcionando. Somente o serviço do próprio WayHop
é parado; um `sing-box` alheio nunca é tocado.

A página **Componentes** também pode atualizar o próprio WayHop pelo painel, com uma verificação
automática opcional. Ela só instala uma versão que tenha a assinatura do mantenedor, em qualquer
roteador. Instalações feitas pelo repositório de pacotes podem usar `opkg upgrade wayhop` (ou
`apk upgrade wayhop` no OpenWrt 25.12+) no lugar disso.

Depois de atualizar, abra **Rever e aplicar** e aplique uma vez: até lá, o roteador mantém as regras
criadas pela versão anterior. O que mudou está no [registro de alterações](../CHANGELOG.md).

## Desinstalação

Cole a mesma linha de novo e escolha 2, ou execute-a com `remove` (`remove --all` também apaga as
configurações e as conexões). Ela remove um pacote, uma instalação feita a partir de uma versão
publicada, ou uma sobre a outra.

À mão: o instalador da versão publicada salva o desinstalador ao lado da sua configuração e mostra o
caminho no final:

```sh
sh /opt/etc/wayhop/uninstall.sh     # OpenWrt: sh /etc/wayhop/uninstall.sh
```

Ele para somente o WayHop e remove somente os caminhos do próprio WayHop: o binário, o backup
rotativo, o script de inicialização, a tabela `nft` e as regras `ip` com fwmark próprio (IPv4 e
IPv6). As dependências compartilhadas (`ip`, `ipset`, `iptables`, `sing-box`) nunca são removidas, e
uma tabela ou regra alheia nunca é tocada. A configuração e as conexões salvas são **mantidas** por
padrão; `--purge` também as apaga. No fim, ele informa o que manteve.

### Instalação offline ou manual

Em um computador com internet, baixe dois arquivos da sua arquitetura na página de
[versões](../../../releases/latest) (`wayhop-<ver>-<arch>[-openwrt].tar.gz` e `SHA256SUMS.txt`),
copie os dois para o roteador e depois verifique e instale:

```sh
grep " $(ls wayhop-*.tar.gz)$" SHA256SUMS.txt | sha256sum -c -    # precisa mostrar OK
mkdir -p wr && tar -xzf wayhop-*.tar.gz -C wr && cd wr && sh ./install.sh
```

O `SHA256SUMS.txt` também lista os pacotes `.ipk` e `.apk`, então verifique só o arquivo que você
baixou, e não a lista inteira.

| `uname -m` | Arquitetura | Entware / Keenetic | OpenWrt |
|---|---|---|---|
| `mips` (little-endian) | `mipsle` | `wayhop-<ver>-mipsle.tar.gz` | `…-mipsle-openwrt.tar.gz` |
| `mips` (big-endian) | `mips` | `wayhop-<ver>-mips.tar.gz` | `…-mips-openwrt.tar.gz` |
| `armv7l` | `arm` | `wayhop-<ver>-arm.tar.gz` | `…-arm-openwrt.tar.gz` |
| `aarch64` | `arm64` | `wayhop-<ver>-arm64.tar.gz` | `…-arm64-openwrt.tar.gz` |
| `x86_64` | `amd64` | `wayhop-<ver>-amd64.tar.gz` | `…-amd64-openwrt.tar.gz` |

Roteadores MIPS informam apenas `mips` nos dois casos; o script de bootstrap lê a ordem dos bytes no
cabeçalho ELF do busybox para escolher entre as duas compilações. Se você for escolher o arquivo tar
à mão e tiver dúvida, `mipsle` é o caso comum (MT7621 e a maioria dos equipamentos Keenetic).

Há também um repositório de pacotes assinado. Consulte a [página do
repositório](https://awadak3davra.github.io/wayhop-feed/) para obter a chave e a linha do
repositório e depois execute `opkg install wayhop` ou `apk add wayhop`. Além disso, cada versão
publicada traz diretamente os pacotes `.ipk` e `.apk` para instalação offline.

### AmneziaWG 3.1

O mesmo repositório traz o AmneziaWG mais novo (3.1), compilado pela CI do próprio WayHop a partir
de commits fixados do projeto original:

- **OpenWrt: o módulo do kernel.** `kmod-amneziawg`, `amneziawg-tools` (com o protocolo `amneziawg`
  do netifd) e `luci-proto-amneziawg`, compilados para cada versão e cada plataforma, porque um
  módulo do kernel só carrega no kernel exato para o qual foi compilado. Compilado para o OpenWrt
  24.10.8, 25.12.5 e 25.12.7 em ramips/mt7621, ramips/mt76x8, mediatek/filogic, mediatek/mt7622,
  ath79/generic, ipq40xx/generic, qualcommax/ipq807x, mvebu/cortexa9, bcm27xx/bcm2711, x86/64,
  rockchip/armv8, malta/le e armsr/armv8 (a lista completa está em packaging/awg/targets.txt). Ocupa
  cerca de 0,3 MB instalado e quase nada de RAM, então este é o caminho para roteadores com pouca
  flash ou memória.
- **Em todo o resto** (outras versões ou plataformas do OpenWrt, Keenetic e outros roteadores com
  Entware): `amneziawg-go`, o motor em espaço de usuário, com download de cerca de 1,4 MB e 3,3-3,8
  MB instalado, compilado com um patch que limita os buffers de pacotes dele (veja
  [Limitações](#limitações)).

No shell do roteador, o `install-awg.sh` escolhe o caminho, verifica antes a flash e a RAM, confere
o que instalou e desfaz tudo em caso de falha:

```sh
curl -fsSL https://github.com/awadak3davra/wayhop/releases/latest/download/install-awg.sh | sh -s -- --dry-run
curl -fsSL https://github.com/awadak3davra/wayhop/releases/latest/download/install-awg.sh | sh -s -- --yes
```

`--mode kmod` ou `--mode userspace` força um caminho, `--uninstall` remove o que ele instalou, e
`--restart-network` reinicia o netifd para que um novo protocolo `amneziawg` passe a valer na hora
(senão, isso acontece na próxima reinicialização; reiniciar o netifd derruba brevemente todos os
links). Os instaladores do WayHop aceitam `--with-awg`, e a página **Componentes** planeja, instala
e remove os mesmos pacotes.

## Roteamento

As listas selecionam o tráfego por domínio, IP/CIDR, GeoSite/GeoIP, IP de origem, porta de origem,
MAC de origem ou interface de entrada. A seleção por MAC e por interface de entrada existe somente
no plano do kernel; a seleção por domínio e por dados geográficos precisa do núcleo proxy.

O painel traz cerca de quarenta e cinco conjuntos de regras predefinidos e selecionados, tirados de
fontes públicas de listas de domínios e de IPs de serviços. Os baseados em fontes simples de IP/CIDR
ou de domínios não precisam de nenhum núcleo proxy; os conjuntos de regras compilados `.srs`
precisam. Os destinos separados por IP podem se atualizar sozinhos a partir de uma fonte de prefixos
por HTTPS ou dos prefixos anunciados do RIPEstat para uma lista de ASNs.

As listas que você já mantém podem ser trazidas com **Roteamento → Importar**: as listas
`object-group fqdn` do próprio Keenetic, ou um `domain.conf` / `ip.list` do HydraRoute Neo colado
como texto. Cada grupo escolhido vira uma lista de roteamento comum na saída que você indicar; o que
não pode ser levado é contado com o motivo, inclusive prefixos que nenhuma lista deveria conter (a
rota padrão, faixas privadas e de CGNAT, loopback, multicast).

Quatro modos de roteamento equilibram a velocidade e a precisão com que o tráfego pode ser
selecionado:

| Modo | Tráfego geral da LAN | O que é separado | Precisa de |
|---|---|---|---|
| `mixed` | não é interceptado; só os aplicativos configurados com o proxy SOCKS/HTTP local | nada | nada |
| `tun` | todo pelo TUN do sing-box | domínio ou IP | sing-box |
| `hybrid` | pelo TUN | IP/CIDR separados no kernel, mais os domínios detectados pelo TUN | sing-box + plano do kernel |
| `fast` | permanece no caminho rápido do kernel | IP/CIDR separados no kernel, mais os domínios que o `dnsmasq` do roteador resolve | plano do kernel |

O `fast` não tem um TUN que captura tudo: é exatamente por isso que ele é rápido, e é exatamente
esse o seu custo. Sem um TUN para ler o SNI, um nome é reconhecido quando o `dnsmasq` do roteador o
resolve (`dnsmasq-full` no OpenWrt, o `dnsmasq` do Entware no KeeneticOS), então um nome que um
aplicativo consulta pelo próprio DNS criptografado passa despercebido. Em um roteador novo, a
primeira revisão escolhe `fast` ou `hybrid`, conforme o que o roteador suporta; outro modo é escolhido em
Configurações e passa a valer na próxima aplicação; um modo que o roteador não consegue realizar é
recusado em vez de ser salvo.

Uma lista também pode ser limitada a grupos de dispositivos com nome, de modo que uma regra valha
para alguns dispositivos da LAN e não para outros. O escopo por dispositivo e a seleção por MAC de
origem e por interface de entrada são recursos do plano do kernel e não estão disponíveis onde esse
plano não pode ser usado.

## DNS

A página DNS define a cadeia de resolvedores, com servidores DoH, DoT, DoQ e DoH3, FakeIP opcional e
um modo de proteção contra vazamentos que exige servidores criptografados e se recusa a deixar um
resolvedor local sem criptografia como resposta final. Ela desenha o caminho da consulta para você
ver qual resolvedor responde a quê e se a consulta é criptografada, e informa o limite com clareza:
um cliente que usa o próprio resolvedor DoH ou DoT não passa por nenhuma das linhas acima dele, e
nada aqui bloqueia isso. No modo `fast`, o encaminhador do próprio WayHop atende servidores sem
criptografia, DoH e DoT sem nenhum núcleo; DoQ, DoH3, FakeIP e a sub-rede do cliente precisam do
núcleo proxy.

As consultas do próprio WayHop (downloads de listas, atualizações, DuckDNS, o bot do Telegram)
também usam o DNS do roteador. Quando ele não responde, o WayHop consulta esses nomes por HTTPS em
1.1.1.1, 8.8.8.8 ou 9.9.9.9; os dispositivos da rede não são afetados.

## Grupos de failover, saúde e diagnósticos

A saída de cada grupo é escolhida pelo serviço do WayHop, seja o tráfego levado pelo kernel ou pelo
sing-box, e um supervisor inicia o núcleo e o reinicia após uma falha com esperas cada vez maiores.
O acompanhamento de saúde registra a latência, a taxa de sucesso e o histórico de trocas de cada
saída, e o cartão do grupo diz qual membro está em uso e por quê. No KeeneticOS, uma conexão
WireGuard ou AmneziaWG nativa também pode chegar ao próprio servidor por outros túneis (*Caminho até
o servidor* no cartão dela): quando esse caminho falha, o WayHop a passa para o próximo e usa o
caminho direto somente quando nenhum funciona e nenhum kill switch o proíbe. Um núcleo que continua
rodando, mas se degrada, também pode ser reiniciado de forma agendada (Configurações → Fiabilidade:
em um horário diário ou a cada N horas; desligado por padrão, já que um reinício derruba as conexões
ativas).

Os diagnósticos executam uma bateria de testes no próprio roteador: ping, traceroute, resolução de
DNS e testes de vazamento, vazamento de IPv6 (os túneis são somente IPv4, então um IPv6 global
funcionando pode passar por fora deles sem aviso), desvio do relógio lido do cabeçalho HTTP `Date`
de um servidor remoto (o NTP costuma estar bloqueado), acesso aos servidores, estado do plano do
kernel e do flow offload, e validação da configuração com `sing-box check`. A linha *Serviços por
cada saída* pergunta, pela WAN e por cada túnel e grupo, em que país a internet a situa e se
ChatGPT, Claude e YouTube Premium funcionam ali. Uma verificação que não conseguiu medir nada mostra
`n/a` e não conta como aprovada. Há também um pacote de suporte com os dados sensíveis ocultados e
métricas para o Prometheus em `GET /metrics`.

## Bot do Telegram

Um bot que você mesmo cria responde no seu celular: o status do roteador, as saídas e o registro de
failover, alertas na hora em que acontecem e alguns controles. O roteador consulta a API de bots por
long polling, então nada fica escutando pelo Telegram e nenhuma porta é aberta. Onde o Telegram não
é acessível, o tráfego de API do próprio bot pode sair por um dos seus túneis ou ir para um servidor
da API de bots hospedado por você.

A configuração fica em **Configurações → Bot do Telegram**:

1. Crie um bot com o [@BotFather](https://t.me/BotFather) e cole o token dele. O token é somente de
   escrita: o painel nunca o mostra de novo, e ele não é enviado a outro servidor da API de bots, a
   menos que você o digite novamente.
2. Vincule cada chat com um código de uso único, ou com o código QR dele, como **Dono**,
   **Observador** ou **Somente alertas**. Um grupo pode ser observador ou canal de alertas, nunca
   dono. Qualquer outra pessoa que escreva ao bot é recusada, com no máximo uma resposta a cada dez
   minutos, e aparece no painel por um dia (em memória, as últimas vinte), onde você pode liberar o
   acesso dela.

**O que ele responde.** `/status` (que também cita uma lista de roteamento cuja fonte continua
falhando: essa lista tem só o que recebeu por último, ou nada se nunca foi carregada), `/exits` (o
cartão de cada saída tem *Test now*, "testar agora"), `/events`, `/summary` das últimas 24 horas,
`/route youtube.com` (a regra e a saída que um site usa, e as conexões ativas com ele), `/devices`
(quem está na rede e quem está usando a linha neste momento), `/diag`, `/ping` e `/dns`. Ele fala
inglês, russo e ucraniano, com escolha por chat.

**Alertas.** Uma saída que cai e volta (o aviso de recuperação responde ao da queda), um grupo que
troca de saída, falta de internet no uplink, uma falha do sing-box, uma aplicação de teste à espera
de ser mantida ou revertida, o roteador de volta após uma queda, pouca memória, uma atualização do
WayHop. Uma sequência de falhas chega em uma só mensagem; o horário de silêncio segura o que pode
esperar e resume depois; `/mute` silencia um chat por uma hora, exceto os alertas críticos; cada
chat liga em `/alerts` os tipos que deseja. Um resumo diário no horário que você escolher é
opcional.

**Os donos** também podem manter ou reverter pelo chat uma aplicação de teste enquanto a contagem
regressiva corre, aplicar como teste as alterações salvas, atualizar as listas de roteamento e a
assinatura, receber um arquivo de backup, reiniciar o WayHop e instalar uma atualização. Aplicar,
reiniciar, atualizar e enviar um backup pedem antes uma confirmação, com um botão que expira;
atualizar as listas só deixa o conteúdo novo preparado até a próxima aplicação.

**Configurar o WayHop pelo chat.** Um dono pode enviar ao bot um arquivo `.conf`, um link de conexão, o
endereço de uma assinatura ou a foto de um código QR. O bot mostra o que há dentro sem as chaves, apaga a
mensagem que as continha e adiciona a conexão quando você toca no botão. `/setup` leva passo a passo de um
roteador vazio a um que funciona; `/settings` abre conexões, listas, grupos, DNS e componentes; para "Por
que o youtube.com não abre?" ele diz a causa e oferece uma correção. As mudanças esperam ser aplicadas,
como no painel. Defina no painel um **PIN para mudanças**: apagar, enfraquecer a proteção e enviar um
backup pedem o PIN todas as vezes. A senha, o HTTPS, o token do bot e os chats dele só mudam no painel.
Para deixar ao bot apenas o estado e a manutenção, desmarque **Os donos podem mudar as configurações**.

`/speed` compara a linha do provedor com a rota que o site do teste segue pelo WayHop, ou com um
túnel WireGuard ou AmneziaWG específico pelo cartão dele, com o teste preso a esse túnel para que o
tráfego de ninguém seja movido. Quando o site do teste sairia direto, por uma regra própria ou
porque os sites sem regra saem direto, ele diz qual é o caso em vez de medir a linha duas vezes. Se
as conexões usadas para medir a linha saíram na verdade por um túnel, o resultado é informado como
sendo desse túnel, e um caminho que não responde aparece como "sem resposta" após 8 segundos.

## Acesso e segurança

**O WayHop é um painel de administração para a LAN, servido por HTTP sem criptografia até você lhe
dar um certificado** (Configurações > Conta > HTTPS para o painel: um seu, ou um gratuito por meio
de um nome do DuckDNS). A partir daí, a mesma porta também responde por HTTPS.

> [!IMPORTANT]
> Não exponha o painel à internet. Acesse o roteador por uma VPN ou coloque o painel atrás de um
> proxy reverso que termine o TLS e faça a autenticação. Em HTTP sem criptografia, qualquer um por
> quem o tráfego passe pode ler a senha, e a API devolve chaves e credenciais à própria interface
> para edição.

Dentro desse limite:

- **Conta de operador.** Todas as rotas, exceto `/api/auth/status`, `/api/auth/setup`,
  `/api/auth/login`, `GET /api/health` e os arquivos estáticos, exigem uma sessão. As sessões
  expiram após 30 minutos de inatividade ou 12 horas no total; o cookie é `HttpOnly` e
  `SameSite=Strict`; as requisições que alteram algo também precisam levar o token CSRF da sessão em
  um cabeçalho. Cinco logins com falha a partir de um mesmo endereço em dez minutos bloqueiam esse
  endereço por cinco minutos. As senhas são guardadas como hash Argon2id (16 MiB, 2 passagens).
- **Lista de hosts permitidos, ligada por padrão.** Uma requisição precisa trazer um `Host` pelo
  qual esta máquina realmente responda: um dos endereços das interfaces dela, loopback ou o nome de
  host. `allowed_hosts` acrescenta entradas em vez de substituir essa base, então uma lista errada
  não pode deixar você do lado de fora. Essa é a defesa contra DNS rebinding que uma verificação de
  mesma origem não consegue oferecer.
- **Um proxy reverso no próprio roteador** (o acesso HTTPS do KeenDNS no Keenetic, um nginx no
  Entware) se conecta ao painel a partir do loopback e o coloca na internet, então o acesso por ele
  fica **desligado por padrão**: toda requisição que um proxy desses encaminha é recusada. Ative
  Configurações > Segurança > "Permitir acesso por um proxy neste roteador (KeenDNS)" a partir da
  rede local e adicione o domínio do proxy aos endereços pelos quais o painel abre. Com isso, os
  logins com falha passam a ser contados por visitante (o último endereço de `X-Forwarded-For`), uma
  requisição encaminhada nunca é tomada por uma feita no roteador (a configuração inicial ainda se
  fecha 30 minutos após o início), e o cookie de sessão é `Secure` quando o proxy informa
  `X-Forwarded-Proto: https`. O KeenDNS acrescenta HTTPS, mas nenhum login próprio: a senha do
  painel é a única barreira.
- **Proteção contra SSRF.** O download de assinaturas e o teste de TLS se recusam a conectar com
  endereços de loopback, privados, de CGNAT e de link local (inclusive `169.254.169.254`) e
  decodificam o IPv4 embutido em NAT64 / 6to4, para que um nome de host não consiga passar um alvo
  interno pela verificação.
- **Cabeçalhos de segurança.**
  `Content-Security-Policy: script-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'`,
  além de `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` e
  `Referrer-Policy: no-referrer`.
- **Limites de recursos.** O corpo das requisições é limitado a 16 MiB, com prazo de leitura de dois
  minutos, e o serviço define um limite flexível de memória conforme a RAM do roteador, para que uma
  importação em massa não faça o sistema encerrá-lo por falta de memória.

Existe uma opção `--dev-no-auth` para desenvolvimento. Ela é somente uma opção do processo (nada em
`config.json` pode ativá-la, então após uma reinicialização ele sempre volta com autenticação), e o
serviço grava uma linha `SECURITY:` no log em cada início que a usa. Não rode um roteador com ela.

## Limitações

- Não há acesso remoto embutido ao painel; o [bot do Telegram](#bot-do-telegram) cobre de fora o
  status, os alertas e alguns controles.
- No modo `fast`, uma lista de domínios reconhece somente os nomes que o `dnsmasq` do roteador
  resolve; use `hybrid` ou `tun` se os aplicativos da sua rede consultam nomes pelo próprio DNS
  criptografado.
- O `amneziawg-go` não tem versões prontas do projeto original; as versões publicadas e o
  repositório do WayHop trazem uma compilação para cada arquitetura de roteador. Sob tráfego
  contínuo, ele retém buffers de pacotes, que o WayHop limita conforme a RAM do roteador: em uma
  bancada de testes, o pico foi de cerca de 28 MiB abaixo de 128 MB de RAM, 33-39 MiB abaixo de 256
  MB e cerca de 75 MiB acima disso (sem o patch, passava de 1 GiB). Não dá para baixar muito mais,
  então em um roteador com 64-128 MB prefira o módulo do kernel. Uma conexão roda nele
  automaticamente quando as configurações dela precisam de um AmneziaWG mais novo que o do próprio
  roteador, ou sempre quando o editor dela define o "Motor AmneziaWG" como amneziawg-go.
- ARMv6, ARMv5 e x86 de 32 bits não são compatíveis.
- É preciso ter root: o instalador grava em diretórios do sistema e instala regras de roteamento no
  kernel.
- O catálogo de plugins e o módulo de IPTV não fazem parte desta compilação.

## Compilar a partir do código-fonte

Requer Go 1.26 ou mais novo (a CI compila com Go 1.27.5). A interface é embutida no binário, então
uma mudança nela exige uma nova compilação.

```powershell
./build.ps1            # Windows: compila e empacota todas as arquiteturas em dist\
```
```sh
make package           # o mesmo, em uma máquina Unix
```

Uma arquitetura só, à mão:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath \
  -ldflags "-s -w -X wayhop/internal/version.Version=0.6.8" \
  -o wayhop-arm64 ./cmd/wayhop
```

Para rodar o painel localmente com dados sintéticos e sem sing-box. O estado vai para um diretório
temporário descartável, e uma demonstração em loopback dispensa a tela de login:

```sh
go run ./cmd/wayhop --demo --listen 127.0.0.1:8088
```

Há três comandos auxiliares para verificar um analisador sem um roteador: `wayhop import <link>`
mostra como JSON o servidor interpretado, `wayhop gen <link>` mostra a configuração do sing-box que
seria gerada, e `wayhop gen-profile <profile.json> [tun]` gera a de um perfil salvo inteiro, para
que o `sing-box check` possa validá-la offline.

A CI executa `go vet` e `go test -race`, verifica as configurações geradas com duas versões do
sing-box e compila para todas as arquiteturas de roteador a cada push. Além disso, uma tag `v*`
publica uma versão com os arquivos tar de cada arquitetura, os pacotes `.ipk` e `.apk`, o
`SHA256SUMS.txt` e a assinatura dele.

## Como contribuir e licença

Issues e pull requests são bem-vindos. A base não depende de nenhum protocolo: adicionar um afeta
`model` → `importer` → `generator` → `exporter`, e a validação continua genérica.

**Relatar problemas.** Erros e perguntas vão para as [issues](../../../issues).
Anexe o arquivo de **Diagnósticos → Relatar um problema**: ele traz o roteador e seu firmware, o que não
funciona e o fim do log, com chaves, links, endereços públicos e nomes de sites substituídos.
Para qualquer coisa
com impacto na segurança (uma forma de entrar sem passar pelo login, um vazamento de tráfego que
deveria ter ido por um túnel, qualquer coisa ligada às chaves que o painel armazena), abra um [aviso
de segurança](../../../security/advisories/new) em vez de uma issue pública, para que o problema
possa ser corrigido antes de ser descrito.

Distribuído sob a [licença MIT](../LICENSE). Construído sobre os núcleos com licenças MIT/Apache que
ele coordena: sing-box e amneziawg-go. O histórico de versões está no [registro de
alterações](../CHANGELOG.md).
