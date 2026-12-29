<div align="center">

<img src="../.github/assets/banner.png" alt="WayHop" width="760">

**面向现代 VPN 与代理协议的路由器 Web 面板，支持故障转移、选择性路由，以及可自动撤销的“应用”。**

[English](../README.md) · [Русский](../README.ru.md) · [Українська](README.uk.md) · [Беларуская](README.be.md) · [Deutsch](README.de.md) · [Español](README.es.md) · [Français](README.fr.md) · [Português](README.pt.md) · [Türkçe](README.tr.md) · [فارسی](README.fa.md) · **简体中文**

[![许可证：MIT](https://img.shields.io/badge/license-MIT-22a06b?style=flat-square)](../LICENSE)
[![版本](https://img.shields.io/badge/release-v0.6.8-0097dc?style=flat-square)](../../../releases/latest)
[![Go](https://img.shields.io/badge/go-1.25+-00ADD8?style=flat-square&logo=go&logoColor=white)](../go.mod)
[![平台](https://img.shields.io/badge/router-OpenWrt%20%C2%B7%20Keenetic%20%C2%B7%20Entware-151c28?style=flat-square)](#支持的平台和-cpu)
[![架构](https://img.shields.io/badge/arch-mipsle%20%C2%B7%20mips%20%C2%B7%20arm%20%C2%B7%20arm64%20%C2%B7%20amd64-555?style=flat-square)](#支持的平台和-cpu)

</div>

<div align="center">
<img src="../.github/assets/wayhop-demo.gif" alt="WayHop Web 面板演示" width="820">
</div>

## 简介

WayHop 是一个静态的单一 Go 二进制文件（Web 界面已编译在其中），作为服务运行在你的路由器上，
让你在浏览器中管理 [sing-box](https://github.com/SagerNet/sing-box)。粘贴分享链接、订阅 URL 或
`.conf` 文件，选择哪些流量走这条连接，然后点击“应用”。

它监听自己的端口（默认 `:8088`），写入自己的配置和自己的内核路由规则。它不会修改路由器自带的 VPN
配置，并且只路由由它自己标记的流量，因此可以与固件已有的功能并存。

**适合谁。** 已经在使用 OpenWrt，或在 `/opt` 下使用 Entware（包括大多数使用原厂固件的 Keenetic
路由器），目前靠手工维护 sing-box JSON、策略路由脚本和 SSH 会话的人。

**它不是什么。** 它不是 VPN 服务：服务器需要你自己提供。它不会替换固件。它也不是协议的实现：
它负责调度由其他人维护的核心程序。

**成熟度如何。** 尚未到 1.0，版本号也如实反映了这一点。面板、路由层以及应用和回滚的流程每天都在
OpenWrt 和 Keenetic 设备上使用，每个版本都要通过一套检查，一旦出现退步，构建就会失败。“未到
1.0”在实际使用中意味着：保存的配置格式在版本之间仍可能增加字段（会迁移，不会丢弃），
名称有误导性的设置项可能会改名。升级会保留你的配置；安装程序在替换二进制文件之前会先做备份。

<div align="center">
<img src="../.github/assets/dashboard.png" alt="WayHop 仪表盘" width="820">
</div>

<details align="center">
<summary><b>更多截图</b></summary>

| 连接 | 故障转移组 |
|:---:|:---:|
| <img src="../.github/assets/connections.png" width="400"> | <img src="../.github/assets/failover.png" width="400"> |
| **路由** | **诊断** |
| <img src="../.github/assets/routing.png" width="400"> | <img src="../.github/assets/diagnostics.png" width="400"> |

</details>

## 与众不同之处

- **“应用”默认可以撤销。** 普通的应用在重启前一直生效；在你点击“保存”之前，
  不会向闪存写入任何内容。如果应用后路由器断网，WayHop
  会自动恢复之前的配置（默认在连通性检查持续失败约 45 秒后）。作为最后手段，
  还有一个带保护措施的自动重启，但除非你主动开启，否则它是关闭的。

- **内核能做的路由就交给内核。** 路由规则会编译成策略路由方案（OpenWrt 上是一张 `nftables` 表，
  KeeneticOS 上是 `ipset` + `iptables` 的 mangle 标记），使用 WayHop 自己的表名和自己的 fwmark。在
  `fast` 模式下，普通局域网流量完全不进入用户空间；只有你单独划出的目标才会被引导到别处。

- **设备做不到的事，面板会拒绝。** 每种路由模式、匹配条件和协议都要分别回答三个问题：
  这个操作系统能不能做到、它是否已接入本构建的应用流程、所需的二进制文件和模块此刻是否存在。
  只要答案不是明确的“是”，API 就会拒绝该模式，而不只是在界面上显示为灰色。因此，
  “应用”不会在一条实际上什么都传不了的数据路径上报告成功。

- **看不到的时候会直说。** 没有任何可测内容的诊断项显示 `n/a`，而不是绿色的“通过”。
  完全由内核承载的路由列表会标为*由内核路由*，而不是显示容易误导人的 `0` 字节计数。

- **应用之前没有任何依赖。** 二进制文件没有运行时依赖；界面、诊断、导入和配置在安装 sing-box
  之前就能使用。真正运行代理配置时才需要 sing-box。完全由内核原生承载的 WireGuard/AmneziaWG
  数据路径不需要它；在 `fast` 模式下（KeeneticOS 和 OpenWrt），加密 DNS 和远程 `.srs`
  列表也不需要它：WayHop 自己的转发器负责 DoH、DoT 和普通解析器，并自行读取规则集，
  所以只有当某个连接或某个只有核心才具备的功能确实需要时，核心才会启动。

- **共享地址造成干扰的列表可使用 FakeIP**（KeeneticOS 的 `fast` 模式）。列表中的每个名称都会从
  `198.18.0.0/15` 获得一个专用地址，并通过该列表自己的隧道解析，因此与列表中的名称共用同一个 CDN
  地址的网站不会跟着进入隧道。

## 协议

| 协议 | 说明 | 运行于 |
|---|---|---|
| **VLESS** | Reality 或 TLS，uTLS 指纹；TCP、WebSocket、gRPC、HTTP/2、HTTPUpgrade | sing-box |
| **VMess** | 传输方式同上 | sing-box |
| **Trojan** | TLS，传输方式同上 | sing-box |
| **Shadowsocks** | AEAD 和 SS-2022 加密；`obfs-local` / `v2ray-plugin` 原样传递 | sing-box |
| **Hysteria2** | QUIC、Salamander 混淆、端口跳跃；没有公网地址的服务器可通过 Hysteria realm 连接（sing-box 1.14+） | sing-box |
| **TUIC v5** | QUIC，可选拥塞控制算法，`native`/`quic` UDP 中继 | sing-box |
| **AnyTLS** | TLS，可设置 SNI 和 uTLS 指纹 | sing-box |
| **Snell** | v4（可选 HTTP 混淆）和 v6（流量整形）；Clash 或 Surge 配置中的 v5 按 v4 运行 | sing-box 1.14+ |
| **WireGuard** | 有内核接口时使用内核接口，否则使用 sing-box 端点 | 内核 / sing-box |
| **AmneziaWG** | WireGuard 加上垃圾包混淆（1.x、2.0 和 3.x 参数） | 内核 / `amneziawg-go` |
| **ByeDPI** | 不是隧道：它是路由器上的本地代理，会改变每个连接开头部分的形态（数据包拆分及类似技术）；可以像使用任何出口一样把路由列表指向它（KeeneticOS 上暂不支持） | `ciadpi`（组件） |
| **OpenConnect** | Cisco AnyConnect / ocserv、GlobalProtect、Fortinet、F5、Pulse 和 NC：用户名 + 密码、组、TOTP、服务器证书固定；在表单中填写（没有配置文件格式） | sing-box 1.14+ |
| **SSH** | 任何允许 SSH 登录的服务器，无需在上面安装任何东西：用户名 + 密码或私钥（及其口令），并固定服务器的主机密钥；不固定时会接受任何服务器，应用前的检查会指出这一点。仅支持 TCP：没有 UDP，因此通话、游戏和基于 UDP 的 DNS 不会经过它 | sing-box |
| **OpenVPN** | 内嵌证书的客户端配置文件（`.ovpn`）：UDP 或 TCP、多个服务器、`tls-auth` / `tls-crypt` / `tls-crypt-v2`、用户名 + 密码或客户端证书、静态密钥 | sing-box 1.14+ |

可从以下来源导入：`vless://`、`vmess://`、`trojan://`、`ss://`、`hysteria2://`、`hy2://`、
`hysteria2+realm://`、`tuic://`、`anytls://`、`wireguard://`、`ssh://`（用户名和密码；
密钥和主机密钥在表单中填写）；WireGuard 或 AmneziaWG 的 `.conf` 文件；Clash / Clash-Meta 的 YAML；
sing-box 配置；OpenVPN 的 `.ovpn` 配置文件；Surge 的 `[Proxy]` 行或 Surge 配置文件；或订阅 URL。
订阅会自动区分 base64 和纯文本，逐条导入链接，因此一条错误的记录不会拖累整批，并且按内容（协议、
服务器、端口和凭据都相同）去重，绝不按显示名称去重。

面板还能为你搭建服务器：**配置服务器**会生成一个可安全重复执行的安装脚本，并（通过 SSH）在全新的
Debian/Ubuntu VPS 上运行，用于 AmneziaWG、WireGuard、VLESS-Reality、VMess、Trojan、Shadowsocks、
Hysteria2、TUIC、AnyTLS 或 Snell，然后导入它输出的客户端配置；它还可以添加 MTProto 代理（telemt），
并给出供手机使用的 `tg://proxy` 链接。凭据不会被保存，也不会写入日志。

路由器本身无需隧道也能承载 Telegram：**Telegram 桥接**把
[tg-ws-proxy-rs](https://github.com/valnesfjord/tg-ws-proxy-rs)（组件）作为局域网地址上的本地
MTProto 代理运行，通过 WebSocket 和 TLS 把每个客户端的连接送到 Telegram 自己的网页域名，或者经由
Cloudflare 域名或 Worker 送达。它只监听局域网，不需要 root 权限运行，并给出带二维码的 `tg://proxy`
链接（设置 → Telegram 桥接）。

## 支持的平台和 CPU

| | OpenWrt | `/opt` 下的 Entware（包括 Keenetic） |
|---|:---:|:---:|
| 安装、作为服务运行、自我更新 | 支持 | 支持 |
| 所有协议、故障转移、健康状态、诊断 | 支持 | 支持 |
| `mixed` 和 `tun` 路由 | 支持 | 支持 |
| 内核策略路由（`fast` / `hybrid`） | 需要 `nftables` | 需要 `ipset` + `iptables` |
| `fast` 模式下按域名分流（无 TUN） | 通过 `dnsmasq-full` 的 nftables 集合 | 通过 `dnsmasq` 的 ipset |

初始化系统：OpenWrt 上为 `procd`（`/usr/sbin`、`/etc/wayhop`、`/etc/init.d`），Entware 上为 busybox
sysvinit（`/opt/sbin`、`/opt/etc/wayhop`、`/opt/etc/init.d/S99wayhop`）。包管理器：`opkg`（OpenWrt
24.10 及以前，以及 Entware）或 `apk`（OpenWrt 25.12+）。

CPU：`mipsle`、`mips`（big-endian）、`arm`（ARMv7）、`arm64`、`amd64`。MIPS 构建为
softfloat。**ARMv6、ARMv5 和 32 位 x86 会被拒绝**：发布的 `arm` 构建面向 ARMv7，
在更旧的处理器核心上会崩溃，因此安装程序会停止，而不是照样安装。`uname -m` 只输出 `arm`
时含义不明确，同样会被拒绝；如果你确定 CPU 是 ARMv7，请加上 `--arch arm`。

### 已测试的固件

这里只列出真正运行过的。其他环境也许能用，但我们没有人试过。

| 固件 | CPU | 测试内容 |
|---|---|---|
| OpenWrt 25.12.6，之前为 25.12.2 | arm64 (MediaTek Filogic) | 在家用路由器上：安装和更新、带域名列表的 `fast` 路由、WireGuard 和 AmneziaWG、故障转移、通过 HTTPS 访问面板 |
| KeeneticOS 5.2.1，之前为 5.1 | arm64，带 Entware | 在家用路由器上：安装和更新、带域名列表的 `fast` 路由、KeeneticOS 自带的 WireGuard 和 AmneziaWG 连接、故障转移、通过 HTTPS 访问面板 |
| OpenWrt 25.12.0、24.10.4、23.05.5、22.03.6、21.02.7 | x86-64 | 每次发布前在容器中：软件包可以安装、升级和卸载。不含路由 |

**未在路由器上测试：** `mipsle`、`mips` 和 `arm` 构建，5.1 之前和 5.2.1 之后的 KeeneticOS，
以及其他固件上的 Entware。每个版本都会构建并检查它们，但仅此而已。无论 WayHop 在你的设备上能否运行，
提交一个注明型号和固件版本的 issue 都有助于完善这张表。

## 要求

- **路由器上的 root shell**（SSH）。安装程序会写入初始化脚本和内核路由规则；没有无特权模式。
- WayHop 所在的文件系统上有**约 30 MB 可用空间**（Entware 上是 `/opt`，OpenWrt 上是 overlay）：
  二进制文件在 arm64 上约 26 MB，在 MIPS 上约 30 MB，下载约 10 MB。安装程序会先测量空间，
  放不下时不做任何改动；升级时如果空间太小，它会把旧的二进制文件压缩保存，而不是与新文件并排存放。
  如果需要 sing-box，它还要再占约 45 MB；OpenWrt 安装程序只在空间足够时才会
  提供安装它的选项。
- 如果使用 Keenetic 或其他原厂固件，**需要事先装好 Entware**：WayHop 安装在 `/opt` 中，不会替你部署
  Entware。在 OpenWrt 上不需要额外准备。
- **内存**：空闲时占用几十 MB。安装程序只报告内存，而不强制要求，
  因为真正的上限取决于你在旁边运行的核心：占内存的是 sing-box，而不是 WayHop。
  下面的一行安装命令要求路由器有 128 MB 或更多内存。
- 安装程序本身需要 `curl` 或 `wget`，以及 `sha256sum` 或 `openssl`。

## 安装

所有路由器都用同一行命令，在路由器上通过 SSH 以 root 身份执行：

```sh
wget -qO- https://awadak3davra.github.io/wayhop-feed/wayhop.sh | sh
```

它会先检查路由器，再安装 WayHop，并输出面板地址。以后再运行同一行命令，会显示用于更新或卸载的菜单。
第一次接触这些？请看用简单语言写的[分步说明](../docs/INSTALL_SIMPLE.md)。

在 Entware（Keenetic 等）上请先安装 curl：那里的 `wget` 不检查证书。

```sh
opkg update && opkg install curl ca-bundle && curl -fsSL https://awadak3davra.github.io/wayhop-feed/wayhop.sh | sh
```

如果不想使用菜单，把命令写在 `sh -s --` 之后：

```sh
wget -qO- https://awadak3davra.github.io/wayhop-feed/wayhop.sh | sh -s -- update     # 或者：status, remove, remove --all, install
```

`remove` 保留设置和连接；`remove --all` 会在询问之后把它们也删除。`--dry-run` 只说明将会做什么，
不做任何改动；`--yes` 自动回答所有问题；`--lang ru` 或 `--lang en` 设置语言。
如果路由器不符合条件（32 位 x86、ARMv6、没有 Entware 的 Keenetic、内存小于 128 MB、可用空间太少、
时钟不准），会在做任何改动之前说明原因。

在 OpenWrt 上，它从 WayHop 的签名软件源安装软件包：密钥内置在脚本中，由包管理器检查签名。Entware 的
`opkg` 不检查签名，因此在那里会运行发布版本自带的安装程序，下面会介绍。

### 从发布版本安装

效果相同，但不经过软件源，直接使用最新的发布版本：

```sh
curl -fsSL https://github.com/awadak3davra/wayhop/releases/latest/download/bootstrap.sh | sh
```

在 25.12.7 之前的 OpenWrt 上，系统自带的 `wget` 会在收到 github.com 的响应时卡住，所以这种方式需要
`curl`（`apk add curl` 或 `opkg install curl`）。在其他环境中，也可以用 `wget -qO-` 代替。

引导脚本会识别 CPU 和系统类型（OpenWrt 或 Entware），确定最新的稳定版本，
并在下载压缩包**之前**先下载 `SHA256SUMS.txt`。如果所需文件在清单中不是恰好出现一次，
或者其摘要格式有误，脚本就拒绝继续；随后它会校验下载的压缩包的 SHA-256，不匹配就拒绝安装。
校验绝不会被跳过。在装有 `usign` 或 `signify` 的设备上（OpenWrt），它还会用脚本内置的公钥校验
`SHA256SUMS.txt.sig`。在这些设备上，签名缺失或校验失败会直接中止安装，而不只是警告。在其他设备上，
它会提示来源的真实性未经独立验证，并强制核对通过 HTTPS 从 GitHub 获取的 SHA-256。
不需要填写任何内容：无需版本号、架构或软件包名称。

它需要 `curl` 或 `wget`，以及 `sha256sum` 或 `openssl`。如果缺少其中任何一项，它会说明原因并停止。

选项：

```sh
curl … | WAYHOP_VERSION=vX.Y.Z sh     # 固定某个版本
curl … | WAYHOP_PRERELEASE=1 sh       # 允许使用最新的预发布版本
```

环境变量要写在 **`sh` 之前**，而不是 `curl` 之前：写在 `curl` 前面，它永远到不了运行安装程序的
shell。如果要使用安装程序的选项，请先下载脚本，再把选项写在单独的 `--` 之后：

```sh
curl -fsSLO https://github.com/awadak3davra/wayhop/releases/latest/download/bootstrap.sh
sh bootstrap.sh -- --port 8089
```

直接传给引导脚本的 `--arch mipsle`、`--openwrt` 和 `--entware` 会取代自动识别的结果。

### 安装程序做些什么

它先进行预检（可用闪存、内存、时钟/NTP、能否访问互联网，以及路由所需的 `ip` / `ipset` /
`iptables`），然后查找冲突（已经在监听界面端口的程序、`keen-pbr`、多余的 `sing-box`、以前的安装），
并逐一提出解决办法。从 `curl` 通过管道运行时没有 TTY，因此每个问题都采用默认回答。
其中一个默认回答是“是”，因为它属于安装本身，而不是改动路由器自己的设置：安装缺少的路由软件包。
sing-box 的默认回答是“否”（`fast` 模式不需要它）；要安装它，请加上 `--with-sing-box`。
其余的默认回答都偏保守：它会把 WayHop 移到空闲端口（8089、8090、8091、8099 或 18088），
而不去打扰占用 `:8088` 的程序，也绝不会停用不属于它的服务。随后，
它以原子替换的方式安装二进制文件并保留一份滚动备份，安装初始化脚本和默认配置，启动服务，
并检查界面是否正常响应。

结束时会输出类似这样的内容：

```
  == Done ==
  + version:  wayhop 0.6.x (abc1234, 2026-12-11T00:00:00Z)
  + UI is up (HTTP 200 on :8088)
  open  ->  http://198.51.100.1:8088
```

退出码反映真实结果：如果界面没有启动，退出码就不为零。

## 安装之后

1. **打开它输出的 URL。** 第一个页面是*保护此 WayHop 面板*，在你作出选择之前，面板是关闭的：每个 API
   调用都返回 `operator setup is required`，路由器上的任何内容都无法更改。面板保存着每条隧道的私钥，
   不会仅仅因为还没有人作出选择就自行开放。有两种选择：

   - **创建管理员账户**：通常的选择。没有默认密码；密码至少 12 个字符，并且只以 Argon2id
     哈希的形式保存。
   - **选择不设密码运行**：这是特意提供的，适用于已经处于其他保护之后的面板。需要明确点击两次，
     表单会说明这样做会开放什么，该选择会被记录，并可在“设置 → 账户”中撤销。已保存的密码始终优先：
     一旦存在账户，这个选项就会被忽略。

2. 承载代理协议的是 **sing-box**，安装程序已经询问过是否安装它；从 `curl` 通过管道运行时，除非加上
   `--with-sing-box`，否则会跳过它（OpenWrt 的 overlay 太小、放不下时也会跳过）。如果你当时拒绝了，
   或者没有适合该路由器的软件包，可以稍后用 `opkg install sing-box` 添加，或者在**组件**页面添加，
   该页面可以在路由器上安装和更新 sing-box 与 `amneziawg-go`。WayHop 会检测到核心并启用“应用”。
   （WireGuard 和 AmneziaWG 在内核中原生路由，不需要这些；例外是设置比路由器自带的 AmneziaWG
   所支持的更新的连接：它会在 `amneziawg-go` 上运行。在 Keenetic 上，请先查看是否有 KeeneticOS
   更新：4.2 带来 AmneziaWG 1，5.1 带来 AmneziaWG 2，5.2 带来 AmneziaWG 3。）

3. **添加连接**：粘贴链接、订阅 URL、`.conf` 文件或 Clash 配置。

4. **创建故障转移组并点击“应用”。**
   组有三种类型：*最快*（可用成员中延迟最低的一个）、*按顺序*（按你排列的顺序选用第一个可用成员；
   排在首位的成员恢复并正常工作 5 分钟后，会切换回它）和*手动*（由你选择）。
   只有在检查失败达到设定次数后（默认 3 次），或者成员的链路断开时（立即），才会离开该成员；
   所作的选择在再次应用和重启后都会保留。组可以带有紧急断网开关，
   在所有成员都不可用时丢弃该组的流量。

5. 应用的配置在重启前一直生效。点击**保存**可将其永久保留。如果在此期间断网，
   之前的配置会自动恢复。**安全测试**更进一步：
   除非你在时限结束前点击“保留并保存”（时限可以延长），否则即使一切看起来正常，路由器也会回滚。

面板提供英语以及十种译文（俄语、乌克兰语、白俄罗斯语、波斯语、土耳其语、西班牙语、法语、德语、
葡萄牙语、简体中文）；只有所选语言会发送到浏览器，波斯语从右到左显示。

## 更新

再次粘贴同一行命令并选择 1，或者带上 `update` 运行。以软件包形式安装的仍由包管理器管理；
从发布版本安装的则从发布版本更新。进行后一种升级时，安装程序会保留现有配置和界面端口，
备份当前的二进制文件，以原子方式换上新文件，并检查其是否正常运行。如果新版本无法启动，
它会恢复并重新启动之前的二进制文件，以非零退出码结束；旧版本继续运行。只会停止 WayHop 自己的服务；
不属于它的 `sing-box` 绝不会被触碰。

**组件**页面也可以从面板中更新 WayHop 本身，并可选择开启自动检查。在任何路由器上，
它都只安装带有维护者签名的版本。从软件源安装的，也可以改用 `opkg upgrade wayhop`（在 OpenWrt 25.12+
上为 `apk upgrade wayhop`）。

更新之后，请打开**检查并应用**并应用一次：在此之前，路由器会继续使用上一个版本生成的规则。
变更内容见[更新日志](../CHANGELOG.md)。

## 卸载

再次粘贴同一行命令并选择 2，或者带上 `remove` 运行（`remove --all` 还会删除设置和连接）。
无论是软件包、从发布版本安装的，还是两者叠加的安装，它都能卸载。

手动卸载：发布版本的安装程序会把卸载脚本保存在你的配置旁边，并在结束时输出其路径：

```sh
sh /opt/etc/wayhop/uninstall.sh     # OpenWrt：sh /etc/wayhop/uninstall.sh
```

它只停止 WayHop，也只删除 WayHop 自己的内容：二进制文件及其滚动备份、初始化脚本、它的 `nft` 表，
以及带有自身 fwmark 的 `ip` 规则（包括 IPv4 和 IPv6）。共用的依赖（`ip`、`ipset`、`iptables`、
`sing-box`）绝不会被删除，不属于它的表或规则也绝不会被触碰。配置和已保存的连接默认会**保留**；
`--purge` 会把它们也删除。最后它会报告保留了什么。

### 离线或手动安装

在能上网的电脑上，
从[发布页面](../../../releases/latest)下载适合你架构的两个文件（`wayhop-<ver>-<arch>[-openwrt].tar.gz`
和 `SHA256SUMS.txt`），把它们都复制到路由器，然后校验并安装：

```sh
grep " $(ls wayhop-*.tar.gz)$" SHA256SUMS.txt | sha256sum -c -    # 必须输出 OK
mkdir -p wr && tar -xzf wayhop-*.tar.gz -C wr && cd wr && sh ./install.sh
```

`SHA256SUMS.txt` 中还列出了 `.ipk` 和 `.apk` 软件包，因此请只校验你下载的那个文件，而不是整个清单。

| `uname -m` | 架构 | Entware / Keenetic | OpenWrt |
|---|---|---|---|
| `mips`（little-endian） | `mipsle` | `wayhop-<ver>-mipsle.tar.gz` | `…-mipsle-openwrt.tar.gz` |
| `mips`（big-endian） | `mips` | `wayhop-<ver>-mips.tar.gz` | `…-mips-openwrt.tar.gz` |
| `armv7l` | `arm` | `wayhop-<ver>-arm.tar.gz` | `…-arm-openwrt.tar.gz` |
| `aarch64` | `arm64` | `wayhop-<ver>-arm64.tar.gz` | `…-arm64-openwrt.tar.gz` |
| `x86_64` | `amd64` | `wayhop-<ver>-amd64.tar.gz` | `…-amd64-openwrt.tar.gz` |

无论哪种情况，MIPS 路由器都只报告 `mips`；引导脚本会从 busybox 的 ELF 头中读取字节序，
以便在两种构建之间作出选择。如果你手动选择压缩包又拿不准，`mipsle` 是常见的情况（MT7621 和大多数
Keenetic 设备）。

此外还有一个签名软件源。
请在[软件源页面](https://awadak3davra.github.io/wayhop-feed/)查看密钥和软件源配置行，然后执行
`opkg install wayhop` 或 `apk add wayhop`。每个发布版本还直接附带 `.ipk` 和 `.apk` 软件包，
供离线安装使用。

### AmneziaWG 3.1

同一个软件源还提供最新的 AmneziaWG（3.1），由 WayHop 自己的 CI 从固定的上游提交构建：

- **OpenWrt：内核模块。** `kmod-amneziawg`、`amneziawg-tools`（包含 netifd 的 `amneziawg` 协议）和
  `luci-proto-amneziawg`，按每个版本和每个目标平台分别构建，
  因为内核模块只能在构建时所针对的那个内核上加载。已为 OpenWrt 24.10.8、25.12.5 和 25.12.7 构建，
  目标平台有 ramips/mt7621、ramips/mt76x8、mediatek/filogic、mediatek/mt7622、ath79/generic、
  ipq40xx/generic、qualcommax/ipq807x、mvebu/cortexa9、bcm27xx/bcm2711、x86/64、rockchip/armv8、
  malta/le 和 armsr/armv8（完整列表见 packaging/awg/targets.txt）。安装后约占 0.3 MB，几乎不占内存，
  因此适合闪存或内存较小的路由器。
- **其他所有环境**（其他 OpenWrt 版本或目标平台、Keenetic 及其他 Entware 路由器）：用户空间引擎
  `amneziawg-go`，下载约 1.4 MB，安装后 3.3-3.8 MB，
  构建时加入了限制其数据包缓冲区的补丁（见[限制](#限制)）。

在路由器的 shell 中，`install-awg.sh` 会选择合适的方式，先检查闪存和内存，核对所安装的内容，
并在失败时回滚：

```sh
curl -fsSL https://github.com/awadak3davra/wayhop/releases/latest/download/install-awg.sh | sh -s -- --dry-run
curl -fsSL https://github.com/awadak3davra/wayhop/releases/latest/download/install-awg.sh | sh -s -- --yes
```

`--mode kmod` 或 `--mode userspace` 强制使用某种方式，`--uninstall` 删除它所安装的内容，
`--restart-network` 会重启 netifd，让新的 `amneziawg` 协议立即生效（否则要到下次重启路由器时才生效；
重启 netifd 会短暂中断所有链路）。WayHop 的安装程序接受 `--with-awg`，**组件**页面也可以规划、
安装和卸载同样的软件包。

## 路由

列表可按域名、IP/CIDR、GeoSite/GeoIP、源 IP、源端口、源 MAC 或入站接口进行匹配。MAC
和入站接口匹配只存在于内核层；域名和地理数据匹配需要代理核心。

面板自带约四十五个精选的规则集预设，取自公开的域名列表和服务 IP 数据源。基于普通 IP/CIDR
或普通域名数据源的预设完全不需要代理核心；已编译的 `.srs` 规则集则需要。按 IP
划出的目标可以自动更新，来源可以是 HTTPS 前缀数据源，也可以是 RIPEstat 针对一组 ASN
提供的已宣告前缀。

你已有的列表可以通过**路由 → 导入**带过来：Keenetic 自己的 `object-group fqdn` 列表，或者粘贴
HydraRoute Neo 的 `domain.conf` / `ip.list`。选中的每个组都会成为你所选出口上的一个普通路由列表；
无法带过来的内容会连同原因一起计数，其中包括任何列表都不应包含的前缀（默认路由、私有和 CGNAT
地址段、loopback、组播）。

四种路由模式在吞吐量与流量匹配的精细程度之间各有取舍：

| 模式 | 普通局域网流量 | 单独划出的目标 | 需要 |
|---|---|---|---|
| `mixed` | 不拦截；仅限指向本地 SOCKS/HTTP 代理的应用 | 无 | 无 |
| `tun` | 全部经过 sing-box TUN | 域名或 IP | sing-box |
| `hybrid` | 经过 TUN | 内核按 IP/CIDR 划出的目标，加上 TUN 嗅探到的域名 | sing-box + 内核层 |
| `fast` | 留在内核快速路径上 | 内核按 IP/CIDR 划出的目标，加上路由器 `dnsmasq` 解析的域名 | 内核层 |

`fast` 没有捕获全部流量的 TUN，它的速度由此而来，它的代价也正在于此：没有 TUN 读取 SNI，
名称只有在路由器的 `dnsmasq` 解析它时才会匹配（OpenWrt 上是 `dnsmasq-full`，KeeneticOS 上是 Entware
的 `dnsmasq`），因此应用通过自己的加密 DNS 查询的名称会被漏掉。在新路由器上，首次检查会根据路由器的能力
选择 `fast` 或 `hybrid`；其他模式在“设置”中选择，下次应用时生效；路由器无法实现的模式会被拒绝，而不会被保存。

列表还可以限定到已命名的设备组，这样规则只对局域网中的部分设备生效，对其他设备不生效。
按设备限定范围、源 MAC 匹配和入站接口匹配都是内核层的功能，在内核层不可用的地方无法使用。

## DNS

DNS 页面用于设置解析器链：DoH、DoT、DoQ 和 DoH3 上游，可选的 FakeIP，以及防泄漏保护模式，
该模式要求使用加密上游，并拒绝把明文的本地解析器留作最终应答者。页面会画出查询路径，
让你看到哪个解析器应答什么、是否加密，并且明确说明其局限：自行使用 DoH 或 DoT
解析器的客户端不会经过它上面的任何一行，这里也没有任何机制阻止这种情况。在 `fast` 模式下，WayHop
自己的转发器无需核心即可承载普通、DoH 和 DoT 上游；DoQ、DoH3、FakeIP 和客户端子网需要代理核心。

WayHop 自身的请求（下载列表、更新、DuckDNS、Telegram 机器人）也使用路由器的 DNS。当它没有应答时，
WayHop 会通过 HTTPS 在 1.1.1.1、8.8.8.8 或 9.9.9.9 查询这些名称；网络中的设备不受影响。

## 故障转移组、健康状态与诊断

无论流量由内核还是由 sing-box 承载，故障转移组的出口都由 WayHop 服务选定；监管程序负责启动核心，
并在崩溃后以逐渐加长的间隔重新启动它。健康跟踪会记录每个出口的延迟、成功率和切换历史，
组的卡片会说明正在使用哪个成员以及原因。在 KeeneticOS 上，原生的 WireGuard 或 AmneziaWG
连接还可以经由其他隧道到达自己的服务器（卡片上的*到服务器的路径*）：当这条路径失效时，WayHop
会把它换到下一条，只有在所有路径都不可用、且没有紧急断网开关禁止时，才使用直连路径。
仍在运行但性能下降的核心也可以按计划重启（设置 → 可靠性：每天固定时间或每 N 小时一次；默认关闭，
因为重启会中断正在使用的连接）。

诊断会在路由器本身上运行一系列测试：ping、traceroute、DNS 解析和泄漏检查、IPv6 泄漏（隧道仅支持
IPv4，因此可用的全局 IPv6 可能会不声不响地从隧道之外通过）、从远程服务器的 HTTP `Date`
头读取的时钟偏差（NTP 经常被阻断）、端点可达性、内核层和流量分载的状态，以及通过 `sing-box check`
进行的配置校验。*各出口的服务可用性*一行会通过 WAN 以及每条隧道和每个组询问：
互联网认为该出口位于哪个国家，以及 ChatGPT、Claude 和 YouTube Premium 在那里是否可用。
没能测到任何内容的检查显示 `n/a`，不计为通过。此外还有隐去敏感信息的支持包，以及位于 `GET /metrics`
的 Prometheus 指标。

## Telegram 机器人

由你自己创建的机器人会在手机上回应你：路由器的状态、它的出口和故障转移日志、实时告警，
以及少量控制操作。路由器以长轮询方式访问 Bot API，因此没有任何程序为 Telegram 监听，也不会打开端口。
在无法访问 Telegram 的地方，机器人自己的 API 流量可以从你的某条隧道出去，也可以发往你自己托管的 Bot
API 服务器。

在**设置 → Telegram 机器人**中进行设置：

1. 通过 [@BotFather](https://t.me/BotFather) 创建机器人，并粘贴它的令牌。令牌只能写入：
   面板不会再次显示它，除非你重新输入，否则也不会把它发送到另一个 Bot API 服务器。
2. 用一次性代码或其二维码为每个聊天配对，身份可以是**所有者**、**查看者**或**仅提醒**。
   群组可以是查看者或告警频道，但绝不能是所有者。
   其他任何给机器人写消息的人都会被拒绝（最多每十分钟回复一次），并在面板中列出一天（保存在内存中，
   最近二十人），你可以在那里允许他们访问。

**它能回答什么。** `/status`（还会指出数据源持续失败的路由列表：这样的列表只有上次获取到的内容，
如果从未加载成功则为空）、`/exits`（每个出口的卡片上都有 *Test now*，即“立即测试”）、`/events`、
最近 24 小时的 `/summary`、`/route youtube.com`（某个网站所用的规则和出口，以及通往它的活动连接）、
`/devices`（谁在网络上，以及此刻谁在使用线路）、`/diag`、`/ping` 和 `/dns`。它会说英语、
俄语和乌克兰语，每个聊天可单独选择。

**告警。** 出口失效和恢复（恢复消息会回复到故障消息之下）、组切换出口、上行链路断网、sing-box 崩溃、
等待保留或回滚的测试性应用、路由器在中断后恢复、内存不足、WayHop 有更新。
一连串的故障会合并成一条消息；免打扰时段会暂存可以等待的内容，事后汇总；`/mute`
让某个聊天静音一小时，但严重告警除外；每个聊天可在 `/alerts` 中开启自己想要的类型。
还可以选择在你指定的时间接收每日摘要。

**所有者**还可以在倒计时期间从聊天中保留或回滚测试性应用，把已保存的更改作为测试应用，
刷新路由列表和订阅，接收备份文件，重启 WayHop，以及安装更新。应用、重启、
更新和发送备份都会先通过一个会过期的按钮请求确认；刷新只是把新内容准备好，等到下次应用时才生效。

**在聊天中设置 WayHop。** 所有者可以向机器人发送 `.conf` 文件、连接链接、订阅地址或二维码照片。机器人会显示其中的内容
（不含密钥），删除带有密钥的消息，并在你按下按钮后添加连接。`/setup` 一步步把空白路由器设置到可用；`/settings` 打开连接、列表、
组、DNS 和组件；问“为什么 youtube.com 打不开？”，机器人会说明原因并提供修复办法。与面板中一样，更改需要应用后才会生效。请在面板中设置
**更改所需的 PIN**：删除、削弱保护以及发送备份时每次都会要求输入。密码、HTTPS、机器人的令牌及其聊天只能在面板中更改。若只想让机器人
提供状态和维护功能，请取消勾选**所有者可以更改设置**。

`/speed` 将运营商线路与测试网站经由 WayHop 所走的路由进行比较，或者从卡片上与某一条 WireGuard 或
AmneziaWG 隧道进行比较，测试会绑定到该隧道，因此不会挪动任何人的流量。
如果测试网站本来就会直接出去（因为有针对它的规则，或者因为没有规则的网站都直接出去），
它会说明是哪种情况，而不是把同一条线路测两遍。如果用来测量线路的连接实际上是从某条隧道出去的，
结果就会标为该隧道；没有应答的路径会在 8 秒后显示“无应答”。

## 访问与安全

**WayHop 是局域网管理面板，在你为它提供证书之前，通过明文 HTTP 提供服务**（设置 > 账户 > 面板
HTTPS：使用自己的证书，或者通过 DuckDNS 域名获取免费证书）。之后，同一端口也会响应 HTTPS。

> [!IMPORTANT]
> 不要把面板暴露到互联网。请通过 VPN 访问路由器，或者把面板放在负责终止 TLS
> 并进行身份验证的反向代理之后。使用明文 HTTP 时，任何经手流量的人都能读到密码，而且 API
> 会把密钥和凭据返回给自己的界面以供编辑。

在此前提之内：

- **管理员账户。** 除 `/api/auth/status`、`/api/auth/setup`、`/api/auth/login`、`GET /api/health`
  和静态资源外，所有路由都需要会话。会话在闲置 30 分钟或总计 12 小时后过期；Cookie 带有 `HttpOnly`
  和 `SameSite=Strict`；会产生更改的请求还必须在请求头中携带会话的 CSRF 令牌。
  同一地址在十分钟内登录失败五次，会被锁定五分钟。密码使用 Argon2id 进行哈希（16 MiB，2 轮）。
- **主机允许列表，默认开启。** 请求必须携带本机确实会响应的 `Host`：某个接口的地址、loopback
  或主机名。`allowed_hosts` 只会增加条目，而不会取代这一基础，因此填错列表不会把你锁在外面。
  这是同源检查无法提供的 DNS 重绑定防护。
- **路由器自身上的反向代理**（Keenetic 的 KeenDNS HTTPS 访问、Entware 中的 nginx）从 loopback
  连接到面板并把它放到互联网上，因此通过它访问**默认关闭**：此类代理转发的每个请求都会被拒绝。
  请在本地网络中开启“设置 > 安全 > 允许通过本路由器上的代理访问（KeenDNS）”，
  并把代理的域名添加到面板的访问地址中。这样，登录失败会按访问者计数（取 `X-Forwarded-For`
  中的最后一个地址），转发的请求绝不会被当作在路由器上发出的请求（首次设置仍会在启动 30
  分钟后关闭），当代理报告 `X-Forwarded-Proto: https` 时，会话 Cookie 会带有 `Secure`。KeenDNS
  增加了 HTTPS，但自身没有登录验证：面板密码是唯一的关卡。
- **SSRF 防护。** 获取订阅和 TLS 探测时，拒绝连接 loopback、私有、CGNAT 和链路本地地址（包括
  `169.254.169.254`），并会解码嵌入在 NAT64 / 6to4 中的 IPv4，使主机名无法把内部目标偷偷带过检查。
- **安全响应头。**
  `Content-Security-Policy: script-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'`，
  以及 `X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff` 和
  `Referrer-Policy: no-referrer`。
- **资源上限。** 请求正文上限为 16 MiB，读取期限为两分钟；服务会根据路由器的内存设置堆内存软上限，
  避免批量导入导致它因内存不足而被系统终止。

有一个供开发使用的 `--dev-no-auth` 选项。它只是进程选项（`config.json` 中的任何内容都无法设置它，
因此重启后总会恢复身份验证），而且每次带着它启动时，服务都会在日志中写入一行 `SECURITY:`。
不要在路由器上使用它。

## 限制

- 面板没有内置的远程访问功能；[Telegram 机器人](#telegram-机器人)可在外部提供状态、
  告警和少量控制操作。
- 在 `fast` 模式下，域名列表只匹配路由器的 `dnsmasq` 所解析的名称；如果网络中的应用通过自己的加密
  DNS 查询名称，请使用 `hybrid` 或 `tun`。
- `amneziawg-go` 的上游没有预编译版本；WayHop 自己的发布版本和软件源为每种路由器架构提供了构建。
  在持续流量下，它会占用数据包缓冲区，WayHop 根据路由器的内存对其加以限制：在测试台上，内存低于 128
  MB 时峰值约为 28 MiB，低于 256 MB 时为 33-39 MiB，更大时约为 75 MiB（未打补丁时超过 1 GiB）。
  它无法再低很多，因此在内存为 64-128 MB 的路由器上，请优先使用内核模块。
  当连接的设置需要比路由器自带版本更新的 AmneziaWG 时，它会自动在 `amneziawg-go` 上运行；
  如果在连接编辑器中把“AmneziaWG 引擎”设为 amneziawg-go，则始终在其上运行。
- 不支持 ARMv6、ARMv5 和 32 位 x86。
- 需要 root 权限：安装程序会写入系统目录并安装内核路由规则。
- 插件目录和 IPTV 模块不包含在本构建中。

## 从源码构建

需要 Go 1.26 或更新版本（CI 使用 Go 1.27.5 构建）。界面嵌入在二进制文件中，
因此修改界面后需要重新构建。

```powershell
./build.ps1            # Windows：交叉编译所有架构并打包到 dist\
```
```sh
make package           # 同上，在 Unix 构建主机上
```

手动构建单个架构：

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath \
  -ldflags "-s -w -X wayhop/internal/version.Version=0.6.8" \
  -o wayhop-arm64 ./cmd/wayhop
```

在本地使用合成数据运行面板，无需 sing-box。状态保存在用完即弃的临时目录中，在 loopback
上运行的演示会跳过登录页面：

```sh
go run ./cmd/wayhop --demo --listen 127.0.0.1:8088
```

有三个一次性命令行工具，可在没有路由器的情况下检查解析器：`wayhop import <link>` 以 JSON
输出解析得到的端点，`wayhop gen <link>` 输出它将生成的 sing-box 配置，
`wayhop gen-profile <profile.json> [tun]` 则生成整个已保存配置文件的配置，以便 `sing-box check`
离线校验。

CI 会运行 `go vet` 和 `go test -race`，用两个 sing-box 版本检查生成的配置，
并在每次推送时为所有路由器架构进行交叉构建。推送 `v*` 标签时，还会发布一个版本，
其中包含各架构的压缩包、`.ipk` 和 `.apk` 软件包、`SHA256SUMS.txt` 及其签名。

## 参与贡献与许可证

欢迎提交 issue 和 pull request。核心部分与协议无关：添加一个协议会涉及 `model` → `importer` →
`generator` → `exporter`，而校验部分保持通用。

**报告问题。** 错误和疑问请提交到 [issues](../../../issues)。
请附上**诊断 → 报告问题**中的文件：其中包含路由器及其固件、哪些功能不工作以及日志的结尾，
密钥、链接、公网地址和网站名称均已替换。
凡是影响安全的问题（绕开登录验证的方法、本应走隧道的流量发生泄漏、任何涉及面板所存密钥的问题），
请提交[安全公告](../../../security/advisories/new)，而不要公开提交 issue，
以便在问题被公开描述之前得到修复。

采用 [MIT 许可证](../LICENSE)授权。它建立在所调度的、采用 MIT/Apache 许可证的核心之上：sing-box 和
amneziawg-go。版本历史见[更新日志](../CHANGELOG.md)。
