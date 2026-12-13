<div align="center">

<img src="../.github/assets/banner.png" alt="WayHop" width="760">

**面向现代 VPN 与代理协议的路由器 Web 面板，支持故障转移、选择性路由，以及可自动撤销的“应用”。**

[English](../README.md) · [Русский](../README.ru.md) · [Українська](README.uk.md) · [Беларуская](README.be.md) · [Deutsch](README.de.md) · [Español](README.es.md) · [Français](README.fr.md) · [Português](README.pt.md) · [Türkçe](README.tr.md) · [فارسی](README.fa.md) · **简体中文**

</div>

> 这是一份简要概览。完整文档提供[英文版](../README.md)和[俄文版](../README.ru.md)。

## 简介

WayHop 是一个内置 Web 面板的单一 Go 二进制文件。它作为服务运行在你的路由器上，在浏览器中管理
[sing-box](https://github.com/SagerNet/sing-box)、WireGuard 和 AmneziaWG：粘贴分享链接、订阅 URL
或 `.conf` 文件，选择哪些流量走这条连接，然后点击“应用”。

它可运行于 OpenWrt，以及安装在 `/opt` 下的 Entware（包括大多数使用原厂固件的 Keenetic 路由器）。
它不会替换固件，也不会改动路由器自身的 VPN 设置。它不是 VPN 服务：服务器需要你自己提供。

<div align="center">
<img src="../.github/assets/dashboard.png" alt="WayHop 仪表盘" width="820">
</div>

## 主要功能

- **“应用”可自动撤销。** 应用的配置在重启前一直生效，只有点击“保存”后才会写入闪存。如果应用后
  路由器断网，WayHop 会自动恢复之前的配置。
- **故障转移组。** 支持“最快”“按顺序”“手动”三种模式；失效的出口会被自动替换，所有出口都不可用时，
  紧急断网开关可以阻断流量。
- **选择性路由。** 只让选定的网站、列表或局域网设备走隧道。在内核支持的情况下，路由直接在内核中
  完成（OpenWrt 上用 `nftables`，Keenetic 上用 `ipset` + `iptables`），普通流量始终不离开内核。
- **订阅。** 导入服务商的订阅，按名称筛选，并按计划自动更新。
- **诊断与 Telegram 机器人。** 面板中提供健康检查、实时流量和连接列表；你自己的机器人会发送告警，
  并在手机上回复状态、出口和诊断信息。
- **面板支持 11 种语言。** 英语、俄语、乌克兰语、白俄罗斯语、德语、西班牙语、法语、葡萄牙语、
  土耳其语、波斯语和简体中文。

## 协议

VLESS (Reality, TLS, XHTTP), VMess, Trojan, Shadowsocks, Hysteria2, TUIC v5, AnyTLS, Snell,
WireGuard, AmneziaWG (1.x, 2.0, 3.x), OpenVPN, OpenConnect, SSH 和 ByeDPI。

## 平台

- **固件：** OpenWrt（24.10 及以前使用 `opkg`，25.12 起使用 `apk`）和 Entware（Keenetic 等）。
- **CPU：** `mipsle`、`mips`、`arm`（ARMv7）、`arm64`、`amd64`。
- **要求：** root shell（SSH）、约 20 MB 可用闪存空间、`curl` 或 `wget`。在 Keenetic 上需要事先装好
  Entware。

## 安装

在路由器上，通过 SSH 以 root 身份执行：

```sh
curl -fsSL https://github.com/awadak3davra/wayhop/releases/latest/download/bootstrap.sh | sh
```

或者，没有 `curl` 时：

```sh
wget -qO- https://github.com/awadak3davra/wayhop/releases/latest/download/bootstrap.sh | sh
```

安装程序会识别 CPU 和固件，校验下载文件的 SHA-256（在 OpenWrt 上还会校验签名），最后输出面板地址，
例如 `http://192.168.1.1:8088`。再次运行同一条命令即可更新 WayHop，并保留现有设置。

## 快速上手

1. 打开安装程序输出的地址，创建管理员账户（没有默认密码）。
2. 添加连接：粘贴链接、订阅 URL、`.conf` 文件或 Clash 配置。
3. 创建故障转移组并点击 **应用**。确认一切正常后，点击 **保存**。

## 链接

- [完整文档（英文）](../README.md) · [Полная документация (русский)](../README.ru.md)
- [更新日志](../CHANGELOG.md)
- [发行版本](https://github.com/awadak3davra/wayhop/releases)
- [报告问题](https://github.com/awadak3davra/wayhop/issues)
- 许可证：[MIT](../LICENSE)
