<div align="center">

<img src="../.github/assets/banner.png" alt="WayHop" width="760">

**Modern VPN ve proxy protokolleri için yük devretme, seçici yönlendirme ve kendini geri alabilen bir "Uygula" sunan router web paneli.**

[English](../README.md) · [Русский](../README.ru.md) · [Українська](README.uk.md) · [Беларуская](README.be.md) · [Deutsch](README.de.md) · [Español](README.es.md) · [Français](README.fr.md) · [Português](README.pt.md) · **Türkçe** · [فارسی](README.fa.md) · [简体中文](README.zh-CN.md)

</div>

> Bu kısa bir genel bakıştır. Tam belgeler [İngilizce](../README.md) ve [Rusça](../README.ru.md) olarak mevcuttur.

## Nedir

WayHop, yerleşik web paneli olan tek bir Go ikili dosyasıdır. Router'ınızda servis olarak çalışır ve
[sing-box](https://github.com/SagerNet/sing-box), WireGuard ve AmneziaWG'yi tarayıcıdan yönetir: bir
paylaşım bağlantısı, abonelik URL'si veya `.conf` yapıştırın, bunun üzerinden neyin geçeceğini seçin
ve "Uygula"ya basın.

OpenWrt üzerinde ve `/opt` altındaki Entware üzerinde çalışır (stok yazılımlı Keenetic router'ların
çoğu buna dahildir). Yazılımın yerini almaz ve router'ın kendi VPN ayarlarına dokunmaz. Bir VPN
hizmeti değildir: sunucularınızı kendiniz sağlarsınız.

<div align="center">
<img src="../.github/assets/dashboard.png" alt="WayHop paneli" width="820">
</div>

## Başlıca özellikler

- **"Uygula" kendini geri alır.** Uygulanan değişiklikler yeniden başlatmaya kadar geçerlidir ve
  ancak "Kaydet"e bastığınızda flash belleğe yazılır. Uygulamadan sonra router internet bağlantısını
  kaybederse WayHop önceki yapılandırmayı kendiliğinden geri getirir.
- **Yük devretme grupları.** "En hızlı", "sırayla" veya "elle" modu; arızalanan bir çıkış otomatik
  olarak değiştirilir ve tüm çıkışlar devre dışıyken kill switch (acil kesme) trafiği durdurabilir.
- **Seçici yönlendirme.** Yalnızca seçtiğiniz siteleri, listeleri veya yerel ağ cihazlarını bir
  tünelden geçirin. Çekirdeğin desteklediği yerlerde yönlendirme çekirdekte çalışır (OpenWrt'de
  `nftables`, Keenetic'te `ipset` + `iptables`) ve sıradan trafik çekirdeğin dışına hiç çıkmaz.
- **Abonelikler.** Bir sağlayıcının aboneliğini içe aktarın, ada göre filtreleyin, bir zamanlamaya
  göre yenileyin.
- **Tanılama ve bir Telegram botu.** Panelde sağlık denetimleri, canlı trafik ve bağlantı listeleri;
  size ait bir bot uyarı gönderir ve telefonda durum, çıkışlar ve tanılama bilgisiyle yanıt verir.
- **11 dilde panel.** İngilizce, Rusça, Ukraynaca, Belarusça, Almanca, İspanyolca, Fransızca,
  Portekizce, Türkçe, Farsça ve Basitleştirilmiş Çince.

## Protokoller

VLESS (Reality, TLS, XHTTP), VMess, Trojan, Shadowsocks, Hysteria2, TUIC v5, AnyTLS, Snell,
WireGuard, AmneziaWG (1.x, 2.0, 3.x), OpenVPN, OpenConnect, SSH ve ByeDPI.

## Platformlar

- **Yazılım:** OpenWrt (24.10'a kadar `opkg`, 25.12'den itibaren `apk`) ve Entware (Keenetic ve
  diğerleri).
- **İşlemciler:** `mipsle`, `mips`, `arm` (ARMv7), `arm64`, `amd64`.
- **Gereksinimler:** root kabuğu (SSH), yaklaşık 20 MB boş flash bellek, `curl` veya `wget`.
  Keenetic'te Entware'in önceden kurulmuş olması gerekir.

## Kurulum

Router üzerinde, SSH ile, root olarak:

```sh
curl -fsSL https://github.com/awadak3davra/wayhop/releases/latest/download/bootstrap.sh | sh
```

veya `curl` olmadan:

```sh
wget -qO- https://github.com/awadak3davra/wayhop/releases/latest/download/bootstrap.sh | sh
```

Kurulum programı işlemciyi ve yazılımı algılar, indirilen dosyanın SHA-256 değerini (OpenWrt'de
ayrıca imzasını) doğrular ve sonunda panel adresini yazdırır, örneğin `http://192.168.1.1:8088`.
Aynı komutu yeniden çalıştırmak WayHop'u günceller ve ayarlarınızı korur.

## İlk adımlar

1. Kurulum programının yazdırdığı adresi açın ve bir yönetici hesabı oluşturun (varsayılan parola
   yoktur).
2. Bir bağlantı ekleyin: bir link, abonelik URL'si, `.conf` veya Clash yapılandırması
   yapıştırın.
3. Bir yük devretme grubu oluşturun ve **Uygula**'ya basın. Her şey çalıştığında **Kaydet**'e
   basın.

## Bağlantılar

- [Tam belgeler (İngilizce)](../README.md) · [Полная документация (русский)](../README.ru.md)
- [Değişiklik günlüğü](../CHANGELOG.md)
- [Sürümler](https://github.com/awadak3davra/wayhop/releases)
- [Sorun bildirin](https://github.com/awadak3davra/wayhop/issues)
- Lisans: [MIT](../LICENSE)
